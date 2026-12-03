//! Who each managed container address belongs to, to tell when an address changes hands
//! and its tracked connections must be forgotten (see `conntrack`).
//!
//! Kept in the state directory as well: when a container is removed and Docker gives its
//! address to a new one while Portcullis isn't running, the next start still sees that the
//! address changed hands.

use std::cell::{Cell, RefCell};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use crossbeam_channel::{Receiver, Sender, unbounded};
use tracing::warn;

use crate::fast_hash::FastHash;
use crate::model::{ContainerId, MacAddress, RuntimeState};

/// Who an address belongs to: a recreated container has a new ID, and usually a new MAC.
pub type Owner = (ContainerId, Option<MacAddress>);

#[derive(Debug, Default)]
pub struct Owners {
    /// The owner of each address at the last update, and its line of the file.
    by_address: HashMap<IpAddr, Owned, FastHash>,
    /// Who claims each address, found anew by every update; kept for its room.
    claims: HashMap<IpAddr, Claim, FastHash>,
    file: Option<Arc<Path>>,
    /// Changed since last saved.
    unsaved: bool,
}

/// The owner of an address; none for an address two containers claimed at once.
#[derive(Debug)]
struct Owned {
    owner: Option<Owner>,
    /// The address's line of the file, made when the owner changes.
    line: Arc<str>,
}

impl Owned {
    fn new(address: IpAddr, owner: Option<Owner>) -> Self {
        let line = line(address, owner.as_ref()).into();
        Self { owner, line }
    }
}

/// Who claims an address so far, and whether its claimants are stopping. `owner` is `None`
/// for more than one claimant of a kind.
#[derive(Debug)]
struct Claim {
    owner: Option<Owner>,
    stopping: bool,
}

impl Owners {
    /// The owners saved in `file`, which updates are saved to.
    pub fn load(file: impl Into<Arc<Path>>) -> io::Result<Self> {
        let file = file.into();
        let by_address = match fs::read_to_string(&file) {
            Ok(saved) => parse(&saved)
                .into_iter()
                .map(|(address, owner)| (address, Owned::new(address, owner)))
                .collect(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => HashMap::default(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            by_address,
            claims: HashMap::default(),
            file: Some(file),
            unsaved: false,
        })
    }

    /// Take the owners of `state`'s addresses. Returns the addresses whose owner changed,
    /// or that have none anymore. Addresses that just appeared aren't among them: that is
    /// every address when Portcullis starts for the first time.
    ///
    /// Docker's events of a removed container can come after a new container with its
    /// address was found: both claim the address for a while. The owner is the one the
    /// rules are applied for (see `Plan::build`): the one that isn't stopping. A container
    /// recreated in its predecessor's place takes the address over once, when it is found,
    /// and not again when the predecessor is removed: by then it may have connections of
    /// its own, made under its own rules. When more than one claimant isn't stopping,
    /// nobody owns the address, and it changes hands again when one owner is left.
    pub fn update(&mut self, state: &RuntimeState) -> HashSet<IpAddr> {
        claim(state, &mut self.claims);
        let mut reassigned = HashSet::new();
        let claims = &self.claims;
        let unsaved = &mut self.unsaved;
        self.by_address.retain(|address, owned| {
            let kept = claims.contains_key(address);
            if claims.get(address).map(|claim| &claim.owner) != Some(&owned.owner) {
                reassigned.insert(*address);
                *unsaved |= !kept;
            }
            kept
        });
        for (address, claim) in claims {
            match self.by_address.entry(*address) {
                Entry::Occupied(owned) if owned.get().owner == claim.owner => {}
                Entry::Occupied(mut owned) => {
                    *owned.get_mut() = Owned::new(*address, claim.owner.clone());
                    *unsaved = true;
                }
                Entry::Vacant(vacant) => {
                    vacant.insert(Owned::new(*address, claim.owner.clone()));
                    *unsaved = true;
                }
            }
        }
        reassigned
    }

    /// The file, and its lines put in `lines` (in no order), if the owners changed since
    /// they were last saved. They count as saved from now on: [`Self::save_failed`] says
    /// otherwise.
    #[must_use]
    pub fn take_unsaved(&mut self, lines: &mut Vec<Arc<str>>) -> Option<Arc<Path>> {
        let file = self.file.as_ref().filter(|_| self.unsaved)?;
        lines.clear();
        lines.extend(
            self.by_address
                .values()
                .map(|owned| Arc::clone(&owned.line)),
        );
        self.unsaved = false;
        Some(Arc::clone(file))
    }

    /// Writing what `take_unsaved` gave failed: save the owners again at the next update.
    pub const fn save_failed(&mut self) {
        self.unsaved = true;
    }
}

/// Write `lines` to `file`, sorted, each followed by a newline: to a file next to it, then
/// renamed over it. `contents` is room for them.
fn write(file: &Path, lines: &mut [Arc<str>], contents: &mut String) -> io::Result<()> {
    join(lines, contents);
    let temporary = file.with_extension("tmp");
    if let Some(directory) = file.parent() {
        fs::create_dir_all(directory)?;
    }
    fs::write(&temporary, contents.as_bytes())?;
    fs::rename(&temporary, file)
}

/// The lines of the owners file, in no order.
type Lines = Vec<Arc<str>>;

/// Writes the owners file on a thread of its own: an update starts writing it as soon as it
/// knows the owners, renders its rules meanwhile, and waits for the file before the rules
/// go to the kernel. Should Portcullis stop right after, the next start knows who the
/// addresses belong to under those rules.
///
/// The update hands over the line of each address, kept from update to update; the thread
/// puts them in order and writes them, and hands the list back for the next update.
pub struct OwnersWriter {
    files: Option<Sender<(Arc<Path>, Lines)>>,
    written: Receiver<(io::Result<()>, Lines)>,
    thread: Option<JoinHandle<()>>,
    /// The list of lines, when not with the thread.
    lines: RefCell<Lines>,
    /// A file is being written, and not waited for yet.
    writing: Cell<bool>,
    /// The last write failed.
    failed: Cell<bool>,
}

impl OwnersWriter {
    #[must_use]
    pub fn spawn() -> Self {
        let (files, received) = unbounded::<(Arc<Path>, Lines)>();
        let (done, written) = unbounded();
        let thread = std::thread::spawn(move || {
            let mut contents = String::new();
            while let Ok((file, mut lines)) = received.recv() {
                let result = write(&file, &mut lines, &mut contents);
                lines.clear();
                if done.send((result, lines)).is_err() {
                    return;
                }
            }
        });
        Self {
            files: Some(files),
            written,
            thread: Some(thread),
            lines: RefCell::default(),
            writing: Cell::new(false),
            failed: Cell::new(false),
        }
    }

    /// Start writing the owners, if they changed since they were last saved.
    pub fn start(&self, owners: &mut Owners) {
        self.wait();
        let mut lines = self.lines.take();
        let Some(file) = owners.take_unsaved(&mut lines) else {
            self.lines.replace(lines);
            return;
        };
        if self
            .files
            .as_ref()
            .is_some_and(|files| files.send((file, lines)).is_ok())
        {
            self.writing.set(true);
        } else {
            self.failed.set(true);
        }
    }

    /// Wait until the file being written is.
    pub fn wait(&self) {
        if self.writing.replace(false) {
            match self.written.recv() {
                Ok((result, lines)) => {
                    self.lines.replace(lines);
                    if let Err(error) = result {
                        warn!(%error, "can't save who container addresses belong to; a container that gets a removed container's address while Portcullis isn't running may keep using its connections");
                        self.failed.set(true);
                    }
                }
                Err(_) => self.failed.set(true),
            }
        }
    }

    /// Whether a write failed since the last time this said so.
    pub fn take_failed(&self) -> bool {
        self.wait();
        self.failed.replace(false)
    }
}

impl Drop for OwnersWriter {
    fn drop(&mut self) {
        self.wait();
        self.files = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Who claims each address of `state`, into `claims`.
fn claim(state: &RuntimeState, claims: &mut HashMap<IpAddr, Claim, FastHash>) {
    claims.clear();
    for container in state.containers().values() {
        let stopping = state.is_stopping(&container.id);
        for attachment in &container.attachments {
            match claims.entry(attachment.ip_address) {
                Entry::Occupied(mut claim) => {
                    let claim = claim.get_mut();
                    if claim.owner.as_ref().is_some_and(|(id, mac)| {
                        *id == container.id && *mac == attachment.mac_address
                    }) {
                        continue;
                    }
                    match (claim.stopping, stopping) {
                        // One that isn't stopping gets the rules over stopping ones.
                        (true, false) => {
                            claim.owner = Some((container.id.clone(), attachment.mac_address));
                            claim.stopping = false;
                        }
                        (false, true) => {}
                        // Two of a kind: which one the rules are for isn't known.
                        _ => claim.owner = None,
                    }
                }
                Entry::Vacant(vacant) => {
                    vacant.insert(Claim {
                        owner: Some((container.id.clone(), attachment.mac_address)),
                        stopping,
                    });
                }
            }
        }
    }
}

/// The line of `address`: the address, then the container's ID and MAC (`-` without one),
/// or `-` alone when contested.
fn line(address: IpAddr, owner: Option<&Owner>) -> String {
    let mut line = String::new();
    let _ = match owner {
        Some((container, Some(mac))) => write!(line, "{address} {container} {mac}"),
        Some((container, None)) => write!(line, "{address} {container} -"),
        None => write!(line, "{address} -"),
    };
    line
}

/// `lines` sorted, each followed by a newline, into `contents`.
fn join(lines: &mut [Arc<str>], contents: &mut String) {
    lines.sort_unstable();
    contents.clear();
    for line in lines.iter() {
        contents.push_str(line);
        contents.push('\n');
    }
}

/// What `join` made of lines; lines that don't parse are left out.
fn parse(saved: &str) -> HashMap<IpAddr, Option<Owner>> {
    saved
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?.parse().ok()?;
            let owner = match (fields.next()?, fields.next()) {
                ("-", None) => None,
                (container, Some("-")) => Some((container.to_string().into(), None)),
                (container, Some(mac)) => {
                    Some((container.to_string().into(), Some(mac.parse().ok()?)))
                }
                (_, None) => return None,
            };
            Some((address, owner))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Container, ContainerPolicy, NetworkAttachment, RuntimeState, RuntimeStateAction,
    };

    fn container(id: &str, address: &str, mac: &str) -> RuntimeStateAction {
        RuntimeStateAction::CreateContainer {
            container: Box::new(Container {
                id: id.to_string().into(),
                name: id.to_string().into(),
                attachments: vec![NetworkAttachment {
                    network_id: "n0".into(),
                    ip_address: address.parse().expect("address"),
                    mac_address: Some(mac.parse().expect("mac")),
                    aliases: Vec::new(),
                }],
                runtime_dns_servers: HashSet::new(),
                policy: ContainerPolicy::default(),
                sandbox: None,
            }),
        }
    }

    fn remove(id: &str) -> RuntimeStateAction {
        RuntimeStateAction::RemoveContainer {
            container_id: id.to_string().into(),
        }
    }

    fn addresses(list: &[&str]) -> HashSet<IpAddr> {
        list.iter()
            .map(|address| address.parse().expect("address"))
            .collect()
    }

    #[test]
    fn tells_addresses_that_change_hands() {
        let mut owners = Owners::default();
        let mut state = RuntimeState::default();
        state.apply_action(container("a", "172.18.0.2", "02:42:ac:12:00:02"));
        state.apply_action(container("b", "172.18.0.3", "02:42:ac:12:00:03"));
        assert_eq!(owners.update(&state), addresses(&[]));
        assert_eq!(owners.update(&state), addresses(&[]));

        state.apply_action(remove("a"));
        state.apply_action(container("c", "172.18.0.2", "02:42:ac:12:00:04"));
        assert_eq!(owners.update(&state), addresses(&["172.18.0.2"]));
        state.apply_action(remove("b"));
        assert_eq!(owners.update(&state), addresses(&["172.18.0.3"]));
    }

    fn stopping(state: &mut RuntimeState, ids: &[&str]) {
        state.set_stopping(ids.iter().map(|id| id.to_string().into()).collect());
    }

    #[test]
    fn a_recreated_container_takes_the_address_over_once() {
        let mut owners = Owners::default();
        let mut state = RuntimeState::default();
        state.apply_action(container("a", "172.18.0.2", "02:42:ac:12:00:02"));
        owners.update(&state);
        // a stops; it still owns its address.
        stopping(&mut state, &["a"]);
        assert_eq!(owners.update(&state), addresses(&[]));
        // c, recreated in its place, is found with a's address before Docker reported a
        // gone: the rules are c's from now on, and a's connections go.
        state.apply_action(container("c", "172.18.0.2", "02:42:ac:12:00:04"));
        assert_eq!(owners.update(&state), addresses(&["172.18.0.2"]));
        assert_eq!(owners.update(&state), addresses(&[]));
        // a is removed: the connections c made meanwhile stay.
        state.apply_action(remove("a"));
        stopping(&mut state, &[]);
        assert_eq!(owners.update(&state), addresses(&[]));
    }

    #[test]
    fn a_recreated_container_found_first_takes_the_address_over_once() {
        // The state yields containers in any order: the new one may come first.
        for (old, new) in [("a-old", "z-new"), ("z-old", "a-new")] {
            let mut owners = Owners::default();
            let mut state = RuntimeState::default();
            state.apply_action(container(old, "172.18.0.2", "02:42:ac:12:00:02"));
            owners.update(&state);
            stopping(&mut state, &[old]);
            state.apply_action(container(new, "172.18.0.2", "02:42:ac:12:00:04"));
            assert_eq!(owners.update(&state), addresses(&["172.18.0.2"]));
            state.apply_action(remove(old));
            stopping(&mut state, &[]);
            assert_eq!(owners.update(&state), addresses(&[]));
        }
    }

    #[test]
    fn an_address_two_running_containers_claim_changes_hands_when_claimed_and_when_settled() {
        let mut owners = Owners::default();
        let mut state = RuntimeState::default();
        state.apply_action(container("a", "172.18.0.2", "02:42:ac:12:00:02"));
        owners.update(&state);
        // c found with a's address while a's namespace is still there: which of them
        // the rules are for isn't known.
        state.apply_action(container("c", "172.18.0.2", "02:42:ac:12:00:04"));
        assert_eq!(owners.update(&state), addresses(&["172.18.0.2"]));
        // Still contested: nothing new.
        assert_eq!(owners.update(&state), addresses(&[]));
        // a stops: c's from now on, and what was made meanwhile may have been under a's
        // rules.
        stopping(&mut state, &["a"]);
        assert_eq!(owners.update(&state), addresses(&["172.18.0.2"]));
        state.apply_action(remove("a"));
        stopping(&mut state, &[]);
        assert_eq!(owners.update(&state), addresses(&[]));
    }

    #[test]
    fn an_address_of_a_removed_container_given_to_another_changes_hands() {
        let mut owners = Owners::default();
        let mut state = RuntimeState::default();
        state.apply_action(container("a", "172.18.0.2", "02:42:ac:12:00:02"));
        owners.update(&state);
        stopping(&mut state, &["a"]);
        owners.update(&state);
        state.apply_action(remove("a"));
        stopping(&mut state, &[]);
        assert_eq!(owners.update(&state), addresses(&["172.18.0.2"]));
        state.apply_action(container("c", "172.18.0.2", "02:42:ac:12:00:04"));
        assert_eq!(owners.update(&state), addresses(&[]));
    }

    #[test]
    fn remembers_owners_across_restarts() {
        let directory =
            std::env::temp_dir().join(format!("portcullis-owners-{}", std::process::id()));
        let file = directory.join("owners");
        let _ = fs::remove_file(&file);
        let mut state = RuntimeState::default();
        state.apply_action(container("a", "172.18.0.2", "02:42:ac:12:00:02"));
        state.apply_action(container("b", "172.18.0.3", "02:42:ac:12:00:03"));
        let mut owners = Owners::load(file.as_path()).expect("load");
        assert_eq!(owners.update(&state), addresses(&[]));
        let writer = OwnersWriter::spawn();
        writer.start(&mut owners);
        // Written once waited for.
        writer.wait();
        assert!(file.exists());
        assert!(!writer.take_failed());
        // Saved: nothing to write until they change.
        assert!(owners.take_unsaved(&mut Vec::new()).is_none());

        // While Portcullis isn't running, a is removed and c gets its address.
        state.apply_action(remove("a"));
        state.apply_action(container("c", "172.18.0.2", "02:42:ac:12:00:04"));
        let mut restarted = Owners::load(file.as_path()).expect("load");
        assert_eq!(restarted.update(&state), addresses(&["172.18.0.2"]));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn saves_owners_again_after_a_write_failed() {
        let blocker =
            std::env::temp_dir().join(format!("portcullis-owners-blocker-{}", std::process::id()));
        let _ = fs::remove_file(&blocker);
        let mut owners = Owners::load(blocker.join("owners").as_path()).expect("load");
        // Its directory is a file now: writing fails.
        fs::write(&blocker, "").expect("file");
        let mut state = RuntimeState::default();
        state.apply_action(container("a", "172.18.0.2", "02:42:ac:12:00:02"));
        owners.update(&state);
        let writer = OwnersWriter::spawn();
        writer.start(&mut owners);
        assert!(writer.take_failed());
        assert!(!writer.take_failed());
        owners.save_failed();
        assert!(owners.take_unsaved(&mut Vec::new()).is_some());
        let _ = fs::remove_file(&blocker);
    }

    #[test]
    fn reads_what_it_wrote() {
        let mut saved = HashMap::new();
        saved.insert(
            "172.18.0.2".parse().expect("address"),
            Some((
                "a".to_string().into(),
                Some("02:42:ac:12:00:02".parse().expect("mac")),
            )),
        );
        saved.insert(
            "172.18.0.3".parse().expect("address"),
            Some(("b".to_string().into(), None)),
        );
        saved.insert("172.18.0.4".parse().expect("address"), None);
        let mut lines: Vec<Arc<str>> = saved
            .iter()
            .map(|(address, owner)| line(*address, owner.as_ref()).into())
            .collect();
        let mut contents = String::new();
        join(&mut lines, &mut contents);
        assert_eq!(parse(&contents), saved);
        assert_eq!(
            parse("garbage\n172.18.0.5\n172.18.0.6 a zz\n"),
            HashMap::new()
        );
    }
}
