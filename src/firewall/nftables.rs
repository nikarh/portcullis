use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tracing::{debug, info, trace, warn};

use super::FirewallError;
use super::elements::{TimeoutSet, encode_timeouts};
use super::netlink::{self, Encoder, NftSocket};
use super::plan::{
    DNS_PORT, Destination, HostSet, HostSetId, ICC_BROADCAST_V4, ManagedBridge, PRIVATE_V4,
    PRIVATE_V6, Plan, Rule, SET_PREFIX_V4, SET_PREFIX_V6, Source,
};
use super::ruleset::{
    Batch, Chain, Command, CtState, Element, Expr, Key, KeyType, Object, Part, SetDecl, SetFlags,
    Stateful, TABLE_NAME, Table, Value, Verdict,
};
use crate::dns::HostResolver;
use crate::fast_hash::FastHash;
use crate::model::{
    ConnectionLimit, ContainerName, MacAddress, PortState, Protocol, RuntimeState, Service,
};

pub trait NftRunner {
    /// Put the commands of `batch` in place, as a single atomic transaction.
    fn run(&self, batch: &Batch) -> Result<(), FirewallError>;
    /// Put a batch saved as encoded (see [`NftablesFirewall::save`]) in place, as a single
    /// atomic transaction.
    fn run_encoded(&self, batch: &mut [u8]) -> Result<(), FirewallError>;
    /// The chains and sets of the managed tables, or `None` unless both exist.
    fn installed(&self) -> Result<Option<Found>, FirewallError>;
    /// Set how much longer each address stays in the hostname sets of the inet table that
    /// hold its family, in one transaction (see [`render_timeouts`]).
    fn set_timeouts(
        &self,
        sets: &[TimeoutSet<'_>],
        addresses: &[(IpAddr, Duration)],
    ) -> Result<(), FirewallError>;
}

/// The chains (and whether each is a base chain) and sets of the managed tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub chains: Vec<(Object, bool)>,
    pub sets: Vec<Object>,
}

/// What happens to traffic a policy doesn't allow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DenyAction {
    /// Answer with an ICMP "administratively prohibited" error, so clients fail at once.
    #[default]
    Reject,
    /// Discard silently; clients wait for their own timeout.
    Drop,
}

impl DenyAction {
    const fn expr(self) -> Expr {
        match self {
            Self::Reject => Expr::Reject { tcp_reset: false },
            Self::Drop => Expr::Verdict(Verdict::Drop),
        }
    }
}

/// How rules decide and report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub deny: DenyAction,
    /// NFLOG group decisions are logged to.
    pub log_group: u16,
    /// Which allowed new connections are logged; denied ones always are.
    pub log_allowed: LogAllowed,
    /// NFQUEUE number DNS answers to managed containers are held in for inspection.
    pub dns_queue: Option<u16>,
    /// NFQUEUE number packets from not yet known sources on enforced networks are held in
    /// until the next rule update, instead of being denied. See `source_hold`.
    pub source_queue: Option<u16>,
    /// The same for networks in monitor mode. This queue fails open: while nothing reads
    /// it, packets pass.
    pub monitor_source_queue: Option<u16>,
    /// Open connections a container may have at a time, unless its labels say otherwise.
    pub connection_limit: Option<u32>,
    /// NFQUEUE number DNS queries of containers with `portcullis.domains` labels are held
    /// in until Portcullis has checked the name. See `dns_filter`.
    pub dns_query_queue: Option<u16>,
    /// Checks of the names connections through `host:` rules ask for (see `name_check`).
    /// Without them, `host:` rules allow by address alone.
    pub name_checks: Option<NameChecks>,
}

/// The queues of connections whose names are checked, and the bits of connection marks
/// that say how far each got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameChecks {
    /// For enforced networks: drops what nothing reads.
    pub enforce: u16,
    /// For networks in monitor mode: lets through what nothing reads.
    pub monitor: u16,
    pub marks: CtMarkBits,
}

/// The bits of connection marks name checks use, the lowest four of a mask:
/// - `check`: every packet of the connection, both ways, goes to Portcullis;
/// - `watch`: the client's packets with data go to Portcullis (plain HTTP);
/// - `denied`: the connection was denied; its packets are dropped;
/// - `monitor`: the connection is a monitored container's, whose queue lets packets
///   through when nothing reads it.
///
/// Other bits of the mark are left alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtMarkBits {
    pub monitor: u32,
    pub check: u32,
    pub watch: u32,
    pub denied: u32,
}

/// The connection mark bits used by default.
pub const DEFAULT_CT_MARK_MASK: u32 = 0x00f0_0000;

impl CtMarkBits {
    /// The bits of `mask`: contiguous, at least four, and none of the packet marks'.
    pub fn from_mask(mask: u32) -> Result<Self, &'static str> {
        if mask.count_ones() < 4 {
            return Err("needs at least 4 bits");
        }
        let shifted = mask >> mask.trailing_zeros();
        if shifted & (shifted + 1) != 0 {
            return Err("the bits must be contiguous");
        }
        if mask & PACKET_MARK_BITS != 0 {
            return Err("overlaps the packet marks Portcullis uses (0x70630007)");
        }
        let lowest = mask.isolate_lowest_one();
        Ok(Self {
            monitor: lowest,
            check: lowest << 1,
            watch: lowest << 2,
            denied: lowest << 3,
        })
    }

    /// All four bits.
    pub const fn all(self) -> u32 {
        self.monitor | self.check | self.watch | self.denied
    }
}

impl Default for CtMarkBits {
    fn default() -> Self {
        Self {
            monitor: 0x0010_0000,
            check: 0x0020_0000,
            watch: 0x0040_0000,
            denied: 0x0080_0000,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            deny: DenyAction::Reject,
            log_group: 1,
            log_allowed: LogAllowed::Monitor,
            dns_queue: None,
            source_queue: None,
            monitor_source_queue: None,
            connection_limit: Some(DEFAULT_CONNECTION_LIMIT),
            dns_query_queue: None,
            name_checks: None,
        }
    }
}

/// Open connections a container may have at a time by default: far more than most services
/// need, and a fraction of the host's connection tracking table, which every container
/// shares.
pub const DEFAULT_CONNECTION_LIMIT: u32 = 16_384;

/// Packet marks of DNS queries Portcullis checked: the name is allowed, or it isn't.
pub const DNS_ALLOWED_MARK: u32 = 0x7063_0003;
pub const DNS_DENIED_MARK: u32 = 0x7063_0002;

/// Packet mark of held packets whose source stayed unknown: they are denied when they come
/// back.
pub const HOLD_EXPIRED_MARK: u32 = 0x7063_0001;
/// Frames per second from managed containers' ports, with addresses or MACs their rules
/// don't take for theirs, that are held for Portcullis to look at (see
/// `render_unknown_sources`); those beyond it are denied at once. A container's own frames
/// judged while an update is being committed are a few at a time.
const HELD_FROM_MANAGED_PORTS_RATE: u32 = 100;

/// Packet mark of held packets Portcullis has judged: those from a managed container's
/// port that the rules still don't take for its own when they come back are denied as from
/// an unknown source.
pub const HOLD_CHECKED_MARK: u32 = 0x7063_0007;

/// Packet marks of the verdicts on connections whose names are checked: the connection is
/// allowed; it is allowed but its client's data stays watched (plain HTTP, whose every
/// request names a server); it isn't allowed.
pub const NAME_ALLOWED_MARK: u32 = 0x7063_0004;
pub const NAME_WATCH_MARK: u32 = 0x7063_0005;
pub const NAME_DENIED_MARK: u32 = 0x7063_0006;
/// The bits of the packet marks Portcullis sets, which connection mark bits must stay
/// clear of: a host that copies connection marks into packet marks could make one.
const PACKET_MARK_BITS: u32 = 0x7063_0007;

/// Which allowed connections are reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogAllowed {
    Always,
    /// Only on networks in monitor mode, to show everything a policy will need.
    #[default]
    Monitor,
    Never,
}

impl LogAllowed {
    /// Whether allowed traffic of a source in (or not in) monitor mode is reported.
    #[must_use]
    pub const fn logs(self, monitor: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Monitor => monitor,
            Self::Never => false,
        }
    }
}

/// Log prefix of a decision: `pc:<a|d|w>:<reason>`, see `connection_log`.
pub const LOG_PREFIX: &str = "pc";

/// Bytes of each logged packet copied to userspace: enough for IP and TCP/UDP headers.
const LOG_SNAPLEN: u16 = 128;
/// Bytes copied of denied DNS queries, so their name can be reported.
const LOG_SNAPLEN_DNS: u16 = 512;

pub struct NftablesFirewall<R = NetlinkRunner> {
    runner: R,
    options: Options,
    /// What the last successful update installed; `None` before the first one and after a
    /// cleanup, when the tables may hold leftovers of another run.
    installed: Mutex<Option<Installed>>,
    /// Where the rules of every update are saved, to be restored at the next start.
    saved: Option<PathBuf>,
}

/// Chains and sets an update created besides the fixed base chains and log sets. The next
/// update deletes the ones it doesn't need anymore.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Installed {
    chains: BTreeSet<Chain>,
    sets: BTreeSet<SetId>,
    /// Chains and sets found in place at the start, by name, until an update accounts for
    /// them: it deletes those it doesn't need.
    leftovers: Leftovers,
    /// The slot of each managed address, which numbers its chains.
    slots: Slots,
    /// What the chains and sets hold, as far as an update needs to know to only write what
    /// changed. Taken out by the next update: after a failed one, everything is written
    /// again.
    written: Written,
    /// Found in place at the start, rather than installed by this run.
    found: bool,
    /// Left in place by a previous run that stopped, rather than put back from the saved
    /// rules: the addresses in its hostname sets are as current as that run left them.
    kept: bool,
    /// Hostname sets whose addresses to renew once the update is in place.
    renewals: Vec<Renewal>,
    /// The plan of the last update, once it is in place. Taken out by the next update.
    applied: Option<Arc<Plan>>,
    /// The plan of the last update put in place, to tell which addresses changed hands.
    last: Option<Arc<Plan>>,
}

/// A set an update creates besides those every update does, by what it is: comparing
/// them takes no names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SetId {
    /// Counts each port's connections (or new connections, `rate`) under a limit of
    /// `value`, monitored or not: its name only tells those.
    Limit { rate: bool, value: u32 },
    /// The ports under a limit.
    LimitPorts(Limit),
    /// A hostname set, of IPv6 addresses or not.
    Host(HostSetId, bool),
}

impl SetId {
    fn object(self) -> Object {
        let decl = match self {
            Self::Limit { rate, value } => Limit {
                rate,
                value,
                monitor: false,
            }
            .set(),
            Self::LimitPorts(limit) => limit.ports(),
            Self::Host(id, ipv6) => {
                return Object {
                    table: Table::Inet,
                    name: id.name(host_set_prefix(ipv6)).to_string(),
                };
            }
        };
        Object {
            table: decl.table,
            name: decl.name.into_owned(),
        }
    }
}

/// The prefix of the names of hostname sets of IPv6 addresses, or IPv4 ones.
const fn host_set_prefix(ipv6: bool) -> &'static str {
    if ipv6 { SET_PREFIX_V6 } else { SET_PREFIX_V4 }
}

/// Chains and sets found in place at the start (not the base chains, nor the sets every
/// update creates), by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Leftovers {
    chains: BTreeSet<Object>,
    sets: BTreeSet<Object>,
}

impl Installed {
    /// Whether the set `id` was there: created by an update, or found in place.
    fn has_set(&self, id: SetId) -> bool {
        self.sets.contains(&id)
            || (!self.leftovers.sets.is_empty() && self.leftovers.sets.contains(&id.object()))
    }
}

/// What [`NftablesFirewall::apply_with`] did.
#[derive(Debug)]
pub struct Update {
    pub plan: Arc<Plan>,
    /// Whether the plan changed: not when the rules were those of the plan already.
    pub changed: bool,
    /// Whether the rules in the kernel changed. A plan can change without its rules: what
    /// it reports (hostnames that don't resolve) is not in them.
    pub written: bool,
}

/// The addresses Portcullis knows for a hostname set it kept from a previous run, to renew
/// in it: the update only adds those the set doesn't hold.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Renewal {
    set: String,
    ipv6: bool,
    addresses: Vec<(IpAddr, Duration)>,
}

impl Installed {
    /// What an update needs to know of `found`: the chains and sets it may delete, all
    /// but the base chains and the sets every update creates anyway.
    fn of(found: Found) -> Self {
        let fixed = |set: &Object| {
            NamedSet::ALL
                .iter()
                .any(|named| named.table() == set.table && named.name() == set.name)
                || [
                    QUARANTINED_SET,
                    LOGGED_SET_V4,
                    LOGGED_SET_V6,
                    LOGGED_SET_FRAMES,
                    LOGGED_SET_ARP,
                ]
                .contains(&set.name.as_str())
        };
        Self {
            leftovers: Leftovers {
                chains: found
                    .chains
                    .into_iter()
                    .filter_map(|(chain, base)| (!base).then_some(chain))
                    .collect(),
                sets: found.sets.into_iter().filter(|set| !fixed(set)).collect(),
            },
            found: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Written {
    /// What each source's chain was written from. A chain written from the same isn't
    /// written again.
    rules: SourceChains,
    /// The rules of the chains written from the plan as a whole: base chains, limits and
    /// ARP checks. A chain with the same rules isn't written again.
    fixed: HashMap<Chain, Vec<Vec<Expr>>>,
    /// The tables, chains and sets declared, which needn't be again.
    declared: HashSet<Declaration>,
    /// The elements of each set besides those of hostnames and reports, so that only
    /// elements that changed are added and deleted. `None` when the sets may hold others:
    /// found in place at the start, or after an update failed.
    elements: Option<SetElements>,
    /// What the rules of `fixed` were rendered from.
    fixed_view: Option<FixedView>,
    /// The addresses each hostname set was filled with, by set.
    host_addresses: HashMap<SetId, Vec<IpAddr>>,
}

/// What [`NftablesFirewall::restore`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restored {
    /// Rules a previous run left in place, kept.
    Kept,
    /// The rules a previous run saved, put in place.
    Saved,
    /// No rules of a previous run.
    Nothing,
}

impl<R> NftablesFirewall<R>
where
    R: NftRunner,
{
    pub const fn new(runner: R, options: Options) -> Self {
        Self {
            runner,
            options,
            installed: Mutex::new(None),
            saved: None,
        }
    }

    /// Save the rules of every update to `path`, as a script that installs them from
    /// scratch, so the next start can put them in place before anything else (see
    /// [`Self::restore`]).
    #[must_use]
    pub fn saving_to(mut self, path: PathBuf) -> Self {
        self.saved = Some(path);
        self
    }

    /// Get the rules of a previous run in place. Rules a previous run left in place (it
    /// stopped, keeping them) are kept, and the first update changes what it needs of them,
    /// as any other update would: deleting and creating the tables again would misjudge
    /// packets that pass meanwhile, denying established connections. Otherwise the rules a
    /// previous run saved are put in place, if any (after a reboot).
    pub fn restore(&self) -> Result<Restored, FirewallError> {
        if let Some(found) = self.find_installed()? {
            *self
                .installed
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Installed {
                kept: true,
                ..found
            });
            return Ok(Restored::Kept);
        }
        let Some(path) = &self.saved else {
            return Ok(Restored::Nothing);
        };
        let mut saved = match fs::read(path) {
            Ok(saved) => saved,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Restored::Nothing),
            Err(error) => return Err(FirewallError::Saved(error)),
        };
        let current = saved.starts_with(SAVED_HEADER);
        let Some(batch) = saved.get_mut(SAVED_HEADER.len()..).filter(|_| current) else {
            warn!(
                path = %path.display(),
                "the saved rules aren't in a format this version reads; the first update \
                 puts the rules in place"
            );
            return Ok(Restored::Nothing);
        };
        self.runner.run_encoded(batch)?;
        // What the batch installed is known by name only from the kernel.
        *self
            .installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = self.find_installed()?;
        Ok(Restored::Saved)
    }

    /// The chains and sets of both tables, when both exist.
    fn find_installed(&self) -> Result<Option<Installed>, FirewallError> {
        Ok(self.runner.installed()?.map(Installed::of))
    }

    /// Forget the saved rules, so the next start doesn't restore them.
    pub fn forget_saved(&self) -> Result<(), FirewallError> {
        match self.saved.as_deref().map(fs::remove_file) {
            Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => {
                Err(FirewallError::Saved(error))
            }
            _ => Ok(()),
        }
    }

    /// Save the rules of `plan`, just applied, for `restore` at the next start, as the
    /// netlink batch that installs them from scratch. Written to a temporary file first and
    /// renamed, so a crash never leaves half a batch. Not part of `apply`: writing them can
    /// take a while, and what the new rules report should be attributed
    /// (`Directory::update`) as soon as they are in place. `saved` is what the last save
    /// wrote of the sources' chains, written again as it was for those that didn't change.
    pub fn save(&self, plan: &Plan, saved: &mut SavedChains) -> Result<(), FirewallError> {
        let Some(path) = &self.saved else {
            return Ok(());
        };
        let temporary = path.with_extension("tmp");
        let mut write = || -> io::Result<()> {
            if let Some(directory) = path.parent() {
                fs::create_dir_all(directory)?;
            }
            let file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temporary)?;
            let file = write_saved(plan, self.options, saved, io::BufWriter::new(file))?
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            fs::rename(&temporary, path)
        };
        write().map_err(FirewallError::Saved)
    }

    /// Apply rules for `state`. Returns the plan that was applied.
    #[cfg(test)]
    pub fn apply<Hosts>(
        &self,
        state: &RuntimeState,
        hosts: &mut Hosts,
        host_resolvers: &[IpAddr],
        monitor_all: bool,
    ) -> Result<Plan, FirewallError>
    where
        Hosts: HostResolver,
    {
        self.apply_with(state, hosts, host_resolvers, monitor_all, |_| {}, |_| {})
            .map(|update| Arc::unwrap_or_clone(update.plan))
    }

    /// `apply`, calling `before` with the plan just before its rules are put in place, and
    /// `in_place` with it as soon as the kernel took them, before anything else.
    ///
    /// When the rules in place are those of the plan already (the last update put them in
    /// place, see [`Plan::same_rules`]), nothing is put in place and neither is called:
    /// changes of the state that don't change the rules, such as Docker's report of a
    /// container found before it, cost no update.
    pub fn apply_with<Hosts>(
        &self,
        state: &RuntimeState,
        hosts: &mut Hosts,
        host_resolvers: &[IpAddr],
        monitor_all: bool,
        before: impl FnOnce(&Arc<Plan>),
        in_place: impl FnOnce(&Arc<Plan>),
    ) -> Result<Update, FirewallError>
    where
        Hosts: HostResolver,
    {
        let started = Instant::now();
        let plan = Arc::new(Plan::build(state, hosts, host_resolvers, monitor_all));
        let planned = started.elapsed();
        let mut installed = self
            .installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(current) = installed.as_mut() {
            // Taken out: should this update fail, the next one isn't skipped.
            if current
                .applied
                .take()
                .is_some_and(|applied| applied.same_rules(&plan))
            {
                current.applied = Some(Arc::clone(&plan));
                debug!(
                    container_count = state.containers().len(),
                    "the rules in place are the same; nothing to change"
                );
                return Ok(Update {
                    plan,
                    changed: false,
                    written: false,
                });
            }
        }
        info!(
            source_count = plan.sources.len(),
            rule_count = plan.rule_count(),
            host_set_count = plan.host_sets.len(),
            container_count = state.containers().len(),
            "applying nftables changes"
        );

        let mut batch = Batch::default();
        // Takes the rules of the installed chains out of `installed`: should the update fail,
        // the next one writes every chain again.
        let now_installed =
            render_apply_script(&plan, self.options, installed.as_mut(), &mut batch);
        let rendered = started.elapsed();
        before(&plan);
        let written = !batch.commands.is_empty();
        let run = if written {
            self.runner.run(&batch)
        } else {
            Ok(())
        };
        let mut now_installed = match run {
            Ok(()) => now_installed,
            // Tables another version left may not fit these rules (a set of another type):
            // start from empty ones.
            Err(error) if installed.as_ref().is_some_and(|installed| installed.found) => {
                warn!(%error, "can't update the rules found in place; replacing them");
                let mut batch = Batch::default();
                let now_installed = render_apply_script(&plan, self.options, None, &mut batch);
                self.runner.run(&batch)?;
                now_installed
            }
            Err(error) => return Err(error),
        };
        let sent = started.elapsed();
        in_place(&plan);
        for renewal in std::mem::take(&mut now_installed.renewals) {
            let set = TimeoutSet {
                name: &renewal.set,
                ipv6: renewal.ipv6,
            };
            if let Err(error) = self.runner.set_timeouts(&[set], &renewal.addresses) {
                warn!(%error, set = renewal.set, "can't renew the addresses of a hostname set");
            }
        }
        now_installed.applied = Some(Arc::clone(&plan));
        now_installed.last = Some(Arc::clone(&plan));
        *installed = Some(now_installed);
        drop(installed);
        debug!(
            plan = ?planned,
            render = ?rendered,
            sent = ?sent,
            commands = batch.commands.len(),
            total = ?started.elapsed(),
            "nftables update timings"
        );
        Ok(Update {
            plan,
            changed: true,
            written,
        })
    }

    /// The slot of each source, which numbers its chains.
    #[cfg(test)]
    pub fn slots(&self) -> BTreeMap<IpAddr, usize> {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|installed| {
                installed
                    .slots
                    .0
                    .iter()
                    .map(|(address, slot)| (*address, *slot))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Set how much longer each of `addresses` stays allowed in a hostname set of the
    /// current rules, whether it is in the set already or not; zero removes it.
    pub fn update_host_addresses(
        &self,
        set: &HostSet,
        addresses: &[(IpAddr, Duration)],
    ) -> Result<(), FirewallError> {
        let (v4, v6) = (set.id.name(SET_PREFIX_V4), set.id.name(SET_PREFIX_V6));
        let both = [
            TimeoutSet {
                name: &v4,
                ipv6: false,
            },
            TimeoutSet {
                name: &v6,
                ipv6: true,
            },
        ];
        let used = match (set.used_v4, set.used_v6) {
            (true, true) => &both[..],
            (true, false) => &both[..1],
            (false, true) => &both[1..],
            (false, false) => return Ok(()),
        };
        if addresses.is_empty() {
            return Ok(());
        }
        self.runner.set_timeouts(used, addresses)
    }

    pub fn cleanup(&self) -> Result<(), FirewallError> {
        let mut batch = Batch::default();
        render_table_reset(&mut batch);
        self.runner.run(&batch)?;
        *self
            .installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        info!("nftables cleanup completed");
        Ok(())
    }
}

impl NftablesFirewall<NetlinkRunner> {
    pub fn with_netlink(options: Options) -> Result<Self, FirewallError> {
        let runner = NetlinkRunner::new()?;
        Ok(Self::new(runner, options))
    }
}

/// What a saved batch starts with: its format, which a later version may change.
const SAVED_HEADER: &[u8] = b"portcullis nf_tables batch 1
";

/// A saved batch being written.
struct Saving<W> {
    out: W,
    /// One command, encoded.
    buffer: Vec<u8>,
    set_id: u32,
    error: Option<io::Error>,
}

/// The chains of sources the last save wrote, by what they were written from, encoded, and
/// the slots that numbered them. Updates change the chains of few sources, and a save writes
/// all of them: those that are the same are written again as they were, not rendered and
/// encoded again.
#[derive(Default)]
pub struct SavedChains {
    slots: Slots,
    chains: HashMap<Chain, (ChainInputs, Vec<u8>), FastHash>,
    /// The commands of a chain being rendered, kept for the next.
    scratch: Vec<Command>,
}

/// The chains of sources of a save being written, see [`SavedChains`].
struct SavedSources<'a> {
    /// Those the last save wrote, taken out as they are written again.
    previous: HashMap<Chain, (ChainInputs, Vec<u8>), FastHash>,
    saved: &'a mut SavedChains,
    /// Writes encoded commands to the saved batch.
    emit: &'a mut dyn FnMut(&[u8]),
}

impl SavedSources<'_> {
    /// Write `chain` of `source`: as the last save wrote it if it is written from the same
    /// inputs, or else rendered with `render` and encoded.
    fn chain(
        &mut self,
        plan: &Plan,
        source: &Source,
        chain: Chain,
        rules: &[Rule],
        render: impl FnOnce(&mut Batch),
    ) {
        let (inputs, encoded) = match self.previous.remove(&chain) {
            Some((inputs, encoded)) if inputs.are(plan, source, rules) => (inputs, encoded),
            previous => {
                let mut encoded = previous.map(|(_, encoded)| encoded).unwrap_or_default();
                encoded.clear();
                let mut scratch = std::mem::take(&mut self.saved.scratch);
                scratch.clear();
                let mut batch = Batch::of(scratch);
                render(&mut batch);
                // A chain's commands create no sets: their numbering doesn't matter.
                let mut encoder = Encoder::resume(&mut encoded, 0);
                for command in &batch.commands {
                    encoder.command(0, command);
                }
                self.saved.scratch = batch.commands;
                (ChainInputs::of(plan, source, rules), encoded)
            }
        };
        (self.emit)(&encoded);
        self.saved.chains.insert(chain, (inputs, encoded));
    }
}

/// Write the saved form of the rules of `plan` to `out`: the header, then the batch that
/// puts them in place from scratch. Each command is written as it is rendered, so that
/// neither the commands nor the batch are ever all in memory; the chains of sources come
/// from `saved` where they are the same (see [`SavedChains`]).
fn write_saved<W: io::Write + 'static>(
    plan: &Plan,
    options: Options,
    saved: &mut SavedChains,
    out: W,
) -> io::Result<W> {
    let mut saving = Saving {
        out,
        buffer: Vec::with_capacity(1 << 16),
        set_id: 0,
        error: None,
    };
    saving.out.write_all(SAVED_HEADER)?;
    netlink::batch_marker(&mut saving.buffer, false);
    saving.out.write_all(&saving.buffer)?;
    let saving = Rc::new(RefCell::new(saving));
    let sink = Rc::clone(&saving);
    let mut batch = Batch::streaming(Box::new(move |command| {
        let mut saving = sink.borrow_mut();
        let saving = &mut *saving;
        if saving.error.is_some() {
            return;
        }
        saving.buffer.clear();
        let mut encoder = Encoder::resume(&mut saving.buffer, saving.set_id);
        encoder.command(0, &command);
        saving.set_id = encoder.set_id();
        if let Err(error) = saving.out.write_all(&saving.buffer) {
            saving.error = Some(error);
        }
    }));
    let raw = Rc::clone(&saving);
    let mut emit = move |encoded: &[u8]| {
        let mut saving = raw.borrow_mut();
        if saving.error.is_none()
            && let Err(error) = saving.out.write_all(encoded)
        {
            saving.error = Some(error);
        }
    };
    let slots = std::mem::take(&mut saved.slots);
    let previous = std::mem::take(&mut saved.chains);
    let installed = render_update(
        plan,
        options,
        None,
        slots,
        &mut batch,
        Some(SavedSources {
            previous,
            saved: &mut *saved,
            emit: &mut emit,
        }),
    );
    saved.slots = installed.slots;
    drop(batch);
    drop(emit);
    let Saving {
        mut out,
        mut buffer,
        error,
        ..
    } = Rc::try_unwrap(saving)
        .map_err(|_| io::Error::other("the saved batch is still being written"))?
        .into_inner();
    if let Some(error) = error {
        return Err(error);
    }
    buffer.clear();
    netlink::batch_marker(&mut buffer, true);
    out.write_all(&buffer)?;
    Ok(out)
}

/// The commands that put the rules of `plan` in place from scratch.
#[cfg(test)]
pub(super) fn fresh_batch(plan: &Plan, options: Options) -> Batch {
    let mut batch = Batch::default();
    render_apply_script(plan, options, None, &mut batch);
    batch
}

/// [`fresh_batch`], with sources' chains numbered by `slots`, as an update that kept them
/// numbers them.
#[cfg(test)]
pub(super) fn fresh_batch_with_slots(
    plan: &Plan,
    options: Options,
    slots: &BTreeMap<IpAddr, usize>,
) -> Batch {
    let mut batch = Batch::default();
    render_update(
        plan,
        options,
        None,
        Slots(
            slots
                .iter()
                .map(|(address, slot)| (*address, *slot))
                .collect(),
        ),
        &mut batch,
        None,
    );
    batch
}

/// Remove the managed tables, whether or not they exist, so neither cleanup nor apply
/// depend on prior state or on matching error strings.
fn render_table_reset(out: &mut Batch) {
    for table in Table::ALL {
        out.push(Command::ResetTable(table));
    }
}

/// What a rule does with matching traffic, and how it reports it.
#[derive(Debug, Clone, Copy)]
struct Outcome {
    options: Options,
    allow: bool,
    /// Monitor mode: a deny becomes a logged accept.
    monitor: bool,
    /// What to report, if anything; denials are always reported.
    reason: Option<&'static str>,
    snaplen: u16,
    /// What reports are de-duplicated by.
    key: LogKey,
    /// Denied traffic is dropped whatever the deny action: it can't be rejected (frames
    /// that aren't IP), or a rejection would go to an address the sender only claims.
    drop: bool,
}

/// What reports of a decision are de-duplicated by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogKey {
    /// The flow of an IPv4 packet: addresses, protocol and destination port.
    Ipv4,
    /// The same for IPv6.
    Ipv6,
    /// The flow of an IPv4 connection as the container opened it, before DNAT.
    OriginalV4,
    /// The same for IPv6.
    OriginalV6,
    /// A frame that may not even be IP: the bridge port, source MAC and ether type.
    Frame,
    /// ARP: the bridge port, and the MAC and address it announces.
    Arp,
}

impl Outcome {
    const fn allow(options: Options, monitor: bool, reason: Option<&'static str>) -> Self {
        Self {
            options,
            allow: true,
            monitor,
            reason,
            snaplen: LOG_SNAPLEN,
            key: LogKey::Ipv4,
            drop: false,
        }
    }

    const fn deny(options: Options, monitor: bool, reason: &'static str) -> Self {
        Self {
            options,
            allow: false,
            monitor,
            reason: Some(reason),
            snaplen: LOG_SNAPLEN,
            key: LogKey::Ipv4,
            drop: false,
        }
    }

    const fn snaplen(mut self, snaplen: u16) -> Self {
        self.snaplen = snaplen;
        self
    }

    const fn for_address(mut self, address: IpAddr) -> Self {
        self.key = if address.is_ipv6() {
            LogKey::Ipv6
        } else {
            LogKey::Ipv4
        };
        self
    }

    const fn for_frame(mut self) -> Self {
        self.key = LogKey::Frame;
        self.drop = true;
        self
    }

    /// De-duplicate by the connection's destination before DNAT, which the inet table's
    /// rules match.
    const fn original(mut self) -> Self {
        self.key = match self.key {
            LogKey::Ipv4 => LogKey::OriginalV4,
            LogKey::Ipv6 => LogKey::OriginalV6,
            other => other,
        };
        self
    }

    const fn for_arp(mut self) -> Self {
        self.key = LogKey::Arp;
        self.drop = true;
        self
    }

    const fn dropped(mut self) -> Self {
        self.drop = true;
        self
    }

    /// The log prefix, if this outcome is reported.
    fn log_prefix(&self) -> Option<(char, &'static str)> {
        let (verdict, log) = match (self.allow, self.monitor) {
            (true, monitor) => ('a', self.options.log_allowed.logs(monitor)),
            (false, false) => ('d', true),
            (false, true) => ('w', true),
        };
        self.reason.filter(|_| log).map(|reason| (verdict, reason))
    }

    /// The verdict alone.
    const fn verdict(&self) -> Expr {
        if self.allow || self.monitor {
            Expr::Verdict(Verdict::Accept)
        } else if self.drop {
            Expr::Verdict(Verdict::Drop)
        } else {
            self.options.deny.expr()
        }
    }
}

/// The prefix of the log statements of `verdict` for `reason`: made once for each, rather
/// than for every rule of every update. There are a few dozen.
fn log_prefix(verdict: char, reason: &'static str) -> &'static str {
    static PREFIXES: LazyLock<Mutex<HashMap<(char, &'static str), &'static str>>> =
        LazyLock::new(Mutex::default);
    PREFIXES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((verdict, reason))
        .or_insert_with(|| String::leak(format!("{LOG_PREFIX}:{verdict}:{reason}")))
}

/// Recently reported flows: (source, destination, protocol, port), one set per address
/// family and table. A flow is reported once per timeout, however many packets it sends.
const LOGGED_SET_V4: &str = "logged4";
const LOGGED_SET_V6: &str = "logged6";
/// Recently reported frames: (bridge port, source MAC, ether type), in the bridge table.
const LOGGED_SET_FRAMES: &str = "frames";
/// Recently reported ARP: (bridge port, announced MAC, announced address).
const LOGGED_SET_ARP: &str = "announced";
const LOGGED_TIMEOUT: Duration = Duration::from_secs(60);
const LOGGED_SIZE: u32 = 65_536;

/// Create the sets of reported flows; with `flush`, forget the flows reported so far.
fn render_logged_sets(out: &mut Batch, declared: &mut Declarations, table: Table, flush: bool) {
    const FLOW_V4: &[KeyType] = &[
        KeyType::Ipv4,
        KeyType::Ipv4,
        KeyType::InetProto,
        KeyType::InetService,
    ];
    const FLOW_V6: &[KeyType] = &[
        KeyType::Ipv6,
        KeyType::Ipv6,
        KeyType::InetProto,
        KeyType::InetService,
    ];
    const FRAME: &[KeyType] = &[KeyType::Ifname, KeyType::Ether, KeyType::EtherType];
    const ARP: &[KeyType] = &[KeyType::Ifname, KeyType::Ether, KeyType::Ipv4];
    let sets: &[(&'static str, &'static [KeyType])] = match table {
        Table::Inet => &[(LOGGED_SET_V4, FLOW_V4), (LOGGED_SET_V6, FLOW_V6)],
        Table::Bridge => &[
            (LOGGED_SET_V4, FLOW_V4),
            (LOGGED_SET_FRAMES, FRAME),
            (LOGGED_SET_ARP, ARP),
        ],
    };
    for &(name, key) in sets {
        let decl = SetDecl {
            flags: SetFlags {
                dynamic: true,
                timeout: true,
            },
            timeout: Some(LOGGED_TIMEOUT),
            size: Some(LOGGED_SIZE),
            ..SetDecl::set(table, name, key)
        };
        declared.declare(out, Declaration::Set(decl.clone()));
        if flush {
            out.push(Command::FlushSet(decl));
        }
    }
}

/// Render a decision: `head` (matches of a rule of `chain`) followed by the outcome. A
/// reported outcome gets rules before it that log the packet, but only the first of its
/// flow within the de-duplication timeout; the verdict rule applies to every packet.
fn decide(out: &mut Batch, chain: Chain, head: Vec<Expr>, outcome: Outcome) {
    const IPV4: &[Key] = &[Key::IpSaddr, Key::IpDaddr, Key::L4proto, Key::ThDport];
    const IPV6: &[Key] = &[Key::Ip6Saddr, Key::Ip6Daddr, Key::L4proto, Key::ThDport];
    const ORIGINAL_V4: &[Key] = &[
        Key::IpSaddr,
        Key::CtDaddr { ipv6: false },
        Key::L4proto,
        Key::CtProtoDst,
    ];
    const ORIGINAL_V6: &[Key] = &[
        Key::Ip6Saddr,
        Key::CtDaddr { ipv6: true },
        Key::L4proto,
        Key::CtProtoDst,
    ];
    const FRAME: &[Key] = &[Key::Iifname, Key::EtherSaddr, Key::EtherType];
    const ARP: &[Key] = &[Key::Iifname, Key::ArpSaddrEther, Key::ArpSaddrIp];
    if let Some((verdict, reason)) = outcome.log_prefix() {
        let (set, key) = match outcome.key {
            LogKey::Ipv4 => (LOGGED_SET_V4, IPV4),
            LogKey::Ipv6 => (LOGGED_SET_V6, IPV6),
            LogKey::OriginalV4 => (LOGGED_SET_V4, ORIGINAL_V4),
            LogKey::OriginalV6 => (LOGGED_SET_V6, ORIGINAL_V6),
            LogKey::Frame => (LOGGED_SET_FRAMES, FRAME),
            LogKey::Arp => (LOGGED_SET_ARP, ARP),
        };
        let log = Expr::Log {
            prefix: Cow::Borrowed(log_prefix(verdict, reason)),
            group: outcome.options.log_group,
            snaplen: outcome.snaplen,
        };
        let not_logged = Expr::Lookup {
            key,
            set: Cow::Borrowed(set),
            negate: true,
        };
        let mut first = head.clone();
        first.extend([
            not_logged.clone(),
            Expr::AddToSet {
                key,
                set: Cow::Borrowed(set),
                stateful: None,
            },
            log.clone(),
        ]);
        out.rule(chain, first);
        // Adding to a full set fails, and so would the log statement after it: anyone able
        // to fill the set with flows of their own would make every denial after it go
        // unreported. A flow the rule above didn't add is still logged, at a limited rate
        // per rule, so one source can't drown out the others either.
        let mut second = head.clone();
        second.extend([
            not_logged,
            Expr::Limit {
                rate: LOG_FULL_RATE,
                burst: None,
                over: false,
            },
            log,
        ]);
        out.rule(chain, second);
    }
    let mut verdict = head;
    verdict.push(outcome.verdict());
    out.rule(chain, verdict);
}

/// How often (per second) a rule reports flows once its de-duplication set is full.
const LOG_FULL_RATE: u32 = 10;

const ACCEPT: Expr = Expr::Verdict(Verdict::Accept);

/// Render the commands of a rule update.
///
/// Each table has a base chain that dispatches each managed source address through a
/// verdict map to its own chain: the bridge table after checking where a frame came from,
/// the inet table after letting established traffic through. A packet costs one hash
/// lookup plus the rules of its own source, regardless of how many containers are managed.
///
/// The tables, base chains and log sets are created once and kept: an update writes only
/// what changed, in one atomic transaction. It empties and refills the chains whose rules
/// changed (of sources whose rules changed, and base chains only when the networks or
/// options change), deletes and adds the set elements that changed, and deletes the chains
/// and sets of the previous update it doesn't need. Deleting a base chain would unregister
/// its hook, and the kernel drops every packet held in a queue from that hook: DNS answers
/// being inspected, and packets of new containers waiting for their rules. Only the first
/// update, without `previous`, starts from empty tables, removing whatever a previous run
/// left behind. After an update failed, the next one writes everything again.
fn render_apply_script(
    plan: &Plan,
    options: Options,
    previous: Option<&mut Installed>,
    out: &mut Batch,
) -> Installed {
    render_update(plan, options, previous, Slots::default(), out, None)
}

/// [`render_apply_script`], with the slots sources keep from scratch (without `previous`).
/// For a save, `saved` writes the chains of sources.
fn render_update(
    plan: &Plan,
    options: Options,
    previous: Option<&mut Installed>,
    slots: Slots,
    out: &mut Batch,
    saved: Option<SavedSources<'_>>,
) -> Installed {
    let empty = Installed {
        slots,
        ..Installed::default()
    };
    let (previous, mut written) = if let Some(previous) = previous {
        let written = std::mem::take(&mut previous.written);
        (&*previous, written)
    } else {
        render_table_reset(out);
        (&empty, Written::default())
    };
    let slots = Slots::assign(plan, &previous.slots);
    // The slot of each source, in the plan's order.
    let slot_of: Vec<usize> = plan.sources.iter().map(|source| slots.of(source)).collect();
    // Flows are remembered by address: when an address goes to another container, or to
    // none, its flows must be reported again.
    let reassigned = previous.last.as_deref().is_some_and(|last| {
        let now: HashMap<IpAddr, &ContainerName, FastHash> = plan
            .sources
            .iter()
            .map(|source| (source.address, &source.container))
            .collect();
        last.sources
            .iter()
            .any(|source| now.get(&source.address) != Some(&&source.container))
    });
    let mut declared = Declarations {
        previous: std::mem::take(&mut written.declared),
        now: HashSet::new(),
    };
    render_declarations(out, &mut declared, reassigned);
    if options.name_checks.is_some() {
        declared.declare(out, Declaration::Chain(Chain::Output));
    }

    // What the sets hold: what the sources that changed put in or took out, or, when what
    // they hold isn't known, all of it, written after emptying them.
    let mut known = written.elements.take();
    let changes = known
        .as_mut()
        .map(|elements| elements.update(plan, options, &slot_of));
    let elements = known.unwrap_or_else(|| {
        let mut elements = SetElements::default();
        elements.update(plan, options, &slot_of);
        elements
    });
    let view = FixedView::of(plan, &elements);

    let mut installed = render_objects(
        out,
        plan,
        options,
        previous,
        &slot_of,
        &view.limits,
        &mut written.host_addresses,
        &mut declared,
    );

    render_source_chains(
        out,
        plan,
        options,
        &slot_of,
        &mut written.rules,
        &mut installed,
        saved,
    );

    if written.fixed_view.as_ref() == Some(&view) {
        // Rendered from the same: the same rules as written before.
        installed.written.fixed = std::mem::take(&mut written.fixed);
    } else {
        let mut fixed = Batch::default();
        render_fixed_chains(&mut fixed, &view, options);
        installed.written.fixed =
            write_changed_chains(out, &view.bridges, options, fixed, &written.fixed);
    }
    installed.written.fixed_view = Some(view);
    elements.render(out, changes.as_ref());
    installed.written.elements = Some(elements);
    installed.written.declared = declared.now;
    render_removed(out, previous, &installed);
    installed.slots = slots;
    installed
}

/// Delete the chains and sets `previous` had that `installed` doesn't. Nothing references
/// them anymore: their map elements are gone, and the chains whose rules used the sets were
/// written again. The chains of name checks refer to each other: they are all emptied
/// before any is deleted.
fn render_removed(out: &mut Batch, previous: &Installed, installed: &Installed) {
    let removed: Vec<Object> = previous
        .chains
        .difference(&installed.chains)
        .map(|chain| chain.object())
        .chain(left_over(
            &previous.leftovers.chains,
            installed.chains.iter().map(|chain| chain.object()),
        ))
        .collect();
    for chain in [Chain::NameCheck, Chain::NameWatch, Chain::NameQueue] {
        if removed.contains(&chain.object()) {
            out.push(Command::FlushChain(chain));
        }
    }
    for chain in removed {
        out.push(Command::DeleteChain(chain));
    }
    let removed: Vec<Object> = previous
        .sets
        .difference(&installed.sets)
        .map(|set| set.object())
        .chain(left_over(
            &previous.leftovers.sets,
            installed.sets.iter().map(|set| set.object()),
        ))
        .collect();
    for set in removed {
        out.push(Command::DeleteSet(set));
    }
}

/// Of the chains or sets found in place at the start (`leftovers`), those an update doesn't
/// have (`now`, by name, only made when there are any).
fn left_over(
    leftovers: &BTreeSet<Object>,
    now: impl Iterator<Item = Object>,
) -> impl Iterator<Item = Object> {
    let now: BTreeSet<Object> = if leftovers.is_empty() {
        BTreeSet::new()
    } else {
        now.collect()
    };
    leftovers
        .iter()
        .filter(move |object| !now.contains(*object))
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
}

/// The rules of the chains written from the plan as a whole: base chains, limits and ARP
/// checks.
fn render_fixed_chains(out: &mut Batch, view: &FixedView, options: Options) {
    // Routed traffic.
    let base = Chain::Base(Table::Inet);
    render_name_check(out, &view.bridges, options);
    if let Some(queue) = options.dns_queue
        && !view.bridges.is_empty()
    {
        // Hold DNS answers to managed containers until the addresses they contain are
        // allowed. `bypass` lets them through when Portcullis isn't listening.
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            out.rule(
                base,
                vec![
                    Expr::lookup(&[Key::Oifname], NamedSet::InetBridges.name()),
                    Expr::cmp(Key::L4proto, Value::Protocol(protocol, false)),
                    Expr::cmp(Key::ThSport, Value::Range(DNS_PORT, DNS_PORT)),
                    Expr::cmp(Key::CtDirection, Value::Reply),
                    Expr::Queue {
                        num: queue,
                        bypass: true,
                    },
                ],
            );
        }
    }
    // Traffic to the host itself (services on the host, and other containers' published
    // ports through Docker's userland proxy) leaves the container's network as much as
    // routed traffic does, and follows the same rules.
    for base in [base, Chain::Input] {
        render_egress_dispatch(out, view, options, base);
    }

    // Everything entering a managed network's bridge from a container: source checks and
    // traffic between containers on the same network. Established traffic only passes
    // once its source checks out, in the ICC chains: a container could otherwise send with
    // another container's address into that container's connections.
    if !view.bridges.is_empty() {
        render_bridge_dispatch(out, view, options);
        render_link_local(out, &view.bridges, options);
        render_bridged_destinations(out, &view.bridges, options);
    }
}

/// The chains written from the plan as a whole, as an update with `plan` has them.
fn fixed_chains(bridges: &[ManagedBridge], options: Options) -> impl Iterator<Item = Chain> {
    let bridged = !bridges.is_empty();
    let names = options.name_checks.is_some();
    [
        Chain::Base(Table::Inet),
        Chain::Input,
        Chain::Base(Table::Bridge),
        Chain::BridgeInput,
        Chain::BridgeForward,
    ]
    .into_iter()
    .chain(names.then_some(Chain::Output))
    .chain(
        [false, true]
            .into_iter()
            .flat_map(|rate| [false, true].map(|monitor| Chain::Limited { rate, monitor }))
            .chain([false, true].map(|monitor| Chain::ArpCheck { monitor }))
            .chain(
                [Chain::NameCheck, Chain::NameWatch, Chain::NameQueue]
                    .into_iter()
                    .filter(move |_| names),
            )
            .filter(move |_| bridged),
    )
}

/// Write the chains of `fixed` (rules of the chains written from the plan as a whole) whose
/// rules aren't those `previous` wrote: emptied and filled again. Returns the rules of
/// each.
///
/// A base chain is never deleted, see [`render_apply_script`]; nor is it written again
/// when its rules stay the same, which they do while the networks and options do.
fn write_changed_chains(
    out: &mut Batch,
    bridges: &[ManagedBridge],
    options: Options,
    fixed: Batch,
    previous: &HashMap<Chain, Vec<Vec<Expr>>>,
) -> HashMap<Chain, Vec<Vec<Expr>>> {
    let mut rules: HashMap<Chain, Vec<Vec<Expr>>> = fixed_chains(bridges, options)
        .map(|chain| (chain, Vec::new()))
        .collect();
    for command in fixed.commands {
        if let Command::AddRule(chain, exprs) = command {
            rules.entry(chain).or_default().push(exprs);
        }
    }
    for chain in fixed_chains(bridges, options) {
        let Some(new) = rules.get(&chain) else {
            continue;
        };
        if previous.get(&chain) == Some(new) {
            continue;
        }
        out.push(Command::FlushChain(chain));
        for exprs in new {
            out.rule(chain, exprs.clone());
        }
    }
    rules
}

/// A table, chain or set an update declares: created if it isn't there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Declaration {
    Table(Table),
    Chain(Chain),
    Set(SetDecl),
}

/// The declarations of an update: those it needs (`now`), of which it writes those the last
/// update didn't declare (`previous`).
struct Declarations {
    previous: HashSet<Declaration>,
    now: HashSet<Declaration>,
}

impl Declarations {
    fn declare(&mut self, out: &mut Batch, declaration: Declaration) {
        if !self.previous.contains(&declaration) {
            out.push(match &declaration {
                Declaration::Table(table) => Command::AddTable(*table),
                Declaration::Chain(chain) => Command::AddChain(*chain),
                Declaration::Set(decl) => Command::AddSet(decl.clone()),
            });
        }
        self.now.insert(declaration);
    }
}

/// Create the tables, base chains and fixed sets.
fn render_declarations(out: &mut Batch, declared: &mut Declarations, reassigned: bool) {
    for table in Table::ALL {
        declared.declare(out, Declaration::Table(table));
        declared.declare(out, Declaration::Chain(Chain::Base(table)));
        let input = match table {
            Table::Inet => Chain::Input,
            Table::Bridge => Chain::BridgeInput,
        };
        declared.declare(out, Declaration::Chain(input));
        if table == Table::Bridge {
            declared.declare(out, Declaration::Chain(Chain::BridgeForward));
            declared.declare(out, Declaration::Set(ElementSet::Quarantined.declaration()));
        }
        render_logged_sets(out, declared, table, reassigned);
        for set in NamedSet::ALL.iter().filter(|set| set.table() == table) {
            declared.declare(out, Declaration::Set(set.declaration()));
        }
    }
}

/// The chains of each source, before the maps that lead to them are filled. Only those
/// whose rules changed are written: whether they did is told from what the rules are
/// written from ([`ChainInputs`]), without writing them. A save (`saved`) writes all of
/// them, those that didn't change since the last save as it wrote them.
fn render_source_chains(
    out: &mut Batch,
    plan: &Plan,
    options: Options,
    slots: &[usize],
    previous: &mut SourceChains,
    installed: &mut Installed,
    mut saved: Option<SavedSources<'_>>,
) {
    for (source, &slot) in plan.sources.iter().zip(slots) {
        let chain = Chain::Egress(slot);
        let rules = plan.egress_rules(source);
        let render =
            |out: &mut Batch| render_egress_chain(out, plan, source, chain, rules, options);
        match &mut saved {
            Some(saved) => saved.chain(plan, source, chain, rules, render),
            None if !Written::chain(plan, source, chain, rules, previous, installed) => {
                render(out);
            }
            None => {}
        }
        if source.address.is_ipv4() && icc_chain_needed(plan, source, options) {
            let chain = Chain::Icc(slot);
            let rules = plan.icc_rules(source);
            let render =
                |out: &mut Batch| render_icc_chain(out, plan, source, chain, rules, options);
            match &mut saved {
                Some(saved) => saved.chain(plan, source, chain, rules, render),
                None if !Written::chain(plan, source, chain, rules, previous, installed) => {
                    render(out);
                }
                None => {}
            }
        }
    }
}

/// The egress chain of `source`: its `rules`, then the deny.
fn render_egress_chain(
    out: &mut Batch,
    plan: &Plan,
    source: &Source,
    chain: Chain,
    rules: &[Rule],
    options: Options,
) {
    begin_chain(out, chain);
    render_related(out, chain, source.address);
    for rule in rules {
        render_rule(plan, source, chain, rule, options, out);
    }
    decide(
        out,
        chain,
        Vec::new(),
        Outcome::deny(options, source.monitor, "egress")
            .for_address(source.address)
            .original(),
    );
}

/// The ICC chain of `source`: established connections, then its `rules`.
fn render_icc_chain(
    out: &mut Batch,
    plan: &Plan,
    source: &Source,
    chain: Chain,
    rules: &[Rule],
    options: Options,
) {
    begin_chain(out, chain);
    out.rule(
        chain,
        vec![
            Expr::cmp(Key::CtState, Value::CtState(CtState::Established)),
            ACCEPT,
        ],
    );
    render_related(out, chain, source.address);
    for rule in rules {
        render_rule(plan, source, chain, rule, options, out);
    }
}

/// Create `chain` if it isn't there, and empty it.
fn begin_chain(out: &mut Batch, chain: Chain) {
    out.push(Command::AddChain(chain));
    out.push(Command::FlushChain(chain));
}

/// What the rules of a source's chain are written from, besides the chain itself and the
/// options, which stay the same: the source's address and mode, and its rules, with
/// hostname sets by their IDs (the plan's indexes of them change from one update to the
/// next).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChainInputs {
    address: IpAddr,
    monitor: bool,
    rules: Vec<(Rule, Option<HostSetId>)>,
}

impl ChainInputs {
    fn of(plan: &Plan, source: &Source, rules: &[Rule]) -> Self {
        Self {
            address: source.address,
            monitor: source.monitor,
            rules: rules.iter().map(|rule| rule_input(plan, *rule)).collect(),
        }
    }

    /// Whether the chain of `source` with `rules` is written from these.
    fn are(&self, plan: &Plan, source: &Source, rules: &[Rule]) -> bool {
        self.address == source.address
            && self.monitor == source.monitor
            && self.rules.len() == rules.len()
            && self
                .rules
                .iter()
                .zip(rules)
                .all(|(input, rule)| *input == rule_input(plan, *rule))
    }
}

/// A rule as its chain is written from it: a hostname set by its ID, or `None` when the
/// set isn't there (and the rule isn't written).
fn rule_input(plan: &Plan, rule: Rule) -> (Rule, Option<HostSetId>) {
    match rule {
        Rule::Accept {
            destination: Destination::Host { set, strict },
            service,
        } => (
            Rule::Accept {
                destination: Destination::Host { set: 0, strict },
                service,
            },
            plan.host_set(set).map(|set| set.id),
        ),
        rule => (rule, None),
    }
}

impl Written {
    /// Whether `chain` of `source` with `rules` was written from the same inputs before
    /// (`previous`, which they are taken out of), and needn't be written again. Either way
    /// `installed` then has its inputs.
    fn chain(
        plan: &Plan,
        source: &Source,
        chain: Chain,
        rules: &[Rule],
        previous: &mut SourceChains,
        installed: &mut Installed,
    ) -> bool {
        let (inputs, written) = match previous.of(chain).and_then(Option::take) {
            Some(inputs) if inputs.are(plan, source, rules) => (inputs, true),
            _ => (ChainInputs::of(plan, source, rules), false),
        };
        if let Some(entry) = installed.written.rules.of(chain) {
            *entry = Some(inputs);
        }
        written
    }
}

/// What the chains of sources were written from, by slot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SourceChains {
    egress: Vec<Option<ChainInputs>>,
    icc: Vec<Option<ChainInputs>>,
}

impl SourceChains {
    /// The entry of `chain`, a source's chain.
    fn of(&mut self, chain: Chain) -> Option<&mut Option<ChainInputs>> {
        let (chains, slot) = match chain {
            Chain::Egress(slot) => (&mut self.egress, slot),
            Chain::Icc(slot) => (&mut self.icc, slot),
            _ => return None,
        };
        if chains.len() <= slot {
            chains.resize_with(slot + 1, || None);
        }
        chains.get_mut(slot)
    }
}

/// A set whose elements updates change one by one: those of [`NamedSet`], quarantined
/// ports, and ports under a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum ElementSet {
    Named(NamedSet),
    Quarantined,
    Ports(Limit),
}

impl From<NamedSet> for ElementSet {
    fn from(set: NamedSet) -> Self {
        Self::Named(set)
    }
}

impl ElementSet {
    fn declaration(self) -> SetDecl {
        match self {
            Self::Named(set) => set.declaration(),
            Self::Quarantined => SetDecl::set(Table::Bridge, QUARANTINED_SET, &[KeyType::Ifname]),
            Self::Ports(limit) => limit.ports(),
        }
    }
}

/// What `source`, in slot `slot`, puts into the sets. `networks` tells whether each network
/// of the plan's bridges is monitored; the bridge table's sets get nothing without bridges.
fn source_elements(
    plan: &Plan,
    source: &Source,
    slot: usize,
    options: Options,
    networks: &HashMap<&str, bool>,
    out: &mut Vec<(ElementSet, Element)>,
) {
    let address = source.address;
    let egress = if address.is_ipv4() {
        NamedSet::Egress4
    } else {
        NamedSet::Egress6
    };
    out.push((
        egress.into(),
        Element::of(&[Part::Address(address)]).with_verdict(Verdict::Goto(Chain::Egress(slot))),
    ));
    if options.dns_query_queue.is_some() && address.is_ipv4() && source.domains.is_some() {
        out.push((
            NamedSet::NameLimited.into(),
            Element::of(&[Part::Address(address)]),
        ));
    }
    let port = source.port.known();
    if let Some(port) = port {
        let port = || Element::of(&[Part::Ifname(&port.name)]);
        let open = match source.connection_limit {
            ConnectionLimit::Default => options.connection_limit,
            ConnectionLimit::Unlimited => None,
            ConnectionLimit::At(value) => Some(value),
        };
        for (rate, value) in [(false, open), (true, source.new_connection_rate)] {
            if let Some(value) = value {
                let limit = Limit {
                    rate,
                    value,
                    monitor: source.monitor,
                };
                out.push((ElementSet::Ports(limit), port()));
            }
        }
        if source.quarantined && !source.monitor {
            out.push((ElementSet::Quarantined, port()));
        }
    }
    if !networks.is_empty() {
        bridge_table_elements(plan, source, slot, options, networks, out);
    }
}

/// What `source` puts into the sets of the bridge table, see [`source_elements`].
fn bridge_table_elements(
    plan: &Plan,
    source: &Source,
    slot: usize,
    options: Options,
    networks: &HashMap<&str, bool>,
    out: &mut Vec<(ElementSet, Element)>,
) {
    let address = source.address;
    if let (Some(&monitor), Some(port)) =
        (networks.get(source.network.as_str()), source.port.known())
    {
        let set = if monitor {
            NamedSet::MonitoredPorts
        } else {
            NamedSet::EnforcedPorts
        };
        out.push((set.into(), Element::of(&[Part::Ifname(&port.name)])));
    }
    if !address.is_ipv4() {
        return;
    }
    let Some(key) = SourceKey::of(source) else {
        return;
    };
    let verdict = if icc_chain_needed(plan, source, options) {
        Verdict::Goto(Chain::Icc(slot))
    } else {
        Verdict::Accept
    };
    // ARP may only announce the container's own address and MAC, or no address at all
    // (0.0.0.0, a probe for whether an address is in use).
    let unspecified = IpAddr::from([0, 0, 0, 0]);
    match key {
        // A raw socket is enough to send with another container's address and MAC, but
        // not from its port.
        SourceKey::Port(port, mac, address) => {
            out.push((
                NamedSet::SourcesByPort.into(),
                Element::of(&[Part::Ifname(port), Part::Address(address), Part::Mac(mac)])
                    .with_verdict(verdict),
            ));
            for address in [address, unspecified] {
                out.push((
                    NamedSet::ArpByPort.into(),
                    Element::of(&[
                        Part::Ifname(port),
                        Part::Mac(mac),
                        Part::Mac(mac),
                        Part::Address(address),
                    ]),
                ));
            }
        }
        SourceKey::Mac(mac, address) => {
            out.push((
                NamedSet::SourcesByMac.into(),
                Element::of(&[Part::Address(address), Part::Mac(mac)]).with_verdict(verdict),
            ));
            for address in [address, unspecified] {
                out.push((
                    NamedSet::ArpByMac.into(),
                    Element::of(&[Part::Mac(mac), Part::Mac(mac), Part::Address(address)]),
                ));
            }
        }
        SourceKey::Address(address) => {
            out.push((
                NamedSet::SourcesByAddress.into(),
                Element::of(&[Part::Address(address)]).with_verdict(verdict),
            ));
            out.push((
                NamedSet::ArpByAddress.into(),
                Element::of(&[Part::Address(address)]),
            ));
        }
    }
}

/// What the plan's bridges put into the sets.
fn bridge_elements(bridges: &[ManagedBridge], out: &mut Vec<(ElementSet, Element)>) {
    for bridge in bridges {
        let element = Element::of(&[Part::Ifname(&bridge.name)]);
        out.push((NamedSet::InetBridges.into(), element));
        out.push((NamedSet::BridgeBridges.into(), element));
        let (inet, bridge_table) = if bridge.monitor {
            (None, NamedSet::MonitoredBridges)
        } else {
            (
                Some(NamedSet::InetEnforcedBridges),
                NamedSet::EnforcedBridges,
            )
        };
        out.extend(inet.map(|set| (set.into(), element)));
        out.push((bridge_table.into(), element));
    }
}

/// The sets' elements, as what each source and the bridges put in, and how many put in
/// each: an update takes in what the sources that changed put in or took out, and adds and
/// deletes the elements that came or went, without going through the others'.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SetElements {
    /// How many put each element of each set in.
    counts: BTreeMap<ElementSet, BTreeMap<Element, u32>>,
    /// What each source put in, by address.
    sources: HashMap<IpAddr, Vec<(ElementSet, Element)>, FastHash>,
    /// What the bridges put in.
    bridges: Vec<(ElementSet, Element)>,
}

/// The elements an update adds (`true`) and deletes (`false`), by set.
type ElementChanges = BTreeMap<ElementSet, BTreeMap<Element, bool>>;

impl SetElements {
    /// Take in what the sources of `plan` (in the slots `slots`, in its order) and its
    /// bridges put in now. Returns the elements that came and went.
    fn update(&mut self, plan: &Plan, options: Options, slots: &[usize]) -> ElementChanges {
        let mut changes = ElementChanges::new();
        let networks: HashMap<&str, bool> = plan
            .bridges
            .iter()
            .map(|bridge| (bridge.network.as_str(), bridge.monitor))
            .collect();
        let mut now = Vec::new();
        for (source, slot) in plan.sources.iter().zip(slots) {
            now.clear();
            source_elements(plan, source, *slot, options, &networks, &mut now);
            if let Some(before) = self.sources.get_mut(&source.address) {
                if *before != now {
                    for (set, element) in before.drain(..) {
                        Self::remove(&mut self.counts, &mut changes, set, element);
                    }
                    for (set, element) in &now {
                        Self::add(&mut self.counts, &mut changes, *set, *element);
                    }
                    before.extend_from_slice(&now);
                }
            } else {
                for (set, element) in &now {
                    Self::add(&mut self.counts, &mut changes, *set, *element);
                }
                self.sources.insert(source.address, now.clone());
            }
        }
        // Every source of the plan is in by now: any more are gone.
        if self.sources.len() > plan.sources.len() {
            let present: HashSet<IpAddr, FastHash> =
                plan.sources.iter().map(|source| source.address).collect();
            let counts = &mut self.counts;
            self.sources.retain(|address, before| {
                let kept = present.contains(address);
                if !kept {
                    for (set, element) in before.drain(..) {
                        Self::remove(counts, &mut changes, set, element);
                    }
                }
                kept
            });
        }
        now.clear();
        bridge_elements(&plan.bridges, &mut now);
        if self.bridges != now {
            for (set, element) in std::mem::take(&mut self.bridges) {
                Self::remove(&mut self.counts, &mut changes, set, element);
            }
            for (set, element) in &now {
                Self::add(&mut self.counts, &mut changes, *set, *element);
            }
            self.bridges = now;
        }
        changes
    }

    fn add(
        counts: &mut BTreeMap<ElementSet, BTreeMap<Element, u32>>,
        changes: &mut ElementChanges,
        set: ElementSet,
        element: Element,
    ) {
        let count = counts.entry(set).or_default().entry(element).or_insert(0);
        *count += 1;
        if *count == 1 {
            Self::changed(changes, set, element, true);
        }
    }

    fn remove(
        counts: &mut BTreeMap<ElementSet, BTreeMap<Element, u32>>,
        changes: &mut ElementChanges,
        set: ElementSet,
        element: Element,
    ) {
        let Some(elements) = counts.get_mut(&set) else {
            return;
        };
        let Some(count) = elements.get_mut(&element) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            elements.remove(&element);
            if elements.is_empty() {
                counts.remove(&set);
            }
            Self::changed(changes, set, element, false);
        }
    }

    /// Note that `element` came (`added`) or went; one that went and came back in the same
    /// update didn't change.
    fn changed(changes: &mut ElementChanges, set: ElementSet, element: Element, added: bool) {
        let elements = changes.entry(set).or_default();
        if elements.get(&element) == Some(&!added) {
            elements.remove(&element);
            if elements.is_empty() {
                changes.remove(&set);
            }
        } else {
            elements.insert(element, added);
        }
    }

    fn holds(&self, set: impl Into<ElementSet>) -> bool {
        self.counts.contains_key(&set.into())
    }

    /// The limits some port is under, in order.
    fn limits(&self) -> Vec<Limit> {
        self.counts
            .keys()
            .filter_map(|set| match set {
                ElementSet::Ports(limit) => Some(*limit),
                _ => None,
            })
            .collect()
    }

    /// Write the elements: all of them, after emptying every set (`changes` is `None`), or
    /// what came and went. A map element whose verdict changed is deleted and added again.
    /// The ports sets of limits nobody is under anymore are deleted along with their
    /// elements.
    fn render(&self, out: &mut Batch, changes: Option<&ElementChanges>) {
        let Some(changes) = changes else {
            let sets = NamedSet::ALL
                .into_iter()
                .map(ElementSet::Named)
                .chain([ElementSet::Quarantined])
                .chain(self.limits().into_iter().map(ElementSet::Ports));
            for set in sets {
                let decl = set.declaration();
                out.push(Command::FlushSet(decl.clone()));
                render_added(
                    out,
                    decl,
                    self.counts
                        .get(&set)
                        .map(|elements| elements.keys().copied().collect())
                        .unwrap_or_default(),
                );
            }
            return;
        };
        for (set, elements) in changes {
            if matches!(set, ElementSet::Ports(_)) && !self.holds(*set) {
                continue;
            }
            let decl = set.declaration();
            let mut deleted: Vec<Element> = elements
                .iter()
                .filter(|(_, added)| !**added)
                .map(|(element, _)| *element)
                .collect();
            // An element is there once, whatever its verdicts were.
            deleted.dedup_by(|a, b| a.key() == b.key());
            if !deleted.is_empty() {
                out.push(Command::DeleteElements(decl.clone(), deleted));
            }
            render_added(
                out,
                decl,
                elements
                    .iter()
                    .filter(|(_, added)| **added)
                    .map(|(element, _)| *element)
                    .collect(),
            );
        }
    }
}

/// What the rules of the chains written from the plan as a whole depend on: they're only
/// rendered again when this changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FixedView {
    bridges: Vec<ManagedBridge>,
    /// The limits some port is under, in order.
    limits: Vec<Limit>,
    /// The sets that hold anything.
    filled: Vec<NamedSet>,
}

impl FixedView {
    fn of(plan: &Plan, elements: &SetElements) -> Self {
        Self {
            bridges: plan.bridges.clone(),
            limits: elements.limits(),
            filled: NamedSet::ALL
                .into_iter()
                .filter(|set| elements.holds(*set))
                .collect(),
        }
    }

    fn holds(&self, set: NamedSet) -> bool {
        self.filled.contains(&set)
    }
}

/// Which slot each source's chains are numbered by. A source keeps its slot from one
/// update to the next, so that its chains keep their names, and only those whose rules
/// changed are written again; a new source takes the lowest free slot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Slots(HashMap<IpAddr, usize, FastHash>);

impl Slots {
    fn assign(plan: &Plan, previous: &Self) -> Self {
        let mut slots = HashMap::with_capacity_and_hasher(plan.sources.len(), FastHash::default());
        // Whether each slot is taken.
        let mut taken: Vec<bool> = Vec::with_capacity(plan.sources.len());
        for source in &plan.sources {
            let Some(&slot) = previous.0.get(&source.address) else {
                continue;
            };
            if taken.len() <= slot {
                taken.resize(slot + 1, false);
            }
            if let Some(entry) = taken.get_mut(slot)
                && !*entry
            {
                *entry = true;
                slots.insert(source.address, slot);
            }
        }
        let mut free = 0;
        for source in &plan.sources {
            if slots.contains_key(&source.address) {
                continue;
            }
            while taken.get(free).copied().unwrap_or(false) {
                free += 1;
            }
            slots.insert(source.address, free);
            free += 1;
        }
        Self(slots)
    }

    /// The slot of a source of the plan the slots were assigned for.
    fn of(&self, source: &Source) -> usize {
        self.0.get(&source.address).copied().unwrap_or_default()
    }
}

/// Send traffic from containers through their egress chains, from `base`.
fn render_egress_dispatch(out: &mut Batch, view: &FixedView, options: Options, base: Chain) {
    render_link_local_ip(out, &view.bridges, options, base);
    render_dns_names(out, view, options, base);
    // The bridge table checked where established traffic comes from. Related traffic (ICMP
    // errors about a connection) is checked in the source's chain, see `render_related`.
    out.rule(
        base,
        vec![
            Expr::cmp(Key::CtState, Value::CtState(CtState::Established)),
            ACCEPT,
        ],
    );
    for (key, map) in [
        (&[Key::IpSaddr][..], NamedSet::Egress4),
        (&[Key::Ip6Saddr][..], NamedSet::Egress6),
    ] {
        if !view.holds(map) {
            continue;
        }
        // Only from a managed bridge: a container's address arriving from anywhere else
        // isn't the container, and its traffic mustn't count against the container (or
        // get it quarantined). The forward and input chains use the same map.
        out.rule(
            base,
            vec![
                Expr::lookup(&[Key::Iifname], NamedSet::InetBridges.name()),
                Expr::Vmap {
                    key,
                    map: map.name().into(),
                },
            ],
        );
    }
    // Unknown or spoofed sources of enforced networks; the bridge table already reported
    // them.
    if view.bridges.iter().any(|bridge| !bridge.monitor) {
        out.rule(
            base,
            vec![
                Expr::lookup(&[Key::Iifname], NamedSet::InetEnforcedBridges.name()),
                options.deny.expr(),
            ],
        );
    }
}

/// Accept related traffic (ICMP errors about a connection) from `address` only when it is
/// one end of that connection. The kernel relates an ICMP error to a connection by the
/// packet quoted inside it, whoever sends it: anyone could otherwise send ICMP errors, with
/// data of their choice, to wherever any container has a connection. Other related traffic
/// continues through the chain's rules.
fn render_related(out: &mut Batch, chain: Chain, address: IpAddr) {
    for reply in [false, true] {
        out.rule(
            chain,
            vec![
                Expr::cmp(Key::CtState, Value::CtState(CtState::Related)),
                Expr::cmp(
                    Key::CtSaddr {
                        reply,
                        ipv6: address.is_ipv6(),
                    },
                    Value::Address(address),
                ),
                ACCEPT,
            ],
        );
    }
}

/// DNS queries of containers whose names are limited are held until Portcullis has read the
/// name, before established traffic is let through (a query over TCP comes after the
/// handshake). A checked query comes back marked: an allowed one continues through the rules
/// as any other, a denied one is rejected, so the lookup fails at once. The queue has no
/// bypass: while Portcullis isn't reading it, such lookups fail.
fn render_dns_names(out: &mut Batch, view: &FixedView, options: Options, base: Chain) {
    let Some(queue) = options.dns_query_queue else {
        return;
    };
    if view.holds(NamedSet::NameLimited) {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            out.rule(
                base,
                vec![
                    Expr::lookup(&[Key::IpSaddr], NamedSet::NameLimited.name()),
                    Expr::cmp(Key::L4proto, Value::Protocol(protocol, false)),
                    Expr::cmp(Key::ThDport, Value::Range(DNS_PORT, DNS_PORT)),
                    Expr::cmp(Key::CtDirection, Value::Original),
                    Expr::not(Key::Mark, Value::Mark(DNS_ALLOWED_MARK)),
                    Expr::not(Key::Mark, Value::Mark(DNS_DENIED_MARK)),
                    Expr::Queue {
                        num: queue,
                        bypass: false,
                    },
                ],
            );
        }
    }
    out.rule(
        base,
        vec![
            Expr::cmp(Key::Mark, Value::Mark(DNS_DENIED_MARK)),
            Expr::cmp(Key::L4proto, Value::Protocol(Protocol::Tcp, false)),
            Expr::Reject { tcp_reset: true },
        ],
    );
    out.rule(
        base,
        vec![
            Expr::cmp(Key::Mark, Value::Mark(DNS_DENIED_MARK)),
            Expr::Reject { tcp_reset: false },
        ],
    );
    out.rule(
        base,
        vec![
            Expr::cmp(Key::Mark, Value::Mark(DNS_ALLOWED_MARK)),
            Expr::SetMark(0),
        ],
    );
}

/// Create or flush the chains and sets of `plan`, and remove those of `previous` it doesn't
/// need. Returns what is installed afterwards.
#[allow(clippy::too_many_arguments)]
fn render_objects(
    out: &mut Batch,
    plan: &Plan,
    options: Options,
    previous: &Installed,
    slots: &[usize],
    limits: &[Limit],
    previous_host_addresses: &mut HashMap<SetId, Vec<IpAddr>>,
    declared: &mut Declarations,
) -> Installed {
    let mut installed = Installed::default();
    // Collected, then sorted at once.
    let mut chains = Vec::with_capacity(plan.sources.len() * 2 + 10);
    let mut sets = Vec::with_capacity(plan.host_sets.len() * 2 + limits.len() * 2);
    // Written by `render_chain`, if their rules changed. Containers are only managed by
    // their IPv4 address on the bridge; see the IPv6 limitation.
    for (source, &slot) in plan.sources.iter().zip(slots) {
        chains.push(Chain::Egress(slot));
        if source.address.is_ipv4() && icc_chain_needed(plan, source, options) {
            chains.push(Chain::Icc(slot));
        }
    }
    let limited = (!plan.bridges.is_empty())
        .then_some([false, true])
        .into_iter()
        .flatten()
        .flat_map(|rate| [false, true].map(|monitor| Chain::Limited { rate, monitor }));
    let arp_checks = (!plan.bridges.is_empty())
        .then_some([false, true])
        .into_iter()
        .flatten()
        .map(|monitor| Chain::ArpCheck { monitor });
    let name_checks = (options.name_checks.is_some() && !plan.bridges.is_empty())
        .then_some([Chain::NameCheck, Chain::NameWatch, Chain::NameQueue])
        .into_iter()
        .flatten();
    for chain in limited.chain(arp_checks).chain(name_checks) {
        declared.declare(out, Declaration::Chain(chain));
        chains.push(chain);
    }
    for &limit in limits {
        sets.push(SetId::Limit {
            rate: limit.rate,
            value: limit.value,
        });
        declared.declare(out, Declaration::Set(limit.set()));
    }
    for &limit in limits {
        sets.push(SetId::LimitPorts(limit));
        declared.declare(out, Declaration::Set(limit.ports()));
    }
    for set in &plan.host_sets {
        let mut host_set = HostSetUpdate {
            previous,
            previous_addresses: previous_host_addresses,
            installed: &mut installed,
            sets: &mut sets,
        };
        if set.used_v4 {
            host_set.render(out, set, false, || set.v4());
        }
        if set.used_v6 {
            host_set.render(out, set, true, || set.v6());
        }
    }
    installed.chains = chains.into_iter().collect();
    installed.sets = sets.into_iter().collect();
    installed
}

/// Whether `source` needs its own ICC chain: anything beyond "allow everything" without
/// reporting it.
fn icc_chain_needed(plan: &Plan, source: &Source, options: Options) -> bool {
    options.log_allowed.logs(source.monitor)
        || plan
            .icc_rules(source)
            .iter()
            .any(|rule| !matches!(rule, Rule::AcceptHost(_) | Rule::AcceptNet(_)))
}

/// Bridge base chain: only frames entering a managed network's bridge are checked. A frame
/// passes only when it comes from a managed container's own port on the bridge, with that
/// container's MAC and, for IPv4 and ARP, its address; IPv4 then continues to the
/// container's ICC rules, if any. That stops containers from sending as another container,
/// and from taking over another container's MAC in the bridge's forwarding table or its
/// address in the neighbours' ARP caches.
///
/// Everything else is denied: on enforced bridges, IPv4 and ARP from a port that belongs to
/// no managed container yet are held first, in case they come from a container whose rules
/// aren't applied yet (see `source_hold`). Other kinds of frames, such as IPv6 or
/// VLAN-tagged ones, are never accepted on enforced bridges: the receiving container's
/// kernel could unwrap a VLAN tag (even VLAN ID 0) past every check here, and Portcullis
/// doesn't manage IPv6.
fn render_bridge_dispatch(out: &mut Batch, view: &FixedView, options: Options) {
    let base = Chain::Base(Table::Bridge);
    out.rule(
        base,
        vec![
            Expr::Lookup {
                key: &[Key::Ibrname],
                set: NamedSet::BridgeBridges.name().into(),
                negate: true,
            },
            ACCEPT,
        ],
    );
    render_limits(out, &view.limits, options);
    render_arp_check(out, &view.bridges, options);
    render_known_sources(out, view, base);
    for monitor in [true, false] {
        if !view.bridges.iter().any(|bridge| bridge.monitor == monitor) {
            continue;
        }
        let queue = if monitor {
            options.monitor_source_queue
        } else {
            options.source_queue
        };
        render_unknown_sources(out, view, options, monitor, queue);
    }
}

/// ARP of a container is accepted by who it says it is (see `render_known_sources`); what
/// it carries besides must be nothing more than ARP itself. A request or reply for Ethernet
/// and IPv4 is 28 bytes, padded with zeros to 46 by some senders: anything else, such as
/// data after the ARP body, would reach containers ARP goes to whatever their ICC rules
/// say. Denied as a frame enforced networks don't carry. Checked in a chain of its own,
/// which other frames skip with one rule.
fn render_arp_check(out: &mut Batch, managed: &[ManagedBridge], options: Options) {
    let malformed = || {
        [
            vec![Expr::not(Key::ArpHtype, Value::Number(1))],
            vec![Expr::not(Key::ArpPtype, Value::EtherIp)],
            vec![Expr::not(Key::ArpHlen, Value::Number(6))],
            vec![Expr::not(Key::ArpPlen, Value::Number(4))],
            vec![Expr::not(Key::ArpOperation, Value::Range(1, 2))],
            vec![
                Expr::not(Key::Length, Value::Number(28)),
                Expr::not(Key::Length, Value::Number(46)),
            ],
            // The padding, 18 bytes after the body, in two parts: a comparison takes at
            // most 16.
            vec![
                Expr::cmp(Key::Length, Value::Number(46)),
                Expr::not(
                    Key::Raw {
                        offset: 224,
                        bits: 128,
                    },
                    Value::Number(0),
                ),
            ],
            vec![
                Expr::cmp(Key::Length, Value::Number(46)),
                Expr::not(
                    Key::Raw {
                        offset: 352,
                        bits: 16,
                    },
                    Value::Number(0),
                ),
            ],
        ]
    };
    let base = Chain::Base(Table::Bridge);
    for (monitor, bridges) in [
        (false, NamedSet::EnforcedBridges),
        (true, NamedSet::MonitoredBridges),
    ] {
        if !managed.iter().any(|bridge| bridge.monitor == monitor) {
            continue;
        }
        let chain = Chain::ArpCheck { monitor };
        out.rule(
            base,
            vec![
                Expr::lookup(&[Key::Ibrname], bridges.name()),
                Expr::cmp(Key::EtherType, Value::EtherArp),
                Expr::Verdict(Verdict::Jump(chain)),
            ],
        );
        for malformed in malformed() {
            decide(
                out,
                chain,
                malformed,
                Outcome::deny(options, monitor, "frame").for_frame(),
            );
        }
    }
}

/// Frames entering `bridges` (all enforced, or all in monitor mode) that no rule above
/// accepted: their source isn't a managed container's own address, MAC and port.
fn render_unknown_sources(
    out: &mut Batch,
    view: &FixedView,
    options: Options,
    monitor: bool,
    queue: Option<u16>,
) {
    let base = Chain::Base(Table::Bridge);
    let (bridges, ports) = if monitor {
        (NamedSet::MonitoredBridges, NamedSet::MonitoredPorts)
    } else {
        (NamedSet::EnforcedBridges, NamedSet::EnforcedPorts)
    };
    let on_bridges = || Expr::lookup(&[Key::Ibrname], bridges.name());
    if queue.is_some() {
        // Held before, and the source stayed unknown: Portcullis didn't know the sender in
        // time, whatever port it came from by now, so it isn't taken for spoofing.
        render_denied_frames(
            out,
            options,
            monitor,
            &[
                on_bridges(),
                Expr::cmp(Key::Mark, Value::Mark(HOLD_EXPIRED_MARK)),
            ],
            "source:held",
        );
    }
    // From a managed container's port, but not with its own address and MAC: denied at once.
    // With a hold, only once Portcullis has looked at it: a frame the rules miss while an
    // update is being committed can be the container's own after all, and is replayed.
    if view.holds(ports) {
        let from_ports = || vec![on_bridges(), Expr::lookup(&[Key::Iifname], ports.name())];
        let mut selector = from_ports();
        if queue.is_some() {
            // Beyond a rate, such as a container flooding with spoofed sources, they aren't
            // held: that would fill the queue that holds the first packets of new containers.
            let mut over = from_ports();
            over.extend([
                Expr::Limit {
                    rate: HELD_FROM_MANAGED_PORTS_RATE,
                    burst: Some(HELD_FROM_MANAGED_PORTS_RATE),
                    over: true,
                },
                Expr::SetMark(HOLD_CHECKED_MARK),
            ]);
            out.rule(base, over);
            selector.push(Expr::cmp(Key::Mark, Value::Mark(HOLD_CHECKED_MARK)));
        }
        render_denied_frames(out, options, monitor, &selector, "source");
    }
    if let Some(queue) = queue {
        // A port no managed container has (yet): most likely a container that just started,
        // or that got the address of a removed one, and that Portcullis hasn't applied rules
        // for. Hold the packet until Portcullis knows the container; if the source stays
        // unknown, it is denied (or in monitor mode reported) above once the hold expires.
        // From a managed container's port, Portcullis decides at once: the container's own
        // frame is replayed, anything else comes back marked to be denied above.
        // In monitor mode the queue fails open.
        for ether_type in [Value::EtherIp, Value::EtherArp] {
            out.rule(
                base,
                vec![
                    on_bridges(),
                    Expr::cmp(Key::EtherType, ether_type),
                    Expr::Queue {
                        num: queue,
                        bypass: monitor,
                    },
                ],
            );
        }
    }
    render_denied_frames(out, options, monitor, &[on_bridges()], "source");
}

/// The set of quarantined containers' bridge ports.
const QUARANTINED_SET: &str = "quarantined";

/// A limit shared by some containers: open connections or new connections per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Limit {
    rate: bool,
    value: u32,
    monitor: bool,
}

/// Room in the sets that count connections, by port.
const LIMIT_SET_SIZE: u32 = 65_536;
/// How long a port's count of new connections lasts.
const RATE_TIMEOUT: Duration = Duration::from_secs(60);

impl Limit {
    /// The name of the set counting each port's connections, or new connections, under this
    /// limit.
    fn set_name(self) -> String {
        let kind = if self.rate { "new" } else { "conns" };
        format!("{kind}{}", self.value)
    }

    /// The set counting each port's connections, or new connections, under this limit.
    fn set(self) -> SetDecl {
        SetDecl {
            name: self.set_name().into(),
            flags: SetFlags {
                dynamic: true,
                timeout: self.rate,
            },
            timeout: self.rate.then_some(RATE_TIMEOUT),
            size: Some(LIMIT_SET_SIZE),
            ..SetDecl::set(Table::Bridge, "", &[KeyType::Ifname])
        }
    }

    /// The set of the ports under this limit.
    fn ports(self) -> SetDecl {
        let monitor = if self.monitor { "_monitor" } else { "" };
        SetDecl {
            name: format!("ports_{}{monitor}", self.set_name()).into(),
            ..SetDecl::set(Table::Bridge, "", &[KeyType::Ifname])
        }
    }
}

/// Quarantined containers get nowhere. Containers over a limit get no new connections:
/// a container opening connections without end would otherwise fill the host's connection
/// tracking table, which every container shares, and new connections of all of them would
/// fail. Both are matched by bridge port, which a container can't borrow, before its
/// address is checked.
fn render_limits(out: &mut Batch, limits: &[Limit], options: Options) {
    let base = Chain::Base(Table::Bridge);
    for chain in [base, Chain::BridgeInput] {
        out.rule(
            chain,
            vec![
                Expr::lookup(&[Key::Iifname], QUARANTINED_SET),
                Expr::Verdict(Verdict::Drop),
            ],
        );
    }
    for &limit in limits {
        let stateful = if limit.rate {
            Stateful::RateOver(limit.value)
        } else {
            Stateful::CtCountOver(limit.value)
        };
        out.rule(
            base,
            vec![
                Expr::lookup(&[Key::Iifname], limit.ports().name),
                Expr::cmp(Key::CtState, Value::CtState(CtState::New)),
                Expr::AddToSet {
                    key: &[Key::Iifname],
                    set: limit.set_name().into(),
                    stateful: Some(stateful),
                },
                Expr::Verdict(Verdict::Goto(Chain::Limited {
                    rate: limit.rate,
                    monitor: limit.monitor,
                })),
            ],
        );
    }
    for rate in [false, true] {
        for monitor in [false, true] {
            let chain = Chain::Limited { rate, monitor };
            let reason = if rate { "limit:rate" } else { "limit:open" };
            decide(
                out,
                chain,
                Vec::new(),
                Outcome::deny(options, monitor, reason).dropped(),
            );
        }
    }
}

/// Frames to the link-local group addresses (01:80:c2:00:00:00 to 0f, used by protocols
/// such as STP and LLDP) skip the bridge's prerouting hook: the bridge hands them to the
/// host directly, on the container's port instead of the bridge. With IP inside, they reach
/// the host's IP stack without any of the bridge's checks, from any address the container
/// likes. No container has a reason to send them; they are denied where the bridge hands
/// them over. LLDP (and STP, where enabled) skips even that hook, see
/// `render_link_local_ip`.
fn render_link_local(out: &mut Batch, managed: &[ManagedBridge], options: Options) {
    for (monitor, bridges) in [
        (false, NamedSet::EnforcedBridges),
        (true, NamedSet::MonitoredBridges),
    ] {
        if !managed.iter().any(|bridge| bridge.monitor == monitor) {
            continue;
        }
        decide(
            out,
            Chain::BridgeInput,
            vec![
                Expr::lookup(&[Key::Ibrname], bridges.name()),
                link_local_group(),
            ],
            Outcome::deny(options, monitor, "frame").for_frame(),
        );
    }
}

/// A bridge passes a frame to whichever port has its destination MAC, whatever its IP
/// destination. The ICC rules only see IP destinations: a frame to another container's MAC,
/// addressed to that container's address on another network, would pass them, and the
/// container would accept it. IPv4 passed from one container to another must therefore be
/// addressed to the network itself, or be broadcast or multicast (which the ICC rules
/// check). The bridge's forward hook can only drop.
fn render_bridged_destinations(out: &mut Batch, bridges: &[ManagedBridge], options: Options) {
    let chain = Chain::BridgeForward;
    for bridge in bridges
        .iter()
        .filter(|bridge| bridge.subnet.addr().is_ipv4())
    {
        let name = || Expr::cmp(Key::Ibrname, Value::Ifname(bridge.name.clone().into()));
        for destination in std::iter::once(&bridge.subnet).chain(&ICC_BROADCAST_V4) {
            out.rule(
                chain,
                vec![
                    name(),
                    Expr::cmp(Key::IpDaddr, Value::Network(*destination)),
                    ACCEPT,
                ],
            );
        }
        decide(
            out,
            chain,
            vec![name(), Expr::cmp(Key::EtherType, Value::EtherIp)],
            Outcome::deny(options, bridge.monitor, "icc").dropped(),
        );
    }
}

/// The link-local group addresses: 01:80:c2:00:00:00 to 01:80:c2:00:00:0f.
fn link_local_group() -> Expr {
    Expr::Masked {
        key: Key::EtherDaddr,
        mask: Value::Mac(MacAddress::from([0xff, 0xff, 0xff, 0xff, 0xff, 0xf0])),
        equal: true,
        value: Value::Mac(MacAddress::from([0x01, 0x80, 0xc2, 0, 0, 0])),
    }
}

/// IP in frames to link-local group addresses that the bridge passed to the host without any
/// bridge hook (LLDP, and STP where enabled). Nothing legitimate sends IP that way, from
/// anywhere, so it is denied on every interface. Reported as denied while any network is
/// enforced, as would-be-denied while all are monitored.
fn render_link_local_ip(out: &mut Batch, bridges: &[ManagedBridge], options: Options, base: Chain) {
    if bridges.is_empty() {
        return;
    }
    let monitor = bridges.iter().all(|bridge| bridge.monitor);
    for (ipv6, key) in [(false, LogKey::Ipv4), (true, LogKey::Ipv6)] {
        let mut outcome = Outcome::deny(options, monitor, "frame").dropped();
        outcome.key = key;
        decide(
            out,
            base,
            vec![
                Expr::cmp(Key::Nfproto, Value::NfProto(ipv6)),
                link_local_group(),
            ],
            outcome,
        );
    }
}

/// Deny (or in monitor mode, report) frames of the bridge base chain matching `selector`:
/// IPv4 and ARP as using a source that isn't the sender's (reported with `reason`), anything
/// else as a frame enforced networks don't carry.
fn render_denied_frames(
    out: &mut Batch,
    options: Options,
    monitor: bool,
    selector: &[Expr],
    reason: &'static str,
) {
    let base = Chain::Base(Table::Bridge);
    let source = Outcome::deny(options, monitor, reason).dropped();
    let with = |ether_type| {
        let mut head = selector.to_vec();
        head.push(Expr::cmp(Key::EtherType, ether_type));
        head
    };
    decide(out, base, with(Value::EtherIp), source);
    decide(out, base, with(Value::EtherArp), source.for_arp());
    decide(
        out,
        base,
        selector.to_vec(),
        Outcome::deny(options, monitor, "frame").for_frame(),
    );
}

/// How a managed container's frames are recognised: by port, MAC and address where its port
/// is known; by MAC and address where not; by address alone without a MAC (Docker always
/// reports one for bridge endpoints).
enum SourceKey<'a> {
    Port(&'a str, MacAddress, IpAddr),
    Mac(MacAddress, IpAddr),
    Address(IpAddr),
}

impl<'a> SourceKey<'a> {
    /// None for a container with no port, which can't send: whatever comes with its
    /// address or MAC is someone else's, from another port, and is denied as such.
    fn of(source: &'a Source) -> Option<Self> {
        match (source.mac, &source.port) {
            (Some(mac), PortState::Known(port)) => {
                Some(Self::Port(&port.name, mac, source.address))
            }
            (_, PortState::Absent) => None,
            (Some(mac), _) => Some(Self::Mac(mac, source.address)),
            (None, _) => Some(Self::Address(source.address)),
        }
    }
}

/// Send frames from managed containers' own port, MAC and address to their ICC rules, and
/// accept their ARP.
fn render_known_sources(out: &mut Batch, view: &FixedView, base: Chain) {
    // A raw socket is enough to send with another container's address and MAC, but not
    // from its port.
    render_dispatch(
        out,
        view,
        base,
        &[Key::Iifname, Key::IpSaddr, Key::EtherSaddr],
        NamedSet::SourcesByPort,
    );
    render_dispatch(
        out,
        view,
        base,
        &[Key::IpSaddr, Key::EtherSaddr],
        NamedSet::SourcesByMac,
    );
    render_dispatch(out, view, base, &[Key::IpSaddr], NamedSet::SourcesByAddress);
    render_known_arp(out, view, base);
}

/// Accept ARP of managed containers announcing themselves.
fn render_known_arp(out: &mut Batch, view: &FixedView, base: Chain) {
    // ARP may only announce the container's own address and MAC, or no address at all
    // (0.0.0.0, a probe for whether an address is in use); see `source_elements`.
    render_dispatch(
        out,
        view,
        base,
        &[
            Key::Iifname,
            Key::EtherSaddr,
            Key::ArpSaddrEther,
            Key::ArpSaddrIp,
        ],
        NamedSet::ArpByPort,
    );
    render_dispatch(
        out,
        view,
        base,
        &[Key::EtherSaddr, Key::ArpSaddrEther, Key::ArpSaddrIp],
        NamedSet::ArpByMac,
    );
    render_dispatch(out, view, base, &[Key::ArpSaddrIp], NamedSet::ArpByAddress);
}

/// Match `key` against `set` in `chain`: through it, for a verdict map, or accepting what
/// it holds. Nothing is matched while the set holds nothing.
fn render_dispatch(
    out: &mut Batch,
    view: &FixedView,
    chain: Chain,
    key: &'static [Key],
    set: NamedSet,
) {
    if !view.holds(set) {
        return;
    }
    if set.is_map() {
        out.rule(
            chain,
            vec![Expr::Vmap {
                key,
                map: set.name().into(),
            }],
        );
    } else {
        out.rule(chain, vec![Expr::lookup(key, set.name()), ACCEPT]);
    }
}

/// The sets and verdict maps rules match against, besides those of hostnames, limits and
/// reports. Rules never carry anonymous sets (`{ a, b }`): an update replaces such a set
/// along with its rule, and while the kernel commits the update, lookups in it can miss.
/// That briefly lets packets through checks, or denies established connections as from an
/// unknown source. A named set lives on: an update deletes the elements it doesn't hold
/// anymore and adds the new ones, which lookups of the others don't notice. Sets of ranges
/// (`flags interval`) can miss as well, so rules match ranges one prefix at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum NamedSet {
    /// Bridges of managed networks, for the inet table.
    InetBridges,
    /// Bridges of enforced networks, for the inet table.
    InetEnforcedBridges,
    /// Egress chains of IPv4 sources.
    Egress4,
    /// Egress chains of IPv6 sources.
    Egress6,
    /// Sources whose DNS lookups are limited to some names.
    NameLimited,
    /// Bridges of managed networks.
    BridgeBridges,
    MonitoredBridges,
    EnforcedBridges,
    /// Ports of managed containers on monitored networks.
    MonitoredPorts,
    /// Ports of managed containers on enforced networks.
    EnforcedPorts,
    /// ICC chains of sources, by port, address and MAC.
    SourcesByPort,
    /// The same, by address and MAC, for sources whose port isn't known.
    SourcesByMac,
    /// The same, by address, for sources without a MAC.
    SourcesByAddress,
    /// ARP sources may send, by port.
    ArpByPort,
    ArpByMac,
    ArpByAddress,
}

impl NamedSet {
    const ALL: [Self; 16] = [
        Self::InetBridges,
        Self::InetEnforcedBridges,
        Self::Egress4,
        Self::Egress6,
        Self::NameLimited,
        Self::BridgeBridges,
        Self::MonitoredBridges,
        Self::EnforcedBridges,
        Self::MonitoredPorts,
        Self::EnforcedPorts,
        Self::SourcesByPort,
        Self::SourcesByMac,
        Self::SourcesByAddress,
        Self::ArpByPort,
        Self::ArpByMac,
        Self::ArpByAddress,
    ];

    const fn table(self) -> Table {
        match self {
            Self::InetBridges
            | Self::InetEnforcedBridges
            | Self::Egress4
            | Self::Egress6
            | Self::NameLimited => Table::Inet,
            _ => Table::Bridge,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::InetBridges | Self::BridgeBridges => "bridges",
            Self::InetEnforcedBridges | Self::EnforcedBridges => "enforced_bridges",
            Self::MonitoredBridges => "monitored_bridges",
            Self::Egress4 => "egress4",
            Self::Egress6 => "egress6",
            Self::NameLimited => "name_limited",
            Self::MonitoredPorts => "monitored_ports",
            Self::EnforcedPorts => "enforced_ports",
            Self::SourcesByPort => "sources_by_port",
            Self::SourcesByMac => "sources_by_mac",
            Self::SourcesByAddress => "sources_by_address",
            Self::ArpByPort => "arp_by_port",
            Self::ArpByMac => "arp_by_mac",
            Self::ArpByAddress => "arp_by_address",
        }
    }

    /// The type of its elements, or keys.
    const fn key_type(self) -> &'static [KeyType] {
        match self {
            Self::InetBridges
            | Self::InetEnforcedBridges
            | Self::BridgeBridges
            | Self::MonitoredBridges
            | Self::EnforcedBridges
            | Self::MonitoredPorts
            | Self::EnforcedPorts => &[KeyType::Ifname],
            Self::Egress4 | Self::NameLimited | Self::SourcesByAddress | Self::ArpByAddress => {
                &[KeyType::Ipv4]
            }
            Self::Egress6 => &[KeyType::Ipv6],
            Self::SourcesByPort => &[KeyType::Ifname, KeyType::Ipv4, KeyType::Ether],
            Self::SourcesByMac => &[KeyType::Ipv4, KeyType::Ether],
            Self::ArpByPort => &[
                KeyType::Ifname,
                KeyType::Ether,
                KeyType::Ether,
                KeyType::Ipv4,
            ],
            Self::ArpByMac => &[KeyType::Ether, KeyType::Ether, KeyType::Ipv4],
        }
    }

    const fn is_map(self) -> bool {
        matches!(
            self,
            Self::Egress4
                | Self::Egress6
                | Self::SourcesByPort
                | Self::SourcesByMac
                | Self::SourcesByAddress
        )
    }

    fn declaration(self) -> SetDecl {
        let mut decl = SetDecl::set(self.table(), self.name(), self.key_type());
        decl.map = self.is_map();
        decl
    }
}

/// Add elements to a set, if there are any.
fn render_added(out: &mut Batch, decl: SetDecl, elements: Vec<Element>) {
    if !elements.is_empty() {
        out.push(Command::AddElements(decl, elements));
    }
}

/// Writes the hostname sets of an update.
struct HostSetUpdate<'a> {
    previous: &'a Installed,
    /// Taken out of `previous`, as they're moved to `installed`.
    previous_addresses: &'a mut HashMap<SetId, Vec<IpAddr>>,
    installed: &'a mut Installed,
    /// The sets the update has.
    sets: &'a mut Vec<SetId>,
}

impl HostSetUpdate<'_> {
    /// Sets have per-element timeouts: addresses expire when nothing renews them.
    ///
    /// An update empties the set and fills it with what Portcullis knows, except the first
    /// one after a restart, in rules the previous run left in place: Portcullis doesn't
    /// remember the addresses that run learned from DNS answers, but the set does, with the
    /// time each has left. Those are kept, to run out as they would have; the update renews
    /// the rest.
    ///
    /// A set that holds the same addresses as at the last update is left alone: DNS
    /// answers and Portcullis's own lookups renew its addresses in place meanwhile (see
    /// [`NftablesFirewall::update_host_addresses`]), so it holds them with the time they
    /// have left already.
    fn render<I>(&mut self, out: &mut Batch, set: &HostSet, ipv6: bool, addresses: impl Fn() -> I)
    where
        I: Iterator<Item = (IpAddr, Duration)>,
    {
        let id = SetId::Host(set.id, ipv6);
        let listed = match self.previous_addresses.remove(&id) {
            Some(written)
                if written
                    .iter()
                    .copied()
                    .eq(addresses().map(|(address, _)| address))
                    && self.previous.has_set(id) =>
            {
                written
            }
            _ => {
                let name = set.id.name(host_set_prefix(ipv6)).to_string();
                // Without a size, which the kernel would allocate room for up front (a
                // hash table for 8192 addresses is 256 KiB): it grows the set's table as
                // addresses come. How many a container gets for a hostname is bounded
                // before they reach the kernel (`MAX_ADDRESSES_PER_HOST`).
                let decl = SetDecl {
                    name: Cow::Owned(name.clone()),
                    flags: SetFlags {
                        dynamic: false,
                        timeout: true,
                    },
                    size: None,
                    ..SetDecl::set(
                        Table::Inet,
                        "",
                        if ipv6 {
                            &[KeyType::Ipv6]
                        } else {
                            &[KeyType::Ipv4]
                        },
                    )
                };
                out.push(Command::AddSet(decl.clone()));
                let timed = || {
                    addresses()
                        .map(|(address, timeout)| {
                            Element::of(&[Part::Address(address)]).with_timeout(timeout)
                        })
                        .collect()
                };
                if self.previous.kept && self.previous.has_set(id) {
                    // Adding doesn't renew the addresses the set holds already: that's done
                    // once the update is in place.
                    render_added(out, decl, timed());
                    self.installed.renewals.push(Renewal {
                        set: name,
                        ipv6,
                        addresses: addresses().collect(),
                    });
                } else {
                    out.push(Command::FlushSet(decl.clone()));
                    render_added(out, decl, timed());
                }
                addresses().map(|(address, _)| address).collect()
            }
        };
        self.installed.written.host_addresses.insert(id, listed);
        self.sets.push(id);
    }
}

/// Set how much longer each address stays in the set `name`, whether it is there already or
/// not; zero removes it.
///
/// Adding an element that exists doesn't renew its timeout (kernels before 6.10 never do,
/// later ones only when the timeout differs), so an address seen again would still expire
/// when it was first due. Each address is added, deleted and added again in one
/// transaction instead: the add before the delete makes sure there is something to delete,
/// and packets only ever see the set before or after, never without an address it keeps.
///
/// The firewall sends this as a netlink batch (see [`super::elements`]), not as a script;
/// tests record it as the script that does the same.
#[cfg(test)]
fn render_timeouts<I>(out: &mut Batch, name: &str, ipv6: bool, addresses: impl Fn() -> I)
where
    I: Iterator<Item = (IpAddr, Duration)>,
{
    let decl = SetDecl::set(
        Table::Inet,
        "",
        if ipv6 {
            &[KeyType::Ipv6]
        } else {
            &[KeyType::Ipv4]
        },
    );
    let decl = SetDecl {
        name: Cow::Owned(name.to_string()),
        ..decl
    };
    let timed = || {
        addresses()
            .map(|(address, timeout)| Element::of(&[Part::Address(address)]).with_timeout(timeout))
    };
    let added: Vec<_> = timed().collect();
    if added.is_empty() {
        return;
    }
    out.push(Command::AddElements(decl.clone(), added.clone()));
    out.push(Command::DeleteElements(decl.clone(), added));
    render_added(
        out,
        decl,
        timed()
            .filter(|element| element.timeout.is_some_and(|timeout| !timeout.is_zero()))
            .collect(),
    );
}

/// IPv4 and IPv6 ranges that aren't public, as prefixes.
static PRIVATE: LazyLock<[Vec<IpNet>; 2]> = LazyLock::new(|| {
    let parse = |ranges: &[&str]| {
        ranges
            .iter()
            .filter_map(|range| range.parse().ok())
            .collect()
    };
    [parse(&PRIVATE_V4), parse(&PRIVATE_V6)]
});

/// The rules of a `host:` rule (after `head`, which matches its addresses) for TCP and
/// UDP: those connections are marked and go to Portcullis, which checks the name they ask
/// for. Returns whether that covers all of `service`: other protocols have no name, and
/// are allowed by address alone.
fn render_name_rule(
    out: &mut Batch,
    chain: Chain,
    source: &Source,
    checks: NameChecks,
    service: Service,
    head: &[Expr],
) -> bool {
    let to = Match::new(source.address, chain);
    let (bits, queue) = if source.monitor {
        (
            checks.marks.check | checks.marks.monitor,
            Expr::Queue {
                num: checks.monitor,
                bypass: true,
            },
        )
    } else {
        (
            checks.marks.check,
            Expr::Queue {
                num: checks.enforce,
                bypass: false,
            },
        )
    };
    let mut rule = |service: Service| {
        let mut exprs = head.to_vec();
        to.service(service, &mut exprs);
        exprs.push(Expr::SetCtMark {
            keep: u32::MAX,
            set: bits,
        });
        exprs.push(queue.clone());
        out.rule(chain, exprs);
    };
    match service {
        Service::Any => {
            for protocol in [Protocol::Tcp, Protocol::Udp] {
                rule(Service::Protocol(protocol, None));
            }
            false
        }
        Service::Protocol(Protocol::Tcp | Protocol::Udp, _) => {
            rule(service);
            true
        }
        Service::Protocol(..) => false,
    }
}

/// The rules of connections whose names are checked (see `name_check`), in the inet table.
///
/// A `host:` rule marks the connection it allows (`check`) and hands its first packet to
/// Portcullis. Every later packet of a marked connection, both ways, goes to Portcullis too,
/// from the top of each base chain, before established traffic passes: one test of the
/// connection's mark for every other packet. Portcullis sends a packet back through the
/// hook with a packet mark that says how the check ended, and the rules here set the
/// connection's mark from it: cleared, the connection passes as any other; watched, only
/// its client's packets that carry data still go to Portcullis; denied, its packets are
/// dropped.
fn render_name_check(out: &mut Batch, bridges: &[ManagedBridge], options: Options) {
    let Some(checks) = options.name_checks else {
        return;
    };
    if bridges.is_empty() {
        return;
    }
    let bits = checks.marks;
    let mark = |mark| Expr::cmp(Key::Mark, Value::Mark(mark));
    let masked = |mask: u32, equal: bool, value: u32| Expr::Masked {
        key: Key::CtMark,
        mask: Value::Mark(mask),
        equal,
        value: Value::Mark(value),
    };
    let denied = Expr::SetCtMark {
        keep: !bits.all(),
        set: bits.denied,
    };
    for base in [Chain::Base(Table::Inet), Chain::Input, Chain::Output] {
        out.rule(
            base,
            vec![
                mark(NAME_ALLOWED_MARK),
                Expr::SetCtMark {
                    keep: !bits.all(),
                    set: 0,
                },
                ACCEPT,
            ],
        );
        out.rule(
            base,
            vec![
                mark(NAME_WATCH_MARK),
                Expr::SetCtMark {
                    keep: !(bits.check | bits.watch | bits.denied),
                    set: bits.watch,
                },
                ACCEPT,
            ],
        );
        // A connection is denied once it is open: TCP gets a reset, so the client doesn't
        // wait for a timeout.
        if options.deny == DenyAction::Reject {
            out.rule(
                base,
                vec![
                    mark(NAME_DENIED_MARK),
                    Expr::cmp(Key::L4proto, Value::Protocol(Protocol::Tcp, false)),
                    denied.clone(),
                    Expr::Reject { tcp_reset: true },
                ],
            );
        }
        out.rule(
            base,
            vec![mark(NAME_DENIED_MARK), denied.clone(), options.deny.expr()],
        );
        // The resets above go out with the connection's mark: the output hook only takes
        // connections still being checked.
        let tested = if base == Chain::Output {
            bits.check | bits.watch
        } else {
            bits.all()
        };
        out.rule(
            base,
            vec![
                masked(tested, false, 0),
                Expr::Verdict(Verdict::Jump(Chain::NameCheck)),
            ],
        );
    }
    render_name_chains(out, checks);
}

/// The chains name checks jump to from the base chains.
fn render_name_chains(out: &mut Batch, checks: NameChecks) {
    let bits = checks.marks;
    let masked = |mask: u32, value: u32| Expr::Masked {
        key: Key::CtMark,
        mask: Value::Mark(mask),
        equal: true,
        value: Value::Mark(value),
    };
    let check = Chain::NameCheck;
    let queue = Expr::Verdict(Verdict::Goto(Chain::NameQueue));
    out.rule(
        check,
        vec![
            masked(bits.denied, bits.denied),
            Expr::Verdict(Verdict::Drop),
        ],
    );
    out.rule(check, vec![masked(bits.check, bits.check), queue.clone()]);
    out.rule(
        check,
        vec![
            masked(bits.watch, bits.watch),
            Expr::cmp(Key::CtDirection, Value::Original),
            Expr::Verdict(Verdict::Goto(Chain::NameWatch)),
        ],
    );
    // Watched: only the client's packets with data. Without IP options (a header of 20
    // bytes), a TCP packet carries data when it is longer than its headers.
    let watch = Chain::NameWatch;
    let header_length = |value: u32| Expr::Masked {
        key: Key::Raw { offset: 0, bits: 8 },
        mask: Value::Number(0x0f),
        equal: true,
        value: Value::Number(value),
    };
    for offset in 5..=15_u16 {
        out.rule(
            watch,
            vec![
                header_length(5),
                Expr::Masked {
                    key: Key::Raw {
                        offset: 256,
                        bits: 8,
                    },
                    mask: Value::Number(0xf0),
                    equal: true,
                    value: Value::Number(u32::from(offset) << 4),
                },
                Expr::cmp(
                    Key::Raw {
                        offset: 16,
                        bits: 16,
                    },
                    Value::Range(20 + offset * 4 + 1, u16::MAX),
                ),
                queue.clone(),
            ],
        );
    }
    out.rule(watch, vec![header_length(5), ACCEPT]);
    out.rule(watch, vec![queue]);
    let chain = Chain::NameQueue;
    out.rule(
        chain,
        vec![
            masked(bits.monitor, bits.monitor),
            Expr::Queue {
                num: checks.monitor,
                bypass: true,
            },
        ],
    );
    out.rule(
        chain,
        vec![Expr::Queue {
            num: checks.enforce,
            bypass: false,
        }],
    );
}

/// How a rule matches destinations. The bridge table sees packets as sent. The inet table
/// sees them after Docker's DNAT has rewritten published ports of the host to the
/// container behind them, so it matches the destination the container asked for, as
/// connection tracking remembers it: a published port reached through the host is the
/// host's address and port, not another container on the same network.
struct Match {
    ipv6: bool,
    original: bool,
}

impl Match {
    const fn new(address: IpAddr, chain: Chain) -> Self {
        Self {
            ipv6: address.is_ipv6(),
            original: !matches!(chain, Chain::Icc(_)),
        }
    }

    /// The destination address, as a one-part key.
    const fn daddr(&self) -> &'static [Key] {
        match (self.original, self.ipv6) {
            (true, ipv6) => {
                if ipv6 {
                    &[Key::CtDaddr { ipv6: true }]
                } else {
                    &[Key::CtDaddr { ipv6: false }]
                }
            }
            (false, false) => &[Key::IpDaddr],
            (false, true) => &[Key::Ip6Daddr],
        }
    }

    fn to(&self, value: Value) -> Expr {
        let [key] = self.daddr() else {
            unreachable!("a destination is one key")
        };
        Expr::cmp(*key, value)
    }

    fn not_to(&self, value: Value) -> Expr {
        let [key] = self.daddr() else {
            unreachable!("a destination is one key")
        };
        Expr::not(*key, value)
    }

    fn dport(&self, protocol: Protocol, port: u16, out: &mut Vec<Expr>) {
        if self.original {
            out.push(Expr::cmp(Key::L4proto, Value::Protocol(protocol, false)));
            out.push(Expr::cmp(Key::CtProtoDst, Value::Range(port, port)));
        } else {
            out.push(Expr::cmp(Key::Dport(protocol), Value::Range(port, port)));
        }
    }

    /// What matches `service`; nothing for any traffic.
    fn service(&self, service: Service, out: &mut Vec<Expr>) {
        let Service::Protocol(protocol, ports) = service else {
            return;
        };
        match ports {
            Some(ports) if self.original => {
                out.push(Expr::cmp(
                    Key::L4proto,
                    Value::Protocol(protocol, self.ipv6),
                ));
                out.push(Expr::cmp(
                    Key::CtProtoDst,
                    Value::Range(ports.first, ports.last),
                ));
            }
            Some(ports) => out.push(Expr::cmp(
                Key::Dport(protocol),
                Value::Range(ports.first, ports.last),
            )),
            None => out.push(Expr::cmp(
                Key::L4proto,
                Value::Protocol(protocol, self.ipv6),
            )),
        }
    }
}

#[allow(clippy::too_many_lines)]
fn render_rule(
    plan: &Plan,
    source: &Source,
    chain: Chain,
    rule: &Rule,
    options: Options,
    out: &mut Batch,
) {
    let to = Match::new(source.address, chain);
    let icc = matches!(chain, Chain::Icc(_));
    let reason = if icc { "icc" } else { "egress" };
    let outcome = |outcome: Outcome| {
        let outcome = outcome.for_address(source.address);
        if icc { outcome } else { outcome.original() }
    };
    let allow = outcome(Outcome::allow(options, source.monitor, Some(reason)));
    let deny = |reason| outcome(Outcome::deny(options, source.monitor, reason));
    match *rule {
        // DNS traffic itself is reported from the DNS answers Portcullis inspects.
        Rule::AcceptDns {
            destination,
            protocol,
        } => {
            let mut exprs = Vec::with_capacity(4);
            if let Some(destination) = destination {
                exprs.push(to.to(Value::Address(destination)));
            }
            to.dport(protocol, DNS_PORT, &mut exprs);
            exprs.push(ACCEPT);
            out.rule(chain, exprs);
        }
        Rule::DenyDns { protocol } => {
            let mut exprs = Vec::with_capacity(2);
            to.dport(protocol, DNS_PORT, &mut exprs);
            decide(out, chain, exprs, deny("dns").snaplen(LOG_SNAPLEN_DNS));
        }
        // Only what leaves through a bridge: the chain also checks traffic to the host
        // (from the input hook, without an output interface), which can have a destination
        // in the subnet too, its broadcast address.
        Rule::AcceptPeers { subnet, gateway } => {
            let mut exprs = vec![to.to(Value::Network(subnet))];
            if let Some(gateway) = gateway {
                exprs.push(to.not_to(Value::Address(gateway)));
            }
            exprs.push(Expr::lookup(&[Key::Oifname], NamedSet::InetBridges.name()));
            exprs.push(ACCEPT);
            out.rule(chain, exprs);
            // Broadcast and multicast are never routed: leaving through a bridge, they are
            // bridged, and the ICC rules decided on them.
            if subnet.addr().is_ipv4() {
                for destination in &ICC_BROADCAST_V4 {
                    out.rule(
                        chain,
                        vec![
                            to.to(Value::Network(*destination)),
                            Expr::lookup(&[Key::Oifname], NamedSet::InetBridges.name()),
                            ACCEPT,
                        ],
                    );
                }
            }
        }
        Rule::AcceptNet(destination) => {
            decide(out, chain, vec![to.to(Value::Network(destination))], allow);
        }
        Rule::AcceptHost(destination) => {
            out.rule(chain, vec![to.to(Value::Address(destination)), ACCEPT]);
        }
        Rule::DenyNet(destination) => decide(
            out,
            chain,
            vec![to.to(Value::Network(destination))],
            deny(reason),
        ),
        Rule::Accept {
            destination,
            service,
        } => {
            let mut exprs = Vec::new();
            match destination {
                Destination::Net(destination) => exprs.push(to.to(Value::Network(destination))),
                Destination::Addr(destination) => exprs.push(to.to(Value::Address(destination))),
                Destination::Host { set: index, .. } => {
                    let Some(set) = plan.host_set(index) else {
                        return;
                    };
                    let prefix = if to.ipv6 {
                        SET_PREFIX_V6
                    } else {
                        SET_PREFIX_V4
                    };
                    exprs.push(Expr::lookup(to.daddr(), set.id.name(prefix).to_string()));
                }
                Destination::Any => {}
                Destination::Public => {
                    let [v4, v6] = &*PRIVATE;
                    let private = if to.ipv6 { v6 } else { v4 };
                    // One prefix at a time, not a set of ranges, see `NamedSet`.
                    for range in private {
                        exprs.push(to.not_to(Value::Network(*range)));
                    }
                    // The host's own addresses are local wherever they are: traffic to them
                    // goes to the input hook, or, to a published port, gets DNAT.
                    exprs.push(Expr::not(Key::FibDaddrType, Value::Local));
                    exprs.push(Expr::Masked {
                        key: Key::CtStatus,
                        mask: Value::Dnat,
                        equal: true,
                        value: Value::Number(0),
                    });
                }
            }
            if let (Destination::Host { .. }, Some(checks), false) =
                (destination, options.name_checks, icc)
                && render_name_rule(out, chain, source, checks, service, &exprs)
            {
                return;
            }
            to.service(service, &mut exprs);
            decide(out, chain, exprs, allow);
        }
    }
}

/// Puts rule updates in place over nfnetlink (see [`super::netlink`]).
pub struct NetlinkRunner {
    /// Opened at the first update, and again after one failed: answers of a batch that
    /// failed half way may still be queued.
    updates: Mutex<Option<NftSocket>>,
    /// The encoded batch, reused from one update to the next.
    buffer: Mutex<Vec<u8>>,
    /// For renewals of hostname sets, which come from DNS answers held meanwhile: they don't
    /// wait for an update.
    elements: Mutex<Option<(NftSocket, Vec<u8>, String)>>,
}

impl NetlinkRunner {
    pub fn new() -> Result<Self, FirewallError> {
        Ok(Self {
            updates: Mutex::new(Some(NftSocket::open().map_err(FirewallError::Netlink)?)),
            buffer: Mutex::new(Vec::new()),
            elements: Mutex::new(None),
        })
    }

    /// Send an encoded batch on the update socket; `describe` names the command of a
    /// message the kernel refused.
    fn send(
        &self,
        batch: &mut [u8],
        describe: impl Fn(Option<usize>) -> String,
    ) -> Result<(), FirewallError> {
        let mut guard = self.updates.lock().unwrap_or_else(PoisonError::into_inner);
        let socket = match &mut *guard {
            Some(socket) => socket,
            empty => empty.insert(NftSocket::open().map_err(FirewallError::Netlink)?),
        };
        socket.send_batch(batch).map_err(|refusal| {
            *guard = None;
            FirewallError::Refused {
                command: describe(refusal.message),
                error: refusal.error,
                reason: refusal.reason,
            }
        })
    }

    /// Dump the objects of `kind` of the managed table of `table`'s family.
    fn dump(&self, kind: u16, table: Table, each: impl FnMut(&[u8])) -> Result<(), FirewallError> {
        let mut guard = self.updates.lock().unwrap_or_else(PoisonError::into_inner);
        let socket = match &mut *guard {
            Some(socket) => socket,
            empty => empty.insert(NftSocket::open().map_err(FirewallError::Netlink)?),
        };
        let filter = |out: &mut netlink::Writer<'_>| {
            if kind == netlink::NFT_MSG_GETSET {
                out.string(netlink::NFTA_SET_TABLE, TABLE_NAME);
            }
        };
        socket
            .dump(kind, netlink::family(table), filter, each)
            .map_err(FirewallError::Netlink)
    }
}

/// How much of the buffer of encoded batches is kept from one update to the next.
const KEPT_BUFFER: usize = 1 << 20;

/// The text of a command, short enough for a log line.
fn short(command: &Command) -> String {
    const LONGEST: usize = 300;
    let mut text = command.to_string();
    if text.len() > LONGEST {
        let mut end = LONGEST;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

impl NftRunner for NetlinkRunner {
    fn run(&self, batch: &Batch) -> Result<(), FirewallError> {
        if tracing::enabled!(tracing::Level::TRACE) {
            trace!(script = %batch, "putting rules in place");
        }
        let mut buffer = self.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        let started = Instant::now();
        let origins = Encoder::new(&mut buffer).batch(batch);
        let encoded = started.elapsed();
        let result = self.send(&mut buffer, |message| {
            message
                .and_then(|message| origins.get(message))
                .and_then(|origin| batch.commands.get(*origin))
                .map_or_else(|| "the batch".to_string(), short)
        });
        debug!(
            encode = ?encoded,
            kernel = ?started.elapsed().saturating_sub(encoded),
            bytes = buffer.len(),
            "batch timings"
        );
        // Most updates are small: the room a large one (the first) took isn't kept.
        if buffer.capacity() > KEPT_BUFFER {
            *buffer = Vec::new();
        }
        result
    }

    fn run_encoded(&self, batch: &mut [u8]) -> Result<(), FirewallError> {
        self.send(batch, |message| {
            message.map_or_else(
                || "the saved batch".to_string(),
                |message| format!("message {message} of the saved batch"),
            )
        })
    }

    fn installed(&self) -> Result<Option<Found>, FirewallError> {
        let mut found = Found::default();
        for table in Table::ALL {
            let mut exists = false;
            self.dump(netlink::NFT_MSG_GETTABLE, table, |attributes| {
                exists |= netlink::string_attribute(attributes, netlink::NFTA_TABLE_NAME)
                    == Some(TABLE_NAME);
            })?;
            if !exists {
                return Ok(None);
            }
            self.dump(netlink::NFT_MSG_GETCHAIN, table, |attributes| {
                if netlink::string_attribute(attributes, netlink::NFTA_CHAIN_TABLE)
                    != Some(TABLE_NAME)
                {
                    return;
                }
                if let Some(name) = netlink::string_attribute(attributes, netlink::NFTA_CHAIN_NAME)
                {
                    let base = netlink::has_attribute(attributes, netlink::NFTA_CHAIN_HOOK);
                    found.chains.push((
                        Object {
                            table,
                            name: name.to_string(),
                        },
                        base,
                    ));
                }
            })?;
            self.dump(netlink::NFT_MSG_GETSET, table, |attributes| {
                if let Some(name) = netlink::string_attribute(attributes, netlink::NFTA_SET_NAME) {
                    found.sets.push(Object {
                        table,
                        name: name.to_string(),
                    });
                }
            })?;
        }
        Ok(Some(found))
    }

    fn set_timeouts(
        &self,
        sets: &[TimeoutSet<'_>],
        addresses: &[(IpAddr, Duration)],
    ) -> Result<(), FirewallError> {
        let mut guard = self.elements.lock().unwrap_or_else(PoisonError::into_inner);
        let (socket, buffer, name) = match &mut *guard {
            Some(open) => open,
            empty => empty.insert((
                NftSocket::open().map_err(FirewallError::Netlink)?,
                Vec::new(),
                String::new(),
            )),
        };
        encode_timeouts(buffer, name, TABLE_NAME, sets, addresses);
        let result = socket.send_batch(buffer);
        if result.is_err() {
            // Answers of a batch that failed half way may still be queued.
            *guard = None;
        }
        result.map_err(|refusal| FirewallError::Netlink(refusal.error))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::firewall::plan::HostSetId;
    use crate::firewall::test_support::{self, MockResolver};

    /// Puts nothing anywhere: what an update costs Portcullis, without the kernel.
    struct NullRunner;

    impl NftRunner for NullRunner {
        fn run(&self, _batch: &Batch) -> Result<(), FirewallError> {
            Ok(())
        }

        fn run_encoded(&self, _batch: &mut [u8]) -> Result<(), FirewallError> {
            Ok(())
        }

        fn installed(&self) -> Result<Option<Found>, FirewallError> {
            Ok(None)
        }

        fn set_timeouts(
            &self,
            _sets: &[TimeoutSet<'_>],
            _addresses: &[(IpAddr, Duration)],
        ) -> Result<(), FirewallError> {
            Ok(())
        }
    }

    /// `count` containers as `e2e/latency.sh` starts them, on 10 networks, each with a port.
    fn latency_state(count: usize) -> RuntimeState {
        use crate::model::{
            BridgePort, EgressRule, EgressTarget, IccAllowRule, IccMode, IccTarget,
        };
        use crate::pattern::NamePattern;
        let mut state = RuntimeState::default();
        for network in 0..10 {
            test_support::add_network(
                &mut state,
                &format!("net{network}"),
                &format!("10.{}.0.0/16", 200 + network),
                &format!("10.{}.0.1", 200 + network),
            );
        }
        let mut ports = HashMap::new();
        for index in 0..count {
            let network = index % 10;
            let address = format!("10.{}.{}.{}", 200 + network, index / 250, 2 + index % 250);
            let mut policy = test_support::policy(
                IccMode::AllowListed,
                vec![
                    EgressRule {
                        target: EgressTarget::IpCidr(test_support::net("198.51.100.3/32")),
                        services: vec![test_support::tcp(443), test_support::tcp(80)],
                    },
                    EgressRule {
                        target: EgressTarget::IpCidr(test_support::net("203.0.113.0/24")),
                        services: vec![test_support::tcp(8000)],
                    },
                    EgressRule {
                        target: EgressTarget::Hostname(NamePattern::host(&format!(
                            "bg{index}.example.com"
                        ))),
                        services: vec![test_support::tcp(443)],
                    },
                ],
            );
            policy.icc_allow = vec![IccAllowRule {
                target: IccTarget::Container(NamePattern::container(&format!(
                    "bg{}",
                    (index + 1) % count
                ))),
                services: vec![test_support::tcp(5432)],
            }];
            test_support::add_container(
                &mut state,
                &format!("{index:064x}"),
                &format!("bg{index}"),
                &[(&format!("net{network}"), &address, &[])],
                policy,
            );
            ports.insert(
                test_support::ip(&address),
                BridgePort {
                    name: format!("veth{index:07x}"),
                    index: u32::try_from(1000 + index).expect("index"),
                },
            );
        }
        state.set_ports(ports, HashSet::new());
        state
    }

    /// `latency_state(count)`, and every third container also has an IPv6 address, from the
    /// same port: two sources put that port into the sets of ports.
    fn dual_stack_state(count: usize) -> RuntimeState {
        use crate::model::{BridgePort, RuntimeStateAction};
        let mut all = latency_state(count);
        all.apply_action(RuntimeStateAction::UpsertNetwork {
            network: crate::model::Network {
                id: "net6".into(),
                name: "net6".to_string(),
                subnet: test_support::net("fd00:6::/64"),
                gateway: Some(test_support::ip("fd00:6::1")),
                ipv6: true,
                bridge: "br-net6".to_string(),
                monitor: false,
            },
        });
        let mut dual: HashMap<IpAddr, BridgePort> = HashMap::new();
        let containers: Vec<_> = all.containers().values().cloned().collect();
        for (index, mut container) in containers.into_iter().enumerate() {
            if index % 3 != 0 {
                continue;
            }
            let Some(port) = container.attachments.first().and_then(|attachment| {
                all.port(attachment.ip_address)
                    .known()
                    .map(|port| (*port).clone())
            }) else {
                continue;
            };
            let address = test_support::ip(&format!("fd00:6::{:x}", index + 2));
            container.attachments.push(crate::model::NetworkAttachment {
                network_id: "net6".into(),
                ip_address: address,
                mac_address: None,
                aliases: Vec::new(),
            });
            dual.insert(address, port);
            all.apply_action(RuntimeStateAction::CreateContainer {
                container: Box::new(container),
            });
        }
        let mut known: HashMap<IpAddr, BridgePort> = all
            .containers()
            .values()
            .flat_map(|container| &container.attachments)
            .filter_map(|attachment| {
                all.port(attachment.ip_address)
                    .known()
                    .map(|port| (attachment.ip_address, (*port).clone()))
            })
            .collect();
        known.extend(dual);
        all.set_ports(known, HashSet::new());
        all
    }

    /// One random change of `state`, to container `id` (as `all` has it) or to all of them;
    /// `next(n)` is a random number below `n`. Returns whether monitor mode is to change.
    fn change_at_random(
        state: &mut RuntimeState,
        all: &RuntimeState,
        id: &crate::model::ContainerId,
        ports: &HashMap<IpAddr, crate::model::BridgePort>,
        next: &mut impl FnMut(usize) -> usize,
    ) -> bool {
        use crate::model::{ConnectionLimit, RuntimeStateAction};
        match next(6) {
            0 => {
                state.apply_action(RuntimeStateAction::RemoveContainer {
                    container_id: id.clone(),
                });
            }
            1 => {
                if let Some(container) = all.containers().get(id) {
                    let mut container = container.clone();
                    container.policy.connection_limit = match next(3) {
                        0 => ConnectionLimit::Default,
                        1 => ConnectionLimit::Unlimited,
                        _ => ConnectionLimit::At(50 + u32::try_from(next(2)).expect("n")),
                    };
                    container.policy.new_connection_rate = (next(2) == 0).then_some(20);
                    if next(2) == 0 {
                        container.policy.domains = Some(Vec::new());
                    }
                    state.apply_action(RuntimeStateAction::CreateContainer {
                        container: Box::new(container),
                    });
                }
            }
            2 => {
                let known = ports
                    .iter()
                    .filter(|_| next(4) != 0)
                    .map(|(address, port)| (*address, port.clone()))
                    .collect();
                state.set_ports(known, HashSet::new());
            }
            3 => return true,
            4 => {
                state.quarantine(id);
            }
            _ => {}
        }
        false
    }

    /// Set elements kept from update to update (`SetElements::update`) are those built from
    /// scratch for each plan, and the changes each update writes take the sets from what the
    /// last one wrote to them: over random steps of containers coming and going, ports
    /// becoming known, monitor mode, limits and quarantine.
    #[test]
    fn keeps_set_elements_as_they_would_be_from_scratch() {
        use crate::model::BridgePort;
        let options = Options {
            connection_limit: Some(100),
            dns_query_queue: Some(9),
            ..OPTIONS
        };
        let all = dual_stack_state(40);
        let ids: Vec<_> = all.containers().keys().cloned().collect();
        let ports: HashMap<IpAddr, BridgePort> = all
            .containers()
            .values()
            .flat_map(|container| &container.attachments)
            .filter_map(|attachment| match all.port(attachment.ip_address) {
                crate::model::PortState::Known(port) => Some((attachment.ip_address, port.clone())),
                _ => None,
            })
            .collect();
        let mut random = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |below: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            usize::try_from(random % below as u64).expect("below")
        };
        let mut state = all.clone();
        let mut monitor_all = false;
        let mut slots = Slots::default();
        let mut kept = SetElements::default();
        // What the sets hold, as the changes written leave them.
        let mut sets: BTreeMap<ElementSet, BTreeSet<Element>> = BTreeMap::new();
        // Whether an element was put in by more than one source at some step.
        let mut shared = false;
        for step in 0..400 {
            let id = &ids[next(ids.len())];
            monitor_all ^= change_at_random(&mut state, &all, id, &ports, &mut next);
            let plan = Plan::build(&state, &mut MockResolver::default(), &[], monitor_all);
            slots = Slots::assign(&plan, &slots);
            let slot_of: Vec<usize> = plan.sources.iter().map(|source| slots.of(source)).collect();
            let changes = kept.update(&plan, options, &slot_of);
            for (set, elements) in &changes {
                let held = sets.entry(*set).or_default();
                for (element, added) in elements {
                    if *added {
                        assert!(
                            held.insert(*element),
                            "step {step}: added twice: {element:?}"
                        );
                    } else {
                        assert!(
                            held.remove(element),
                            "step {step}: deleted, absent: {element:?}"
                        );
                    }
                }
            }
            sets.retain(|_, held| !held.is_empty());
            let mut scratch = SetElements::default();
            scratch.update(&plan, options, &slot_of);
            assert_eq!(kept.counts, scratch.counts, "step {step}");
            let counted: BTreeMap<ElementSet, BTreeSet<Element>> = kept
                .counts
                .iter()
                .map(|(set, elements)| (*set, elements.keys().copied().collect()))
                .collect();
            assert_eq!(sets, counted, "step {step}");
            shared |= kept
                .counts
                .values()
                .any(|elements| elements.values().any(|count| *count > 1));
        }
        assert!(shared, "no element was put in by two sources");
    }

    /// How long an update that adds a container to `count` takes, without the kernel, as
    /// `Applier::apply` makes it: finding the ports among the host's interfaces (the new
    /// container's namespace ID asked for, the others known); and the owners of addresses
    /// updated, their file started; planning and rendering; up to the batch, with the
    /// directory told what to expect and the owners file written; and up to letting held
    /// packets through, with the directory updated. Planning alone is timed apart.
    /// `cargo test --release measure_ -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a test"]
    fn measure_updates_that_add_a_container() {
        use std::cell::Cell;
        let median = |times: &mut Vec<Duration>| {
            times.sort_unstable();
            times[times.len() / 2]
        };
        let directory =
            std::env::temp_dir().join(format!("portcullis-measure-{}", std::process::id()));
        for count in [50, 300] {
            let (mut state, links) = latency_state_with_links(count + 1);
            let mut without = state.clone();
            let last = format!("{count:064x}");
            without.apply_action(crate::model::RuntimeStateAction::RemoveContainer {
                container_id: last.into(),
            });
            let firewall = NftablesFirewall::new(NullRunner, OPTIONS);
            let sources = crate::directory::Directory::default();
            let mut owners = crate::owners::Owners::load(directory.join("owners")).expect("owners");
            let writer = crate::owners::OwnersWriter::spawn();
            let mut known = HashMap::default();
            let mut resolver = MockResolver::default();
            let (rendered, sent, released) = (Cell::new(None), Cell::new(None), Cell::new(None));
            let mut apply = |state: &mut RuntimeState, started: Instant| {
                let found = crate::rtnetlink::match_ports(
                    state,
                    &links,
                    &mut known,
                    |path: &std::path::Path| {
                        Ok(path
                            .file_name()
                            .and_then(|name| name.to_str()?.parse().ok()))
                    },
                );
                state.set_ports(found.ports, found.absent);
                let matched = started.elapsed();
                let _ = owners.update(state);
                writer.start(&mut owners);
                let owned = started.elapsed();
                firewall
                    .apply_with(
                        state,
                        &mut resolver,
                        &[],
                        false,
                        |plan| {
                            rendered.set(Some(started.elapsed()));
                            writer.wait();
                            sources.expect(plan);
                            sent.set(Some(started.elapsed()));
                        },
                        |plan| {
                            sources.update_then(plan, || {
                                released.set(Some(started.elapsed()));
                            });
                        },
                    )
                    .expect("apply");
                [matched, owned]
            };
            apply(&mut without, Instant::now());
            let mut times: [Vec<Duration>; 6] = Default::default();
            for _ in 0..200 {
                let started = Instant::now();
                let plan = Plan::build(&state, &mut MockResolver::default(), &[], false);
                times[0].push(started.elapsed());
                drop(plan);
                let [matched, owned] = apply(&mut state, Instant::now());
                times[1].push(matched);
                times[2].push(owned);
                for (times, at) in times[3..].iter_mut().zip([&rendered, &sent, &released]) {
                    times.push(at.take().expect("called"));
                }
                apply(&mut without, Instant::now());
            }
            let [plans, ports, owned, renders, batches, releases] = &mut times;
            let _ = std::io::Write::write_fmt(
                &mut std::io::stderr(),
                format_args!(
                    "{count} containers, adding one (medians): plan {:?}; from the start: \
                     ports {:?}, owners {:?}, rendered {:?}, to the batch {:?}, \
                     to the release {:?}\n",
                    median(plans),
                    median(ports),
                    median(owned),
                    median(renders),
                    median(batches),
                    median(releases),
                ),
            );
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// [`latency_state`] with each container in a namespace of its own, and the host's
    /// interfaces: a bridge per network, and each container's port on it.
    fn latency_state_with_links(count: usize) -> (RuntimeState, Vec<crate::rtnetlink::Link>) {
        use crate::rtnetlink::Link;
        let mut state = latency_state(count);
        let mut links: Vec<Link> = state
            .networks()
            .values()
            .enumerate()
            .map(|(index, network)| Link {
                index: u32::try_from(10 + index).expect("index"),
                name: network.bridge.clone(),
                ..Link::default()
            })
            .collect();
        let bridges: HashMap<crate::model::NetworkId, u32> = state
            .networks()
            .values()
            .zip(&links)
            .map(|(network, link)| (network.id.clone(), link.index))
            .collect();
        let containers: Vec<_> = state.containers().values().cloned().collect();
        for mut container in containers {
            let index = usize::from_str_radix(&container.id, 16).expect("index");
            let namespace = i32::try_from(index).expect("namespace");
            container.sandbox = Some(format!("/run/docker/netns/{namespace}"));
            let port = match state.port(container.attachments[0].ip_address) {
                crate::model::PortState::Known(port) => port.clone(),
                _ => unreachable!("every container has a port"),
            };
            links.push(Link {
                index: port.index,
                name: port.name,
                master: Some(bridges[&container.attachments[0].network_id]),
                peer_namespace: Some(namespace),
                peer_index: Some(2),
                veth: true,
                ..Link::default()
            });
            state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
                container: Box::new(container),
            });
        }
        links.sort_unstable_by_key(|link| link.index);
        (state, links)
    }

    const OPTIONS: Options = Options {
        deny: DenyAction::Drop,
        log_group: 7,
        log_allowed: LogAllowed::Never,
        dns_queue: None,
        source_queue: None,
        monitor_source_queue: None,
        connection_limit: None,
        dns_query_queue: None,
        name_checks: None,
    };

    fn render_with(state: &RuntimeState, options: Options, monitor_all: bool) -> String {
        let plan = Plan::build(
            state,
            &mut MockResolver::default(),
            &test_support::host_resolvers(),
            monitor_all,
        );
        let mut batch = Batch::default();
        render_apply_script(&plan, options, Some(&mut Installed::default()), &mut batch);
        batch.to_string()
    }

    fn render(state: &RuntimeState) -> String {
        render_with(state, OPTIONS, false)
    }

    const NAMES: Options = Options {
        deny: DenyAction::Reject,
        name_checks: Some(NameChecks {
            enforce: 8,
            monitor: 9,
            marks: CtMarkBits {
                monitor: 0x0010_0000,
                check: 0x0020_0000,
                watch: 0x0040_0000,
                denied: 0x0080_0000,
            },
        }),
        ..OPTIONS
    };

    #[test]
    fn hands_connections_through_host_rules_to_the_name_check() {
        let state = test_support::hostname_state();
        let script = render_with(&state, NAMES, false);
        let set = HostSetId::for_host("web", test_support::HOST).name(SET_PREFIX_V4);
        // Marked, and to the queue that drops what nothing reads.
        assert!(script.contains(&format!(
            "add rule inet portcullis egress0 ct original ip daddr @{set} meta l4proto tcp ct original proto-dst 443 ct mark set ct mark & 0xffffffff | 0x00200000 queue num 8\n"
        )), "{script}");
        // First in every base chain of the inet table: the verdicts, then the test of the
        // connection's mark; the output hook only takes connections being checked.
        for (base, tested) in [
            ("forward", "0xf00000"),
            ("input", "0xf00000"),
            ("output", "0x600000"),
        ] {
            let head = format!("add rule inet portcullis {base} ");
            let rules: Vec<&str> = script
                .lines()
                .filter_map(|line| line.strip_prefix(&head))
                .take(5)
                .collect();
            assert_eq!(
                rules,
                [
                    "meta mark 0x70630004 ct mark set ct mark & 0xff0fffff | 0x00000000 accept".to_string(),
                    "meta mark 0x70630005 ct mark set ct mark & 0xff1fffff | 0x00400000 accept".to_string(),
                    "meta mark 0x70630006 meta l4proto tcp ct mark set ct mark & 0xff0fffff | 0x00800000 reject with tcp reset".to_string(),
                    "meta mark 0x70630006 ct mark set ct mark & 0xff0fffff | 0x00800000 reject with icmpx admin-prohibited".to_string(),
                    format!("ct mark & {tested} != 0x0 jump name_check"),
                ],
                "{base}"
            );
        }
        // Monitored: to the queue that lets packets through.
        let monitored = render_with(&state, NAMES, true);
        assert!(
            monitored
                .contains("ct mark set ct mark & 0xffffffff | 0x00300000 queue num 9 bypass\n")
        );
        // Without name checks, host: rules allow by address.
        assert!(!render(&state).contains("queue num 8"));
    }

    #[test]
    fn empties_the_chains_of_name_checks_before_deleting_them() {
        let state = test_support::hostname_state();
        let plan = |state: &RuntimeState| {
            Plan::build(
                state,
                &mut MockResolver::default(),
                &test_support::host_resolvers(),
                false,
            )
        };
        let mut installed = render_apply_script(&plan(&state), NAMES, None, &mut Batch::default());
        let mut batch = Batch::default();
        render_apply_script(
            &plan(&RuntimeState::default()),
            NAMES,
            Some(&mut installed),
            &mut batch,
        );
        let script = batch.to_string();
        let position = |line: &str| {
            script
                .find(line)
                .unwrap_or_else(|| panic!("{line} in {script}"))
        };
        for chain in ["name_check", "name_watch", "name_queue"] {
            assert!(
                position(&format!("flush chain inet portcullis {chain}\n"))
                    < position("delete chain inet portcullis name_check"),
                "{chain}"
            );
        }
    }

    /// The de-duplicated log statement of a reported IPv4 decision, of the bridge table.
    fn log_rule(verdict: char, reason: &str) -> String {
        log_rule_keyed(
            verdict,
            reason,
            "ip saddr . ip daddr . meta l4proto . th dport",
        )
    }

    /// The same for an egress chain, which matches destinations before DNAT.
    fn egress_log_rule(verdict: char, reason: &str) -> String {
        log_rule_keyed(
            verdict,
            reason,
            "ip saddr . ct original ip daddr . meta l4proto . ct original proto-dst",
        )
    }

    fn log_rule_keyed(verdict: char, reason: &str, key: &str) -> String {
        let snaplen = if reason == "dns" { 512 } else { 128 };
        format!(
            "{key} != @logged4 add @logged4 {{ {key} }} log prefix \"pc:{verdict}:{reason}\" group 7 snaplen {snaplen}"
        )
    }

    /// The de-duplicated log statement of a reported frame decision.
    fn arp_log_rule(verdict: char, reason: &str) -> String {
        let key = "iifname . arp saddr ether . arp saddr ip";
        format!(
            "{key} != @announced add @announced {{ {key} }} log prefix \"pc:{verdict}:{reason}\" group 7 snaplen 128"
        )
    }

    fn frame_log_rule(verdict: char, reason: &str) -> String {
        let key = "iifname . ether saddr . ether type";
        format!(
            "{key} != @frames add @frames {{ {key} }} log prefix \"pc:{verdict}:{reason}\" group 7 snaplen 128"
        )
    }

    /// The rules reporting and deciding a frame of `head`, for `reason`.
    fn framed(head: &str, verdict: char, reason: &str, action: &str) -> String {
        reported(head, &frame_log_rule(verdict, reason), action)
    }

    /// The rules denying, or reporting, the frames of a selector in the bridge base chain.
    /// They drop whatever the deny action: a rejection would go to the address the sender
    /// claims, or can't be sent for frames that aren't IP.
    fn denied_frames(selector: &str, verdict: char) -> String {
        denied_frames_as(selector, verdict, "source")
    }

    /// `denied_frames`, with IPv4 and ARP reported with `reason`.
    fn denied_frames_as(selector: &str, verdict: char, reason: &str) -> String {
        let head = format!("add rule bridge portcullis prerouting {selector}");
        let action = if verdict == 'w' { "accept" } else { "drop" };
        [
            decided(&format!("{head} ether type ip"), verdict, reason, action),
            reported(
                &format!("{head} ether type arp"),
                &arp_log_rule(verdict, reason),
                action,
            ),
            framed(&head, verdict, "frame", action),
        ]
        .join("\n")
    }

    /// The rules of a reported decision: the log rule, the log rule for when its
    /// de-duplication set is full, then the verdict rule.
    fn decided(head: &str, verdict: char, reason: &str, action: &str) -> String {
        let log = if head.contains(" egress") {
            egress_log_rule(verdict, reason)
        } else {
            log_rule(verdict, reason)
        };
        reported(head, &log, action)
    }

    fn reported(head: &str, log: &str, action: &str) -> String {
        let (key, rest) = log.split_once(" add @").expect("dedup rule");
        let statement = rest.split_once("} ").expect("log statement").1;
        format!("{head} {log}\n{head} {key} limit rate 10/second {statement}\n{head} {action}")
    }

    fn has_line(script: &str, expected: &str) -> bool {
        script.lines().any(|line| line == expected)
    }

    /// Every expected entry is a line, or consecutive lines, of the script.
    fn assert_lines(script: &str, expected: &[String]) {
        for lines in expected {
            let found = if lines.contains('\n') {
                script.contains(&format!("{lines}\n"))
            } else {
                has_line(script, lines)
            };
            assert!(found, "missing:\n{lines}\nin:\n{script}");
        }
    }

    #[test]
    fn renders_layout() {
        let script = render(&test_support::hostname_state());
        let expected_head = "\
add table inet portcullis
add chain inet portcullis forward { type filter hook forward priority -1; policy accept; }
add chain inet portcullis input { type filter hook input priority -1; policy accept; }
add set inet portcullis logged4 { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 60s; size 65536; }
add set inet portcullis logged6 { type ipv6_addr . ipv6_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 60s; size 65536; }
add set inet portcullis bridges { type ifname; }
add set inet portcullis enforced_bridges { type ifname; }
add map inet portcullis egress4 { type ipv4_addr : verdict; }
add map inet portcullis egress6 { type ipv6_addr : verdict; }
add set inet portcullis name_limited { type ipv4_addr; }
add table bridge portcullis
add chain bridge portcullis prerouting { type filter hook prerouting priority -1; policy accept; }
add chain bridge portcullis input { type filter hook input priority -1; policy accept; }
add chain bridge portcullis forward { type filter hook forward priority -1; policy accept; }
add set bridge portcullis quarantined { type ifname; }
add set bridge portcullis logged4 { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 60s; size 65536; }
add set bridge portcullis frames { type ifname . ether_addr . ether_type; flags dynamic,timeout; timeout 60s; size 65536; }
add set bridge portcullis announced { type ifname . ether_addr . ipv4_addr; flags dynamic,timeout; timeout 60s; size 65536; }
add set bridge portcullis bridges { type ifname; }
add set bridge portcullis monitored_bridges { type ifname; }
add set bridge portcullis enforced_bridges { type ifname; }
add set bridge portcullis monitored_ports { type ifname; }
add set bridge portcullis enforced_ports { type ifname; }
add map bridge portcullis sources_by_port { type ifname . ipv4_addr . ether_addr : verdict; }
add map bridge portcullis sources_by_mac { type ipv4_addr . ether_addr : verdict; }
add map bridge portcullis sources_by_address { type ipv4_addr : verdict; }
add set bridge portcullis arp_by_port { type ifname . ether_addr . ether_addr . ipv4_addr; }
add set bridge portcullis arp_by_mac { type ether_addr . ether_addr . ipv4_addr; }
add set bridge portcullis arp_by_address { type ipv4_addr; }
add chain bridge portcullis limit_open
add chain bridge portcullis limit_open_monitor
add chain bridge portcullis limit_rate
add chain bridge portcullis limit_rate_monitor
add chain bridge portcullis arp_check
add chain bridge portcullis arp_check_monitor
";
        assert!(
            script.starts_with(expected_head),
            "unexpected head:\n{script}"
        );
        assert_lines(
            &script,
            &[
                "add map inet portcullis egress4 { type ipv4_addr : verdict; elements = { 172.18.0.2 : goto egress0 }; }".into(), "add rule inet portcullis forward iifname @bridges ip saddr vmap @egress4".into(),
                // Traffic to the host follows the same rules.
                "add rule inet portcullis input ct state established accept".into(),
                // ICMP errors only from an end of the connection they are about.
                "add rule inet portcullis egress0 ct state related ct original ip saddr 172.18.0.2 accept".into(),
                "add rule inet portcullis egress0 ct state related ct reply ip saddr 172.18.0.2 accept".into(),
                "add rule inet portcullis input iifname @bridges ip saddr vmap @egress4".into(),
                "add rule inet portcullis input iifname @enforced_bridges drop".into(),
                "add set inet portcullis enforced_bridges { type ifname; elements = { \"br-net0\" }; }".into(),
                // The gateway is the host: traffic to it follows the egress rules. So does
                // anything else the host receives, such as broadcast to the subnet: only
                // what leaves through a bridge is for other containers.
                "add rule inet portcullis egress0 ct original ip daddr 172.18.0.0/16 ct original ip daddr != 172.18.0.1 oifname @bridges accept".into(),
                // Broadcast and multicast leaving through a bridge are bridged (with
                // br_netfilter): the ICC rules decided on them.
                "add rule inet portcullis egress0 ct original ip daddr 255.255.255.255/32 oifname @bridges accept\nadd rule inet portcullis egress0 ct original ip daddr 224.0.0.0/4 oifname @bridges accept".into(),
                // Reported by the bridge table already.
                "add rule inet portcullis forward iifname @enforced_bridges drop".into(),
                decided("add rule inet portcullis egress0", 'd', "egress", "drop"),
                "add set bridge portcullis bridges { type ifname; elements = { \"br-net0\" }; }".into(),
                "add rule bridge portcullis prerouting meta ibrname != @bridges accept".into(),
                "add map bridge portcullis sources_by_mac { type ipv4_addr . ether_addr : verdict; elements = { 172.18.0.2 . 02:42:ac:12:00:02 : goto icc0 }; }".into(), "add rule bridge portcullis prerouting ip saddr . ether saddr vmap @sources_by_mac".into(),
                // ARP may only announce the container's own address and MAC.
                "add set bridge portcullis arp_by_mac { type ether_addr . ether_addr . ipv4_addr; elements = { 02:42:ac:12:00:02 . 02:42:ac:12:00:02 . 0.0.0.0, 02:42:ac:12:00:02 . 02:42:ac:12:00:02 . 172.18.0.2 }; }".into(), "add rule bridge portcullis prerouting ether saddr . arp saddr ether . arp saddr ip @arp_by_mac accept".into(),
                // Everything else is denied: IPv4 and ARP as a source that isn't the
                // sender's, other frames (IPv6, VLAN tags) as frames.
                denied_frames("meta ibrname @enforced_bridges", 'd'),
                // Traffic from one container to another must be addressed to their
                // network, one prefix at a time.
                "add rule bridge portcullis forward meta ibrname \"br-net0\" ip daddr 172.18.0.0/16 accept\nadd rule bridge portcullis forward meta ibrname \"br-net0\" ip daddr 255.255.255.255/32 accept\nadd rule bridge portcullis forward meta ibrname \"br-net0\" ip daddr 224.0.0.0/4 accept".into(),
                decided("add rule bridge portcullis forward meta ibrname \"br-net0\" ether type ip", 'd', "icc", "drop"),
                // Established traffic passes once its source checked out.
                "add rule bridge portcullis icc0 ct state established accept\nadd rule bridge portcullis icc0 ct state related ct original ip saddr 172.18.0.2 accept\nadd rule bridge portcullis icc0 ct state related ct reply ip saddr 172.18.0.2 accept\nadd rule bridge portcullis icc0 ip daddr 172.18.0.1 accept".into(),
                decided("add rule bridge portcullis icc0 ip daddr 172.18.0.0/16", 'd', "icc", "drop"),
                // Broadcast and multicast reach every container on the bridge.
                decided("add rule bridge portcullis icc0 ip daddr 255.255.255.255/32", 'd', "icc", "drop"),
                decided("add rule bridge portcullis icc0 ip daddr 224.0.0.0/4", 'd', "icc", "drop"),
            ],
        );
        // nothing for families without sources
        assert!(!script.contains("ip6 saddr vmap"));
        // No anonymous sets, nor sets of ranges: lookups in them can miss while an update
        // is committed.
        for line in script.lines().filter(|line| line.starts_with("add rule")) {
            assert!(!line.contains(" { ") || line.contains(" add @"), "{line}");
        }
        assert!(!script.contains("interval"), "{script}");
    }

    #[test]
    fn holds_unknown_sources_of_enforced_networks() {
        let options = Options {
            source_queue: Some(9),
            ..OPTIONS
        };
        let script = render_with(&test_support::hostname_state(), options, false);
        let expected = [
            denied_frames_as("meta ibrname @enforced_bridges meta mark 0x70630001", 'd', "source:held"),
            "add rule bridge portcullis prerouting meta ibrname @enforced_bridges ether type ip queue num 9".to_string(),
            "add rule bridge portcullis prerouting meta ibrname @enforced_bridges ether type arp queue num 9".to_string(),
            denied_frames("meta ibrname @enforced_bridges", 'd'),
        ]
        .join("\n");
        assert!(script.contains(&format!("{expected}\n")), "{script}");
        // No bypass: without Portcullis, such packets aren't let through.
        assert!(!script.contains("bypass"), "{script}");

        // Monitor mode lets them through, reported.
        let monitored = render_with(&test_support::hostname_state(), options, true);
        assert!(!monitored.contains("queue num 9"), "{monitored}");
    }

    #[test]
    fn denies_arp_that_carries_more_than_arp() {
        let script = render(&test_support::hostname_state());
        // Checked before ARP is accepted by its sender.
        let jump = "add rule bridge portcullis prerouting meta ibrname @enforced_bridges ether type arp jump arp_check";
        let accepted = script.find("@arp_by_").expect("ARP accepted by sender");
        assert!(
            script.find(jump).is_some_and(|at| at < accepted),
            "{script}"
        );
        assert!(
            script.contains("add chain bridge portcullis arp_check\n"),
            "{script}"
        );
        for malformed in [
            "arp htype != 1",
            "arp ptype != ip",
            "arp hlen != 6",
            "arp plen != 4",
            "arp operation != 1-2",
            "meta length != 28 meta length != 46",
            "meta length 46 @nh,224,128 != 0",
            "meta length 46 @nh,352,16 != 0",
        ] {
            let head = format!("add rule bridge portcullis arp_check {malformed}");
            assert!(
                script.contains(&framed(&head, 'd', "frame", "drop")),
                "{malformed}: {script}"
            );
        }
        // Reported only, on networks in monitor mode.
        let monitored = render_with(&test_support::hostname_state(), OPTIONS, true);
        assert!(
            monitored
                .contains("meta ibrname @monitored_bridges ether type arp jump arp_check_monitor"),
            "{monitored}"
        );
        assert!(
            monitored.contains(&framed(
                "add rule bridge portcullis arp_check_monitor arp htype != 1",
                'w',
                "frame",
                "accept"
            )),
            "{monitored}"
        );
    }

    #[test]
    fn holds_unknown_sources_of_monitored_networks_failing_open() {
        let options = Options {
            source_queue: Some(9),
            monitor_source_queue: Some(10),
            ..OPTIONS
        };
        let script = render_with(&test_support::hostname_state(), options, true);
        let expected = [
            denied_frames_as("meta ibrname @monitored_bridges meta mark 0x70630001", 'w', "source:held"),
            "add rule bridge portcullis prerouting meta ibrname @monitored_bridges ether type ip queue num 10 bypass".to_string(),
            "add rule bridge portcullis prerouting meta ibrname @monitored_bridges ether type arp queue num 10 bypass".to_string(),
            denied_frames("meta ibrname @monitored_bridges", 'w'),
        ]
        .join("\n");
        assert!(script.contains(&format!("{expected}\n")), "{script}");
        assert!(!script.contains("queue num 9"), "{script}");
    }

    /// The chains a script creates or keeps, without the base chains.
    fn chains(script: &str) -> BTreeSet<&str> {
        script
            .lines()
            .filter_map(|line| line.strip_prefix("add chain "))
            .filter(|chain| !chain.contains('{'))
            .collect()
    }

    #[test]
    fn updates_rules_without_recreating_tables() {
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        for state in [
            test_support::icc_state(),
            test_support::hostname_state(),
            test_support::icc_state(),
        ] {
            firewall
                .apply(&state, &mut resolver, &[], false)
                .expect("apply");
        }
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let [first, second, third] = scripts.as_slice() else {
            panic!("expected three scripts");
        };
        // The first update clears what another run may have left.
        assert!(first.starts_with("add table inet portcullis\ndelete table inet portcullis\n"));
        for script in [second, third] {
            // Deleting a table or base chain would drop every packet held in its queues.
            assert!(!script.contains("delete table"), "{script}");
            assert!(!script.contains("delete chain inet portcullis forward"));
            assert!(!script.contains("delete chain inet portcullis input"));
            assert!(!script.contains("delete chain bridge portcullis prerouting"));
            assert!(!script.contains("delete chain bridge portcullis input"));
            assert!(!script.contains("delete chain bridge portcullis forward"));
        }

        // What the previous update created and this one doesn't need is removed; the rest
        // stays, rewritten where its rules changed.
        let removed: Vec<&str> = second
            .lines()
            .filter_map(|line| line.strip_prefix("delete chain "))
            .collect();
        assert_ne!(removed, [] as [&str; 0]);
        for chain in removed {
            assert!(chains(first).contains(chain), "{chain}:\n{first}");
            assert!(!chains(second).contains(chain), "{chain}:\n{second}");
            assert!(
                second.contains(&format!("flush chain {chain}\ndelete chain {chain}\n")),
                "{chain} not removed:\n{second}"
            );
        }
        assert!(!second.contains("delete set"), "{second}");

        // Same for host sets.
        let set = second
            .lines()
            .filter_map(|line| line.strip_prefix("add set "))
            .filter_map(|rest| rest.split(" {").next())
            .find(|name| name.contains("pc_h4_"))
            .expect("host set");
        assert!(third.contains(&format!("delete set {set}\n")), "{third}");
    }

    /// A removed container's elements go, the map emptied and filled again without them,
    /// then its chains (slot `a`); the other container's (slot `b`) stay.
    /// The container at 172.18.0.2, with chains of slot `a`, was removed, and the one at
    /// 172.18.0.3 kept.
    fn assert_removed(removed: &str, a: usize) {
        // Its map element is deleted before its chain, which it leads to.
        let deleted = "delete element inet portcullis egress4 { 172.18.0.2 }\n";
        let chain = format!(
            "flush chain inet portcullis egress{a}\ndelete chain inet portcullis egress{a}\n"
        );
        let (Some(deleted), Some(chain)) = (removed.find(deleted), removed.find(&chain)) else {
            panic!("{removed}");
        };
        assert!(deleted < chain, "{removed}");
        // The others stay as they are.
        assert!(!removed.contains("flush map"), "{removed}");
        assert!(!removed.contains("172.18.0.3 :"), "{removed}");
    }

    #[test]
    fn writes_only_the_chains_whose_rules_changed() {
        use crate::model::{IccMode, RuntimeStateAction};

        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let mut state = RuntimeState::default();
        test_support::add_network(&mut state, "net", "172.18.0.0/16", "172.18.0.1");
        let add = |state: &mut RuntimeState, name: &str, address: &str| {
            test_support::add_container(
                state,
                name,
                name,
                &[("net", address, &[])],
                test_support::policy(IccMode::Deny, vec![test_support::host_egress()]),
            );
        };
        add(&mut state, "a", "172.18.0.2");
        add(&mut state, "b", "172.18.0.3");
        let mut apply = |state: &RuntimeState| {
            firewall
                .apply(state, &mut resolver, &[], false)
                .expect("apply");
        };
        apply(&state);
        add(&mut state, "c", "172.18.0.4");
        apply(&state);
        state.apply_action(RuntimeStateAction::RemoveContainer {
            container_id: "a".to_string().into(),
        });
        apply(&state);
        // The same state again puts nothing in place.
        apply(&state);
        // A network without containers: the update changes none of the containers' rules.
        test_support::add_network(&mut state, "other", "172.30.0.0/16", "172.30.0.1");
        apply(&state);
        add(&mut state, "d", "172.18.0.5");
        apply(&state);

        let scripts = firewall.runner.scripts.lock().expect("lock");
        let [first, added, removed, unchanged, reused] = scripts.as_slice() else {
            panic!("expected five scripts");
        };
        let written = |script: &str, chain: &str| {
            script.contains(&format!("add chain {chain}\nflush chain {chain}\n"))
        };
        // The slot of each of the first two containers, which come in no particular order.
        let (a, b) = if first.contains("172.18.0.2 : goto egress0") {
            (0, 1)
        } else {
            (1, 0)
        };
        // A new container gets chains of its own, and elements in the maps leading to
        // them; the others keep theirs, untouched.
        assert!(written(added, "inet portcullis egress2"), "{added}");
        assert!(written(added, "bridge portcullis icc2"), "{added}");
        assert!(
            has_line(
                added,
                "add map inet portcullis egress4 { type ipv4_addr : verdict; elements = { 172.18.0.4 : goto egress2 }; }"
            ),
            "{added}"
        );
        for chain in ["egress0", "egress1", "icc0", "icc1"] {
            assert!(!added.contains(&format!("portcullis {chain}\n")), "{added}");
            assert!(!added.contains(&format!("goto {chain}")), "{added}");
        }
        assert!(!added.contains("flush map"), "{added}");
        assert_removed(removed, a);
        assert!(
            !removed.contains(&format!("flush chain inet portcullis egress{b}")),
            "{removed}"
        );
        // Nothing of the containers changed: nothing of theirs is written.
        assert!(
            !unchanged.contains("chain inet portcullis egress"),
            "{unchanged}"
        );
        assert!(
            !unchanged.contains("chain bridge portcullis icc"),
            "{unchanged}"
        );
        for set in [
            "inet portcullis egress4",
            "bridge portcullis sources_by_mac",
        ] {
            let touched = |line: &str| line.contains(set) && !line.ends_with("verdict; }");
            assert!(!unchanged.lines().any(touched), "{unchanged}");
        }
        // The next container takes the free slot.
        assert!(
            written(reused, &format!("inet portcullis egress{a}")),
            "{reused}"
        );
        assert!(
            has_line(
                reused,
                &format!(
                    "add map inet portcullis egress4 {{ type ipv4_addr : verdict; elements = {{ 172.18.0.5 : goto egress{a} }}; }}"
                )
            ),
            "{reused}"
        );
    }

    #[test]
    fn deletes_a_limit_once_no_rule_uses_it() {
        use crate::model::{BridgePort, ConnectionLimit};
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let mut state = test_support::icc_state();
        let mut web = state.containers().get("abc").cloned().expect("web");
        web.policy.connection_limit = ConnectionLimit::At(100);
        state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(web.clone()),
        });
        state.set_ports(
            HashMap::from([(
                test_support::ip("172.18.0.2"),
                BridgePort {
                    name: "veth-web".into(),
                    index: 7,
                },
            )]),
            HashSet::new(),
        );
        firewall
            .apply(&state, &mut resolver, &[], false)
            .expect("apply");
        web.policy.connection_limit = ConnectionLimit::Unlimited;
        state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(web),
        });
        firewall
            .apply(&state, &mut resolver, &[], false)
            .expect("apply");
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let last = scripts.last().expect("script");
        let deleted = last
            .find("delete set bridge portcullis conns100")
            .expect("deleted");
        let unused = last
            .find("flush chain bridge portcullis prerouting")
            .expect("rewritten");
        assert!(unused < deleted, "{last}");
    }

    #[test]
    fn keeps_the_count_of_a_limit_its_ports_move_to_monitor_mode_under() {
        use crate::model::{BridgePort, ConnectionLimit};
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let mut state = test_support::icc_state();
        let mut web = state.containers().get("abc").cloned().expect("web");
        web.policy.connection_limit = ConnectionLimit::At(100);
        state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(web),
        });
        state.set_ports(
            HashMap::from([(
                test_support::ip("172.18.0.2"),
                BridgePort {
                    name: "veth-web".into(),
                    index: 7,
                },
            )]),
            HashSet::new(),
        );
        firewall
            .apply(&state, &mut resolver, &[], false)
            .expect("apply");
        // The same limit, now in monitor mode: counted in the same set, which stays.
        firewall
            .apply(&state, &mut resolver, &[], true)
            .expect("apply");
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let last = scripts.last().expect("script");
        assert!(
            !last.contains("delete set bridge portcullis conns100"),
            "{last}"
        );
        assert!(
            last.contains("delete set bridge portcullis ports_conns100\n"),
            "{last}"
        );
    }

    #[test]
    fn spreads_the_addresses_of_a_network_over_the_low_bits_of_their_hashes() {
        use std::hash::BuildHasher as _;
        let hasher = FastHash::default();
        for network in ["172.18.0.0", "10.200.0.0"] {
            let base = u32::from(network.parse::<std::net::Ipv4Addr>().expect("network"));
            let buckets: HashSet<u64> = (0..2000)
                .map(|offset| {
                    let address = IpAddr::from(std::net::Ipv4Addr::from(base + offset));
                    hasher.hash_one(address) & 0xfff
                })
                .collect();
            // 2000 addresses in 4096 buckets: about 1590 distinct ones if spread evenly.
            assert!(buckets.len() > 1400, "{network}: {} buckets", buckets.len());
        }
    }

    #[test]
    fn deletes_an_element_once_nothing_puts_it_in() {
        let port = Element::of(&[Part::Ifname("veth1")]);
        let set = ElementSet::Named(NamedSet::EnforcedPorts);
        let mut counts = BTreeMap::new();
        let mut changes = ElementChanges::new();
        // Two sources put it in: added once.
        SetElements::add(&mut counts, &mut changes, set, port);
        SetElements::add(&mut counts, &mut changes, set, port);
        assert_eq!(
            changes,
            BTreeMap::from([(set, BTreeMap::from([(port, true)]))])
        );
        let elements = SetElements {
            counts: counts.clone(),
            ..SetElements::default()
        };
        let mut batch = Batch::default();
        elements.render(&mut batch, Some(&changes));
        assert_eq!(
            batch.to_string(),
            "add set bridge portcullis enforced_ports { type ifname; elements = { \"veth1\" }; }\n"
        );
        // One takes it out: still there.
        let mut changes = ElementChanges::new();
        SetElements::remove(&mut counts, &mut changes, set, port);
        assert!(changes.is_empty());
        // Taken out and put back in the same update: nothing to write.
        SetElements::remove(&mut counts, &mut changes, set, port);
        SetElements::add(&mut counts, &mut changes, set, port);
        assert!(changes.is_empty());
        // The last one takes it out: deleted.
        SetElements::remove(&mut counts, &mut changes, set, port);
        assert!(counts.is_empty());
        let mut batch = Batch::default();
        SetElements::default().render(&mut batch, Some(&changes));
        assert_eq!(
            batch.to_string(),
            "delete element bridge portcullis enforced_ports { \"veth1\" }\n"
        );
    }

    #[test]
    fn writes_base_chains_and_sets_only_when_they_change() {
        use crate::model::IccMode;

        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let mut state = RuntimeState::default();
        test_support::add_network(&mut state, "net", "172.18.0.0/16", "172.18.0.1");
        let add = |state: &mut RuntimeState, name: &str, address: &str, icc: IccMode| {
            test_support::add_container(
                state,
                name,
                name,
                &[("net", address, &[])],
                test_support::policy(icc, Vec::new()),
            );
        };
        add(&mut state, "a", "172.18.0.2", IccMode::Allow);
        let mut apply = |state: &RuntimeState| {
            firewall
                .apply(state, &mut resolver, &[], false)
                .expect("apply");
        };
        apply(&state);
        add(&mut state, "b", "172.18.0.3", IccMode::Allow);
        apply(&state);
        // Its traffic to other containers now goes through ICC rules of its own.
        add(&mut state, "a", "172.18.0.2", IccMode::Deny);
        apply(&state);
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let [_, added, changed] = scripts.as_slice() else {
            panic!("expected three scripts");
        };
        for script in [added, changed] {
            // The tables, base chains and sets are there already, and the base chains'
            // rules stay the same while the networks do.
            for line in script.lines() {
                assert!(!line.starts_with("add table"), "{script}");
                assert!(!line.ends_with("verdict; }"), "{script}");
                assert!(!line.contains("portcullis logged4 {"), "{script}");
                assert!(!line.contains("portcullis forward"), "{script}");
                assert!(!line.contains("portcullis prerouting"), "{script}");
                assert!(!line.contains("portcullis input"), "{script}");
            }
        }
        // A new container: its chain, and its elements, added to those there.
        assert_lines(
            added,
            &["add map bridge portcullis sources_by_mac { type ipv4_addr . ether_addr : verdict; elements = { 172.18.0.3 . 02:42:ac:12:00:03 : accept }; }".into()],
        );
        assert!(!added.contains("delete element"), "{added}");
        // A verdict that changed: the element is deleted and added again, in one step.
        assert!(
            changed.contains(
                "delete element bridge portcullis sources_by_mac { 172.18.0.2 . 02:42:ac:12:00:02 }\n\
                 add map bridge portcullis sources_by_mac { type ipv4_addr . ether_addr : verdict; elements = { 172.18.0.2 . 02:42:ac:12:00:02 : goto icc"
            ),
            "{changed}"
        );
        assert!(!changed.contains("172.18.0.3 . "), "{changed}");
        assert!(!changed.contains("flush map"), "{changed}");
    }

    #[test]
    fn writes_a_chain_again_when_what_it_is_written_from_changes() {
        use crate::model::{IccMode, RuntimeStateAction};

        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let mut state = RuntimeState::default();
        test_support::add_network(&mut state, "net", "172.18.0.0/16", "172.18.0.1");
        test_support::add_container(
            &mut state,
            "a",
            "a",
            &[("net", "172.18.0.2", &[])],
            test_support::policy(IccMode::Deny, vec![test_support::host_egress()]),
        );
        let mut apply = |state: &RuntimeState| {
            firewall
                .apply(state, &mut resolver, &[], false)
                .expect("apply");
        };
        apply(&state);
        // Its hostname set is named after the container: renamed, the rule uses another.
        state.apply_action(RuntimeStateAction::RenameContainer {
            container_id: "a".to_string().into(),
            name: "renamed".to_string(),
        });
        apply(&state);
        // Other rules.
        test_support::add_container(
            &mut state,
            "a",
            "renamed",
            &[("net", "172.18.0.2", &[])],
            test_support::policy(IccMode::Deny, vec![]),
        );
        apply(&state);

        let scripts = firewall.runner.scripts.lock().expect("lock");
        let [first, renamed, changed] = scripts.as_slice() else {
            panic!("expected three scripts");
        };
        let chain = "inet portcullis egress0";
        let written =
            |script: &str| script.contains(&format!("add chain {chain}\nflush chain {chain}\n"));
        let rules = |script: &str| {
            script
                .lines()
                .filter(|line| line.starts_with(&format!("add rule {chain} ")))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert!(written(first), "{first}");
        assert!(written(renamed), "{renamed}");
        assert!(written(changed), "{changed}");
        assert_ne!(rules(first), rules(renamed));
        assert!(rules(changed).len() < rules(renamed).len(), "{changed}");
    }

    #[test]
    fn writes_hostname_sets_only_when_their_addresses_change() {
        /// Resolves every name to the addresses it holds.
        struct Answers(Vec<IpAddr>);
        impl HostResolver for Answers {
            fn default_hold(&self) -> Duration {
                test_support::HOLD
            }
            fn addresses(
                &mut self,
                _container: &str,
                _host: &str,
                hold: Duration,
            ) -> Vec<(IpAddr, Duration)> {
                self.0.iter().map(|address| (*address, hold)).collect()
            }
            fn looked_up_before(&self, _host: &str) -> bool {
                true
            }
        }

        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let state = test_support::hostname_state();
        // Another container, for an update that changes something but the set.
        let mut more = state.clone();
        test_support::add_container(
            &mut more,
            "more",
            "more",
            &[("net0", "172.18.0.9", &[])],
            crate::model::ContainerPolicy::default(),
        );
        let mut answers = Answers(vec![test_support::ip("1.1.1.1")]);
        let name = Plan::build(&state, &mut answers, &[], false)
            .host_set(0)
            .expect("host set")
            .id
            .name(SET_PREFIX_V4)
            .to_string();
        for (state, addresses) in [
            (&state, &["1.1.1.1"][..]),
            (&more, &["1.1.1.1"]),
            (&more, &["1.1.1.1", "1.0.0.1"]),
        ] {
            answers.0 = addresses.iter().map(|a| test_support::ip(a)).collect();
            firewall
                .apply(state, &mut answers, &[], false)
                .expect("apply");
        }
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let [first, same, changed] = scripts.as_slice() else {
            panic!("expected three scripts");
        };
        let set = format!("inet portcullis {name}");
        assert!(
            first.contains(&format!(
                "flush set {set}\nadd set {set} {{ type ipv4_addr; flags timeout; elements = {{ 1.1.1.1 timeout 3600s }}; }}\n"
            )),
            "{first}"
        );
        // DNS answers and Portcullis's own lookups renew the addresses in the set.
        assert!(!same.contains(&set), "{same}");
        assert!(
            changed.contains(&format!(
                "flush set {set}\nadd set {set} {{ type ipv4_addr; flags timeout; elements = {{ 1.1.1.1 timeout 3600s, 1.0.0.1 timeout 3600s }}; }}\n"
            )),
            "{changed}"
        );
    }

    #[test]
    fn puts_nothing_in_place_when_the_rules_stay_the_same() {
        use crate::model::{Container, RuntimeStateAction};

        /// Resolves every name to 1.1.1.1, for as long as `left` says.
        struct Answers {
            left: Duration,
        }
        impl HostResolver for Answers {
            fn default_hold(&self) -> Duration {
                test_support::HOLD
            }
            fn addresses(
                &mut self,
                _container: &str,
                _host: &str,
                _hold: Duration,
            ) -> Vec<(IpAddr, Duration)> {
                vec![(test_support::ip("1.1.1.1"), self.left)]
            }
            fn looked_up_before(&self, _host: &str) -> bool {
                true
            }
        }

        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut answers = Answers {
            left: test_support::HOLD,
        };
        let apply = |state: &RuntimeState, answers: &mut Answers| {
            let mut before = false;
            let update = firewall
                .apply_with(state, answers, &[], false, |_| before = true, |_| {})
                .expect("apply");
            assert_eq!(before, update.changed);
            update.changed
        };
        let state = test_support::hostname_state();
        assert!(apply(&state, &mut answers));
        // Again: Docker's report of a container found before it, with the same rules.
        let mut reported = state.clone();
        let web = reported.containers().get("abc").cloned().expect("web");
        reported.apply_action(RuntimeStateAction::CreateContainer {
            container: Box::new(Container {
                sandbox: Some("/var/run/docker/netns/0123456789ab".to_string()),
                ..web
            }),
        });
        assert!(!apply(&reported, &mut answers));
        // The hostname's address has less time left: lookups and DNS answers renew it in
        // the set, which the update leaves alone.
        answers.left = Duration::from_secs(60);
        assert!(!apply(&reported, &mut answers));
        // Anything else is put in place: another container...
        let mut more = reported.clone();
        test_support::add_container(
            &mut more,
            "more",
            "more",
            &[("net0", "172.18.0.9", &[])],
            crate::model::ContainerPolicy::default(),
        );
        assert!(apply(&more, &mut answers));
        // ...or its going.
        assert!(apply(&reported, &mut answers));
        assert!(!apply(&reported, &mut answers));
        assert_eq!(firewall.runner.scripts.lock().expect("lock").len(), 3);
    }

    #[test]
    fn writes_every_chain_again_after_a_failed_update() {
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let state = test_support::icc_state();
        firewall
            .apply(&state, &mut resolver, &[], false)
            .expect("apply");
        *firewall.runner.failing.lock().expect("lock") = Some("add rule".to_string());
        firewall
            .apply(&test_support::hostname_state(), &mut resolver, &[], false)
            .expect_err("failed apply");
        *firewall.runner.failing.lock().expect("lock") = None;
        // The rules in place are those of `state` or not, depending on how far the failed
        // update got: they are put in place again.
        firewall
            .apply(&state, &mut resolver, &[], false)
            .expect("apply");
        assert_eq!(firewall.runner.scripts.lock().expect("lock").len(), 2);
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let last = scripts.last().expect("script");
        // The sets too: what they hold isn't known. So are the tables, base chains and
        // sets declared.
        assert!(
            has_line(last, "flush map inet portcullis egress4"),
            "{last}"
        );
        assert!(has_line(last, "add table inet portcullis"), "{last}");
        assert!(
            has_line(last, "flush chain inet portcullis forward"),
            "{last}"
        );
        assert!(
            last.contains(
                "add chain inet portcullis egress0\nflush chain inet portcullis egress0\n"
            ),
            "{last}"
        );
    }

    #[test]
    fn forgets_reported_flows_of_reassigned_addresses() {
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let mut apply = |state: &RuntimeState| {
            firewall
                .apply(state, &mut resolver, &[], false)
                .expect("apply");
        };
        let state = test_support::icc_state();
        apply(&state);
        // web's address goes to another container.
        let mut reassigned = test_support::icc_state();
        reassigned.apply_action(crate::model::RuntimeStateAction::RemoveContainer {
            container_id: "abc".to_string().into(),
        });
        test_support::add_container(
            &mut reassigned,
            "new",
            "web-2",
            &[("net0", "172.18.0.2", &[])],
            crate::model::ContainerPolicy::default(),
        );
        apply(&reassigned);
        // A container is added: nothing to forget.
        let mut added = reassigned.clone();
        test_support::add_container(
            &mut added,
            "more",
            "more",
            &[("net0", "172.18.0.20", &[])],
            crate::model::ContainerPolicy::default(),
        );
        apply(&added);

        let scripts = firewall.runner.scripts.lock().expect("lock");
        let flushes = |script: &String| {
            ["inet", "bridge"]
                .map(|table| script.contains(&format!("flush set {table} portcullis logged4\n")))
        };
        let flushed: Vec<_> = scripts.iter().skip(1).map(flushes).collect();
        assert_eq!(flushed, [[true, true], [false, false]], "{scripts:#?}");
    }

    #[test]
    fn binds_sources_to_their_bridge_port() {
        let mut state = test_support::icc_state();
        state.set_ports(
            [(
                test_support::ip("172.18.0.2"),
                crate::model::BridgePort {
                    name: "veth0a1b2c3".to_string(),
                    index: 9,
                },
            )]
            .into(),
            std::collections::HashSet::new(),
        );
        let script = render(&state);
        let line = |prefix: &str| {
            script
                .lines()
                .find(|line| line.starts_with(prefix))
                .unwrap_or_default()
                .to_string()
        };
        // web's address and MAC only count from its own port...
        assert!(
            line("add map bridge portcullis sources_by_port { type ifname . ipv4_addr . ether_addr : verdict; elements =")
                .contains("\"veth0a1b2c3\" . 172.18.0.2 . 02:42:ac:12:00:02 : goto icc"),
            "{script}"
        );
        assert!(has_line(
            &script,
            "add rule bridge portcullis prerouting iifname . ip saddr . ether saddr vmap @sources_by_port"
        ));
        // ...and not without it; containers whose port isn't known are checked by address
        // and MAC.
        let by_mac = line(
            "add map bridge portcullis sources_by_mac { type ipv4_addr . ether_addr : verdict; elements =",
        );
        assert!(!by_mac.contains("172.18.0.2 "), "{script}");
        assert!(
            by_mac.contains("172.18.0.3 . 02:42:ac:12:00:03"),
            "{script}"
        );
        // ARP may only announce web's own address and MAC, from its port.
        assert_lines(
            &script,
            &["add set bridge portcullis arp_by_port { type ifname . ether_addr . ether_addr . ipv4_addr; elements = { \"veth0a1b2c3\" . 02:42:ac:12:00:02 . 02:42:ac:12:00:02 . 0.0.0.0, \"veth0a1b2c3\" . 02:42:ac:12:00:02 . 02:42:ac:12:00:02 . 172.18.0.2 }; }".into(), "add rule bridge portcullis prerouting iifname . ether saddr . arp saddr ether . arp saddr ip @arp_by_port accept".into()],
        );
        // Without a hold, anything else from web's port is denied at once.
        assert!(
            script.contains(&denied_frames(
                "meta ibrname @enforced_bridges iifname @enforced_ports",
                'd',
            )),
            "{script}"
        );
        // With one, it is held first: a frame the rules miss while an update is being
        // committed may be web's own. Portcullis replays it marked as looked at, and the
        // rules deny it at once if they still don't take it for web's.
        let options = Options {
            source_queue: Some(9),
            ..OPTIONS
        };
        let script = render_with(&state, options, false);
        assert_lines(
            &script,
            &["add set bridge portcullis enforced_ports { type ifname; elements = { \"veth0a1b2c3\" }; }".into()],
        );
        let unchecked = denied_frames(
            "meta ibrname @enforced_bridges iifname @enforced_ports",
            'd',
        );
        assert!(!script.contains(&unchecked), "{script}");
        let known_port = denied_frames(
            "meta ibrname @enforced_bridges iifname @enforced_ports meta mark 0x70630007",
            'd',
        );
        let held = "add rule bridge portcullis prerouting meta ibrname @enforced_bridges ether type ip queue num 9";
        let position = |text: &str| script.find(text).unwrap_or(usize::MAX);
        assert!(position(&known_port) < position(held), "{script}");
        // Beyond a rate, they are marked to be denied at once: a container flooding with
        // spoofed sources would otherwise fill the queue that holds new containers' packets.
        let flood = "add rule bridge portcullis prerouting meta ibrname @enforced_bridges iifname @enforced_ports limit rate over 100/second burst 100 packets meta mark set 0x70630007\n";
        assert!(position(flood) < position(&known_port), "{script}");
        // Unless it was held before, and its hold ran out before Portcullis knew the port:
        // that isn't taken for spoofing.
        let expired = denied_frames_as(
            "meta ibrname @enforced_bridges meta mark 0x70630001",
            'd',
            "source:held",
        );
        assert!(position(&expired) < position(&known_port), "{script}");
    }

    #[test]
    fn doesnt_recognise_containers_without_a_port() {
        // web is stopping: its port and namespace are gone. Anything with its address and
        // MAC comes from someone else's port, and is denied as from an unknown source.
        let mut state = test_support::icc_state();
        state.set_ports(
            std::collections::HashMap::new(),
            std::collections::HashSet::from([test_support::ip("172.18.0.2")]),
        );
        let script = render(&state);
        for line in script
            .lines()
            .filter(|line| line.starts_with("add element bridge portcullis"))
        {
            assert!(!line.contains("172.18.0.2 "), "{line}");
        }
        // Others are still recognised by address and MAC, where their port isn't known.
        assert!(
            script.contains("172.18.0.3 . 02:42:ac:12:00:03 : accept"),
            "{script}"
        );
        // Its rules stay, for traffic the bridge table already let through.
        assert!(script.contains("172.18.0.2 : goto egress"), "{script}");
    }

    #[test]
    fn limits_and_quarantines_containers_by_port() {
        let mut state = RuntimeState::default();
        test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
        let limited = crate::model::ContainerPolicy {
            connection_limit: ConnectionLimit::At(10),
            new_connection_rate: Some(5),
            ..crate::model::ContainerPolicy::default()
        };
        test_support::add_container(
            &mut state,
            "a",
            "busy",
            &[("net0", "172.18.0.2", &[])],
            limited,
        );
        test_support::add_container(
            &mut state,
            "b",
            "rogue",
            &[("net0", "172.18.0.3", &[])],
            crate::model::ContainerPolicy::default(),
        );
        let port = |name: &str, index| crate::model::BridgePort {
            name: name.to_string(),
            index,
        };
        state.set_ports(
            [
                (test_support::ip("172.18.0.2"), port("veth2", 2)),
                (test_support::ip("172.18.0.3"), port("veth3", 3)),
            ]
            .into(),
            std::collections::HashSet::new(),
        );
        assert!(state.quarantine(&"b".to_string().into()));
        let options = Options {
            connection_limit: Some(1000),
            ..OPTIONS
        };
        let script = render_with(&state, options, false);
        assert_lines(
            &script,
            &[
                // Quarantined ports get nowhere, before anything else is checked.
                "add set bridge portcullis quarantined { type ifname; elements = { \"veth3\" }; }".into(),
                "add rule bridge portcullis prerouting meta ibrname != @bridges accept\nadd rule bridge portcullis prerouting iifname @quarantined drop".into(),
                "add rule bridge portcullis input iifname @quarantined drop".into(),
                // Open connections: the label's limit, or the default.
                "add set bridge portcullis ports_conns10 { type ifname; elements = { \"veth2\" }; }".into(),
                "add rule bridge portcullis prerouting iifname @ports_conns10 ct state new add @conns10 { iifname ct count over 10 } goto limit_open".into(),
                "add set bridge portcullis ports_conns1000 { type ifname; elements = { \"veth3\" }; }".into(),
                "add rule bridge portcullis prerouting iifname @ports_conns1000 ct state new add @conns1000 { iifname ct count over 1000 } goto limit_open".into(),
                // New connections per second, only where a label asks for it.
                "add set bridge portcullis ports_new5 { type ifname; elements = { \"veth2\" }; }".into(),
                "add rule bridge portcullis prerouting iifname @ports_new5 ct state new add @new5 { iifname limit rate over 5/second burst 5 packets } goto limit_rate".into(),
                "add set bridge portcullis conns10 { type ifname; flags dynamic; size 65536; }".into(),
                "add set bridge portcullis new5 { type ifname; flags dynamic,timeout; timeout 60s; size 65536; }".into(),
                decided("add rule bridge portcullis limit_open", 'd', "limit:open", "drop"),
                decided("add rule bridge portcullis limit_rate", 'd', "limit:rate", "drop"),
            ],
        );
    }

    #[test]
    fn holds_dns_queries_of_containers_with_limited_names() {
        let mut state = RuntimeState::default();
        test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
        let limited = crate::model::ContainerPolicy {
            domains: Some(vec![crate::pattern::NamePattern::host("api.test")]),
            ..crate::model::ContainerPolicy::default()
        };
        test_support::add_container(
            &mut state,
            "a",
            "named",
            &[("net0", "172.18.0.2", &[])],
            limited,
        );
        test_support::add_container(
            &mut state,
            "b",
            "free",
            &[("net0", "172.18.0.3", &[])],
            crate::model::ContainerPolicy::default(),
        );
        let options = Options {
            dns_query_queue: Some(9),
            ..OPTIONS
        };
        let script = render_with(&state, options, false);
        for base in ["forward", "input"] {
            let head = format!("add rule inet portcullis {base}");
            let expected = [
                format!("{head} ip saddr @name_limited meta l4proto tcp th dport 53 ct direction original meta mark != 0x70630003 meta mark != 0x70630002 queue num 9"),
                format!("{head} ip saddr @name_limited meta l4proto udp th dport 53 ct direction original meta mark != 0x70630003 meta mark != 0x70630002 queue num 9"),
                format!("{head} meta mark 0x70630002 meta l4proto tcp reject with tcp reset"),
                format!("{head} meta mark 0x70630002 reject with icmpx admin-prohibited"),
                format!("{head} meta mark 0x70630003 meta mark set 0x0"),
                format!("{head} ct state established accept"),
            ]
            .join("\n");
            assert!(script.contains(&expected), "{script}");
        }
        assert!(has_line(
            &script,
            "add set inet portcullis name_limited { type ipv4_addr; elements = { 172.18.0.2 }; }"
        ));
    }

    #[test]
    fn renders_reject_as_deny_action() {
        let options = Options {
            deny: DenyAction::Reject,
            ..OPTIONS
        };
        let script = render_with(&test_support::hostname_state(), options, false);
        let reject = "reject with icmpx admin-prohibited";
        // Only traffic denied for what it is, not where it goes, is dropped.
        for line in script.lines().filter(|line| line.ends_with(" drop")) {
            assert!(
                line.starts_with("add rule bridge portcullis prerouting ")
                    || line.starts_with("add rule bridge portcullis forward ")
                    || line.starts_with("add rule bridge portcullis limit_")
                    || line.starts_with("add rule bridge portcullis arp_check ")
                    || line.contains("@quarantined")
                    || line.contains(&link_local_group().to_string()),
                "{line}"
            );
        }
        assert_lines(
            &script,
            &[
                format!("add rule inet portcullis forward iifname @enforced_bridges {reject}"),
                decided(
                    "add rule inet portcullis egress0 meta l4proto udp ct original proto-dst 53",
                    'd',
                    "dns",
                    reject,
                ),
                decided("add rule inet portcullis egress0", 'd', "egress", reject),
                denied_frames("meta ibrname @enforced_bridges", 'd'),
            ],
        );
    }

    #[test]
    fn monitor_mode_reports_instead_of_denying() {
        let script = render_with(&test_support::hostname_state(), OPTIONS, true);
        // Only quarantined and limited containers' traffic is dropped, which monitor mode
        // never does to anyone.
        assert!(
            script
                .lines()
                .filter(|line| line.ends_with(" drop"))
                .all(|line| line.contains("@quarantined")
                    || line.contains(" limit_open ")
                    || line.contains(" limit_rate ")),
            "{script}"
        );
        assert!(!script.contains("iifname @enforced_bridges"), "{script}");
        assert_lines(
            &script,
            &[
                decided("add rule inet portcullis egress0", 'w', "egress", "accept"),
                decided(
                    "add rule inet portcullis egress0 meta l4proto udp ct original proto-dst 53",
                    'w',
                    "dns",
                    "accept",
                ),
                decided(
                    "add rule bridge portcullis icc0 ip daddr 172.18.0.0/16",
                    'w',
                    "icc",
                    "accept",
                ),
                denied_frames("meta ibrname @monitored_bridges", 'w'),
            ],
        );
    }

    #[test]
    fn logs_allowed_connections_when_asked() {
        let quiet = render(&test_support::icc_state());
        assert!(!quiet.contains("pc:a:"));
        // Allow-mode containers need no ICC chain when nothing is reported.
        assert!(quiet.contains("172.18.0.3 . 02:42:ac:12:00:03 : accept"));

        let options = Options {
            log_allowed: LogAllowed::Always,
            ..OPTIONS
        };
        let script = render_with(&test_support::icc_state(), options, false);
        assert!(script.contains(&format!(
            "ip daddr 172.18.0.10 tcp dport 5432 {}",
            log_rule('a', "icc")
        )));
        assert!(script.contains(&format!("ip daddr 172.18.0.0/16 {}", log_rule('a', "icc"))));
        assert!(!script.contains("172.18.0.3 . 02:42:ac:12:00:03 : accept"));

        // By default, only in monitor mode.
        let options = Options {
            log_allowed: LogAllowed::Monitor,
            ..OPTIONS
        };
        let enforced = render_with(&test_support::hostname_state(), options, false);
        assert!(!enforced.contains("pc:a:"));
        let monitored = render_with(&test_support::hostname_state(), options, true);
        assert!(monitored.contains(&format!(
            "ct original proto-dst 443 {}",
            egress_log_rule('a', "egress")
        )));
    }

    #[test]
    fn holds_dns_answers_for_inspection() {
        let options = Options {
            dns_queue: Some(9),
            ..OPTIONS
        };
        let script = render_with(&test_support::hostname_state(), options, false);
        let queue = "add rule inet portcullis forward oifname @bridges meta l4proto udp th sport 53 ct direction reply queue num 9 bypass";
        let established = "add rule inet portcullis forward ct state established accept";
        let position = |line: &str| script.lines().position(|candidate| candidate == line);
        assert!(
            position(queue).expect("queue rule") < position(established).expect("established rule")
        );
    }

    #[test]
    fn renders_hostname_sets_with_timeouts_once_per_container_and_host() {
        let script = render(&test_support::shared_hostname_state());
        let declarations = script
            .lines()
            .filter(|line| line.starts_with("add set inet portcullis pc_h4_"));
        assert_eq!(
            declarations
                .filter(|line| line.ends_with("flags timeout; }"))
                .count(),
            2
        );
        assert!(script.contains("{ type ipv4_addr; flags timeout; }"));
        assert!(script.contains("; elements = { 1.1.1.1 timeout 3600s }; }\n"));
        assert_eq!(script.matches("ct original ip daddr @pc_h4_").count(), 2);
        // no IPv6 source references the host, so no IPv6 set is created
        assert!(!script.contains("pc_h6_"));
    }

    #[test]
    fn renders_ipv6_rules_and_sets() {
        let script = render(&test_support::ipv6_state());
        assert!(script.contains("add set inet portcullis pc_h6_"));
        assert!(script.contains("; elements = { 2606:4700::1111 timeout 3600s }; }\n"));
        assert!(!script.contains("pc_h4_"));
        assert!(has_line(
            &script,
            "add rule inet portcullis forward iifname @bridges ip6 saddr vmap @egress6"
        ));
        assert!(has_line(
            &script,
            "add map inet portcullis egress6 { type ipv6_addr : verdict; elements = { fd00::2 : goto egress0 }; }"
        ));
        assert!(has_line(
            &script,
            "add rule inet portcullis egress0 ct original ip6 daddr 2001:db8::/32 meta l4proto tcp ct original proto-dst 443 accept"
        ));
        // IPv6 sources only get egress rules.
        assert!(!script.contains("bridge portcullis icc"));
    }

    #[test]
    fn renders_icc_modes() {
        let script = render(&test_support::icc_state());
        // web (172.18.0.2) goes to its chain; the others are unrestricted.
        let chain = script
            .split("172.18.0.2 . 02:42:ac:12:00:02 : goto ")
            .nth(1)
            .and_then(|rest| rest.split([',', ' ']).next())
            .expect("web's ICC chain");
        assert_lines(
            &script,
            &[
                format!(
                    "add rule bridge portcullis {chain} ip daddr 172.18.0.10 tcp dport 5432 accept"
                ),
                decided(
                    &format!("add rule bridge portcullis {chain} ip daddr 172.18.0.0/16"),
                    'd',
                    "icc",
                    "drop",
                ),
            ],
        );
        assert_eq!(script.matches(": goto icc").count(), 1);
        assert!(!script.contains("ip daddr 172.19.0.10 tcp dport 5432"));
    }

    #[test]
    fn renders_destinations_and_services_of_every_kind() {
        let script = render(&test_support::services_state());
        let public = PRIVATE_V4
            .iter()
            .map(|range| format!("ct original ip daddr != {range}"))
            .collect::<Vec<_>>()
            .join(" ");
        let egress = script
            .split("172.18.0.2 : goto ")
            .nth(1)
            .and_then(|rest| rest.split([',', ' ']).next())
            .expect("web's egress chain");
        let set = script
            .split("ct original ip daddr @")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .expect("host set");
        assert_lines(
            &script,
            &[
                // Public: none of the ranges that aren't, and nothing local, before or after
                // DNAT.
                format!(
                    "add rule inet portcullis {egress} {public} fib daddr type != local ct status & dnat == 0 meta l4proto tcp ct original proto-dst 1024-65535 accept"
                ),
                format!(
                    "add rule inet portcullis {egress} {public} fib daddr type != local ct status & dnat == 0 meta l4proto udp ct original proto-dst 3478-3479 accept"
                ),
                format!("add rule inet portcullis {egress} meta l4proto icmp accept"),
                format!(
                    "add rule inet portcullis {egress} ct original ip daddr @{set} meta l4proto tcp accept"
                ),
            ],
        );
        let chain = script
            .split("172.18.0.2 . 02:42:ac:12:00:02 : goto ")
            .nth(1)
            .and_then(|rest| rest.split([',', ' ']).next())
            .expect("web's ICC chain");
        assert_lines(
            &script,
            &[
                format!("add rule bridge portcullis {chain} ip daddr 172.18.0.11 accept"),
                format!("add rule bridge portcullis {chain} ip daddr 172.18.0.12 accept"),
            ],
        );
        assert!(!script.contains("ip daddr 172.18.0.20 accept"), "{script}");
        // DNS is still decided by the DNS rules, before any of these.
        let position = |text: String| script.find(&text).expect("rule");
        assert!(
            position(format!(
                "{egress} meta l4proto udp ct original proto-dst 53 drop"
            )) < position(format!("{egress} meta l4proto icmp accept"))
        );
    }

    #[test]
    fn renders_services_for_traffic_between_containers() {
        use crate::model::{PortRange, Protocol};
        let to = Match::new(test_support::ip("172.18.0.2"), Chain::Icc(0));
        let ports = PortRange {
            first: 1,
            last: 200,
        };
        let service = |to: &Match, service| {
            let mut exprs = Vec::new();
            to.service(service, &mut exprs);
            exprs.iter().fold(String::new(), |mut text, expr| {
                let _ = write!(text, " {expr}");
                text
            })
        };
        assert_eq!(
            service(&to, Service::Protocol(Protocol::Tcp, Some(ports))),
            " tcp dport 1-200"
        );
        assert_eq!(
            service(&to, Service::Protocol(Protocol::Sctp, None)),
            " meta l4proto sctp"
        );
        assert_eq!(service(&to, Service::Any), "");
        let routed = Match::new(test_support::ip("fd00::2"), Chain::Egress(0));
        assert_eq!(
            service(&routed, Service::Protocol(Protocol::Icmp, None)),
            " meta l4proto ipv6-icmp"
        );
    }

    #[test]
    fn renders_unresolvable_hostname_as_empty_set() {
        let script = render(&test_support::unresolvable_state());
        assert!(script.contains("add set inet portcullis pc_h4_"));
        assert!(!script.contains("add element inet portcullis pc_h4_"));
        assert!(script.contains("ct original ip daddr @pc_h4_"));
        assert!(script.contains(
            "ct original ip daddr 8.8.8.0/24 meta l4proto tcp ct original proto-dst 853 accept"
        ));
    }

    #[derive(Default)]
    struct RecordingRunner {
        scripts: Mutex<Vec<String>>,
        /// Saved batches put in place.
        encoded: Mutex<Vec<Vec<u8>>>,
        /// What the tables hold, if they exist.
        found: Mutex<Option<Found>>,
        /// Batches fail while they contain this.
        failing: Mutex<Option<String>>,
        /// Batches given to the kernel, taken or not.
        attempts: std::sync::atomic::AtomicUsize,
        /// What the next batch makes appear, as if it created the tables.
        creates: Mutex<Option<Found>>,
    }

    impl RecordingRunner {
        /// Pretend both tables exist, as a previous run left them.
        fn with_tables(found: Found) -> Self {
            let runner = Self::default();
            *runner.found.lock().expect("lock") = Some(found);
            runner
        }

        fn created(&self) {
            if let Some(created) = self.creates.lock().expect("lock").take() {
                *self.found.lock().expect("lock") = Some(created);
            }
        }
    }

    impl NftRunner for RecordingRunner {
        fn run(&self, batch: &Batch) -> Result<(), FirewallError> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let script = batch.to_string();
            let failing = self.failing.lock().expect("lock");
            if failing
                .as_ref()
                .is_some_and(|text| script.contains(text.as_str()))
            {
                return Err(FirewallError::Refused {
                    command: script,
                    error: io::Error::from_raw_os_error(16),
                    reason: None,
                });
            }
            self.scripts.lock().expect("lock").push(script);
            self.created();
            Ok(())
        }

        fn run_encoded(&self, batch: &mut [u8]) -> Result<(), FirewallError> {
            self.encoded.lock().expect("lock").push(batch.to_vec());
            self.created();
            Ok(())
        }

        fn installed(&self) -> Result<Option<Found>, FirewallError> {
            Ok(self.found.lock().expect("lock").clone())
        }

        /// Recorded as the script that does the same.
        fn set_timeouts(
            &self,
            sets: &[TimeoutSet<'_>],
            addresses: &[(IpAddr, Duration)],
        ) -> Result<(), FirewallError> {
            let mut batch = Batch::default();
            for set in sets {
                render_timeouts(&mut batch, &set.name.to_string(), set.ipv6, || {
                    addresses
                        .iter()
                        .copied()
                        .filter(|(address, _)| address.is_ipv6() == set.ipv6)
                });
            }
            if !batch.is_empty() {
                self.run(&batch)?;
            }
            Ok(())
        }
    }

    fn object(table: Table, name: &str) -> Object {
        Object {
            table,
            name: name.to_string(),
        }
    }

    /// The tables a previous run left: base chains, chains of sources, sets every update
    /// creates, and sets of hostnames and limits.
    fn previous_run() -> Found {
        Found {
            chains: vec![
                (object(Table::Inet, "forward"), true),
                (object(Table::Inet, "egress0"), false),
                (object(Table::Inet, "egress7"), false),
                (object(Table::Bridge, "prerouting"), true),
                (object(Table::Bridge, "icc3"), false),
                (object(Table::Bridge, "limit_open"), false),
            ],
            sets: vec![
                object(Table::Inet, "logged4"),
                object(Table::Inet, "egress4"),
                object(Table::Inet, "pc_h4_00000000000000aa"),
                object(Table::Bridge, "quarantined"),
                object(Table::Bridge, "conns16384"),
            ],
        }
    }

    #[test]
    fn keeps_the_rules_a_previous_run_left_in_place() {
        let firewall = NftablesFirewall::new(RecordingRunner::with_tables(previous_run()), OPTIONS);
        assert_eq!(firewall.restore().expect("restore"), Restored::Kept);
        firewall
            .apply(
                &test_support::hostname_state(),
                &mut MockResolver::default(),
                &[],
                false,
            )
            .expect("apply");
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let [script] = scripts.as_slice() else {
            panic!("expected one script: {scripts:#?}");
        };
        // Updated in place, as by any update.
        assert!(!script.contains("delete table"), "{script}");
        // Chains and sets it doesn't need anymore are removed; base chains and the sets
        // every update creates are kept.
        assert_lines(
            script,
            &[
                "flush chain inet portcullis egress7\ndelete chain inet portcullis egress7".into(),
                "flush chain bridge portcullis icc3\ndelete chain bridge portcullis icc3".into(),
                "delete set inet portcullis pc_h4_00000000000000aa".into(),
                "delete set bridge portcullis conns16384".into(),
            ],
        );
        for kept in [
            "chain inet portcullis forward",
            "chain bridge portcullis prerouting",
            "chain inet portcullis egress0",
            "chain bridge portcullis limit_open",
            "set inet portcullis logged4",
            "map inet portcullis egress4",
            "set bridge portcullis quarantined",
        ] {
            assert!(
                !script.contains(&format!("delete {kept}\n")),
                "{kept}:\n{script}"
            );
        }
    }

    /// What `apply_with` calls, with how many batches the kernel had been given (taken or
    /// not) at the time.
    #[derive(Debug, PartialEq)]
    enum Call {
        Before(usize),
        InPlace(usize),
    }

    /// `apply_with` on `firewall`, recording its calls of `before` and `in_place` in `calls`.
    fn apply_recording(
        firewall: &NftablesFirewall<RecordingRunner>,
        state: &RuntimeState,
        resolver: &mut MockResolver,
        calls: &Mutex<Vec<Call>>,
    ) -> Result<Update, FirewallError> {
        let attempts = || {
            firewall
                .runner
                .attempts
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let record = |call| calls.lock().expect("lock").push(call);
        firewall.apply_with(
            state,
            resolver,
            &[],
            false,
            |_| record(Call::Before(attempts())),
            |_| record(Call::InPlace(attempts())),
        )
    }

    /// `before` is called once per update, before its batch goes to the kernel (also when
    /// it is refused), and packets held for an update's rules are let through (`in_place`)
    /// once the kernel took them, and only then: never for rules refused. Neither is called
    /// for an update that changes nothing.
    #[test]
    fn takes_the_rules_as_in_place_only_once_the_kernel_has_them() {
        use Call::{Before, InPlace};
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let mut resolver = MockResolver::default();
        let calls = Mutex::new(Vec::new());
        let state = test_support::icc_state();
        apply_recording(&firewall, &state, &mut resolver, &calls).expect("apply");
        assert_eq!(*calls.lock().expect("lock"), [Before(0), InPlace(1)]);
        // Nothing changed: nothing put in place.
        apply_recording(&firewall, &state, &mut resolver, &calls).expect("apply");
        assert_eq!(*calls.lock().expect("lock"), [Before(0), InPlace(1)]);
        // Refused: the rules in place are the earlier ones.
        *firewall.runner.failing.lock().expect("lock") = Some("add rule".into());
        let hostname = test_support::hostname_state();
        apply_recording(&firewall, &hostname, &mut resolver, &calls).expect_err("refused");
        assert_eq!(
            *calls.lock().expect("lock"),
            [Before(0), InPlace(1), Before(1)]
        );
        *firewall.runner.failing.lock().expect("lock") = None;
        apply_recording(&firewall, &hostname, &mut resolver, &calls).expect("apply");
        assert_eq!(
            *calls.lock().expect("lock"),
            [Before(0), InPlace(1), Before(1), Before(2), InPlace(3)]
        );

        // Rules found in place that the update can't change are replaced: `before` once,
        // ahead of the first try, and `in_place` once, after the replacement is in.
        let runner = RecordingRunner::with_tables(previous_run());
        *runner.failing.lock().expect("lock") = Some("delete chain inet portcullis egress7".into());
        let firewall = NftablesFirewall::new(runner, OPTIONS);
        firewall.restore().expect("restore");
        let calls = Mutex::new(Vec::new());
        apply_recording(&firewall, &hostname, &mut resolver, &calls).expect("apply");
        assert_eq!(calls.into_inner().expect("lock"), [Before(0), InPlace(2)]);
        let scripts = firewall.runner.scripts.lock().expect("lock");
        assert!(scripts.len() == 1 && scripts[0].contains("delete table inet portcullis"));
    }

    #[test]
    fn replaces_rules_found_in_place_that_updates_cant_change() {
        let runner = RecordingRunner::with_tables(previous_run());
        *runner.failing.lock().expect("lock") = Some("delete chain inet portcullis egress7".into());
        let firewall = NftablesFirewall::new(runner, OPTIONS);
        firewall.restore().expect("restore");
        let state = test_support::hostname_state();
        let mut resolver = MockResolver::default();
        firewall
            .apply(&state, &mut resolver, &[], false)
            .expect("apply");
        let scripts = firewall.runner.scripts.lock().expect("lock").clone();
        assert_eq!(scripts.len(), 1);
        assert!(
            scripts[0].starts_with("add table inet portcullis\ndelete table inet portcullis\n")
        );
        // Only the first update does: rules this run installed stay updated in place.
        *firewall.runner.failing.lock().expect("lock") = Some("add rule".into());
        let changed = test_support::shared_hostname_state();
        assert!(firewall.apply(&changed, &mut resolver, &[], false).is_err());
        assert_eq!(firewall.runner.scripts.lock().expect("lock").len(), 1);
    }

    #[test]
    fn lists_installed_chains_and_sets() {
        let installed = Installed::of(previous_run());
        assert_eq!(
            installed.leftovers.chains,
            BTreeSet::from([
                object(Table::Inet, "egress0"),
                object(Table::Inet, "egress7"),
                object(Table::Bridge, "icc3"),
                object(Table::Bridge, "limit_open"),
            ])
        );
        assert_eq!(
            installed.leftovers.sets,
            BTreeSet::from([
                object(Table::Inet, "pc_h4_00000000000000aa"),
                object(Table::Bridge, "conns16384"),
            ])
        );
    }

    #[test]
    fn apply_runs_single_script() {
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let plan = firewall
            .apply(
                &test_support::unresolvable_state(),
                &mut MockResolver::default(),
                &[],
                false,
            )
            .expect("apply should succeed");
        assert_eq!(plan.unresolved_hosts, vec![test_support::UNRESOLVABLE_HOST]);
        assert_eq!(firewall.runner.scripts.lock().expect("lock").len(), 1);
    }

    #[test]
    fn sends_nothing_when_only_unresolved_hosts_change() {
        /// Resolves nothing; whether a hostname was looked up already is `looked_up`.
        struct Lookups {
            looked_up: bool,
        }
        impl HostResolver for Lookups {
            fn default_hold(&self) -> Duration {
                test_support::HOLD
            }
            fn addresses(
                &mut self,
                _container: &str,
                _host: &str,
                _hold: Duration,
            ) -> Vec<(IpAddr, Duration)> {
                Vec::new()
            }
            fn looked_up_before(&self, _host: &str) -> bool {
                self.looked_up
            }
        }

        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let state = test_support::unresolvable_state();
        let mut lookups = Lookups { looked_up: false };
        let first = firewall
            .apply_with(&state, &mut lookups, &[], false, |_| {}, |_| {})
            .expect("apply");
        assert!(first.changed && first.written);
        assert_eq!(first.plan.unresolved_hosts, [] as [String; 0]);

        // The first lookup failed: the update reports it, with the rules as they were.
        lookups.looked_up = true;
        let second = firewall
            .apply_with(&state, &mut lookups, &[], false, |_| {}, |_| {})
            .expect("apply");
        assert!(second.changed);
        assert!(!second.written);
        assert_eq!(
            second.plan.unresolved_hosts,
            vec![test_support::UNRESOLVABLE_HOST]
        );
        assert_eq!(firewall.runner.scripts.lock().expect("lock").len(), 1);

        // The plan is in place: the same again changes nothing.
        let third = firewall
            .apply_with(&state, &mut lookups, &[], false, |_| {}, |_| {})
            .expect("apply");
        assert!(!third.changed && !third.written);
    }

    #[test]
    fn sets_how_long_addresses_stay_in_host_sets() {
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        let plan = Plan::build(
            &test_support::hostname_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        let set = plan.host_set(0).expect("host set");
        firewall
            .update_host_addresses(
                set,
                &[
                    (
                        test_support::ip("198.51.100.3"),
                        Duration::from_millis(1500),
                    ),
                    (test_support::ip("198.51.100.4"), Duration::ZERO),
                    (test_support::ip("2001:db8::1"), Duration::from_secs(60)),
                ],
            )
            .expect("update");
        let scripts = firewall.runner.scripts.lock().expect("lock");
        let name = set.id.name(SET_PREFIX_V4);
        // Added, deleted and added again: an add alone doesn't renew the timeout of an
        // address that is in the set already. Zero removes an address, there or not.
        assert_eq!(
            scripts.as_slice(),
            [format!(
                "add set inet portcullis {name} {{ type ipv4_addr; elements = {{ 198.51.100.3 timeout 2s, 198.51.100.4 timeout 1s }}; }}\n\
                 delete element inet portcullis {name} {{ 198.51.100.3, 198.51.100.4 }}\n\
                 add set inet portcullis {name} {{ type ipv4_addr; elements = {{ 198.51.100.3 timeout 2s }}; }}\n"
            )]
        );
    }

    #[test]
    fn keeps_host_addresses_a_previous_run_left_in_place_at_the_first_update() {
        let state = test_support::hostname_state();
        let plan = Plan::build(&state, &mut MockResolver::default(), &[], false);
        let name = plan.host_set(0).expect("host set").id.name(SET_PREFIX_V4);
        let tables = || Found {
            chains: vec![
                (object(Table::Bridge, "prerouting"), true),
                (object(Table::Bridge, "icc3"), false),
                (object(Table::Bridge, "limit_open"), false),
            ],
            sets: vec![
                object(Table::Inet, &name.to_string()),
                object(Table::Bridge, "quarantined"),
                object(Table::Bridge, "conns16384"),
            ],
        };
        let renewed = format!(
            "add set inet portcullis {name} {{ type ipv4_addr; elements = {{ 1.1.1.1 timeout 3600s }}; }}\n\
             delete element inet portcullis {name} {{ 1.1.1.1 }}\n\
             add set inet portcullis {name} {{ type ipv4_addr; elements = {{ 1.1.1.1 timeout 3600s }}; }}\n"
        );
        let added = format!(
            "add set inet portcullis {name} {{ type ipv4_addr; flags timeout; elements = {{ 1.1.1.1 timeout 3600s }}; }}\n"
        );
        let flushed = format!("flush set inet portcullis {name}\n{added}");

        // Left in place by a run that stopped: what the set has stays, the update renews
        // what Portcullis knows.
        let firewall = NftablesFirewall::new(RecordingRunner::with_tables(tables()), OPTIONS);
        assert_eq!(firewall.restore().expect("restore"), Restored::Kept);
        // Then a network without containers: an update that changes nothing of the set.
        let mut more = state.clone();
        test_support::add_network(&mut more, "other", "172.30.0.0/16", "172.30.0.1");
        for state in [&state, &more] {
            firewall
                .apply(state, &mut MockResolver::default(), &[], false)
                .expect("apply");
        }
        let scripts = firewall.runner.scripts.lock().expect("lock");
        // Added where missing, then renewed once the update is in place.
        assert!(scripts[0].contains(&added), "{}", scripts[0]);
        assert!(!scripts[0].contains(&format!("flush set inet portcullis {name}")));
        assert_eq!(scripts[1], renewed);
        // A later update with the same addresses leaves the set alone: what the previous run
        // learned still runs out as it would have.
        assert_eq!(scripts.len(), 3);
        assert!(
            !scripts[2].contains(&format!("inet portcullis {name}")),
            "{}",
            scripts[2]
        );
        drop(scripts);

        // Put back from the saved rules after a reboot: those addresses may be days old.
        let path = std::env::temp_dir().join(format!(
            "portcullis-saved-hosts-{}/rules.batch",
            std::process::id()
        ));
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        let mut empty = SAVED_HEADER.to_vec();
        netlink::batch_marker(&mut empty, false);
        netlink::batch_marker(&mut empty, true);
        fs::write(&path, empty).expect("save");
        let restored =
            NftablesFirewall::new(RecordingRunner::default(), OPTIONS).saving_to(path.clone());
        *restored.runner.creates.lock().expect("lock") = Some(tables());
        assert_eq!(restored.restore().expect("restore"), Restored::Saved);
        restored
            .apply(&state, &mut MockResolver::default(), &[], false)
            .expect("apply");
        let scripts = restored.runner.scripts.lock().expect("lock");
        assert!(scripts[0].contains(&flushed), "{}", scripts[0]);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn saves_unchanged_chains_as_they_were_written() {
        // Containers come and go, and their rules change: each save is the same as one
        // that renders every chain, numbered the same.
        let mut states = Vec::new();
        let mut state = test_support::icc_state();
        states.push(state.clone());
        test_support::add_container(
            &mut state,
            "new",
            "new",
            &[("net0", "172.18.0.4", &[])],
            test_support::policy(
                crate::model::IccMode::Deny,
                vec![test_support::host_egress()],
            ),
        );
        states.push(state.clone());
        state.apply_action(crate::model::RuntimeStateAction::RemoveContainer {
            container_id: "other".to_string().into(),
        });
        states.push(state.clone());
        test_support::add_container(
            &mut state,
            "next",
            "next",
            &[("net0", "172.18.0.3", &[])],
            test_support::policy(crate::model::IccMode::AllowListed, Vec::new()),
        );
        states.push(state.clone());
        state.apply_action(crate::model::RuntimeStateAction::RemoveContainer {
            container_id: "new".to_string().into(),
        });
        test_support::add_container(
            &mut state,
            "new",
            "new",
            &[("net0", "172.18.0.4", &[])],
            test_support::policy(
                crate::model::IccMode::Deny,
                vec![crate::model::EgressRule {
                    target: crate::model::EgressTarget::IpCidr(test_support::net("8.8.8.0/24")),
                    services: vec![test_support::tcp(53)],
                }],
            ),
        );
        states.push(state);

        let mut saved = SavedChains::default();
        for state in states {
            let plan = Plan::build(&state, &mut MockResolver::default(), &[], false);
            let slots = saved.slots.clone();
            let reused = write_saved(&plan, OPTIONS, &mut saved, Vec::new()).expect("save");
            let mut fresh_chains = SavedChains {
                slots,
                ..SavedChains::default()
            };
            let fresh = write_saved(&plan, OPTIONS, &mut fresh_chains, Vec::new()).expect("save");
            assert!(
                reused == fresh,
                "a save differs from one that renders everything"
            );
            assert_eq!(saved.slots, fresh_chains.slots);
        }
    }

    #[test]
    fn saves_rules_to_restore_them_at_the_next_start() {
        let path = std::env::temp_dir().join(format!(
            "portcullis-saved-{}/rules.batch",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        let firewall =
            NftablesFirewall::new(RecordingRunner::default(), OPTIONS).saving_to(path.clone());
        assert_eq!(
            firewall.restore().expect("restore"),
            Restored::Nothing,
            "nothing saved yet"
        );
        let mut resolver = MockResolver::default();
        let mut last = None;
        let mut saved_chains = SavedChains::default();
        for state in [test_support::icc_state(), test_support::hostname_state()] {
            let plan = firewall
                .apply(&state, &mut resolver, &[], false)
                .expect("apply");
            firewall.save(&plan, &mut saved_chains).expect("save");
            last = Some(plan);
        }
        // The saved batch installs the last update's rules from scratch, unlike the update
        // itself.
        let fresh = fresh_batch(&last.expect("plan"), OPTIONS);
        let script = fresh.to_string();
        assert!(script.starts_with("add table inet portcullis\ndelete table inet portcullis\n"));
        // ...with nothing of the update before it.
        assert!(script.contains("ct original ip daddr @pc_h4_"));
        assert!(!script.contains("delete chain"), "{script}");
        let saved = fs::read(&path).expect("saved");
        let mut encoded = SAVED_HEADER.to_vec();
        let mut whole = Vec::new();
        Encoder::new(&mut whole).batch(&fresh);
        encoded.extend_from_slice(&whole);
        assert_eq!(saved, encoded);

        // Without tables in place (after a reboot), restoring puts it in place, and the next
        // update changes what it installed in place.
        *firewall.runner.creates.lock().expect("lock") = Some(previous_run());
        assert_eq!(firewall.restore().expect("restore"), Restored::Saved);
        assert_eq!(
            firewall.runner.encoded.lock().expect("lock").as_slice(),
            [saved[SAVED_HEADER.len()..].to_vec()]
        );
        firewall
            .apply(&test_support::icc_state(), &mut resolver, &[], false)
            .expect("apply");
        let scripts = firewall.runner.scripts.lock().expect("lock");
        assert!(
            scripts
                .get(2)
                .is_some_and(|script| !script.contains("delete table"))
        );
        drop(scripts);

        // Rules an earlier version saved as an nft script aren't run.
        fs::write(&path, "add table inet portcullis\n").expect("save");
        let earlier =
            NftablesFirewall::new(RecordingRunner::default(), OPTIONS).saving_to(path.clone());
        assert_eq!(earlier.restore().expect("restore"), Restored::Nothing);
        assert!(earlier.runner.encoded.lock().expect("lock").is_empty());

        // With tables in place, they are kept, and the saved script isn't run.
        let kept = NftablesFirewall::new(RecordingRunner::with_tables(previous_run()), OPTIONS)
            .saving_to(path.clone());
        assert_eq!(kept.restore().expect("restore"), Restored::Kept);
        assert!(kept.runner.scripts.lock().expect("lock").is_empty());
        assert!(kept.runner.encoded.lock().expect("lock").is_empty());

        firewall.forget_saved().expect("forget");
        assert!(!path.exists());
        firewall.forget_saved().expect("forgetting twice");
    }

    #[test]
    fn cleanup_deletes_tables_even_if_missing() {
        let firewall = NftablesFirewall::new(RecordingRunner::default(), OPTIONS);
        firewall.cleanup().expect("cleanup should succeed");
        let scripts = firewall.runner.scripts.lock().expect("lock");
        assert_eq!(
            scripts.as_slice(),
            [
                "add table inet portcullis\ndelete table inet portcullis\nadd table bridge portcullis\ndelete table bridge portcullis\n"
            ]
        );
    }
}
