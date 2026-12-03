//! The host's DNS servers, as Docker's embedded DNS server uses them.
//!
//! Docker's DNS server (127.0.0.11 inside containers) forwards names it can't answer to the
//! container's `--dns` servers or, without those, to the host's. It sends those queries from
//! the container's own address, so a container policy has to allow them.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crossbeam_channel::Sender;
use nix::errno::Errno;
use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, InotifyEvent, WatchDescriptor};
use tracing::warn;

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Where systemd-resolved lists its real upstream servers. Docker reads this file instead
/// of `/etc/resolv.conf` when the latter only points at the local stub resolver.
const SYSTEMD_RESOLV_CONF: &str = "/run/systemd/resolve/resolv.conf";

/// The host's DNS servers that containers' DNS traffic is forwarded to, from `resolv_conf`
/// (or `systemd_resolv_conf`, see [`SYSTEMD_RESOLV_CONF`]). Loopback servers are left out:
/// Docker contacts those from the host's network namespace, not the container's.
fn host_resolvers(resolv_conf: &Path, systemd_resolv_conf: &Path) -> Vec<IpAddr> {
    let contents = match fs::read_to_string(resolv_conf) {
        Ok(contents) => contents,
        Err(error) => {
            warn!(path = %resolv_conf.display(), %error, "failed to read host DNS configuration");
            return Vec::new();
        }
    };
    resolvers_from(&contents, || fs::read_to_string(systemd_resolv_conf).ok())
}

/// Where Docker's daemon configuration lives.
const DOCKER_DAEMON_CONFIG: &str = "/etc/docker/daemon.json";

/// The host's DNS servers and Docker's daemon-wide ones, read again when the files they come
/// from change.
///
/// The directories of the files are watched (inotify) rather than the files: an editor or a
/// network manager replaces a file by renaming another over it, and a watch on the file
/// would stay on the old one. For a symbolic link (`/etc/resolv.conf` usually is one), the
/// directory of each link on the way and of the file it ends at are watched, and of a
/// missing directory, the nearest one that is there, to see it appear. Each change is told
/// on a channel, so the rules can follow the host's DNS servers at once.
///
/// When a directory can't be watched, the files are read on every rule update instead.
pub struct HostDns {
    paths: Arc<[PathBuf; 3]>,
    news: Arc<News>,
    resolvers: Vec<IpAddr>,
    daemon: Vec<IpAddr>,
}

/// What the thread watching the files tells [`HostDns`].
#[derive(Debug)]
struct News {
    /// One of the files changed since it was last read.
    changed: AtomicBool,
    /// Not every directory is watched: changes may go unreported.
    blind: AtomicBool,
}

/// What is reported about a watched directory: its files created, removed, renamed, or
/// closed after being written, and the directory itself going away or moving. Not each
/// write: a file rewritten in place is truncated first, and a read between the truncation
/// and the write would find no servers.
const WATCH_FLAGS: AddWatchFlags = AddWatchFlags::IN_CREATE
    .union(AddWatchFlags::IN_DELETE)
    .union(AddWatchFlags::IN_MOVED_FROM)
    .union(AddWatchFlags::IN_MOVED_TO)
    .union(AddWatchFlags::IN_CLOSE_WRITE)
    .union(AddWatchFlags::IN_DELETE_SELF)
    .union(AddWatchFlags::IN_MOVE_SELF)
    .union(AddWatchFlags::IN_ONLYDIR);

/// How many links and missing directories are followed from one file, at most.
const MAX_STEPS: usize = 40;

/// How many times the directories are looked up again when one goes away while they are
/// being watched.
const WATCH_ATTEMPTS: usize = 3;

impl HostDns {
    /// Watch `/etc/resolv.conf`, systemd-resolved's, and Docker's `daemon.json`, telling
    /// `changed` when one of them changes.
    pub fn watch(changed: Sender<()>) -> Self {
        Self::watch_paths(
            [
                PathBuf::from(RESOLV_CONF),
                PathBuf::from(SYSTEMD_RESOLV_CONF),
                PathBuf::from(DOCKER_DAEMON_CONFIG),
            ],
            changed,
        )
    }

    /// [`Self::watch`], with `resolv.conf`, systemd-resolved's, and Docker's `daemon.json`
    /// at `paths`.
    fn watch_paths(paths: [PathBuf; 3], changed: Sender<()>) -> Self {
        let paths = Arc::new(paths);
        let news = Arc::new(News {
            changed: AtomicBool::new(true),
            blind: AtomicBool::new(true),
        });
        match Inotify::init(InitFlags::IN_CLOEXEC) {
            Ok(inotify) => {
                let mut watcher = Watcher {
                    inotify,
                    paths: Arc::clone(&paths),
                    names: HashMap::new(),
                    news: Arc::clone(&news),
                };
                // Before the files are first read: what changes after that is reported.
                watcher.watch();
                let spawned = thread::Builder::new()
                    .name("host-dns".into())
                    .spawn(move || watcher.run(&changed));
                if let Err(error) = spawned {
                    warn!(%error, "can't watch the host's DNS configuration; reading it on every rule update");
                    news.blind.store(true, Ordering::Release);
                }
            }
            Err(error) => {
                warn!(%error, "can't watch the host's DNS configuration; reading it on every rule update");
            }
        }
        Self {
            paths,
            news,
            resolvers: Vec::new(),
            daemon: Vec::new(),
        }
    }

    /// Read the files again if they changed since the last time, or if they aren't all
    /// watched. Returns whether the servers differ from before.
    pub fn refresh(&mut self) -> bool {
        // Before reading: a change meanwhile is read again the next time.
        let changed = self.news.changed.swap(false, Ordering::AcqRel);
        if !changed && !self.news.blind.load(Ordering::Acquire) {
            return false;
        }
        let [resolv_conf, systemd_resolv_conf, daemon] = &*self.paths;
        let resolvers = host_resolvers(resolv_conf, systemd_resolv_conf);
        let daemon = docker_daemon_dns(daemon);
        let differ = resolvers != self.resolvers || daemon != self.daemon;
        self.resolvers = resolvers;
        self.daemon = daemon;
        differ
    }

    /// The host's DNS servers that containers' DNS traffic is forwarded to. Loopback
    /// servers are left out: Docker contacts those from the host's network namespace, not
    /// the container's.
    #[must_use]
    pub fn resolvers(&self) -> &[IpAddr] {
        &self.resolvers
    }

    /// DNS servers set daemon-wide with `dns` in Docker's `daemon.json`, see
    /// [`docker_daemon_dns`].
    #[must_use]
    pub fn daemon(&self) -> &[IpAddr] {
        &self.daemon
    }
}

/// Watches the directories of the host's DNS files, on a thread of its own.
struct Watcher {
    inotify: Inotify,
    paths: Arc<[PathBuf; 3]>,
    /// The names that matter in each watched directory.
    names: HashMap<WatchDescriptor, Vec<OsString>>,
    news: Arc<News>,
}

impl Watcher {
    fn run(mut self, changed: &Sender<()>) {
        loop {
            let events = match self.inotify.read_events() {
                Ok(events) => events,
                Err(Errno::EINTR) => continue,
                Err(error) => {
                    warn!(%error, "can't watch the host's DNS configuration; reading it on every rule update");
                    self.news.blind.store(true, Ordering::Release);
                    let _ = changed.send(());
                    return;
                }
            };
            if events.iter().any(|event| self.concerns(event)) {
                // A link may point elsewhere now, or a directory have appeared or gone:
                // watched again before the files are read, so nothing after it goes
                // unreported.
                self.watch();
                self.news.changed.store(true, Ordering::Release);
                if changed.send(()).is_err() {
                    return;
                }
            }
        }
    }

    /// Whether a report is about one of the files, a link on the way to one, or a watched
    /// directory itself, or tells that reports were lost.
    fn concerns(&self, event: &InotifyEvent) -> bool {
        if event.mask.contains(AddWatchFlags::IN_Q_OVERFLOW) {
            return true;
        }
        let Some(names) = self.names.get(&event.wd) else {
            return false;
        };
        event
            .name
            .as_ref()
            .is_none_or(|name| names.iter().any(|watched| watched == name))
    }

    /// Watch the directories the files are found through as they are now, and no others.
    fn watch(&mut self) {
        let mut names: HashMap<WatchDescriptor, Vec<OsString>> = HashMap::new();
        // Also those of attempts given up, which may watch directories no longer wanted.
        let mut added: Vec<WatchDescriptor> = Vec::new();
        let mut blind = false;
        for attempt in 1..=WATCH_ATTEMPTS {
            let mut directories: HashMap<PathBuf, Vec<OsString>> = HashMap::new();
            for path in &*self.paths {
                watch_targets(path, &mut directories);
            }
            names.clear();
            blind = false;
            let mut gone = false;
            for (directory, files) in directories {
                match self.inotify.add_watch(&directory, WATCH_FLAGS) {
                    // The same directory by another path is the same watch.
                    Ok(descriptor) => {
                        added.push(descriptor);
                        names.entry(descriptor).or_default().extend(files);
                    }
                    // Removed since it was looked up: its parent isn't watched for it to
                    // come back, so look again.
                    Err(Errno::ENOENT | Errno::ENOTDIR) if attempt < WATCH_ATTEMPTS => {
                        gone = true;
                    }
                    Err(error) => {
                        warn!(path = %directory.display(), %error, "can't watch for changes of the host's DNS configuration; reading it on every rule update");
                        blind = true;
                    }
                }
            }
            if !gone {
                break;
            }
        }
        added.sort_unstable();
        added.dedup();
        for descriptor in added.into_iter().chain(self.names.keys().copied()) {
            if !names.contains_key(&descriptor) {
                // Of one added twice, the second removal fails harmlessly.
                let _ = self.inotify.rm_watch(descriptor);
            }
        }
        self.names = names;
        self.news.blind.store(blind, Ordering::Release);
    }
}

/// The directories to watch for changes of the file at `path`, each with the names in it
/// that matter: the file's own directory, and of each link on the way to it, or the
/// nearest directory there is if it is missing.
fn watch_targets(path: &Path, directories: &mut HashMap<PathBuf, Vec<OsString>>) {
    let mut path = path.to_path_buf();
    for _ in 0..MAX_STEPS {
        let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
            return;
        };
        if directory.is_dir() {
            directories
                .entry(directory.to_path_buf())
                .or_default()
                .push(name.to_os_string());
            match fs::read_link(&path) {
                // Relative to the link's directory; an absolute target replaces it.
                Ok(target) => path = directory.join(target),
                Err(_) => return,
            }
        } else {
            // For the directory to appear.
            path = directory.to_path_buf();
        }
    }
}

/// DNS servers set daemon-wide with `dns` in Docker's `daemon.json`. With these, Docker's
/// DNS server forwards every container's lookups from the container's own address, where
/// Portcullis can see them, even for containers without DNS servers of their own.
fn docker_daemon_dns(path: &Path) -> Vec<IpAddr> {
    fs::read_to_string(path)
        .map(|contents| daemon_dns_from(&contents))
        .unwrap_or_default()
}

fn daemon_dns_from(contents: &str) -> Vec<IpAddr> {
    serde_json::from_str::<serde_json::Value>(contents)
        .ok()
        .and_then(|config| {
            config.get("dns")?.as_array().map(|servers| {
                servers
                    .iter()
                    .filter_map(|server| server.as_str()?.parse().ok())
                    .collect()
            })
        })
        .unwrap_or_default()
}

fn resolvers_from(
    resolv_conf: &str,
    systemd_resolv_conf: impl FnOnce() -> Option<String>,
) -> Vec<IpAddr> {
    let servers = nameservers(resolv_conf);
    let only_stub = !servers.is_empty()
        && servers
            .iter()
            .all(|server| *server == IpAddr::from([127, 0, 0, 53]));
    let mut servers = if only_stub {
        systemd_resolv_conf()
            .map(|contents| nameservers(&contents))
            .unwrap_or_default()
    } else {
        servers
    };
    servers.retain(|server| !server.is_loopback());
    servers.sort_unstable();
    servers.dedup();
    servers
}

/// `nameserver` entries of a resolv.conf. Entries that aren't plain addresses (such as IPv6
/// link-local addresses with a zone) are skipped.
fn nameservers(contents: &str) -> Vec<IpAddr> {
    contents
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.split_whitespace().next()?.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("ip")
    }

    #[test]
    fn reads_nameservers() {
        let servers = resolvers_from(
            "# comment\nsearch lan\nnameserver 192.168.1.1\nnameserver  9.9.9.9 \noptions edns0\nnameserver fe80::1%eth0\n",
            || panic!("systemd file must not be read"),
        );
        assert_eq!(servers, vec![ip("9.9.9.9"), ip("192.168.1.1")]);
    }

    #[test]
    fn follows_the_systemd_resolved_stub() {
        let servers = resolvers_from("nameserver 127.0.0.53\noptions edns0\n", || {
            Some("nameserver 10.0.2.3\nnameserver 127.0.0.1\n".to_string())
        });
        assert_eq!(servers, vec![ip("10.0.2.3")]);
    }

    #[test]
    fn reads_daemon_dns() {
        assert_eq!(
            daemon_dns_from(r#"{"dns": ["10.0.0.1", "bogus"], "log-driver": "local"}"#),
            vec![ip("10.0.0.1")]
        );
        assert_eq!(daemon_dns_from("{}"), [] as [std::net::IpAddr; 0]);
        assert_eq!(daemon_dns_from("not json"), [] as [std::net::IpAddr; 0]);
    }

    /// Refresh `dns` until `done` holds, waiting for reported changes in between.
    fn refresh_until(
        dns: &mut HostDns,
        changes: &crossbeam_channel::Receiver<()>,
        done: impl Fn(&HostDns) -> bool,
    ) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            dns.refresh();
            if done(dns) {
                return;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            changes
                .recv_timeout(left)
                .expect("the change to be reported");
        }
    }

    /// Write `contents` over the start of the file at `path`, in place.
    fn overwrite(path: &Path, contents: &str) {
        use std::io::Write as _;
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|mut file| file.write_all(contents.as_bytes()))
            .expect("overwrite");
    }

    #[test]
    fn reads_the_files_again_when_they_change() {
        let directory =
            std::env::temp_dir().join(format!("portcullis-host-dns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("etc")).expect("directory");
        fs::create_dir_all(directory.join("run/a")).expect("directory");
        fs::write(directory.join("run/a/stub.conf"), "nameserver 10.0.0.1\n").expect("stub");
        // resolv.conf is a link, and the other two are in directories that aren't there yet.
        let resolv_conf = directory.join("etc/resolv.conf");
        std::os::unix::fs::symlink("../run/a/stub.conf", &resolv_conf).expect("link");
        let systemd = directory.join("run/resolve/resolv.conf");
        let daemon = directory.join("etc/docker/daemon.json");
        let (changed, changes) = crossbeam_channel::unbounded();
        let mut dns = HostDns::watch_paths(
            [resolv_conf.clone(), systemd.clone(), daemon.clone()],
            changed,
        );
        assert!(dns.refresh());
        assert_eq!(dns.resolvers(), [ip("10.0.0.1")]);
        assert!(
            !dns.news.blind.load(Ordering::Acquire),
            "everything watched"
        );

        // Nothing changed: nothing is read.
        dns.resolvers = Vec::new();
        assert!(!dns.refresh());
        assert_eq!(dns.resolvers(), [] as [IpAddr; 0]);
        dns.resolvers = vec![ip("10.0.0.1")];

        // The file a link points to, rewritten in place at the same size, at once.
        overwrite(&directory.join("run/a/stub.conf"), "nameserver 10.0.0.2\n");
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.2")]
        });

        // Rewritten in place: nothing is read until the writer is done.
        {
            use std::io::Write as _;
            let mut file = fs::File::create(directory.join("run/a/stub.conf")).expect("truncate");
            std::thread::sleep(std::time::Duration::from_millis(100));
            dns.refresh();
            assert_eq!(
                dns.resolvers(),
                [ip("10.0.0.2")],
                "read while being written"
            );
            file.write_all(b"nameserver 10.0.0.7\n").expect("write");
        }
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.7")]
        });

        // A file in a directory that appears.
        fs::create_dir_all(directory.join("etc/docker")).expect("directory");
        fs::write(&daemon, r#"{"dns": ["10.0.0.3"]}"#).expect("daemon.json");
        refresh_until(&mut dns, &changes, |dns| dns.daemon() == [ip("10.0.0.3")]);

        // The link pointed elsewhere, by renaming another over it; then that file changes.
        fs::create_dir_all(directory.join("run/b")).expect("directory");
        fs::write(directory.join("run/b/other.conf"), "nameserver 10.0.0.4\n").expect("other");
        let link = directory.join("etc/resolv.conf.new");
        std::os::unix::fs::symlink("../run/b/other.conf", &link).expect("link");
        fs::rename(&link, &resolv_conf).expect("rename");
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.4")]
        });
        overwrite(&directory.join("run/b/other.conf"), "nameserver 10.0.0.5\n");
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.5")]
        });

        // Only systemd-resolved's stub: its own file, in a directory that appears.
        fs::write(&resolv_conf, "nameserver 127.0.0.53\n").expect("stub");
        fs::create_dir_all(directory.join("run/resolve")).expect("directory");
        fs::write(&systemd, "nameserver 10.0.0.6\n").expect("systemd");
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.6")]
        });

        // A file that goes away.
        fs::remove_file(&daemon).expect("remove");
        refresh_until(&mut dns, &changes, |dns| dns.daemon().is_empty());
        assert!(
            !dns.news.blind.load(Ordering::Acquire),
            "everything watched"
        );
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn reads_the_files_again_when_their_directory_goes_and_comes_back() {
        let directory = std::env::temp_dir().join(format!(
            "portcullis-host-dns-recreated-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("etc")).expect("directory");
        let resolv_conf = directory.join("etc/resolv.conf");
        fs::write(&resolv_conf, "nameserver 10.0.0.1\n").expect("resolv.conf");
        let (changed, changes) = crossbeam_channel::unbounded();
        let mut dns = HostDns::watch_paths(
            [
                resolv_conf.clone(),
                directory.join("systemd.conf"),
                directory.join("daemon.json"),
            ],
            changed,
        );
        dns.refresh();
        assert_eq!(dns.resolvers(), [ip("10.0.0.1")]);

        fs::remove_dir_all(directory.join("etc")).expect("remove");
        refresh_until(&mut dns, &changes, |dns| dns.resolvers().is_empty());
        // The directory is watched for again: what it has when it comes back is read...
        fs::create_dir_all(directory.join("etc")).expect("directory");
        fs::write(&resolv_conf, "nameserver 10.0.0.2\n").expect("resolv.conf");
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.2")]
        });
        // ...and its changes after that.
        fs::write(&resolv_conf, "nameserver 10.0.0.3\n").expect("resolv.conf");
        refresh_until(&mut dns, &changes, |dns| {
            dns.resolvers() == [ip("10.0.0.3")]
        });
        assert!(
            !dns.news.blind.load(Ordering::Acquire),
            "everything watched"
        );
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn takes_lost_reports_and_reports_of_a_directory_itself_as_changes() {
        let directory = std::env::temp_dir().join(format!(
            "portcullis-host-dns-reports-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("directory");
        let news = Arc::new(News {
            changed: AtomicBool::new(false),
            blind: AtomicBool::new(false),
        });
        let mut watcher = Watcher {
            inotify: Inotify::init(InitFlags::IN_CLOEXEC).expect("inotify"),
            paths: Arc::new([
                directory.join("resolv.conf"),
                directory.join("systemd.conf"),
                directory.join("daemon.json"),
            ]),
            names: HashMap::new(),
            news,
        };
        watcher.watch();
        let (&watched, _) = watcher.names.iter().next().expect("the directory watched");
        let event = |wd, mask, name: Option<&str>| InotifyEvent {
            wd,
            mask,
            cookie: 0,
            name: name.map(OsString::from),
        };
        // Lost reports: whatever they were about.
        let other = watcher
            .inotify
            .add_watch(&std::env::temp_dir(), AddWatchFlags::IN_CREATE)
            .expect("watch");
        assert!(watcher.concerns(&event(other, AddWatchFlags::IN_Q_OVERFLOW, None)));
        // The directory itself removed or moved, and its watch gone.
        for mask in [
            AddWatchFlags::IN_DELETE_SELF,
            AddWatchFlags::IN_MOVE_SELF,
            AddWatchFlags::IN_IGNORED,
        ] {
            assert!(watcher.concerns(&event(watched, mask, None)), "{mask:?}");
        }
        // Its files: only those that matter.
        assert!(watcher.concerns(&event(
            watched,
            AddWatchFlags::IN_MOVED_TO,
            Some("resolv.conf")
        )));
        assert!(!watcher.concerns(&event(watched, AddWatchFlags::IN_MOVED_TO, Some("hosts"))));
        // Another directory's, as of a watch no longer wanted.
        assert!(!watcher.concerns(&event(other, AddWatchFlags::IN_IGNORED, None)));
        assert!(!watcher.concerns(&event(other, AddWatchFlags::IN_CREATE, Some("resolv.conf"))));
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn reads_the_files_on_every_refresh_when_they_arent_all_watched() {
        let directory =
            std::env::temp_dir().join(format!("portcullis-host-dns-blind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("directory");
        let resolv_conf = directory.join("resolv.conf");
        fs::write(&resolv_conf, "nameserver 10.0.0.1\n").expect("resolv.conf");
        let (changed, _changes) = crossbeam_channel::unbounded();
        let mut dns = HostDns::watch_paths(
            [
                resolv_conf,
                directory.join("systemd.conf"),
                directory.join("daemon.json"),
            ],
            changed,
        );
        assert!(dns.refresh());
        dns.news.blind.store(true, Ordering::Release);
        dns.resolvers = Vec::new();
        assert!(dns.refresh());
        assert_eq!(dns.resolvers(), [ip("10.0.0.1")]);
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn leaves_out_loopback_servers() {
        let servers = resolvers_from("nameserver 127.0.0.1\nnameserver ::1\n", || None);
        assert_eq!(servers, [] as [std::net::IpAddr; 0]);
    }
}
