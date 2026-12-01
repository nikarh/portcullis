//! The host's DNS servers, as Docker's embedded DNS server uses them.
//!
//! Docker's DNS server (127.0.0.11 inside containers) forwards names it can't answer to the
//! container's `--dns` servers or, without those, to the host's. It sends those queries from
//! the container's own address, so a container policy has to allow them.

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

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

/// The host's DNS servers and Docker's daemon-wide ones, as of the last change of the files
/// they come from: the files are only read again when one of them changed (another file,
/// size, or modification or change time), or appeared or went away.
#[derive(Debug, Default)]
pub struct HostDns {
    files: Option<[Option<Stamp>; 3]>,
    resolvers: Vec<IpAddr>,
    daemon: Vec<IpAddr>,
}

/// What tells a file's contents changed: device, inode, size, modification and change time.
type Stamp = (u64, u64, u64, i64, i64, i64, i64);

impl HostDns {
    /// Read the files again if they changed since the last time.
    pub fn refresh(&mut self) {
        self.refresh_from([
            Path::new(RESOLV_CONF),
            Path::new(SYSTEMD_RESOLV_CONF),
            Path::new(DOCKER_DAEMON_CONFIG),
        ]);
    }

    /// [`Self::refresh`], from `resolv.conf`, systemd-resolved's, and Docker's `daemon.json`
    /// at `paths`.
    fn refresh_from(&mut self, paths: [&Path; 3]) {
        // Before reading: a file changed meanwhile is read again the next time.
        let files = paths.map(|path| {
            fs::metadata(path).ok().map(|file| {
                (
                    file.dev(),
                    file.ino(),
                    file.size(),
                    file.mtime(),
                    file.mtime_nsec(),
                    file.ctime(),
                    file.ctime_nsec(),
                )
            })
        });
        if self.files != Some(files) {
            let [resolv_conf, systemd_resolv_conf, daemon] = paths;
            self.resolvers = host_resolvers(resolv_conf, systemd_resolv_conf);
            self.daemon = docker_daemon_dns(daemon);
            self.files = Some(files);
        }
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

    #[test]
    fn reads_the_files_again_only_when_they_change() {
        let directory =
            std::env::temp_dir().join(format!("portcullis-host-dns-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("directory");
        let resolv_conf = directory.join("resolv.conf");
        let systemd = directory.join("systemd-resolv.conf");
        let daemon = directory.join("daemon.json");
        fs::write(&resolv_conf, "nameserver 10.0.0.1\n").expect("resolv.conf");
        let paths = [resolv_conf.as_path(), systemd.as_path(), daemon.as_path()];
        let mut dns = HostDns::default();
        dns.refresh_from(paths);
        assert_eq!(dns.resolvers(), [ip("10.0.0.1")]);
        assert_eq!(dns.daemon(), [] as [IpAddr; 0]);
        // What is read is kept while the files stay the same...
        dns.resolvers = Vec::new();
        dns.refresh_from(paths);
        assert_eq!(dns.resolvers(), [] as [IpAddr; 0]);
        // ...and read again when one changes, appears...
        fs::write(&daemon, r#"{"dns": ["10.0.0.2"]}"#).expect("daemon.json");
        dns.refresh_from(paths);
        assert_eq!(dns.resolvers(), [ip("10.0.0.1")]);
        assert_eq!(dns.daemon(), [ip("10.0.0.2")]);
        // ...is replaced...
        let replacement = directory.join("resolv.conf.new");
        fs::write(&replacement, "nameserver 10.0.0.3\n").expect("resolv.conf");
        fs::rename(&replacement, &resolv_conf).expect("rename");
        dns.refresh_from(paths);
        assert_eq!(dns.resolvers(), [ip("10.0.0.3")]);
        // ...or goes away.
        fs::remove_file(&daemon).expect("remove");
        dns.refresh_from(paths);
        assert_eq!(dns.daemon(), [] as [IpAddr; 0]);
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn leaves_out_loopback_servers() {
        let servers = resolvers_from("nameserver 127.0.0.1\nnameserver ::1\n", || None);
        assert_eq!(servers, [] as [std::net::IpAddr; 0]);
    }
}
