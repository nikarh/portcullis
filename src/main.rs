#![allow(clippy::multiple_crate_versions)]

mod checks;
mod config;
mod connection_log;
mod conntrack;
mod directory;
mod discovery;
mod dns;
mod dns_filter;
mod dns_inspect;
mod docker;
mod events;
mod fast_hash;
mod firewall;
mod host_dns;
mod host_refresh;
mod labels;
mod logging;
mod model;
mod monitor;
mod name_check;
mod names;
mod nfnetlink;
mod owners;
mod pattern;
mod policy_file;
mod quarantine;
mod quic;
mod rtnetlink;
mod source_hold;
mod systemd;
mod tools;

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, select, unbounded};
use pico_args::Arguments;
use thiserror::Error;
use tracing::{debug, error, info, trace, warn};

use crate::config::{Config, ConfigError, OnExit, QuarantineMode};
use crate::connection_log::SharedHosts;
use crate::directory::Directory;
use crate::discovery::Discovery;
use crate::dns::{HostAddresses, SystemUpstreamResolver};
use crate::docker::{
    DockerClient, DockerError, DockerEvent, DockerEventAction, DockerEventClient, DockerEventKind,
};
use crate::events::{
    ContainerAction, ContainerChange, Event, EventBus, Mode, Sinks, Warning, WarningKind,
};
use crate::firewall::{
    CtMarkBits, FirewallError, NameChecks, NftablesFirewall, Options, Plan, Restored, SavedRules,
    Update,
};
use crate::logging::LoggingError;
use crate::model::{ContainerId, RuntimeState, RuntimeStateAction};
use crate::monitor::{DockerMonitor, Fetched, MonitorError};
use crate::nfnetlink::{Overruns, QueueOverflow, is_overrun};
use crate::owners::{Owners, OwnersWriter};
use crate::source_hold::SourceHold;

/// Cargo.toml's version, with `PORTCULLIS_VERSION_SUFFIX` at build time (see build.rs).
const VERSION: &str = env!("PORTCULLIS_VERSION");
/// NFLOG group the firewall rules log decisions to.
const NFLOG_GROUP: u16 = 4242;
/// NFQUEUE number DNS answers are held in for inspection.
const DNS_QUEUE: u16 = 4242;
/// NFQUEUE number packets of not yet known containers are held in.
const SOURCE_QUEUE: u16 = 4243;
/// File in the state directory the rules of the networks are saved to (see `Saver`).
const SAVED_RULES: &str = "rules.batch";
/// Where earlier versions saved their rules, as an nft script.
const LEGACY_SAVED_RULES: &str = "rules.nft";
/// File in the state directory who each container address belongs to is saved to.
const SAVED_OWNERS: &str = "owners";
/// NFQUEUE number DNS queries of containers with `portcullis.domains` labels are held in.
const DNS_QUERY_QUEUE: u16 = 4244;
/// NFQUEUE number the same packets are held in on networks in monitor mode.
const MONITOR_SOURCE_QUEUE: u16 = 4245;
/// NFQUEUE numbers of connections through `host:` rules, whose names are checked, on
/// enforced networks and on networks in monitor mode.
const NAME_QUEUE: u16 = 4246;
const MONITOR_NAME_QUEUE: u16 = 4247;
/// How long such packets are held before they are denied. Containers are found within
/// milliseconds without Docker (see `discovery`); this only runs out for sources that
/// aren't a container's.
const SOURCE_HOLD_GRACE: Duration = Duration::from_secs(2);
/// How soon a failed rule update is tried again; twice as long after each failure in a
/// row, up to 64 times as long (about 5 minutes).
const APPLY_RETRY: Duration = Duration::from_secs(5);
/// At most this many of Docker's events go into one rule update, so that packets held for
/// containers found without Docker don't wait behind a long stream of events.
const DOCKER_EVENTS_PER_UPDATE: usize = 256;

#[derive(Debug, Error)]
enum MainError {
    #[error("argument parsing failed: {0}")]
    Args(#[from] pico_args::Error),
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("failed to initialize logging: {0}")]
    Logging(#[from] LoggingError),
    #[error("monitoring failed: {0}")]
    Monitor(#[from] MonitorError),
    #[error("docker client failed: {0}")]
    Docker(#[from] DockerError),
    #[error("firewall apply failed: {0}")]
    Firewall(#[from] FirewallError),
    #[error("failed to install signal handler: {0}")]
    SignalHandler(String),
    #[error("failed to open the events socket: {0}")]
    EventsSocket(std::io::Error),
    #[error("failed to listen for logged connections (NFLOG): {0}")]
    ConnectionLog(std::io::Error),
    #[error("failed to listen for DNS answers (NFQUEUE): {0}")]
    DnsInspection(std::io::Error),
    #[error("failed to listen for packets of new containers (NFQUEUE): {0}")]
    SourceHold(std::io::Error),
    #[error("failed to listen for connections whose names are checked (NFQUEUE): {0}")]
    NameCheck(std::io::Error),
    #[error("{0}")]
    Tool(std::io::Error),
    #[error("{0}; stopping, for the service manager to start Portcullis again")]
    Failed(String),
}

#[derive(Debug)]
// Nearly every message is an event: boxing it would allocate for each.
#[allow(clippy::large_enum_variant)]
enum DockerWorkerEvent {
    /// An event, with what Docker's API says about its container or network.
    Event(DockerEvent, Fetched),
    Reconnected,
}

fn main() {
    let mut args = Arguments::from_env();
    if args.contains(["-h", "--help"]) {
        print_help();
        return;
    }
    if args.contains(["-V", "--version"]) {
        let _ = std::io::stdout().write_all(format!("portcullis {VERSION}\n").as_bytes());
        return;
    }

    let result = match args.subcommand() {
        Ok(Some(command)) if command == "watch" => run_watch(args),
        Ok(Some(command)) if command == "audit" => run_audit(args),
        Ok(Some(command)) if command == "cleanup" => run_cleanup(args),
        Ok(Some(command)) => Err(ConfigError::UnexpectedArguments(vec![command.into()]).into()),
        Ok(None) => config::load(args)
            .map_err(MainError::from)
            .and_then(|config| run(&config)),
        Err(error) => Err(error.into()),
    };
    if let Err(error) = result {
        let _ = std::io::stderr().write_all(format!("portcullis: {error}\n").as_bytes());
        std::process::exit(1);
    }
}

fn run_watch(args: Arguments) -> Result<(), MainError> {
    let socket = config::watch_socket(args)?;
    tools::watch(&socket).map_err(MainError::Tool)
}

fn run_audit(mut args: Arguments) -> Result<(), MainError> {
    let since = args
        .opt_value_from_str::<_, String>("--since")?
        .map(|since| tools::since(&since))
        .transpose()
        .map_err(MainError::Tool)?;
    let input = args.opt_free_from_str::<PathBuf>()?;
    config::finish(args)?;
    tools::audit(input.as_deref(), since.as_deref()).map_err(MainError::Tool)
}

/// Remove every rule Portcullis owns, and the saved ones, for when it isn't going to run
/// again.
fn run_cleanup(args: Arguments) -> Result<(), MainError> {
    let state_dir = config::cleanup_state_dir(args)?;
    let firewall =
        NftablesFirewall::with_netlink(Options::default())?.saving_to(state_dir.join(SAVED_RULES));
    firewall.cleanup()?;
    firewall.forget_saved()?;
    let _ = std::fs::remove_file(state_dir.join(LEGACY_SAVED_RULES));
    let owners = state_dir.join(SAVED_OWNERS);
    match std::fs::remove_file(&owners) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(MainError::Tool(std::io::Error::new(
                error.kind(),
                format!("can't remove {}: {error}", owners.display()),
            )));
        }
        _ => {}
    }
    let _ = std::io::stdout().write_all(b"portcullis: firewall rules removed\n");
    Ok(())
}

fn print_help() {
    let usage = "\
Portcullis limits what Docker containers can connect to, using labels on networks and
containers.

USAGE:
  portcullis [OPTIONS]                 run the firewall daemon
  portcullis watch [--events-socket <path>]
                                       show live events of a running daemon
  portcullis audit [--since <time>] [FILE]
                                       summarize what containers tried that their labels
                                       don't allow, from JSON events (FILE or stdin), from
                                       <time> (UTC, such as 2026-11-06T10:30) or that long
                                       ago (such as 12h or 7d) on
  portcullis cleanup [--state-dir <path>]
                                       remove all firewall rules Portcullis left in place,
                                       and the saved ones

Settings are read from /etc/portcullis/config.toml if it exists, where each option below
is a key without its --, e.g. monitor = true or deny-action = \"drop\". Options given on
the command line override it. watch and cleanup read it too.

OPTIONS:
  --config <path>              Config file to read instead (it must exist)
  --docker-socket <path>       Docker API socket (default: /var/run/docker.sock)
  --docker-root <path>         Docker's data directory, read for containers that just
                               started (default: /var/lib/docker)
  --monitor                    Monitor mode everywhere: report what would be denied, deny
                               nothing
  --monitor-network <name>     Watch this network in monitor mode without a label, or every
                               bridge network with *; repeat for more (in the config file:
                               monitor-networks = [...])
  --deny-action <reject|drop>  Reject denied traffic with an ICMP error, or drop it
                               silently (default: reject)
  --log-allowed <always|monitor|never>
                               Which allowed connections and DNS lookups are reported;
                               denied ones always are (default: monitor, i.e. on networks
                               in monitor mode)
  --hostname-hold <duration>   How long an address of a host: rule stays allowed after DNS
                               last returned it: seconds, or with s, m, h or d (default: 1h)
  --name-checks <lenient|strict>
                               What host: rules do with connections that don't name a
                               server (TLS without a server name, other protocols, UDP):
                               allow them by address, or deny them (default: lenient)
  --ct-mark-mask <mask>        Bits of connection marks name checks use, at least 4
                               contiguous ones (default: 0x00f00000)
  --events-socket <path>       Serve events as JSON lines on this Unix socket (mode 0600;
                               off by default)
  --alert-exec <command>       Run this command with sh -c for every denial and warning,
                               the event as JSON on stdin
  --alert-interval <seconds>   Raise the same alert at most once per interval
                               (default: 600)
  --log-format <text|json>     Format of events (stdout) and diagnostics (stderr)
                               (default: text)
  --log-level <level>          error, warn, info, debug or trace (default: info)
  --connection-limit <n|none>  Open connections a container may have at a time, unless
                               its labels say otherwise (default: 16384)
  --quarantine <isolate|report|off>
                               Cut off containers that send with someone else's address
                               or MAC, or whose traffic is denied too often, until they
                               restart; or only report it (default: isolate)
  --quarantine-denials <n>     Denied connections per minute past which a container is
                               quarantined (default: 1000)
  --state-dir <path>           Where the rules are saved, to be put back first thing at
                               the next start (default: /var/lib/portcullis)
  --policy-dir <path>          Where the files portcullis.policy-file labels name are
                               (default: /etc/portcullis/policies)
  --on-exit <keep|remove>      Keep the firewall rules in place when stopping, or remove
                               them (default: keep; remove them later with
                               portcullis cleanup)
  -V, --version                Show the version
  -h, --help                   Show this help

Documentation: https://portcullis.arhipov.net/
";
    let _ = std::io::stdout().write_all(usage.as_bytes());
}

/// Read Docker's events from `since` on (when the state was read), and send them on
/// `event_tx`, with what Docker's API says about them (see `Fetched`). After the stream
/// fails, events may have been missed: once it is back, `Reconnected` says the state has to
/// be read again.
fn spawn_docker_event_worker(
    docker_socket: String,
    since: Option<i64>,
    managed_networks: SharedNetworks,
    event_tx: Sender<DockerWorkerEvent>,
    stop: docker::events::Stop,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut since = since;
        let mut missed = false;
        let mut api = DockerApiConnection::new(&docker_socket);
        loop {
            let mut event_client = loop {
                match DockerEventClient::connect(&docker_socket, since, &stop) {
                    Ok(client) => break client,
                    Err(_) if stop.stopped() => return,
                    Err(error) => {
                        error!(%error, "docker event stream connect failed; retrying");
                        (since, missed) = (None, true);
                        if stop.sleep(Duration::from_secs(1)) {
                            return;
                        }
                    }
                }
            };
            if missed && event_tx.send(DockerWorkerEvent::Reconnected).is_err() {
                return;
            }
            loop {
                match event_client.next_event() {
                    Ok(Some(event)) => {
                        let fetched = api.fetch(&event, &managed_networks);
                        if event_tx
                            .send(DockerWorkerEvent::Event(event, fetched))
                            .is_err()
                        {
                            return;
                        }
                    }
                    Ok(None) => {}
                    Err(_) if stop.stopped() => return,
                    Err(error) => {
                        error!(%error, "docker event stream failed");
                        (since, missed) = (None, true);
                        if stop.sleep(Duration::from_secs(1)) {
                            return;
                        }
                        break;
                    }
                }
            }
        }
    })
}

/// The IDs of the networks Portcullis manages, as the main loop last knew them, for the
/// thread reading Docker's events.
#[derive(Clone, Default)]
struct SharedNetworks(Arc<RwLock<HashSet<String>>>);

impl SharedNetworks {
    /// Take over the networks of `state`; only those that changed are copied.
    fn update(&self, state: &RuntimeState) {
        let networks = state.networks();
        let unchanged = |known: &HashSet<String>| {
            known.len() == networks.len()
                && networks
                    .keys()
                    .all(|network| known.contains(network.as_str()))
        };
        if unchanged(&self.0.read().unwrap_or_else(PoisonError::into_inner)) {
            return;
        }
        let mut known = self.0.write().unwrap_or_else(PoisonError::into_inner);
        known.retain(|network| networks.contains_key(network.as_str()));
        for network in networks.keys() {
            if !known.contains(network.as_str()) {
                known.insert(network.to_string());
            }
        }
    }

    fn contains(&self, network: &str) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(network)
    }
}

/// A connection to Docker's API, made when needed, and again after it failed.
struct DockerApiConnection<'a> {
    socket: &'a str,
    client: Option<DockerClient>,
}

impl<'a> DockerApiConnection<'a> {
    const fn new(socket: &'a str) -> Self {
        Self {
            socket,
            client: None,
        }
    }

    /// What Docker says about `event`'s container or network. A connection that failed
    /// is made again, once.
    fn fetch(&mut self, event: &DockerEvent, managed: &SharedNetworks) -> Fetched {
        let mut fetched = Fetched::Nothing;
        for _ in 0..2 {
            let mut client = match self.client.take() {
                Some(client) => client,
                None => match DockerClient::connect(self.socket) {
                    Ok(client) => client,
                    Err(error) => return failed(event, error),
                },
            };
            fetched = monitor::fetch(&mut client, event, |network| managed.contains(network));
            let broken = matches!(
                &fetched,
                Fetched::Container(Err(DockerError::SocketIo(_)))
                    | Fetched::Network(Err(DockerError::SocketIo(_)))
            );
            if !broken {
                self.client = Some(client);
                break;
            }
        }
        fetched
    }
}

/// `Fetched` for an event whose fetch failed with `error`.
fn failed(event: &DockerEvent, error: DockerError) -> Fetched {
    match event.kind {
        DockerEventKind::Network if event.action != DockerEventAction::Connect => {
            Fetched::Network(Err(error))
        }
        _ => Fetched::Container(Err(error)),
    }
}

/// What a managed container address looked like at the last apply.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Managed {
    container: String,
    network: String,
    monitor: bool,
}

/// Applies rules and reports what changed.
struct Applier {
    source_hold: SourceHold,
    firewall: Arc<NftablesFirewall>,
    hosts: SharedHosts,
    directory: Arc<Directory>,
    /// Tells the thread that looks hostnames up again that the rules changed.
    refresh: Sender<()>,
    bus: EventBus,
    monitor_all: bool,
    managed: HashMap<IpAddr, Managed>,
    /// The container (and its MAC) each container address belonged to at the last update.
    owners: Owners,
    owners_writer: OwnersWriter,
    /// Forgets the tracked connections of addresses that change hands.
    connections: conntrack::Forgetter,
    host_dns: host_dns::HostDns,
    /// Containers already reported as not having observable DNS.
    unobservable_reported: HashSet<String>,
    /// Containers whose bridge port can't be found, and why, as last reported.
    port_problems: HashSet<(ContainerId, rtnetlink::PortProblem)>,
    /// Bridge ports reported as a known container's that its rules didn't have (and the
    /// rules updated for), until the rules have them.
    missing_ports_reported: HashSet<u32>,
    /// Updates that failed in a row: the rules are those of an earlier state.
    failures: u32,
    saver: Saver,
    /// Finds containers' bridge ports.
    ports: rtnetlink::PortFinder,
}

/// How long a save waits for the next update (see `Saver`).
const SAVE_SETTLE: Duration = Duration::from_secs(1);
/// How long a save waits for updates to settle at most.
const SAVE_DELAY: Duration = Duration::from_secs(5);

/// Saves the rules of updates for the next start (see `NftablesFirewall::save`, which
/// writes only when the networks or options changed), in a thread of its own: writing
/// takes a while, and the main loop may have the next update to apply already. Updates
/// come in bursts (networks that a Compose project creates), so a save waits until they
/// settle (`SAVE_SETTLE`, at most `SAVE_DELAY` after the first one it waits for), and the
/// latest is saved with `save`. Dropping it saves the last one right away, and waits for
/// that.
struct Saver {
    plans: Option<Sender<Arc<Plan>>>,
    thread: Option<thread::JoinHandle<()>>,
    /// The last save failed: the rules in place aren't saved yet.
    failed: Arc<AtomicBool>,
}

impl Saver {
    fn spawn(
        settle: Duration,
        delay: Duration,
        mut save: impl FnMut(&Plan) -> Result<(), FirewallError> + Send + 'static,
    ) -> Self {
        let (plans, received) = unbounded::<Arc<Plan>>();
        let failed = Arc::new(AtomicBool::new(false));
        let failing = Arc::clone(&failed);
        let thread = thread::spawn(move || {
            while let Ok(mut plan) = received.recv() {
                let latest = Instant::now() + delay;
                loop {
                    let left = latest.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        plan = received.try_iter().last().unwrap_or(plan);
                        break;
                    }
                    match received.recv_timeout(settle.min(left)) {
                        Ok(newer) => plan = newer,
                        // Settled, or stopping: save now.
                        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                    }
                }
                let result = save(&plan);
                failing.store(result.is_err(), Ordering::Relaxed);
                if let Err(error) = result {
                    warn!(%error, "can't save the rules; the next start begins without them");
                }
            }
        });
        Self {
            plans: Some(plans),
            thread: Some(thread),
            failed,
        }
    }

    /// Whether the last save failed, and the rules in place should be saved again.
    fn unsaved(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    fn save(&self, plan: Arc<Plan>) {
        if let Some(plans) = &self.plans {
            let _ = plans.send(plan);
        }
    }
}

impl Drop for Saver {
    fn drop(&mut self) {
        self.plans = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Of `current`, what `previous` didn't have; `previous` becomes `current`. What goes away
/// and comes back is new again.
fn new_since<T: Clone + Eq + std::hash::Hash>(
    previous: &mut HashSet<T>,
    current: Vec<T>,
) -> Vec<T> {
    let current: HashSet<T> = current.into_iter().collect();
    let new = current.difference(previous).cloned().collect();
    *previous = current;
    new
}

/// When to try a failed update again, after `failures` in a row.
fn apply_retry(failures: u32) -> Option<Duration> {
    let doublings = failures.checked_sub(1)?.min(6);
    Some(APPLY_RETRY * 2_u32.pow(doublings))
}

impl Applier {
    fn apply(&mut self, state: &mut RuntimeState) -> Result<(), MainError> {
        let started = Instant::now();
        // Read again if it changed (and wasn't taken in yet), or if it isn't watched.
        self.host_dns.refresh();
        if state.daemon_dns() != self.host_dns.daemon() {
            state.set_daemon_dns(self.host_dns.daemon().to_vec());
        }
        let finding = Instant::now();
        let found = match self.ports.find(state) {
            Ok(found) => found,
            Err(error) => {
                warn!(%error, "can't find containers' bridge ports; checking their traffic by address and MAC only");
                rtnetlink::Ports::default()
            }
        };
        self.report_port_problems(state, found.problems);
        state.set_ports(found.ports, found.absent);
        state.set_stopping(found.stopping);
        let state = &*state;
        let ports = finding.elapsed();
        let forgetting = Instant::now();
        self.forget_reassigned_connections(state);
        let connections = forgetting.elapsed();
        let result = {
            let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
            let directory = &self.directory;
            let source_hold = &self.source_hold;
            let owners_writer = &self.owners_writer;
            self.firewall.apply_with(
                state,
                &mut *hosts,
                self.host_dns.resolvers(),
                self.monitor_all,
                |plan| {
                    // Who the addresses belong to under these rules is saved before they
                    // are in place.
                    owners_writer.wait();
                    directory.expect(plan);
                },
                // Before anything else: packets held for the rules go through them.
                |plan| directory.update_then(plan, || source_hold.rules_applied()),
            )
        };
        if self.owners_writer.take_failed() {
            self.owners.save_failed();
        }
        match result {
            Ok(Update {
                plan,
                changed: false,
                ..
            }) => {
                self.failures = 0;
                // Nothing to report but warnings about containers.
                self.report_changes(state, &plan);
                // A save that failed is tried again on every update, changed or not.
                if self.saver.unsaved() {
                    self.saver.save(plan);
                }
                Ok(())
            }
            Ok(Update { plan, written, .. }) => {
                self.failures = 0;
                // "applied" closes an update: everything it caused comes before it.
                self.report_changes(state, &plan);
                self.bus.applied(
                    plan.sources.iter().map(|source| source.address).collect(),
                    plan.unresolved_hosts.clone(),
                );
                let _ = self.refresh.send(());
                info!("firewall rules applied");
                debug!(
                    total = ?started.elapsed(),
                    ports = ?ports,
                    connections = ?connections,
                    "rule update timings"
                );
                // The saved rules are those of this plan already when none changed.
                if written || self.saver.unsaved() {
                    self.saver.save(plan);
                }
                Ok(())
            }
            Err(error) => {
                // The rules in place are still the earlier ones: reports are attributed by
                // them, not by the sources of the plan that wasn't put in place.
                self.directory.forget_expected();
                self.failures = self.failures.saturating_add(1);
                self.bus.publish(&Event::ApplyFailed {
                    error: error.to_string(),
                });
                Err(MainError::Firewall(error))
            }
        }
    }

    /// Warn about each container whose port can't be found, once until that changes:
    /// updates come many at a time, and each would say the same.
    fn report_port_problems(
        &mut self,
        state: &RuntimeState,
        problems: Vec<(ContainerId, rtnetlink::PortProblem)>,
    ) {
        for (container, problem) in new_since(&mut self.port_problems, problems) {
            let name = state
                .containers()
                .get(&container)
                .map_or_else(|| container.to_string(), |known| known.name.to_string());
            warn!(container = %name, "{problem}; checking its traffic by address and MAC only");
        }
    }

    /// Delete the tracked connections of addresses that left their container, before rules
    /// for a new owner are applied (see `conntrack` and `owners`).
    fn forget_reassigned_connections(&mut self, state: &RuntimeState) {
        let reassigned = self.owners.update(state);
        // Written while the rules are rendered; the rules wait for it.
        self.owners_writer.start(&mut self.owners);
        if let Err(error) = self.connections.forget(&reassigned) {
            warn!(%error, "can't forget the tracked connections of reassigned addresses; a container that got a removed container's address may keep using its connections");
        }
    }

    /// Container addresses that became managed or released, and containers whose DNS
    /// lookups Portcullis can't see.
    fn report_changes(&mut self, state: &RuntimeState, plan: &Plan) {
        let is = |managed: &Managed, source: &firewall::Source| {
            managed.container == source.container.as_str()
                && managed.network == source.network
                && managed.monitor == source.monitor
        };
        let change = |action, address: IpAddr, managed: &Managed| {
            Event::Container(ContainerChange {
                action,
                container: managed.container.clone(),
                network: managed.network.clone(),
                address,
                mode: if managed.monitor {
                    Mode::Monitor
                } else {
                    Mode::Enforce
                },
            })
        };
        // Only what changed is compared and kept anew: an update usually changes one
        // container of many.
        let current: HashMap<IpAddr, &firewall::Source> = plan
            .sources
            .iter()
            .map(|source| (source.address, source))
            .collect();
        let bus = &self.bus;
        self.managed.retain(|address, managed| {
            let kept = current
                .get(address)
                .is_some_and(|source| is(managed, source));
            if !kept {
                bus.publish(&change(ContainerAction::Released, *address, managed));
            }
            kept
        });
        for (address, source) in current {
            if self.managed.contains_key(&address) {
                continue;
            }
            let managed = Managed {
                container: source.container.to_string(),
                network: source.network.clone(),
                monitor: source.monitor,
            };
            self.bus
                .publish(&change(ContainerAction::Managed, address, &managed));
            self.managed.insert(address, managed);
        }

        for container in state.containers().values() {
            if container.attachments.is_empty()
                || container
                    .policy
                    .acknowledged
                    .contains(&WarningKind::DnsNotObservable)
                || !container.runtime_dns_servers.is_empty()
                || !state.daemon_dns().is_empty()
                || !self
                    .unobservable_reported
                    .insert(container.name.to_string())
            {
                continue;
            }
            self.bus.publish(&Event::Warning(Warning {
                kind: WarningKind::DnsNotObservable,
                container: Some(container.name.to_string()),
                message: "Docker resolves this container's names from the host, where Portcullis can't see them: no domains on its events, and host: rules only allow what Portcullis resolves itself. Set dns in /etc/docker/daemon.json or on the container.".to_string(),
            }));
        }
        let names: HashSet<&str> = state
            .containers()
            .values()
            .map(|container| container.name.as_str())
            .collect();
        self.unobservable_reported
            .retain(|name| names.contains(name.as_str()));
    }
}

/// Find the containers behind bridge ports packets are held from, without waiting for
/// Docker (see `discovery`), and apply rules for them.
///
/// A container found that is already known as it is, but whose rules don't have the port
/// it was found behind, means the rules went out of step with the host: that is reported,
/// and the rules are updated anyway, which finds every container's port again, once per
/// port.
fn discover(
    discovery: &mut Discovery,
    ports: HashSet<u32>,
    state: &mut RuntimeState,
    applier: &mut Applier,
) {
    let directory = &applier.directory;
    applier
        .missing_ports_reported
        .retain(|port| directory.by_port(*port).is_none());
    let mut changed = false;
    if let Err(error) = applier.ports.refresh() {
        debug!(%error, "can't bring the host's interfaces up to date");
    }
    for port in ports {
        if applier.directory.by_port(port).is_some() {
            continue;
        }
        let started = Instant::now();
        match discovery.container(port, state.networks(), &applier.ports) {
            Ok(Some(container)) => {
                let name = container.name.clone();
                let placed = container.attachments.iter().all(|attachment| {
                    state
                        .port(attachment.ip_address)
                        .known()
                        .is_some_and(|known| known.index == port)
                });
                if state.apply_action(RuntimeStateAction::DiscoverContainer {
                    container: Box::new(container),
                }) {
                    info!(container = %name, port, took = ?started.elapsed(), "found a container behind a bridge port before Docker reported it");
                    changed = true;
                } else if !placed && applier.missing_ports_reported.insert(port) {
                    warn!(container = %name, port, "the rules didn't have the bridge port of a running container they knew; updating them");
                    // Whatever made them lose it, the update asks for every container's
                    // namespace again.
                    applier.ports.forget_namespaces();
                    changed = true;
                }
            }
            Ok(None) => trace!(port, "no container behind the port yet"),
            Err(error) => debug!(port, %error, "can't find the container behind a port"),
        }
    }
    if changed && let Err(error) = applier.apply(state) {
        error!(%error, "firewall apply failed; continuing");
    }
}

/// Ask on `discover` for the container behind each bridge port to be found whenever the
/// kernel reports a change of the port (Docker attaches it, then it comes up once the
/// container's interface is up with its address), before the container sends anything:
/// its rules are then usually in place before its first packet, which isn't held at all. Packets held from
/// a port still ask for it (see `source_hold`), so this only makes it sooner: if the
/// container has no process yet, or the kernel's reports can't be read, its first packet
/// asks again.
fn watch_ports(discover: Sender<u32>) {
    let mut watch = match rtnetlink::PortWatch::open() {
        Ok(watch) => watch,
        Err(error) => {
            warn!(%error, "can't watch for new bridge ports; containers are found once they send");
            return;
        }
    };
    thread::spawn(move || {
        let mut overruns = Overruns::default();
        loop {
            match watch.receive() {
                Ok(ports) => {
                    for port in ports {
                        if discover.send(port).is_err() {
                            return;
                        }
                    }
                }
                Err(error) if is_overrun(&error) => {
                    if overruns.report() {
                        debug!(
                            "bridge ports changed faster than they could be read; containers whose ports were missed are found once they send"
                        );
                    }
                }
                Err(error) => {
                    warn!(%error, "can't watch for new bridge ports anymore; containers are found once they send");
                    return;
                }
            }
        }
    });
}

/// Cut a misbehaving container off from its networks, or report that it would be.
fn quarantine_container(
    mode: QuarantineMode,
    misbehaviour: &quarantine::Misbehaviour,
    state: &mut RuntimeState,
    applier: &mut Applier,
    bus: &EventBus,
) {
    let Some(id) = state
        .containers()
        .values()
        .find(|container| *container.name == *misbehaviour.container)
        .map(|container| container.id.clone())
    else {
        return;
    };
    let message = match mode {
        QuarantineMode::Off => return,
        QuarantineMode::Report => format!(
            "would be cut off from its networks (--quarantine report): {}",
            misbehaviour.reason
        ),
        QuarantineMode::Isolate => {
            if !state.quarantine(&id) {
                return;
            }
            if let Err(error) = applier.apply(state) {
                error!(%error, "firewall apply failed; continuing");
            }
            format!(
                "cut off from its networks: {}. Restart the container to let it back",
                misbehaviour.reason
            )
        }
    };
    warn!(container = %misbehaviour.container, "{message}");
    bus.publish(&Event::Warning(Warning {
        kind: WarningKind::Quarantined,
        container: Some(misbehaviour.container.clone()),
        message,
    }));
}

fn publish_warnings<A: docker::DockerApi>(monitor: &mut DockerMonitor<A>, bus: &EventBus) {
    for warning in monitor.take_warnings() {
        bus.publish(&Event::Warning(warning));
    }
}

#[allow(clippy::too_many_lines)]
fn run(config: &Config) -> Result<(), MainError> {
    logging::init_logging(config.log_level, config.log_format)?;
    exit_on_panic();
    info!(
        version = VERSION,
        docker_socket = %config.docker_socket,
        monitor = config.monitor,
        monitor_networks = ?config.monitor_networks,
        "portcullis started"
    );

    let bus = EventBus::new(&Sinks {
        stdout: Some(config.log_format),
        socket: config.events_socket.clone(),
        alert_command: config.alert_exec.clone(),
        alert_interval: config.alert_interval,
    })
    .map_err(MainError::EventsSocket)?;

    let name_checks = NameChecks {
        enforce: NAME_QUEUE,
        monitor: MONITOR_NAME_QUEUE,
        // Checked when the config was read.
        marks: CtMarkBits::from_mask(config.ct_mark_mask).unwrap_or_default(),
    };
    let firewall = Arc::new(
        NftablesFirewall::with_netlink(Options {
            deny: config.deny_action,
            log_group: NFLOG_GROUP,
            log_allowed: config.log_allowed,
            dns_queue: Some(DNS_QUEUE),
            source_queue: Some(SOURCE_QUEUE),
            monitor_source_queue: Some(MONITOR_SOURCE_QUEUE),
            connection_limit: config.connection_limit,
            dns_query_queue: Some(DNS_QUERY_QUEUE),
            name_checks: Some(name_checks),
        })?
        .saving_to(config.state_dir.join(SAVED_RULES)),
    );

    // Before anything else, get the last run's rules in place: after a reboot there are
    // none, and Docker may be about to start containers. Their bridge ports are new, so
    // their packets are held until this run's first update has rules for them. That update
    // changes these rules in one step.
    match firewall.restore() {
        Ok(Restored::Kept) => info!("kept the rules of the last run in place"),
        Ok(Restored::Saved) => info!("restored the rules of the last run"),
        Ok(Restored::Nothing) => info!("no rules of a last run to restore"),
        Err(error) => warn!(%error, "can't restore the rules of the last run"),
    }
    // What earlier versions saved, which this one doesn't read: the next update saves the
    // rules anew.
    let _ = std::fs::remove_file(config.state_dir.join(LEGACY_SAVED_RULES));

    let directory = Arc::new(Directory::default());
    let hosts: SharedHosts = Arc::new(Mutex::new(HostAddresses::new(
        SystemUpstreamResolver,
        config.hostname_hold,
    )));
    let (misbehaviour_tx, misbehaviour_rx) = unbounded::<quarantine::Misbehaviour>();
    // Threads that read the kernel's queues and logs say here when they can't go on.
    let (failed_tx, failed_rx) = unbounded::<String>();
    connection_log::spawn(
        NFLOG_GROUP,
        Arc::clone(&directory),
        Arc::clone(&hosts),
        bus.clone(),
        (config.quarantine != QuarantineMode::Off)
            .then(|| quarantine::Watch::new(misbehaviour_tx, config.quarantine_denials)),
        failed_tx.clone(),
    )
    .map_err(MainError::ConnectionLog)?;
    dns_filter::spawn(
        DNS_QUERY_QUEUE,
        Arc::clone(&directory),
        bus.clone(),
        failed_tx.clone(),
    )
    .map_err(MainError::DnsInspection)?;
    dns_inspect::spawn(
        DNS_QUEUE,
        config.log_allowed,
        Arc::clone(&firewall),
        Arc::clone(&directory),
        Arc::clone(&hosts),
        bus.clone(),
        failed_tx.clone(),
    )
    .map_err(MainError::DnsInspection)?;

    name_check::spawn(
        name_check::Settings {
            checks: name_checks,
            strictness: config.name_checks,
            log_allowed: config.log_allowed,
            // Only for the end-to-end tests, which can't wait minutes.
            idle_check: std::env::var("PORTCULLIS_NAME_IDLE_CHECK")
                .ok()
                .and_then(|seconds| seconds.parse().ok())
                .map_or(name_check::IDLE_CHECK, Duration::from_secs),
        },
        &directory,
        &bus,
        &failed_tx,
    )
    .map_err(MainError::NameCheck)?;

    let (discover_tx, discover_rx) = unbounded::<u32>();
    watch_ports(discover_tx.clone());
    let source_hold = source_hold::spawn(
        SOURCE_QUEUE,
        QueueOverflow::Drop,
        SOURCE_HOLD_GRACE,
        Arc::clone(&directory),
        discover_tx.clone(),
        failed_tx.clone(),
    )
    .map_err(MainError::SourceHold)?
    .and(
        source_hold::spawn(
            MONITOR_SOURCE_QUEUE,
            QueueOverflow::Accept,
            SOURCE_HOLD_GRACE,
            Arc::clone(&directory),
            discover_tx,
            failed_tx,
        )
        .map_err(MainError::SourceHold)?,
    );
    let mut discovery = Discovery::new(
        config.docker_root.clone(),
        discovery::DEFAULT_CGROUP_ROOT.into(),
        config.policy_dir.clone(),
    )
    .map_err(MainError::SourceHold)?;

    let (refresh_tx, refresh_rx) = unbounded::<()>();
    let (resolved_tx, resolved_rx) = unbounded::<()>();
    host_refresh::spawn(
        Arc::clone(&firewall),
        Arc::clone(&directory),
        Arc::clone(&hosts),
        refresh_rx,
        resolved_tx,
    );
    let (host_dns_tx, host_dns_rx) = unbounded::<()>();
    let mut applier = Applier {
        source_hold,
        firewall: Arc::clone(&firewall),
        hosts,
        directory,
        refresh: refresh_tx,
        bus: bus.clone(),
        monitor_all: config.monitor,
        managed: HashMap::new(),
        owners: Owners::load(config.state_dir.join(SAVED_OWNERS)).unwrap_or_else(|error| {
            warn!(%error, "can't read who container addresses belonged to at the last run");
            Owners::default()
        }),
        owners_writer: OwnersWriter::spawn(),
        connections: conntrack::Forgetter::default(),
        host_dns: host_dns::HostDns::watch(host_dns_tx),
        unobservable_reported: HashSet::new(),
        port_problems: HashSet::new(),
        missing_ports_reported: HashSet::new(),
        failures: 0,
        saver: {
            let firewall = Arc::clone(&firewall);
            let mut saved = SavedRules::default();
            Saver::spawn(SAVE_SETTLE, SAVE_DELAY, move |plan| {
                firewall.save(plan, &mut saved)
            })
        },
        ports: rtnetlink::PortFinder::open().map_err(MainError::SourceHold)?,
    };

    let (terminate_tx, terminate_rx) = unbounded::<()>();
    ctrlc::set_handler(move || {
        let _ = terminate_tx.send(());
    })
    .map_err(|error| MainError::SignalHandler(error.to_string()))?;

    // Ready: the rules are in place and their queues are read. Docker can start.
    systemd::notify("READY=1\nSTATUS=Waiting for Docker");
    let Some((mut monitor, mut runtime_state, since)) =
        wait_for_docker(config, &terminate_rx, &failed_rx)?
    else {
        return shut_down(config, &firewall);
    };
    systemd::notify("STATUS=Running");
    monitor.check_containers(&runtime_state);
    publish_warnings(&mut monitor, &bus);
    applier.apply(&mut runtime_state)?;

    let (docker_tx, docker_rx) = unbounded::<DockerWorkerEvent>();
    let docker_stop = docker::events::Stop::default();

    // Events from when the state was read on: a container started while the rules were
    // being applied isn't missed.
    let managed_networks = SharedNetworks::default();
    managed_networks.update(&runtime_state);
    let docker_thread = spawn_docker_event_worker(
        config.docker_socket.clone(),
        since,
        managed_networks.clone(),
        docker_tx,
        docker_stop.clone(),
    );

    let outcome = loop {
        let retry = apply_retry(applier.failures)
            .map_or_else(crossbeam_channel::never, crossbeam_channel::after);
        select! {
            recv(retry) -> _ => {
                info!("trying the failed rule update again");
                if let Err(error) = applier.apply(&mut runtime_state) {
                    error!(%error, "firewall apply failed again");
                }
            }
            recv(resolved_rx) -> _ => {
                // A hostname that didn't resolve does now: its addresses are in place, the
                // update reports it.
                while resolved_rx.try_recv().is_ok() {}
                if let Err(error) = applier.apply(&mut runtime_state) {
                    error!(%error, "firewall apply failed; continuing");
                }
            }
            recv(host_dns_rx) -> _ => {
                // The host's DNS configuration changed: the rules follow its servers.
                while host_dns_rx.try_recv().is_ok() {}
                if applier.host_dns.refresh()
                    && let Err(error) = applier.apply(&mut runtime_state)
                {
                    error!(%error, "firewall apply failed; continuing");
                }
            }
            recv(terminate_rx) -> _ => {
                info!("termination signal received; cleanup will start now");
                break Ok(());
            }
            recv(failed_rx) -> message => break Err(failure(message)),
            recv(discover_rx) -> port => {
                if let Ok(port) = port {
                    // Asked for by every held packet: once for each port.
                    let ports: HashSet<u32> =
                        std::iter::once(port).chain(discover_rx.try_iter()).collect();
                    discover(&mut discovery, ports, &mut runtime_state, &mut applier);
                }
            }
            recv(misbehaviour_rx) -> message => {
                if let Ok(misbehaviour) = message {
                    quarantine_container(
                        config.quarantine,
                        &misbehaviour,
                        &mut runtime_state,
                        &mut applier,
                        &bus,
                    );
                }
            }
            recv(docker_rx) -> message => {
                let Ok(message) = message else {
                    break Ok(());
                };
                // Docker sends a handful of events for every container that starts or goes,
                // and many at once when a project starts or stops. Those that queued up
                // while the last update was applied all go into the next one, rather than
                // an update each: an update takes longer the more containers there are.
                let mut changed = false;
                for message in std::iter::once(message)
                    .chain(docker_rx.try_iter())
                    .take(DOCKER_EVENTS_PER_UPDATE)
                {
                    changed |= handle_docker_message(
                        message,
                        config,
                        &mut monitor,
                        &mut runtime_state,
                        &managed_networks,
                        &bus,
                    );
                }
                if changed && let Err(error) = applier.apply(&mut runtime_state) {
                    error!(%error, "firewall apply failed; continuing");
                }
            }
        }
    };

    docker_stop.stop();
    let _ = docker_thread.join();
    // The last update is saved before the rules may be removed, and the saved ones with them.
    drop(applier);
    // A failure leaves the rules in place, whatever --on-exit says: Portcullis is about to
    // be started again.
    outcome?;
    shut_down(config, &firewall)
}

/// Take in a message of the thread reading Docker's events. Returns whether the rules have
/// to be updated.
fn handle_docker_message(
    message: DockerWorkerEvent,
    config: &Config,
    monitor: &mut DockerMonitor<DockerClient>,
    runtime_state: &mut RuntimeState,
    managed_networks: &SharedNetworks,
    bus: &EventBus,
) -> bool {
    match message {
        DockerWorkerEvent::Event(event, mut fetched) => {
            trace!(event = ?event, "docker event received");
            if event.kind == DockerEventKind::Container
                && matches!(
                    event.action,
                    DockerEventAction::Kill | DockerEventAction::Stop
                )
            {
                runtime_state.stopped(&event.id.clone().into());
            }
            let mut changed = false;
            if event.kind == DockerEventKind::Container && event.action == DockerEventAction::Start
            {
                match std::mem::replace(&mut fetched, Fetched::Nothing) {
                    Fetched::Container(inspect) => {
                        monitor.check_inspected(runtime_state, &event.id, inspect);
                    }
                    _ => monitor.check_container(runtime_state, &event.id),
                }
                publish_warnings(monitor, bus);
                // A restart through Docker starts it over from a clean state.
                if runtime_state.started(&event.id.clone().into()) {
                    info!(container = %event.id, "quarantined container restarted; letting it back");
                    changed = true;
                }
            }
            if !event.is_relevant_for_policy_refresh() {
                return changed;
            }
            let update = monitor
                .resolve_fetched_event_action(runtime_state, event, fetched)
                .map(|action| action.is_some_and(|value| runtime_state.apply_action(value)));
            managed_networks.update(runtime_state);
            publish_warnings(monitor, bus);
            match update {
                Ok(false) => trace!("docker event produced no policy state changes"),
                Ok(true) => changed = true,
                Err(error) => error!(%error, "runtime state refresh failed; continuing"),
            }
            changed
        }
        DockerWorkerEvent::Reconnected => {
            info!("docker event stream reconnected; reinitializing monitor state");
            let client = match DockerClient::connect(&config.docker_socket) {
                Ok(client) => client,
                Err(error) => {
                    error!(%error, "docker client reconnect for monitor failed");
                    return false;
                }
            };
            *monitor = DockerMonitor::new(client)
                .with_monitored_networks(config.monitor_networks.clone())
                .with_policy_dir(config.policy_dir.clone());
            match monitor.initialize() {
                Ok(mut state) => {
                    // Docker restarting doesn't let quarantined containers back.
                    state.keep_quarantine(runtime_state);
                    *runtime_state = state;
                    managed_networks.update(runtime_state);
                    monitor.check_containers(runtime_state);
                    publish_warnings(monitor, bus);
                    true
                }
                Err(error) => {
                    error!(%error, "monitor reinitialize failed after reconnect");
                    false
                }
            }
        }
    }
}

/// Why a thread Portcullis can't do without ended.
fn failure(message: Result<String, crossbeam_channel::RecvError>) -> MainError {
    MainError::Failed(
        message.unwrap_or_else(|_| "the threads reading the kernel's queues ended".to_string()),
    )
}

/// A panic anywhere stops Portcullis with an error, for its service manager to start it
/// again: a thread that ended on its own would leave it running without part of its job.
fn exit_on_panic() {
    std::panic::set_hook(Box::new(|info| {
        error!("{info}; stopping, for the service manager to start Portcullis again");
        std::process::exit(101);
    }));
}

/// Docker's state, and when it was read.
type Connected = (DockerMonitor<DockerClient>, RuntimeState, Option<i64>);

/// Connect to Docker and read its state, retrying until it answers: Portcullis starts
/// before Docker when it runs as a service. With the state, when it was read (see
/// `DockerEventClient::connect`). `None` when Portcullis is asked to stop first.
fn wait_for_docker(
    config: &Config,
    terminate_rx: &Receiver<()>,
    failed_rx: &Receiver<String>,
) -> Result<Option<Connected>, MainError> {
    const FIRST_RETRY: Duration = Duration::from_millis(250);
    const LAST_RETRY: Duration = Duration::from_secs(5);
    let mut retry = FIRST_RETRY;
    let mut waiting = false;
    loop {
        let since = docker::events::current_unix_epoch_seconds().ok();
        let attempt = DockerClient::connect(&config.docker_socket)
            .map_err(MonitorError::from)
            .and_then(|client| {
                let mut monitor = DockerMonitor::new(client)
                    .with_monitored_networks(config.monitor_networks.clone())
                    .with_policy_dir(config.policy_dir.clone());
                monitor.initialize().map(|state| (monitor, state, since))
            });
        match attempt {
            Ok(connected) => {
                if waiting {
                    info!("Docker is up");
                }
                return Ok(Some(connected));
            }
            Err(error) if !waiting => {
                waiting = true;
                warn!(%error, socket = %config.docker_socket, "waiting for Docker; the rules of the last run stay in place meanwhile");
            }
            Err(error) => debug!(%error, "Docker isn't up yet"),
        }
        select! {
            recv(terminate_rx) -> _ => return Ok(None),
            recv(failed_rx) -> message => return Err(failure(message)),
            default(retry) => {}
        }
        retry = (retry * 2).min(LAST_RETRY);
    }
}

/// Keep the rules in place when stopping, or remove them with `--on-exit remove` (and the
/// saved ones, so the next start doesn't bring them back).
fn shut_down(config: &Config, firewall: &NftablesFirewall) -> Result<(), MainError> {
    systemd::notify("STOPPING=1");
    if config.on_exit == OnExit::Keep {
        info!("stopped; firewall rules stay in place (remove them with portcullis cleanup)");
        return Ok(());
    }
    info!("shutdown requested; cleaning up firewall rules");
    firewall.cleanup()?;
    firewall.forget_saved()?;
    info!("shutdown cleanup completed");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn tells_what_is_new_since_last_time() {
        let mut previous = HashSet::new();
        assert_eq!(super::new_since(&mut previous, vec![1, 2]).len(), 2);
        // The same again: nothing new, however often.
        assert_eq!(super::new_since(&mut previous, vec![2, 1]), [] as [i32; 0]);
        assert_eq!(super::new_since(&mut previous, vec![1]), [] as [i32; 0]);
        // Gone and back: new again.
        assert_eq!(super::new_since(&mut previous, vec![1, 2]), [2]);
    }

    use super::*;

    /// A plan told apart from others by `tag`.
    fn plan(tag: u32) -> Arc<Plan> {
        let mut plan = Plan::default();
        plan.unresolved_hosts.push(tag.to_string());
        Arc::new(plan)
    }

    fn tag(plan: &Plan) -> u32 {
        plan.unresolved_hosts[0].parse().expect("tag")
    }

    /// A saver that records the tags of the plans it saves.
    fn recording(settle: Duration, delay: Duration) -> (Saver, Arc<Mutex<Vec<u32>>>) {
        let saved = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&saved);
        let saver = Saver::spawn(settle, delay, move |plan| {
            recorded.lock().expect("lock").push(tag(plan));
            Ok(())
        });
        (saver, saved)
    }

    /// Wait until `count` plans are saved, for 5 seconds at most.
    fn wait_saved(saved: &Mutex<Vec<u32>>, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while saved.lock().expect("lock").len() < count && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn saves_the_last_of_updates_that_come_together() {
        let (saver, saved) = recording(Duration::from_millis(300), Duration::from_secs(60));
        for tag in 1..=3 {
            saver.save(plan(tag));
        }
        wait_saved(&saved, 1);
        assert_eq!(*saved.lock().expect("lock"), [3]);
        // Once they settled, the next update is saved again.
        saver.save(plan(4));
        wait_saved(&saved, 2);
        assert_eq!(*saved.lock().expect("lock"), [3, 4]);
    }

    #[test]
    fn stopping_saves_the_last_update_right_away() {
        // Without saving right away, dropping would wait a minute.
        let (saver, saved) = recording(Duration::from_secs(60), Duration::from_secs(60));
        saver.save(plan(1));
        saver.save(plan(2));
        drop(saver);
        assert_eq!(*saved.lock().expect("lock"), [2]);
    }

    #[test]
    fn saves_updates_that_keep_coming_at_least_every_so_often() {
        // Updates never settle for a minute: the save comes after the longest delay.
        let (saver, saved) = recording(Duration::from_secs(60), Duration::from_millis(100));
        saver.save(plan(1));
        wait_saved(&saved, 1);
        assert_eq!(*saved.lock().expect("lock"), [1]);
        drop(saver);
    }

    #[test]
    fn retries_failed_updates_less_and_less_often() {
        let delays: Vec<Option<u64>> = [0, 1, 2, 3, 7, 8, u32::MAX]
            .into_iter()
            .map(|failures| apply_retry(failures).map(|delay| delay.as_secs()))
            .collect();
        assert_eq!(
            delays,
            [
                None,
                Some(5),
                Some(10),
                Some(20),
                Some(320),
                Some(320),
                Some(320)
            ]
        );
    }
}
