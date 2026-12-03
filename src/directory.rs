//! What Portcullis knows about addresses, for attributing events: which container an
//! address or MAC belongs to, which network a bridge serves, and which domain a container
//! reached an address under.
//!
//! Updated by the main loop after every apply, and by DNS inspection; read by the
//! connection log and DNS inspection threads.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use crate::dns::normalize;
use crate::fast_hash::FastHash;
use crate::firewall::{Destination, HostSet, HostSetId, Plan, Rule, SET_PREFIX_V4, SET_PREFIX_V6};
use crate::model::{MacAddress, PortState, Service, Strictness};
use crate::pattern::NamePattern;

/// Observations kept before expired ones are pruned, at most once per [`PRUNE_EVERY`].
const PRUNE_ABOVE: usize = 16_384;
const PRUNE_EVERY: Duration = Duration::from_secs(1);
/// Observations kept at most: domains on events are best effort, and a container answering
/// itself through a resolver of its own mustn't make them grow without bound.
const MAX_OBSERVATIONS: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub container: String,
    pub network: String,
    pub mac: Option<MacAddress>,
    /// Interface index of the container's bridge port, where known.
    pub port: PortState<u32>,
    /// The container's network is in monitor mode.
    pub monitor: bool,
    /// The container may be quarantined when it misbehaves.
    pub quarantine: bool,
    /// IPv6 is enabled on the container's network.
    pub ipv6_network: bool,
    /// The domain names the container may look up, if limited.
    pub domains: Option<Vec<NamePattern>>,
    /// The container's `host:` rules, whose connections have to ask for their names.
    pub names: Arc<[NameRule]>,
}

/// A `host:` rule: connections for `service` to the addresses of the hostname set `set`
/// (of the inet table) must ask for a name `pattern` matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRule {
    pub set: String,
    pub pattern: NamePattern,
    pub service: Service,
    /// Strict for the rule, or the container's `portcullis.name-checks`; `--name-checks`
    /// when `None`.
    pub strictness: Option<Strictness>,
}

/// What the directory knows about each source of a plan, by address, MAC and bridge port,
/// built once for the plan and shared by its lookups.
#[derive(Debug, Default)]
struct Sources {
    /// The plan they are of, when `expect` found them for it.
    plan: Option<Arc<Plan>>,
    /// Each source, with where it is among the sources of the plan.
    sources: HashMap<IpAddr, (Arc<SourceInfo>, usize), FastHash>,
    by_mac: HashMap<MacAddress, (IpAddr, Arc<SourceInfo>), FastHash>,
    /// Interface index of a bridge port to the container behind it.
    by_port: HashMap<u32, (IpAddr, Arc<SourceInfo>), FastHash>,
}

impl Sources {
    /// What is known about the sources of `plan`. What `previous` (the sources of another
    /// plan) has about a source that hasn't changed is taken over rather than made again:
    /// an update usually changes few of them.
    fn of(plan: &Plan, previous: Option<(&Plan, &Self)>) -> Self {
        let ipv6_networks: std::collections::HashSet<&str> = plan
            .bridges
            .iter()
            .filter(|bridge| bridge.ipv6)
            .map(|bridge| bridge.network.as_str())
            .collect();
        let count = plan.sources.len();
        let mut sources = Self {
            plan: None,
            sources: HashMap::with_capacity_and_hasher(count, FastHash::default()),
            by_mac: HashMap::with_capacity_and_hasher(count, FastHash::default()),
            by_port: HashMap::with_capacity_and_hasher(count, FastHash::default()),
        };
        for (position, source) in plan.sources.iter().enumerate() {
            let ipv6_network = ipv6_networks.contains(source.network.as_str());
            let unchanged = previous.and_then(|(previous_plan, previous)| {
                let (info, at) = previous.sources.get(&source.address)?;
                let before = previous_plan.sources.get(*at)?;
                (info.ipv6_network == ipv6_network
                    && same_source(previous_plan, before, plan, source))
                .then(|| Arc::clone(info))
            });
            let info = unchanged.unwrap_or_else(|| {
                Arc::new(SourceInfo {
                    container: source.container.to_string(),
                    network: source.network.clone(),
                    mac: source.mac,
                    port: source.port.map(|port| port.index),
                    monitor: source.monitor,
                    quarantine: source.quarantine,
                    ipv6_network,
                    domains: source.domains.clone(),
                    names: name_rules(plan, source),
                })
            });
            if let Some(mac) = source.mac {
                sources
                    .by_mac
                    .insert(mac, (source.address, Arc::clone(&info)));
            }
            if let PortState::Known(port) = info.port {
                sources
                    .by_port
                    .insert(port, (source.address, Arc::clone(&info)));
            }
            sources.sources.insert(source.address, (info, position));
        }
        sources
    }

    /// Whether these are the sources of `plan`: found for that very plan.
    fn are_of(&self, plan: &Arc<Plan>) -> bool {
        self.plan.as_ref().is_some_and(|of| Arc::ptr_eq(of, plan))
    }
}

#[derive(Debug, Default)]
struct Snapshot {
    sources: Sources,
    /// The plan applied, for its bridges and hostname sets.
    plan: Option<Arc<Plan>>,
}

impl Snapshot {
    /// The plan applied and its sources, to take over what is the same in the next.
    fn previous(&self) -> Option<(&Plan, &Sources)> {
        Some((self.plan.as_deref()?, &self.sources))
    }
}

#[derive(Debug, Default)]
pub struct Directory {
    snapshot: RwLock<Snapshot>,
    /// The sources of a plan about to be applied, by bridge port and by MAC, from just
    /// before its rules are in place until `update`: what they report right away is
    /// attributed (see `expect`).
    incoming: RwLock<Sources>,
    observations: Mutex<Observations>,
}

#[derive(Debug, Default)]
struct Observations {
    /// (container address, destination) to the name the container looked up, until when.
    names: HashMap<(IpAddr, IpAddr), (String, Instant)>,
    pruned: Option<Instant>,
}

impl Directory {
    /// Attribute what the sources of `plan` send by their port and MAC from now on,
    /// before its rules are applied: the kernel logs packets of the new rules as soon as
    /// they are in place, before `update`. The packet hold still waits for `update`.
    pub fn expect(&self, plan: &Arc<Plan>) {
        let incoming = {
            let snapshot = self.read();
            Sources {
                plan: Some(Arc::clone(plan)),
                ..Sources::of(plan, snapshot.previous())
            }
        };
        *self
            .incoming
            .write()
            .unwrap_or_else(PoisonError::into_inner) = incoming;
    }

    /// Take over the containers, bridges and hostname sets of the applied plan, and what
    /// `expect` found about its sources (found again if `expect` was given another plan).
    #[cfg(test)]
    pub fn update(&self, plan: &Arc<Plan>) {
        self.update_then(plan, || {});
    }

    /// [`Self::update`], calling `updated` as soon as lookups find the plan's sources, before
    /// what is left to do: forgetting what was observed for addresses that changed hands,
    /// and dropping what was known about the plan before.
    pub fn update_then(&self, plan: &Arc<Plan>, updated: impl FnOnce()) {
        let mut current = self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        // Taken out of `incoming` while the snapshot is locked: a lookup finding nothing there
        // (they look there first) then waits for the snapshot, which has them by then.
        let sources = {
            let mut incoming = self
                .incoming
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let expected = std::mem::take(&mut *incoming);
            if expected.are_of(plan) {
                Sources {
                    plan: None,
                    ..expected
                }
            } else {
                Sources::of(plan, current.previous())
            }
        };
        let replaced = std::mem::replace(
            &mut *current,
            Snapshot {
                sources,
                plan: Some(Arc::clone(plan)),
            },
        );
        drop(current);
        updated();
        // Addresses get reused: forget what was observed for an address once it belongs to
        // another container, or to none.
        let reassigned: Vec<IpAddr> = {
            let current = self.read();
            replaced
                .sources
                .sources
                .iter()
                .filter(|(address, (info, _))| {
                    current
                        .sources
                        .sources
                        .get(address)
                        .map(|(now, _)| &now.container)
                        != Some(&info.container)
                })
                .map(|(address, _)| *address)
                .collect()
        };
        drop(replaced);
        if !reassigned.is_empty() {
            self.observations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .names
                .retain(|(container, _), _| !reassigned.contains(container));
        }
    }

    /// Forget what `expect` was told: the rules it was for weren't put in place.
    pub fn forget_expected(&self) {
        *self
            .incoming
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Sources::default();
    }

    /// The source with `address` in the rules applied.
    #[must_use]
    pub fn source(&self, address: IpAddr) -> Option<Arc<SourceInfo>> {
        self.read()
            .sources
            .sources
            .get(&address)
            .map(|(info, _)| Arc::clone(info))
    }

    /// The container to attribute a packet from or to `address` to: a source of the rules
    /// being applied (see `expect`), or of those applied. Those being applied are looked at
    /// first: `update` takes them over while the snapshot is locked.
    #[must_use]
    pub fn attributed(&self, address: IpAddr) -> Option<Arc<SourceInfo>> {
        let expected = self
            .incoming()
            .sources
            .get(&address)
            .map(|(info, _)| Arc::clone(info));
        expected.or_else(|| self.source(address))
    }

    /// The container a MAC belongs to, with its address.
    #[must_use]
    pub fn by_mac(&self, mac: MacAddress) -> Option<(IpAddr, Arc<SourceInfo>)> {
        let expected = self.incoming().by_mac.get(&mac).cloned();
        expected.or_else(|| self.read().sources.by_mac.get(&mac).cloned())
    }

    /// One of a container's addresses, by the container's name.
    #[must_use]
    pub fn container(&self, name: &str) -> Option<Arc<SourceInfo>> {
        self.read()
            .sources
            .sources
            .values()
            .find(|(info, _)| info.container == name)
            .map(|(info, _)| Arc::clone(info))
    }

    /// The container behind a bridge port, given the port's interface index, with its
    /// address.
    #[must_use]
    pub fn by_port(&self, index: u32) -> Option<(IpAddr, Arc<SourceInfo>)> {
        let expected = self.incoming().by_port.get(&index).cloned();
        expected.or_else(|| self.read().sources.by_port.get(&index).cloned())
    }

    /// Whether bridge port `index` is a managed container's in the rules applied.
    #[must_use]
    pub fn manages_port(&self, index: u32) -> bool {
        self.read().sources.by_port.contains_key(&index)
    }

    fn incoming(&self) -> std::sync::RwLockReadGuard<'_, Sources> {
        self.incoming.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The network served by the bridge a packet came in on, given the interface index of
    /// the bridge or of one of its ports.
    #[must_use]
    pub fn network_of_interface(&self, index: u32) -> Option<String> {
        let name = interface_name(index)?;
        let snapshot = self.read();
        let plan = snapshot.plan.as_deref()?;
        let network = |bridge: &str| {
            plan.bridges
                .iter()
                .find(|managed| managed.name == bridge)
                .map(|managed| managed.network.clone())
        };
        if let Some(network) = network(&name) {
            return Some(network);
        }
        let master = fs::read_link(Path::new("/sys/class/net").join(&name).join("master")).ok()?;
        network(master.file_name()?.to_str()?)
    }

    /// What to say about egress to `address` when it is a network's gateway, the Docker
    /// host's address on it.
    #[must_use]
    pub fn gateway_detail(&self, address: IpAddr) -> Option<String> {
        let snapshot = self.read();
        let bridge = snapshot
            .plan
            .as_deref()?
            .bridges
            .iter()
            .find(|bridge| bridge.gateway == Some(address))?;
        Some(format!(
            "the Docker host, the gateway of {}",
            bridge.network
        ))
    }

    /// Hostnames of the `host:` rules of the container at `source`.
    #[must_use]
    pub fn rule_hosts(&self, source: IpAddr) -> Vec<(String, Duration)> {
        let snapshot = self.read();
        let (Some(plan), Some((_, position))) = (
            snapshot.plan.as_deref(),
            snapshot.sources.sources.get(&source),
        ) else {
            return Vec::new();
        };
        let Some(source) = plan.sources.get(*position) else {
            return Vec::new();
        };
        let mut hosts: Vec<(String, Duration)> = plan
            .egress_rules(source)
            .iter()
            .filter_map(|rule| match rule {
                Rule::Accept {
                    destination: Destination::Host { set, .. },
                    ..
                } => plan.host_set(*set).map(|set| (set.host.clone(), set.hold)),
                _ => None,
            })
            .collect();
        hosts.sort_unstable();
        hosts.dedup();
        hosts
    }

    /// The hostname sets of the current rules.
    #[must_use]
    pub fn host_sets(&self) -> Vec<HostSet> {
        self.read()
            .plan
            .as_deref()
            .map(|plan| plan.host_sets.clone())
            .unwrap_or_default()
    }

    /// Hostname sets of `container`'s current rules whose hostname, or pattern, matches
    /// `name` or one of its `aliases`.
    #[must_use]
    pub fn host_sets_for(&self, container: &str, name: &str, aliases: &[String]) -> Vec<HostSet> {
        self.read()
            .plan
            .as_deref()
            .map(|plan| {
                plan.host_sets
                    .iter()
                    .filter(|set| {
                        set.container.as_str() == container
                            && (set.pattern.matches(name)
                                || aliases.iter().any(|alias| set.pattern.matches(alias)))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Record that the container at `container` looked up `name` and got `address`.
    pub fn observe(&self, container: IpAddr, address: IpAddr, name: &str, valid_for: Duration) {
        let now = Instant::now();
        let mut observations = self
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if observations.names.len() > PRUNE_ABOVE
            && observations
                .pruned
                .is_none_or(|pruned| now.duration_since(pruned) >= PRUNE_EVERY)
        {
            observations.names.retain(|_, (_, expires)| *expires > now);
            observations.pruned = Some(now);
        }
        let key = (container, address);
        if observations.names.len() >= MAX_OBSERVATIONS && !observations.names.contains_key(&key) {
            return;
        }
        observations
            .names
            .insert(key, (normalize(name), now + valid_for));
    }

    /// The name the container at `container` looked up to get `address`.
    #[must_use]
    pub fn domain(&self, container: IpAddr, address: IpAddr) -> Option<String> {
        let now = Instant::now();
        self.observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .names
            .get(&(container, address))
            .filter(|(_, expires)| *expires > now)
            .map(|(name, _)| name.clone())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Snapshot> {
        self.snapshot.read().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether what [`SourceInfo`] tells about `source` of `plan` is the same as about `before`
/// of `previous`: all of it but whether its network has IPv6, which the plan's bridges tell.
fn same_source(
    previous: &Plan,
    before: &crate::firewall::Source,
    plan: &Plan,
    source: &crate::firewall::Source,
) -> bool {
    before.container == source.container
        && before.network == source.network
        && before.mac == source.mac
        && before.port.map(|port| port.index) == source.port.map(|port| port.index)
        && before.monitor == source.monitor
        && before.quarantine == source.quarantine
        && before.domains == source.domains
        && before.name_checks == source.name_checks
        && host_rules(previous, before).eq(host_rules(plan, source))
}

/// The `host:` rules of `source`, as `name_rules` finds them: by hostname set, as sets
/// are numbered anew in every plan.
fn host_rules<'a>(
    plan: &'a Plan,
    source: &'a crate::firewall::Source,
) -> impl Iterator<Item = Option<(HostSetId, &'a NamePattern, Service, bool)>> {
    plan.egress_rules(source)
        .iter()
        .filter_map(move |rule| match rule {
            Rule::Accept {
                destination: Destination::Host { set, strict },
                service,
            } => Some(
                plan.host_set(*set)
                    .map(|set| (set.id, &set.pattern, *service, *strict)),
            ),
            _ => None,
        })
}

/// The `host:` rules of `source` whose connections have to ask for their names.
fn name_rules(plan: &Plan, source: &crate::firewall::Source) -> Arc<[NameRule]> {
    let prefix = if source.address.is_ipv4() {
        SET_PREFIX_V4
    } else {
        SET_PREFIX_V6
    };
    plan.egress_rules(source)
        .iter()
        .filter_map(|rule| match rule {
            Rule::Accept {
                destination: Destination::Host { set: index, strict },
                service,
            } => plan.host_set(*index).map(|set| NameRule {
                set: set.id.name(prefix).to_string(),
                pattern: set.pattern.clone(),
                service: *service,
                strictness: if *strict {
                    Some(Strictness::Strict)
                } else {
                    source.name_checks
                },
            }),
            _ => None,
        })
        .collect()
}

/// The name of the network interface with this index.
fn interface_name(index: u32) -> Option<String> {
    fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .find_map(|entry| {
            let value = fs::read_to_string(entry.path().join("ifindex")).ok()?;
            (value.trim().parse::<u32>().ok()? == index)
                .then(|| entry.file_name().to_string_lossy().into_owned())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_name_checks_from_the_rule_or_the_container() {
        use crate::firewall::test_support::{self, MockResolver};
        use crate::model::{EgressRule, EgressTarget, IccMode};
        let rules = |name_checks| {
            let mut state = crate::model::RuntimeState::default();
            test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
            let mut policy = test_support::policy(
                IccMode::Deny,
                vec![
                    EgressRule {
                        target: EgressTarget::Hostname(NamePattern::host(test_support::HOST)),
                        services: vec![Service::tcp(443)],
                    },
                    EgressRule {
                        target: EgressTarget::StrictHostname(NamePattern::host(test_support::HOST)),
                        services: vec![Service::tcp(8443)],
                    },
                ],
            );
            policy.name_checks = name_checks;
            test_support::add_container(
                &mut state,
                "w",
                "web",
                &[("net0", "172.18.0.2", &[])],
                policy,
            );
            let plan = Plan::build(&state, &mut MockResolver::default(), &[], false);
            let directory = Directory::default();
            directory.update(&std::sync::Arc::new(plan.clone()));
            let source = directory
                .source(test_support::ip("172.18.0.2"))
                .expect("source");
            source
                .names
                .iter()
                .map(|rule| rule.strictness)
                .collect::<Vec<_>>()
        };
        assert_eq!(rules(None), [None, Some(Strictness::Strict)]);
        assert_eq!(
            rules(Some(Strictness::Lenient)),
            [Some(Strictness::Lenient), Some(Strictness::Strict)]
        );
        assert_eq!(
            rules(Some(Strictness::Strict)),
            [Some(Strictness::Strict), Some(Strictness::Strict)]
        );
    }
    use crate::firewall::test_support::{self, MockResolver, ip};

    fn directory() -> Directory {
        let plan = Plan::build(
            &test_support::icc_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        let directory = Directory::default();
        directory.update(&std::sync::Arc::new(plan.clone()));
        directory
    }

    #[test]
    fn attributes_by_the_rules_being_applied_until_they_are_refused() {
        let applied = std::sync::Arc::new(Plan::build(
            &test_support::icc_state(),
            &mut MockResolver::default(),
            &[],
            false,
        ));
        let directory = Directory::default();
        directory.update(&applied);
        // The next rules give web's address to another container.
        let mut state = test_support::icc_state();
        state.apply_action(crate::model::RuntimeStateAction::RemoveContainer {
            container_id: "abc".to_string().into(),
        });
        test_support::add_container(
            &mut state,
            "new",
            "web-2",
            &[("net0", "172.18.0.2", &[])],
            crate::model::ContainerPolicy::default(),
        );
        let next = std::sync::Arc::new(Plan::build(
            &state,
            &mut MockResolver::default(),
            &[],
            false,
        ));
        let container = |directory: &Directory| {
            directory
                .attributed(ip("172.18.0.2"))
                .map(|info| info.container.clone())
        };
        directory.expect(&next);
        assert_eq!(container(&directory).as_deref(), Some("web-2"));
        // The packet hold still goes by the rules in place.
        assert_eq!(
            directory
                .source(ip("172.18.0.2"))
                .map(|info| info.container.clone())
                .as_deref(),
            Some("web")
        );
        // Refused: the rules in place are web's.
        directory.forget_expected();
        assert_eq!(container(&directory).as_deref(), Some("web"));
    }

    /// The packet hold judges packets from a port by the rules in place: a port of rules
    /// still being applied isn't managed yet.
    #[test]
    fn tells_the_ports_of_the_rules_in_place() {
        let mut state = test_support::icc_state();
        state.set_ports(
            [(
                ip("172.18.0.2"),
                crate::model::BridgePort {
                    name: "veth0a1b2c3".to_string(),
                    index: 9,
                },
            )]
            .into(),
            std::collections::HashSet::new(),
        );
        let plan = std::sync::Arc::new(Plan::build(
            &state,
            &mut MockResolver::default(),
            &[],
            false,
        ));
        let directory = Directory::default();
        directory.expect(&plan);
        assert!(directory.by_port(9).is_some());
        assert!(!directory.manages_port(9));
        directory.update(&plan);
        assert!(directory.manages_port(9));
        assert!(!directory.manages_port(10));
    }

    #[test]
    fn tells_the_hostnames_of_a_sources_rules() {
        let plan = std::sync::Arc::new(Plan::build(
            &test_support::hostname_state(),
            &mut MockResolver::default(),
            &[],
            false,
        ));
        let directory = Directory::default();
        directory.update(&plan);
        assert_eq!(
            directory.rule_hosts(ip("172.18.0.2")),
            [(test_support::HOST.to_string(), test_support::HOLD)]
        );
        assert_eq!(directory.rule_hosts(ip("172.18.0.9")), []);
    }

    #[test]
    fn takes_over_what_it_expected_for_the_plan() {
        let plan = std::sync::Arc::new(Plan::build(
            &test_support::icc_state(),
            &mut MockResolver::default(),
            &[],
            false,
        ));
        let directory = Directory::default();
        directory.expect(&plan);
        let expected = directory.attributed(ip("172.18.0.2")).expect("expected");
        assert!(directory.source(ip("172.18.0.2")).is_none());
        directory.update(&plan);
        let web = directory.source(ip("172.18.0.2")).expect("web");
        assert!(std::sync::Arc::ptr_eq(&expected, &web));
        let mac = test_support::mac_of("172.18.0.2").expect("mac");
        let (_, by_mac) = directory.by_mac(mac).expect("by MAC");
        assert!(std::sync::Arc::ptr_eq(&by_mac, &web));
        // What it expected for another plan isn't taken: found again, from what it knew.
        directory.expect(&std::sync::Arc::default());
        let other = std::sync::Arc::new(Plan::build(
            &test_support::icc_state(),
            &mut MockResolver::default(),
            &[],
            false,
        ));
        directory.update(&other);
        let again = directory.source(ip("172.18.0.2")).expect("web");
        assert!(std::sync::Arc::ptr_eq(&again, &web));
    }

    /// What is known about a source is made anew when it changed, and taken over from the
    /// rules in place when not, however the sources and hostname sets move in the plan.
    #[test]
    fn takes_over_what_it_knew_of_sources_that_stayed_the_same() {
        use crate::firewall::test_support::{add_container, policy, tcp};
        use crate::model::{EgressRule, EgressTarget, IccMode};
        let plan = |state: &crate::model::RuntimeState| {
            std::sync::Arc::new(Plan::build(state, &mut MockResolver::default(), &[], false))
        };
        let host = |name: &str| EgressRule {
            target: EgressTarget::Hostname(NamePattern::host(name)),
            services: vec![tcp(443)],
        };
        let directory = Directory::default();
        let before = test_support::shared_hostname_state();
        directory.update(&plan(&before));
        let web = directory.source(ip("172.18.0.2")).expect("web");
        let worker = directory.source(ip("172.18.0.3")).expect("worker");

        // `worker` asks for another hostname now, and a container comes first in the plan,
        // with a hostname set of its own.
        let mut after = test_support::hostname_state();
        add_container(
            &mut after,
            "aaa",
            "first",
            &[("net0", "172.18.0.4", &[])],
            policy(IccMode::Deny, vec![host("first.example.com")]),
        );
        add_container(
            &mut after,
            "def",
            "worker",
            &[("net0", "172.18.0.3", &[])],
            policy(IccMode::Deny, vec![host("other.example.com")]),
        );
        let after = plan(&after);
        directory.expect(&after);
        directory.update(&after);
        let web_now = directory.source(ip("172.18.0.2")).expect("web");
        assert!(std::sync::Arc::ptr_eq(&web_now, &web), "web is the same");
        let worker_now = directory.source(ip("172.18.0.3")).expect("worker");
        assert!(!std::sync::Arc::ptr_eq(&worker_now, &worker));
        assert_eq!(
            worker_now
                .names
                .iter()
                .map(|rule| rule.pattern.clone())
                .collect::<Vec<_>>(),
            [NamePattern::host("other.example.com")]
        );
        assert_eq!(
            directory.source(ip("172.18.0.4")).expect("first").container,
            "first"
        );
        // Each as found from scratch, and found where it is in the plan.
        let scratch = Sources::of(&after, None);
        for (address, (info, _)) in &scratch.sources {
            assert_eq!(directory.source(*address).as_deref(), Some(&**info));
        }
        assert_eq!(
            directory.rule_hosts(ip("172.18.0.3")),
            [("other.example.com".to_string(), test_support::HOLD)]
        );
        assert_eq!(
            directory.rule_hosts(ip("172.18.0.2")),
            [(test_support::HOST.to_string(), test_support::HOLD)]
        );
    }

    /// `web` on `net0`, and `worker` on a network of its own; each with a port.
    struct Setup {
        network: crate::model::Network,
        web: crate::model::Container,
        ports: HashMap<IpAddr, u32>,
        absent: std::collections::HashSet<IpAddr>,
    }

    /// A change to [`Setup`], and what it is.
    type Change = (&'static str, fn(&mut Setup));

    impl Setup {
        fn new() -> Self {
            use crate::firewall::test_support::{add_network, host_egress, policy};
            use crate::model::{Container, IccMode, NetworkAttachment, RuntimeState};
            let mut state = RuntimeState::default();
            add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
            Self {
                network: state.networks().values().next().expect("net0").clone(),
                web: Container {
                    id: "abc".to_string().into(),
                    name: "web".to_string().into(),
                    attachments: vec![NetworkAttachment {
                        network_id: "net0".into(),
                        ip_address: ip("172.18.0.2"),
                        mac_address: test_support::mac_of("172.18.0.2"),
                        aliases: Vec::new(),
                    }],
                    runtime_dns_servers: std::collections::HashSet::new(),
                    policy: policy(IccMode::Deny, vec![host_egress()]),
                    sandbox: None,
                },
                ports: HashMap::from([(ip("172.18.0.2"), 10), (ip("172.19.0.3"), 11)]),
                absent: std::collections::HashSet::new(),
            }
        }

        fn plan(self) -> Arc<Plan> {
            use crate::firewall::test_support::{add_container, add_network, host_egress, policy};
            use crate::model::{BridgePort, IccMode, RuntimeState, RuntimeStateAction};
            let mut state = RuntimeState::default();
            state.apply_action(RuntimeStateAction::UpsertNetwork {
                network: self.network,
            });
            add_network(&mut state, "net1", "172.19.0.0/16", "172.19.0.1");
            state.apply_action(RuntimeStateAction::CreateContainer {
                container: Box::new(self.web),
            });
            add_container(
                &mut state,
                "def",
                "worker",
                &[("net1", "172.19.0.3", &[])],
                policy(IccMode::Deny, vec![host_egress()]),
            );
            let ports = self
                .ports
                .into_iter()
                .map(|(address, index)| {
                    let name = format!("veth{index}");
                    (address, BridgePort { name, index })
                })
                .collect();
            state.set_ports(ports, self.absent);
            Arc::new(Plan::build(
                &state,
                &mut MockResolver::default(),
                &[],
                false,
            ))
        }
    }

    /// A source is made anew when anything it is known by changes, each on its own: the port
    /// and MAC packets are matched by, and all else that is known of it. A source that didn't
    /// change is taken over all the while.
    #[test]
    fn makes_a_source_anew_when_anything_known_of_it_changes() {
        use crate::firewall::test_support::tcp;
        use crate::model::{EgressRule, EgressTarget};
        let changes: [Change; 10] = [
            ("another port", |setup| {
                setup.ports.insert(ip("172.18.0.2"), 12);
            }),
            ("port gone", |setup| {
                setup.ports.remove(&ip("172.18.0.2"));
                setup.absent.insert(ip("172.18.0.2"));
            }),
            ("MAC", |setup| {
                setup.web.attachments[0].mac_address = Some(MacAddress::new([2, 0, 0, 0, 0, 9]));
            }),
            ("monitor", |setup| setup.network.monitor = true),
            ("quarantine", |setup| setup.web.policy.quarantine = false),
            ("domains", |setup| {
                setup.web.policy.domains = Some(vec![NamePattern::host("example.org")]);
            }),
            ("name checks", |setup| {
                setup.web.policy.name_checks = Some(Strictness::Strict);
            }),
            ("IPv6", |setup| setup.network.ipv6 = true),
            ("strict", |setup| {
                setup.web.policy.egress = vec![EgressRule {
                    target: EgressTarget::StrictHostname(NamePattern::host(test_support::HOST)),
                    services: vec![tcp(443)],
                }];
            }),
            ("service", |setup| {
                setup.web.policy.egress[0].services = vec![tcp(8443)];
            }),
        ];
        for (change, apply) in changes {
            let directory = Directory::default();
            directory.update(&Setup::new().plan());
            let web = directory.source(ip("172.18.0.2")).expect("web");
            let worker = directory.source(ip("172.19.0.3")).expect("worker");
            let mut setup = Setup::new();
            apply(&mut setup);
            let after = setup.plan();
            directory.expect(&after);
            directory.update(&after);
            let web_now = directory.source(ip("172.18.0.2")).expect("web");
            assert!(!Arc::ptr_eq(&web_now, &web), "{change}: web is made anew");
            assert_ne!(web_now, web, "{change}: the change is known");
            let worker_now = directory.source(ip("172.19.0.3")).expect("worker");
            assert!(
                Arc::ptr_eq(&worker_now, &worker),
                "{change}: worker is taken over"
            );
            let scratch = Sources::of(&after, None);
            for (address, (info, _)) in &scratch.sources {
                assert_eq!(
                    directory.source(*address).as_deref(),
                    Some(&**info),
                    "{change}: {address} as from scratch"
                );
            }
        }
    }

    #[test]
    fn attributes_addresses_and_macs_to_containers() {
        let directory = directory();
        let web = directory.source(ip("172.18.0.2")).expect("web");
        assert_eq!(web.container, "web");
        assert_eq!(web.network, "net0");
        let mac = test_support::mac_of("172.18.0.2").expect("mac");
        let (address, info) = directory.by_mac(mac).expect("by mac");
        assert_eq!(address, ip("172.18.0.2"));
        assert_eq!(info.container, "web");
        assert!(directory.source(ip("172.18.0.99")).is_none());
    }

    #[test]
    fn attributes_expected_sources_until_the_update() {
        let directory = Directory::default();
        let plan = Plan::build(
            &test_support::icc_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        let plan = std::sync::Arc::new(plan);
        let mac = test_support::mac_of("172.18.0.2").expect("mac");
        directory.expect(&plan);
        // Attributed by MAC, but not a known source for the packet hold yet.
        assert_eq!(
            directory
                .by_mac(mac)
                .map(|(_, info)| info.container.clone()),
            Some("web".to_string())
        );
        assert!(directory.source(ip("172.18.0.2")).is_none());
        assert_eq!(
            directory
                .attributed(ip("172.18.0.2"))
                .map(|info| info.container.clone()),
            Some("web".to_string())
        );
        directory.update(&plan);
        assert!(directory.source(ip("172.18.0.2")).is_some());
        // An update without it forgets it, expected or not.
        directory.expect(&plan);
        directory.update(&std::sync::Arc::default());
        assert!(directory.by_mac(mac).is_none());
    }

    #[test]
    fn remembers_looked_up_domains_per_container() {
        let directory = directory();
        let (web, other) = (ip("172.18.0.2"), ip("172.18.0.3"));
        directory.observe(web, ip("1.1.1.1"), "API.test.", Duration::from_secs(60));
        assert_eq!(
            directory.domain(web, ip("1.1.1.1")).as_deref(),
            Some("api.test")
        );
        assert!(directory.domain(other, ip("1.1.1.1")).is_none());
        directory.observe(web, ip("2.2.2.2"), "gone.test", Duration::ZERO);
        assert!(directory.domain(web, ip("2.2.2.2")).is_none());
    }

    #[test]
    fn forgets_observations_of_reassigned_addresses() {
        let directory = directory();
        let web = ip("172.18.0.2");
        directory.observe(web, ip("1.1.1.1"), "api.test", Duration::from_secs(60));
        // Same containers: kept.
        let plan = Plan::build(
            &test_support::icc_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        directory.update(&std::sync::Arc::new(plan.clone()));
        assert!(directory.domain(web, ip("1.1.1.1")).is_some());
        // The address is gone: forgotten.
        let plan = Plan::build(
            &test_support::ipv6_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        directory.update(&std::sync::Arc::new(plan.clone()));
        assert!(directory.domain(web, ip("1.1.1.1")).is_none());
    }

    #[test]
    fn finds_host_sets_by_name() {
        let plan = Plan::build(
            &test_support::hostname_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        let directory = Directory::default();
        directory.update(&std::sync::Arc::new(plan.clone()));
        let sets = directory.host_sets_for("web", test_support::HOST, &[]);
        assert_eq!(sets.len(), 1);
        assert_eq!(
            directory.host_sets_for("web", "other.test", &[]),
            [] as [crate::firewall::HostSet; 0]
        );
        // Another container's sets.
        assert_eq!(
            directory.host_sets_for("db", test_support::HOST, &[]),
            [] as [crate::firewall::HostSet; 0]
        );
    }

    #[test]
    fn finds_host_sets_by_pattern() {
        let plan = Plan::build(
            &test_support::services_state(),
            &mut MockResolver::default(),
            &[],
            false,
        );
        let directory = Directory::default();
        directory.update(&std::sync::Arc::new(plan.clone()));
        let found =
            |name: &str, aliases: &[String]| directory.host_sets_for("web", name, aliases).len();
        assert_eq!(found("ia800.example.org", &[]), 1);
        // A CNAME the name resolved through counts too.
        assert_eq!(
            found("coverexample.org", &["ia800.example.org".to_string()]),
            1
        );
        assert_eq!(
            found("a.ia800.example.org", &["example.org".to_string()]),
            0
        );
    }
}
