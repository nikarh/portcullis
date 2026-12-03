//! Backend-agnostic firewall plan.
//!
//! The planner turns [`RuntimeState`] into one ordered rule list per managed source address,
//! the hostname address sets those rules reference, and the enforced network subnets. Both
//! firewall backends only render this plan, so policy semantics live in one place and a
//! future backend (such as eBPF) only needs a renderer.
//!
//! Evaluation model, for traffic from a container:
//! 1. packets of established or related connections pass;
//! 2. a packet whose source is a managed address is checked against that source's rules,
//!    first match wins: ICC rules for traffic to containers on the same network (bridged),
//!    egress rules for everything else (routed), which end with an implicit deny;
//! 3. any other packet entering from an enforced network's bridge is denied: unknown or
//!    spoofed source addresses, and managed addresses sent with another container's MAC;
//! 4. everything else passes.
//!
//! "Pass" and "accept" only mean that this policy doesn't drop the packet; Docker's own
//! rules still apply afterwards.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::Range;
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net};
use tracing::trace;

use crate::dns::{HostResolver, normalize};
use crate::model::{
    BridgePort, ConnectionLimit, Container, ContainerName, DnsTarget, EgressTarget, IccAllowRule,
    IccMode, IccTarget, MacAddress, NetworkAttachment, PortState, Protocol, RuntimeState, Service,
    Strictness,
};
use crate::pattern::NamePattern;

pub const DNS_PORT: u16 = 53;
const DNS_PROTOCOLS: [Protocol; 2] = [Protocol::Udp, Protocol::Tcp];
/// IPv4 destinations that reach every container on a bridge besides the subnet itself:
/// the limited broadcast address and multicast.
pub const ICC_BROADCAST_V4: [IpNet; 2] = [
    IpNet::V4(Ipv4Net::new_assert(std::net::Ipv4Addr::BROADCAST, 32)),
    IpNet::V4(Ipv4Net::new_assert(
        std::net::Ipv4Addr::new(224, 0, 0, 0),
        4,
    )),
];

/// Destination of an [`Rule::Accept`] rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Net(IpNet),
    Addr(IpAddr),
    /// The addresses of a hostname set, an index into [`Plan::host_sets`] (`host:`). TCP
    /// and UDP to them go to Portcullis first, which checks the names they ask for (see
    /// `name_check`); `strict` denies those that don't name a server.
    Host {
        set: usize,
        strict: bool,
    },
    /// Any address.
    Any,
    /// Any public address, see [`PRIVATE_V4`]; none of the host's.
    Public,
}

/// IPv4 ranges that aren't public: this network, private (RFC 1918), shared (CGNAT),
/// loopback, link-local, IETF protocol assignments, documentation, benchmarking,
/// multicast, and reserved (with the limited broadcast address).
pub const PRIVATE_V4: [&str; 14] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// The same for IPv6: unspecified and loopback, IPv4-mapped, local NAT64, discard, IETF
/// protocol assignments (Teredo included), documentation, 6to4 (which can embed any IPv4
/// address), unique local, link-local and multicast.
pub const PRIVATE_V6: [&str; 11] = [
    "::/127",
    "::ffff:0:0/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "3fff::/20",
];

/// A rule of one source. Every address in a rule has the same family as the source; the
/// planner never emits mixed-family rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Allow DNS to `destination`, or to any destination when `None`.
    AcceptDns {
        destination: Option<IpAddr>,
        protocol: Protocol,
    },
    /// Deny any other DNS.
    DenyDns { protocol: Protocol },
    /// Allow all traffic to a subnet (ICC allow).
    AcceptNet(IpNet),
    /// Leave traffic to the other containers of the source's own network (`subnet`) to the
    /// ICC rules, but not traffic to the host there (`gateway`, or anything the host
    /// receives itself, such as broadcast).
    AcceptPeers {
        subnet: IpNet,
        gateway: Option<IpAddr>,
    },
    /// Allow all traffic to an address of the host itself, such as the network gateway.
    AcceptHost(IpAddr),
    /// Deny all traffic to a subnet (ICC deny).
    DenyNet(IpNet),
    /// Allow some traffic to `destination`.
    Accept {
        destination: Destination,
        service: Service,
    },
}

/// A managed source address and its rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub address: IpAddr,
    pub container: ContainerName,
    /// Name of the network the address belongs to.
    pub network: String,
    /// Monitor mode: denials are reported, not enforced.
    pub monitor: bool,
    /// The container's MAC address on the network the address belongs to. Packets from the
    /// address are only accepted with this MAC, so containers can't borrow others' addresses.
    pub mac: Option<MacAddress>,
    /// The container's port on the network's bridge. Packets from the address are only
    /// accepted from this port, so not even a copied MAC passes.
    pub port: PortState<BridgePort>,
    /// `portcullis.limit.connections`.
    pub connection_limit: ConnectionLimit,
    /// `portcullis.limit.new-connections`, per second.
    pub new_connection_rate: Option<u32>,
    /// The container may be quarantined (`portcullis.quarantine`).
    pub quarantine: bool,
    /// The container is quarantined: nothing it sends gets anywhere.
    pub quarantined: bool,
    /// The domain names the container may look up, if limited: its `portcullis.domains`
    /// patterns and those of its `host:` rules.
    pub domains: Option<Vec<NamePattern>>,
    /// `portcullis.name-checks`, if set.
    pub name_checks: Option<Strictness>,
    /// Range into [`Plan::rules`] of rules for traffic leaving the network.
    egress: Range<usize>,
    /// Range into [`Plan::rules`] of rules for traffic to containers on the same network.
    icc: Range<usize>,
}

/// Stable identifier of a hostname set, derived from the hostname.
///
/// Stable across applies so that a set keeps referring to the same hostname while rules
/// referencing it are being replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostSetId(u64);

impl HostSetId {
    /// 64-bit FNV-1a of the container name and hostname. A collision would require two of
    /// the sets in use to share a 64-bit hash, which is negligible for any realistic number
    /// of containers and hostnames.
    #[must_use]
    pub fn for_host(container: &str, host: &str) -> Self {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        // The separator can't appear in either name.
        for byte in container.bytes().chain([0]).chain(host.bytes()) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x1000_0000_01b3);
        }
        Self(hash)
    }

    /// Name of the set with the given prefix, e.g. `pc_h4_<hash>`.
    #[must_use]
    pub const fn name(self, prefix: &'static str) -> SetName {
        SetName { prefix, id: self }
    }
}

/// Set name rendered without allocating.
#[derive(Debug, Clone, Copy)]
pub struct SetName {
    prefix: &'static str,
    id: HostSetId,
}

impl fmt::Display for SetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{:016x}", self.prefix, self.id.0)
    }
}

pub const SET_PREFIX_V4: &str = "pc_h4_";
pub const SET_PREFIX_V6: &str = "pc_h6_";

/// Known addresses of one hostname for one container, shared by every rule of the container
/// that targets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSet {
    pub id: HostSetId,
    /// The container whose rules use the set.
    pub container: ContainerName,
    /// The hostname, or pattern, normalized.
    pub host: String,
    /// The same, to match names against.
    pub pattern: NamePattern,
    /// Addresses and how long each stays allowed.
    pub addresses: Vec<(IpAddr, Duration)>,
    /// How long an address stays allowed after it was last seen, the container's.
    pub hold: Duration,
    /// Whether any IPv4 rule references this set.
    pub used_v4: bool,
    /// Whether any IPv6 rule references this set.
    pub used_v6: bool,
}

impl HostSet {
    /// Whether `other` is the same set with the same addresses, however long each has left.
    fn same_addresses(&self, other: &Self) -> bool {
        let Self {
            id,
            container,
            host,
            pattern,
            addresses,
            hold,
            used_v4,
            used_v6,
        } = self;
        *id == other.id
            && *container == other.container
            && *host == other.host
            && *pattern == other.pattern
            && *hold == other.hold
            && *used_v4 == other.used_v4
            && *used_v6 == other.used_v6
            && addresses.len() == other.addresses.len()
            && addresses
                .iter()
                .zip(&other.addresses)
                .all(|((address, _), (other, _))| address == other)
    }

    pub fn v4(&self) -> impl Iterator<Item = (IpAddr, Duration)> + '_ {
        self.addresses
            .iter()
            .copied()
            .filter(|(address, _)| address.is_ipv4())
    }

    pub fn v6(&self) -> impl Iterator<Item = (IpAddr, Duration)> + '_ {
        self.addresses
            .iter()
            .copied()
            .filter(|(address, _)| address.is_ipv6())
    }
}

/// The bridge interface of a managed network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedBridge {
    pub name: String,
    pub network: String,
    pub subnet: IpNet,
    /// The network's gateway: the Docker host's address on it.
    pub gateway: Option<IpAddr>,
    /// Monitor mode: denials are reported, not enforced.
    pub monitor: bool,
    /// IPv6 is enabled on the network.
    pub ipv6: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Managed source addresses, each listed once.
    pub sources: Vec<Source>,
    /// Rules of all sources, see [`Plan::rules`].
    rules: Vec<Rule>,
    /// Hostname sets, one per container and hostname.
    pub host_sets: Vec<HostSet>,
    /// Bridges of managed networks. Traffic entering from them with a source that isn't a
    /// managed address (and MAC) is denied.
    pub bridges: Vec<ManagedBridge>,
    /// Hostnames that could not be resolved; their sets are empty.
    pub unresolved_hosts: Vec<String>,
}

impl Plan {
    /// Build the plan for `state`, with the addresses known for each hostname so far.
    /// `host_resolvers` are the host's DNS servers, see [`crate::host_dns`]. With
    /// `monitor_all`, every network is in monitor mode.
    pub fn build<R>(
        state: &RuntimeState,
        resolver: &mut R,
        host_resolvers: &[IpAddr],
        monitor_all: bool,
    ) -> Self
    where
        R: HostResolver,
    {
        let mut planner = Planner {
            state,
            resolver,
            host_resolvers,
            monitor_all,
            plan: Self::default(),
            seen_sources: HashSet::new(),
            host_index: HashMap::new(),
            icc_targets: None,
            scratch: Vec::new(),
        };

        // A container that is stopping only gets addresses nobody else claims: Docker may
        // have given them to a new container already, such as the one recreated in its
        // place, whose events come before those of the stopping one.
        for stopping in [false, true] {
            for container in state
                .containers()
                .values()
                .filter(|container| state.is_stopping(&container.id) == stopping)
            {
                for attachment in &container.attachments {
                    planner.plan_attachment(container, attachment);
                }
            }
        }

        planner
            .plan
            .bridges
            .extend(state.networks().values().map(|network| ManagedBridge {
                name: network.bridge.clone(),
                network: network.name.clone(),
                subnet: network.subnet,
                gateway: network.gateway,
                monitor: monitor_all || network.monitor,
                ipv6: network.ipv6,
            }));
        planner
            .plan
            .bridges
            .sort_unstable_by(|a, b| a.name.cmp(&b.name));

        planner.plan
    }

    /// Whether `other` puts the same rules in place: the same plan, except for how much
    /// longer each address of a hostname set stays allowed. An update leaves a set alone
    /// while it holds the same addresses (DNS answers and Portcullis's own lookups renew
    /// them in place), so that alone changes nothing.
    #[must_use]
    pub fn same_rules(&self, other: &Self) -> bool {
        let Self {
            sources,
            rules,
            host_sets,
            bridges,
            unresolved_hosts,
        } = self;
        *sources == other.sources
            && *rules == other.rules
            && *bridges == other.bridges
            && *unresolved_hosts == other.unresolved_hosts
            && host_sets.len() == other.host_sets.len()
            && host_sets
                .iter()
                .zip(&other.host_sets)
                .all(|(set, other)| set.same_addresses(other))
    }

    /// The plan without any container: its networks only. Its rules hold every container's
    /// packets until rules with the containers are in place.
    #[must_use]
    pub fn without_containers(&self) -> Self {
        Self {
            bridges: self.bridges.clone(),
            ..Self::default()
        }
    }

    /// Rules for traffic of `source` leaving its network (routed traffic), in evaluation
    /// order. They end with an implicit deny.
    #[must_use]
    pub fn egress_rules(&self, source: &Source) -> &[Rule] {
        self.rules.get(source.egress.clone()).unwrap_or_default()
    }

    /// Rules for traffic of `source` to containers on the same network (bridged traffic),
    /// in evaluation order. Traffic no rule matches is allowed; empty means unrestricted.
    #[must_use]
    pub fn icc_rules(&self, source: &Source) -> &[Rule] {
        self.rules.get(source.icc.clone()).unwrap_or_default()
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn host_set(&self, index: usize) -> Option<&HostSet> {
        self.host_sets.get(index)
    }
}

struct Planner<'s, 'r, R> {
    state: &'s RuntimeState,
    resolver: &'r mut R,
    monitor_all: bool,
    host_resolvers: &'s [IpAddr],
    plan: Plan,
    seen_sources: HashSet<IpAddr>,
    /// Container name and hostname -> index into `plan.host_sets`.
    host_index: HashMap<(&'s str, &'s NamePattern), usize>,
    /// Built lazily, only when an allow-listed container exists.
    icc_targets: Option<IccTargets<'s>>,
    /// Reused buffer for DNS destinations.
    scratch: Vec<IpAddr>,
}

impl<'s, R> Planner<'s, '_, R>
where
    R: HostResolver,
{
    fn plan_attachment(&mut self, container: &'s Container, attachment: &'s NetworkAttachment) {
        let source = attachment.ip_address;
        // An address can only belong to one container at a time. Should stale state ever
        // contain it twice, the first owner wins, as it would in a linear rule list:
        // containers come by ID, so it is the same one on every update.
        if !self.seen_sources.insert(source) {
            return;
        }

        let policy = &container.policy;
        let network = self
            .state
            .networks()
            .get(&attachment.network_id)
            .filter(|network| same_family(source, network.subnet.addr()));

        let egress_start = self.plan.rules.len();
        // Traffic within the network is up to the ICC rules. It only reaches the routed
        // path at all when br_netfilter is loaded; don't let the egress deny catch it there.
        // The gateway is the host, and traffic to the host follows the egress rules, also
        // when sent to the subnet's broadcast address.
        if let Some(network) = network {
            self.plan.rules.push(Rule::AcceptPeers {
                subnet: network.subnet,
                gateway: network
                    .gateway
                    .filter(|gateway| same_family(source, *gateway)),
            });
        }
        self.plan_dns(source, &policy.dns_targets, container);

        self.plan_egress(container, source);

        let egress = egress_start..self.plan.rules.len();

        let icc_start = self.plan.rules.len();
        if let Some(network) = network {
            // The gateway is the host itself, not another container.
            if let Some(gateway) = network
                .gateway
                .filter(|gateway| same_family(source, *gateway))
            {
                self.plan.rules.push(Rule::AcceptHost(gateway));
            }
            match policy.icc_mode {
                IccMode::Allow => self.plan.rules.push(Rule::AcceptNet(network.subnet)),
                IccMode::Deny => self.deny_icc(network.subnet),
                IccMode::AllowListed => {
                    self.plan_icc_allow_list(source, attachment, &policy.icc_allow);
                    self.deny_icc(network.subnet);
                }
            }
        }
        let icc = icc_start..self.plan.rules.len();

        self.plan.sources.push(Source {
            address: source,
            container: container.name.clone(),
            network: network
                .map(|network| network.name.clone())
                .unwrap_or_default(),
            monitor: self.monitor_all || network.is_some_and(|network| network.monitor),
            mac: attachment.mac_address,
            port: self.state.port(source).map(|port| (*port).clone()),
            connection_limit: policy.connection_limit,
            new_connection_rate: policy.new_connection_rate,
            quarantine: policy.quarantine,
            quarantined: self.state.is_quarantined(&container.id),
            domains: policy.domains.as_ref().map(|domains| {
                let mut domains = domains.clone();
                domains.extend(
                    policy
                        .egress
                        .iter()
                        .filter_map(|rule| rule.target.hostname().cloned()),
                );
                domains.sort_unstable();
                domains.dedup();
                domains
            }),
            name_checks: policy.name_checks,
            egress,
            icc,
        });
    }

    /// Egress rules of `container`'s labels. Rules that check names come last: a
    /// connection another rule allows by its address alone doesn't need a name.
    fn plan_egress(&mut self, container: &'s Container, source: IpAddr) {
        let policy = &container.policy;
        let mut named = Vec::new();
        for rule in &policy.egress {
            let destination = match &rule.target {
                EgressTarget::IpCidr(net) if same_family(source, net.addr()) => {
                    Destination::Net(*net)
                }
                EgressTarget::IpCidr(_) => continue,
                EgressTarget::AnyAddress => Destination::Any,
                EgressTarget::PublicAddress => Destination::Public,
                EgressTarget::Hostname(host) | EgressTarget::StrictHostname(host) => {
                    let index = self.host_set(&container.name, host, policy.hostname_hold);
                    if let Some(set) = self.plan.host_sets.get_mut(index) {
                        if source.is_ipv4() {
                            set.used_v4 = true;
                        } else {
                            set.used_v6 = true;
                        }
                    }
                    let destination = Destination::Host {
                        set: index,
                        strict: matches!(rule.target, EgressTarget::StrictHostname(_)),
                    };
                    named.extend(rule.services.iter().map(|service| Rule::Accept {
                        destination,
                        service: *service,
                    }));
                    continue;
                }
            };
            self.plan
                .rules
                .extend(rule.services.iter().map(|service| Rule::Accept {
                    destination,
                    service: *service,
                }));
        }
        self.plan.rules.append(&mut named);
    }

    /// DNS rules. They only cover DNS leaving the container's network; Docker's DNS server
    /// itself runs inside the container's network namespace and is never filtered.
    fn plan_dns(&mut self, source: IpAddr, targets: &[DnsTarget], container: &Container) {
        let mut allow_any = false;
        self.scratch.clear();
        for target in targets {
            match target {
                // Docker's DNS server forwards from the container's address to the
                // container's `--dns` servers, else to the daemon-wide ones, else to the
                // host's.
                DnsTarget::Docker => {
                    if container.runtime_dns_servers.is_empty() {
                        let daemon_dns = self.state.daemon_dns();
                        self.scratch.extend_from_slice(if daemon_dns.is_empty() {
                            self.host_resolvers
                        } else {
                            daemon_dns
                        });
                    } else {
                        self.scratch
                            .extend(container.runtime_dns_servers.iter().copied());
                    }
                }
                DnsTarget::Host => self.scratch.extend_from_slice(self.host_resolvers),
                DnsTarget::Ip(address) => self.scratch.push(*address),
                DnsTarget::Any => allow_any = true,
                DnsTarget::None => {}
            }
        }

        if allow_any {
            self.plan
                .rules
                .extend(DNS_PROTOCOLS.map(|protocol| Rule::AcceptDns {
                    destination: None,
                    protocol,
                }));
        } else {
            self.scratch
                .retain(|destination| same_family(source, *destination));
            self.scratch.sort_unstable();
            self.scratch.dedup();
            for destination in &self.scratch {
                self.plan
                    .rules
                    .extend(DNS_PROTOCOLS.map(|protocol| Rule::AcceptDns {
                        destination: Some(*destination),
                        protocol,
                    }));
            }
        }

        self.plan
            .rules
            .extend(DNS_PROTOCOLS.map(|protocol| Rule::DenyDns { protocol }));
    }

    /// Deny traffic to other containers of the network: to its subnet, and to broadcast and
    /// multicast addresses, which reach every container on the bridge.
    fn deny_icc(&mut self, subnet: IpNet) {
        self.plan.rules.push(Rule::DenyNet(subnet));
        if subnet.addr().is_ipv4() {
            self.plan
                .rules
                .extend(ICC_BROADCAST_V4.iter().map(|net| Rule::DenyNet(*net)));
        }
    }

    fn plan_icc_allow_list(
        &mut self,
        source: IpAddr,
        attachment: &NetworkAttachment,
        allow_list: &[IccAllowRule],
    ) {
        let state = self.state;
        let targets = self
            .icc_targets
            .get_or_insert_with(|| IccTargets::build(state));

        for rule in allow_list {
            let destinations: Vec<Destination> = match &rule.target {
                IccTarget::Container(pattern) => {
                    let mut addresses: Vec<IpAddr> = targets
                        .lookup(attachment.network_id.as_str(), pattern)
                        .map(|target| target.address)
                        .filter(|destination| {
                            *destination != source && same_family(source, *destination)
                        })
                        .collect();
                    // A container matching by name and by alias is still one destination.
                    addresses.sort_unstable();
                    addresses.dedup();
                    addresses.into_iter().map(Destination::Addr).collect()
                }
                // Before the denial of all multicast, see `deny_icc`.
                IccTarget::Multicast(groups) if source.is_ipv4() => {
                    vec![Destination::Net(IpNet::V4(*groups))]
                }
                IccTarget::Multicast(_) => Vec::new(),
            };

            for destination in destinations {
                self.plan
                    .rules
                    .extend(rule.services.iter().map(|service| Rule::Accept {
                        destination,
                        service: *service,
                    }));
            }
        }
    }

    /// Index of the set for `host` in `container`'s rules. A hostname that can't be
    /// resolved gets an empty set, so its rules allow nothing while the rest of the policy
    /// still applies; it is listed as unresolved once Portcullis looked it up. A pattern's
    /// set only holds what DNS answers to the container said.
    fn host_set(
        &mut self,
        container: &'s ContainerName,
        host: &'s NamePattern,
        hold: Option<Duration>,
    ) -> usize {
        if let Some(index) = self.host_index.get(&(container.as_str(), host)) {
            return *index;
        }

        let normalized = normalize(host.as_str());
        let hold = hold.unwrap_or_else(|| self.resolver.default_hold());
        let addresses = self.resolver.addresses(container, &normalized, hold);
        if addresses.is_empty()
            && host.is_exact()
            && self.resolver.looked_up_before(&normalized)
            && !self.plan.unresolved_hosts.contains(&normalized)
        {
            self.plan.unresolved_hosts.push(normalized.clone());
        }
        trace!(%host, ip_count = addresses.len(), ?addresses, "known hostname addresses");

        let index = self.plan.host_sets.len();
        self.plan.host_sets.push(HostSet {
            id: HostSetId::for_host(container, &normalized),
            container: container.clone(),
            host: normalized,
            pattern: host.clone(),
            addresses,
            hold,
            used_v4: false,
            used_v6: false,
        });
        self.host_index.insert((container.as_str(), host), index);
        index
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct IccEntry<'s> {
    network_id: &'s str,
    key: &'s str,
    address: IpAddr,
}

/// Network-scoped lookup of ICC allow-list targets.
///
/// A target matches by container name or network alias, restricted to the source
/// attachment's network, the way Docker's embedded DNS resolves names. Container IDs are
/// deliberately not matched: they change on every recreate, so they can't be used in labels.
/// A single sorted vector of borrowed keys: one allocation, binary search lookups.
struct IccTargets<'s> {
    entries: Vec<IccEntry<'s>>,
}

impl<'s> IccTargets<'s> {
    fn build(state: &'s RuntimeState) -> Self {
        let mut entries = Vec::new();
        for container in state.containers().values() {
            for attachment in &container.attachments {
                let network_id = attachment.network_id.as_str();
                let address = attachment.ip_address;
                let keys = std::iter::once(container.name.as_str())
                    .chain(attachment.aliases.iter().map(String::as_str));
                entries.extend(keys.map(|key| IccEntry {
                    network_id,
                    key,
                    address,
                }));
            }
        }
        entries.sort_unstable();
        entries.dedup();
        Self { entries }
    }

    /// Targets on `network_id` whose name or alias matches `pattern`.
    fn lookup<'a>(
        &'a self,
        network_id: &'a str,
        pattern: &'a NamePattern,
    ) -> impl Iterator<Item = &'a IccEntry<'s>> + 'a {
        let entries = if pattern.is_exact() {
            let key = pattern.as_str();
            let start = self
                .entries
                .partition_point(|entry| (entry.network_id, entry.key) < (network_id, key));
            let rest = self.entries.get(start..).unwrap_or_default();
            let len =
                rest.partition_point(|entry| entry.network_id == network_id && entry.key == key);
            rest.get(..len).unwrap_or_default()
        } else {
            let start = self
                .entries
                .partition_point(|entry| entry.network_id < network_id);
            let rest = self.entries.get(start..).unwrap_or_default();
            let len = rest.partition_point(|entry| entry.network_id == network_id);
            rest.get(..len).unwrap_or_default()
        };
        entries
            .iter()
            .filter(move |entry| pattern.matches(entry.key))
    }
}

const fn same_family(a: IpAddr, b: IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::test_support::{self, MockResolver, ip, net};
    use crate::model::EgressRule;
    use crate::pattern::NamePattern;

    fn build(state: &RuntimeState) -> (Plan, MockResolver) {
        let mut resolver = MockResolver::default();
        let plan = Plan::build(state, &mut resolver, &test_support::host_resolvers(), false);
        (plan, resolver)
    }

    fn source<'p>(plan: &'p Plan, address: &str) -> &'p Source {
        let address = ip(address);
        plan.sources
            .iter()
            .find(|candidate| candidate.address == address)
            .expect("source should be planned")
    }

    fn rules_of(plan: &Plan, address: &str) -> Vec<Rule> {
        plan.egress_rules(source(plan, address)).to_vec()
    }

    fn icc_of(plan: &Plan, address: &str) -> Vec<Rule> {
        plan.icc_rules(source(plan, address)).to_vec()
    }

    #[test]
    fn gives_a_contested_address_to_the_container_that_isnt_stopping() {
        // A recreated container got the address of the one it replaces, which is stopping
        // (its namespace is gone) but still known. Whichever the state yields first, the
        // new one gets the address.
        for (old, new) in [("a-old", "z-new"), ("z-old", "a-new")] {
            let mut state = RuntimeState::default();
            test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
            for id in [old, new] {
                test_support::add_container(
                    &mut state,
                    id,
                    id,
                    &[("net0", "172.18.0.2", &[])],
                    crate::model::ContainerPolicy::default(),
                );
            }
            state.set_stopping(HashSet::from([old.to_string().into()]));
            let plan = Plan::build(&state, &mut MockResolver::default(), &[], false);
            let owners: Vec<&str> = plan
                .sources
                .iter()
                .map(|source| source.container.as_str())
                .collect();
            assert_eq!(owners, [new]);
        }
    }

    #[test]
    fn gives_an_address_two_running_containers_claim_to_the_first_by_id() {
        // Stale state: neither is stopping. The same one gets the address on every
        // update, whichever came first.
        for order in [["a", "z"], ["z", "a"]] {
            let mut state = RuntimeState::default();
            test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
            for id in order {
                test_support::add_container(
                    &mut state,
                    id,
                    id,
                    &[("net0", "172.18.0.2", &[])],
                    crate::model::ContainerPolicy::default(),
                );
            }
            let plan = Plan::build(&state, &mut MockResolver::default(), &[], false);
            let owners: Vec<&str> = plan
                .sources
                .iter()
                .map(|source| source.container.as_str())
                .collect();
            assert_eq!(owners, ["a"]);
        }
    }

    #[test]
    fn plans_rules_in_evaluation_order() {
        let (plan, _) = build(&test_support::hostname_state());
        let resolver = ip("9.9.9.9");

        assert_eq!(
            rules_of(&plan, "172.18.0.2"),
            vec![
                Rule::AcceptPeers {
                    subnet: net("172.18.0.0/16"),
                    gateway: Some(ip("172.18.0.1")),
                },
                Rule::AcceptDns {
                    destination: Some(resolver),
                    protocol: Protocol::Udp
                },
                Rule::AcceptDns {
                    destination: Some(resolver),
                    protocol: Protocol::Tcp
                },
                Rule::DenyDns {
                    protocol: Protocol::Udp
                },
                Rule::DenyDns {
                    protocol: Protocol::Tcp
                },
                // Rules that check names come after those that don't.
                Rule::Accept {
                    destination: Destination::Net(net("8.8.8.0/24")),
                    service: Service::tcp(853),
                },
                Rule::Accept {
                    destination: Destination::Host {
                        set: 0,
                        strict: false
                    },
                    service: Service::tcp(443),
                },
            ]
        );
        assert_eq!(
            icc_of(&plan, "172.18.0.2"),
            vec![
                Rule::AcceptHost(ip("172.18.0.1")),
                Rule::DenyNet(net("172.18.0.0/16")),
                Rule::DenyNet(net("255.255.255.255/32")),
                Rule::DenyNet(net("224.0.0.0/4")),
            ]
        );
        assert_eq!(
            plan.bridges
                .iter()
                .map(|bridge| bridge.name.as_str())
                .collect::<Vec<_>>(),
            vec!["br-net0"]
        );
    }

    fn dns_destinations(state: &RuntimeState, host_resolvers: &[IpAddr]) -> Vec<IpAddr> {
        let plan = Plan::build(state, &mut MockResolver::default(), host_resolvers, false);
        let mut destinations: Vec<_> = rules_of(&plan, "172.18.0.2")
            .into_iter()
            .filter_map(|rule| match rule {
                Rule::AcceptDns {
                    destination: Some(destination),
                    protocol: Protocol::Udp,
                } => Some(destination),
                _ => None,
            })
            .collect();
        destinations.sort_unstable();
        destinations
    }

    fn with_dns(dns_targets: Vec<DnsTarget>, runtime_dns: &[&str]) -> RuntimeState {
        let mut state = test_support::hostname_state();
        let mut web = state.containers().get("abc").cloned().expect("web fixture");
        web.policy.dns_targets = dns_targets;
        web.runtime_dns_servers = runtime_dns.iter().map(|value| ip(value)).collect();
        state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(web),
        });
        state
    }

    #[test]
    fn docker_dns_allows_host_resolvers() {
        let state = with_dns(vec![DnsTarget::Docker], &[]);
        assert_eq!(
            dns_destinations(&state, &[ip("9.9.9.9")]),
            vec![ip("9.9.9.9")]
        );
    }

    #[test]
    fn docker_dns_follows_container_dns_servers_instead_of_the_hosts() {
        let state = with_dns(vec![DnsTarget::Docker], &["1.1.1.1"]);
        assert_eq!(
            dns_destinations(&state, &[ip("9.9.9.9")]),
            vec![ip("1.1.1.1")]
        );
    }

    #[test]
    fn none_dns_allows_nothing() {
        let state = with_dns(vec![DnsTarget::None], &["1.1.1.1"]);
        assert_eq!(
            dns_destinations(&state, &[ip("9.9.9.9")]),
            [] as [std::net::IpAddr; 0]
        );
    }

    #[test]
    fn docker_dns_follows_daemon_dns_servers() {
        let mut state = with_dns(vec![DnsTarget::Docker], &[]);
        state.set_daemon_dns(vec![ip("10.0.0.53")]);
        assert_eq!(
            dns_destinations(&state, &[ip("9.9.9.9")]),
            vec![ip("10.0.0.53")]
        );
        // The container's own servers still win.
        let mut state = with_dns(vec![DnsTarget::Docker], &["1.1.1.1"]);
        state.set_daemon_dns(vec![ip("10.0.0.53")]);
        assert_eq!(
            dns_destinations(&state, &[ip("9.9.9.9")]),
            vec![ip("1.1.1.1")]
        );
    }

    #[test]
    fn host_dns_allows_host_resolvers_only() {
        let state = with_dns(vec![DnsTarget::Host], &["1.1.1.1"]);
        assert_eq!(
            dns_destinations(&state, &[ip("9.9.9.9")]),
            vec![ip("9.9.9.9")]
        );
    }

    #[test]
    fn plans_each_source_once() {
        let mut state = test_support::hostname_state();
        test_support::add_container(
            &mut state,
            "stale",
            "stale",
            &[("net0", "172.18.0.2", &[])],
            test_support::policy(IccMode::Allow, Vec::new()),
        );
        let (plan, _) = build(&state);
        assert_eq!(plan.sources.len(), 1);
    }

    #[test]
    fn plans_strict_host_rules_on_the_same_set() {
        let mut state = test_support::hostname_state();
        let mut container = state.containers().get("abc").cloned().expect("container");
        state.apply_action(crate::model::RuntimeStateAction::RemoveContainer {
            container_id: "abc".to_string().into(),
        });
        container.policy.egress = vec![
            EgressRule {
                target: EgressTarget::Hostname(NamePattern::host(test_support::HOST)),
                services: vec![Service::tcp(443)],
            },
            EgressRule {
                target: EgressTarget::StrictHostname(NamePattern::host(test_support::HOST)),
                services: vec![Service::tcp(22)],
            },
        ];
        state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(container),
        });
        let (plan, resolver) = build(&state);
        // Both rules use the one set of the name.
        assert_eq!(resolver.calls, 1);
        assert_eq!(plan.host_sets.len(), 1);
        let rules = rules_of(&plan, "172.18.0.2");
        let tail = &rules[rules.len() - 2..];
        assert_eq!(
            tail,
            [
                Rule::Accept {
                    destination: Destination::Host {
                        set: 0,
                        strict: false
                    },
                    service: Service::tcp(443),
                },
                Rule::Accept {
                    destination: Destination::Host {
                        set: 0,
                        strict: true
                    },
                    service: Service::tcp(22),
                },
            ]
        );
    }

    #[test]
    fn creates_a_hostname_set_per_container() {
        // What one container learns from DNS answers must not widen another's rules.
        let (plan, resolver) = build(&test_support::shared_hostname_state());
        assert_eq!(resolver.calls, 2);
        assert_eq!(plan.host_sets.len(), 2);
        assert_eq!(plan.sources.len(), 2);
        for (index, source) in plan.sources.iter().enumerate() {
            let set = plan.host_set(index).expect("host set");
            assert_eq!(set.container, source.container);
            assert_eq!(set.host, test_support::HOST);
            assert!(plan.egress_rules(source).contains(&Rule::Accept {
                destination: Destination::Host {
                    set: index,
                    strict: false
                },
                service: Service::tcp(443),
            }));
        }
        assert_ne!(plan.host_sets[0].id, plan.host_sets[1].id);
    }

    #[test]
    fn marks_host_set_families_by_referencing_source() {
        let (plan, _) = build(&test_support::hostname_state());
        let set = plan.host_set(0).expect("host set");
        assert!(set.used_v4);
        assert!(!set.used_v6);

        let (plan, _) = build(&test_support::ipv6_state());
        let set = plan.host_set(0).expect("host set");
        assert!(!set.used_v4);
        assert!(set.used_v6);
    }

    #[test]
    fn icc_allow_accepts_its_network() {
        let (plan, _) = build(&test_support::icc_state());
        assert_eq!(
            icc_of(&plan, "172.18.0.3"),
            vec![
                Rule::AcceptHost(ip("172.18.0.1")),
                Rule::AcceptNet(net("172.18.0.0/16"))
            ]
        );
    }

    #[test]
    fn icc_allow_list_resolves_alias_on_source_network_only() {
        let (plan, _) = build(&test_support::icc_state());
        let accepted: Vec<_> = icc_of(&plan, "172.18.0.2")
            .into_iter()
            .filter_map(|rule| match rule {
                Rule::Accept {
                    destination: Destination::Addr(destination),
                    service: Service::Protocol(_, Some(port)),
                    ..
                } => Some((destination, port)),
                _ => None,
            })
            .collect();
        assert_eq!(
            accepted,
            vec![(ip("172.18.0.10"), crate::model::PortRange::single(5432))]
        );
    }

    #[test]
    fn icc_allow_list_matches_container_name_but_not_id() {
        for (key, matches) in [("project-db-1", true), ("peer", false)] {
            let mut state = test_support::icc_state();
            let mut web = state.containers().get("abc").cloned().expect("web fixture");
            if let Some(rule) = web.policy.icc_allow.first_mut() {
                rule.target = crate::model::IccTarget::Container(NamePattern::container(key));
            }
            state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
                container: Box::new(web),
            });

            let (plan, _) = build(&state);
            assert_eq!(
                icc_of(&plan, "172.18.0.2").contains(&Rule::Accept {
                    destination: Destination::Addr(ip("172.18.0.10")),
                    service: Service::tcp(5432),
                }),
                matches,
                "target {key}"
            );
        }
    }

    #[test]
    fn never_mixes_address_families() {
        let (plan, _) = build(&test_support::ipv6_state());
        let rules = rules_of(&plan, "fd00::2");
        assert!(!rules.iter().any(|rule| matches!(
            rule,
            Rule::AcceptDns {
                destination: Some(IpAddr::V4(_)),
                ..
            }
        )));
        assert!(rules.contains(&Rule::Accept {
            destination: Destination::Net(net("2001:db8::/32")),
            service: Service::tcp(443),
        }));
    }

    #[test]
    fn plans_destinations_and_services_of_every_kind() {
        use crate::model::{PortRange, Protocol};
        let (plan, resolver) = build(&test_support::services_state());
        let rules = rules_of(&plan, "172.18.0.2");
        let ports =
            |protocol, first, last| Service::Protocol(protocol, Some(PortRange { first, last }));
        for expected in [
            Rule::Accept {
                destination: Destination::Public,
                service: ports(Protocol::Tcp, 1024, 65535),
            },
            Rule::Accept {
                destination: Destination::Public,
                service: ports(Protocol::Udp, 3478, 3479),
            },
            Rule::Accept {
                destination: Destination::Any,
                service: Service::Protocol(Protocol::Icmp, None),
            },
            Rule::Accept {
                destination: Destination::Host {
                    set: 0,
                    strict: false,
                },
                service: Service::Protocol(Protocol::Tcp, None),
            },
        ] {
            assert!(rules.contains(&expected), "{expected:?} in {rules:#?}");
        }
        // A pattern's addresses only come from DNS answers to the container, and an empty
        // set isn't a hostname that failed to resolve.
        let set = plan.host_set(0).expect("host set");
        assert_eq!(set.host, "*.example.org");
        assert!(set.pattern.matches("ia800.example.org"));
        assert_eq!(resolver.calls, 1);
        assert_eq!(plan.unresolved_hosts, [] as [String; 0]);
        // Names of host: patterns may be looked up when names are limited.
        let mut limited = test_support::services_state();
        let mut web = limited.containers().get("abc").cloned().expect("web");
        web.policy.domains = Some(Vec::new());
        limited.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(web),
        });
        let (plan, _) = build(&limited);
        assert_eq!(
            source(&plan, "172.18.0.2").domains,
            Some(vec![NamePattern::host("*.example.org")])
        );
    }

    #[test]
    fn icc_allow_list_opens_multicast_groups_before_denying_the_rest() {
        let mut state = test_support::icc_state();
        let mut web = state.containers().get("abc").cloned().expect("web fixture");
        web.policy.icc_allow.push(IccAllowRule {
            target: IccTarget::Multicast("224.2.2.3/32".parse().expect("group")),
            services: vec![Service::Protocol(
                Protocol::Udp,
                Some(crate::model::PortRange::single(54327)),
            )],
        });
        state.apply_action(crate::model::RuntimeStateAction::CreateContainer {
            container: Box::new(web),
        });
        let (plan, _) = build(&state);
        let rules = icc_of(&plan, "172.18.0.2");
        let position = |rule: &Rule| rules.iter().position(|candidate| candidate == rule);
        let group = position(&Rule::Accept {
            destination: Destination::Net(net("224.2.2.3/32")),
            service: Service::Protocol(Protocol::Udp, Some(crate::model::PortRange::single(54327))),
        })
        .expect("group rule");
        let multicast = position(&Rule::DenyNet(net("224.0.0.0/4"))).expect("multicast denial");
        assert!(group < multicast, "{rules:#?}");
    }

    #[test]
    fn icc_allow_list_matches_container_patterns() {
        let (plan, _) = build(&test_support::services_state());
        let allowed: Vec<_> = icc_of(&plan, "172.18.0.2")
            .into_iter()
            .filter_map(|rule| match rule {
                Rule::Accept {
                    destination: Destination::Addr(destination),
                    service: Service::Any,
                } => Some(destination),
                _ => None,
            })
            .collect();
        // Each worker once, whether it matches by name or alias; not db.
        assert_eq!(allowed, [ip("172.18.0.11"), ip("172.18.0.12")]);
    }

    #[test]
    fn unresolvable_hostname_allows_nothing_but_keeps_the_rest() {
        let (plan, _) = build(&test_support::unresolvable_state());
        assert_eq!(plan.unresolved_hosts, vec![test_support::UNRESOLVABLE_HOST]);
        let set = plan.host_set(0).expect("host set");
        assert_eq!(
            set.addresses,
            [] as [(std::net::IpAddr, std::time::Duration); 0]
        );
        assert!(set.used_v4);
        let rules = rules_of(&plan, "172.18.0.2");
        assert!(rules.contains(&Rule::Accept {
            destination: Destination::Host {
                set: 0,
                strict: false
            },
            service: Service::tcp(443),
        }));
        assert!(rules.contains(&Rule::Accept {
            destination: Destination::Net(net("8.8.8.0/24")),
            service: Service::tcp(853),
        }));
        assert_eq!(
            plan.bridges
                .iter()
                .map(|bridge| bridge.name.as_str())
                .collect::<Vec<_>>(),
            vec!["br-net0"]
        );
    }
}
