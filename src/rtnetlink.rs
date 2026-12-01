//! Minimal rtnetlink client: which bridge port (the host side of a veth pair) belongs to
//! which container.
//!
//! Docker reports each container's network namespace as a file (`SandboxKey`). The kernel
//! tells which ID that namespace has here (`RTM_GETNSID`), and every host interface whose
//! peer lives in another namespace carries that namespace's ID (`IFLA_LINK_NETNSID`). A
//! container's port on a bridge is the interface attached to the bridge (`IFLA_MASTER`)
//! whose peer is in the container's namespace. Nothing runs inside the container's
//! namespace, so nothing the container controls is consulted.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tracing::debug;

use crate::model::{BridgePort, ContainerId, MacAddress, RuntimeState};

use crate::nfnetlink::{
    NLM_F_REQUEST, NLMSG_ERROR, ack_error, attributes, messages, push_attribute,
};

const NLMSG_DONE: u16 = 3;
const NLM_F_DUMP: u16 = 0x300;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWNSID: u16 = 88;
const RTM_GETNSID: u16 = 90;

const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTGENMSG_LEN: usize = 4;

const AF_INET: u8 = 2;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_EXT_MASK: u16 = 29;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_TARGET_NETNSID: u16 = 46;

/// Leave interfaces' statistics out of their descriptions (`IFLA_EXT_MASK`).
const RTEXT_FILTER_SKIP_STATS: u32 = 1 << 3;

const IFA_LOCAL: u16 = 2;
const IFA_TARGET_NETNSID: u16 = 10;

const ENODEV: i32 = 19;

const NETNSA_NSID: u16 = 1;
const NETNSA_FD: u16 = 3;

/// A network interface of the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// The bridge (or other master) the interface is attached to.
    pub master: Option<u32>,
    /// For a veth, the namespace of its peer.
    pub peer_namespace: Option<i32>,
    /// For a veth, the interface index of its peer, in the peer's namespace.
    pub peer_index: Option<u32>,
    pub mac: Option<MacAddress>,
}

/// A netlink socket for requests and dumps: `NETLINK_ROUTE` here, `NETLINK_NETFILTER` for
/// connection tracking. The buffers of requests and answers are reused from one to the
/// next.
pub struct RouteSocket {
    socket: Socket,
    request: Vec<u8>,
    buffer: Vec<u8>,
    sequence: u32,
}

impl RouteSocket {
    pub fn open() -> io::Result<Self> {
        Self::open_protocol(NETLINK_ROUTE)
    }

    pub fn open_protocol(protocol: isize) -> io::Result<Self> {
        let mut socket = Socket::new(protocol)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            request: Vec::with_capacity(64),
            buffer: Vec::with_capacity(1 << 16),
            sequence: 0,
        })
    }

    /// Every interface of the host, into `links`, whose entries (and their names' room)
    /// are reused. Without statistics: the kernel then has less to gather and send.
    pub fn links(&mut self, links: &mut Vec<Link>) -> io::Result<()> {
        let mut count = 0;
        self.exchange(
            RTM_GETLINK,
            NLM_F_DUMP,
            |request| {
                request.extend_from_slice(&[0; IFINFOMSG_LEN]);
                push_attribute(
                    request,
                    IFLA_EXT_MASK,
                    &RTEXT_FILTER_SKIP_STATS.to_ne_bytes(),
                );
            },
            |message_type, body| {
                if message_type != RTM_NEWLINK {
                    return false;
                }
                if let Some(link) = links.get_mut(count) {
                    if parse_link_into(body, link) {
                        count += 1;
                    }
                } else {
                    let mut link = Link::default();
                    if parse_link_into(body, &mut link) {
                        links.push(link);
                        count += 1;
                    }
                }
                false
            },
        )?;
        links.truncate(count);
        Ok(())
    }

    /// The interface with `index`, in the namespace with ID `namespace` (as this namespace
    /// knows it) or in this one. `None` when there is no such interface.
    pub fn link(&mut self, index: u32, namespace: Option<i32>) -> io::Result<Option<Link>> {
        let mut link = None;
        let result = self.exchange(
            RTM_GETLINK,
            0,
            |request| {
                request.extend_from_slice(&[0; 4]);
                request.extend_from_slice(&index.to_ne_bytes());
                request.extend_from_slice(&[0; IFINFOMSG_LEN - 8]);
                if let Some(namespace) = namespace {
                    push_attribute(request, IFLA_TARGET_NETNSID, &namespace.to_ne_bytes());
                }
            },
            |message_type, body| {
                if message_type == RTM_NEWLINK {
                    link = parse_link(body);
                    return true;
                }
                false
            },
        );
        match result {
            Err(error) if error.raw_os_error() == Some(ENODEV) => Ok(None),
            Err(error) => Err(error),
            Ok(()) => Ok(link),
        }
    }

    /// The IPv4 addresses of interface `index` in the namespace with ID `namespace`. Needs
    /// a socket opened with `open_strict`: without strict checking, the kernel ignores the
    /// target namespace of a dump and answers for this one.
    pub fn ipv4_addresses(&mut self, namespace: i32, index: u32) -> io::Result<Vec<Ipv4Addr>> {
        let mut addresses = Vec::new();
        self.exchange(
            RTM_GETADDR,
            NLM_F_DUMP,
            |request| {
                request.extend_from_slice(&[AF_INET, 0, 0, 0]);
                request.extend_from_slice(&index.to_ne_bytes());
                push_attribute(request, IFA_TARGET_NETNSID, &namespace.to_ne_bytes());
            },
            |message_type, body| {
                if message_type == RTM_NEWADDR {
                    addresses.extend(parse_ipv4_address(body, index));
                }
                false
            },
        )?;
        Ok(addresses)
    }

    /// A `NETLINK_ROUTE` socket with strict checking of requests, see `ipv4_addresses`.
    pub fn open_strict() -> io::Result<Self> {
        let socket = Self::open()?;
        socket.socket.set_netlink_get_strict_chk(true)?;
        Ok(socket)
    }

    /// The ID the network namespace at `path` has in this namespace, if it has one.
    pub fn namespace_id(&mut self, path: &Path) -> io::Result<Option<i32>> {
        let namespace = File::open(path)?;
        let fd = u32::try_from(namespace.as_raw_fd()).map_err(io::Error::other)?;
        let mut id = None;
        self.exchange(
            RTM_GETNSID,
            0,
            |request| {
                request.extend_from_slice(&[0; RTGENMSG_LEN]);
                push_attribute(request, NETNSA_FD, &fd.to_ne_bytes());
            },
            |message_type, body| {
                if message_type == RTM_NEWNSID {
                    id = parse_namespace_id(body);
                    return true;
                }
                false
            },
        )?;
        // The fd must stay open until the kernel has answered.
        drop(namespace);
        Ok(id.filter(|id| *id >= 0))
    }

    /// Send a request whose body `body` writes, and pass every answer to `handle` until it
    /// returns true, the dump ends, or the kernel reports an error.
    pub fn exchange(
        &mut self,
        message_type: u16,
        flags: u16,
        body: impl FnOnce(&mut Vec<u8>),
        mut handle: impl FnMut(u16, &[u8]) -> bool,
    ) -> io::Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let request = &mut self.request;
        request.clear();
        // The length, once the body is written.
        request.extend_from_slice(&[0; 4]);
        request.extend_from_slice(&message_type.to_ne_bytes());
        request.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        request.extend_from_slice(&self.sequence.to_ne_bytes());
        request.extend_from_slice(&0_u32.to_ne_bytes());
        body(request);
        let length = u32::try_from(request.len()).unwrap_or(u32::MAX);
        if let Some(field) = request.get_mut(..4) {
            field.copy_from_slice(&length.to_ne_bytes());
        }
        self.socket.send(request, 0)?;
        loop {
            self.buffer.clear();
            self.socket.recv(&mut self.buffer, 0)?;
            for message in messages(&self.buffer) {
                if message.sequence != self.sequence {
                    continue;
                }
                match message.message_type {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_ERROR => {
                        return match ack_error(message.body) {
                            0 => Ok(()),
                            code => Err(io::Error::from_raw_os_error(-code)),
                        };
                    }
                    other => {
                        if handle(other, message.body) {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

/// rtnetlink's multicast group of interface changes.
const RTNLGRP_LINK: u32 = 1;

/// Reports interfaces as the kernel attaches them to a bridge: a container's bridge port
/// (with its peer in another namespace) appears as soon as Docker sets the container's
/// network up, before the container's process runs and sends anything.
pub struct PortWatch {
    socket: Socket,
    buffer: Vec<u8>,
}

impl PortWatch {
    pub fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.add_membership(RTNLGRP_LINK)?;
        Ok(Self {
            socket,
            buffer: Vec::with_capacity(1 << 16),
        })
    }

    /// Block until the kernel reports changes of interfaces, and return the indexes of
    /// those that are on a bridge with their peer in another namespace. Docker changes a
    /// new port several times as it sets it up, so one may come more than once. Fails
    /// with `ENOBUFS` when changes came faster than they were read, and some were lost.
    pub fn receive(&mut self) -> io::Result<Vec<u32>> {
        self.buffer.clear();
        self.socket.recv(&mut self.buffer, 0)?;
        Ok(bridge_ports(&self.buffer))
    }
}

/// The interfaces that interface changes in `buffer` report on a bridge with their peer in
/// another namespace.
fn bridge_ports(buffer: &[u8]) -> Vec<u32> {
    messages(buffer)
        .filter(|message| message.message_type == RTM_NEWLINK)
        .filter_map(|message| parse_link(message.body))
        .filter(|link| link.master.is_some() && link.peer_namespace.is_some())
        .map(|link| link.index)
        .collect()
}

/// Why a container's traffic can't be bound to its bridge port, and is only checked by
/// address and MAC.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PortProblem {
    /// Docker didn't say where the container's namespace is (inspecting it failed).
    NoNamespace,
    /// The container's namespace has no ID here, so no port can name it as the peer's.
    NoNamespaceId,
    /// Its namespace couldn't be looked up.
    Namespace(String),
}

impl std::fmt::Display for PortProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoNamespace => {
                f.write_str("Docker didn't report the container's network namespace")
            }
            Self::NoNamespaceId => f.write_str("the container's network namespace has no ID here"),
            Self::Namespace(error) => {
                write!(
                    f,
                    "can't identify the container's network namespace: {error}"
                )
            }
        }
    }
}

/// What a look for containers' bridge ports found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ports {
    /// Bridge ports by container address.
    pub ports: HashMap<IpAddr, BridgePort>,
    /// Addresses whose container has no port on the address's bridge, and so can't send
    /// anything there: it is stopping, or not attached yet.
    pub absent: HashSet<IpAddr>,
    /// Containers whose port can't be found, and why: their traffic can only be checked by
    /// address and MAC.
    pub problems: Vec<(ContainerId, PortProblem)>,
    /// Containers whose network namespace is gone: they are stopping.
    pub stopping: HashSet<ContainerId>,
}

/// Finds the bridge port of every address of a running container on a managed network,
/// on every update.
///
/// The ID of a container's namespace is asked for (a request per container) only when it
/// can't be known to be the one found before. Nothing about a namespace file alone tells
/// that: the kernel hands a new namespace the inode number of one that is gone, so a
/// container restarted a moment after it stopped usually has a namespace file with the same
/// device and inode as before, while the kernel may have given the old namespace's ID to
/// another one meanwhile, and the new namespace another ID. Holding the namespace open
/// would keep stopped containers' namespaces alive.
///
/// So the ID is taken as known only while the container's namespace file has the same
/// device and inode and the port found by the ID is still there, attached to the same
/// bridge, its peer still in the namespace with that ID. A port goes away with the
/// namespace its peer is in, and inode numbers are unique among namespaces that exist:
/// while the port is there, its peer's namespace is, and a file with that namespace's inode
/// is that namespace. A container that restarted has a new port.
pub struct PortFinder {
    socket: RouteSocket,
    /// The host's interfaces, as found by the last update.
    links: Vec<Link>,
    /// The namespace of each container found with a port by the last update.
    namespaces: HashMap<ContainerId, KnownNamespace>,
}

/// A container's namespace, as found by an update, to tell at the next that it is still the
/// same one (see [`PortFinder`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KnownNamespace {
    /// The device and inode of the namespace file.
    file: (u64, u64),
    /// The ID the namespace has here.
    id: i32,
    /// The bridge, and the index of the container's port on it, whose peer was in the
    /// namespace.
    port: (u32, u32),
}

impl PortFinder {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            socket: RouteSocket::open()?,
            links: Vec::new(),
            namespaces: HashMap::new(),
        })
    }

    /// The bridge ports of the containers of `state`.
    pub fn find(&mut self, state: &RuntimeState) -> io::Result<Ports> {
        self.socket.links(&mut self.links)?;
        let socket = &mut self.socket;
        Ok(match_ports(
            state,
            &self.links,
            &mut self.namespaces,
            |path| fs::metadata(path).map(|file| (file.dev(), file.ino())),
            |path| socket.namespace_id(path),
        ))
    }

    /// Ask for every container's namespace ID at the next update, as if none was known.
    pub fn forget_namespaces(&mut self) {
        self.namespaces.clear();
    }
}

/// The ports of `state`'s containers among the host's `links`. `file` tells the device and
/// inode of a namespace file, `namespace_id` the ID of the namespace whose file is at a path,
/// asked for unless `known` has it (see [`PortFinder`]). `known` is updated.
///
/// A container that is stopping has no port: Docker takes its interfaces back to the host
/// and removes them, and its namespace, before it reports the container gone. The kernel
/// names the peer's namespace of every veth whose peer is in another one (giving the
/// namespace an ID if it has none), so a container that has a port is always found by it.
/// Only a container whose namespace can't be identified is a problem.
fn match_ports(
    state: &RuntimeState,
    links: &[Link],
    known: &mut HashMap<ContainerId, KnownNamespace>,
    mut file: impl FnMut(&Path) -> io::Result<(u64, u64)>,
    mut namespace_id: impl FnMut(&Path) -> io::Result<Option<i32>>,
) -> Ports {
    // By name, and ports by bridge and the namespace of their peer: the first of each, as
    // a search through the list would find.
    let mut by_name: HashMap<&str, u32> = HashMap::with_capacity(links.len());
    let mut by_peer: HashMap<(u32, i32), &Link> = HashMap::with_capacity(links.len());
    for link in links {
        by_name.entry(link.name.as_str()).or_insert(link.index);
        if let (Some(master), Some(peer)) = (link.master, link.peer_namespace) {
            by_peer.entry((master, peer)).or_insert(link);
        }
    }
    known.retain(|id, _| state.containers().contains_key(id));
    let mut found = Ports::default();
    for container in state.containers().values() {
        if container.attachments.is_empty() {
            continue;
        }
        let problem = |found: &mut Ports, problem| {
            found.problems.push((container.id.clone(), problem));
        };
        let Some(sandbox) = &container.sandbox else {
            known.remove(&container.id);
            problem(&mut found, PortProblem::NoNamespace);
            continue;
        };
        let sandbox = Path::new(sandbox);
        let stopping = |found: &mut Ports| {
            debug!(container = %container.name, "the container's network namespace is gone; it is stopping");
            found.stopping.insert(container.id.clone());
            found.absent.extend(
                container
                    .attachments
                    .iter()
                    .map(|attachment| attachment.ip_address),
            );
        };
        let identity = match file(sandbox) {
            Ok(identity) => identity,
            Err(error) => {
                known.remove(&container.id);
                if error.kind() == io::ErrorKind::NotFound {
                    stopping(&mut found);
                } else {
                    problem(&mut found, PortProblem::Namespace(error.to_string()));
                }
                continue;
            }
        };
        let same = known.get(&container.id).filter(|namespace| {
            let (bridge, port) = namespace.port;
            namespace.file == identity
                && by_peer
                    .get(&(bridge, namespace.id))
                    .is_some_and(|link| link.index == port)
        });
        let namespace = if let Some(namespace) = same {
            namespace.id
        } else {
            known.remove(&container.id);
            match namespace_id(sandbox) {
                Ok(Some(namespace)) => namespace,
                Ok(None) => {
                    problem(&mut found, PortProblem::NoNamespaceId);
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    stopping(&mut found);
                    continue;
                }
                Err(error) => {
                    problem(&mut found, PortProblem::Namespace(error.to_string()));
                    continue;
                }
            }
        };
        for attachment in &container.attachments {
            let Some(network) = state.networks().get(&attachment.network_id) else {
                continue;
            };
            let Some(&bridge) = by_name.get(network.bridge.as_str()) else {
                continue;
            };
            if let Some(port) = by_peer.get(&(bridge, namespace)) {
                known.entry(container.id.clone()).or_insert(KnownNamespace {
                    file: identity,
                    id: namespace,
                    port: (bridge, port.index),
                });
                // Should stale state have two running containers with the address, the
                // first one gets its port, as it gets the address in the plan (see
                // `Plan::build`): a port and a MAC of different containers would match
                // neither.
                found
                    .ports
                    .entry(attachment.ip_address)
                    .or_insert_with(|| BridgePort {
                        name: port.name.clone(),
                        index: port.index,
                    });
            } else {
                debug!(container = %container.name, bridge = %network.bridge, "the container has no port on the bridge; it is stopping, or not attached yet");
                found.absent.insert(attachment.ip_address);
            }
        }
    }
    found
}

fn parse_link(body: &[u8]) -> Option<Link> {
    let mut link = Link::default();
    parse_link_into(body, &mut link).then_some(link)
}

/// Parse an `RTM_NEWLINK` message into `link`, reusing the room of its name. Returns
/// whether it was one.
fn parse_link_into(body: &[u8], link: &mut Link) -> bool {
    let (Some(index), Some(attributes_)) = (
        body.get(4..8)
            .and_then(|index| index.try_into().ok())
            .map(u32::from_ne_bytes),
        body.get(IFINFOMSG_LEN..),
    ) else {
        return false;
    };
    link.index = index;
    link.name.clear();
    link.master = None;
    link.peer_namespace = None;
    link.peer_index = None;
    link.mac = None;
    for (kind, value) in attributes(attributes_) {
        match kind {
            IFLA_IFNAME => {
                let name = value.split(|byte| *byte == 0).next().unwrap_or_default();
                link.name.push_str(&String::from_utf8_lossy(name));
            }
            IFLA_MASTER => link.master = ne_u32(value),
            IFLA_LINK_NETNSID => link.peer_namespace = ne_u32(value).map(u32::cast_signed),
            IFLA_LINK => link.peer_index = ne_u32(value),
            IFLA_ADDRESS => {
                link.mac = <[u8; 6]>::try_from(value).ok().map(MacAddress::from);
            }
            _ => {}
        }
    }
    true
}

/// The address of an `RTM_NEWADDR` message, if it is an IPv4 address of interface `index`.
fn parse_ipv4_address(body: &[u8], index: u32) -> Option<Ipv4Addr> {
    if *body.first()? != AF_INET || u32::from_ne_bytes(body.get(4..8)?.try_into().ok()?) != index {
        return None;
    }
    attributes(body.get(IFADDRMSG_LEN..)?)
        .find(|(kind, _)| *kind == IFA_LOCAL)
        .and_then(|(_, value)| <[u8; 4]>::try_from(value).ok())
        .map(Ipv4Addr::from)
}

fn parse_namespace_id(body: &[u8]) -> Option<i32> {
    attributes(body.get(RTGENMSG_LEN..)?)
        .find(|(kind, _)| *kind == NETNSA_NSID)
        .and_then(|(_, value)| ne_u32(value))
        .map(u32::cast_signed)
}

fn ne_u32(value: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(value.get(..4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfnetlink::{NLMSG_HDRLEN, align4, attribute};

    mod ports {
        use super::super::*;
        use crate::firewall::test_support;
        use crate::model::{ContainerPolicy, RuntimeStateAction};

        /// `app` (172.18.0.2, namespace file `/ns/app`) on `net0` (bridge `br-net0`, index 1).
        fn state() -> RuntimeState {
            let mut state = RuntimeState::default();
            test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
            test_support::add_container(
                &mut state,
                "a",
                "app",
                &[("net0", "172.18.0.2", &[])],
                ContainerPolicy::default(),
            );
            let mut app = state.containers().get("a").cloned().expect("app");
            app.sandbox = Some("/ns/app".to_string());
            state.apply_action(RuntimeStateAction::CreateContainer {
                container: Box::new(app),
            });
            state
        }

        fn link(index: u32, name: &str, master: Option<u32>, peer: Option<i32>) -> Link {
            Link {
                index,
                name: name.to_string(),
                master,
                peer_namespace: peer,
                peer_index: None,
                mac: None,
            }
        }

        fn bridge_with(ports: &[Link]) -> Vec<Link> {
            let mut links = vec![link(1, "br-net0", None, None)];
            links.extend_from_slice(ports);
            links
        }

        /// The ports, with every namespace file the same (device and inode), nothing known
        /// about namespaces before.
        fn ports_of(
            state: &RuntimeState,
            links: &[Link],
            namespace_id: impl FnMut(&Path) -> io::Result<Option<i32>>,
        ) -> Ports {
            match_ports(
                state,
                links,
                &mut HashMap::new(),
                |_| Ok((1, 2)),
                namespace_id,
            )
        }

        #[test]
        fn finds_the_port_of_a_restarted_container_by_its_new_namespace_id() {
            // The container is restarted: its new namespace gets the old one's inode, and
            // so the same namespace file, but another ID. Its old port is gone, and the
            // old namespace's ID is another container's now.
            let address = test_support::ip("172.18.0.2");
            let mut known = HashMap::new();
            let before = bridge_with(&[link(7, "veth-old", Some(1), Some(4))]);
            let found = match_ports(
                &state(),
                &before,
                &mut known,
                |_| Ok((1, 2)),
                |_| Ok(Some(4)),
            );
            assert_eq!(
                found.ports.get(&address).map(|port| port.name.as_str()),
                Some("veth-old")
            );
            let after = bridge_with(&[
                link(8, "veth-other", Some(1), Some(4)),
                link(9, "veth-new", Some(1), Some(5)),
            ]);
            let found = match_ports(
                &state(),
                &after,
                &mut known,
                |_| Ok((1, 2)),
                |_| Ok(Some(5)),
            );
            assert_eq!(
                found.ports.get(&address).map(|port| port.name.as_str()),
                Some("veth-new")
            );
            assert!(found.absent.is_empty());
        }

        #[test]
        fn asks_for_a_namespace_id_only_when_the_namespace_may_be_another() {
            let address = test_support::ip("172.18.0.2");
            let mut known = HashMap::new();
            let mut asked = 0;
            let mut find = |state: &RuntimeState, links: &[Link], file: (u64, u64), id: i32| {
                let found = match_ports(
                    state,
                    links,
                    &mut known,
                    |_| Ok(file),
                    |_| {
                        asked += 1;
                        Ok(Some(id))
                    },
                );
                found.ports.get(&address).map(|port| port.name.clone())
            };
            let links = bridge_with(&[link(7, "veth-app", Some(1), Some(4))]);
            assert_eq!(
                find(&state(), &links, (1, 2), 4).as_deref(),
                Some("veth-app")
            );
            // The same file, and the port found by its ID is still there: nothing to ask.
            assert_eq!(
                find(&state(), &links, (1, 2), 4).as_deref(),
                Some("veth-app")
            );
            assert_eq!(
                find(&state(), &links, (1, 2), 4).as_deref(),
                Some("veth-app")
            );
            // Another file (the namespace was gone, and Docker made a new one).
            assert_eq!(
                find(&state(), &links, (1, 3), 4).as_deref(),
                Some("veth-app")
            );
            // The same file, but the port is another (a restart, the namespace's inode
            // reused): asked again, the new namespace with the same ID.
            let restarted = bridge_with(&[link(8, "veth-new", Some(1), Some(4))]);
            assert_eq!(
                find(&state(), &restarted, (1, 3), 4).as_deref(),
                Some("veth-new")
            );
            assert_eq!(
                find(&state(), &restarted, (1, 3), 4).as_deref(),
                Some("veth-new")
            );
            // The port's peer is now in another namespace than the one with the ID.
            let moved = bridge_with(&[link(8, "veth-new", Some(1), Some(6))]);
            assert_eq!(
                find(&state(), &moved, (1, 3), 6).as_deref(),
                Some("veth-new")
            );
            // No port: nothing to tell the namespace by, asked every time.
            let none = bridge_with(&[]);
            assert_eq!(find(&state(), &none, (1, 3), 6), None);
            assert_eq!(find(&state(), &none, (1, 3), 6), None);
            assert_eq!(
                find(&state(), &moved, (1, 3), 6).as_deref(),
                Some("veth-new")
            );
            // A removed container is forgotten.
            assert_eq!(find(&RuntimeState::default(), &moved, (1, 3), 6), None);
            drop(find);
            assert_eq!(asked, 7);
            assert!(known.is_empty());
        }

        #[test]
        fn a_container_whose_namespace_file_is_gone_is_stopping() {
            let address = test_support::ip("172.18.0.2");
            let mut known = HashMap::new();
            let links = bridge_with(&[link(7, "veth-app", Some(1), Some(4))]);
            match_ports(
                &state(),
                &links,
                &mut known,
                |_| Ok((1, 2)),
                |_| Ok(Some(4)),
            );
            assert_eq!(known.len(), 1);
            let found = match_ports(
                &state(),
                &links,
                &mut known,
                |_| Err(io::Error::from(io::ErrorKind::NotFound)),
                |_| panic!("not asked: there is no namespace"),
            );
            assert!(found.ports.is_empty());
            assert_eq!(found.absent, HashSet::from([address]));
            assert_eq!(
                found.stopping,
                HashSet::from([ContainerId::from("a".to_string())])
            );
            assert!(known.is_empty());
        }

        #[test]
        fn gives_a_contested_address_the_port_of_the_first_running_container_by_id() {
            // Stale state: two running containers with one address, each with a port.
            // The address gets the port of the one the plan gives it to, the first by ID,
            // whichever came first.
            let links = bridge_with(&[
                link(7, "veth-a", Some(1), Some(4)),
                link(8, "veth-z", Some(1), Some(5)),
            ]);
            for order in [["a", "z"], ["z", "a"]] {
                let mut state = RuntimeState::default();
                test_support::add_network(&mut state, "net0", "172.18.0.0/16", "172.18.0.1");
                for id in order {
                    test_support::add_container(
                        &mut state,
                        id,
                        id,
                        &[("net0", "172.18.0.2", &[])],
                        ContainerPolicy::default(),
                    );
                    let mut container = state.containers().get(id).cloned().expect("container");
                    container.sandbox = Some(format!("/ns/{id}"));
                    state.apply_action(RuntimeStateAction::CreateContainer {
                        container: Box::new(container),
                    });
                }
                let found = ports_of(&state, &links, |file| {
                    Ok(Some(if file == Path::new("/ns/a") { 4 } else { 5 }))
                });
                assert_eq!(
                    found
                        .ports
                        .get(&test_support::ip("172.18.0.2"))
                        .map(|port| port.name.as_str()),
                    Some("veth-a")
                );
            }
        }

        #[test]
        fn finds_the_port_whose_peer_is_in_the_containers_namespace() {
            let links = bridge_with(&[
                link(7, "veth-other", Some(1), Some(4)),
                link(8, "veth-app", Some(1), Some(5)),
            ]);
            let found = ports_of(&state(), &links, |_| Ok(Some(5)));
            assert_eq!(
                found
                    .ports
                    .get(&test_support::ip("172.18.0.2"))
                    .map(|port| port.name.as_str()),
                Some("veth-app")
            );
            assert!(found.absent.is_empty());
            assert_eq!(found.problems, []);
        }

        #[test]
        fn a_stopping_container_has_no_port_and_is_no_problem() {
            let address = test_support::ip("172.18.0.2");
            // Its namespace is gone...
            let links = bridge_with(&[link(8, "veth-app", Some(1), Some(5))]);
            let found = ports_of(&state(), &links, |_| {
                Err(io::Error::from(io::ErrorKind::NotFound))
            });
            assert!(found.ports.is_empty());
            assert_eq!(found.absent, HashSet::from([address]));
            assert_eq!(found.problems, []);
            // ...or still there, its interface taken back to the host: its port's peer is
            // on the host, and no port's peer is in its namespace.
            let links = bridge_with(&[
                link(7, "veth-other", Some(1), Some(4)),
                link(8, "veth-app", Some(1), None),
            ]);
            let found = ports_of(&state(), &links, |_| Ok(Some(5)));
            assert!(found.ports.is_empty());
            assert_eq!(found.absent, HashSet::from([address]));
            assert_eq!(found.problems, []);
        }

        #[test]
        fn reports_what_keeps_a_port_from_being_found() {
            let id = ContainerId::from("a".to_string());
            let links = bridge_with(&[link(8, "veth-app", Some(1), Some(5))]);
            let found = ports_of(&state(), &links, |_| Ok(None));
            assert_eq!(found.problems, [(id.clone(), PortProblem::NoNamespaceId)]);
            // Not known to be absent: it may send, checked by address and MAC.
            assert!(found.absent.is_empty());
            let denied = |_: &Path| Err(io::Error::from(io::ErrorKind::PermissionDenied));
            let found = ports_of(&state(), &links, denied);
            assert!(matches!(
                found.problems.as_slice(),
                [(container, PortProblem::Namespace(_))] if *container == id
            ));
            assert!(found.absent.is_empty());
            // Docker didn't say where its namespace is.
            let mut state = state();
            let mut app = state.containers().get("a").cloned().expect("app");
            app.sandbox = None;
            state.apply_action(RuntimeStateAction::CreateContainer {
                container: Box::new(app),
            });
            let found = ports_of(&state, &links, |_| Ok(Some(5)));
            assert_eq!(found.problems, [(id, PortProblem::NoNamespace)]);
            assert!(found.ports.is_empty());
            assert!(found.absent.is_empty());
        }
    }

    #[test]
    fn parses_links() {
        let mut body = vec![0_u8; IFINFOMSG_LEN];
        body.splice(4..8, 7_u32.to_ne_bytes());
        body.extend(attribute(IFLA_IFNAME, b"veth1234\0"));
        body.extend(attribute(IFLA_MASTER, &3_u32.to_ne_bytes()));
        body.extend(attribute(IFLA_LINK_NETNSID, &2_i32.to_ne_bytes()));
        body.extend(attribute(IFLA_LINK, &12_u32.to_ne_bytes()));
        body.extend(attribute(IFLA_ADDRESS, &[2, 0x42, 0xac, 0x12, 0, 2]));
        assert_eq!(
            parse_link(&body),
            Some(Link {
                index: 7,
                name: "veth1234".to_string(),
                master: Some(3),
                peer_namespace: Some(2),
                peer_index: Some(12),
                mac: Some(MacAddress::new([2, 0x42, 0xac, 0x12, 0, 2])),
            })
        );
    }

    #[test]
    fn reports_interfaces_attached_to_a_bridge_with_their_peer_elsewhere() {
        const RTM_DELLINK: u16 = 17;
        let change = |message_type: u16, index: u32, master: Option<u32>, peer: Option<i32>| {
            let mut body = vec![0_u8; IFINFOMSG_LEN];
            body.splice(4..8, index.to_ne_bytes());
            body.extend(attribute(IFLA_IFNAME, b"veth0\0"));
            if let Some(master) = master {
                body.extend(attribute(IFLA_MASTER, &master.to_ne_bytes()));
            }
            if let Some(peer) = peer {
                body.extend(attribute(IFLA_LINK_NETNSID, &peer.to_ne_bytes()));
            }
            let mut message = Vec::new();
            let length = u32::try_from(NLMSG_HDRLEN + body.len()).expect("length");
            message.extend(length.to_ne_bytes());
            message.extend(message_type.to_ne_bytes());
            message.extend(0_u16.to_ne_bytes());
            message.extend([0; 8]);
            message.extend(body);
            message.resize(align4(message.len()), 0);
            message
        };
        let buffer: Vec<u8> = [
            // A container's port, on bridge 3, its peer in namespace 2.
            change(RTM_NEWLINK, 7, Some(3), Some(2)),
            // Not on a bridge yet.
            change(RTM_NEWLINK, 8, None, Some(2)),
            // On a bridge, its peer gone (the container is stopping) or on the host.
            change(RTM_NEWLINK, 9, Some(3), None),
            // Removed.
            change(RTM_DELLINK, 10, Some(3), Some(2)),
        ]
        .concat();
        assert_eq!(bridge_ports(&buffer), [7]);
    }

    #[test]
    fn parses_ipv4_addresses_of_one_interface() {
        let message = |family: u8, index: u32| {
            let mut body = vec![family, 0, 0, 0];
            body.extend(index.to_ne_bytes());
            body.extend(attribute(IFA_LOCAL, &[172, 18, 0, 2]));
            body
        };
        assert_eq!(
            parse_ipv4_address(&message(AF_INET, 5), 5),
            Some(Ipv4Addr::new(172, 18, 0, 2))
        );
        assert_eq!(parse_ipv4_address(&message(AF_INET, 6), 5), None);
        assert_eq!(parse_ipv4_address(&message(10, 5), 5), None);
    }

    #[test]
    fn parses_namespace_ids() {
        let mut body = vec![0_u8; RTGENMSG_LEN];
        body.extend(attribute(NETNSA_NSID, &(-1_i32).to_ne_bytes()));
        assert_eq!(parse_namespace_id(&body), Some(-1));
    }
}
