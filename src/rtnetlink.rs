//! Minimal rtnetlink client: which bridge port (the host side of a veth pair) belongs to
//! which container.
//!
//! Docker reports each container's network namespace as a file (`SandboxKey`). The kernel
//! tells which ID that namespace has here (`RTM_GETNSID`), and every host interface whose
//! peer lives in another namespace carries that namespace's ID (`IFLA_LINK_NETNSID`). A
//! container's port on a bridge is the interface attached to the bridge (`IFLA_MASTER`)
//! whose peer is in the container's namespace. Nothing runs inside the container's
//! namespace, so nothing the container controls is consulted.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::path::Path;

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tracing::debug;

use crate::fast_hash::FastHash;
use crate::model::{BridgePort, ContainerId, MacAddress, RuntimeState};

use crate::nfnetlink::{
    NLM_F_REQUEST, NLMSG_ERROR, ack_error, attributes, is_overrun, messages, push_attribute,
};

const NLMSG_DONE: u16 = 3;
const NLM_F_DUMP: u16 = 0x300;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWNSID: u16 = 88;
const RTM_DELNSID: u16 = 89;
const RTM_GETNSID: u16 = 90;

const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTGENMSG_LEN: usize = 4;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;

/// Look at what came in without taking it (`recv`).
const MSG_PEEK: i32 = 2;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_EXT_MASK: u16 = 29;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_NEW_NETNSID: u16 = 45;
const IFLA_TARGET_NETNSID: u16 = 46;
const IFLA_NEW_IFINDEX: u16 = 49;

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
    /// A veth (`IFLA_INFO_KIND`).
    pub veth: bool,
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

    /// Every interface of the host, into `links` (what was there before is replaced).
    /// Without IPv6 statistics: the kernel then has less to gather and send.
    pub fn links(&mut self, links: &mut BTreeMap<u32, Link>) -> io::Result<()> {
        links.clear();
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
                if message_type == RTM_NEWLINK
                    && let Some(link) = parse_link(body)
                {
                    links.insert(link.index, link);
                }
                false
            },
        )?;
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
/// rtnetlink's multicast group of namespace IDs given and taken back.
const RTNLGRP_NSID: u32 = 28;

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

/// How many times the interfaces are listed in a row while they keep changing, before the
/// table is taken as it is, to be listed again at the next refresh.
const SYNC_ATTEMPTS: usize = 3;

/// The host's interfaces, kept as the kernel has them from its reports of their changes
/// (`RTNLGRP_LINK`), read without waiting, rather than listed on every update. They are
/// listed again (a dump) at first, when reports were lost (`ENOBUFS`), and when asked to.
///
/// Also listed again when a report doesn't tell the table enough: about another interface
/// it changed, as a namespace ID a port's peer was in being taken back (`RTNLGRP_NSID`),
/// or when two ports of a bridge end up with their peers in one namespace, which Docker
/// never makes. Nothing is reported about a port whose peer's namespace goes away (the
/// kernel takes the ID back before it removes the peer), so its ID could otherwise be
/// given to a new container's namespace while the table still has it on the old port.
pub struct LinkTable<R = Socket> {
    changes: R,
    buffer: Vec<u8>,
    links: BTreeMap<u32, Link>,
    /// Bridges and namespaces of the ports' peers, kept to look for two the same.
    peers: HashSet<(u32, i32)>,
    /// The table is what the kernel has, but for the reports not read yet.
    synced: bool,
}

/// Where reports of interface changes are read from: the kernel (a socket in
/// `RTNLGRP_LINK`, read without waiting), or a test.
pub trait Reports {
    /// Read what came in into `buffer`; with `peek`, leave it to be read again. Fails with
    /// `WouldBlock` when nothing did, and `ENOBUFS` when reports were lost.
    fn read(&mut self, buffer: &mut Vec<u8>, peek: bool) -> io::Result<()>;
}

impl Reports for Socket {
    fn read(&mut self, buffer: &mut Vec<u8>, peek: bool) -> io::Result<()> {
        self.recv(buffer, if peek { MSG_PEEK } else { 0 })
            .map(|_| ())
    }
}

impl LinkTable {
    pub fn open() -> io::Result<Self> {
        let mut changes = Socket::new(NETLINK_ROUTE)?;
        changes.bind_auto()?;
        changes.add_membership(RTNLGRP_LINK)?;
        changes.add_membership(RTNLGRP_NSID)?;
        changes.set_non_blocking(true)?;
        Ok(Self::new(changes))
    }
}

impl<R: Reports> LinkTable<R> {
    fn new(changes: R) -> Self {
        Self {
            changes,
            buffer: Vec::with_capacity(1 << 16),
            links: BTreeMap::new(),
            peers: HashSet::new(),
            synced: false,
        }
    }

    /// The interfaces, by index, as of the last refresh.
    #[must_use]
    pub fn links(&self) -> &BTreeMap<u32, Link> {
        &self.links
    }

    /// List every interface again at the next refresh.
    pub fn resync(&mut self) {
        self.synced = false;
    }

    /// Take in the reports of changes since the last refresh, or list the interfaces with
    /// `list` when the table isn't in sync.
    pub fn refresh(
        &mut self,
        mut list: impl FnMut(&mut BTreeMap<u32, Link>) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.synced {
            match self.read_changes(true) {
                Ok(changed) if self.synced => {
                    if !changed || !self.ports_share_a_peer() {
                        return Ok(());
                    }
                    debug!(
                        "two ports of a bridge have their peer in one namespace; listing the interfaces"
                    );
                    self.synced = false;
                }
                Ok(_) => {
                    debug!("a report tells too little about an interface it changed; listing them");
                }
                Err(error) if is_overrun(&error) => {
                    debug!(
                        "interfaces changed faster than their reports were read; listing them again"
                    );
                    self.synced = false;
                }
                Err(error) => return Err(error),
            }
        }
        // A report of a change made while the listing runs may tell less than the listing
        // found: the listing is only taken when no change came in while it ran.
        for _ in 0..SYNC_ATTEMPTS {
            self.read_changes(false)?;
            list(&mut self.links)?;
            if !self.changes_pending()? {
                self.synced = true;
                return Ok(());
            }
        }
        // Changes keep coming: take in their reports, on top of the last listing, and list
        // again next time. Reports lost meanwhile change nothing about that.
        match self.read_changes(true) {
            Err(error) if is_overrun(&error) => Ok(()),
            result => result.map(|_| ()),
        }
    }

    /// Whether two ports of one bridge have their peers in the same namespace.
    fn ports_share_a_peer(&mut self) -> bool {
        self.peers.clear();
        self.links.values().any(|link| {
            link.master
                .zip(link.peer_namespace)
                .is_some_and(|peer| !self.peers.insert(peer))
        })
    }

    /// Read the reports that came in, and take them in if `apply`. Lost reports are an
    /// error (`ENOBUFS`) when they are to be taken in. Returns whether any came in.
    fn read_changes(&mut self, apply: bool) -> io::Result<bool> {
        let mut changed = false;
        loop {
            self.buffer.clear();
            match self.changes.read(&mut self.buffer, false) {
                Ok(()) => {
                    changed = true;
                    if apply {
                        for message in messages(&self.buffer) {
                            if apply_change(&mut self.links, message.message_type, message.body) {
                                self.synced = false;
                            }
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(changed),
                Err(error) if !apply && is_overrun(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Whether reports came in (or were lost), without reading them.
    fn changes_pending(&mut self) -> io::Result<bool> {
        self.buffer.clear();
        match self.changes.read(&mut self.buffer, true) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) if is_overrun(&error) => Ok(true),
            Err(error) => Err(error),
        }
    }
}

/// Take a report of an interface change into `links`. Returns whether the report tells too
/// little about another interface it changed, and the interfaces must be listed again.
fn apply_change(links: &mut BTreeMap<u32, Link>, message_type: u16, body: &[u8]) -> bool {
    // A namespace ID taken back, as its namespace goes: a port whose peer was there may be
    // gone, or its peer moved, without a report about it.
    if message_type == RTM_DELNSID {
        return parse_namespace_id(body)
            .is_some_and(|id| links.values().any(|link| link.peer_namespace == Some(id)));
    }
    // Only reports of the interfaces themselves: bridge ports are also reported in the
    // bridge family, which tells nothing about their peer, and reports a port "deleted"
    // when it only leaves its bridge.
    if body.first() != Some(&AF_UNSPEC) {
        return false;
    }
    let Some(index) = body.get(4..8).and_then(ne_u32) else {
        return false;
    };
    match message_type {
        RTM_NEWLINK => {
            let link = links.entry(index).or_default();
            if !parse_link_into(body, link) {
                links.remove(&index);
                return false;
            }
            // Its peer is here, as an interface comes back to this namespace (as Docker takes
            // a stopping container's interface back): the veth that was its peer has its peer
            // here again, which the kernel reports nothing about either. Only a veth's report
            // tells that: another interface on top of a port (a VLAN) names the port too.
            let (veth, peer_namespace, peer) = (link.veth, link.peer_namespace, link.peer_index);
            if let (None, Some(peer)) = (peer_namespace, peer)
                && peer != index
                && let Some(other) = links.get_mut(&peer)
                && other.peer_namespace.is_some()
            {
                if !veth {
                    return true;
                }
                other.peer_namespace = None;
                other.peer_index = Some(index);
            }
            false
        }
        RTM_DELLINK => {
            // It moved to another namespace. A veth whose peer it was (as Docker moves a
            // container's end into the container's namespace) now has its peer there, but
            // the kernel reports nothing about that veth until it changes otherwise.
            let mut moved = (None, None);
            let mut veth = false;
            for (kind, value) in attributes(body.get(IFINFOMSG_LEN..).unwrap_or_default()) {
                match kind {
                    IFLA_NEW_NETNSID => moved.0 = ne_u32(value).map(u32::cast_signed),
                    IFLA_NEW_IFINDEX => moved.1 = ne_u32(value),
                    IFLA_LINKINFO => {
                        veth = attributes(value).any(|(kind, value)| {
                            kind == IFLA_INFO_KIND && value.starts_with(b"veth\0")
                        });
                    }
                    _ => {}
                }
            }
            let mut unknown = false;
            if let (Some(namespace), new_index) = moved {
                for link in links.values_mut() {
                    if link.index != index
                        && link.peer_namespace.is_none()
                        && link.peer_index == Some(index)
                    {
                        if veth {
                            link.peer_namespace = Some(namespace);
                            link.peer_index = Some(new_index.unwrap_or(index));
                        } else {
                            unknown = true;
                        }
                    }
                }
            }
            links.remove(&index);
            unknown
        }
        _ => false,
    }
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
/// on every update, from the host's interfaces as [`LinkTable`] keeps them.
///
/// The ID of a container's namespace is asked for (a request per container) only when it
/// can't be known to be the one found before. Nothing about a namespace file alone tells
/// that: the kernel hands a new namespace the inode number of one that is gone, and its
/// IDs too, so a container restarted a moment after it stopped can have a namespace file
/// with the same device and inode as before, and its new namespace another ID while the
/// old one's is another namespace's. Holding the namespace open would keep stopped
/// containers' namespaces alive.
///
/// So the ID is taken as known while the container has the same namespace file (path)
/// and the port found by the ID is still there, attached to the same bridge, its peer in
/// the namespace with that ID. Docker gives a container a namespace file of its own on
/// every start (or Portcullis found it as its process's, `/proc/<pid>/ns/net`), and a
/// port goes away with the namespace its peer is in. Should the rules still miss a
/// container's port, its packets are held, and the container found behind the port
/// makes every ID asked for again, and the interfaces listed again
/// ([`Self::forget_namespaces`]).
pub struct PortFinder {
    socket: RouteSocket,
    table: LinkTable,
    /// The namespace of each container found with a port by the last update.
    namespaces: HashMap<ContainerId, KnownNamespace, FastHash>,
}

/// A container's namespace, as found by an update, to tell at the next that it is still the
/// same one (see [`PortFinder`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownNamespace {
    /// The namespace file.
    sandbox: String,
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
            table: LinkTable::open()?,
            namespaces: HashMap::default(),
        })
    }

    /// Bring the host's interfaces up to date, see [`LinkTable::refresh`].
    pub fn refresh(&mut self) -> io::Result<()> {
        let socket = &mut self.socket;
        self.table.refresh(|links| socket.links(links))
    }

    /// The interface with `index`, as of the last refresh.
    #[must_use]
    pub fn link(&self, index: u32) -> Option<&Link> {
        self.table.links().get(&index)
    }

    /// The bridge ports of the containers of `state`.
    pub fn find(&mut self, state: &RuntimeState) -> io::Result<Ports> {
        self.refresh()?;
        let socket = &mut self.socket;
        Ok(match_ports(
            state,
            self.table.links().values(),
            &mut self.namespaces,
            |path| socket.namespace_id(path),
        ))
    }

    /// Ask for every container's namespace ID at the next update, as if none was known,
    /// and list the interfaces again.
    pub fn forget_namespaces(&mut self) {
        self.namespaces.clear();
        self.table.resync();
    }
}

/// The host's interfaces by name, and ports by bridge and the namespace of their peer: the
/// first of each, as a search through the list would find.
struct LinkIndex<'a> {
    by_name: HashMap<&'a str, u32, FastHash>,
    by_peer: HashMap<(u32, i32), &'a Link, FastHash>,
}

impl<'a> LinkIndex<'a> {
    fn new(links: impl IntoIterator<Item = &'a Link>) -> Self {
        let links = links.into_iter();
        let room = links.size_hint().0;
        let mut index = Self {
            by_name: HashMap::with_capacity_and_hasher(room, FastHash::default()),
            by_peer: HashMap::with_capacity_and_hasher(room, FastHash::default()),
        };
        for link in links {
            index
                .by_name
                .entry(link.name.as_str())
                .or_insert(link.index);
            if let (Some(master), Some(peer)) = (link.master, link.peer_namespace) {
                index.by_peer.entry((master, peer)).or_insert(link);
            }
        }
        index
    }
}

/// The ports of `state`'s containers among the host's `links` (in the order of their
/// indexes). `namespace_id` tells the ID of the namespace whose file is at a path, asked
/// for unless `known` has it (see [`PortFinder`]). `known` is updated.
///
/// A container that is stopping has no port: Docker takes its interfaces back to the host
/// and removes them, and its namespace, before it reports the container gone. The kernel
/// names the peer's namespace of every veth whose peer is in another one (giving the
/// namespace an ID if it has none), so a container that has a port is always found by it.
/// Only a container whose namespace can't be identified is a problem.
pub(crate) fn match_ports<'a>(
    state: &RuntimeState,
    links: impl IntoIterator<Item = &'a Link>,
    known: &mut HashMap<ContainerId, KnownNamespace, FastHash>,
    mut namespace_id: impl FnMut(&Path) -> io::Result<Option<i32>>,
) -> Ports {
    let LinkIndex { by_name, by_peer } = LinkIndex::new(links);
    let mut found = Ports {
        ports: HashMap::with_capacity(state.containers().len()),
        ..Ports::default()
    };
    // How many of `known` are of `state`'s containers: the others are of containers gone.
    let mut current = 0;
    for container in state.containers().values() {
        if container.attachments.is_empty() {
            continue;
        }
        let Some(sandbox) = &container.sandbox else {
            known.remove(&container.id);
            found
                .problems
                .push((container.id.clone(), PortProblem::NoNamespace));
            continue;
        };
        let same = known.get(&container.id).filter(|namespace| {
            let (bridge, port) = namespace.port;
            namespace.sandbox == *sandbox
                && by_peer
                    .get(&(bridge, namespace.id))
                    .is_some_and(|link| link.index == port)
        });
        let namespace = if let Some(namespace) = same {
            current += 1;
            namespace.id
        } else {
            known.remove(&container.id);
            match namespace_id(Path::new(sandbox)) {
                Ok(Some(namespace)) => namespace,
                Ok(None) => {
                    found
                        .problems
                        .push((container.id.clone(), PortProblem::NoNamespaceId));
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    debug!(container = %container.name, "the container's network namespace is gone; it is stopping");
                    found.stopping.insert(container.id.clone());
                    found.absent.extend(
                        container
                            .attachments
                            .iter()
                            .map(|attachment| attachment.ip_address),
                    );
                    continue;
                }
                Err(error) => {
                    found.problems.push((
                        container.id.clone(),
                        PortProblem::Namespace(error.to_string()),
                    ));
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
                if !known.contains_key(&container.id) {
                    current += 1;
                    known.insert(
                        container.id.clone(),
                        KnownNamespace {
                            sandbox: sandbox.clone(),
                            id: namespace,
                            port: (bridge, port.index),
                        },
                    );
                }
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
    if known.len() > current {
        known.retain(|id, _| state.containers().contains_key(id));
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
    link.veth = false;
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
            IFLA_LINKINFO => {
                link.veth = attributes(value)
                    .any(|(kind, value)| kind == IFLA_INFO_KIND && value.starts_with(b"veth\0"));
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
                veth: true,
            }
        }

        fn bridge_with(ports: &[Link]) -> Vec<Link> {
            let mut links = vec![link(1, "br-net0", None, None)];
            links.extend_from_slice(ports);
            links
        }

        /// The ports, nothing known about namespaces before.
        fn ports_of(
            state: &RuntimeState,
            links: &[Link],
            namespace_id: impl FnMut(&Path) -> io::Result<Option<i32>>,
        ) -> Ports {
            match_ports(state, links, &mut HashMap::default(), namespace_id)
        }

        #[test]
        fn finds_the_port_of_a_restarted_container_by_its_new_namespace_id() {
            // The container is restarted: its new namespace has another ID, while the old
            // namespace's ID is another container's now. Its old port is gone. (Docker
            // gives it another namespace file, but the same one must work too.)
            let address = test_support::ip("172.18.0.2");
            let mut known = HashMap::default();
            let before = bridge_with(&[link(7, "veth-old", Some(1), Some(4))]);
            let found = match_ports(&state(), &before, &mut known, |_| Ok(Some(4)));
            assert_eq!(
                found.ports.get(&address).map(|port| port.name.as_str()),
                Some("veth-old")
            );
            let after = bridge_with(&[
                link(8, "veth-other", Some(1), Some(4)),
                link(9, "veth-new", Some(1), Some(5)),
            ]);
            let found = match_ports(&state(), &after, &mut known, |_| Ok(Some(5)));
            assert_eq!(
                found.ports.get(&address).map(|port| port.name.as_str()),
                Some("veth-new")
            );
            assert!(found.absent.is_empty());
        }

        #[test]
        fn asks_for_a_namespace_id_only_when_the_namespace_may_be_another() {
            let address = test_support::ip("172.18.0.2");
            let with_sandbox = |sandbox: &str| {
                let mut state = state();
                let mut app = state.containers().get("a").cloned().expect("app");
                app.sandbox = Some(sandbox.to_string());
                state.apply_action(RuntimeStateAction::CreateContainer {
                    container: Box::new(app),
                });
                state
            };
            let mut known = HashMap::default();
            let mut asked = 0;
            let mut find = |state: &RuntimeState, links: &[Link], id: i32| {
                let found = match_ports(state, links, &mut known, |_| {
                    asked += 1;
                    Ok(Some(id))
                });
                found.ports.get(&address).map(|port| port.name.clone())
            };
            let links = bridge_with(&[link(7, "veth-app", Some(1), Some(4))]);
            assert_eq!(find(&state(), &links, 4).as_deref(), Some("veth-app"));
            // The same file, and the port found by its ID is still there: nothing to ask.
            assert_eq!(find(&state(), &links, 4).as_deref(), Some("veth-app"));
            assert_eq!(find(&state(), &links, 4).as_deref(), Some("veth-app"));
            // Another file (Docker started it again, or reported the file of the
            // namespace found from its process).
            let moved = with_sandbox("/ns/app-2");
            assert_eq!(find(&moved, &links, 4).as_deref(), Some("veth-app"));
            assert_eq!(find(&moved, &links, 4).as_deref(), Some("veth-app"));
            // The same file, but the port is another: asked again.
            let restarted = bridge_with(&[link(8, "veth-new", Some(1), Some(4))]);
            assert_eq!(find(&moved, &restarted, 4).as_deref(), Some("veth-new"));
            assert_eq!(find(&moved, &restarted, 4).as_deref(), Some("veth-new"));
            // The port's peer is now in another namespace than the one with the ID.
            let elsewhere = bridge_with(&[link(8, "veth-new", Some(1), Some(6))]);
            assert_eq!(find(&moved, &elsewhere, 6).as_deref(), Some("veth-new"));
            // No port: nothing to tell the namespace by, asked every time.
            let none = bridge_with(&[]);
            assert_eq!(find(&moved, &none, 6), None);
            assert_eq!(find(&moved, &none, 6), None);
            assert_eq!(find(&moved, &elsewhere, 6).as_deref(), Some("veth-new"));
            // A removed container is forgotten.
            assert_eq!(find(&RuntimeState::default(), &elsewhere, 6), None);
            drop(find);
            assert_eq!(asked, 7);
            assert!(known.is_empty());
        }

        #[test]
        fn asks_for_the_namespace_id_again_when_the_kernel_reports_a_new_port() {
            /// A report of veth `index` on bridge 1 with its peer in namespace 4.
            fn port(index: u32) -> Vec<u8> {
                use crate::nfnetlink::attribute;
                let mut body = vec![0_u8; IFINFOMSG_LEN];
                body.splice(4..8, index.to_ne_bytes());
                body.extend(attribute(IFLA_IFNAME, format!("veth{index}\0").as_bytes()));
                body.extend(attribute(IFLA_MASTER, &1_u32.to_ne_bytes()));
                body.extend(attribute(IFLA_LINK_NETNSID, &4_i32.to_ne_bytes()));
                body.extend(attribute(IFLA_LINK, &2_u32.to_ne_bytes()));
                body.extend(attribute(
                    IFLA_LINKINFO,
                    &attribute(IFLA_INFO_KIND, b"veth\0"),
                ));
                body
            }
            let address = test_support::ip("172.18.0.2");
            let mut links: BTreeMap<u32, Link> = bridge_with(&[])
                .into_iter()
                .map(|link| (link.index, link))
                .collect();
            let mut known = HashMap::default();
            let asked = std::cell::Cell::new(0);
            let mut find = |links: &BTreeMap<u32, Link>| {
                let found = match_ports(&state(), links.values(), &mut known, |_| {
                    asked.set(asked.get() + 1);
                    Ok(Some(4))
                });
                found.ports.get(&address).map(|port| port.name.clone())
            };
            apply_change(&mut links, RTM_NEWLINK, &port(7));
            assert_eq!(find(&links).as_deref(), Some("veth7"));
            assert_eq!(find(&links).as_deref(), Some("veth7"));
            assert_eq!(asked.get(), 1);
            // The container restarts in a namespace that gets the same ID, with the same
            // namespace file: its port goes, a new one comes.
            let mut gone = vec![0_u8; IFINFOMSG_LEN];
            gone.splice(4..8, 7_u32.to_ne_bytes());
            apply_change(&mut links, RTM_DELLINK, &gone);
            apply_change(&mut links, RTM_NEWLINK, &port(9));
            assert_eq!(find(&links).as_deref(), Some("veth9"));
            assert_eq!(asked.get(), 2);
        }

        /// The namespace of a removed container is forgotten, also when as many containers
        /// are known as before: another came in its place.
        #[test]
        fn forgets_the_namespaces_of_removed_containers() {
            let mut known = HashMap::default();
            let links = bridge_with(&[
                link(7, "veth-app", Some(1), Some(4)),
                link(8, "veth-new", Some(1), Some(5)),
            ]);
            let namespace_id =
                |path: &Path| Ok(Some(if path == Path::new("/ns/app") { 4 } else { 5 }));
            match_ports(&state(), &links, &mut known, namespace_id);
            let mut replaced = state();
            replaced.apply_action(RuntimeStateAction::RemoveContainer {
                container_id: "a".to_string().into(),
            });
            test_support::add_container(
                &mut replaced,
                "b",
                "new",
                &[("net0", "172.18.0.3", &[])],
                ContainerPolicy::default(),
            );
            let mut new = replaced.containers().get("b").cloned().expect("new");
            new.sandbox = Some("/ns/new".to_string());
            replaced.apply_action(RuntimeStateAction::CreateContainer {
                container: Box::new(new),
            });
            match_ports(&replaced, &links, &mut known, namespace_id);
            assert_eq!(
                known.keys().map(ContainerId::as_str).collect::<Vec<_>>(),
                ["b"]
            );
        }

        #[test]
        fn a_container_whose_port_is_gone_with_its_namespace_is_stopping() {
            let address = test_support::ip("172.18.0.2");
            let mut known = HashMap::default();
            let links = bridge_with(&[link(7, "veth-app", Some(1), Some(4))]);
            match_ports(&state(), &links, &mut known, |_| Ok(Some(4)));
            assert_eq!(known.len(), 1);
            let found = match_ports(&state(), &bridge_with(&[]), &mut known, |_| {
                Err(io::Error::from(io::ErrorKind::NotFound))
            });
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
        body.extend(attribute(
            IFLA_LINKINFO,
            &attribute(IFLA_INFO_KIND, b"veth\0"),
        ));
        assert_eq!(
            parse_link(&body),
            Some(Link {
                index: 7,
                name: "veth1234".to_string(),
                master: Some(3),
                peer_namespace: Some(2),
                peer_index: Some(12),
                mac: Some(MacAddress::new([2, 0x42, 0xac, 0x12, 0, 2])),
                veth: true,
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
    fn keeps_interfaces_as_their_changes_report_them() {
        /// A report of interface `index` in `family`, with `attributes`.
        fn report(family: u8, index: u32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
            let mut body = vec![0_u8; IFINFOMSG_LEN];
            body[0] = family;
            body.splice(4..8, index.to_ne_bytes());
            for (kind, value) in attributes {
                body.extend(attribute(*kind, value));
            }
            body
        }
        const AF_BRIDGE: u8 = 7;
        let mut links = BTreeMap::new();
        // Docker makes a veth pair on the host, attaches one end to the bridge...
        let port = |master: Option<u32>, peer: Option<(i32, u32)>| {
            let mut attributes: Vec<(u16, Vec<u8>)> = vec![(IFLA_IFNAME, b"veth0\0".to_vec())];
            if let Some(master) = master {
                attributes.push((IFLA_MASTER, master.to_ne_bytes().to_vec()));
            }
            match peer {
                Some((namespace, index)) => {
                    attributes.push((IFLA_LINK_NETNSID, namespace.to_ne_bytes().to_vec()));
                    attributes.push((IFLA_LINK, index.to_ne_bytes().to_vec()));
                }
                None => attributes.push((IFLA_LINK, 11_u32.to_ne_bytes().to_vec())),
            }
            let attributes: Vec<(u16, &[u8])> = attributes
                .iter()
                .map(|(kind, value)| (*kind, value.as_slice()))
                .collect();
            report(AF_UNSPEC, 10, &attributes)
        };
        apply_change(
            &mut links,
            RTM_NEWLINK,
            &report(AF_UNSPEC, 11, &[(IFLA_IFNAME, b"eth0\0")]),
        );
        apply_change(&mut links, RTM_NEWLINK, &port(None, None));
        apply_change(&mut links, RTM_NEWLINK, &port(Some(3), None));
        // ...the bridge reports it in its own family, which changes nothing...
        apply_change(
            &mut links,
            RTM_NEWLINK,
            &report(AF_BRIDGE, 10, &[(IFLA_MASTER, &3_u32.to_ne_bytes())]),
        );
        let veth = links.get(&10).expect("veth");
        assert_eq!(
            (veth.master, veth.peer_namespace, veth.peer_index),
            (Some(3), None, Some(11))
        );
        // ...and moves the other end into the container's namespace (ID 2, index 4 there):
        // only that end is reported, as gone from here.
        let veth_kind = attribute(IFLA_INFO_KIND, b"veth\0");
        assert!(!apply_change(
            &mut links,
            RTM_DELLINK,
            &report(
                AF_UNSPEC,
                11,
                &[
                    (IFLA_IFNAME, b"eth0\0"),
                    (IFLA_LINKINFO, &veth_kind),
                    (IFLA_NEW_NETNSID, &2_i32.to_ne_bytes()),
                    (IFLA_NEW_IFINDEX, &4_u32.to_ne_bytes()),
                ],
            ),
        ));
        assert_eq!(links.keys().copied().collect::<Vec<_>>(), [10]);
        let veth = links.get(&10).expect("veth");
        assert_eq!(
            (veth.master, veth.peer_namespace, veth.peer_index),
            (Some(3), Some(2), Some(4))
        );
        // The port comes up, reported with its peer.
        apply_change(&mut links, RTM_NEWLINK, &port(Some(3), Some((2, 4))));
        assert_eq!(
            links.get(&10).map(|link| link.peer_namespace),
            Some(Some(2))
        );
        // The peer comes back (as Docker takes a stopping container's interface back), as
        // index 12 here: only it is reported, naming the veth as its peer.
        assert!(!apply_change(
            &mut links,
            RTM_NEWLINK,
            &report(
                AF_UNSPEC,
                12,
                &[
                    (IFLA_IFNAME, b"eth0\0"),
                    (IFLA_LINKINFO, &veth_kind),
                    (IFLA_LINK, &10_u32.to_ne_bytes()),
                ],
            ),
        ));
        let veth = links.get(&10).expect("veth");
        assert_eq!((veth.peer_namespace, veth.peer_index), (None, Some(12)));
        apply_change(&mut links, RTM_DELLINK, &report(AF_UNSPEC, 12, &[]));
        apply_change(&mut links, RTM_NEWLINK, &port(Some(3), Some((2, 4))));
        // Leaving the bridge is reported in the bridge family as a deletion: still there.
        apply_change(&mut links, RTM_DELLINK, &report(AF_BRIDGE, 10, &[]));
        assert!(links.contains_key(&10));
        // Gone.
        apply_change(&mut links, RTM_DELLINK, &port(Some(3), Some((2, 4))));
        assert!(links.is_empty());
    }

    #[test]
    fn takes_nothing_about_a_ports_peer_from_a_vlan_on_it() {
        let mut links = BTreeMap::from([(
            10,
            Link {
                index: 10,
                master: Some(3),
                peer_namespace: Some(2),
                peer_index: Some(4),
                veth: true,
                ..Link::default()
            },
        )]);
        // A VLAN on the port names it as its link, as the port's peer would coming back, but
        // tells nothing about the peer: the port is left as it is, and the interfaces are to
        // be listed again.
        let mut body = vec![0_u8; IFINFOMSG_LEN];
        body.splice(4..8, 20_u32.to_ne_bytes());
        body.extend(attribute(IFLA_LINK, &10_u32.to_ne_bytes()));
        body.extend(attribute(
            IFLA_LINKINFO,
            &attribute(IFLA_INFO_KIND, b"vlan\0"),
        ));
        assert!(apply_change(&mut links, RTM_NEWLINK, &body));
        assert_eq!(
            links
                .get(&10)
                .map(|link| (link.peer_namespace, link.peer_index)),
            Some((Some(2), Some(4)))
        );
        let mut gone = vec![0_u8; IFINFOMSG_LEN];
        gone.splice(4..8, 20_u32.to_ne_bytes());
        assert!(!apply_change(&mut links, RTM_DELLINK, &gone));
    }

    /// Reports a test hands out one by one; nothing (`WouldBlock`) once they're out. Shared,
    /// so a listing can make reports come in, as the kernel does while it runs.
    #[derive(Clone, Default)]
    struct Scripted(std::rc::Rc<std::cell::RefCell<std::collections::VecDeque<Option<Vec<u8>>>>>);

    impl Scripted {
        fn push(&self, report: Vec<u8>) {
            self.0.borrow_mut().push_back(Some(report));
        }

        /// The kernel dropped reports (`ENOBUFS`).
        fn lose(&self) {
            self.0.borrow_mut().push_back(None);
        }
    }

    impl Reports for Scripted {
        fn read(&mut self, buffer: &mut Vec<u8>, peek: bool) -> io::Result<()> {
            let mut queue = self.0.borrow_mut();
            let next = if peek {
                queue.front().cloned()
            } else {
                queue.pop_front()
            };
            match next {
                Some(Some(report)) => {
                    buffer.extend(report);
                    Ok(())
                }
                Some(None) => Err(io::Error::from_raw_os_error(105)),
                None => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            }
        }
    }

    /// A message reporting interface `index` (named after it), as the kernel sends it.
    fn up(index: u32) -> Vec<u8> {
        let mut body = vec![0_u8; IFINFOMSG_LEN];
        body.splice(4..8, index.to_ne_bytes());
        body.extend(attribute(IFLA_IFNAME, format!("if{index}\0").as_bytes()));
        let mut message = Vec::new();
        let length = u32::try_from(NLMSG_HDRLEN + body.len()).expect("length");
        message.extend(length.to_ne_bytes());
        message.extend(RTM_NEWLINK.to_ne_bytes());
        message.extend([0; 10]);
        message.extend(body);
        message.resize(align4(message.len()), 0);
        message
    }

    /// A listing of interfaces with `indexes`, counting how often it runs, and running
    /// `meanwhile` (with the count) as it does.
    fn listing<'a>(
        indexes: &'a [u32],
        count: &'a std::cell::Cell<usize>,
        mut meanwhile: impl FnMut(usize) + 'a,
    ) -> impl FnMut(&mut BTreeMap<u32, Link>) -> io::Result<()> + 'a {
        move |links| {
            count.set(count.get() + 1);
            meanwhile(count.get());
            links.clear();
            for &index in indexes {
                links.insert(
                    index,
                    Link {
                        index,
                        ..Link::default()
                    },
                );
            }
            Ok(())
        }
    }

    fn indexes<R: Reports>(table: &LinkTable<R>) -> Vec<u32> {
        table.links().keys().copied().collect()
    }

    #[test]
    fn lists_the_interfaces_only_when_their_reports_dont_tell_them() {
        let reports = Scripted::default();
        let mut table = LinkTable::new(reports.clone());
        let listed = std::cell::Cell::new(0);
        // At first: listed.
        table
            .refresh(listing(&[1], &listed, |_| {}))
            .expect("refresh");
        assert_eq!((indexes(&table), listed.get()), (vec![1], 1));
        // Then from the reports, without listing.
        reports.push(up(2));
        table
            .refresh(listing(&[], &listed, |_| {}))
            .expect("refresh");
        table
            .refresh(listing(&[], &listed, |_| {}))
            .expect("refresh");
        assert_eq!((indexes(&table), listed.get()), (vec![1, 2], 1));
        // Reports lost: listed again.
        reports.lose();
        table
            .refresh(listing(&[1, 2, 3], &listed, |_| {}))
            .expect("refresh");
        assert_eq!((indexes(&table), listed.get()), (vec![1, 2, 3], 2));
        // Asked to (the rules missed a port): listed again.
        table.resync();
        table
            .refresh(listing(&[1, 3], &listed, |_| {}))
            .expect("refresh");
        assert_eq!((indexes(&table), listed.get()), (vec![1, 3], 3));
        assert!(table.synced);
    }

    #[test]
    fn lists_again_at_once_when_a_report_tells_too_little_about_a_port() {
        let reports = Scripted::default();
        let mut table = LinkTable::new(reports.clone());
        let listed = std::cell::Cell::new(0);
        let port = |links: &mut BTreeMap<u32, Link>| {
            listed.set(listed.get() + 1);
            links.clear();
            links.insert(
                10,
                Link {
                    index: 10,
                    master: Some(3),
                    peer_namespace: Some(2),
                    peer_index: Some(4),
                    veth: true,
                    ..Link::default()
                },
            );
            Ok(())
        };
        table.refresh(port).expect("refresh");
        assert_eq!(listed.get(), 1);
        // A VLAN made on the port: listed again in the same refresh.
        let mut body = vec![0_u8; IFINFOMSG_LEN];
        body.splice(4..8, 20_u32.to_ne_bytes());
        body.extend(attribute(IFLA_LINK, &10_u32.to_ne_bytes()));
        body.extend(attribute(
            IFLA_LINKINFO,
            &attribute(IFLA_INFO_KIND, b"vlan\0"),
        ));
        let mut message = Vec::new();
        let length = u32::try_from(NLMSG_HDRLEN + body.len()).expect("length");
        message.extend(length.to_ne_bytes());
        message.extend(RTM_NEWLINK.to_ne_bytes());
        message.extend([0; 10]);
        message.extend(body);
        reports.push(message);
        table.refresh(port).expect("refresh");
        assert_eq!(listed.get(), 2);
        assert!(table.synced);
        assert_eq!(
            table.links().get(&10).map(|link| link.peer_namespace),
            Some(Some(2))
        );
    }

    /// A report of `kind` with `body`, as the kernel sends it.
    fn report(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        let length = u32::try_from(NLMSG_HDRLEN + body.len()).expect("length");
        message.extend(length.to_ne_bytes());
        message.extend(kind.to_ne_bytes());
        message.extend([0; 10]);
        message.extend(body);
        message
    }

    /// A listing of port 10 on bridge 3, its peer in namespace 2.
    fn one_port(
        listed: &std::cell::Cell<usize>,
    ) -> impl FnMut(&mut BTreeMap<u32, Link>) -> io::Result<()> {
        move |links| {
            listed.set(listed.get() + 1);
            links.clear();
            links.insert(
                10,
                Link {
                    index: 10,
                    master: Some(3),
                    peer_namespace: Some(2),
                    peer_index: Some(4),
                    veth: true,
                    ..Link::default()
                },
            );
            Ok(())
        }
    }

    #[test]
    fn lists_again_when_a_namespace_id_of_a_ports_peer_is_taken_back() {
        let reports = Scripted::default();
        let mut table = LinkTable::new(reports.clone());
        let listed = std::cell::Cell::new(0);
        table.refresh(one_port(&listed)).expect("refresh");
        let taken_back = |id: i32| {
            let mut body = vec![0_u8; RTGENMSG_LEN];
            body.extend(attribute(NETNSA_NSID, &id.to_ne_bytes()));
            report(RTM_DELNSID, &body)
        };
        // Of a namespace no port's peer is in: nothing to list.
        reports.push(taken_back(5));
        table.refresh(one_port(&listed)).expect("refresh");
        assert_eq!(listed.get(), 1);
        // Of the port's peer's.
        reports.push(taken_back(2));
        table.refresh(one_port(&listed)).expect("refresh");
        assert_eq!(listed.get(), 2);
        assert!(table.synced);
    }

    #[test]
    fn lists_again_when_two_ports_of_a_bridge_have_their_peer_in_one_namespace() {
        let reports = Scripted::default();
        let mut table = LinkTable::new(reports.clone());
        let listed = std::cell::Cell::new(0);
        table.refresh(one_port(&listed)).expect("refresh");
        let port = |index: u32, master: u32| {
            let mut body = vec![0_u8; IFINFOMSG_LEN];
            body.splice(4..8, index.to_ne_bytes());
            body.extend(attribute(IFLA_IFNAME, format!("if{index}\0").as_bytes()));
            body.extend(attribute(IFLA_MASTER, &master.to_ne_bytes()));
            body.extend(attribute(IFLA_LINK_NETNSID, &2_i32.to_ne_bytes()));
            report(RTM_NEWLINK, &body)
        };
        // On another bridge: a container on two networks.
        reports.push(port(11, 4));
        table.refresh(one_port(&listed)).expect("refresh");
        assert_eq!(listed.get(), 1);
        assert_eq!(indexes(&table), [10, 11]);
        // On the same bridge: the table is out of step with the kernel.
        reports.push(port(12, 3));
        table.refresh(one_port(&listed)).expect("refresh");
        assert_eq!(listed.get(), 2);
        assert_eq!(indexes(&table), [10]);
    }

    #[test]
    fn lists_again_while_changes_come_in_during_the_listing() {
        let reports = Scripted::default();
        let mut table = LinkTable::new(reports.clone());
        let listed = std::cell::Cell::new(0);
        // The first listing sees a change come in: it may tell less than the change, so
        // the interfaces are listed again, and the second listing is taken.
        let during = reports.clone();
        table
            .refresh(listing(&[1, 5], &listed, move |count| {
                if count == 1 {
                    during.push(up(5));
                }
            }))
            .expect("refresh");
        assert_eq!((indexes(&table), listed.get()), (vec![1, 5], 2));
        assert!(table.synced);
    }

    #[test]
    fn takes_the_last_listing_when_changes_keep_coming() {
        let reports = Scripted::default();
        let mut table = LinkTable::new(reports.clone());
        let listed = std::cell::Cell::new(0);
        // Every listing sees a change come in; after the last one, reports are lost too.
        let during = reports.clone();
        table
            .refresh(listing(&[1], &listed, move |count| {
                during.push(up(10 + u32::try_from(count).expect("count")));
                if count == SYNC_ATTEMPTS {
                    during.lose();
                }
            }))
            .expect("lost reports after the last listing aren't an error");
        assert_eq!(listed.get(), SYNC_ATTEMPTS);
        // The last listing, with the reports that came in after it on top...
        assert!(indexes(&table).contains(&1));
        assert!(indexes(&table).contains(&(10 + u32::try_from(SYNC_ATTEMPTS).expect("n"))));
        // ...and listed again next time.
        assert!(!table.synced);
        table
            .refresh(listing(&[1], &listed, |_| {}))
            .expect("refresh");
        assert_eq!(
            (indexes(&table), listed.get()),
            (vec![1], SYNC_ATTEMPTS + 1)
        );
        assert!(table.synced);
    }

    /// Named network namespaces of a test, removed when it ends.
    struct Namespaces(Vec<String>);

    /// The name of a test's namespace `which`.
    fn namespace(which: &str) -> String {
        format!("pc-links-{}-{which}", std::process::id())
    }

    impl Drop for Namespaces {
        fn drop(&mut self) {
            for name in &self.0 {
                let _ = std::process::Command::new("ip")
                    .args(["netns", "del", name])
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }

    /// Run `ip` with `args`, in the namespace of this thread.
    fn ip(args: &str) {
        let status = std::process::Command::new("ip")
            .args(args.split_whitespace())
            .status()
            .expect("ip");
        assert!(status.success(), "ip {args}");
    }

    /// The table kept from the kernel's reports is what a listing of the interfaces says,
    /// after each of the changes Docker makes to a container's port, and others: a VLAN on
    /// a port, a peer moved on or back, a pair made the other way round, reports lost.
    #[test]
    #[ignore = "needs root and iproute2: run in the e2e VM (e2e/kernel.sh)"]
    fn kernel_keeps_interfaces_as_a_listing_has_them() {
        std::thread::spawn(|| {
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)
                .expect("a network namespace (root only)");
            let mut names = Namespaces(Vec::new());
            let (here, a, b) = (namespace("here"), namespace("a"), namespace("b"));
            names.0.extend([here.clone(), a.clone(), b.clone()]);
            // This thread's namespace, by name, to move interfaces back to.
            let thread = std::fs::read_link("/proc/thread-self").expect("thread");
            let tid = thread
                .to_str()
                .and_then(|path| path.rsplit('/').next())
                .expect("tid")
                .to_string();
            ip(&format!("netns attach {here} {tid}"));
            ip(&format!("netns add {a}"));
            ip(&format!("netns add {b}"));

            let mut table = LinkTable::open().expect("table");
            let mut socket = RouteSocket::open().expect("socket");
            let mut check = |step: &str| {
                table.refresh(|links| socket.links(links)).expect("refresh");
                assert!(table.synced, "{step}: not in sync");
                let mut listed = BTreeMap::new();
                socket.links(&mut listed).expect("listing");
                assert_eq!(
                    table.links().keys().collect::<Vec<_>>(),
                    listed.keys().collect::<Vec<_>>(),
                    "{step}"
                );
                for (index, link) in &listed {
                    if link.master.is_some() {
                        assert_eq!(table.links().get(index), Some(link), "{step}");
                    }
                }
            };
            check("start");
            ip("link add br0 type bridge");
            ip("link set br0 up");
            ip("link add va type veth peer name vb");
            ip("link set va master br0");
            check("pair made, one end on the bridge");
            ip(&format!("link set vb netns {a}"));
            check("peer moved into a namespace");
            ip("link set va up");
            ip(&format!("-n {a} link set vb up"));
            check("both ends up");
            ip("link add link va name va.5 type vlan id 5");
            check("a VLAN on the port");
            ip("link del va.5");
            check("the VLAN gone");
            ip(&format!("-n {a} link set vb netns {b}"));
            ip(&format!("-n {b} link set vb up"));
            check("peer moved on to another namespace");
            ip(&format!("-n {b} link set vb netns {here}"));
            check("peer back");
            ip(&format!("link set vb netns {a}"));
            ip(&format!("-n {a} link set vb up"));
            check("peer away again");
            ip(&format!("netns del {a}"));
            check("its namespace gone");
            // Its ID may go to the next namespace at once.
            let c = namespace("c");
            names.0.push(c.clone());
            ip(&format!("netns add {c}"));
            ip("link add vx type veth peer name vy");
            ip("link set vx master br0");
            ip(&format!("link set vy netns {c}"));
            check("a new namespace and pair");
            // Made the other way round: the end that stays here is registered first.
            ip("link add vd type veth peer name vc");
            ip(&format!("link set vd netns {b}"));
            ip("link set vc master br0");
            check("pair made the other way round");
            // Many changes without reading their reports: some are lost.
            let batch = std::env::temp_dir().join(format!("pc-links-{}.ip", std::process::id()));
            let mut commands = String::new();
            for index in 0..300 {
                let _ = std::fmt::Write::write_fmt(
                    &mut commands,
                    format_args!("link add d{index} type dummy\n"),
                );
            }
            std::fs::write(&batch, commands).expect("batch");
            ip(&format!("-batch {}", batch.display()));
            let _ = std::fs::remove_file(&batch);
            check("300 interfaces made at once");
            ip("link del br0");
            check("bridge gone");
        })
        .join()
        .expect("the namespace's thread");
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
