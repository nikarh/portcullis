//! Connection tracking (ctnetlink): forgets the connections of addresses that change hands.
//!
//! Docker hands the address of a removed container to the next container at once, and
//! connection tracking still knows the old container's connections, by address and port.
//! The rules let established traffic through, so the new container could keep using
//! connections it isn't allowed to open, for example a UDP flow to a destination only the
//! old container may reach. Portcullis deletes every tracked connection of such an address
//! before rules for its new owner are applied.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;

use netlink_sys::protocols::NETLINK_NETFILTER;
use tracing::debug;

use crate::nfnetlink::{attributes, push_attribute, push_nested};
use crate::rtnetlink::RouteSocket;

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_MARK: u16 = 8;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const ENOENT: i32 = 2;

/// A tracked connection, as much of it as is needed to find and delete it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tracked {
    /// Source and destination of the original direction.
    original: (IpAddr, IpAddr),
    /// Source and destination of the reply direction (they differ from the original's
    /// with NAT).
    reply: (IpAddr, IpAddr),
    /// The original tuple attribute as the kernel sent it, which identifies the connection.
    tuple: Vec<u8>,
    zone: Option<Vec<u8>>,
}

impl Tracked {
    fn involves(&self, addresses: &HashSet<IpAddr>) -> bool {
        [self.original.0, self.original.1, self.reply.0, self.reply.1]
            .iter()
            .any(|address| addresses.contains(address))
    }
}

/// Forgets the tracked connections of addresses that change hands. The socket is opened
/// when first needed, and kept.
#[derive(Default)]
pub struct Forgetter {
    socket: Option<RouteSocket>,
}

impl Forgetter {
    /// Delete every tracked connection from, to or translated to one of `addresses`.
    /// Returns how many were deleted.
    pub fn forget(&mut self, addresses: &HashSet<IpAddr>) -> io::Result<usize> {
        if addresses.is_empty() {
            return Ok(0);
        }
        let socket = match &mut self.socket {
            Some(socket) => socket,
            None => self
                .socket
                .insert(RouteSocket::open_protocol(NETLINK_NETFILTER)?),
        };
        let result = forget(socket, addresses);
        if result.is_err() {
            // Whatever it failed on, the next one starts on a new socket.
            self.socket = None;
        }
        result
    }
}

fn forget(socket: &mut RouteSocket, addresses: &HashSet<IpAddr>) -> io::Result<usize> {
    let mut found = Vec::new();
    socket.exchange(
        (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
        NLM_F_DUMP,
        |request| request.extend_from_slice(&nfgenmsg(AF_UNSPEC)),
        |message_type, body| {
            if message_type == (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW {
                found.extend(parse(body).filter(|tracked| tracked.involves(addresses)));
            }
            false
        },
    )?;
    let mut deleted = 0;
    for tracked in found {
        let family = if tracked.original.0.is_ipv4() {
            AF_INET
        } else {
            AF_INET6
        };
        match socket.exchange(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE,
            NLM_F_ACK,
            |request| {
                request.extend_from_slice(&nfgenmsg(family));
                push_attribute(request, CTA_TUPLE_ORIG | NLA_F_NESTED, &tracked.tuple);
                if let Some(zone) = &tracked.zone {
                    push_attribute(request, CTA_ZONE, zone);
                }
            },
            |_, _| true,
        ) {
            Ok(()) => deleted += 1,
            // Gone in the meantime.
            Err(error) if error.raw_os_error() == Some(ENOENT) => {}
            Err(error) => return Err(error),
        }
    }
    debug!(
        deleted,
        "forgot tracked connections of reassigned addresses"
    );
    Ok(deleted)
}

/// Asks connection tracking whether connections are still tracked.
pub struct Lookup {
    socket: RouteSocket,
}

impl Lookup {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            socket: RouteSocket::open_protocol(NETLINK_NETFILTER)?,
        })
    }

    /// Whether the connection whose original direction is `tuple` is tracked (in the
    /// default zone).
    pub fn exists(&mut self, tuple: &Tuple) -> io::Result<bool> {
        let family = if tuple.source.0.is_ipv4() {
            AF_INET
        } else {
            AF_INET6
        };
        match self.socket.exchange(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            NLM_F_ACK,
            |request| {
                request.extend_from_slice(&nfgenmsg(family));
                push_nested(request, CTA_TUPLE_ORIG, |request| {
                    push_tuple(request, tuple);
                });
            },
            |_, _| true,
        ) {
            Ok(()) => Ok(true),
            Err(error) if error.raw_os_error() == Some(ENOENT) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Append the attributes of a tuple to `buffer`.
fn push_tuple(buffer: &mut Vec<u8>, tuple: &Tuple) {
    push_nested(buffer, CTA_TUPLE_IP, |buffer| {
        for (address, (v4, v6)) in [
            (tuple.source.0, (CTA_IP_V4_SRC, CTA_IP_V6_SRC)),
            (tuple.destination.0, (CTA_IP_V4_DST, CTA_IP_V6_DST)),
        ] {
            match address {
                IpAddr::V4(address) => push_attribute(buffer, v4, &address.octets()),
                IpAddr::V6(address) => push_attribute(buffer, v6, &address.octets()),
            }
        }
    });
    push_nested(buffer, CTA_TUPLE_PROTO, |buffer| {
        push_attribute(buffer, CTA_PROTO_NUM, &[tuple.protocol]);
        push_attribute(buffer, CTA_PROTO_SRC_PORT, &tuple.source.1.to_be_bytes());
        push_attribute(
            buffer,
            CTA_PROTO_DST_PORT,
            &tuple.destination.1.to_be_bytes(),
        );
    });
}

/// `struct nfgenmsg`: family, version 0, resource ID 0.
const fn nfgenmsg(family: u8) -> [u8; 4] {
    [family, 0, 0, 0]
}

/// A tracked connection from the body of an `IPCTNL_MSG_CT_NEW` message.
fn parse(body: &[u8]) -> Option<Tracked> {
    let mut original = None;
    let mut reply = None;
    let mut tuple = None;
    let mut zone = None;
    for (kind, value) in attributes(body.get(4..)?) {
        match kind {
            CTA_TUPLE_ORIG => {
                original = addresses(value);
                tuple = Some(value.to_vec());
            }
            CTA_TUPLE_REPLY => reply = addresses(value),
            CTA_ZONE => zone = Some(value.to_vec()),
            _ => {}
        }
    }
    Some(Tracked {
        original: original?,
        reply: reply?,
        tuple: tuple?,
        zone,
    })
}

/// The destination address and port of a connection's original direction, from the
/// attributes of a connection (as NFLOG attaches them to logged packets).
pub fn original_destination(connection: &[u8]) -> Option<(IpAddr, Option<u16>)> {
    let (_, tuple) = attributes(connection).find(|(kind, _)| *kind == CTA_TUPLE_ORIG)?;
    let (_, destination) = addresses(tuple)?;
    let port = attributes(tuple)
        .find(|(kind, _)| *kind == CTA_TUPLE_PROTO)
        .and_then(|(_, proto)| attributes(proto).find(|(kind, _)| *kind == CTA_PROTO_DST_PORT))
        .and_then(|(_, port)| <[u8; 2]>::try_from(port).ok())
        .map(u16::from_be_bytes);
    Some((destination, port))
}

/// A connection as one direction of it goes: protocol, and source and destination address
/// and port (zero for protocols without ports).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub protocol: u8,
    pub source: (IpAddr, u16),
    pub destination: (IpAddr, u16),
}

/// The original direction and the mark of a connection, from its attributes (as NFQUEUE
/// attaches them to queued packets).
pub fn tracked(connection: &[u8]) -> Option<(Tuple, u32)> {
    let mut original = None;
    let mut mark = 0;
    for (kind, value) in attributes(connection) {
        match kind {
            CTA_TUPLE_ORIG => original = tuple(value),
            CTA_MARK => mark = u32::from_be_bytes(value.try_into().ok()?),
            _ => {}
        }
    }
    Some((original?, mark))
}

fn tuple(value: &[u8]) -> Option<Tuple> {
    let (source, destination) = addresses(value)?;
    let (_, proto) = attributes(value).find(|(kind, _)| *kind == CTA_TUPLE_PROTO)?;
    let mut protocol = None;
    let mut ports = (0, 0);
    for (kind, value) in attributes(proto) {
        match kind {
            CTA_PROTO_NUM => protocol = value.first().copied(),
            CTA_PROTO_SRC_PORT => ports.0 = u16::from_be_bytes(value.try_into().ok()?),
            CTA_PROTO_DST_PORT => ports.1 = u16::from_be_bytes(value.try_into().ok()?),
            _ => {}
        }
    }
    Some(Tuple {
        protocol: protocol?,
        source: (source, ports.0),
        destination: (destination, ports.1),
    })
}

/// Source and destination of a tuple attribute.
fn addresses(tuple: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let (_, ip) = attributes(tuple).find(|(kind, _)| *kind == CTA_TUPLE_IP)?;
    let mut source = None;
    let mut destination = None;
    for (kind, value) in attributes(ip) {
        let address = match kind {
            CTA_IP_V4_SRC | CTA_IP_V4_DST => <[u8; 4]>::try_from(value).ok().map(IpAddr::from),
            CTA_IP_V6_SRC | CTA_IP_V6_DST => <[u8; 16]>::try_from(value).ok().map(IpAddr::from),
            _ => None,
        };
        match kind {
            CTA_IP_V4_SRC | CTA_IP_V6_SRC => source = address,
            CTA_IP_V4_DST | CTA_IP_V6_DST => destination = address,
            _ => {}
        }
    }
    Some((source?, destination?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfnetlink::attribute;

    fn tuple(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut ip = attribute(CTA_IP_V4_SRC, &source);
        ip.extend(attribute(CTA_IP_V4_DST, &destination));
        let mut tuple = attribute(CTA_TUPLE_IP | NLA_F_NESTED, &ip);
        // CTA_TUPLE_PROTO with CTA_PROTO_NUM UDP.
        tuple.extend(attribute(
            CTA_TUPLE_PROTO | NLA_F_NESTED,
            &attribute(1, &[17]),
        ));
        tuple
    }

    #[test]
    fn parses_tracked_connections() {
        let original = tuple([172, 18, 0, 3], [198, 51, 100, 4]);
        let mut body = nfgenmsg(AF_INET).to_vec();
        body.extend(attribute(CTA_TUPLE_ORIG | NLA_F_NESTED, &original));
        body.extend(attribute(
            CTA_TUPLE_REPLY | NLA_F_NESTED,
            &tuple([198, 51, 100, 4], [198, 51, 100, 1]),
        ));
        let tracked = parse(&body).expect("tracked");
        assert_eq!(tracked.tuple, original);
        assert_eq!(tracked.zone, None);
        let ip = |value: &str| value.parse::<IpAddr>().expect("ip");
        assert_eq!(tracked.original, (ip("172.18.0.3"), ip("198.51.100.4")));
        assert_eq!(tracked.reply, (ip("198.51.100.4"), ip("198.51.100.1")));

        assert!(tracked.involves(&HashSet::from([ip("172.18.0.3")])));
        // Translated addresses count too: the reply of a published port goes to the
        // container behind it.
        assert!(tracked.involves(&HashSet::from([ip("198.51.100.1")])));
        assert!(!tracked.involves(&HashSet::from([ip("172.18.0.4")])));
    }

    #[test]
    fn finds_the_original_destination_of_logged_connections() {
        let mut ip = attribute(CTA_IP_V4_SRC, &[172, 18, 0, 3]);
        ip.extend(attribute(CTA_IP_V4_DST, &[198, 51, 100, 1]));
        let mut proto = attribute(1, &[6]);
        proto.extend(attribute(CTA_PROTO_DST_PORT, &18080_u16.to_be_bytes()));
        let mut original = attribute(CTA_TUPLE_IP | NLA_F_NESTED, &ip);
        original.extend(attribute(CTA_TUPLE_PROTO | NLA_F_NESTED, &proto));
        let connection = attribute(CTA_TUPLE_ORIG | NLA_F_NESTED, &original);
        assert_eq!(
            original_destination(&connection),
            Some(("198.51.100.1".parse().expect("ip"), Some(18080)))
        );
    }

    #[test]
    fn reads_the_connection_of_queued_packets() {
        let mut ip = attribute(CTA_IP_V4_SRC, &[172, 18, 0, 3]);
        ip.extend(attribute(CTA_IP_V4_DST, &[198, 51, 100, 1]));
        let mut proto = attribute(CTA_PROTO_NUM, &[6]);
        proto.extend(attribute(CTA_PROTO_SRC_PORT, &40312_u16.to_be_bytes()));
        proto.extend(attribute(CTA_PROTO_DST_PORT, &443_u16.to_be_bytes()));
        let mut original = attribute(CTA_TUPLE_IP | NLA_F_NESTED, &ip);
        original.extend(attribute(CTA_TUPLE_PROTO | NLA_F_NESTED, &proto));
        let mut connection = attribute(CTA_TUPLE_ORIG | NLA_F_NESTED, &original);
        connection.extend(attribute(CTA_MARK, &0x0020_0001_u32.to_be_bytes()));
        let ip = |value: &str| value.parse::<IpAddr>().expect("ip");
        assert_eq!(
            tracked(&connection),
            Some((
                Tuple {
                    protocol: 6,
                    source: (ip("172.18.0.3"), 40312),
                    destination: (ip("198.51.100.1"), 443),
                },
                0x0020_0001
            ))
        );
        assert_eq!(tracked(&attribute(CTA_MARK, &[0, 0, 0, 1])), None);
    }

    #[test]
    fn encodes_tuples_as_the_kernel_reports_them() {
        let ip = |value: &str| value.parse::<IpAddr>().expect("ip");
        let original = Tuple {
            protocol: 6,
            source: (ip("172.18.0.3"), 40312),
            destination: (ip("198.51.100.1"), 443),
        };
        let mut encoded = Vec::new();
        push_tuple(&mut encoded, &original);
        assert_eq!(super::tuple(&encoded), Some(original));
    }

    #[test]
    fn skips_messages_without_tuples() {
        assert_eq!(parse(&nfgenmsg(AF_INET)), None);
        assert_eq!(parse(&[]), None);
    }
}
