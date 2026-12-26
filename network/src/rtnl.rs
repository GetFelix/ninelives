//! The routing netlink requests the applier sends, and the replies and link
//! messages it reads (network.md, "The applier's sockets"). Pure: built and
//! parsed as bytes, so the tests hold each request to its layout. N3 is a
//! property of this module: every request names one chosen NIC's index and
//! carries only what a [`Lease`] says.

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

use crate::lease::Lease;
use crate::wire::Route;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_CREATE: u16 = 0x400;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
pub const ARPHRD_ETHER: u16 = 1;
pub const IFF_UP: u32 = 0x1;
/// The link has carrier.
pub const IFF_LOWER_UP: u32 = 0x1_0000;
/// The multicast group of link changes, as a bind's group mask.
pub const RTMGRP_LINK: u32 = 0x1;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_PARENT_DEV_NAME: u16 = 56;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFA_CACHEINFO: u16 = 6;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RT_TABLE_MAIN: u8 = 254;
/// The routes this service adds are marked as DHCP's.
const RTPROT_DHCP: u8 = 16;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

const HEADER: usize = 16;

/// One request, built in place.
pub struct Message {
    buf: Vec<u8>,
}

impl Message {
    fn new(kind: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&[0; 4]); // length, set by finish
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // to the kernel
        Self { buf }
    }

    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }

    fn attr(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        let len = u16::try_from(4usize.saturating_add(value.len())).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(value);
        self.pad();
        self
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        if let Some(slot) = self.buf.get_mut(..4) {
            slot.copy_from_slice(&len.to_ne_bytes());
        }
        self.buf
    }
}

/// `struct ifinfomsg` for `index`, with `flags` changed under `change`.
fn ifinfo(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = AF_UNSPEC;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

/// A dump of every link.
pub fn get_links(seq: u32) -> Vec<u8> {
    let mut m = Message::new(RTM_GETLINK, NLM_F_DUMP, seq);
    m.bytes(&ifinfo(0, 0, 0));
    m.finish()
}

/// Brings a NIC up.
pub fn link_up(seq: u32, index: u32) -> Vec<u8> {
    let mut m = Message::new(RTM_SETLINK, NLM_F_ACK, seq);
    m.bytes(&ifinfo(index, IFF_UP, IFF_UP));
    m.finish()
}

/// Sets a NIC's MTU.
pub fn set_mtu(seq: u32, index: u32, mtu: u16) -> Vec<u8> {
    let mut m = Message::new(RTM_SETLINK, NLM_F_ACK, seq);
    m.bytes(&ifinfo(index, 0, 0))
        .attr(IFLA_MTU, &u32::from(mtu).to_ne_bytes());
    m.finish()
}

fn broadcast(l: &Lease) -> Option<Ipv4Addr> {
    (l.prefix < 31).then(|| {
        let host_bits = u32::MAX.checked_shr(u32::from(l.prefix)).unwrap_or(0);
        Ipv4Addr::from(u32::from(l.address) | host_bits)
    })
}

/// `struct ifaddrmsg` for a lease's address on `index`.
fn ifaddr(index: u32, prefix: u8) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = AF_INET;
    b[1] = prefix;
    b[3] = RT_SCOPE_UNIVERSE;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b
}

/// Adds a lease's address, or refreshes it, with the lease's time as its
/// valid and preferred lifetimes: the kernel takes the address away at the
/// lease's end even if this service is not there to (N6).
pub fn add_address(seq: u32, index: u32, l: &Lease) -> Vec<u8> {
    let mut m = Message::new(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq);
    m.bytes(&ifaddr(index, l.prefix))
        .attr(IFA_LOCAL, &l.address.octets())
        .attr(IFA_ADDRESS, &l.address.octets());
    if let Some(b) = broadcast(l) {
        m.attr(IFA_BROADCAST, &b.octets());
    }
    let mut cache = [0u8; 16];
    cache[..4].copy_from_slice(&l.lease_secs.to_ne_bytes()); // preferred
    cache[4..8].copy_from_slice(&l.lease_secs.to_ne_bytes()); // valid
    m.attr(IFA_CACHEINFO, &cache);
    m.finish()
}

/// Removes a lease's address.
pub fn del_address(seq: u32, index: u32, l: &Lease) -> Vec<u8> {
    let mut m = Message::new(RTM_DELADDR, NLM_F_ACK, seq);
    m.bytes(&ifaddr(index, l.prefix))
        .attr(IFA_LOCAL, &l.address.octets())
        .attr(IFA_ADDRESS, &l.address.octets());
    m.finish()
}

/// `struct rtmsg` for one of a lease's routes.
fn rtmsg(r: &Route) -> [u8; 12] {
    let scope = if r.gateway.is_unspecified() {
        RT_SCOPE_LINK
    } else {
        RT_SCOPE_UNIVERSE
    };
    [
        AF_INET,
        r.prefix,
        0, // src_len
        0, // tos
        RT_TABLE_MAIN,
        RTPROT_DHCP,
        scope,
        RTN_UNICAST,
        0,
        0,
        0,
        0, // flags
    ]
}

fn route_message(kind: u16, flags: u16, seq: u32, index: u32, r: &Route, metric: u32) -> Message {
    let mut m = Message::new(kind, flags, seq);
    m.bytes(&rtmsg(r));
    if r.prefix > 0 {
        m.attr(RTA_DST, &r.dest.octets());
    }
    if !r.gateway.is_unspecified() {
        m.attr(RTA_GATEWAY, &r.gateway.octets());
    }
    m.attr(RTA_OIF, &index.to_ne_bytes())
        .attr(RTA_PRIORITY, &metric.to_ne_bytes());
    m
}

/// Adds or replaces one of a lease's routes, through `index` at `metric`,
/// from the lease's address.
pub fn add_route(seq: u32, index: u32, l: &Lease, r: &Route, metric: u32) -> Vec<u8> {
    let mut m = route_message(
        RTM_NEWROUTE,
        NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        index,
        r,
        metric,
    );
    m.attr(RTA_PREFSRC, &l.address.octets());
    m.finish()
}

/// Removes one of a lease's routes.
pub fn del_route(seq: u32, index: u32, r: &Route, metric: u32) -> Vec<u8> {
    route_message(RTM_DELROUTE, NLM_F_ACK, seq, index, r, metric).finish()
}

/// One step of applying or removing a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    AddAddress,
    DelAddress(Lease),
    AddRoute(Route),
    DelRoute(Route),
    Mtu(u16),
}

/// The steps that take a NIC from `old` to `new`, in order: what goes,
/// then the address, the MTU, and the routes on the link before those
/// through a gateway.
pub fn plan(old: Option<&Lease>, new: &Lease) -> Vec<Step> {
    let mut steps = Vec::new();
    let moved = old.is_some_and(|o| o.address != new.address || o.prefix != new.prefix);
    if let Some(o) = old {
        for r in o.routes.iter().rev() {
            if moved || !new.routes.contains(r) {
                steps.push(Step::DelRoute(*r));
            }
        }
        if moved {
            steps.push(Step::DelAddress(o.clone()));
        }
    }
    steps.push(Step::AddAddress);
    if let Some(mtu) = new.mtu
        && old.and_then(|o| o.mtu) != Some(mtu)
    {
        steps.push(Step::Mtu(mtu));
    }
    steps.extend(new.routes.iter().copied().map(Step::AddRoute));
    steps
}

/// The steps that take a lease away: its routes, then its address.
pub fn plan_removal(l: &Lease) -> Vec<Step> {
    let mut steps: Vec<Step> = l.routes.iter().rev().copied().map(Step::DelRoute).collect();
    steps.push(Step::DelAddress(l.clone()));
    steps
}

/// One step as a request.
pub fn request(seq: u32, index: u32, new: &Lease, step: &Step, metric: u32) -> Vec<u8> {
    match step {
        Step::AddAddress => add_address(seq, index, new),
        Step::DelAddress(old) => del_address(seq, index, old),
        Step::AddRoute(r) => add_route(seq, index, new, r, metric),
        Step::DelRoute(r) => del_route(seq, index, r, metric),
        Step::Mtu(mtu) => set_mtu(seq, index, *mtu),
    }
}

/// A link, as a `RTM_NEWLINK` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub kind: u16,
    pub flags: u32,
    pub name: String,
    pub mac: Option<[u8; 6]>,
    pub mtu: Option<u32>,
    /// It sits on a device (`IFLA_PARENT_DEV_NAME`): a NIC, not a bridge,
    /// VLAN, tap or veth.
    pub has_parent: bool,
    /// It names a kind (`IFLA_LINKINFO`): something made in software.
    pub has_kind: bool,
    /// The bridge it is a port of (`IFLA_MASTER`), if any: the NIC that the
    /// init made a port of `nll0`, on a machine whose guests are on the
    /// machines' own network.
    pub master: Option<u32>,
}

/// One message read from a netlink socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Link(Link),
    LinkGone(u32),
    /// An acknowledgement (0) or an error (a negative errno) for `seq`.
    Ack {
        seq: u32,
        error: i32,
    },
    Done,
    Other,
}

/// Every message in one datagram from the kernel. A message that does not
/// fit its header is the end of what is read.
pub fn parse(mut b: &[u8]) -> Vec<Reply> {
    let mut out = Vec::new();
    while let Some(header) = b.get(..HEADER) {
        let len = header
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .map_or(0, |a| usize::try_from(u32::from_ne_bytes(a)).unwrap_or(0));
        let Some(msg) = b.get(..len).filter(|_| len >= HEADER) else {
            break;
        };
        let kind = msg
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .map_or(0, u16::from_ne_bytes);
        let seq = msg
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .map_or(0, u32::from_ne_bytes);
        let body = msg.get(HEADER..).unwrap_or_default();
        out.push(match kind {
            NLMSG_ERROR => {
                body.get(..4)
                    .and_then(|s| s.try_into().ok())
                    .map_or(Reply::Other, |e| Reply::Ack {
                        seq,
                        error: i32::from_ne_bytes(e),
                    })
            }
            NLMSG_DONE => Reply::Done,
            RTM_NEWLINK => parse_link(body).map_or(Reply::Other, Reply::Link),
            RTM_DELLINK => parse_link(body).map_or(Reply::Other, |l| Reply::LinkGone(l.index)),
            _ => Reply::Other,
        });
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    out
}

/// The attributes after a fixed header, as (type, value).
fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while let (Some(len), Some(kind)) = (
        b.get(..2)
            .and_then(|s| s.try_into().ok())
            .map(u16::from_ne_bytes),
        b.get(2..4)
            .and_then(|s| s.try_into().ok())
            .map(u16::from_ne_bytes),
    ) {
        let len = usize::from(len);
        let Some(value) = b.get(4..len) else {
            break;
        };
        out.push((kind & 0x3fff, value));
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    out
}

fn parse_link(body: &[u8]) -> Option<Link> {
    let kind = u16::from_ne_bytes(body.get(2..4)?.try_into().ok()?);
    let index = u32::from_ne_bytes(body.get(4..8)?.try_into().ok()?);
    let flags = u32::from_ne_bytes(body.get(8..12)?.try_into().ok()?);
    let mut link = Link {
        index,
        kind,
        flags,
        name: String::new(),
        mac: None,
        mtu: None,
        has_parent: false,
        has_kind: false,
        master: None,
    };
    for (t, v) in attrs(body.get(16..)?) {
        match t {
            IFLA_IFNAME => {
                let v = v.split(|c| *c == 0).next().unwrap_or_default();
                link.name = String::from_utf8_lossy(v).into_owned();
            }
            IFLA_ADDRESS => link.mac = v.try_into().ok(),
            IFLA_MTU => link.mtu = v.try_into().ok().map(u32::from_ne_bytes),
            IFLA_PARENT_DEV_NAME => link.has_parent = true,
            IFLA_LINKINFO => link.has_kind = true,
            IFLA_MASTER => link.master = v.try_into().ok().map(u32::from_ne_bytes),
            _ => {}
        }
    }
    Some(link)
}
