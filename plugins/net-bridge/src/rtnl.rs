//! The rtnetlink messages the helper sends, and the replies it reads
//! (net-bridge.md, "Devices"). Pure: built and parsed as bytes, so the tests
//! hold each request to its layout, and N1 (no request adds a route, or an
//! address but the tunnel's own link-local one) is a property of this module's
//! functions, none of which builds another.

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::Ipv6Addr;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
/// On a delete: every entry that matches.
pub const NLM_F_BULK: u16 = 0x200;

const NLA_F_NESTED: u16 = 0x8000;

pub const AF_UNSPEC: u8 = 0;
pub const AF_BRIDGE: u8 = 7;
const AF_INET6: u16 = 10;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_PROTINFO: u16 = 12;
const IFLA_LINKINFO: u16 = 18;
const IFLA_AF_SPEC: u16 = 26;
/// A link's own device, named only by a real one (Linux 5.14).
const IFLA_PARENT_DEV_NAME: u16 = 56;
/// `ifi_type` of an Ethernet link.
const ARPHRD_ETHER: u16 = 1;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_VLAN_ID: u16 = 1;
const IFLA_BR_FDB_MAX_LEARNED: u16 = 49;
const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_LINK: u16 = 3;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_LIMIT: u16 = 9;
const IFLA_VXLAN_PORT: u16 = 15;
const IFLA_VXLAN_LOCAL6: u16 = 17;
const IFA_LOCAL: u16 = 2;
const IFLA_INET6_ADDR_GEN_MODE: u16 = 8;
const IN6_ADDR_GEN_MODE_NONE: u8 = 1;
const IFLA_BRPORT_LEARNING: u16 = 8;
const IFLA_BRPORT_UNICAST_FLOOD: u16 = 9;
const IFLA_BRPORT_MCAST_FLOOD: u16 = 27;
const IFLA_BRPORT_LOCKED: u16 = 39;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_IFINDEX: u16 = 8;
const NDA_MASTER: u16 = 9;

pub const IFF_UP: u32 = 0x1;
/// The link has carrier: for a tap, a queue is attached.
pub const IFF_LOWER_UP: u32 = 0x1_0000;
/// The multicast group of link changes, as a bind's group mask.
pub const RTMGRP_LINK: u32 = 0x1;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;
pub const NTF_SELF: u8 = 0x02;
pub const NTF_MASTER: u8 = 0x04;
pub const NTF_STICKY: u8 = 0x40;

const HEADER: usize = 16;

/// The UDP port VXLAN has by RFC 7348.
pub const VXLAN_PORT: u16 = 4789;

/// One request, built in place.
pub(crate) struct Message {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Message {
    pub(crate) fn new(kind: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&[0; 4]); // length, set by finish
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // to the kernel
        Self {
            buf,
            nests: Vec::new(),
        }
    }

    /// `struct ifinfomsg`.
    fn ifinfo(mut self, family: u8, index: u32, flags: u32, change: u32) -> Self {
        self.buf.extend_from_slice(&[family, 0]);
        self.buf.extend_from_slice(&0u16.to_ne_bytes()); // type
        self.buf.extend_from_slice(&index.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&change.to_ne_bytes());
        self
    }

    /// `struct ifaddrmsg`, for IPv6.
    fn ifaddr(mut self, prefix: u8, flags: u8, scope: u8, index: u32) -> Self {
        self.buf.extend_from_slice(&[10, prefix, flags, scope]);
        self.buf.extend_from_slice(&index.to_ne_bytes());
        self
    }

    /// `struct genlmsghdr`, for generic netlink.
    pub(crate) fn genl(mut self, command: u8, version: u8) -> Self {
        self.buf.extend_from_slice(&[command, version, 0, 0]);
        self
    }

    /// `struct ndmsg`.
    fn ndmsg(mut self, family: u8, index: u32, state: u16, flags: u8) -> Self {
        self.buf.extend_from_slice(&[family, 0, 0, 0]);
        self.buf.extend_from_slice(&index.to_ne_bytes());
        self.buf.extend_from_slice(&state.to_ne_bytes());
        self.buf.extend_from_slice(&[flags, 0]);
        self
    }

    pub(crate) fn attr(mut self, kind: u16, payload: &[u8]) -> Self {
        let len = u16::try_from(payload.len().saturating_add(4)).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad();
        self
    }

    pub(crate) fn name(self, kind: u16, name: &str) -> Self {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        self.attr(kind, &bytes)
    }

    pub(crate) fn begin(mut self, kind: u16) -> Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }

    pub(crate) fn end(mut self) -> Self {
        if let Some(at) = self.nests.pop() {
            let len = u16::try_from(self.buf.len().saturating_sub(at)).unwrap_or(u16::MAX);
            if let Some(slot) = self.buf.get_mut(at..at.saturating_add(2)) {
                slot.copy_from_slice(&len.to_ne_bytes());
            }
        }
        self
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        if let Some(slot) = self.buf.get_mut(..4) {
            slot.copy_from_slice(&len.to_ne_bytes());
        }
        self.buf
    }
}

/// A new bridge, down, at most `max_learned` learned forwarding entries.
/// VLAN filtering is off by default, and is not named: a kernel built
/// without it refuses the attribute even to turn it off. Fails if the name
/// is taken.
pub fn new_bridge(seq: u32, name: &str, max_learned: u32) -> Vec<u8> {
    Message::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .ifinfo(AF_UNSPEC, 0, 0, 0)
        .name(IFLA_IFNAME, name)
        .begin(IFLA_LINKINFO)
        .name(IFLA_INFO_KIND, "bridge")
        .begin(IFLA_INFO_DATA)
        .attr(IFLA_BR_FDB_MAX_LEARNED, &max_learned.to_ne_bytes())
        .end()
        .end()
        .finish()
}

/// A new 802.1Q interface on `link` with `vlan`'s id, down.
pub fn new_vlan(seq: u32, name: &str, link: u32, vlan: u16) -> Vec<u8> {
    Message::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .ifinfo(AF_UNSPEC, 0, 0, 0)
        .name(IFLA_IFNAME, name)
        .attr(IFLA_LINK, &link.to_ne_bytes())
        .begin(IFLA_LINKINFO)
        .name(IFLA_INFO_KIND, "vlan")
        .begin(IFLA_INFO_DATA)
        .attr(IFLA_VLAN_ID, &vlan.to_ne_bytes())
        .end()
        .end()
        .finish()
}

/// A new WireGuard interface, down, with no key and no machines: those are
/// `wg`'s.
pub fn new_wireguard(seq: u32, name: &str, mtu: u32) -> Vec<u8> {
    Message::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .ifinfo(AF_UNSPEC, 0, 0, 0)
        .name(IFLA_IFNAME, name)
        .attr(IFLA_MTU, &mtu.to_ne_bytes())
        .begin(IFLA_LINKINFO)
        .name(IFLA_INFO_KIND, "wireguard")
        .end()
        .finish()
}

/// A tunnel's VXLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vxlan<'a> {
    pub name: &'a str,
    /// The network's number, in every packet.
    pub number: u16,
    /// The interface its packets go out on: WireGuard's.
    pub link: u32,
    /// The address its packets come from, on that interface.
    pub from: Ipv6Addr,
    pub mtu: u32,
    pub max_learned: u32,
}

/// A new VXLAN interface, down, that knows no other machine yet.
pub fn new_vxlan(seq: u32, v: &Vxlan<'_>) -> Vec<u8> {
    Message::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .ifinfo(AF_UNSPEC, 0, 0, 0)
        .name(IFLA_IFNAME, v.name)
        .attr(IFLA_MTU, &v.mtu.to_ne_bytes())
        .begin(IFLA_LINKINFO)
        .name(IFLA_INFO_KIND, "vxlan")
        .begin(IFLA_INFO_DATA)
        .attr(IFLA_VXLAN_ID, &u32::from(v.number).to_ne_bytes())
        .attr(IFLA_VXLAN_LINK, &v.link.to_ne_bytes())
        .attr(IFLA_VXLAN_LOCAL6, &v.from.octets())
        .attr(IFLA_VXLAN_LEARNING, &[1])
        .attr(IFLA_VXLAN_LIMIT, &v.max_learned.to_ne_bytes())
        .attr(IFLA_VXLAN_PORT, &VXLAN_PORT.to_be_bytes())
        .end()
        .end()
        .finish()
}

/// Gives the interface `index` the link-local address `address`: the one
/// address the helper ever adds, on the interface between the machines (N1).
/// Nothing changes if it is there.
pub fn link_local(seq: u32, index: u32, address: Ipv6Addr) -> Vec<u8> {
    const RT_SCOPE_LINK: u8 = 253;
    const IFA_F_NODAD: u8 = 0x02;
    Message::new(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq)
        .ifaddr(64, IFA_F_NODAD, RT_SCOPE_LINK, index)
        .attr(IFA_LOCAL, &address.octets())
        .finish()
}

/// Frames for everybody, or for a MAC the VXLAN interface `index` hasn't
/// learned, also go to `to`, out on `link`. Nothing changes if they did.
pub fn vxlan_reach(seq: u32, index: u32, link: u32, to: Ipv6Addr) -> Vec<u8> {
    Message::new(RTM_NEWNEIGH, NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND, seq)
        .ndmsg(AF_BRIDGE, index, NUD_NOARP | NUD_PERMANENT, NTF_SELF)
        .attr(NDA_LLADDR, &[0; 6])
        .attr(NDA_DST, &to.octets())
        .attr(NDA_IFINDEX, &link.to_ne_bytes())
        .finish()
}

/// Forgets every entry of the VXLAN interface `index` that leads to `to`, the
/// learned ones too.
pub fn vxlan_forget(seq: u32, index: u32, to: Ipv6Addr) -> Vec<u8> {
    Message::new(RTM_DELNEIGH, NLM_F_ACK | NLM_F_BULK, seq)
        .ndmsg(AF_BRIDGE, index, 0, NTF_SELF)
        .attr(NDA_DST, &to.octets())
        .finish()
}

/// Turns IPv6 address generation off on link `index`, so it never gets a
/// link-local address. Sent while the link is down.
pub fn no_addresses(seq: u32, index: u32) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(AF_UNSPEC, index, 0, 0)
        .begin(IFLA_AF_SPEC)
        .begin(AF_INET6)
        .attr(IFLA_INET6_ADDR_GEN_MODE, &[IN6_ADDR_GEN_MODE_NONE])
        .end()
        .end()
        .finish()
}

/// Makes `index` a port of the bridge `master`.
pub fn set_master(seq: u32, index: u32, master: u32) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(AF_UNSPEC, index, 0, 0)
        .attr(IFLA_MASTER, &master.to_ne_bytes())
        .finish()
}

/// Brings `index` up.
pub fn up(seq: u32, index: u32) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(AF_UNSPEC, index, IFF_UP, IFF_UP)
        .finish()
}

/// A bridge port's flags (net-bridge.md, "Devices", step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortFlags {
    /// Drop frames whose source MAC has no entry pointing at this port.
    pub locked: bool,
    pub learning: bool,
    /// Unknown unicast copied to the port.
    pub flood: bool,
    pub mcast_flood: bool,
}

/// Sets `index`'s flags as a bridge port.
pub fn set_port(seq: u32, index: u32, f: PortFlags) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(AF_BRIDGE, index, 0, 0)
        .begin(IFLA_PROTINFO)
        .attr(IFLA_BRPORT_LOCKED, &[u8::from(f.locked)])
        .attr(IFLA_BRPORT_LEARNING, &[u8::from(f.learning)])
        .attr(IFLA_BRPORT_UNICAST_FLOOD, &[u8::from(f.flood)])
        .attr(IFLA_BRPORT_MCAST_FLOOD, &[u8::from(f.mcast_flood)])
        .end()
        .finish()
}

/// A static, sticky forwarding entry for `mac` on the bridge port
/// `port`, replacing an entry the bridge learned for it elsewhere.
pub fn pin(seq: u32, port: u32, mac: [u8; 6]) -> Vec<u8> {
    Message::new(RTM_NEWNEIGH, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq)
        .ndmsg(AF_BRIDGE, port, NUD_NOARP, NTF_MASTER | NTF_STICKY)
        .attr(NDA_LLADDR, &mac)
        .finish()
}

/// The link named `name`.
pub fn get_link(seq: u32, name: &str) -> Vec<u8> {
    Message::new(RTM_GETLINK, NLM_F_ACK, seq)
        .ifinfo(AF_UNSPEC, 0, 0, 0)
        .name(IFLA_IFNAME, name)
        .finish()
}

/// Every link in the namespace.
pub fn dump_links(seq: u32) -> Vec<u8> {
    Message::new(RTM_GETLINK, NLM_F_DUMP, seq)
        .ifinfo(AF_UNSPEC, 0, 0, 0)
        .finish()
}

/// Deletes link `index`.
pub fn del_link(seq: u32, index: u32) -> Vec<u8> {
    Message::new(RTM_DELLINK, NLM_F_ACK, seq)
        .ifinfo(AF_UNSPEC, index, 0, 0)
        .finish()
}

/// Every forwarding entry of the bridge `bridge`. In the ifinfomsg form,
/// which the kernel reads whether or not the socket asked for strict checks.
pub fn dump_fdb(seq: u32, bridge: u32) -> Vec<u8> {
    Message::new(RTM_GETNEIGH, NLM_F_DUMP, seq)
        .ifinfo(AF_BRIDGE, 0, 0, 0)
        .attr(IFLA_MASTER, &bridge.to_ne_bytes())
        .finish()
}

/// A reply the helper reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// An ack (0) or an error (a positive errno).
    Status(i32),
    /// The end of a dump.
    Done,
    Link {
        index: u32,
        flags: u32,
        name: Option<String>,
        master: Option<u32>,
    },
    Neigh {
        port: u32,
        state: u16,
        flags: u8,
        mac: Option<[u8; 6]>,
        master: Option<u32>,
    },
    /// Anything else.
    Other(u16),
}

/// A reply that does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rtnetlink reply: {}", self.0)
    }
}

impl std::error::Error for ParseError {}

/// One message of a datagram, as it came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raw<'a> {
    pub seq: u32,
    pub kind: u16,
    pub body: &'a [u8],
}

impl Raw<'_> {
    pub fn reply(&self) -> Result<Reply, ParseError> {
        reply(self.kind, self.body)
    }
}

/// Every message in one datagram, with its sequence number.
pub fn parse(buf: &[u8]) -> Result<Vec<(u32, Reply)>, ParseError> {
    split(buf)?
        .iter()
        .map(|m| Ok((m.seq, m.reply()?)))
        .collect()
}

/// The messages in one datagram.
pub fn split(mut buf: &[u8]) -> Result<Vec<Raw<'_>>, ParseError> {
    let mut out = Vec::new();
    while buf.len() >= HEADER {
        let len = usize::try_from(u32_at(buf, 0)?).unwrap_or(usize::MAX);
        if len < HEADER || len > buf.len() {
            return Err(ParseError("a message's length"));
        }
        let kind = u16_at(buf, 4)?;
        let seq = u32_at(buf, 8)?;
        let body = buf.get(HEADER..len).ok_or(ParseError("short"))?;
        out.push(Raw { seq, kind, body });
        let next = len.next_multiple_of(4).min(buf.len());
        buf = buf.get(next..).unwrap_or_default();
    }
    Ok(out)
}

fn reply(kind: u16, body: &[u8]) -> Result<Reply, ParseError> {
    Ok(match kind {
        NLMSG_ERROR => Reply::Status(
            i32::from_ne_bytes(
                body.get(..4)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(ParseError("short error"))?,
            )
            .saturating_neg(),
        ),
        NLMSG_DONE => Reply::Done,
        RTM_NEWLINK => {
            let index = u32_at(body, 4)?;
            let flags = u32_at(body, 8)?;
            let (mut name, mut master) = (None, None);
            for (kind, value) in attrs(body.get(16..).unwrap_or_default()) {
                match kind {
                    IFLA_IFNAME => {
                        let v = value.split(|&b| b == 0).next().unwrap_or_default();
                        name = Some(String::from_utf8_lossy(v).into_owned());
                    }
                    IFLA_MASTER => master = Some(u32_at(value, 0)?),
                    _ => {}
                }
            }
            Reply::Link {
                index,
                flags,
                name,
                master,
            }
        }
        RTM_NEWNEIGH => {
            let port = u32_at(body, 4)?;
            let state = u16_at(body, 8)?;
            let flags = *body.get(10).ok_or(ParseError("short neighbour"))?;
            let (mut mac, mut master) = (None, None);
            for (kind, value) in attrs(body.get(12..).unwrap_or_default()) {
                match kind {
                    NDA_LLADDR => mac = value.try_into().ok(),
                    NDA_MASTER => master = Some(u32_at(value, 0)?),
                    _ => {}
                }
            }
            Reply::Neigh {
                port,
                state,
                flags,
                mac,
                master,
            }
        }
        other => Reply::Other(other),
    })
}

/// The name in a link's message if it is a network card: Ethernet, on a
/// device, and not something made in software. A bridge, a VLAN and a tap are
/// on no device. The body as [`split`] gives it.
pub(crate) fn card(body: &[u8]) -> Option<String> {
    if u16_at(body, 2) != Ok(ARPHRD_ETHER) {
        return None;
    }
    let all = attrs(body.get(16..)?);
    let has = |kind: u16| all.iter().any(|(k, _)| *k == kind);
    if !has(IFLA_PARENT_DEV_NAME) || has(IFLA_LINKINFO) {
        return None;
    }
    let (_, name) = all.iter().find(|(k, _)| *k == IFLA_IFNAME)?;
    let name = name.split(|&b| b == 0).next()?;
    String::from_utf8(name.to_vec()).ok()
}

/// The attributes in `buf`, nested flag cleared; stops at the first that
/// does not fit.
pub(crate) fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let (Ok(len), Ok(kind)) = (u16_at(buf, 0), u16_at(buf, 2)) else {
            break;
        };
        let len = usize::from(len);
        let Some(value) = buf.get(4..len) else {
            break;
        };
        out.push((kind & !NLA_F_NESTED, value));
        buf = buf.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    out
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> Result<u16, ParseError> {
    b.get(at..at.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .map(u16::from_ne_bytes)
        .ok_or(ParseError("short"))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, ParseError> {
    b.get(at..at.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or(ParseError("short"))
}
