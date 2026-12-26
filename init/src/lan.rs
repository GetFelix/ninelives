//! The bridge of the machines' own network, `nll0` (boot step 7;
//! volumes-and-networks.md, "LAN: how"). On a machine whose image has both
//! `[lan]` and `[guest]`, PID 1 makes a bridge with the NIC's MAC, makes the
//! NIC its port and brings both up, before the network service starts. The
//! network service then leases on `nll0`, and net-bridge puts guests' ports
//! on it. Nothing after the drop can make it: no service holds
//! `CAP_NET_ADMIN` in a phase before the network's, and net-bridge only
//! looks it up.
//!
//! Pure: which machines get it, which link is the port, the requests and
//! reading the kernel's replies. `linux` sends them.

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(test)]
mod tests;

use crate::config::Config;
use crate::machine::Failure;

/// The bridge's name, which net-bridge, the network service and the packet
/// filter all know it by.
pub(crate) const BRIDGE: &str = "nll0";

/// The record's step.
pub(crate) const STEP: &str = "lan bridge";

/// Learned forwarding entries at most, as net-bridge's own bridges have:
/// past it the bridge floods unknown unicast rather than taking memory for
/// every MAC a guest makes up.
pub(crate) const MAX_LEARNED: u32 = 4096;

/// Whether this machine gets the bridge: its image says the range guests on
/// the machines' own network have (`[lan]`), and runs guests (`[guest]`).
/// A core machine or an issuer has `[lan]` too, for the packet filter, and
/// no bridge.
pub(crate) fn wanted(config: &Config) -> bool {
    config.guest.is_some() && config.lan.as_ref().is_some_and(|l| !l.guests.is_empty())
}

/// A link as a dump of links describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub(crate) index: u32,
    /// `ARPHRD_*`.
    pub(crate) kind: u16,
    pub(crate) name: String,
    pub(crate) mac: Option<[u8; 6]>,
    /// It sits on a device (`IFLA_PARENT_DEV_NAME`).
    pub(crate) has_parent: bool,
    /// It names a kind or a bridge's port kind (`IFLA_LINKINFO`): made in
    /// software, or already someone's port.
    pub(crate) has_kind: bool,
    /// The bridge or bond it is a port of (`IFLA_MASTER`).
    pub(crate) master: Option<u32>,
}

const ARPHRD_ETHER: u16 = 1;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;

/// The NIC the bridge takes: an Ethernet link with a MAC that sits on a
/// device, is made by no driver of links and is nobody's port, as the
/// network service's `--nic any` takes it; of several, the one with the
/// lowest index, which is the first the kernel found. The others keep
/// their own leases. A bridge of that name already there is `EEXIST`, and
/// no NIC is `ENODEV`.
pub(crate) fn port(links: &[Link]) -> Result<&Link, Failure> {
    if links.iter().any(|l| l.name == BRIDGE) {
        return Err(Failure {
            step: "lan bridge: name taken",
            errno: EEXIST,
        });
    }
    links
        .iter()
        .filter(|l| {
            l.kind == ARPHRD_ETHER
                && l.mac.is_some()
                && l.name != "lo"
                && l.has_parent
                && !l.has_kind
                && l.master.is_none()
        })
        .min_by_key(|l| l.index)
        .ok_or(Failure {
            step: "lan bridge: no NIC",
            errno: ENODEV,
        })
}

// Routing netlink, as rtnetlink(7) and if_link.h have it.
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;
const AF_UNSPEC: u8 = 0;
const AF_INET6: u16 = 10;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_AF_SPEC: u16 = 26;
const IFLA_PARENT_DEV_NAME: u16 = 56;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_BR_FDB_MAX_LEARNED: u16 = 49;
const IFLA_INET6_ADDR_GEN_MODE: u16 = 8;
const IFF_UP: u32 = 0x1;
const HEADER: usize = 16;

/// How IPv6 picks a link-local address for a link (`IN6_ADDR_GEN_MODE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddrGen {
    /// From the MAC, the kernel's default, which a NIC is given back if the
    /// bridge cannot be made.
    Eui64 = 0,
    /// None: the NIC as a port has no address of its own, as no port has.
    None = 1,
}

/// One request, built in place.
struct Message {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Message {
    fn new(kind: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&[0; 4]); // the length, set by `finish`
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
    fn ifinfo(mut self, index: u32, flags: u32, change: u32) -> Self {
        self.buf.extend_from_slice(&[AF_UNSPEC, 0]);
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&index.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&change.to_ne_bytes());
        self
    }

    fn attr(mut self, kind: u16, payload: &[u8]) -> Self {
        let len = u16::try_from(payload.len().saturating_add(4)).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad();
        self
    }

    fn name(self, kind: u16, name: &str) -> Self {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        self.attr(kind, &bytes)
    }

    fn begin(mut self, kind: u16) -> Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }

    fn end(mut self) -> Self {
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

    fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        if let Some(slot) = self.buf.get_mut(..4) {
            slot.copy_from_slice(&len.to_ne_bytes());
        }
        self.buf
    }
}

/// Every link the kernel has.
pub(crate) fn dump_links(seq: u32) -> Vec<u8> {
    Message::new(RTM_GETLINK, NLM_F_DUMP, seq)
        .ifinfo(0, 0, 0)
        .finish()
}

/// The link named `name`.
pub(crate) fn get_link(seq: u32, name: &str) -> Vec<u8> {
    Message::new(RTM_GETLINK, 0, seq)
        .ifinfo(0, 0, 0)
        .name(IFLA_IFNAME, name)
        .finish()
}

/// The bridge, down, with `mac` and at most [`MAX_LEARNED`] learned
/// entries. STP is off, the kernel's default, so a port forwards as soon as
/// it is up. Fails if the name is taken.
pub(crate) fn new_bridge(seq: u32, mac: [u8; 6]) -> Vec<u8> {
    Message::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq)
        .ifinfo(0, 0, 0)
        .name(IFLA_IFNAME, BRIDGE)
        .attr(IFLA_ADDRESS, &mac)
        .begin(IFLA_LINKINFO)
        .name(IFLA_INFO_KIND, "bridge")
        .begin(IFLA_INFO_DATA)
        .attr(IFLA_BR_FDB_MAX_LEARNED, &MAX_LEARNED.to_ne_bytes())
        .end()
        .end()
        .finish()
}

/// How `index` gets its IPv6 link-local address.
pub(crate) fn addr_gen(seq: u32, index: u32, mode: AddrGen) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(index, 0, 0)
        .begin(IFLA_AF_SPEC)
        .begin(AF_INET6)
        .attr(IFLA_INET6_ADDR_GEN_MODE, &[mode as u8])
        .end()
        .end()
        .finish()
}

/// Makes `index` a port of the bridge `master`.
pub(crate) fn set_master(seq: u32, index: u32, master: u32) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(index, 0, 0)
        .attr(IFLA_MASTER, &master.to_ne_bytes())
        .finish()
}

/// Brings `index` up.
pub(crate) fn up(seq: u32, index: u32) -> Vec<u8> {
    Message::new(RTM_SETLINK, NLM_F_ACK, seq)
        .ifinfo(index, IFF_UP, IFF_UP)
        .finish()
}

/// Deletes the link `index`, which takes its ports off it.
pub(crate) fn del_link(seq: u32, index: u32) -> Vec<u8> {
    Message::new(RTM_DELLINK, NLM_F_ACK, seq)
        .ifinfo(index, 0, 0)
        .finish()
}

/// One message from the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Link(Link),
    /// An acknowledgement (0) or an error (a negative errno) for `seq`.
    Ack {
        seq: u32,
        error: i32,
    },
    Done,
    Other,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Every message in one datagram. A message that does not fit its header
/// ends what is read.
pub(crate) fn parse(mut b: &[u8]) -> Vec<Reply> {
    let mut out = Vec::new();
    while let Some(len) = u32_at(b, 0).and_then(|l| usize::try_from(l).ok()) {
        let Some(msg) = b.get(..len).filter(|_| len >= HEADER) else {
            break;
        };
        let kind = u16_at(msg, 4).unwrap_or(0);
        let seq = u32_at(msg, 8).unwrap_or(0);
        let body = msg.get(HEADER..).unwrap_or_default();
        out.push(match kind {
            NLMSG_ERROR => u32_at(body, 0).map_or(Reply::Other, |e| Reply::Ack {
                seq,
                error: i32::from_ne_bytes(e.to_ne_bytes()),
            }),
            NLMSG_DONE => Reply::Done,
            RTM_NEWLINK => parse_link(body).map_or(Reply::Other, Reply::Link),
            _ => Reply::Other,
        });
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    out
}

fn parse_link(body: &[u8]) -> Option<Link> {
    let mut link = Link {
        index: u32_at(body, 4)?,
        kind: u16_at(body, 2)?,
        name: String::new(),
        mac: None,
        has_parent: false,
        has_kind: false,
        master: None,
    };
    let mut b = body.get(HEADER..)?;
    while let (Some(len), Some(kind)) = (u16_at(b, 0), u16_at(b, 2)) {
        let len = usize::from(len);
        let Some(v) = b.get(4..len) else {
            break;
        };
        match kind & NLA_TYPE_MASK {
            IFLA_IFNAME => {
                let v = v.split(|c| *c == 0).next().unwrap_or_default();
                link.name = String::from_utf8_lossy(v).into_owned();
            }
            IFLA_ADDRESS => link.mac = v.try_into().ok(),
            IFLA_MASTER => link.master = u32_at(v, 0),
            IFLA_PARENT_DEV_NAME => link.has_parent = true,
            IFLA_LINKINFO => link.has_kind = true,
            _ => {}
        }
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(link)
}
