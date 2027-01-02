//! The taps socket's messages (net-bridge.md, "The taps socket"), both
//! sides, as storage-local's attach socket has them.
//!
//! | Type | From | Body |
//! |---|---|---|
//! | `tap` (1) | driver | VM id (`u8` length and bytes), NIC index (`u8`), the network's number (`u16`), MAC (6 bytes), epoch (`u64`) |
//! | `close` (2) | driver | VM id, epoch (`u64`) |
//! | `opened` (3) | helper | the port's name (`u8` length and bytes); the tap as `SCM_RIGHTS` |
//! | `refused` (4) | helper | reason (`u8`, [`Reason`]) |
//! | `closed` (5) | helper | (empty) |
//! | `responder` (6) | responder | the network's number (`u16`) |
//! | `key` (7) | tunnel service | (empty) |
//! | `public` (8) | helper | this machine's public key (32 bytes) |
//! | `machines` (9) | tunnel service | each other machine's public key (32 bytes) and IPv4 address (4 bytes) |
//! | `reached` (10) | helper | (empty) |
//!
//! Little-endian, one message per `SOCK_SEQPACKET` datagram of at most
//! [`MAX_MESSAGE`] bytes, or [`MAX_MACHINES_MESSAGE`] from the tunnel service;
//! anything else is a layout error.

use std::fmt;
use std::net::Ipv4Addr;

use crate::firewall::{
    Action, CidrV4, Direction, FirewallRule, MAX_RULES, MAX_SECURITY_GROUPS, NicFirewall,
    PortRange, Protocol,
};
use crate::wg::{Key, Machine};

/// The largest datagram either side sends or accepts for standard replies and
/// non-firewall requests.
pub const MAX_MESSAGE: usize = 256;
/// The largest driver request datagram, accommodating per-NIC firewall rules
/// and security groups (#340).
pub const MAX_TAP_MESSAGE: usize = 16 * 1024;

/// The most machines a list names.
pub const MAX_MACHINES: usize = 1024;
/// The largest list of machines.
pub const MAX_MACHINES_MESSAGE: usize = 1 + MAX_MACHINES * 36;

const TAP: u8 = 1;
const CLOSE: u8 = 2;
const OPENED: u8 = 3;
const REFUSED: u8 = 4;
const CLOSED: u8 = 5;
const RESPONDER: u8 = 6;
const KEY: u8 = 7;
const PUBLIC: u8 = 8;
const MACHINES: u8 = 9;
const REACHED: u8 = 10;

/// A VM's id, as the VM driver's: 1 to 64 of `a-z`, `0-9` and `-`, not
/// starting with `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VmId(String);

impl VmId {
    pub fn new(s: &str) -> Option<Self> {
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        (!s.is_empty() && s.len() <= 64 && !s.starts_with('-') && s.bytes().all(ok))
            .then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A guest port for one NIC of the VM. Number and MAC are as sent; the
    /// helper checks them. Optional per-NIC firewall rules and security groups
    /// are enforced atomically alongside bridge anti-spoofing (#340).
    Tap {
        vm: VmId,
        nic: u8,
        vlan: u16,
        mac: [u8; 6],
        epoch: u64,
        firewall: NicFirewall,
    },
    /// No more taps for the VM below `epoch`.
    Close { vm: VmId, epoch: u64 },
    /// The responder's tap on a network.
    Responder { vlan: u16 },
    /// This machine's key for the tunnel, to publish.
    Key,
    /// The other machines that guest networks go to, all of them: one that
    /// isn't here is cut off.
    Machines(Vec<Machine>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Opened {
        name: String,
    },
    Refused(Reason),
    Closed,
    /// This machine's public key.
    Public(Key),
    /// The tunnel goes to the machines of the list and no others.
    Reached,
}

/// Why a request was refused: the order is the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The VM has seen a higher epoch (N5): the driver's `Fenced`.
    Fenced,
    /// A guest port of the VLAN's bridge has the MAC pinned (N3).
    MacInUse,
    /// 4095, which is no network's number.
    Vlan,
    /// A multicast or all-zero MAC, or one on the machines' own network that
    /// isn't a guest's.
    Mac,
    /// The machine has no uplink NIC for guest VLANs.
    NoUplink,
    /// The request did not parse, or came with descriptors.
    Layout,
    /// Not a request this peer may send: taps for VMs are the VM driver's,
    /// responder taps the responder's (N4).
    NotYours,
    /// The kernel refused a step, or the helper's state could not be read
    /// or written; tried again.
    Failed,
    /// A list of machines with one key twice, this machine's, or an address
    /// that no machine has.
    Machines,
    /// This machine has no guests on its own network.
    NoLan,
}

impl Reason {
    const ALL: [Reason; 10] = [
        Reason::Fenced,
        Reason::MacInUse,
        Reason::Vlan,
        Reason::Mac,
        Reason::NoUplink,
        Reason::Layout,
        Reason::NotYours,
        Reason::Failed,
        Reason::Machines,
        Reason::NoLan,
    ];

    fn code(self) -> u8 {
        Self::ALL
            .iter()
            .position(|r| *r == self)
            .and_then(|i| u8::try_from(i).ok())
            .unwrap_or(u8::MAX)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reason::Fenced => "fenced by a newer holder",
            Reason::MacInUse => "the MAC is in use on the network",
            Reason::Vlan => "not a network's number",
            Reason::Mac => "not a MAC for a guest here",
            Reason::NoUplink => "no uplink for guest VLANs",
            Reason::Layout => "the request's layout",
            Reason::NotYours => "not this peer's to ask",
            Reason::Failed => "net-bridge could not make the port",
            Reason::Machines => {
                "a machine twice in the list, this one, or an address no machine has"
            }
            Reason::NoLan => "no guests on this machine's own network",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutError(pub &'static str);

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "taps message: {}", self.0)
    }
}

impl std::error::Error for LayoutError {}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        match self {
            Request::Tap {
                vm,
                nic,
                vlan,
                mac,
                epoch,
                firewall,
            } => {
                out.push(TAP);
                put_str(&mut out, vm.as_str());
                out.push(*nic);
                out.extend_from_slice(&vlan.to_le_bytes());
                out.extend_from_slice(mac);
                out.extend_from_slice(&epoch.to_le_bytes());
                if !firewall.is_empty() {
                    encode_firewall(&mut out, firewall);
                }
            }
            Request::Close { vm, epoch } => {
                out.push(CLOSE);
                put_str(&mut out, vm.as_str());
                out.extend_from_slice(&epoch.to_le_bytes());
            }
            Request::Responder { vlan } => {
                out.push(RESPONDER);
                out.extend_from_slice(&vlan.to_le_bytes());
            }
            Request::Key => out.push(KEY),
            Request::Machines(others) => {
                out.push(MACHINES);
                for machine in others {
                    out.extend_from_slice(&machine.key.0);
                    out.extend_from_slice(&machine.address.octets());
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Request, LayoutError> {
        let mut r = Reader(bytes);
        let request = match r.u8()? {
            TAP => {
                let vm = r.vm()?;
                let nic = r.u8()?;
                let vlan = r.u16()?;
                let mac = r.take(6)?.try_into().map_err(|_| LayoutError("short"))?;
                let epoch = r.u64()?;
                let firewall = if r.0.is_empty() {
                    NicFirewall::default()
                } else {
                    decode_firewall(&mut r)?
                };
                Request::Tap {
                    vm,
                    nic,
                    vlan,
                    mac,
                    epoch,
                    firewall,
                }
            }
            CLOSE => Request::Close {
                vm: r.vm()?,
                epoch: r.u64()?,
            },
            RESPONDER => Request::Responder { vlan: r.u16()? },
            KEY => Request::Key,
            MACHINES => {
                let mut others = Vec::new();
                while !r.0.is_empty() {
                    others.push(Machine {
                        key: r.key()?,
                        address: r.address()?,
                    });
                }
                if others.len() > MAX_MACHINES {
                    return Err(LayoutError("too many machines"));
                }
                Request::Machines(others)
            }
            _ => return Err(LayoutError("unknown request type")),
        };
        r.end()?;
        Ok(request)
    }
}

fn encode_firewall(out: &mut Vec<u8>, fw: &NicFirewall) {
    out.push(u8::try_from(fw.security_groups.len()).unwrap_or(0));
    for sg in &fw.security_groups {
        put_str(out, sg);
    }
    out.push(u8::try_from(fw.rules.len()).unwrap_or(0));
    for rule in &fw.rules {
        let mut flags: u8 = 0;
        if rule.direction == Direction::Egress {
            flags |= 1 << 0;
        }
        if rule.action == Action::Drop {
            flags |= 1 << 1;
        }
        let proto_bits: u8 = match rule.protocol {
            Protocol::Any => 0,
            Protocol::Tcp => 1,
            Protocol::Udp => 2,
            Protocol::Icmp => 3,
        };
        flags |= proto_bits << 2;
        if rule.ports.is_some() {
            flags |= 1 << 4;
        }
        if rule.cidr.is_some() {
            flags |= 1 << 5;
        }
        if rule.comment.is_some() {
            flags |= 1 << 6;
        }
        out.push(flags);
        if let Some(ports) = rule.ports {
            out.extend_from_slice(&ports.start.to_le_bytes());
            out.extend_from_slice(&ports.end.to_le_bytes());
        }
        if let Some(cidr) = rule.cidr {
            out.extend_from_slice(&cidr.addr.octets());
            out.push(cidr.prefix);
        }
        if let Some(comment) = &rule.comment {
            put_str(out, comment);
        }
    }
}

fn decode_firewall(r: &mut Reader<'_>) -> Result<NicFirewall, LayoutError> {
    let sg_count = usize::from(r.u8()?);
    if sg_count > MAX_SECURITY_GROUPS {
        return Err(LayoutError("too many security groups"));
    }
    let mut security_groups = Vec::with_capacity(sg_count);
    for _ in 0..sg_count {
        let len = usize::from(r.u8()?);
        let s = std::str::from_utf8(r.take(len)?).map_err(|_| LayoutError("security group"))?;
        security_groups.push(s.to_owned());
    }
    let rule_count = usize::from(r.u8()?);
    if rule_count > MAX_RULES {
        return Err(LayoutError("too many firewall rules"));
    }
    let mut rules = Vec::with_capacity(rule_count);
    for _ in 0..rule_count {
        let flags = r.u8()?;
        if flags & 0x80 != 0 {
            return Err(LayoutError("reserved firewall flag"));
        }
        let direction = if flags & (1 << 0) != 0 {
            Direction::Egress
        } else {
            Direction::Ingress
        };
        let action = if flags & (1 << 1) != 0 {
            Action::Drop
        } else {
            Action::Allow
        };
        let protocol = match (flags >> 2) & 0x03 {
            0 => Protocol::Any,
            1 => Protocol::Tcp,
            2 => Protocol::Udp,
            _ => Protocol::Icmp,
        };
        let ports = if flags & (1 << 4) != 0 {
            let start = r.u16()?;
            let end = r.u16()?;
            Some(PortRange::new(start, end).map_err(|_| LayoutError("firewall ports"))?)
        } else {
            None
        };
        let cidr = if flags & (1 << 5) != 0 {
            let addr = r.address()?;
            let prefix = r.u8()?;
            Some(CidrV4::new(addr, prefix).map_err(|_| LayoutError("firewall cidr"))?)
        } else {
            None
        };
        let comment = if flags & (1 << 6) != 0 {
            let len = usize::from(r.u8()?);
            let s =
                std::str::from_utf8(r.take(len)?).map_err(|_| LayoutError("firewall comment"))?;
            Some(s.to_owned())
        } else {
            None
        };
        rules.push(FirewallRule {
            direction,
            action,
            protocol,
            ports,
            cidr,
            comment,
        });
    }
    let fw = NicFirewall {
        security_groups,
        rules,
    };
    fw.check().map_err(|_| LayoutError("invalid firewall"))?;
    Ok(fw)
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20);
        match self {
            Reply::Opened { name } => {
                out.push(OPENED);
                put_str(&mut out, name);
            }
            Reply::Refused(reason) => out.extend_from_slice(&[REFUSED, reason.code()]),
            Reply::Closed => out.push(CLOSED),
            Reply::Public(key) => {
                out.push(PUBLIC);
                out.extend_from_slice(&key.0);
            }
            Reply::Reached => out.push(REACHED),
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Reply, LayoutError> {
        let mut r = Reader(bytes);
        let reply = match r.u8()? {
            OPENED => {
                let n = usize::from(r.u8()?);
                let name = std::str::from_utf8(r.take(n)?).map_err(|_| LayoutError("name"))?;
                if name.is_empty() || name.len() > crate::names::IFNAMSIZ {
                    return Err(LayoutError("name"));
                }
                Reply::Opened {
                    name: name.to_owned(),
                }
            }
            REFUSED => Reply::Refused(
                Reason::ALL
                    .get(usize::from(r.u8()?))
                    .copied()
                    .ok_or(LayoutError("unknown refusal"))?,
            ),
            CLOSED => Reply::Closed,
            PUBLIC => Reply::Public(r.key()?),
            REACHED => Reply::Reached,
            _ => return Err(LayoutError("unknown reply type")),
        };
        r.end()?;
        Ok(reply)
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.push(u8::try_from(s.len()).unwrap_or(0));
    out.extend_from_slice(s.as_bytes());
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], LayoutError> {
        if self.0.len() < n {
            return Err(LayoutError("short message"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, LayoutError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(LayoutError("short message"))
    }

    fn u16(&mut self) -> Result<u16, LayoutError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| LayoutError("short"))?,
        ))
    }

    fn u64(&mut self) -> Result<u64, LayoutError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| LayoutError("short"))?,
        ))
    }

    fn address(&mut self) -> Result<Ipv4Addr, LayoutError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| LayoutError("short"))?;
        Ok(bytes.into())
    }

    fn key(&mut self) -> Result<Key, LayoutError> {
        self.take(32)?
            .try_into()
            .map(Key)
            .map_err(|_| LayoutError("short"))
    }

    fn vm(&mut self) -> Result<VmId, LayoutError> {
        let n = usize::from(self.u8()?);
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| LayoutError("VM id"))?;
        VmId::new(s).ok_or(LayoutError("not a valid VM id"))
    }

    fn end(&self) -> Result<(), LayoutError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(LayoutError("bytes left over"))
        }
    }
}
