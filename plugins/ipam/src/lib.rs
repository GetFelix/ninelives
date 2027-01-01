//! NineLives' IPAM controller (docs/components/guest-leases.md): guest
//! address leases decided as a pure step over the networks and the VMs'
//! entries, read in log order, so a replay gives the same leases (I3).
//!
//! - [`Network`]: a network's subnet, pool and addresses, checked.
//! - [`body`]: the bodies of the requests about networks, which admission
//!   checks before the controller reads them.
//! - [`alloc::Ipam`]: the controller's state and its step: an input record
//!   in, the lease, refusal and release records it causes out.
//!
//! - [`controller::Controller`]: the same over the records of the streams it
//!   reads and writes, which `system/controllers` makes a felixd workload of.

#![deny(unsafe_code)]

pub mod alloc;
pub mod body;
pub mod controller;
pub mod probe;

use std::net::Ipv4Addr;
use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

/// What a network is (volumes-and-networks.md, "Two kinds").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// VMs on it reach each other and nobody else: through the machines'
    /// tunnel, or in a VLAN.
    Private,
    /// The network the machines themselves are on; at most one a cluster.
    Lan,
}

/// The number a network has inside: `0` for the LAN, [`VLANS`] for a VLAN,
/// [`TUNNELS`] for a tunnel. 4095 is never used.
pub const LAN_VLAN: u16 = 0;

/// The numbers of VLANs, which are what the switches know them by, so
/// somebody names one. A copy's network never has one: it has its original's
/// MAC addresses, which a switch with one table for all VLANs would mix up.
pub const VLANS: RangeInclusive<u16> = 1..=4094;

/// The numbers of networks that go through the tunnel. Nobody names one.
pub const TUNNELS: RangeInclusive<u16> = 4096..=u16::MAX;

/// A range of addresses, written as its first and how many bits all of it share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    first: Ipv4Addr,
    prefix: u8,
}

impl Range {
    /// `192.168.1.192/26`, with no bits after the prefix.
    pub fn read(text: &str) -> Option<Self> {
        let (first, prefix) = text.split_once('/')?;
        let range = Self {
            first: first.parse().ok()?,
            prefix: prefix.parse().ok().filter(|p| (8..=32).contains(p))?,
        };
        let canonical = range.to_string() == text;
        (canonical && u32::from(range.first) & !range.mask() == 0).then_some(range)
    }

    fn mask(self) -> u32 {
        u32::MAX << (32u8.saturating_sub(self.prefix))
    }

    pub fn holds(self, a: Ipv4Addr) -> bool {
        u32::from(a) & self.mask() == u32::from(self.first)
    }
}

impl std::fmt::Display for Range {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.first, self.prefix)
    }
}

/// A network (guest-leases.md, "A network"), as its desired entry has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub kind: Kind,
    pub vlan: u16,
    pub subnet: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// The first and last address the controller hands out.
    pub pool: (Ipv4Addr, Ipv4Addr),
    /// The guest DHCP responder's address.
    pub responder: Ipv4Addr,
    /// The copy of an app that the network belongs to
    /// (copies-and-undo.md, "Cut off"). It may have its original's range,
    /// has no way out, and takes only VMs of that copy.
    pub copy: Option<String>,
}

/// Why a network entry was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkError {
    Vlan,
    /// A prefix outside 8 to 30, or host bits set in the subnet.
    Subnet,
    /// The gateway or the responder is not a host of the subnet, or they
    /// are one address.
    Address,
    /// The pool is not inside the subnet's hosts, runs backwards, or holds
    /// the gateway or the responder.
    Pool,
    /// More than three DNS servers.
    Dns,
    /// A copy's network with a gateway, or one that isn't private.
    Copy,
}

impl Network {
    fn mask(&self) -> u32 {
        u32::MAX << (32u8.saturating_sub(self.prefix))
    }

    /// Whether `a` is a host of the subnet: inside it, and neither its own
    /// address nor its broadcast.
    pub fn is_host(&self, a: Ipv4Addr) -> bool {
        let mask = self.mask();
        let a = u32::from(a);
        a & mask == u32::from(self.subnet) && a & !mask != 0 && a & !mask != !mask
    }

    /// Whether `a` is the gateway's or the responder's.
    pub fn is_infrastructure(&self, a: Ipv4Addr) -> bool {
        Some(a) == self.gateway || a == self.responder
    }

    /// Whether two networks' subnets share an address.
    pub fn overlaps(&self, other: &Network) -> bool {
        let shorter = self.prefix.min(other.prefix);
        let mask = u32::MAX << (32u8.saturating_sub(shorter));
        u32::from(self.subnet) & mask == u32::from(other.subnet) & mask
    }

    /// Checks the entry whole.
    pub fn check(&self) -> Result<(), NetworkError> {
        let vlan_ok = match self.kind {
            Kind::Lan => self.vlan == LAN_VLAN,
            Kind::Private => {
                TUNNELS.contains(&self.vlan) || (self.copy.is_none() && VLANS.contains(&self.vlan))
            }
        };
        if self.copy.is_some() && (self.kind != Kind::Private || self.gateway.is_some()) {
            return Err(NetworkError::Copy);
        }
        if !vlan_ok {
            return Err(NetworkError::Vlan);
        }
        if !(8..=30).contains(&self.prefix) || u32::from(self.subnet) & !self.mask() != 0 {
            return Err(NetworkError::Subnet);
        }
        let gateway_ok = self
            .gateway
            .is_none_or(|g| self.is_host(g) && g != self.responder);
        if !self.is_host(self.responder) || !gateway_ok {
            return Err(NetworkError::Address);
        }
        let (lo, hi) = self.pool;
        let holds = |a: Ipv4Addr| (u32::from(lo)..=u32::from(hi)).contains(&u32::from(a));
        if !self.is_host(lo)
            || !self.is_host(hi)
            || lo > hi
            || holds(self.responder)
            || self.gateway.is_some_and(holds)
        {
            return Err(NetworkError::Pool);
        }
        if self.dns.len() > 3 {
            return Err(NetworkError::Dns);
        }
        Ok(())
    }
}
