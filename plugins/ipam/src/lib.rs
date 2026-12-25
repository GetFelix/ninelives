//! NineLives' IPAM controller (docs/components/guest-leases.md): guest
//! address leases decided as a pure step over the networks and the VMs'
//! entries, read in log order, so a replay gives the same leases (I3).
//!
//! - [`Network`]: a network's subnet, pool and addresses, checked.
//! - [`alloc::Ipam`]: the controller's state and its step: an input record
//!   in, the lease, refusal and release records it causes out.
//!
//! The workload around it, reading the streams and writing
//! `ipam.leases`, comes with felixd's workload runtime.

#![deny(unsafe_code)]

pub mod alloc;

use std::net::Ipv4Addr;

/// A network (guest-leases.md, "A network"), as its desired entry has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub vlan: u16,
    pub subnet: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// The first and last address the controller hands out.
    pub pool: (Ipv4Addr, Ipv4Addr),
    /// The guest DHCP responder's address.
    pub responder: Ipv4Addr,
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

    /// Checks the entry whole.
    pub fn check(&self) -> Result<(), NetworkError> {
        if !(1..=4094).contains(&self.vlan) {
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
