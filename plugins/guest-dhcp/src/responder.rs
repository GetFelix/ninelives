//! What the responder answers on one VLAN (guest-network.md, "The guest
//! DHCP responder"). Pure: a frame in, at most one frame out.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::frame::{self, ArpRequest, Dhcp, FLAG_BROADCAST, Frame, Ignored, Kind, To};

/// The most DNS servers a lease hands out.
pub const MAX_DNS: usize = 3;

/// A VM NIC's lease, as the log holds it (#331).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub mac: [u8; 6],
    pub address: Ipv4Addr,
    /// 8 to 30.
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

/// Why a lease was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseError {
    Mac,
    Prefix,
    /// The address is the subnet's, its broadcast, or the responder's own.
    Address,
    /// The gateway is outside the subnet, or is the lease's own address.
    Gateway,
    Dns,
    /// Two leases name one MAC, or one address.
    Twice,
}

/// The responder on one VLAN: its own address and MAC there, the lease
/// time the compute profile fixes, and the VLAN's leases on this machine.
#[derive(Debug, Clone)]
pub struct Responder {
    ip: Ipv4Addr,
    mac: [u8; 6],
    lease_secs: u32,
    /// Said with every lease, where it isn't Ethernet's 1500.
    mtu: Option<u16>,
    leases: HashMap<[u8; 6], Lease>,
}

impl Responder {
    pub fn new(ip: Ipv4Addr, mac: [u8; 6], lease_secs: u32) -> Self {
        Self {
            ip,
            mac,
            lease_secs: lease_secs.max(60),
            mtu: None,
            leases: HashMap::new(),
        }
    }

    /// On a network whose largest packet is `mtu`.
    #[must_use]
    pub fn with_mtu(mut self, mtu: Option<u16>) -> Self {
        self.mtu = mtu;
        self
    }

    /// Replaces the leases with `leases`, checked whole: one that does not
    /// hold leaves the old ones in place.
    pub fn set_leases(&mut self, leases: Vec<Lease>) -> Result<(), (usize, LeaseError)> {
        let mut by_mac = HashMap::with_capacity(leases.len());
        for (i, l) in leases.into_iter().enumerate() {
            self.check(&l).map_err(|e| (i, e))?;
            if by_mac.values().any(|o: &Lease| o.address == l.address) {
                return Err((i, LeaseError::Twice));
            }
            if by_mac.insert(l.mac, l).is_some() {
                return Err((i, LeaseError::Twice));
            }
        }
        self.leases = by_mac;
        Ok(())
    }

    fn check(&self, l: &Lease) -> Result<(), LeaseError> {
        if l.mac[0] & 1 != 0 || l.mac == [0; 6] {
            return Err(LeaseError::Mac);
        }
        if !(8..=30).contains(&l.prefix) {
            return Err(LeaseError::Prefix);
        }
        let mask = u32::MAX << (32u8.saturating_sub(l.prefix));
        let a = u32::from(l.address);
        let host = a & !mask;
        if host == 0 || host == !mask || l.address == self.ip {
            return Err(LeaseError::Address);
        }
        if let Some(g) = l.gateway
            && (u32::from(g) & mask != a & mask || g == l.address)
        {
            return Err(LeaseError::Gateway);
        }
        if l.dns.len() > MAX_DNS {
            return Err(LeaseError::Dns);
        }
        Ok(())
    }

    /// The answer to a frame from a guest port, if it gets one.
    pub fn answer(&self, bytes: &[u8]) -> Result<Option<Vec<u8>>, Ignored> {
        match frame::parse(bytes)? {
            Frame::Arp(arp) => Ok(self.arp(&arp)),
            Frame::Dhcp(d) => self.dhcp(&d),
        }
    }

    /// ARP for the responder's own address only; a guest renews to it.
    fn arp(&self, a: &ArpRequest) -> Option<Vec<u8>> {
        (a.target_ip == self.ip).then(|| frame::arp_reply(self.mac, self.ip, a))
    }

    fn dhcp(&self, d: &Dhcp) -> Result<Option<Vec<u8>>, Ignored> {
        // The bridge vouches for the frame's source, nothing for chaddr.
        if d.eth_src != d.chaddr {
            return Err(Ignored("chaddr is not the frame's source"));
        }
        // No lease, no answer: silence leaves the guest to another server
        // on the network, which the uplink rules keep away anyway.
        let Some(lease) = self.leases.get(&d.chaddr) else {
            return Ok(None);
        };
        match d.kind {
            Kind::Discover => Ok(Some(self.give(lease, Kind::Offer, d.xid, d.flags))),
            Kind::Request => {
                if d.server.is_some_and(|s| s != self.ip) {
                    // The guest chose another server's offer.
                    return Ok(None);
                }
                let asked = d.requested.unwrap_or(d.ciaddr);
                if asked == lease.address {
                    Ok(Some(self.give(lease, Kind::Ack, d.xid, d.flags)))
                } else {
                    Ok(Some(self.nak(lease, d.xid, d.flags)))
                }
            }
            _ => Ok(None),
        }
    }

    /// An OFFER or ACK of `lease`, to its MAC, whatever the broadcast flag:
    /// a broadcast ACK would pin nothing, and a unicast one to the MAC goes
    /// to the guest's port alone. The flag only says whether the client can
    /// take an IP packet to an address it does not have yet.
    fn give(&self, lease: &Lease, kind: Kind, xid: u32, flags: u16) -> Vec<u8> {
        let ip = if flags & FLAG_BROADCAST != 0 {
            Ipv4Addr::BROADCAST
        } else {
            lease.address
        };
        let mask = u32::MAX << (32u8.saturating_sub(lease.prefix));
        let mut options = vec![
            (54, self.ip.octets().to_vec()),
            (51, self.lease_secs.to_be_bytes().to_vec()),
            (58, (self.lease_secs / 2).to_be_bytes().to_vec()),
            (
                59,
                (self.lease_secs / 8)
                    .saturating_mul(7)
                    .to_be_bytes()
                    .to_vec(),
            ),
            (1, mask.to_be_bytes().to_vec()),
        ];
        if let Some(g) = lease.gateway {
            options.push((3, g.octets().to_vec()));
        }
        if !lease.dns.is_empty() {
            options.push((6, lease.dns.iter().flat_map(|a| a.octets()).collect()));
        }
        if let Some(mtu) = self.mtu {
            options.push((26, mtu.to_be_bytes().to_vec()));
        }
        frame::reply(
            self.mac,
            self.ip,
            To { mac: lease.mac, ip },
            kind,
            xid,
            flags,
            lease.address,
            lease.mac,
            &options,
        )
    }

    fn nak(&self, lease: &Lease, xid: u32, flags: u16) -> Vec<u8> {
        frame::reply(
            self.mac,
            self.ip,
            To {
                mac: lease.mac,
                ip: Ipv4Addr::BROADCAST,
            },
            Kind::Nak,
            xid,
            flags,
            Ipv4Addr::UNSPECIFIED,
            lease.mac,
            &[(54, self.ip.octets().to_vec())],
        )
    }

    /// The unsolicited ACK for `mac`'s lease (guest-network.md, "Guests that
    /// set their own address"): sent when the port has carrier and every
    /// third of the lease time, with an `xid` no client asked for, so a
    /// guest with no DHCP client is pinned to its lease too.
    pub fn announce(&self, mac: [u8; 6], xid: u32) -> Option<Vec<u8>> {
        let lease = self.leases.get(&mac)?;
        Some(self.give(lease, Kind::Ack, xid, 0))
    }

    /// How often to announce: a third of the lease time.
    pub fn announce_every_secs(&self) -> u32 {
        self.lease_secs / 3
    }

    /// The MACs with a lease here.
    pub fn macs(&self) -> impl Iterator<Item = &[u8; 6]> {
        self.leases.keys()
    }

    /// The leases here.
    pub fn leases(&self) -> impl Iterator<Item = &Lease> {
        self.leases.values()
    }
}
