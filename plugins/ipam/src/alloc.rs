//! The controller's step (guest-leases.md, "The controller"). State in,
//! one input record, records out; nothing else, so a replay of the inputs
//! gives the same records (I3).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use std::ops::RangeInclusive;

use crate::{Kind, LAN_VLAN, Network, NetworkError, TUNNELS};

pub mod undo;

/// The input record a decision came from, which `fx why` follows (I4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cause {
    pub stream: String,
    pub offset: u64,
}

/// What one NIC of a VM's entry asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NicAsk {
    pub nic: u8,
    pub mac: [u8; 6],
    pub network: String,
    /// A fixed address, if the NIC asks for one.
    pub address: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A `network/*` request that admission let through: the controller is
    /// the one writer of `network/<name>`, so a VLAN is never two networks',
    /// no two ranges overlap and a network in use keeps its shape.
    Request { name: String, ask: NetworkRequest },
    /// A VM's NICs, or its deletion.
    Vm {
        vm: String,
        nics: Option<Vec<NicAsk>>,
        /// The copy of an app that the VM is a part of.
        copy: Option<String>,
    },
}

/// What a request does. Admission checks a different grant for each, so none
/// does another's work: a create never changes a network that is there, and
/// a change never makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRequest {
    Create(Kind, NetworkAsk),
    /// A network for the app's copy `copy`, as the network `of` is now: its
    /// range, pool and DNS servers, with a number of its own and no gateway.
    Copy {
        of: String,
        copy: String,
    },
    /// The network whole, of the kind it has.
    Change(NetworkAsk),
    Delete,
}

/// A request's body (volumes-and-networks.md, "Networks"). The responder's
/// address is the pool's last: the pool is the range set aside for
/// NineLives, so on a LAN nothing else hands it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAsk {
    pub subnet: Ipv4Addr,
    pub prefix: u8,
    pub pool: (Ipv4Addr, Ipv4Addr),
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// A VLAN named, which needs `network.vlan` and a private network;
    /// without one a private network keeps the one it has, or gets the
    /// lowest free one of the cluster's range.
    pub vlan: Option<u16>,
}

impl NetworkAsk {
    /// The network this describes under the number `vlan`, checked whole.
    pub fn network(&self, kind: Kind, vlan: u16) -> Result<Network, NetworkError> {
        let (first, last) = self.pool;
        if u32::from(first) >= u32::from(last) {
            return Err(NetworkError::Pool);
        }
        let network = Network {
            kind,
            vlan,
            subnet: self.subnet,
            prefix: self.prefix,
            gateway: self.gateway,
            dns: self.dns.clone(),
            pool: (first, Ipv4Addr::from(u32::from(last).saturating_sub(1))),
            responder: last,
            copy: None,
        };
        network.check()?;
        Ok(network)
    }
}

/// Whether `name` may be a network's: 1 to 32 of a-z, 0-9 and -, with no - at
/// either end.
pub fn name_ok(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// One input, with the log's time of it and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub at_ms: u64,
    pub cause: Cause,
    pub input: Input,
}

/// Why a NIC has no lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No such network, or its entry did not check.
    NoNetwork,
    /// The fixed address asked for is not a host of the subnet.
    NotInSubnet,
    /// The fixed address is the gateway's or the responder's.
    Infrastructure,
    /// Another NIC holds the address.
    Taken { vm: String, nic: u8 },
    /// The address was released lately and is not anyone's yet (I1).
    Quarantined,
    /// Another NIC on the network has the MAC.
    MacTaken { vm: String, nic: u8 },
    /// No free address left in the pool.
    PoolFull,
    /// The network is a copy's and the VM isn't part of that copy, or the VM
    /// is a copy's and the network isn't of it: its cable stays out.
    OtherCopy,
}

/// Why a network request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRefusal {
    /// A name not of a-z, 0-9 and -, 1 to 32.
    Name,
    /// The entry does not check.
    Check(NetworkError),
    /// A create, and the name is taken.
    Exists,
    /// A VLAN named for a LAN, which has none.
    LanVlan,
    /// Another network has the VLAN.
    VlanTaken { network: String },
    /// No VLAN of the cluster's range is free.
    NoVlan,
    /// No number for a tunnel is free.
    NoTunnel,
    /// A copy of the LAN, or of a network that is a copy's itself.
    NotCopied,
    /// A change of a copy's network. It is as it was made until it goes.
    IsCopy,
    /// Another network's range overlaps this one's.
    Overlap { network: String },
    /// The cluster has a LAN already.
    LanTaken { network: String },
    /// A NIC holds a lease on it: it can't be deleted, and its VLAN,
    /// subnet and responder can't change, until no NIC does.
    InUse { vm: String, nic: u8 },
    /// No such network to delete.
    NoNetwork,
}

/// A record the step writes to `ipam.leases`, or, for a network, the
/// `network/<name>` entry it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `network/<name>` is written as `network`, or deleted.
    NetworkEntry {
        name: String,
        network: Option<Network>,
        cause: Cause,
    },
    NetworkRefused {
        name: String,
        reason: NetworkRefusal,
        cause: Cause,
    },
    Leased {
        vm: String,
        nic: u8,
        network: String,
        mac: [u8; 6],
        address: Ipv4Addr,
        prefix: u8,
        gateway: Option<Ipv4Addr>,
        dns: Vec<Ipv4Addr>,
        cause: Cause,
    },
    Refused {
        vm: String,
        nic: u8,
        network: String,
        reason: Refusal,
        cause: Cause,
    },
    Released {
        vm: String,
        nic: u8,
        network: String,
        address: Ipv4Addr,
        cause: Cause,
    },
}

/// The cluster's VLANs for private networks unless its settings say
/// otherwise (volumes-and-networks.md).
pub const DEFAULT_VLANS: RangeInclusive<u16> = 3000..=3999;

type NicKey = (String, u8);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    network: String,
    vlan: u16,
    mac: [u8; 6],
    address: Ipv4Addr,
    asked: Option<Ipv4Addr>,
}

/// A NIC with no lease, and why, so a retry that changes nothing writes
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Waiting {
    ask: NicAsk,
    copy: Option<String>,
    reason: Refusal,
}

/// The controller's state: networks, leases, quarantined addresses and the
/// NICs still waiting for a lease.
#[derive(Debug, Clone)]
pub struct Ipam {
    quarantine_ms: u64,
    /// The VLANs a private network gets when none is named.
    vlans: RangeInclusive<u16>,
    networks: BTreeMap<String, Network>,
    leases: BTreeMap<NicKey, Held>,
    holders: BTreeMap<(String, Ipv4Addr), NicKey>,
    /// By VLAN and not by name: a guest's old pin is on the wire, which the
    /// next network on the VLAN has too.
    quarantined: BTreeMap<(u16, Ipv4Addr), u64>,
    waiting: BTreeMap<NicKey, Waiting>,
}

impl Ipam {
    /// A controller that holds a released address for `quarantine_ms` of
    /// the log's time: twice the responder's lease time.
    pub fn new(quarantine_ms: u64) -> Self {
        Self::with_vlans(quarantine_ms, DEFAULT_VLANS)
    }

    /// As [`Ipam::new`], with the cluster's range of VLANs to pick from.
    pub fn with_vlans(quarantine_ms: u64, vlans: RangeInclusive<u16>) -> Self {
        Self {
            quarantine_ms,
            vlans,
            networks: BTreeMap::new(),
            leases: BTreeMap::new(),
            holders: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            waiting: BTreeMap::new(),
        }
    }

    /// The step: the records `rec` causes, in order.
    pub fn step(&mut self, rec: &Record) -> Vec<Outcome> {
        let mut out = Vec::new();
        let freed = self.expire(rec.at_ms);
        match &rec.input {
            Input::Request { name, ask } => match self.request(name, ask) {
                Ok(network) => {
                    out.push(Outcome::NetworkEntry {
                        name: name.clone(),
                        network: network.clone(),
                        cause: rec.cause.clone(),
                    });
                    let old = match &network {
                        Some(n) => self.networks.insert(name.clone(), n.clone()),
                        None => self.networks.remove(name),
                    };
                    if let (Some(old), Some(new)) = (old, network.as_ref())
                        && (old.gateway != new.gateway || old.dns != new.dns)
                    {
                        self.renew(name, new, rec, &mut out);
                    }
                    self.retry(rec, &mut out, |ask| ask.network == *name);
                }
                Err(reason) => out.push(Outcome::NetworkRefused {
                    name: name.clone(),
                    reason,
                    cause: rec.cause.clone(),
                }),
            },
            Input::Vm { vm, nics, copy } => {
                let nics = nics.clone().unwrap_or_default();
                let held: Vec<NicKey> = self
                    .leases
                    .keys()
                    .filter(|(v, _)| v == vm)
                    .cloned()
                    .collect();
                for key in held {
                    let ask = nics.iter().find(|a| a.nic == key.1);
                    let still = self.leases.get(&key).is_some_and(|h| {
                        ask.is_some_and(|a| {
                            a.network == h.network && a.mac == h.mac && a.address == h.asked
                        }) && self
                            .networks
                            .get(&h.network)
                            .is_some_and(|n| n.copy == *copy)
                    });
                    if !still {
                        self.release(&key, rec, &mut out);
                    }
                }
                self.waiting.retain(|(v, _), _| v != vm);
                let mut asks: Vec<&NicAsk> = nics.iter().collect();
                asks.sort_by_key(|a| a.nic);
                for ask in asks {
                    let key = (vm.clone(), ask.nic);
                    // An entry that has a NIC twice gives it one lease, the
                    // first's.
                    if !self.leases.contains_key(&key) && !self.waiting.contains_key(&key) {
                        self.allocate(&key, ask, copy.as_ref(), None, rec, &mut out);
                    }
                }
            }
        }
        // Whatever a NIC waits for on a network, time brings only by the end
        // of a quarantine there. Another network's end is not its moment, so a
        // copy that goes changes nothing for the rest.
        let on: BTreeSet<String> = self
            .networks
            .iter()
            .filter(|(_, n)| freed.contains(&n.vlan))
            .map(|(name, _)| name.clone())
            .collect();
        if !on.is_empty() {
            self.retry(rec, &mut out, |ask| on.contains(&ask.network));
        }
        out
    }

    /// The entry a network request writes, or why it is refused.
    fn request(&self, name: &str, ask: &NetworkRequest) -> Result<Option<Network>, NetworkRefusal> {
        if !name_ok(name) {
            return Err(NetworkRefusal::Name);
        }
        let in_use = self
            .leases
            .iter()
            .find(|(_, h)| h.network == name)
            .map(|((vm, nic), _)| NetworkRefusal::InUse {
                vm: vm.clone(),
                nic: *nic,
            });
        let old = self.networks.get(name);
        let (kind, ask) = match (ask, old) {
            (NetworkRequest::Create(..) | NetworkRequest::Copy { .. }, Some(_)) => {
                return Err(NetworkRefusal::Exists);
            }
            (NetworkRequest::Copy { of, copy }, None) => return self.copied(of, copy).map(Some),
            (NetworkRequest::Change(_), Some(o)) if o.copy.is_some() => {
                return Err(NetworkRefusal::IsCopy);
            }
            (NetworkRequest::Create(kind, ask), None) => (*kind, ask),
            (NetworkRequest::Change(ask), Some(o)) => (o.kind, ask),
            (NetworkRequest::Delete, Some(_)) => return in_use.map_or(Ok(None), Err),
            (NetworkRequest::Change(_) | NetworkRequest::Delete, None) => {
                return Err(NetworkRefusal::NoNetwork);
            }
        };
        let others = || {
            self.networks
                .iter()
                .filter(|(other, _)| other.as_str() != name)
        };
        let vlan = match (kind, ask.vlan, old) {
            (Kind::Lan, None, _) => LAN_VLAN,
            (Kind::Lan, Some(_), _) => return Err(NetworkRefusal::LanVlan),
            (Kind::Private, Some(v), _) => v,
            (Kind::Private, None, Some(o)) => o.vlan,
            (Kind::Private, None, None) => self
                .vlans
                .clone()
                .find(|v| !others().any(|(_, o)| o.vlan == *v))
                .ok_or(NetworkRefusal::NoVlan)?,
        };
        let n = ask.network(kind, vlan).map_err(NetworkRefusal::Check)?;
        if let Some((other, _)) = others().find(|(_, o)| o.kind == Kind::Lan && n.kind == Kind::Lan)
        {
            return Err(NetworkRefusal::LanTaken {
                network: other.clone(),
            });
        }
        if let Some((other, _)) = others().find(|(_, o)| o.vlan == n.vlan) {
            return Err(NetworkRefusal::VlanTaken {
                network: other.clone(),
            });
        }
        if let Some((other, _)) = others().find(|(_, o)| o.copy.is_none() && o.overlaps(&n)) {
            return Err(NetworkRefusal::Overlap {
                network: other.clone(),
            });
        }
        let reshaped = old.is_some_and(|o| {
            o.vlan != n.vlan
                || o.subnet != n.subnet
                || o.prefix != n.prefix
                || o.responder != n.responder
        });
        if reshaped && let Some(r) = in_use {
            return Err(r);
        }
        // A pool or gateway that no longer holds a leased address would
        // leave a lease outside I2.
        if let Some(((vm, nic), _)) = self.leases.iter().find(|(_, h)| {
            h.network == name
                && (n.is_infrastructure(h.address)
                    || (h.asked.is_none()
                        && !(u32::from(n.pool.0)..=u32::from(n.pool.1))
                            .contains(&u32::from(h.address))))
        }) {
            return Err(NetworkRefusal::InUse {
                vm: vm.clone(),
                nic: *nic,
            });
        }
        Ok(Some(n))
    }

    /// The network of the app's copy `copy` that stands for `of`.
    fn copied(&self, of: &str, copy: &str) -> Result<Network, NetworkRefusal> {
        let was = self.networks.get(of).ok_or(NetworkRefusal::NoNetwork)?;
        if was.kind != Kind::Private || was.copy.is_some() {
            return Err(NetworkRefusal::NotCopied);
        }
        // A number whose last network is gone still has its addresses in
        // quarantine, and the next copy of the same app wants the same ones.
        let taken = |v: u16| {
            self.networks.values().any(|o| o.vlan == v)
                || self
                    .quarantined
                    .range((v, Ipv4Addr::UNSPECIFIED)..=(v, Ipv4Addr::BROADCAST))
                    .next()
                    .is_some()
        };
        let n = Network {
            vlan: TUNNELS
                .clone()
                .find(|v| !taken(*v))
                .ok_or(NetworkRefusal::NoTunnel)?,
            gateway: None,
            copy: Some(copy.to_owned()),
            ..was.clone()
        };
        n.check().map_err(NetworkRefusal::Check)?;
        // Two networks of one copy are the same app's, so they are as far
        // apart as the originals, unless one of those was changed in between.
        if let Some((other, _)) = self
            .networks
            .iter()
            .find(|(_, o)| o.copy == n.copy && o.overlaps(&n))
        {
            return Err(NetworkRefusal::Overlap {
                network: other.clone(),
            });
        }
        Ok(n)
    }

    /// Ends the quarantines that are over at `now`, and says on which numbers.
    fn expire(&mut self, now: u64) -> BTreeSet<u16> {
        let mut freed = BTreeSet::new();
        self.quarantined.retain(|(number, _), until| {
            let stays = *until > now;
            if !stays {
                freed.insert(*number);
            }
            stays
        });
        freed
    }

    /// Tries again every waiting NIC that `which` picks, in key order.
    fn retry(&mut self, rec: &Record, out: &mut Vec<Outcome>, which: impl Fn(&NicAsk) -> bool) {
        let picked: Vec<NicKey> = self
            .waiting
            .iter()
            .filter(|(_, w)| which(&w.ask))
            .map(|(k, _)| k.clone())
            .collect();
        for key in picked {
            if let Some(w) = self.waiting.remove(&key) {
                self.allocate(&key, &w.ask, w.copy.as_ref(), Some(&w.reason), rec, out);
            }
        }
    }

    /// Writes the leases on network `name` again, whose gateway or DNS
    /// servers changed: the responder answers with what the lease says.
    fn renew(&self, name: &str, n: &Network, rec: &Record, out: &mut Vec<Outcome>) {
        let held = self.leases.iter().filter(|(_, h)| h.network == name);
        out.extend(held.map(|(key, h)| leased(key, h, n, rec)));
    }

    fn release(&mut self, key: &NicKey, rec: &Record, out: &mut Vec<Outcome>) {
        let Some(h) = self.leases.remove(key) else {
            return;
        };
        self.holders.remove(&(h.network.clone(), h.address));
        let until = rec.at_ms.saturating_add(self.quarantine_ms);
        self.quarantined.insert((h.vlan, h.address), until);
        out.push(Outcome::Released {
            vm: key.0.clone(),
            nic: key.1,
            network: h.network,
            address: h.address,
            cause: rec.cause.clone(),
        });
    }

    /// Leases `ask` an address, or has it wait. `was` is why it waited until
    /// now, which isn't written again.
    fn allocate(
        &mut self,
        key: &NicKey,
        ask: &NicAsk,
        copy: Option<&String>,
        was: Option<&Refusal>,
        rec: &Record,
        out: &mut Vec<Outcome>,
    ) {
        match self.pick(ask, copy) {
            Ok((address, n)) => {
                self.holders
                    .insert((ask.network.clone(), address), key.clone());
                let held = Held {
                    network: ask.network.clone(),
                    vlan: n.vlan,
                    mac: ask.mac,
                    address,
                    asked: ask.address,
                };
                out.push(leased(key, &held, &n, rec));
                self.leases.insert(key.clone(), held);
            }
            Err(reason) => {
                if was != Some(&reason) {
                    out.push(Outcome::Refused {
                        vm: key.0.clone(),
                        nic: key.1,
                        network: ask.network.clone(),
                        reason: reason.clone(),
                        cause: rec.cause.clone(),
                    });
                }
                let ask = ask.clone();
                let copy = copy.cloned();
                self.waiting
                    .insert(key.clone(), Waiting { ask, copy, reason });
            }
        }
    }

    /// The address for `ask`, by the controller's rule: the fixed one if it
    /// is free, or else the lowest free address of the pool.
    fn pick(&self, ask: &NicAsk, copy: Option<&String>) -> Result<(Ipv4Addr, Network), Refusal> {
        let n = self.networks.get(&ask.network).ok_or(Refusal::NoNetwork)?;
        // Both ways: nobody else gets into a copy, and nothing of a copy gets
        // out by a card on another network (K1).
        if n.copy.as_ref() != copy {
            return Err(Refusal::OtherCopy);
        }
        if let Some((key, _)) = self
            .leases
            .iter()
            .find(|(_, h)| h.network == ask.network && h.mac == ask.mac)
        {
            return Err(Refusal::MacTaken {
                vm: key.0.clone(),
                nic: key.1,
            });
        }
        let free = |a: Ipv4Addr| -> Result<(), Refusal> {
            if let Some((vm, nic)) = self.holders.get(&(ask.network.clone(), a)) {
                return Err(Refusal::Taken {
                    vm: vm.clone(),
                    nic: *nic,
                });
            }
            if self.quarantined.contains_key(&(n.vlan, a)) {
                return Err(Refusal::Quarantined);
            }
            Ok(())
        };
        if let Some(a) = ask.address {
            if !n.is_host(a) {
                return Err(Refusal::NotInSubnet);
            }
            if n.is_infrastructure(a) {
                return Err(Refusal::Infrastructure);
            }
            free(a)?;
            return Ok((a, n.clone()));
        }
        let (lo, hi) = (u32::from(n.pool.0), u32::from(n.pool.1));
        (lo..=hi)
            .map(Ipv4Addr::from)
            .find(|a| free(*a).is_ok())
            .map(|a| (a, n.clone()))
            .ok_or(Refusal::PoolFull)
    }
}

fn leased(key: &NicKey, h: &Held, n: &Network, rec: &Record) -> Outcome {
    Outcome::Leased {
        vm: key.0.clone(),
        nic: key.1,
        network: h.network.clone(),
        mac: h.mac,
        address: h.address,
        prefix: n.prefix,
        gateway: n.gateway,
        dns: n.dns.clone(),
        cause: rec.cause.clone(),
    }
}
