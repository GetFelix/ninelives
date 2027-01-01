//! The controller's step (guest-leases.md, "The controller"). State in,
//! one input record, records out; nothing else, so a replay of the inputs
//! gives the same records (I3).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use std::ops::Bound;

use serde::{Deserialize, Serialize};

use crate::{Kind, LAN_VLAN, Network, NetworkError, Range, TUNNELS, VLANS};

pub mod undo;

/// The input record a decision came from, which `fx why` follows (I4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cause {
    pub stream: String,
    pub offset: u64,
}

/// What one NIC of a VM's entry asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// No such network, or its entry did not check.
    NoNetwork,
    /// The fixed address asked for is not a host of the subnet.
    NotInSubnet,
    /// The fixed address is outside the LAN's pool. A machine knows a guest's
    /// address there by the range it is from.
    NotInPool,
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
    /// No number for a tunnel is free.
    NoTunnel,
    /// There are [`MAX_NETWORKS`] already.
    Full,
    /// A copy of the LAN, or of a network that is a copy's itself.
    NotCopied,
    /// A change of a copy's network. It is as it was made until it goes.
    IsCopy,
    /// Another network's range overlaps this one's.
    Overlap { network: String },
    /// No range is set aside for guests on the machines' own network, so no
    /// machine takes any there.
    NoLan,
    /// A LAN whose pool isn't in one of the ranges that are.
    LanRange { ranges: Vec<Range> },
    /// The cluster has a LAN already.
    LanTaken { network: String },
    /// A NIC is on it: it can't be deleted, and its number can't change, until
    /// none is. One that waits for an address is on it too, since its VM has the
    /// number. The subnet and the responder can't change while one has a lease.
    InUse { vm: String, nic: u8 },
    /// No such network to delete.
    NoNetwork,
    /// It has a VLAN, and no request takes it back into the tunnel. Only
    /// [`undo`] says so.
    HasVlan,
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
    /// There is no such card any more, and nothing was released: its lease went to
    /// another place with it, or it had none.
    Vacant { vm: String, nic: u8 },
}

type NicKey = (String, u8);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Held {
    network: String,
    vlan: u16,
    mac: [u8; 6],
    address: Ipv4Addr,
    asked: Option<Ipv4Addr>,
}

/// A NIC with no lease, and why, so a retry that changes nothing writes
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Waiting {
    ask: NicAsk,
    copy: Option<String>,
    reason: Refusal,
}

/// Who has what on one network.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct On {
    addresses: BTreeMap<Ipv4Addr, NicKey>,
    macs: BTreeMap<[u8; 6], NicKey>,
    /// Every address of the pool below this one is leased, kept or in quarantine, so
    /// nobody has to look there: past the pool's end once it is full, or each
    /// NIC that waits would walk all of it. Not known if there is none.
    full_below: Option<Ipv4Addr>,
    /// On a copy's network, the address that each card had on the original when
    /// the copy was made. The copy's cards have the same MAC addresses. Nobody
    /// else is given one of these.
    kept: BTreeMap<[u8; 6], Ipv4Addr>,
}

/// How many NICs that waited are tried again in one step. A workload's step has
/// a limit, and one that runs out stops the controller for everybody.
const BATCH: usize = 100;
/// The most networks there can be. Each request looks at all of them, for the
/// numbers and the ranges, and has to stay far within the fuel of one step: a
/// step that runs out stops the controller for everybody.
pub const MAX_NETWORKS: usize = 4096;

/// The controller's state: networks, leases, quarantined addresses and the
/// NICs still waiting for a lease.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipam {
    quarantine_ms: u64,
    /// The ranges set aside for guests on the machines' own network, as every
    /// machine's image has them.
    lan: Vec<Range>,
    networks: BTreeMap<String, Network>,
    leases: BTreeMap<NicKey, Held>,
    /// The leases again, by network, so that a step looks only at its own
    /// network's: a workload's step has a limit.
    on: BTreeMap<String, On>,
    /// By VLAN and not by name: a guest's old pin is on the wire, which the
    /// next network on the VLAN has too.
    quarantined: BTreeMap<(u16, Ipv4Addr), u64>,
    waiting: BTreeMap<NicKey, Waiting>,
    /// The same by network.
    waits: BTreeMap<String, BTreeSet<NicKey>>,
    /// The networks whose NICs are being tried again, and the last that was.
    due: BTreeMap<String, Option<NicKey>>,
    /// The network that had the last try. The next one is another's, so that
    /// none of them keeps the others from theirs.
    turn: String,
}

impl Ipam {
    /// A controller that holds a released address for `quarantine_ms` of
    /// the log's time: twice the responder's lease time.
    pub fn new(quarantine_ms: u64) -> Self {
        Self {
            quarantine_ms,
            lan: Vec::new(),
            networks: BTreeMap::new(),
            leases: BTreeMap::new(),
            on: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            waiting: BTreeMap::new(),
            waits: BTreeMap::new(),
            due: BTreeMap::new(),
            turn: String::new(),
        }
    }

    /// Holds an address that is released from here on for `quarantine_ms`.
    pub fn set_quarantine(&mut self, quarantine_ms: u64) {
        self.quarantine_ms = quarantine_ms;
    }

    /// The ranges that a LAN's pool may be from, from here on.
    pub fn set_lan(&mut self, ranges: &[Range]) {
        if self.lan != ranges {
            self.lan = ranges.to_vec();
        }
    }

    /// The network of that name.
    pub fn network(&self, name: &str) -> Option<&Network> {
        self.networks.get(name)
    }

    /// Every network currently defined, in name order.
    pub fn networks(&self) -> impl Iterator<Item = (&str, &Network)> {
        self.networks.iter().map(|(name, net)| (name.as_str(), net))
    }

    /// The NICs of `vm` that have a lease or wait for one.
    pub fn nics(&self, vm: &str) -> Vec<u8> {
        let from = (vm.to_owned(), 0);
        let to = (vm.to_owned(), u8::MAX);
        let leased = self
            .leases
            .range(from.clone()..=to.clone())
            .map(|(k, _)| k.1);
        let waits = self.waiting.range(from..=to).map(|(k, _)| k.1);
        let all: BTreeSet<u8> = leased.chain(waits).collect();
        all.into_iter().collect()
    }

    /// How many networks there are, leases, addresses in quarantine and NICs
    /// that wait.
    pub fn counts(&self) -> [usize; 4] {
        [
            self.networks.len(),
            self.leases.len(),
            self.quarantined.len(),
            self.waiting.len(),
        ]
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
                    match network {
                        Some(n) => {
                            if let NetworkRequest::Copy { of, .. } = ask {
                                let kept = self.held_on(of);
                                self.on.entry(name.clone()).or_default().kept = kept;
                            }
                            self.networks.insert(name.clone(), n)
                        }
                        None => {
                            self.on.remove(name);
                            self.networks.remove(name)
                        }
                    };
                    // Its pool may begin lower now.
                    if let Some(on) = self.on.get_mut(name) {
                        on.full_below = None;
                    }
                    self.due(name);
                }
                Err(reason) => out.push(Outcome::NetworkRefused {
                    name: name.clone(),
                    reason,
                    cause: rec.cause.clone(),
                }),
            },
            Input::Vm { vm, nics, copy } => {
                let mut nics = nics.clone().unwrap_or_default();
                nics.sort_by_key(|a| a.nic);
                // An entry that has a NIC twice gives it one lease, the first's.
                nics.dedup_by_key(|a| a.nic);
                let all = (vm.clone(), 0)..=(vm.clone(), u8::MAX);
                let held = self.leases.range(all.clone()).map(|(k, _)| k.clone());
                let held: Vec<NicKey> = held.collect();
                let mut moved = Vec::new();
                for key in held {
                    // A card is known by its MAC address. Its place is another once
                    // one before it is gone.
                    let still = self.leases.get(&key).and_then(|h| {
                        let network = self.networks.get(&h.network)?;
                        let card = nics.iter().find(|a| {
                            a.network == h.network && a.mac == h.mac && a.address == h.asked
                        });
                        card.filter(|_| network.copy == *copy).map(|a| a.nic)
                    });
                    match still {
                        Some(nic) if nic == key.1 => {}
                        Some(nic) => moved.push((key, nic)),
                        None => self.release(&key, rec, &mut out),
                    }
                }
                // Where nothing may be left, for which nothing else says so.
                let mut left: Vec<NicKey> = moved.iter().map(|(key, _)| key.clone()).collect();
                let moved: Vec<(u8, Held)> = moved
                    .into_iter()
                    .filter_map(|(key, nic)| Some((nic, self.leases.remove(&key)?)))
                    .collect();
                for (nic, held) in moved {
                    self.put(&(vm.clone(), nic), held, rec, &mut out);
                }
                let waited = self.waiting.range(all).map(|(k, _)| k.clone());
                let waited: Vec<NicKey> = waited.collect();
                for key in &waited {
                    self.stop_waiting(key);
                }
                for ask in &nics {
                    let key = (vm.clone(), ask.nic);
                    if !self.leases.contains_key(&key) {
                        self.allocate(&key, ask, copy.as_ref(), None, rec, &mut out);
                    }
                }
                left.extend(waited);
                left.retain(|k| !self.leases.contains_key(k) && !self.waiting.contains_key(k));
                out.extend(
                    left.into_iter()
                        .map(|(vm, nic)| Outcome::Vacant { vm, nic }),
                );
            }
        }
        // Whatever a NIC waits for on a network, time brings only by the end
        // of a quarantine there. Another network's end is not its moment, so a
        // copy that goes changes nothing for the rest.
        if !freed.is_empty() {
            let on = |name: &&String| {
                let n = self.networks.get(*name);
                n.is_some_and(|n| freed.contains(&n.vlan))
            };
            let on: Vec<String> = self.waits.keys().filter(on).cloned().collect();
            on.iter().for_each(|name| self.due(name));
        }
        self.retry(rec, &mut out);
        out
    }

    /// The entry a network request writes, or why it is refused.
    fn request(&self, name: &str, ask: &NetworkRequest) -> Result<Option<Network>, NetworkRefusal> {
        if !name_ok(name) {
            return Err(NetworkRefusal::Name);
        }
        let on = self.on.get(name);
        let in_use = on.and_then(|on| on.addresses.values().min()).map(used);
        // Not one that has its cable out there, a copy's or another's.
        let waits = self.waits.get(name).and_then(|keys| {
            let on = |key: &&NicKey| {
                let waiting = self.waiting.get(key);
                waiting.is_some_and(|w| w.reason != Refusal::OtherCopy)
            };
            keys.iter().find(on)
        });
        let on_it = || in_use.clone().or_else(|| waits.map(used));
        let old = self.networks.get(name);
        let (kind, ask) = match (ask, old) {
            (NetworkRequest::Create(..) | NetworkRequest::Copy { .. }, Some(_)) => {
                return Err(NetworkRefusal::Exists);
            }
            (NetworkRequest::Create(..) | NetworkRequest::Copy { .. }, None)
                if self.networks.len() >= MAX_NETWORKS =>
            {
                return Err(NetworkRefusal::Full);
            }
            (NetworkRequest::Copy { of, copy }, None) => return self.copied(of, copy).map(Some),
            (NetworkRequest::Change(_), Some(o)) if o.copy.is_some() => {
                return Err(NetworkRefusal::IsCopy);
            }
            (NetworkRequest::Create(kind, ask), None) => (*kind, ask),
            (NetworkRequest::Change(ask), Some(o)) => (o.kind, ask),
            (NetworkRequest::Delete, Some(_)) => return on_it().map_or(Ok(None), Err),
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
            (Kind::Private, Some(v), _) if !VLANS.contains(&v) => {
                return Err(NetworkRefusal::Check(NetworkError::Vlan));
            }
            (Kind::Private, Some(v), _) => v,
            (Kind::Private, None, Some(o)) => o.vlan,
            (Kind::Private, None, None) => self.free_tunnel()?,
        };
        let n = ask.network(kind, vlan).map_err(NetworkRefusal::Check)?;
        if n.kind == Kind::Lan {
            if self.lan.is_empty() {
                return Err(NetworkRefusal::NoLan);
            }
            // The responder's is the last, after the pool.
            if !self
                .lan
                .iter()
                .any(|r| r.holds(n.pool.0) && r.holds(n.responder))
            {
                return Err(NetworkRefusal::LanRange {
                    ranges: self.lan.clone(),
                });
            }
        }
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
        if old.is_some_and(|o| o.vlan != n.vlan)
            && let Some(r) = on_it()
        {
            return Err(r);
        }
        let reshaped = old.is_some_and(|o| {
            o.subnet != n.subnet || o.prefix != n.prefix || o.responder != n.responder
        });
        if reshaped && let Some(r) = in_use {
            return Err(r);
        }
        // A pool or gateway that no longer holds a leased address would
        // leave a lease outside I2.
        let stranded = |a: &Ipv4Addr, key: &NicKey| {
            n.is_infrastructure(*a)
                || (!(n.pool.0..=n.pool.1).contains(a)
                    && (n.kind == Kind::Lan
                        || self.leases.get(key).is_some_and(|h| h.asked.is_none())))
        };
        if let Some(key) = on.and_then(|on| {
            let held = on.addresses.iter().filter(|(a, key)| stranded(a, key));
            held.map(|(_, key)| key).min()
        }) {
            return Err(used(key));
        }
        Ok(Some(n))
    }

    /// The network of the app's copy `copy` that stands for `of`.
    fn copied(&self, of: &str, copy: &str) -> Result<Network, NetworkRefusal> {
        let was = self.networks.get(of).ok_or(NetworkRefusal::NoNetwork)?;
        if was.kind != Kind::Private || was.copy.is_some() {
            return Err(NetworkRefusal::NotCopied);
        }
        let n = Network {
            vlan: self.free_tunnel()?,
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

    /// The address that each card on `network` has, by MAC address.
    fn held_on(&self, network: &str) -> BTreeMap<[u8; 6], Ipv4Addr> {
        let macs = self.on.get(network).into_iter().flat_map(|on| &on.macs);
        macs.filter_map(|(mac, key)| Some((*mac, self.leases.get(key)?.address)))
            .collect()
    }

    /// The lowest number of a tunnel that no network has. One whose last
    /// network is gone may still have addresses in quarantine, and who makes a
    /// network again, or the next copy of an app, wants the same ones.
    fn free_tunnel(&self) -> Result<u16, NetworkRefusal> {
        let numbers: BTreeSet<u16> = self.networks.values().map(|n| n.vlan).collect();
        let quarantined = |v: u16| {
            let of = (v, Ipv4Addr::UNSPECIFIED)..=(v, Ipv4Addr::BROADCAST);
            self.quarantined.range(of).next().is_some()
        };
        let free = |v: &u16| !numbers.contains(v) && !quarantined(*v);
        TUNNELS.clone().find(free).ok_or(NetworkRefusal::NoTunnel)
    }

    /// Ends the quarantines that are over at `now`, and says on which numbers.
    fn expire(&mut self, now: u64) -> BTreeSet<u16> {
        // By number, the lowest address that is free again.
        let mut freed: BTreeMap<u16, Ipv4Addr> = BTreeMap::new();
        self.quarantined.retain(|(number, address), until| {
            let stays = *until > now;
            if !stays {
                freed.entry(*number).or_insert(*address);
            }
            stays
        });
        if !freed.is_empty() {
            for (name, on) in &mut self.on {
                let number = self.networks.get(name).map(|n| n.vlan);
                if let Some(address) = number.and_then(|n| freed.get(&n)) {
                    on.full_below = on.full_below.map(|below| below.min(*address));
                }
            }
        }
        freed.into_keys().collect()
    }

    /// Every NIC that waits on `network` is to be tried again.
    fn due(&mut self, network: &str) {
        if self.waits.contains_key(network) {
            self.due.insert(network.to_owned(), None);
        }
    }

    /// Tries NICs that are due again: [`BATCH`] of them, one of each network after
    /// the other, and each network's in key order. The rest has its turn at the
    /// next records.
    fn retry(&mut self, rec: &Record, out: &mut Vec<Outcome>) {
        for _ in 0..BATCH {
            let after = (Bound::Excluded(self.turn.as_str()), Bound::Unbounded);
            let next = self.due.range::<str, _>(after).next();
            let Some((network, last)) = next.or_else(|| self.due.first_key_value()) else {
                return;
            };
            let (network, last) = (network.clone(), last.clone());
            self.due.remove(&network);
            self.turn.clone_from(&network);
            let after = last.map_or(Bound::Unbounded, Bound::Excluded);
            let next = self.waits.get(&network);
            let next = next.and_then(|keys| keys.range((after, Bound::Unbounded)).next());
            // None is the end of this network's.
            let Some(key) = next.cloned() else {
                continue;
            };
            if let Some(w) = self.stop_waiting(&key) {
                self.allocate(&key, &w.ask, w.copy.as_ref(), Some(&w.reason), rec, out);
            }
            self.due.insert(network, Some(key));
        }
    }

    fn stop_waiting(&mut self, key: &NicKey) -> Option<Waiting> {
        let w = self.waiting.remove(key)?;
        if let Some(keys) = self.waits.get_mut(&w.ask.network) {
            keys.remove(key);
            if keys.is_empty() {
                self.waits.remove(&w.ask.network);
            }
        }
        Some(w)
    }

    fn release(&mut self, key: &NicKey, rec: &Record, out: &mut Vec<Outcome>) {
        let Some(h) = self.leases.remove(key) else {
            return;
        };
        if let Some(on) = self.on.get_mut(&h.network) {
            on.addresses.remove(&h.address);
            on.macs.remove(&h.mac);
            if on.addresses.is_empty() && on.kept.is_empty() {
                self.on.remove(&h.network);
            }
        }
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

    /// Writes down `held` as what the NIC `key` has.
    fn put(&mut self, key: &NicKey, held: Held, rec: &Record, out: &mut Vec<Outcome>) {
        let on = self.on.entry(held.network.clone()).or_default();
        on.addresses.insert(held.address, key.clone());
        on.macs.insert(held.mac, key.clone());
        out.push(Outcome::Leased {
            vm: key.0.clone(),
            nic: key.1,
            network: held.network.clone(),
            mac: held.mac,
            address: held.address,
            cause: rec.cause.clone(),
        });
        self.leases.insert(key.clone(), held);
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
            Ok((address, vlan, lowest)) => {
                // It was the lowest that is free.
                if lowest {
                    let on = self.on.entry(ask.network.clone()).or_default();
                    on.full_below = Some(address);
                }
                let held = Held {
                    network: ask.network.clone(),
                    vlan,
                    mac: ask.mac,
                    address,
                    asked: ask.address,
                };
                self.put(key, held, rec, out);
            }
            Err(reason) => {
                if reason == Refusal::PoolFull
                    && let Some(n) = self.networks.get(&ask.network)
                {
                    let past = Ipv4Addr::from(u32::from(n.pool.1).saturating_add(1));
                    self.on.entry(ask.network.clone()).or_default().full_below = Some(past);
                }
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
                let keys = self.waits.entry(ask.network.clone()).or_default();
                keys.insert(key.clone());
                self.waiting
                    .insert(key.clone(), Waiting { ask, copy, reason });
            }
        }
    }

    /// The address for `ask`, by the controller's rule: the fixed one if it
    /// is free, on a copy's network the one that the original of the card had, or
    /// else the lowest free address of the pool. With it, the network's number, and
    /// whether it was that lowest.
    fn pick(&self, ask: &NicAsk, copy: Option<&String>) -> Result<(Ipv4Addr, u16, bool), Refusal> {
        let n = self.networks.get(&ask.network).ok_or(Refusal::NoNetwork)?;
        // Both ways: nobody else gets into a copy, and nothing of a copy gets
        // out by a card on another network (K1).
        if n.copy.as_ref() != copy {
            return Err(Refusal::OtherCopy);
        }
        let none = On::default();
        let on = self.on.get(&ask.network).unwrap_or(&none);
        if let Some((vm, nic)) = on.macs.get(&ask.mac) {
            return Err(Refusal::MacTaken {
                vm: vm.clone(),
                nic: *nic,
            });
        }
        if let Some(a) = ask.address {
            if !n.is_host(a) {
                return Err(Refusal::NotInSubnet);
            }
            if n.is_infrastructure(a) {
                return Err(Refusal::Infrastructure);
            }
            if n.kind == Kind::Lan && !(n.pool.0..=n.pool.1).contains(&a) {
                return Err(Refusal::NotInPool);
            }
            if let Some((vm, nic)) = on.addresses.get(&a) {
                return Err(Refusal::Taken {
                    vm: vm.clone(),
                    nic: *nic,
                });
            }
            if self.quarantined.contains_key(&(n.vlan, a)) {
                return Err(Refusal::Quarantined);
            }
            return Ok((a, n.vlan, false));
        }
        // The guest of a copy finds the address it had, and so do the others that
        // know it by that.
        let free = |a: &Ipv4Addr| {
            !on.addresses.contains_key(a) && !self.quarantined.contains_key(&(n.vlan, *a))
        };
        if let Some(a) = on.kept.get(&ask.mac).filter(|a| free(a)) {
            return Ok((*a, n.vlan, false));
        }
        // The lowest address that is in neither list. Both are in order, so
        // each is walked once.
        let (first, hi) = n.pool;
        let lo = on.full_below.unwrap_or(first).max(first);
        if lo > hi {
            return Err(Refusal::PoolFull);
        }
        let mut leased = on.addresses.range(lo..=hi).map(|(a, _)| *a).peekable();
        let quarantined = self.quarantined.range((n.vlan, lo)..=(n.vlan, hi));
        let mut quarantined = quarantined.map(|((_, a), _)| *a).peekable();
        let kept: BTreeSet<Ipv4Addr> = on.kept.values().copied().collect();
        for a in (u32::from(lo)..=u32::from(hi)).map(Ipv4Addr::from) {
            let held = leased.next_if_eq(&a).is_some();
            let waits = quarantined.next_if_eq(&a).is_some();
            if !held && !waits && !kept.contains(&a) {
                return Ok((a, n.vlan, true));
            }
        }
        Err(Refusal::PoolFull)
    }
}

fn used((vm, nic): &NicKey) -> NetworkRefusal {
    NetworkRefusal::InUse {
        vm: vm.clone(),
        nic: *nic,
    }
}
