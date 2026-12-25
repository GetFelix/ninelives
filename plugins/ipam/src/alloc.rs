//! The controller's step (guest-leases.md, "The controller"). State in,
//! one input record, records out; nothing else, so a replay of the inputs
//! gives the same records (I3).

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::Network;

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
    /// A network's entry, or its deletion.
    Network {
        name: String,
        network: Option<Network>,
    },
    /// A VM's NICs, or its deletion.
    Vm {
        vm: String,
        nics: Option<Vec<NicAsk>>,
    },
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
}

/// A record the step writes to `ipam.leases`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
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

type NicKey = (String, u8);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    network: String,
    mac: [u8; 6],
    address: Ipv4Addr,
    asked: Option<Ipv4Addr>,
}

/// The controller's state: networks, leases, quarantined addresses and the
/// NICs still waiting for a lease.
#[derive(Debug, Clone, Default)]
pub struct Ipam {
    quarantine_ms: u64,
    networks: BTreeMap<String, Network>,
    leases: BTreeMap<NicKey, Held>,
    holders: BTreeMap<(String, Ipv4Addr), NicKey>,
    quarantined: BTreeMap<(String, Ipv4Addr), u64>,
    waiting: BTreeMap<NicKey, NicAsk>,
}

impl Ipam {
    /// A controller that holds a released address for `quarantine_ms` of
    /// the log's time: twice the responder's lease time.
    pub fn new(quarantine_ms: u64) -> Self {
        Self {
            quarantine_ms,
            ..Self::default()
        }
    }

    /// The step: the records `rec` causes, in order.
    pub fn step(&mut self, rec: &Record) -> Vec<Outcome> {
        let mut out = Vec::new();
        let freed = self.expire(rec.at_ms);
        match &rec.input {
            Input::Network { name, network } => {
                match network.as_ref().filter(|n| n.check().is_ok()) {
                    Some(n) => {
                        self.networks.insert(name.clone(), n.clone());
                    }
                    None => {
                        // Leases stay with their NICs until those change;
                        // new ones are refused.
                        self.networks.remove(name);
                    }
                }
                self.retry(rec, &mut out, |ask| ask.network == *name);
            }
            Input::Vm { vm, nics } => {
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
                        })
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
                    if !self.leases.contains_key(&key) {
                        self.allocate(&key, ask, rec, &mut out);
                    }
                }
            }
        }
        if freed {
            self.retry(rec, &mut out, |_| true);
        }
        out
    }

    /// Ends the quarantines that are over at `now`; whether any did.
    fn expire(&mut self, now: u64) -> bool {
        let before = self.quarantined.len();
        self.quarantined.retain(|_, until| *until > now);
        self.quarantined.len() != before
    }

    /// Tries again every waiting NIC that `which` picks, in key order.
    fn retry(&mut self, rec: &Record, out: &mut Vec<Outcome>, which: impl Fn(&NicAsk) -> bool) {
        let picked: Vec<(NicKey, NicAsk)> = self
            .waiting
            .iter()
            .filter(|(_, a)| which(a))
            .map(|(k, a)| (k.clone(), a.clone()))
            .collect();
        for (key, ask) in picked {
            self.waiting.remove(&key);
            self.allocate(&key, &ask, rec, out);
        }
    }

    fn release(&mut self, key: &NicKey, rec: &Record, out: &mut Vec<Outcome>) {
        let Some(h) = self.leases.remove(key) else {
            return;
        };
        self.holders.remove(&(h.network.clone(), h.address));
        let until = rec.at_ms.saturating_add(self.quarantine_ms);
        self.quarantined
            .insert((h.network.clone(), h.address), until);
        out.push(Outcome::Released {
            vm: key.0.clone(),
            nic: key.1,
            network: h.network,
            address: h.address,
            cause: rec.cause.clone(),
        });
    }

    fn allocate(&mut self, key: &NicKey, ask: &NicAsk, rec: &Record, out: &mut Vec<Outcome>) {
        match self.pick(ask) {
            Ok((address, n)) => {
                self.holders
                    .insert((ask.network.clone(), address), key.clone());
                self.leases.insert(
                    key.clone(),
                    Held {
                        network: ask.network.clone(),
                        mac: ask.mac,
                        address,
                        asked: ask.address,
                    },
                );
                out.push(Outcome::Leased {
                    vm: key.0.clone(),
                    nic: key.1,
                    network: ask.network.clone(),
                    mac: ask.mac,
                    address,
                    prefix: n.prefix,
                    gateway: n.gateway,
                    dns: n.dns,
                    cause: rec.cause.clone(),
                });
            }
            Err(reason) => {
                self.waiting.insert(key.clone(), ask.clone());
                out.push(Outcome::Refused {
                    vm: key.0.clone(),
                    nic: key.1,
                    network: ask.network.clone(),
                    reason,
                    cause: rec.cause.clone(),
                });
            }
        }
    }

    /// The address for `ask`, by the controller's rule: the fixed one if it
    /// is free, or else the lowest free address of the pool.
    fn pick(&self, ask: &NicAsk) -> Result<(Ipv4Addr, Network), Refusal> {
        let n = self.networks.get(&ask.network).ok_or(Refusal::NoNetwork)?;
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
            if self.quarantined.contains_key(&(ask.network.clone(), a)) {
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
