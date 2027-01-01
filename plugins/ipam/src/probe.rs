//! Inter-compute VLAN reachability correlation (volumes-and-networks.md, #582).
//!
//! Each compute machine's `nl-guest-dhcp` publishes a [`PROBES`] record naming
//! its own per-boot random token and the peer tokens it heard on each active
//! tagged VLAN (`1..=4094`). Here `ipam` matches those tokens back to machine
//! names and writes one `heard/<network>` entry per tagged-VLAN network in
//! `wl.ipam.out`, emitting nothing when nothing changed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::controller::{NotTaken, Read, To, Written};
use crate::{Network, VLANS};

/// Stream in `system` where `nl-guest-dhcp` publishes what it heard (0019).
pub const PROBES: &str = "inputs.guest-dhcp";
/// Key prefix in `wl.ipam.out` for each network's VLAN reachability record.
pub const HEARD: &str = "heard/";

/// How long a machine's probe report stays fresh before it is dropped as gone
/// (6× `nl-guest-dhcp`'s 30 s heartbeat).
pub const STALE_MS: u64 = 180_000;
/// Maximum number of peers accepted per VLAN in a single report, keeping every
/// step well inside the Wasm fuel budget.
const MAX_PEERS: usize = 1024;
/// Length of a hex-encoded 16-byte probe token.
const TOKEN_HEX_LEN: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportWire {
    format: u32,
    host: String,
    token: String,
    vlans: BTreeMap<u16, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostReport {
    token: String,
    vlans: BTreeMap<u16, BTreeSet<String>>,
    at_ms: u64,
}

/// Correlated VLAN reachability state kept inside [`crate::controller::Controller`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeState {
    clock_ms: u64,
    hosts: BTreeMap<String, HostReport>,
    emitted: BTreeMap<String, Value>,
}

impl ProbeState {
    /// Takes one `inputs.guest-dhcp` record and emits any `heard/<network>`
    /// entries whose reachability changed.
    pub fn record<'a>(
        &mut self,
        read: Read<'_>,
        networks: impl IntoIterator<Item = (&'a str, &'a Network)>,
    ) -> Result<Vec<Written>, NotTaken> {
        let wire: ReportWire = serde_json::from_slice(read.payload)
            .ok()
            .filter(|w: &ReportWire| w.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a VLAN probe report"))?;
        if wire.host.is_empty() || wire.host.len() > 64 || wire.host.contains('/') {
            return Err(NotTaken::Unreadable("its host name isn't valid"));
        }
        if !is_hex_token(&wire.token) {
            return Err(NotTaken::Unreadable("its probe token isn't 32 hex chars"));
        }
        let mut vlans = BTreeMap::new();
        for (vlan, peers) in wire.vlans {
            if !VLANS.contains(&vlan) {
                return Err(NotTaken::Unreadable("its VLAN isn't 1 to 4094"));
            }
            if peers.len() > MAX_PEERS {
                return Err(NotTaken::Unreadable("too many peers in one VLAN report"));
            }
            let mut set = BTreeSet::new();
            for peer in peers {
                if !is_hex_token(&peer) {
                    return Err(NotTaken::Unreadable("a peer token isn't 32 hex chars"));
                }
                if peer != wire.token {
                    set.insert(peer);
                }
            }
            vlans.insert(vlan, set);
        }
        self.clock_ms = self.clock_ms.max(read.at_ms);
        if vlans.is_empty() {
            self.hosts.remove(&wire.host);
        } else {
            self.hosts.insert(
                wire.host,
                HostReport {
                    token: wire.token,
                    vlans,
                    at_ms: self.clock_ms,
                },
            );
        }
        Ok(self.sync(networks))
    }

    /// Reconciles `heard/<network>` entries against the current set of networks
    /// (for example after a network is created, changed, or deleted).
    pub fn sync<'a>(
        &mut self,
        networks: impl IntoIterator<Item = (&'a str, &'a Network)>,
    ) -> Vec<Written> {
        let now = self.clock_ms;
        self.hosts
            .retain(|_, h| now.saturating_sub(h.at_ms) <= STALE_MS);

        let mut active: BTreeMap<&str, u16> = BTreeMap::new();
        for (name, net) in networks {
            if VLANS.contains(&net.vlan) {
                active.insert(name, net.vlan);
            }
        }

        let mut out = Vec::new();

        // Drop `heard/<name>` for networks that no longer exist or no longer
        // use a tagged VLAN.
        let gone: Vec<String> = self
            .emitted
            .keys()
            .filter(|name| !active.contains_key(name.as_str()))
            .cloned()
            .collect();
        for name in gone {
            self.emitted.remove(&name);
            out.push(Written {
                to: To::Out,
                key: format!("{HEARD}{name}"),
                value: None,
            });
        }

        for (name, vlan) in active {
            let participants: Vec<(&str, &HostReport)> = self
                .hosts
                .iter()
                .filter(|(_, rep)| rep.vlans.contains_key(&vlan))
                .map(|(h, rep)| (h.as_str(), rep))
                .collect();
            if participants.is_empty() {
                if self.emitted.remove(name).is_some() {
                    out.push(Written {
                        to: To::Out,
                        key: format!("{HEARD}{name}"),
                        value: None,
                    });
                }
                continue;
            }
            let mut machines = Map::new();
            for &(host, report) in &participants {
                let seen = report.vlans.get(&vlan);
                let mut heard = Vec::new();
                let mut unheard = Vec::new();
                for &(peer, peer_report) in &participants {
                    if peer == host {
                        continue;
                    }
                    if seen.is_some_and(|s| s.contains(&peer_report.token)) {
                        heard.push(peer);
                    } else {
                        unheard.push(peer);
                    }
                }
                machines.insert(
                    host.to_owned(),
                    json!({ "heard": heard, "unheard": unheard }),
                );
            }
            let value = json!({
                "format": 1,
                "vlan": vlan,
                "machines": machines,
            });
            if self.emitted.get(name) != Some(&value) {
                self.emitted.insert(name.to_owned(), value.clone());
                out.push(Written {
                    to: To::Out,
                    key: format!("{HEARD}{name}"),
                    value: Some(value),
                });
            }
        }

        out
    }
}

fn is_hex_token(s: &str) -> bool {
    s.len() == TOKEN_HEX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
