//! What the responder serves on this machine, from the records it reads
//! (guest-leases.md, "The responder's read"): the VMs on the machine's host
//! entry (vm-placement's view), each NIC's lease `lease/<vm>/<nic>` and each
//! lease's network `network/<name>` (ipam's view), made into one set of
//! leases per VLAN with the network's `responder` address.
//!
//! Everything here reads bytes and decides; [`crate::source`] does the
//! reading. A record that doesn't parse is left out and named, never taken
//! for an empty one: the rest of the machine's guests are served all the same.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::Deserialize;

use crate::responder::Lease;

/// The records' format this build reads.
pub const FORMAT: u32 = 1;
/// Most NICs one VM entry may name; vm-qemu takes 16.
pub const MAX_NICS: usize = 64;

/// A NIC's lease as ipam's view has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseRecord {
    /// The NIC has an address on `network`.
    Leased {
        network: String,
        mac: [u8; 6],
        address: Ipv4Addr,
    },
    /// No lease: refused, released, or an empty record.
    None,
}

/// A network as ipam's view has it: what the responder needs of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRecord {
    pub vlan: u16,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub responder: Ipv4Addr,
}

/// One VLAN's part of what is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vlan {
    pub responder: Ipv4Addr,
    pub leases: Vec<Lease>,
}

/// Everything served, by VLAN, and what was left out and why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    pub vlans: BTreeMap<u16, Vlan>,
    pub left_out: Vec<String>,
}

/// Most VMs one host entry lists, as vm-qemu's driver takes it.
pub const MAX_VMS: usize = 4096;

#[derive(Deserialize)]
struct HostEntry {
    format: u32,
    vms: Vec<String>,
}

/// The VMs a host's entry in vm-placement's view lists, sorted, each once.
/// A VM's name is what its keys are made of, so one with a `/` or a `.` in
/// it, or anything else no VM id has, is refused with the entry.
pub fn host_vms(entry: &[u8]) -> Result<Vec<String>, String> {
    let e: HostEntry = serde_json::from_slice(entry).map_err(|e| format!("a host entry: {e}"))?;
    if e.format != FORMAT {
        return Err(format!(
            "host entry format {}, this build reads {FORMAT}",
            e.format
        ));
    }
    if e.vms.len() > MAX_VMS {
        return Err(format!(
            "a host entry of {} VMs, over {MAX_VMS}",
            e.vms.len()
        ));
    }
    // vm-qemu's VmId: 1 to 64 of a-z, 0-9 and '-', not first.
    let ok = |v: &String| {
        !v.is_empty()
            && v.len() <= 64
            && !v.starts_with('-')
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if let Some(bad) = e.vms.iter().find(|v| !ok(v)) {
        return Err(format!("a host entry lists {bad:?}, which is no VM's id"));
    }
    let mut vms = e.vms;
    vms.sort();
    vms.dedup();
    Ok(vms)
}

#[derive(Deserialize)]
struct VmEntry {
    format: u32,
    spec: VmSpec,
}

#[derive(Deserialize)]
struct VmSpec {
    #[serde(default)]
    nics: Vec<serde_json::Value>,
}

/// How many NICs a VM's entry in vm-placement's view names.
pub fn nics(entry: &[u8]) -> Result<usize, String> {
    let e: VmEntry = serde_json::from_slice(entry).map_err(|e| format!("a VM entry: {e}"))?;
    if e.format != FORMAT {
        return Err(format!(
            "VM entry format {}, this build reads {FORMAT}",
            e.format
        ));
    }
    if e.spec.nics.len() > MAX_NICS {
        return Err(format!("{} NICs, over {MAX_NICS}", e.spec.nics.len()));
    }
    Ok(e.spec.nics.len())
}

#[derive(Deserialize)]
struct LeaseWire {
    format: u32,
    network: Option<String>,
    mac: Option<String>,
    address: Option<Ipv4Addr>,
    refused: Option<serde_json::Value>,
}

/// A lease record. An empty one says that there is no lease.
pub fn lease(record: &[u8]) -> Result<LeaseRecord, String> {
    if record.iter().all(u8::is_ascii_whitespace) {
        return Ok(LeaseRecord::None);
    }
    let w: LeaseWire = serde_json::from_slice(record).map_err(|e| format!("a lease: {e}"))?;
    if w.format != FORMAT {
        return Err(format!(
            "lease format {}, this build reads {FORMAT}",
            w.format
        ));
    }
    match (w.network, w.mac, w.address, w.refused) {
        (_, None, None, Some(_)) => Ok(LeaseRecord::None),
        (Some(network), Some(mac), Some(address), None) => {
            let mac = parse_mac(&mac).ok_or(format!("a lease's MAC {mac:?}"))?;
            Ok(LeaseRecord::Leased {
                network,
                mac,
                address,
            })
        }
        _ => Err("a lease with neither an address nor a refusal".to_owned()),
    }
}

#[derive(Deserialize)]
struct NetworkWire {
    format: u32,
    vlan: u16,
    subnet: String,
    gateway: Option<Ipv4Addr>,
    #[serde(default)]
    dns: Vec<Ipv4Addr>,
    responder: Ipv4Addr,
}

/// A network record. None for an empty one: the network was deleted.
pub fn network(record: &[u8]) -> Result<Option<NetworkRecord>, String> {
    if record.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let w: NetworkWire = serde_json::from_slice(record).map_err(|e| format!("a network: {e}"))?;
    if w.format != FORMAT {
        return Err(format!(
            "network format {}, this build reads {FORMAT}",
            w.format
        ));
    }
    let prefix = w
        .subnet
        .split_once('/')
        .and_then(|(_, p)| p.parse::<u8>().ok())
        .filter(|p| (8..=30).contains(p))
        .ok_or(format!("a network's subnet {:?}", w.subnet))?;
    Ok(Some(NetworkRecord {
        vlan: w.vlan,
        prefix,
        gateway: w.gateway,
        dns: w.dns,
        responder: w.responder,
    }))
}

/// One spelling, the one ipam writes: six two-digit hex bytes.
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        let p = parts.next()?;
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// The sets to serve: each lease on its network's VLAN, with the network's
/// prefix, gateway and DNS servers. A lease on a network with no record is
/// left out until the network's record is read; so is one whose network's
/// VLAN is already another network's here, since one tap answers one
/// network. `leases` is keyed by `<vm>/<nic>`.
pub fn assemble(
    leases: &BTreeMap<String, LeaseRecord>,
    networks: &BTreeMap<String, NetworkRecord>,
) -> Wanted {
    let mut wanted = Wanted::default();
    let mut vlan_of: BTreeMap<u16, &str> = BTreeMap::new();
    let mut seen: BTreeSet<([u8; 6], u16)> = BTreeSet::new();
    for (nic, record) in leases {
        let LeaseRecord::Leased {
            network,
            mac,
            address,
        } = record
        else {
            continue;
        };
        let Some(net) = networks.get(network) else {
            wanted
                .left_out
                .push(format!("{nic}: network {network} has no record yet"));
            continue;
        };
        match vlan_of.get(&net.vlan) {
            Some(other) if *other != network.as_str() => {
                wanted.left_out.push(format!(
                    "{nic}: network {network} has VLAN {}, which {other} has too",
                    net.vlan
                ));
                continue;
            }
            _ => {}
        }
        let unicast = mac.first().is_some_and(|b| b & 1 == 0) && *mac != [0; 6];
        if !unicast || !seen.insert((*mac, net.vlan)) {
            wanted.left_out.push(format!(
                "{nic}: its MAC is not one or is another NIC's on VLAN {}",
                net.vlan
            ));
            continue;
        }
        vlan_of.insert(net.vlan, network);
        let vlan = wanted.vlans.entry(net.vlan).or_insert_with(|| Vlan {
            responder: net.responder,
            leases: Vec::new(),
        });
        vlan.leases.push(Lease {
            mac: *mac,
            address: *address,
            prefix: net.prefix,
            gateway: net.gateway,
            dns: net.dns.clone(),
        });
    }
    wanted
}

#[cfg(test)]
mod tests;
