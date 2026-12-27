//! Attaching and detaching: a VM's description with one disk or card more
//! or less, or another size, sent whole as `ninelives:vm/reconfigure@1`
//! (volumes-and-networks.md, "Attaching"). There is no request to attach.
//!
//! Every disk the VM keeps is named by its volume, never made anew, so a
//! disk that the description made goes by the name `vm-placement` gave it.
//! The request names the latest granted request about the VM as `if`, so a
//! change made in between is not undone unseen.

use std::net::Ipv4Addr;

use ninelives_reader::vms::{Described, Disk, RECONFIGURE};
use serde_json::Value;

use crate::typed::Request;

/// One disk or card more or less.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// The volume as a new disk, with the serial the guest sees, if one is
    /// given.
    AttachVolume {
        volume: String,
        serial: Option<String>,
    },
    DetachVolume(String),
    /// A card on the network, asking for `address` on it if one is given
    /// (volumes-and-networks.md, "Networks").
    AttachNetwork {
        network: String,
        address: Option<Ipv4Addr>,
    },
    /// The card on the network.
    DetachNetwork(String),
    /// Who may begin a connection to the VM by its card on `network`, or by
    /// the one card it has (volumes-and-networks.md, "Firewall rules"): these
    /// rules in place of those it had, or with `None` everybody.
    Allow {
        network: Option<String>,
        allow: Option<Vec<String>>,
    },
    /// Another number of vCPUs or of MiB of memory, or both.
    Size {
        vcpus: Option<u16>,
        memory_mib: Option<u32>,
    },
    /// The machine it runs on and no other, or the `spread` that keeps it
    /// apart from its owner's other VMs of that name, or both
    /// (vm-placement.md, "Where a VM goes"). What is `None` is kept.
    Place {
        machine: Option<String>,
        spread: Option<String>,
    },
}

/// `described` as a `reconfigure` names it: every disk by its volume, from
/// `disks`, and the rest as it is. `start` is a create's alone, and
/// `vm-placement` refuses a `reconfigure` with it.
pub fn by_volume(described: &Described, disks: &[Disk]) -> Result<Value, String> {
    let mut body = described.body.clone();
    let Some(fields) = body.as_object_mut() else {
        return Err("the description is not an object".to_owned());
    };
    fields.remove("start");
    fields.insert(
        "disks".to_owned(),
        Value::Array(disks.iter().map(Disk::json).collect()),
    );
    Ok(body)
}

/// The `reconfigure` of VM `vm` that makes `change` to `described`, whose
/// disks are `disks` by volume. Says why when the change can't be made:
/// what is there already or isn't, and the boot disk, which a VM has one of.
pub fn reconfigure(
    vm: &str,
    described: &Described,
    disks: &[Disk],
    change: &Change,
) -> Result<Request, String> {
    let mut disks = disks.to_vec();
    let mut nics: Vec<Value> = described
        .body
        .get("nics")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let on =
        |nic: &Value, network: &str| nic.get("network").and_then(Value::as_str) == Some(network);
    match change {
        Change::AttachVolume { volume, serial } => {
            if disks.iter().any(|d| d.volume == *volume) {
                return Err(format!("{volume} is attached to {vm} already"));
            }
            disks.push(Disk {
                volume: volume.clone(),
                serial: serial.clone(),
                bus: None,
                boot: false,
                read_only: false,
            });
        }
        Change::DetachVolume(volume) => {
            let Some(at) = disks.iter().position(|d| d.volume == *volume) else {
                return Err(format!("{vm} has no disk on {volume}"));
            };
            if disks.get(at).is_some_and(|d| d.boot) {
                return Err(format!(
                    "{volume} is {vm}'s boot disk, and a VM has exactly one; delete {vm} and keep \
                     its volumes, or make it again around another boot disk"
                ));
            }
            disks.remove(at);
        }
        Change::AttachNetwork { network, address } => {
            if nics.iter().any(|nic| on(nic, network)) {
                return Err(format!("{vm} has a card on {network} already"));
            }
            let mut card = serde_json::Map::new();
            card.insert("network".to_owned(), network.as_str().into());
            if let Some(address) = address {
                card.insert("address".to_owned(), address.to_string().into());
            }
            nics.push(Value::Object(card));
        }
        Change::DetachNetwork(network) => {
            let Some(at) = nics.iter().position(|nic| on(nic, network)) else {
                return Err(format!("{vm} has no card on {network}"));
            };
            nics.remove(at);
        }
        Change::Allow { network, allow } => {
            let named = |nic: &Value| network.as_ref().is_none_or(|n| on(nic, n));
            let mut cards = nics.iter_mut().filter(|nic| named(nic));
            let card = match (cards.next(), cards.next(), network) {
                (Some(card), None, _) => card,
                (None, _, Some(network)) => {
                    return Err(format!("{vm} has no card on {network}"));
                }
                (None, _, None) => return Err(format!("{vm} has no card")),
                (_, _, Some(network)) => {
                    return Err(format!(
                        "{vm} has more than one card on {network}: give each its rules in the \
                         description, with fx vm describe and fx vm reconfigure -f"
                    ));
                }
                (_, _, None) => {
                    return Err(format!(
                        "{vm} has more than one card: say which by its network"
                    ));
                }
            };
            let value = allow.as_ref().map(|rules| Value::from(rules.clone()));
            // An `allow` of null is none, as vm-placement reads it.
            if card.get("allow").filter(|a| !a.is_null()) == value.as_ref() {
                return Err(format!("{vm} says so already"));
            }
            if let Some(card) = card.as_object_mut() {
                card.remove("allow");
                card.extend(value.map(|value| ("allow".to_owned(), value)));
            }
        }
        Change::Size { vcpus, memory_mib } => {
            let now = |field: &str| described.body.get(field).and_then(Value::as_u64);
            let same = vcpus.is_none_or(|v| now("vcpus") == Some(u64::from(v)))
                && memory_mib.is_none_or(|m| now("memory_mib") == Some(u64::from(m)));
            if same {
                return Err(format!("{vm} has that size already"));
            }
        }
        Change::Place { machine, spread } => {
            let now = |field: &str| described.body.get(field).and_then(Value::as_str);
            let same = machine.as_deref().is_none_or(|m| now("machine") == Some(m))
                && spread.as_deref().is_none_or(|s| now("spread") == Some(s));
            if same {
                return Err(format!("{vm} says so already"));
            }
        }
    }
    let mut body = by_volume(described, &disks)?;
    let Some(fields) = body.as_object_mut() else {
        return Err("the description is not an object".to_owned());
    };
    if let Change::Size { vcpus, memory_mib } = change {
        if let Some(vcpus) = vcpus {
            fields.insert("vcpus".to_owned(), (*vcpus).into());
        }
        if let Some(memory_mib) = memory_mib {
            fields.insert("memory_mib".to_owned(), (*memory_mib).into());
        }
    }
    if let Change::Place { machine, spread } = change {
        for (field, value) in [("machine", machine), ("spread", spread)] {
            if let Some(value) = value {
                fields.insert(field.to_owned(), value.as_str().into());
            }
        }
    }
    if nics.is_empty() {
        fields.remove("nics");
    } else {
        fields.insert("nics".to_owned(), Value::Array(nics));
    }
    Ok(Request {
        kind: RECONFIGURE.to_owned(),
        key: vm.to_owned(),
        seen: Some(described.seen),
        body,
    })
}

#[cfg(test)]
mod tests;
