//! Attaching and detaching: a VM's description with one disk or card more
//! or less, or another size, sent whole as `ninelives:vm/reconfigure@1`
//! (volumes-and-networks.md, "Attaching"). There is no request to attach.
//!
//! Every disk the VM keeps is named by its volume, never made anew, so a
//! disk that the description made goes by the name `vm-placement` gave it.
//! The request names the latest granted request about the VM as `if`, so a
//! change made in between is not undone unseen.

use std::net::Ipv4Addr;

use ninelives_reader::vms::{self, Described, Disk, Found, RECONFIGURE};
use ninelives_reader::volumes::Volumes;
use ninelives_reader::walk::{Log, ReadError};
use serde_json::Value;

use crate::typed::{CONTROL, Request};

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
    /// Another number of vCPUs or of MiB of memory, or both.
    Size {
        vcpus: Option<u16>,
        memory_mib: Option<u32>,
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
        Change::Size { vcpus, memory_mib } => {
            let now = |field: &str| described.body.get(field).and_then(Value::as_u64);
            let same = vcpus.is_none_or(|v| now("vcpus") == Some(u64::from(v)))
                && memory_mib.is_none_or(|m| now("memory_mib") == Some(u64::from(m)));
            if same {
                return Err(format!("{vm} has that size already"));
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

/// The `reconfigure` of VM `vm` that makes `change`, from what admission
/// last granted of it, read in `control`.
pub async fn changed<L: Log>(control: &L, vm: &str, change: &Change) -> Result<Request, String> {
    Known::read(control, vm, None).await?.changed(vm, change)
}

/// Whether [`changed`] still makes `shown`, or why not. Its `if` doesn't say:
/// `vm-placement` can refuse a description that admission granted, which is no
/// later request, and one made from what was read before then would bring the
/// refused disks back.
pub async fn still<L: Log>(
    control: &L,
    vm: &str,
    change: &Change,
    shown: &Request,
) -> Result<(), String> {
    match changed(control, vm, change).await? == *shown {
        true => Ok(()),
        false => Err(format!(
            "what was granted of {vm} changed since this was shown"
        )),
    }
}

/// What a change of a VM is made from. A form reads it once, and makes the
/// request anew from it as the person types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub described: Described,
    pub volumes: Volumes,
}

impl Known {
    /// Reads it of `vm`, in `control`. Of volumes that were read before, only
    /// what is new.
    pub async fn read<L: Log>(
        control: &L,
        vm: &str,
        volumes: Option<Volumes>,
    ) -> Result<Known, String> {
        // First, so that the volumes that it made are among those read after it.
        let described = description(control, vm).await?;
        let volumes = match volumes {
            Some(mut volumes) => {
                volumes.more(control).await.map_err(read)?;
                volumes
            }
            None => Volumes::read(control).await.map_err(read)?,
        };
        Ok(Known { described, volumes })
    }

    /// The `reconfigure` of `vm` that makes `change`.
    pub fn changed(&self, vm: &str, change: &Change) -> Result<Request, String> {
        let disks = vms::disks(&self.described, &self.volumes)?;
        reconfigure(vm, &self.described, &disks, change)
    }
}

/// What a read in [`CONTROL`] that failed says.
pub fn read(e: ReadError) -> String {
    format!("read in {CONTROL}: {:#}", ninelives_reader::error::said(e))
}

/// VM `vm`'s description as admission last granted it, or why there is none.
pub async fn description<L: Log>(control: &L, vm: &str) -> Result<vms::Described, String> {
    Ok(match vms::described(control, vm).await.map_err(read)? {
        Found::There(described) => described,
        Found::Deleted { decision } => {
            return Err(format!(
                "VM {vm} was deleted by the decision at wl.admission.out:{decision} in {CONTROL}"
            ));
        }
        Found::Never => {
            return Err(format!(
                "there is no VM {vm}: admission in {CONTROL} granted none, or vm-placement refused it"
            ));
        }
        Found::Unread { from } => {
            return Err(format!(
                "no description of VM {vm} in wl.admission.out in {CONTROL} from offset {from} \
                 on, and what is before was not read"
            ));
        }
    })
}

#[cfg(test)]
mod tests;
