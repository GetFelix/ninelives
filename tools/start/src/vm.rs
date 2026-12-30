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
    /// Failover restart priority (`critical`, `high`, `normal`, `low`) or
    /// failover grace period in seconds, or both. What is `None` is kept.
    Ha {
        priority: Option<String>,
        grace_s: Option<u32>,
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
        Change::Place { machine, spread } => {
            let now = |field: &str| described.body.get(field).and_then(Value::as_str);
            let same = machine.as_deref().is_none_or(|m| now("machine") == Some(m))
                && spread.as_deref().is_none_or(|s| now("spread") == Some(s));
            if same {
                return Err(format!("{vm} says so already"));
            }
        }
        Change::Ha { priority, grace_s } => {
            if grace_s.is_some()
                && described
                    .body
                    .get("machine")
                    .and_then(Value::as_str)
                    .is_some()
            {
                return Err(format!(
                    "{vm} is pinned to a machine and does not fail over; remove machine first"
                ));
            }
            let now_prio = described
                .body
                .get("priority")
                .and_then(Value::as_str)
                .unwrap_or("normal");
            let now_grace = described.body.get("grace_s").and_then(Value::as_u64);
            let same = priority.as_deref().is_none_or(|p| now_prio == p)
                && grace_s.is_none_or(|g| now_grace == Some(u64::from(g)));
            if same {
                return Err(format!("{vm} has those HA settings already"));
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
    if let Change::Ha { priority, grace_s } = change {
        if let Some(priority) = priority {
            fields.insert("priority".to_owned(), priority.as_str().into());
        }
        if let Some(grace_s) = grace_s {
            fields.insert("grace_s".to_owned(), (*grace_s).into());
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

/// Request types for VM lifecycle actions (`plugins/vm-placement/src/body.rs`).
pub const START: &str = "ninelives:vm/start@1";
pub const STOP: &str = "ninelives:vm/stop@1";
pub const RESTART: &str = "ninelives:vm/restart@1";
pub const MIGRATE: &str = "ninelives:vm/migrate@1";

/// Request to start a stopped VM (`ninelives:vm/start@1`).
pub fn start_request(vm: &str) -> Request {
    Request {
        kind: START.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body: serde_json::json!({}),
    }
}

/// Request to stop a running VM (`ninelives:vm/stop@1`).
pub fn stop_request(vm: &str, forced: bool, within_s: Option<u32>) -> Request {
    let body = if forced {
        serde_json::json!({ "how": "forced" })
    } else if let Some(secs) = within_s {
        serde_json::json!({ "how": "clean", "within_s": secs.clamp(1, 3600) })
    } else {
        serde_json::json!({ "how": "clean" })
    };
    Request {
        kind: STOP.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body,
    }
}

/// Request to restart a VM (`ninelives:vm/restart@1`).
pub fn restart_request(vm: &str, forced: bool, within_s: Option<u32>) -> Request {
    let body = if forced {
        serde_json::json!({ "how": "forced" })
    } else if let Some(secs) = within_s {
        serde_json::json!({ "how": "clean", "within_s": secs.clamp(1, 3600) })
    } else {
        serde_json::json!({ "how": "clean" })
    };
    Request {
        kind: RESTART.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body,
    }
}

/// Request to migrate a VM (`ninelives:vm/migrate@1`). `to == None` lets
/// `vm-placement` pick an eligible target machine.
pub fn migrate_request(vm: &str, to: Option<&str>) -> Request {
    let body = match to.map(str::trim).filter(|s| !s.is_empty()) {
        Some(host) => serde_json::json!({ "to": host }),
        None => serde_json::json!({}),
    };
    Request {
        kind: MIGRATE.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body,
    }
}

/// Request to delete a VM (`ninelives:vm/delete@1`), keeping or deleting its
/// volumes.
pub fn delete_request(vm: &str, delete_volumes: bool) -> Request {
    let volumes = if delete_volumes { "delete" } else { "keep" };
    Request {
        kind: ninelives_reader::vms::DELETE.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body: serde_json::json!({ "volumes": volumes }),
    }
}

/// Boot disk source when creating a new VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateDisk {
    /// Allocate a new volume of `size_gib` GiB, optionally seeded from `image`.
    New {
        size_gib: u64,
        image: Option<String>,
        name: Option<String>,
    },
    /// Attach an existing volume by name.
    Existing { volume: String },
}

/// Inputs for creating a VM (`ninelives:vm/create@1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateVm {
    pub name: String,
    pub vcpus: u16,
    pub memory_mib: u32,
    pub disk: CreateDisk,
    pub network: Option<String>,
    pub address: Option<String>,
    pub user: Option<String>,
    pub ssh_key: Option<String>,
    pub machine: Option<String>,
    pub priority: Option<String>,
    pub grace_s: Option<u32>,
    pub start: bool,
}

/// Validates `spec` and builds a `ninelives:vm/create@1` [`Request`].
pub fn create_request(spec: &CreateVm) -> Result<Request, String> {
    let name = spec.name.trim();
    if !ninelives_reader::path::valid_id(name) {
        return Err("VM name must be 1 to 64 lowercase letters, digits, or hyphens".to_owned());
    }
    if spec.vcpus == 0 || spec.vcpus > 64 {
        return Err("vCPUs must be between 1 and 64".to_owned());
    }
    if spec.memory_mib < 128 || spec.memory_mib > 1_048_576 || !spec.memory_mib.is_multiple_of(2) {
        return Err("Memory must be an even number of MiB between 128 and 1048576".to_owned());
    }
    let mut disk_obj = serde_json::Map::new();
    match &spec.disk {
        CreateDisk::New {
            size_gib,
            image,
            name: vol_name,
        } => {
            if *size_gib == 0 || *size_gib > 16_384 {
                return Err("Disk size must be between 1 and 16384 GiB".to_owned());
            }
            disk_obj.insert("size_gib".to_owned(), (*size_gib).into());
            if let Some(img) = image.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                disk_obj.insert("image".to_owned(), img.into());
            }
            if let Some(vname) = vol_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if !ninelives_reader::path::valid_id(vname) {
                    return Err(
                        "Volume name must be 1 to 64 lowercase letters, digits, or hyphens"
                            .to_owned(),
                    );
                }
                disk_obj.insert("name".to_owned(), vname.into());
            }
        }
        CreateDisk::Existing { volume } => {
            let vol = volume.trim();
            if !ninelives_reader::path::valid_id(vol) {
                return Err("Select a valid existing volume name".to_owned());
            }
            disk_obj.insert("volume".to_owned(), vol.into());
        }
    }
    disk_obj.insert("boot".to_owned(), true.into());

    let mut body = serde_json::Map::new();
    body.insert("vcpus".to_owned(), spec.vcpus.into());
    body.insert("memory_mib".to_owned(), spec.memory_mib.into());
    body.insert(
        "disks".to_owned(),
        Value::Array(vec![Value::Object(disk_obj)]),
    );

    if let Some(net) = spec
        .network
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut nic = serde_json::Map::new();
        nic.insert("network".to_owned(), net.into());
        if let Some(addr) = spec
            .address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            addr.parse::<Ipv4Addr>()
                .map_err(|_| format!("IP address “{addr}” is not a valid IPv4 address"))?;
            nic.insert("address".to_owned(), addr.into());
        }
        body.insert("nics".to_owned(), Value::Array(vec![Value::Object(nic)]));
    }

    let user = spec
        .user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ssh_key = spec
        .ssh_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if user.is_some() || ssh_key.is_some() {
        let mut ci = serde_json::Map::new();
        ci.insert("host_name".to_owned(), name.into());
        if let Some(u) = user {
            ci.insert("user".to_owned(), u.into());
        }
        if let Some(k) = ssh_key {
            ci.insert("ssh_keys".to_owned(), Value::Array(vec![k.into()]));
        }
        body.insert("cloud_init".to_owned(), Value::Object(ci));
    }

    let pinned = spec
        .machine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(m) = pinned {
        body.insert("machine".to_owned(), m.into());
    }
    if let Some(p) = spec
        .priority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !matches!(p, "critical" | "high" | "normal" | "low") {
            return Err("Priority must be critical, high, normal, or low".to_owned());
        }
        body.insert("priority".to_owned(), p.into());
    }
    if let Some(g) = spec.grace_s {
        if pinned.is_some() {
            return Err(
                "A VM pinned to a specific machine cannot set a failover grace period".to_owned(),
            );
        }
        if g > 86_400 {
            return Err("Failover grace period must be at most 86400 seconds".to_owned());
        }
        body.insert("grace_s".to_owned(), g.into());
    }
    body.insert("start".to_owned(), spec.start.into());

    Ok(Request {
        kind: ninelives_reader::vms::CREATE.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: Value::Object(body),
    })
}

#[cfg(test)]
mod tests;
