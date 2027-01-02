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

/// Selects one NIC of a VM, either by 0-based index or by its network name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NicSelector {
    Index(usize),
    Network(String),
}

/// One ordered per-NIC firewall rule (#340).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRuleSpec {
    pub direction: String,
    pub action: String,
    pub protocol: String,
    pub ports: Option<String>,
    pub cidr: Option<String>,
    pub comment: Option<String>,
}

impl FirewallRuleSpec {
    /// Converts this rule into its JSON representation for `vm/reconfigure@1`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("direction".to_owned(), self.direction.as_str().into());
        obj.insert("action".to_owned(), self.action.as_str().into());
        obj.insert("protocol".to_owned(), self.protocol.as_str().into());
        if let Some(ports) = &self.ports {
            obj.insert("ports".to_owned(), ports.as_str().into());
        }
        if let Some(cidr) = &self.cidr {
            obj.insert("cidr".to_owned(), cidr.as_str().into());
        }
        if let Some(comment) = &self.comment {
            obj.insert("comment".to_owned(), comment.as_str().into());
        }
        Value::Object(obj)
    }
}

/// Mutation to per-NIC firewall rules or named security groups (#340).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallOp {
    AddRule(FirewallRuleSpec),
    RemoveRule(usize),
    AddGroup(String),
    RemoveGroup(String),
    Clear { all_nics: bool },
}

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
    /// Per-NIC firewall rule or security group change (#340).
    Firewall {
        nic: NicSelector,
        op: FirewallOp,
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
    reconfigure_with_if(vm, described, disks, change, None)
}

/// Like [`reconfigure`], with an explicit optimistic-concurrency `if` offset
/// when `seen_override` is `Some`; otherwise uses `described.seen`.
pub fn reconfigure_with_if(
    vm: &str,
    described: &Described,
    disks: &[Disk],
    change: &Change,
    seen_override: Option<u64>,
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
            if disks.iter().any(|d| !d.image && d.volume == *volume) {
                return Err(format!("{volume} is attached to {vm} already"));
            }
            disks.push(Disk {
                volume: volume.clone(),
                image: false,
                serial: serial.clone(),
                bus: None,
                boot: false,
                read_only: false,
            });
        }
        Change::DetachVolume(volume) => {
            let Some(at) = disks.iter().position(|d| !d.image && d.volume == *volume) else {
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
        Change::Firewall { nic, op } => {
            apply_firewall_op(vm, &mut nics, nic, op)?;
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
        seen: Some(seen_override.unwrap_or(described.seen)),
        body,
    })
}

fn select_nic(vm: &str, nics: &[Value], selector: &NicSelector) -> Result<usize, String> {
    if nics.is_empty() {
        return Err(format!("{vm} has no network cards"));
    }
    match selector {
        NicSelector::Index(i) => {
            if *i < nics.len() {
                Ok(*i)
            } else {
                Err(format!(
                    "{vm} has {} network card(s); NIC index {i} is out of range",
                    nics.len()
                ))
            }
        }
        NicSelector::Network(net) => nics
            .iter()
            .position(|n| n.get("network").and_then(Value::as_str) == Some(net.as_str()))
            .ok_or_else(|| format!("{vm} has no network card on {net}")),
    }
}

fn apply_firewall_op(
    vm: &str,
    nics: &mut [Value],
    selector: &NicSelector,
    op: &FirewallOp,
) -> Result<(), String> {
    if let FirewallOp::Clear { all_nics: true } = op {
        if nics.is_empty() {
            return Err(format!("{vm} has no network cards"));
        }
        let mut changed = false;
        for nic in nics.iter_mut() {
            if let Some(obj) = nic.as_object_mut() {
                let had_fw = obj
                    .remove("firewall")
                    .and_then(|v| v.as_array().map(|a| !a.is_empty()))
                    .unwrap_or(false);
                let had_sg = obj
                    .remove("security_groups")
                    .and_then(|v| v.as_array().map(|a| !a.is_empty()))
                    .unwrap_or(false);
                changed |= had_fw || had_sg;
            }
        }
        if !changed {
            return Err(format!(
                "{vm} already has no firewall rules or security groups"
            ));
        }
        return Ok(());
    }

    let idx = select_nic(vm, nics, selector)?;
    let Some(obj) = nics.get_mut(idx).and_then(Value::as_object_mut) else {
        return Err(format!("{vm}'s NIC {idx} is not an object"));
    };
    match op {
        FirewallOp::AddRule(rule) => {
            let mut list = obj
                .get("firewall")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if list.len() >= 64 {
                return Err(format!("{vm}'s NIC {idx} already has 64 firewall rules"));
            }
            list.push(rule.to_json());
            obj.insert("firewall".to_owned(), Value::Array(list));
        }
        FirewallOp::RemoveRule(rule_idx) => {
            let mut list = obj
                .get("firewall")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if *rule_idx >= list.len() {
                return Err(format!(
                    "{vm}'s NIC {idx} has {} firewall rule(s); rule index {rule_idx} is out of range",
                    list.len()
                ));
            }
            list.remove(*rule_idx);
            if list.is_empty() {
                obj.remove("firewall");
            } else {
                obj.insert("firewall".to_owned(), Value::Array(list));
            }
        }
        FirewallOp::AddGroup(group) => {
            if !ninelives_reader::path::valid_id(group) {
                return Err(
                    "a security group name is 1 to 64 of a-z, 0-9 and '-', starting with a letter or digit"
                        .to_owned(),
                );
            }
            let mut list: Vec<Value> = obj
                .get("security_groups")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if list.iter().any(|v| v.as_str() == Some(group.as_str())) {
                return Err(format!(
                    "{vm}'s NIC {idx} already has security group {group}"
                ));
            }
            if list.len() >= 16 {
                return Err(format!("{vm}'s NIC {idx} already has 16 security groups"));
            }
            list.push(Value::String(group.clone()));
            obj.insert("security_groups".to_owned(), Value::Array(list));
        }
        FirewallOp::RemoveGroup(group) => {
            let mut list: Vec<Value> = obj
                .get("security_groups")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let Some(pos) = list.iter().position(|v| v.as_str() == Some(group.as_str())) else {
                return Err(format!(
                    "{vm}'s NIC {idx} does not have security group {group}"
                ));
            };
            list.remove(pos);
            if list.is_empty() {
                obj.remove("security_groups");
            } else {
                obj.insert("security_groups".to_owned(), Value::Array(list));
            }
        }
        FirewallOp::Clear { all_nics: false } => {
            let had_fw = obj
                .remove("firewall")
                .and_then(|v| v.as_array().map(|a| !a.is_empty()))
                .unwrap_or(false);
            let had_sg = obj
                .remove("security_groups")
                .and_then(|v| v.as_array().map(|a| !a.is_empty()))
                .unwrap_or(false);
            if !had_fw && !had_sg {
                return Err(format!(
                    "{vm}'s NIC {idx} already has no firewall rules or security groups"
                ));
            }
        }
        FirewallOp::Clear { all_nics: true } => {}
    }
    Ok(())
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

/// One disk of an imported VM (`ninelives:vm/create@1`, vm-import.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportDisk {
    pub size_gib: u32,
    /// Image library name (`<namespace>/<name>`), or `None` for an all-zero disk.
    pub image: Option<String>,
    /// `"virtio"`, `"scsi"`, or `"sata"`.
    pub bus: String,
    pub boot: bool,
}

/// One NIC of an imported VM (`ninelives:vm/create@1`, vm-import.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportNic {
    pub network: String,
    pub mac: Option<String>,
    pub address: Option<Ipv4Addr>,
}

/// Provenance carried as `body.from` on an imported VM (`vm-import.md`, #341).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportFrom {
    /// `"proxmox"` or `"ovf"`.
    pub kind: String,
    pub id: Option<String>,
    pub name: Option<String>,
    pub taken: Option<i64>,
    pub sha256: Option<String>,
    pub file: Option<String>,
    pub differs: Vec<String>,
    pub stays: Vec<String>,
}

/// Inputs for creating an imported VM (`ninelives:vm/create@1`, `start: false`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportVm {
    pub name: String,
    pub vcpus: u16,
    pub memory_mib: u32,
    /// `"uefi"` or `"bios"`.
    pub firmware: String,
    pub disks: Vec<ImportDisk>,
    pub nics: Vec<ImportNic>,
    pub from: ImportFrom,
}

/// Validates `spec` and builds a `ninelives:vm/create@1` [`Request`] for an
/// imported VM with `start: false` (invariant N6) and `from` provenance.
pub fn import_request(spec: &ImportVm) -> Result<Request, String> {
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
    if !matches!(spec.firmware.as_str(), "uefi" | "bios") {
        return Err(format!("firmware {:?} must be uefi or bios", spec.firmware));
    }
    if spec.disks.is_empty() || spec.disks.len() > 8 {
        return Err("an imported VM must have 1 to 8 disks".to_owned());
    }
    if spec.disks.iter().filter(|d| d.boot).count() != 1 {
        return Err("an imported VM must have exactly one boot disk".to_owned());
    }
    if spec.nics.len() > 4 {
        return Err("an imported VM may have at most 4 NICs".to_owned());
    }
    if !matches!(spec.from.kind.as_str(), "proxmox" | "ovf") {
        return Err(format!(
            "from.kind {:?} must be proxmox or ovf",
            spec.from.kind
        ));
    }

    let mut disks = Vec::with_capacity(spec.disks.len());
    for d in &spec.disks {
        if d.size_gib == 0 || d.size_gib > 65_536 {
            return Err("disk size_gib must be between 1 and 65536".to_owned());
        }
        if !matches!(d.bus.as_str(), "virtio" | "scsi" | "sata") {
            return Err(format!(
                "disk bus {:?} must be virtio, scsi, or sata",
                d.bus
            ));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("size_gib".to_owned(), d.size_gib.into());
        if let Some(img) = &d.image {
            obj.insert("image".to_owned(), img.as_str().into());
        }
        if d.bus != "virtio" {
            obj.insert("bus".to_owned(), d.bus.as_str().into());
        }
        if d.boot {
            obj.insert("boot".to_owned(), true.into());
        }
        disks.push(Value::Object(obj));
    }

    let mut nics = Vec::with_capacity(spec.nics.len());
    for n in &spec.nics {
        if !ninelives_reader::path::valid_id(&n.network) {
            return Err(format!("NIC network {:?} is not a valid name", n.network));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("network".to_owned(), n.network.as_str().into());
        if let Some(mac) = &n.mac {
            obj.insert("mac".to_owned(), mac.as_str().into());
        }
        if let Some(addr) = n.address {
            obj.insert("address".to_owned(), addr.to_string().into());
        }
        nics.push(Value::Object(obj));
    }

    let mut from = serde_json::Map::new();
    from.insert("kind".to_owned(), spec.from.kind.as_str().into());
    if let Some(id) = &spec.from.id {
        from.insert("id".to_owned(), id.as_str().into());
    }
    if let Some(was) = &spec.from.name {
        from.insert("name".to_owned(), was.as_str().into());
    }
    if let Some(taken) = spec.from.taken {
        from.insert("taken".to_owned(), taken.into());
    }
    if let Some(sha256) = &spec.from.sha256 {
        from.insert("sha256".to_owned(), sha256.as_str().into());
    }
    if let Some(file) = &spec.from.file {
        from.insert("file".to_owned(), file.as_str().into());
    }
    if !spec.from.differs.is_empty() {
        from.insert(
            "differs".to_owned(),
            Value::Array(
                spec.from
                    .differs
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    if !spec.from.stays.is_empty() {
        from.insert(
            "stays".to_owned(),
            Value::Array(
                spec.from
                    .stays
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
    }

    let mut body = serde_json::Map::new();
    body.insert("vcpus".to_owned(), spec.vcpus.into());
    body.insert("memory_mib".to_owned(), spec.memory_mib.into());
    if spec.firmware != "uefi" {
        body.insert("firmware".to_owned(), spec.firmware.as_str().into());
    }
    body.insert("start".to_owned(), false.into());
    body.insert("disks".to_owned(), Value::Array(disks));
    if !nics.is_empty() {
        body.insert("nics".to_owned(), Value::Array(nics));
    }
    body.insert("from".to_owned(), Value::Object(from));

    Ok(Request {
        kind: ninelives_reader::vms::CREATE.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: Value::Object(body),
    })
}

/// Typed request kinds for volume snapshots, VM staging clones, and backups.
pub const VOLUME_SNAPSHOT: &str = "ninelives:volume/snapshot@1";
pub const VOLUME_ROLLBACK: &str = "ninelives:volume/rollback@1";
pub const VOLUME_DELETE_SNAPSHOT: &str = "ninelives:volume/delete-snapshot@1";
pub const VM_COPY: &str = "ninelives:vm/copy@1";
pub const BACKUP_NOW: &str = "ninelives:backup/now@1";
pub const BACKUP_SCHEDULE: &str = "ninelives:backup/schedule@1";

fn snapshot_request(kind: &str, volume: &str, snap_name: &str) -> Result<Request, String> {
    let volume = volume.trim();
    let snap = snap_name.trim();
    if !ninelives_reader::path::valid_id(volume) {
        return Err(format!("Volume name “{volume}” is not valid"));
    }
    if !ninelives_reader::path::valid_id(snap) {
        return Err(format!(
            "Snapshot name “{snap}” must be 1..=64 characters of a-z, 0-9, and -"
        ));
    }
    Ok(Request {
        kind: kind.to_owned(),
        key: volume.to_owned(),
        seen: None,
        body: serde_json::json!({ "name": snap }),
    })
}

/// Builds `ninelives:volume/snapshot@1` for one volume.
pub fn volume_snapshot_request(volume: &str, snap_name: &str) -> Result<Request, String> {
    snapshot_request(VOLUME_SNAPSHOT, volume, snap_name)
}

/// Builds `ninelives:volume/rollback@1` for one volume.
pub fn volume_rollback_request(volume: &str, snap_name: &str) -> Result<Request, String> {
    snapshot_request(VOLUME_ROLLBACK, volume, snap_name)
}

/// Builds `ninelives:volume/delete-snapshot@1` for one volume.
pub fn volume_delete_snapshot_request(volume: &str, snap_name: &str) -> Result<Request, String> {
    snapshot_request(VOLUME_DELETE_SNAPSHOT, volume, snap_name)
}

/// Builds `ninelives:vm/copy@1` to clone `source_vm` into an instant staging
/// copy `new_vm_name` that expires at Unix timestamp `ends_unix_s`.
pub fn vm_copy_request(
    copy_name: &str,
    source_vm: &str,
    new_vm_name: &str,
    ends_unix_s: u64,
    vcpus: Option<u16>,
    memory_mib: Option<u32>,
) -> Result<Request, String> {
    let copy_name = copy_name.trim();
    let source_vm = source_vm.trim();
    let new_vm_name = new_vm_name.trim();
    if !ninelives_reader::path::valid_id(copy_name) {
        return Err("Copy name must be 1..=64 characters of a-z, 0-9, and -".to_owned());
    }
    if !ninelives_reader::path::valid_id(source_vm) {
        return Err(format!("Source VM “{source_vm}” is not valid"));
    }
    if !ninelives_reader::path::valid_id(new_vm_name) {
        return Err("Clone VM name must be 1..=64 characters of a-z, 0-9, and -".to_owned());
    }
    if ends_unix_s == 0 {
        return Err("Expiry timestamp must be in the future".to_owned());
    }
    let mut entry = serde_json::Map::new();
    entry.insert("of".to_owned(), source_vm.into());
    if let Some(v) = vcpus {
        if v == 0 || v > 128 {
            return Err("vCPUs must be between 1 and 128".to_owned());
        }
        entry.insert("vcpus".to_owned(), v.into());
    }
    if let Some(m) = memory_mib {
        if !(128..=1_048_576).contains(&m) {
            return Err("Memory must be between 128 MiB and 1 TiB".to_owned());
        }
        entry.insert("memory_mib".to_owned(), m.into());
    }
    let mut vms = serde_json::Map::new();
    vms.insert(new_vm_name.to_owned(), Value::Object(entry));
    Ok(Request {
        kind: VM_COPY.to_owned(),
        key: copy_name.to_owned(),
        seen: None,
        body: serde_json::json!({
            "ends": ends_unix_s,
            "vms": Value::Object(vms),
        }),
    })
}

/// Builds `ninelives:backup/now@1` for one VM.
pub fn backup_now_request(vm: &str) -> Result<Request, String> {
    let vm = vm.trim();
    if !ninelives_reader::path::valid_id(vm) {
        return Err(format!("VM name “{vm}” is not valid"));
    }
    Ok(Request {
        kind: BACKUP_NOW.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body: serde_json::json!({}),
    })
}

/// Builds `ninelives:backup/schedule@1` to enable a retention schedule.
pub fn backup_schedule_request(
    vm: &str,
    every_s: u64,
    keep_last: u32,
    keep_daily: u32,
    keep_weekly: u32,
    keep_monthly: u32,
) -> Result<Request, String> {
    let vm = vm.trim();
    if !ninelives_reader::path::valid_id(vm) {
        return Err(format!("VM name “{vm}” is not valid"));
    }
    if !(3_600..=31_622_400).contains(&every_s) {
        return Err("Backup interval must be between 1 hour and 1 year".to_owned());
    }
    if keep_last == 0 && keep_daily == 0 && keep_weekly == 0 && keep_monthly == 0 {
        return Err(
            "At least one retention count (last/daily/weekly/monthly) must be > 0".to_owned(),
        );
    }
    Ok(Request {
        kind: BACKUP_SCHEDULE.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body: serde_json::json!({
            "every_s": every_s,
            "keep": {
                "last": keep_last,
                "daily": keep_daily,
                "weekly": keep_weekly,
                "monthly": keep_monthly,
            }
        }),
    })
}

/// Builds `ninelives:backup/schedule@1` (`{"off": true}`) to disable scheduled backups.
pub fn backup_disable_request(vm: &str) -> Result<Request, String> {
    let vm = vm.trim();
    if !ninelives_reader::path::valid_id(vm) {
        return Err(format!("VM name “{vm}” is not valid"));
    }
    Ok(Request {
        kind: BACKUP_SCHEDULE.to_owned(),
        key: vm.to_owned(),
        seen: None,
        body: serde_json::json!({ "off": true }),
    })
}

/// Typed request kinds for apps, volumes, and networks.
pub const APP_STOP: &str = "ninelives:app/stop@1";
pub const VOLUME_CREATE: &str = "ninelives:volume/create@1";
pub const VOLUME_GROW: &str = "ninelives:volume/grow@1";
pub const VOLUME_DELETE: &str = "ninelives:volume/delete@1";
pub const NETWORK_CREATE: &str = "ninelives:network/create@1";
pub const NETWORK_DELETE: &str = "ninelives:network/delete@1";

/// Builds `ninelives:app/stop@1` for one deployed app.
pub fn app_stop_request(app: &str) -> Result<Request, String> {
    let app = app.trim();
    if !ninelives_reader::path::valid_id(app) {
        return Err(format!(
            "App name “{app}” must be 1..=64 characters of a-z, 0-9, and -"
        ));
    }
    Ok(Request {
        kind: APP_STOP.to_owned(),
        key: app.to_owned(),
        seen: None,
        body: serde_json::json!({}),
    })
}

/// Parameters for `ninelives:volume/create@1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateVolume {
    pub name: String,
    pub size_gib: u32,
    pub copies: u8,
    pub image: Option<String>,
    pub from: Option<String>,
    pub machine: Option<String>,
    pub storage: Option<String>,
    pub lun: Option<u16>,
}

/// Builds `ninelives:volume/create@1` with client-side validation matching
/// admission's `nl_vm_placement::body::VolumeAsk` rules.
pub fn volume_create_request(spec: &CreateVolume) -> Result<Request, String> {
    let name = spec.name.trim();
    if !ninelives_reader::path::valid_id(name) {
        return Err("Volume name must be 1..=64 characters of a-z, 0-9, and -".to_owned());
    }
    if spec.size_gib == 0 || spec.size_gib > 65_536 {
        return Err("Size must be between 1 and 65536 GiB".to_owned());
    }
    if !matches!(spec.copies, 1 | 2) {
        return Err("Copies must be 1 (local) or 2 (replicated)".to_owned());
    }
    let image = spec
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let from = spec
        .from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let machine = spec
        .machine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let storage = spec
        .storage
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if image.is_some() && from.is_some() {
        return Err("Choose either an image or a source snapshot, not both".to_owned());
    }
    if let Some(storage_name) = storage {
        if !ninelives_reader::path::valid_id(storage_name) {
            return Err(format!("Storage box name “{storage_name}” is not valid"));
        }
        if machine.is_some() || image.is_some() || from.is_some() || spec.copies != 1 {
            return Err(
                "A volume on a storage box takes no placement host, image, snapshot, or copies > 1"
                    .to_owned(),
            );
        }
        if spec.lun.is_some_and(|l| l >= 1 << 14) {
            return Err("iSCSI LUN must be between 0 and 16383".to_owned());
        }
    } else if spec.lun.is_some() {
        return Err("LUN requires selecting an iSCSI storage box".to_owned());
    }
    if let Some(img) = image {
        let valid_img = img
            .split_once('/')
            .is_some_and(|(ns, item)| !ns.is_empty() && !item.is_empty() && !item.contains('/'));
        if !valid_img {
            return Err(
                "Image must be formatted as namespace/name (e.g. system/ubuntu)".to_owned(),
            );
        }
    }
    if let Some(snap) = from {
        let valid_snap = snap.split_once('/').is_some_and(|(v, s)| {
            ninelives_reader::path::valid_id(v) && ninelives_reader::path::valid_id(s)
        });
        if !valid_snap {
            return Err("Source snapshot must be formatted as volume/snapshot".to_owned());
        }
    }
    let mut body = serde_json::Map::new();
    body.insert("size_gib".to_owned(), spec.size_gib.into());
    if spec.copies != 1 {
        body.insert("copies".to_owned(), spec.copies.into());
    }
    if let Some(img) = image {
        body.insert("image".to_owned(), img.into());
    }
    if let Some(snap) = from {
        body.insert("from".to_owned(), snap.into());
    }
    if let Some(machine) = machine {
        if !ninelives_reader::path::valid_id(machine) {
            return Err(format!("Machine name “{machine}” is not valid"));
        }
        body.insert("on".to_owned(), serde_json::json!({ "machine": machine }));
    }
    if let Some(storage_name) = storage {
        let mut on = serde_json::json!({ "name": storage_name });
        if let (Some(lun), Some(map)) = (spec.lun, on.as_object_mut()) {
            map.insert("lun".to_owned(), lun.into());
        }
        body.insert("storage".to_owned(), on);
    }
    Ok(Request {
        kind: VOLUME_CREATE.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: Value::Object(body),
    })
}

/// Builds `ninelives:volume/grow@1` to expand a volume to `size_gib`.
pub fn volume_grow_request(name: &str, size_gib: u32) -> Result<Request, String> {
    let name = name.trim();
    if !ninelives_reader::path::valid_id(name) {
        return Err(format!("Volume name “{name}” is not valid"));
    }
    if size_gib == 0 || size_gib > 65_536 {
        return Err("New size must be between 1 and 65536 GiB".to_owned());
    }
    Ok(Request {
        kind: VOLUME_GROW.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: serde_json::json!({ "size_gib": size_gib }),
    })
}

/// Builds `ninelives:volume/delete@1` for one volume.
pub fn volume_delete_request(name: &str) -> Result<Request, String> {
    let name = name.trim();
    if !ninelives_reader::path::valid_id(name) {
        return Err(format!("Volume name “{name}” is not valid"));
    }
    Ok(Request {
        kind: VOLUME_DELETE.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: serde_json::json!({}),
    })
}

/// Parameters for `ninelives:network/create@1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateNetwork {
    pub name: String,
    pub kind: String,
    pub subnet: String,
    pub pool_first: String,
    pub pool_last: String,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub vlan: Option<u16>,
}

fn valid_network_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Builds `ninelives:network/create@1` with client-side validation matching
/// admission's `nl_ipam::body::create` rules.
pub fn network_create_request(spec: &CreateNetwork) -> Result<Request, String> {
    let name = spec.name.trim();
    if !valid_network_name(name) {
        return Err(
            "Network name must be 1..=32 characters of a-z, 0-9, and -, with no - at either end"
                .to_owned(),
        );
    }
    let kind = spec.kind.trim();
    if !matches!(kind, "private" | "lan") {
        return Err("Network kind must be private or lan".to_owned());
    }
    let subnet = spec.subnet.trim();
    let Some((net_ip, prefix_str)) = subnet.split_once('/') else {
        return Err("Subnet must be an IPv4 CIDR like 10.20.0.0/24".to_owned());
    };
    let net_addr: Ipv4Addr = net_ip
        .parse()
        .map_err(|_| "Subnet must be an IPv4 CIDR like 10.20.0.0/24".to_owned())?;
    let prefix: u8 = prefix_str
        .parse()
        .ok()
        .filter(|p: &u8| p.to_string() == prefix_str && (8..=30).contains(p))
        .ok_or_else(|| "Subnet prefix must be between /8 and /30".to_owned())?;
    let host_bits = 32u32.saturating_sub(u32::from(prefix));
    let host_mask = if host_bits == 32 {
        u32::MAX
    } else {
        (1u32 << host_bits).saturating_sub(1)
    };
    if u32::from(net_addr) & host_mask != 0 {
        return Err("Subnet address must have no host bits set (e.g. 10.20.0.0/24)".to_owned());
    }
    let first: Ipv4Addr = spec
        .pool_first
        .trim()
        .parse()
        .map_err(|_| "Pool first address must be a valid IPv4 address".to_owned())?;
    let last: Ipv4Addr = spec
        .pool_last
        .trim()
        .parse()
        .map_err(|_| "Pool last address must be a valid IPv4 address".to_owned())?;
    if u32::from(first) > u32::from(last) {
        return Err("Pool first address must be less than or equal to the last address".to_owned());
    }
    let in_subnet = |ip: Ipv4Addr| (u32::from(ip) & !host_mask) == u32::from(net_addr);
    if !in_subnet(first) || !in_subnet(last) {
        return Err("Pool addresses must be inside the subnet".to_owned());
    }
    let mut body = serde_json::Map::new();
    body.insert("kind".to_owned(), kind.into());
    body.insert("subnet".to_owned(), subnet.into());
    body.insert(
        "pool".to_owned(),
        serde_json::json!([first.to_string(), last.to_string()]),
    );
    if let Some(gw_str) = spec
        .gateway
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let gw: Ipv4Addr = gw_str
            .parse()
            .map_err(|_| "Gateway must be a valid IPv4 address".to_owned())?;
        if !in_subnet(gw) {
            return Err("Gateway must be inside the subnet".to_owned());
        }
        if u32::from(gw) >= u32::from(first) && u32::from(gw) <= u32::from(last) {
            return Err("Gateway must not fall inside the DHCP pool range".to_owned());
        }
        body.insert("gateway".to_owned(), gw.to_string().into());
    }
    let mut dns_ips = Vec::new();
    for raw in &spec.dns {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        let ip: Ipv4Addr = s
            .parse()
            .map_err(|_| format!("DNS server “{s}” is not a valid IPv4 address"))?;
        dns_ips.push(ip.to_string());
    }
    if dns_ips.len() > 3 {
        return Err("At most 3 DNS server addresses are allowed".to_owned());
    }
    if !dns_ips.is_empty() {
        body.insert("dns".to_owned(), serde_json::json!(dns_ips));
    }
    if let Some(vlan) = spec.vlan {
        if kind == "lan" {
            return Err("A LAN network cannot specify a VLAN ID".to_owned());
        }
        if !(1..=4094).contains(&vlan) {
            return Err("VLAN ID must be between 1 and 4094".to_owned());
        }
        body.insert("vlan".to_owned(), vlan.into());
    }
    Ok(Request {
        kind: NETWORK_CREATE.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: Value::Object(body),
    })
}

/// Builds `ninelives:network/delete@1` for one network.
pub fn network_delete_request(name: &str) -> Result<Request, String> {
    let name = name.trim();
    if !valid_network_name(name) {
        return Err(format!("Network name “{name}” is not valid"));
    }
    Ok(Request {
        kind: NETWORK_DELETE.to_owned(),
        key: name.to_owned(),
        seen: None,
        body: serde_json::json!({}),
    })
}

/// Typed request kinds for machine lifecycle operations.
pub const NODE_REBOOT: &str = "ninelives:node/reboot@1";
pub const NODE_POWEROFF: &str = "ninelives:node/poweroff@1";
pub const NODE_FORGET: &str = "ninelives:node/forget@1";
pub const NODE_REPLACE: &str = "ninelives:node/replace@1";

/// Core/broker quorum snapshot included with a `ninelives:node/replace@1` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeReplaceQuorum {
    /// Total voting core machines before replacement.
    pub total_cores: u32,
    /// Healthy voting core machines remaining after evicting the target node.
    pub healthy_cores: u32,
}

/// Storage replica health snapshot included with a `ninelives:node/replace@1` request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeReplaceStorage {
    /// Volumes or shards whose sole remaining healthy replica resides on this node.
    pub sole_replica_volumes: Vec<String>,
    /// Other healthy storage machines available to receive reassigned replicas.
    pub healthy_storage_peers: Option<u32>,
}

/// Specification for a `ninelives:node/replace@1` request (S25, #75).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeReplaceSpec {
    pub id: String,
    pub role: String,
    pub reason: String,
    pub mode: String,
    pub force_compromised: bool,
    pub keep_evidence: bool,
    pub retire: bool,
    pub quorum: Option<NodeReplaceQuorum>,
    pub storage: Option<NodeReplaceStorage>,
}

fn node_stop_request(
    kind: &str,
    id: &str,
    boot: &str,
    deadline_unix_s: u64,
) -> Result<Request, String> {
    let id = id.trim();
    let boot = boot.trim();
    if !ninelives_reader::path::valid_id(id) {
        return Err(format!("Machine id “{id}” is not valid"));
    }
    if boot.is_empty() {
        return Err("This machine has not reported a boot id yet".to_owned());
    }
    if deadline_unix_s == 0 {
        return Err("Deadline must be a future Unix timestamp".to_owned());
    }
    Ok(Request {
        kind: kind.to_owned(),
        key: id.to_owned(),
        seen: None,
        body: serde_json::json!({
            "boot": boot,
            "deadline": deadline_unix_s,
        }),
    })
}

/// Builds `ninelives:node/reboot@1` for one machine.
pub fn node_reboot_request(id: &str, boot: &str, deadline_unix_s: u64) -> Result<Request, String> {
    node_stop_request(NODE_REBOOT, id, boot, deadline_unix_s)
}

/// Builds `ninelives:node/poweroff@1` for one machine.
pub fn node_poweroff_request(
    id: &str,
    boot: &str,
    deadline_unix_s: u64,
) -> Result<Request, String> {
    node_stop_request(NODE_POWEROFF, id, boot, deadline_unix_s)
}

/// Builds `ninelives:node/forget@1` to forget a machine that is permanently gone.
pub fn node_forget_request(id: &str) -> Result<Request, String> {
    let id = id.trim();
    if !ninelives_reader::path::valid_id(id) {
        return Err(format!("Machine id “{id}” is not valid"));
    }
    Ok(Request {
        kind: NODE_FORGET.to_owned(),
        key: id.to_owned(),
        seen: None,
        body: serde_json::json!({}),
    })
}

/// Builds `ninelives:node/replace@1` to replace a compromised or failed machine (S25, #75).
pub fn node_replace_request(spec: &NodeReplaceSpec) -> Result<Request, String> {
    let id = spec.id.trim();
    let bytes = id.as_bytes();
    let valid_dns_label = (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-');
    if !valid_dns_label {
        return Err(format!("Machine id “{id}” is not a valid node id"));
    }
    let role = spec.role.trim();
    if !matches!(role, "core" | "storage" | "worker") {
        return Err("Role must be core, storage, or worker".to_owned());
    }
    let reason = spec.reason.trim();
    if reason.is_empty() || reason.len() > 500 {
        return Err("Reason must be 1 to 500 bytes".to_owned());
    }
    let mode = spec.mode.trim();
    if !matches!(mode, "compromised" | "failed") {
        return Err("Mode must be compromised or failed".to_owned());
    }
    if mode == "failed" && spec.force_compromised {
        return Err("force_compromised applies only to compromised-node replacement".to_owned());
    }
    if role == "core" && spec.quorum.is_none() {
        return Err("Replacing a core machine requires a quorum snapshot".to_owned());
    }
    if let Some(q) = spec.quorum {
        if q.total_cores == 0 || q.total_cores > 64 {
            return Err("quorum.total_cores must be between 1 and 64".to_owned());
        }
        if q.healthy_cores > q.total_cores {
            return Err("quorum.healthy_cores cannot exceed quorum.total_cores".to_owned());
        }
    }
    if role == "storage" && spec.storage.is_none() {
        return Err("Replacing a storage machine requires a storage replica snapshot".to_owned());
    }

    let mut body = serde_json::Map::new();
    body.insert("role".to_owned(), serde_json::Value::from(role));
    body.insert("reason".to_owned(), serde_json::Value::from(reason));
    body.insert("mode".to_owned(), serde_json::Value::from(mode));
    if spec.force_compromised {
        body.insert(
            "force_compromised".to_owned(),
            serde_json::Value::from(true),
        );
    }
    if spec.keep_evidence {
        body.insert("keep_evidence".to_owned(), serde_json::Value::from(true));
    }
    if spec.retire {
        body.insert("retire".to_owned(), serde_json::Value::from(true));
    }
    if let Some(q) = spec.quorum {
        body.insert(
            "quorum".to_owned(),
            serde_json::json!({
                "total_cores": q.total_cores,
                "healthy_cores": q.healthy_cores,
            }),
        );
    }
    if let Some(s) = &spec.storage {
        let mut storage_obj = serde_json::Map::new();
        storage_obj.insert(
            "sole_replica_volumes".to_owned(),
            serde_json::Value::from(s.sole_replica_volumes.clone()),
        );
        if let Some(peers) = s.healthy_storage_peers {
            storage_obj.insert(
                "healthy_storage_peers".to_owned(),
                serde_json::Value::from(peers),
            );
        }
        body.insert("storage".to_owned(), serde_json::Value::Object(storage_obj));
    }

    Ok(Request {
        kind: NODE_REPLACE.to_owned(),
        key: id.to_owned(),
        seen: None,
        body: serde_json::Value::Object(body),
    })
}

#[cfg(test)]
mod tests;
