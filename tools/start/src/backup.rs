//! Restoring a VM from a backup point with a pre-submit diff preview
//! (docs/components/vm-backup.md, #336).
//!
//! A restore always creates fresh volumes from the backup (`volume/create@1`
//! with `"backup": {"vm", "id", "disk"}`) and never overwrites an existing
//! volume. Restoring to a new VM leaves the source VM untouched and clears
//! fixed IPv4 addresses so IPAM allocates non-conflicting leases. Restoring
//! in-place to the same VM creates the restored volumes first, then stops and
//! deletes the VM with `"volumes": "keep"` (preserving the old volumes as a
//! safety net), and recreates it around the restored volumes.

use ninelives_reader::path::valid_id;
use ninelives_reader::vms::{CREATE, Described};
use ninelives_reader::volumes::Volumes;
use serde_json::{Map, Value, json};

use crate::typed::Request;
use crate::vm::{VOLUME_CREATE, delete_request, stop_request};

/// Maximum number of persistent disks in a backup (`nl_vm_placement::body::MAX_BACKUP_DISKS`).
pub const MAX_BACKUP_DISKS: usize = 8;

/// Whether a restore replaces the backed-up VM in-place or creates a new VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreTarget {
    SameVm,
    NewVm(String),
}

/// One persistent disk to restore from a backup manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreDiskInput {
    /// 0-based disk slot in the backup manifest (`0..8`).
    pub disk_index: u8,
    /// Restored volume size in GiB (`1..=65536`).
    pub size_gib: u32,
    pub boot: bool,
    pub bus: Option<String>,
    pub serial: Option<String>,
    /// Replication factor (`1` local, `2` replicated).
    pub copies: u8,
    /// The source VM's previous volume name for this disk, if known.
    pub replaces_volume: Option<String>,
}

/// Complete inputs needed to plan a backup restore and compute its diff preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreSpec {
    pub source_vm: String,
    pub backup_id: String,
    pub backup_time_s: i64,
    pub target: RestoreTarget,
    /// The source VM's last accepted description (`vm/create` or `vm/reconfigure` body).
    pub source_body: Value,
    /// Persistent disks to restore from the backup.
    pub disks: Vec<RestoreDiskInput>,
    /// For `SameVm`: whether the VM currently exists in the cluster (false if already deleted).
    pub target_exists: bool,
    /// For `SameVm`: whether the VM is currently running (requires `vm/stop@1` first).
    pub target_running: bool,
    /// Optional target compute machine override.
    pub machine: Option<String>,
    /// Whether the restored VM should start immediately.
    pub start: bool,
}

/// One restored volume in the planned restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredDiskPlan {
    pub disk_index: u8,
    pub volume_name: String,
    pub size_gib: u32,
    pub copies: u8,
    pub boot: bool,
    pub replaces_volume: Option<String>,
}

/// One human-readable diff entry for the restore preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffItem {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// One typed request in the ordered restore execution plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreStep {
    pub label: String,
    pub request: Request,
}

/// Deterministic, previewable plan for restoring a VM from a backup point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePlan {
    pub source_vm: String,
    pub target_vm: String,
    pub same_vm: bool,
    pub backup_id: String,
    pub backup_time_s: i64,
    pub vcpus: u64,
    pub memory_mib: u64,
    pub disks: Vec<RestoredDiskPlan>,
    pub changes: Vec<DiffItem>,
    pub steps: Vec<RestoreStep>,
    pub cli_command: String,
}

/// Checks whether `id` is a valid backup id (`nl_vm_placement::body::backup_id_ok`).
pub fn backup_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && id != "."
        && id != ".."
}

/// Deterministic, valid volume name (1..=64 `[a-z0-9-]`) for a restored disk.
pub fn restore_volume_name(target_vm: &str, backup_id: &str, disk_index: u8) -> String {
    let mut short: String = backup_id
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .take(12)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    if short.is_empty() {
        short.push_str("bak");
    }
    let suffix = format!("-r-{short}-d{disk_index}");
    let max_prefix = 64usize.saturating_sub(suffix.len()).max(1);
    let prefix: String = target_vm
        .chars()
        .take(max_prefix)
        .collect::<String>()
        .trim_end_matches('-')
        .to_owned();
    let prefix = if prefix.is_empty() {
        "vm".to_owned()
    } else {
        prefix
    };
    format!("{prefix}{suffix}")
}

/// Extracts persistent disk restore inputs from a VM's accepted description
/// and the cluster's volume table.
pub fn disks_from_described(
    described: &Described,
    volumes: &Volumes,
    fallback_size_gib: Option<u32>,
) -> Result<Vec<RestoreDiskInput>, String> {
    let list = described
        .body
        .get("disks")
        .and_then(Value::as_array)
        .ok_or("the VM description has no disks list")?;
    let mut out = Vec::new();
    let mut backup_slot: u8 = 0;
    for (pos, entry) in list.iter().enumerate() {
        let Some(obj) = entry.as_object() else {
            return Err(format!("disk {pos} is not a JSON object"));
        };
        let is_shared_image = obj.get("image").and_then(Value::as_str).is_some()
            && obj.get("size_gib").is_none()
            && obj.get("volume").is_none();
        if is_shared_image {
            continue;
        }
        let vol_name = obj
            .get("volume")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                let expected_id = format!("v{:x}-d{pos}", described.decision);
                volumes.volumes.iter().find_map(|(name, found)| {
                    found
                        .volume
                        .as_ref()
                        .ok()
                        .filter(|v| v.id == expected_id)
                        .map(|_| name.clone())
                })
            });
        let live_vol = vol_name
            .as_deref()
            .and_then(|n| volumes.volumes.get(n))
            .and_then(|f| f.volume.as_ref().ok());
        const GIB: u64 = 1024 * 1024 * 1024;
        let size_from_vol = live_vol
            .map(|v| v.length.div_ceil(GIB))
            .and_then(|g| u32::try_from(g).ok())
            .filter(|g| *g > 0);
        let size_from_spec = obj
            .get("size_gib")
            .and_then(Value::as_u64)
            .and_then(|s| u32::try_from(s).ok());
        let size_gib = size_from_vol
            .or(size_from_spec)
            .or(fallback_size_gib)
            .ok_or_else(|| {
                format!(
                    "could not determine size_gib for disk {pos}; pass --size <GiB> or ensure its \
                     volume record is readable"
                )
            })?;
        let copies = live_vol
            .and_then(|v| u8::try_from(v.copies).ok())
            .or_else(|| {
                obj.get("copies")
                    .and_then(Value::as_u64)
                    .and_then(|c| u8::try_from(c).ok())
            })
            .filter(|c| matches!(*c, 1 | 2))
            .unwrap_or(1);
        let boot = obj.get("boot").and_then(Value::as_bool) == Some(true);
        let bus = obj.get("bus").and_then(Value::as_str).map(str::to_owned);
        let serial = obj.get("serial").and_then(Value::as_str).map(str::to_owned);
        out.push(RestoreDiskInput {
            disk_index: backup_slot,
            size_gib,
            boot,
            bus,
            serial,
            copies,
            replaces_volume: vol_name,
        });
        backup_slot = backup_slot
            .checked_add(1)
            .ok_or("too many disks in VM description")?;
    }
    if out.is_empty() {
        return Err("the VM description has no persistent disks to restore".to_owned());
    }
    Ok(out)
}

/// Builds a deterministic [`RestorePlan`] (diff preview + ordered typed
/// requests) for restoring a VM backup to either the same VM or a new VM.
pub fn plan_restore(spec: &RestoreSpec) -> Result<RestorePlan, String> {
    let source_vm = spec.source_vm.trim();
    if !valid_id(source_vm) {
        return Err(format!("source VM name “{source_vm}” is not valid"));
    }
    let backup_id = spec.backup_id.trim();
    if !backup_id_ok(backup_id) {
        return Err(format!("backup id “{backup_id}” is not valid"));
    }
    let (target_vm, same_vm) = match &spec.target {
        RestoreTarget::SameVm => (source_vm.to_owned(), true),
        RestoreTarget::NewVm(name) => {
            let trimmed = name.trim();
            if !valid_id(trimmed) {
                return Err(
                    "target VM name must be 1..=64 characters of a-z, 0-9, and -".to_owned(),
                );
            }
            (trimmed.to_owned(), trimmed == source_vm)
        }
    };
    if spec.disks.is_empty() || spec.disks.len() > MAX_BACKUP_DISKS {
        return Err(format!(
            "a restore needs 1 to {MAX_BACKUP_DISKS} persistent disks"
        ));
    }
    let machine = spec
        .machine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(m) = &machine
        && !valid_id(m)
    {
        return Err(format!("machine name “{m}” is not valid"));
    }
    let Some(base_obj) = spec.source_body.as_object() else {
        return Err("source VM description must be a JSON object".to_owned());
    };
    let vcpus = base_obj
        .get("vcpus")
        .and_then(Value::as_u64)
        .ok_or("source VM description has no vcpus")?;
    let memory_mib = base_obj
        .get("memory_mib")
        .and_then(Value::as_u64)
        .ok_or("source VM description has no memory_mib")?;

    let mut disk_plans = Vec::with_capacity(spec.disks.len());
    let mut steps = Vec::new();

    // 1. Create fresh volumes from the backup first so existing volumes are
    //    never overwritten and a refusal leaves the original VM intact.
    for disk in &spec.disks {
        if disk.size_gib == 0 || disk.size_gib > 65_536 {
            return Err(format!(
                "disk {} size {} GiB must be between 1 and 65536 GiB",
                disk.disk_index, disk.size_gib
            ));
        }
        if usize::from(disk.disk_index) >= MAX_BACKUP_DISKS {
            return Err(format!(
                "disk index {} exceeds maximum {MAX_BACKUP_DISKS}",
                disk.disk_index
            ));
        }
        let copies = if matches!(disk.copies, 1 | 2) {
            disk.copies
        } else {
            return Err(format!(
                "disk {} copies must be 1 or 2, got {}",
                disk.disk_index, disk.copies
            ));
        };
        let vol_name = restore_volume_name(&target_vm, backup_id, disk.disk_index);
        let mut vol_body = Map::new();
        vol_body.insert("size_gib".to_owned(), disk.size_gib.into());
        if copies != 1 {
            vol_body.insert("copies".to_owned(), copies.into());
        }
        vol_body.insert(
            "backup".to_owned(),
            json!({
                "vm": source_vm,
                "id": backup_id,
                "disk": disk.disk_index,
            }),
        );
        if let Some(m) = &machine {
            vol_body.insert("on".to_owned(), json!({ "machine": m }));
        }
        steps.push(RestoreStep {
            label: format!(
                "create volume {vol_name} ({} GiB) from backup {source_vm}/{backup_id} disk {}",
                disk.size_gib, disk.disk_index
            ),
            request: Request {
                kind: VOLUME_CREATE.to_owned(),
                key: vol_name.clone(),
                seen: None,
                body: Value::Object(vol_body),
            },
        });
        disk_plans.push(RestoredDiskPlan {
            disk_index: disk.disk_index,
            volume_name: vol_name,
            size_gib: disk.size_gib,
            copies,
            boot: disk.boot,
            replaces_volume: disk.replaces_volume.clone(),
        });
    }

    // 2. For in-place restore of an existing VM: stop (if running) and delete
    //    keeping the old volumes intact, before recreating with restored volumes.
    if same_vm && spec.target_exists {
        if spec.target_running {
            steps.push(RestoreStep {
                label: format!("stop VM {target_vm} cleanly before replacing its volumes"),
                request: stop_request(&target_vm, false, None),
            });
        }
        steps.push(RestoreStep {
            label: format!("delete VM {target_vm} (keeping its old volumes intact)"),
            request: delete_request(&target_vm, false),
        });
    }

    // 3. Build `ninelives:vm/create@1` body for the restored VM.
    let mut create_body = base_obj.clone();
    let mut new_disks: Vec<Value> = Vec::new();
    let mut plan_iter = disk_plans.iter().zip(spec.disks.iter());
    if let Some(orig_disks) = base_obj.get("disks").and_then(Value::as_array) {
        for orig in orig_disks {
            let is_shared_image = orig.get("image").and_then(Value::as_str).is_some()
                && orig.get("size_gib").is_none()
                && orig.get("volume").is_none();
            if is_shared_image {
                new_disks.push(orig.clone());
                continue;
            }
            if let Some((plan, input)) = plan_iter.next() {
                new_disks.push(restored_disk_json(plan, input));
            }
        }
    }
    for (plan, input) in plan_iter {
        new_disks.push(restored_disk_json(plan, input));
    }
    create_body.insert("disks".to_owned(), Value::Array(new_disks));

    let mut stripped_ips = Vec::new();
    if !same_vm {
        if let Some(Value::Array(nics)) = create_body.get_mut("nics") {
            for nic in nics.iter_mut() {
                if let Some(obj) = nic.as_object_mut()
                    && let Some(addr) = obj.remove("address")
                    && let Some(addr_str) = addr.as_str()
                {
                    let net = obj
                        .get("network")
                        .and_then(Value::as_str)
                        .unwrap_or("network");
                    stripped_ips.push((net.to_owned(), addr_str.to_owned()));
                }
            }
        }
        if let Some(Value::Object(ci)) = create_body.get_mut("cloud_init") {
            ci.insert("host_name".to_owned(), target_vm.as_str().into());
        }
    }

    let prev_machine = base_obj
        .get("machine")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(m) = &machine {
        create_body.insert("machine".to_owned(), m.as_str().into());
        // A pinned VM cannot carry failover `grace_s`.
        create_body.remove("grace_s");
    }
    create_body.insert("start".to_owned(), spec.start.into());

    steps.push(RestoreStep {
        label: format!(
            "create {}VM {target_vm} attached to {} restored volume{}",
            if same_vm { "" } else { "new " },
            disk_plans.len(),
            if disk_plans.len() == 1 { "" } else { "s" }
        ),
        request: Request {
            kind: CREATE.to_owned(),
            key: target_vm.clone(),
            seen: None,
            body: Value::Object(create_body),
        },
    });

    // 4. Build human-readable diff preview.
    let mut changes = Vec::new();
    changes.push(DiffItem {
        field: "Target VM".to_owned(),
        before: if same_vm {
            if spec.target_exists {
                format!(
                    "{source_vm} ({})",
                    if spec.target_running {
                        "running"
                    } else {
                        "stopped"
                    }
                )
            } else {
                format!("{source_vm} (deleted)")
            }
        } else {
            format!("does not exist (source VM {source_vm} stays untouched)")
        },
        after: if same_vm {
            if spec.target_exists {
                format!(
                    "{target_vm} recreated in-place from backup {backup_id} ({})",
                    if spec.start {
                        "will start"
                    } else {
                        "left stopped"
                    }
                )
            } else {
                format!(
                    "{target_vm} recreated from backup {backup_id} ({})",
                    if spec.start {
                        "will start"
                    } else {
                        "left stopped"
                    }
                )
            }
        } else {
            format!(
                "new VM {target_vm} from backup {backup_id} ({})",
                if spec.start {
                    "will start"
                } else {
                    "left stopped"
                }
            )
        },
    });
    if same_vm && spec.target_exists {
        changes.push(DiffItem {
            field: "In-place safety".to_owned(),
            before: if spec.target_running {
                format!("{target_vm} running on current volumes")
            } else {
                format!("{target_vm} stopped on current volumes")
            },
            after: format!(
                "{}delete VM keeping old volumes intact, then attach new restored volumes",
                if spec.target_running {
                    "clean stop, "
                } else {
                    ""
                }
            ),
        });
    }
    changes.push(DiffItem {
        field: "Compute spec".to_owned(),
        before: format!("{vcpus} vCPU, {memory_mib} MiB RAM"),
        after: format!("{vcpus} vCPU, {memory_mib} MiB RAM (preserved)"),
    });
    for d in &disk_plans {
        let role = if d.boot { " (boot)" } else { "" };
        let copies_label = if d.copies == 2 { ", 2 copies" } else { "" };
        let before = match (&d.replaces_volume, same_vm) {
            (Some(old), true) => format!("volume {old} ({} GiB)", d.size_gib),
            (Some(old), false) => format!("source volume {old} (untouched)"),
            (None, _) => "none".to_owned(),
        };
        let after = if same_vm && d.replaces_volume.is_some() {
            format!(
                "new volume {} ({} GiB{copies_label}) from {source_vm}/{backup_id}/{} (old volume kept)",
                d.volume_name, d.size_gib, d.disk_index
            )
        } else {
            format!(
                "new volume {} ({} GiB{copies_label}) from {source_vm}/{backup_id}/{}",
                d.volume_name, d.size_gib, d.disk_index
            )
        };
        changes.push(DiffItem {
            field: format!("Disk {}{role}", d.disk_index),
            before,
            after,
        });
    }
    for (net, old_ip) in &stripped_ips {
        changes.push(DiffItem {
            field: format!("Network {net}"),
            before: format!("fixed IP {old_ip} (belongs to {source_vm})"),
            after: "fresh IP allocated by IPAM pool (avoids address conflict)".to_owned(),
        });
    }
    if machine.is_some() || prev_machine.is_some() {
        changes.push(DiffItem {
            field: "Placement".to_owned(),
            before: prev_machine.unwrap_or_else(|| "automatic".to_owned()),
            after: machine
                .clone()
                .or_else(|| {
                    base_obj
                        .get("machine")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "automatic".to_owned()),
        });
    }

    let mut cli_parts = vec![
        "fx".to_owned(),
        "backup".to_owned(),
        "restore".to_owned(),
        source_vm.to_owned(),
        backup_id.to_owned(),
    ];
    if !same_vm {
        cli_parts.push("--as".to_owned());
        cli_parts.push(target_vm.clone());
    }
    if let Some(m) = &machine {
        cli_parts.push("--machine".to_owned());
        cli_parts.push(m.clone());
    }
    if !spec.start {
        cli_parts.push("--no-start".to_owned());
    }

    Ok(RestorePlan {
        source_vm: source_vm.to_owned(),
        target_vm,
        same_vm,
        backup_id: backup_id.to_owned(),
        backup_time_s: spec.backup_time_s,
        vcpus,
        memory_mib,
        disks: disk_plans,
        changes,
        steps,
        cli_command: cli_parts.join(" "),
    })
}

fn restored_disk_json(plan: &RestoredDiskPlan, input: &RestoreDiskInput) -> Value {
    let mut obj = Map::new();
    obj.insert("volume".to_owned(), plan.volume_name.as_str().into());
    if plan.boot {
        obj.insert("boot".to_owned(), true.into());
    }
    if let Some(bus) = &input.bus {
        obj.insert("bus".to_owned(), bus.as_str().into());
    }
    if let Some(serial) = &input.serial {
        obj.insert("serial".to_owned(), serial.as_str().into());
    }
    Value::Object(obj)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn sample_body() -> Value {
        json!({
            "vcpus": 2,
            "memory_mib": 2048,
            "disks": [
                {"volume": "web-os", "boot": true, "bus": "virtio"},
                {"volume": "web-data", "serial": "DATA01"}
            ],
            "nics": [
                {"network": "office", "address": "10.20.0.10"}
            ],
            "cloud_init": {
                "user": "ops",
                "host_name": "web"
            }
        })
    }

    fn sample_disks() -> Vec<RestoreDiskInput> {
        vec![
            RestoreDiskInput {
                disk_index: 0,
                size_gib: 20,
                boot: true,
                bus: Some("virtio".to_owned()),
                serial: None,
                copies: 1,
                replaces_volume: Some("web-os".to_owned()),
            },
            RestoreDiskInput {
                disk_index: 1,
                size_gib: 50,
                boot: false,
                bus: None,
                serial: Some("DATA01".to_owned()),
                copies: 2,
                replaces_volume: Some("web-data".to_owned()),
            },
        ]
    }

    #[test]
    fn restore_to_new_vm_creates_volumes_strips_fixed_ip_and_updates_hostname() {
        let plan = plan_restore(&RestoreSpec {
            source_vm: "web".to_owned(),
            backup_id: "b-1d-0".to_owned(),
            backup_time_s: 1_798_588_800,
            target: RestoreTarget::NewVm("web-restored".to_owned()),
            source_body: sample_body(),
            disks: sample_disks(),
            target_exists: false,
            target_running: false,
            machine: Some("worker-2".to_owned()),
            start: true,
        })
        .unwrap();

        assert!(!plan.same_vm);
        assert_eq!(plan.target_vm, "web-restored");
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].request.kind, VOLUME_CREATE);
        assert_eq!(plan.steps[0].request.key, "web-restored-r-b1d0-d0");
        assert_eq!(
            plan.steps[0].request.body["backup"],
            json!({"vm": "web", "id": "b-1d-0", "disk": 0})
        );
        assert_eq!(
            plan.steps[0].request.body["on"],
            json!({"machine": "worker-2"})
        );
        assert_eq!(plan.steps[1].request.body["copies"], json!(2));

        let vm_req = &plan.steps[2].request;
        assert_eq!(vm_req.kind, CREATE);
        assert_eq!(vm_req.key, "web-restored");
        assert_eq!(vm_req.body["disks"][0]["volume"], "web-restored-r-b1d0-d0");
        assert_eq!(vm_req.body["disks"][0]["boot"], true);
        assert_eq!(vm_req.body["disks"][1]["volume"], "web-restored-r-b1d0-d1");
        assert_eq!(vm_req.body["disks"][1]["serial"], "DATA01");
        assert!(vm_req.body["nics"][0].get("address").is_none());
        assert_eq!(vm_req.body["cloud_init"]["host_name"], "web-restored");
        assert_eq!(vm_req.body["machine"], "worker-2");
        assert_eq!(vm_req.body["start"], true);

        assert!(plan.changes.iter().any(|c| c.field == "Network office"));
        assert_eq!(
            plan.cli_command,
            "fx backup restore web b-1d-0 --as web-restored --machine worker-2"
        );
    }

    #[test]
    fn restore_to_same_vm_stops_deletes_keeping_volumes_and_preserves_ip() {
        let plan = plan_restore(&RestoreSpec {
            source_vm: "web".to_owned(),
            backup_id: "b-1d-0".to_owned(),
            backup_time_s: 1_798_588_800,
            target: RestoreTarget::SameVm,
            source_body: sample_body(),
            disks: sample_disks(),
            target_exists: true,
            target_running: true,
            machine: None,
            start: false,
        })
        .unwrap();

        assert!(plan.same_vm);
        // 2 volume creates + stop + delete(keep) + vm create = 5 steps
        assert_eq!(plan.steps.len(), 5);
        assert_eq!(plan.steps[0].request.kind, VOLUME_CREATE);
        assert_eq!(plan.steps[1].request.kind, VOLUME_CREATE);
        assert_eq!(plan.steps[2].request.kind, crate::vm::STOP);
        assert_eq!(plan.steps[3].request.kind, ninelives_reader::vms::DELETE);
        assert_eq!(plan.steps[3].request.body, json!({"volumes": "keep"}));
        assert_eq!(plan.steps[4].request.kind, CREATE);
        assert_eq!(
            plan.steps[4].request.body["nics"][0]["address"],
            "10.20.0.10"
        );
        assert_eq!(plan.steps[4].request.body["start"], false);
        assert_eq!(plan.cli_command, "fx backup restore web b-1d-0 --no-start");
    }

    #[test]
    fn restore_volume_name_stays_within_64_chars_and_valid_id() {
        let long_vm = "a".repeat(60);
        let name = restore_volume_name(&long_vm, "backup_2027.01.01-000000", 7);
        assert!(name.len() <= 64, "{name} len={}", name.len());
        assert!(valid_id(&name), "{name}");
    }
}
