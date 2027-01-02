//! Requests to reboot or power off a machine, which `nl-ops` on that machine
//! acts on (0014, 0031); to forget one that never comes back, and the labels
//! an operator sets on one, which `nl-vm-placement` acts on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_ops::check::MAX_AHEAD_S;
use nl_ops::request::{BootId, valid_node_id};
use nl_vm_placement::body;
use serde_json::json;

use crate::{invalid, known};

/// The type of the labels an operator sets on a machine.
pub(crate) const LABELS: &str = nl_vm_placement::placement::LABELS;

/// The type of a compromised- or failed-node replacement request (S25, #75).
pub(crate) const REPLACE: &str = "ninelives:node/replace@1";

/// The grant required to replace a compromised or failed machine.
pub(crate) const REPLACE_GRANT: &str = "node.replace";

/// Maximum reason length for `node/replace@1`, matching `fx node replace`.
const MAX_REASON_BYTES: usize = 500;

/// Maximum voting core machines accepted in a quorum safety check.
const MAX_CORES: u64 = 64;

/// Maximum volume/shard names listed in a storage replica safety check.
const MAX_VOLUMES: usize = 1024;

/// Maximum byte length of a volume/shard identifier in `sole_replica_volumes`.
const MAX_VOLUME_NAME_BYTES: usize = 128;

/// How long after a request's deadline its machine may take to be back.
const BACK_S: u64 = 600;

/// When a machine that holds this is back, or has had its time.
fn back_by(held: &serde_json::Value) -> u64 {
    let deadline = held.get("deadline").and_then(|d| d.as_u64());
    deadline.unwrap_or(u64::MAX).saturating_add(BACK_S)
}

/// `{"boot": "<the boot it is for>", "deadline": <Unix seconds>}`.
///
/// One machine at a time: a second one is refused until the first one's
/// deadline and [`BACK_S`] more have passed. Admission reads no facts about
/// machines, so it can't see one come back, and doesn't know which of them the
/// control plane needs. With one away, a cluster of three keeps its majority.
/// A second request to the same machine doesn't end the wait for the first,
/// which the machine may still act on.
pub(crate) fn stop(asked: &Asked) -> Result<Allowed, Refusal> {
    let key = &asked.request.key;
    if !valid_node_id(key) {
        return Err(Refusal::new("invalid_key", "that isn't a machine's id"));
    }
    let body = asked.request.body.as_object();
    let body = body.filter(|body| body.len() == 2);
    let field = |name: &str| body.and_then(|body| body.get(name));
    let boot = field("boot").and_then(|boot| boot.as_str());
    if boot.and_then(BootId::parse).is_none() {
        return Err(invalid("boot is not a boot id"));
    }
    let Some(deadline) = field("deadline").and_then(|deadline| deadline.as_u64()) else {
        return Err(invalid("deadline is not a time in Unix seconds"));
    };
    let now = asked.timestamp_micros / 1_000_000;
    if deadline < now {
        return Err(Refusal::new("past", "its deadline has passed"));
    }
    // `nl-ops` would pass over it, and its machine would hold up the others'.
    if deadline.saturating_sub(now) > MAX_AHEAD_S {
        return Err(invalid(format!(
            "deadline is more than {MAX_AHEAD_S} seconds ahead"
        )));
    }
    let machines = asked.resources.get("node").into_iter().flatten();
    for (other, held) in machines.filter(|(other, _)| *other != key) {
        let until = back_by(&held.body);
        if now < until {
            return Err(Refusal::new(
                "one_at_a_time",
                format!(
                    "{other} may still be away, and another machine can go {} seconds from now",
                    until.saturating_sub(now)
                ),
            ));
        }
    }
    let before = asked.held().and_then(|held| held.body.get("deadline"));
    let before = before.and_then(|d| d.as_u64()).unwrap_or(0);
    let last = deadline.max(before);
    Ok(Change::Hold(json!({"deadline": last})).into())
}

/// An empty body. Whether the machine is quiet enough to be gone is
/// `nl-vm-placement`'s to say, which has heard from it or hasn't.
pub(crate) fn forget(asked: &Asked) -> Result<Allowed, Refusal> {
    if !valid_node_id(&asked.request.key) {
        return Err(Refusal::new("invalid_key", "that isn't a machine's id"));
    }
    let body = asked.request.body.as_object();
    if !body.is_some_and(|body| body.is_empty()) {
        return Err(invalid("forgetting a machine takes an empty body"));
    }
    // What a reboot of it holds stays for its time: nl-vm-placement may yet
    // refuse this, and a core machine, which it knows nothing of, may be on
    // its way back.
    let now = asked.timestamp_micros / 1_000_000;
    match asked.held() {
        Some(held) if now >= back_by(&held.body) => Ok(Change::Delete.into()),
        _ => Ok(Change::Keep.into()),
    }
}

/// `{"labels": {"<label>": true | false | null, ...}}` on the machine named by
/// the key: labels set over its image's, which `vm-placement` places VMs and
/// volumes by (vm-placement.md, "Labels an operator sets"). `true` gives the
/// machine a label, `false` takes one of its image's away, and `null` takes
/// back what was set. Whether the machine is there is `vm-placement`'s to say,
/// which has heard from it.
///
/// The grant is the guard: a label can be what keeps one tenant's VMs on
/// machines of their own, so whoever may set one decides where others' VMs may
/// go.
pub(crate) fn labels(asked: &Asked) -> Result<Allowed, Refusal> {
    if !body::vm_name_ok(&asked.request.key) {
        return Err(Refusal::new(
            "invalid_key",
            "a machine's name is 1 to 64 of a-z, 0-9 and -",
        ));
    }
    body::labels(&asked.request.body).map_err(invalid)?;
    known()
}

/// Parsed `quorum` object in `ninelives:node/replace@1`.
struct QuorumSnapshot {
    total_cores: u64,
    healthy_cores: u64,
}

/// Parsed `storage` object in `ninelives:node/replace@1`.
struct StorageSnapshot {
    sole_replica_volumes: Vec<String>,
    healthy_storage_peers: Option<u64>,
}

fn parse_quorum(value: &serde_json::Value) -> Result<QuorumSnapshot, Refusal> {
    let Some(obj) = value.as_object() else {
        return Err(invalid("quorum must be an object"));
    };
    for key in obj.keys() {
        if key != "total_cores" && key != "healthy_cores" {
            return Err(invalid(format!("unknown quorum field {key}")));
        }
    }
    let Some(total_cores) = obj.get("total_cores").and_then(serde_json::Value::as_u64) else {
        return Err(invalid("quorum.total_cores must be a positive integer"));
    };
    if total_cores == 0 || total_cores > MAX_CORES {
        return Err(invalid(format!(
            "quorum.total_cores must be between 1 and {MAX_CORES}"
        )));
    }
    let Some(healthy_cores) = obj.get("healthy_cores").and_then(serde_json::Value::as_u64) else {
        return Err(invalid(
            "quorum.healthy_cores must be a non-negative integer",
        ));
    };
    if healthy_cores > total_cores {
        return Err(invalid(
            "quorum.healthy_cores cannot exceed quorum.total_cores",
        ));
    }
    Ok(QuorumSnapshot {
        total_cores,
        healthy_cores,
    })
}

fn parse_storage(value: &serde_json::Value) -> Result<StorageSnapshot, Refusal> {
    let Some(obj) = value.as_object() else {
        return Err(invalid("storage must be an object"));
    };
    for key in obj.keys() {
        if key != "sole_replica_volumes" && key != "healthy_storage_peers" {
            return Err(invalid(format!("unknown storage field {key}")));
        }
    }
    let Some(vols) = obj
        .get("sole_replica_volumes")
        .and_then(serde_json::Value::as_array)
    else {
        return Err(invalid(
            "storage.sole_replica_volumes must be an array of volume names",
        ));
    };
    if vols.len() > MAX_VOLUMES {
        return Err(invalid(format!(
            "storage.sole_replica_volumes may name at most {MAX_VOLUMES} entries"
        )));
    }
    let mut sole_replica_volumes = Vec::with_capacity(vols.len());
    for item in vols {
        let Some(name) = item.as_str() else {
            return Err(invalid(
                "storage.sole_replica_volumes entries must be strings",
            ));
        };
        if name.trim().is_empty() || name.len() > MAX_VOLUME_NAME_BYTES {
            return Err(invalid(format!(
                "storage.sole_replica_volumes entry must be 1 to {MAX_VOLUME_NAME_BYTES} bytes"
            )));
        }
        sole_replica_volumes.push(name.to_owned());
    }
    let healthy_storage_peers = match obj.get("healthy_storage_peers") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(invalid(
                    "storage.healthy_storage_peers must be a non-negative integer",
                ));
            };
            Some(n)
        }
    };
    Ok(StorageSnapshot {
        sole_replica_volumes,
        healthy_storage_peers,
    })
}

/// Validates and records a compromised- or failed-node replacement request
/// (`ninelives:node/replace@1`, S25, #75).
///
/// Safety invariants enforced deterministically at admission:
/// - Core-machine replacement requires a `quorum` snapshot and is ALWAYS refused
///   (`quorum_loss`) if remaining `healthy_cores < (total_cores / 2) + 1`, even
///   when `force_compromised` is set.
/// - Replacing a core machine when another core is already down (yet majority
///   still holds, e.g. 5-core with 1 other core down leaving 3 >= 3) requires
///   `force_compromised: true` (`degraded_quorum`).
/// - Storage-machine replacement (or any replacement carrying a `storage`
///   snapshot) is ALWAYS refused (`sole_replica_holder`) when the node is the
///   sole remaining healthy replica holder for any volume or shard.
/// - Concurrent replacements / stops are gated by `one_at_a_time` unless
///   `force_compromised: true` is passed with all quorum and replica
///   preconditions satisfied.
pub(crate) fn replace(asked: &Asked) -> Result<Allowed, Refusal> {
    let key = &asked.request.key;
    if !valid_node_id(key) {
        return Err(Refusal::new("invalid_key", "that isn't a machine's id"));
    }
    let Some(obj) = asked.request.body.as_object() else {
        return Err(invalid("node/replace body must be a JSON object"));
    };
    for field in obj.keys() {
        if !matches!(
            field.as_str(),
            "role"
                | "reason"
                | "mode"
                | "force_compromised"
                | "keep_evidence"
                | "retire"
                | "quorum"
                | "storage"
        ) {
            return Err(invalid(format!("unknown field {field}")));
        }
    }
    let Some(role) = obj.get("role").and_then(serde_json::Value::as_str) else {
        return Err(invalid("role must be core, storage or worker"));
    };
    if !matches!(role, "core" | "storage" | "worker") {
        return Err(invalid("role must be core, storage or worker"));
    }
    let Some(reason) = obj.get("reason").and_then(serde_json::Value::as_str) else {
        return Err(invalid("reason is required"));
    };
    if reason.trim().is_empty() || reason.len() > MAX_REASON_BYTES {
        return Err(invalid(format!(
            "reason must be 1 to {MAX_REASON_BYTES} bytes"
        )));
    }
    let mode = match obj.get("mode") {
        None => "compromised",
        Some(v) => match v.as_str() {
            Some(m @ ("compromised" | "failed")) => m,
            _ => return Err(invalid("mode must be compromised or failed")),
        },
    };
    let bool_field = |name: &str| -> Result<bool, Refusal> {
        match obj.get(name) {
            None => Ok(false),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| invalid(format!("{name} must be a boolean"))),
        }
    };
    let force_compromised = bool_field("force_compromised")?;
    let keep_evidence = bool_field("keep_evidence")?;
    let retire = bool_field("retire")?;
    if mode == "failed" && force_compromised {
        return Err(invalid(
            "force_compromised applies only when mode is compromised",
        ));
    }

    let quorum = match obj.get("quorum") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(parse_quorum(v)?),
    };
    if role == "core" && quorum.is_none() {
        return Err(invalid(
            "replacing a core machine requires a quorum snapshot",
        ));
    }

    let storage = match obj.get("storage") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(parse_storage(v)?),
    };
    if role == "storage" && storage.is_none() {
        return Err(invalid(
            "replacing a storage machine requires a storage replica snapshot",
        ));
    }

    // Core/broker quorum safety precondition: never drop below majority, even
    // when force_compromised is requested.
    if let Some(q) = &quorum {
        let majority = (q.total_cores / 2).saturating_add(1);
        if q.healthy_cores < majority {
            let suffix = if force_compromised {
                "; force_compromised cannot bypass the core quorum majority precondition"
            } else {
                ""
            };
            return Err(Refusal::new(
                "quorum_loss",
                format!(
                    "replacing core machine {key} would leave {} of {} voting cores healthy, below majority {majority}{suffix}",
                    q.healthy_cores, q.total_cores
                ),
            ));
        }
        let other_down = q
            .total_cores
            .saturating_sub(1)
            .saturating_sub(q.healthy_cores);
        if other_down > 0 && !force_compromised {
            return Err(Refusal::new(
                "degraded_quorum",
                format!(
                    "{other_down} other core machine(s) are already down ({} of {} remain healthy, majority {majority}); set force_compromised to proceed under quorum-safe preconditions",
                    q.healthy_cores, q.total_cores
                ),
            ));
        }
    }

    // Storage replica safety precondition: never evict the sole remaining
    // healthy replica holder of any volume or shard.
    if let Some(s) = &storage {
        if !s.sole_replica_volumes.is_empty() {
            return Err(Refusal::new(
                "sole_replica_holder",
                format!(
                    "{key} is the sole remaining healthy replica holder for {}; evacuate or restore another healthy replica before replacing",
                    s.sole_replica_volumes.join(", ")
                ),
            ));
        }
        if role == "storage" && s.healthy_storage_peers == Some(0) && !force_compromised {
            return Err(Refusal::new(
                "no_storage_peers",
                format!(
                    "no other healthy storage machines remain to receive replicas from {key}; add a healthy storage peer or set force_compromised if no data remains"
                ),
            ));
        }
    }

    let now = asked.timestamp_micros / 1_000_000;
    if !force_compromised {
        let machines = asked.resources.get("node").into_iter().flatten();
        for (other, held) in machines.filter(|(other, _)| *other != key) {
            let until = back_by(&held.body);
            if now < until {
                return Err(Refusal::new(
                    "one_at_a_time",
                    format!(
                        "{other} may still be away, and another machine can go {} seconds from now",
                        until.saturating_sub(now)
                    ),
                ));
            }
        }
    }

    let before = asked.held().and_then(|held| held.body.get("deadline"));
    let before = before.and_then(|d| d.as_u64()).unwrap_or(0);
    let last = now.max(before);
    Ok(Change::Hold(json!({
        "deadline": last,
        "replacing": true,
        "role": role,
        "mode": mode,
        "reason": reason,
        "force_compromised": force_compromised,
        "keep_evidence": keep_evidence,
        "retire": retire,
        "replaced_at": now,
    }))
    .into())
}
