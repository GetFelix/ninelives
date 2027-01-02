//! Pre-submit quorum & storage-replica safety assessment and S25 workflow
//! preview for **Replace node (compromised / failed)** on `/node/:id` (#75).
//!
//! Pure and platform-agnostic so both desktop and read-only web builds render
//! identical safety checks and exact `ninelives:node/replace@1` previews.

use crate::audit::json_str;
use crate::feed::Host;
use crate::volumes::kept::Entry as VolumeEntry;

use super::found::infer_role;

/// Why the machine is being replaced.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) enum ReplaceMode {
    #[default]
    Compromised,
    Failed,
}

impl ReplaceMode {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            ReplaceMode::Compromised => "compromised",
            ReplaceMode::Failed => "failed",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            ReplaceMode::Compromised => "Compromised (S25)",
            ReplaceMode::Failed => "Failed hardware",
        }
    }
}

/// Operator inputs for replacing a node from Mission Control.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct ReplaceForm {
    pub(super) mode: ReplaceMode,
    pub(super) reason: String,
    pub(super) force_compromised: bool,
    pub(super) keep_evidence: bool,
    pub(super) retire: bool,
}

impl Default for ReplaceForm {
    fn default() -> Self {
        Self {
            mode: ReplaceMode::Compromised,
            reason: String::new(),
            force_compromised: false,
            keep_evidence: false,
            retire: false,
        }
    }
}

/// Visual severity for quorum and storage-replica safety indicators.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SafetyTone {
    Ok,
    Warn,
    Danger,
}

impl SafetyTone {
    pub(super) fn chip_class(self) -> &'static str {
        match self {
            SafetyTone::Ok => "chip ok",
            SafetyTone::Warn => "chip warn",
            SafetyTone::Danger => "chip danger",
        }
    }

    pub(super) fn quorum_word(self) -> &'static str {
        match self {
            SafetyTone::Ok => "quorum safe",
            SafetyTone::Warn => "degraded quorum",
            SafetyTone::Danger => "quorum loss",
        }
    }

    pub(super) fn storage_word(self) -> &'static str {
        match self {
            SafetyTone::Ok => "replicas safe",
            SafetyTone::Warn => "check replicas",
            SafetyTone::Danger => "replica risk",
        }
    }
}

/// Complete pre-submit safety preview for `ninelives:node/replace@1`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct ReplacePreview {
    pub(super) role: &'static str,
    pub(super) total_cores: usize,
    pub(super) healthy_cores_after: usize,
    pub(super) sole_replica_volumes: Vec<String>,
    pub(super) healthy_storage_peers: usize,
    pub(super) quorum_tone: SafetyTone,
    pub(super) quorum_detail: String,
    pub(super) storage_tone: SafetyTone,
    pub(super) storage_detail: String,
    pub(super) needs_force_compromised: bool,
    pub(super) blocked: Option<String>,
    pub(super) command: String,
    pub(super) target: String,
    pub(super) request_body: String,
    pub(super) carrier: String,
    pub(super) steps: Vec<(&'static str, String)>,
    pub(super) wipe_instructions: String,
}

/// Maps a host's inferred role to the canonical S25 role string (`core`,
/// `storage`, or `worker`).
pub(super) fn canonical_role(host: &Host) -> &'static str {
    let (label, is_core) = infer_role(host);
    if is_core {
        "core"
    } else if label == "Storage" {
        "storage"
    } else {
        "worker"
    }
}

/// Escapes a shell argument cleanly with single quotes for CLI preview display.
fn shell_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Computes the quorum & storage-replica safety assessment, exact `fx` CLI
/// equivalent, and `ninelives:node/replace@1` JSON body before submitting.
pub(super) fn preview(
    host: &Host,
    all_hosts: &[Host],
    volumes: &[VolumeEntry],
    form: &ReplaceForm,
) -> ReplacePreview {
    let id = &host.id;
    let role = canonical_role(host);
    let reason_trimmed = form.reason.trim();
    let effective_force = form.force_compromised && form.mode == ReplaceMode::Compromised;

    // 1. Core / broker quorum safety check.
    let total_cores = all_hosts.iter().filter(|h| infer_role(h).1).count();
    let core_majority = (total_cores / 2).saturating_add(1);
    let healthy_cores_after = all_hosts
        .iter()
        .filter(|h| infer_role(h).1 && !h.lost && !h.draining && h.id != host.id)
        .count();
    let other_cores_down = all_hosts
        .iter()
        .filter(|h| infer_role(h).1 && (h.lost || h.draining) && h.id != host.id)
        .count();

    let mut needs_force_compromised = false;
    let (quorum_tone, quorum_detail, quorum_blocked) = if role == "core" {
        if total_cores == 0 || healthy_cores_after < core_majority {
            let msg = format!(
                "Blocked: replacing core machine {id} leaves {healthy_cores_after} of {total_cores} voting cores healthy (majority requires {core_majority}). Refused even with --force-compromised."
            );
            (SafetyTone::Danger, msg.clone(), Some(msg))
        } else if other_cores_down > 0 {
            needs_force_compromised = true;
            if effective_force {
                (
                    SafetyTone::Warn,
                    format!(
                        "Quorum preserved ({healthy_cores_after} of {total_cores} voting cores remain, majority {core_majority}) with {other_cores_down} other core(s) down; --force-compromised acknowledged."
                    ),
                    None,
                )
            } else {
                let msg = format!(
                    "{other_cores_down} other core machine(s) are already down ({healthy_cores_after} of {total_cores} remain, majority {core_majority}). Enable --force-compromised (in Compromised mode) to proceed under quorum-safe preconditions."
                );
                (SafetyTone::Warn, msg.clone(), Some(msg))
            }
        } else {
            (
                SafetyTone::Ok,
                format!(
                    "Quorum preserved: {healthy_cores_after} of {total_cores} voting core machines remain healthy (majority requires {core_majority})."
                ),
                None,
            )
        }
    } else {
        (
            SafetyTone::Ok,
            format!(
                "No core quorum impact ({role} role); {total_cores} voting core machine(s) remain unaffected."
            ),
            None,
        )
    };

    // 2. Storage replica safety check.
    let healthy_storage_peers = all_hosts
        .iter()
        .filter(|h| canonical_role(h) == "storage" && !h.lost && !h.draining && h.id != host.id)
        .count();
    let other_healthy_hosts = all_hosts
        .iter()
        .filter(|h| !h.lost && !h.draining && h.id != host.id)
        .count();

    let mut sole_replica_volumes = Vec::new();
    let mut replicated_count: usize = 0;
    for entry in volumes {
        let Ok(rec) = &entry.record else {
            continue;
        };
        if rec.deleting || rec.storage.is_some() {
            continue;
        }
        if rec.twice {
            replicated_count = replicated_count.saturating_add(1);
            if (role == "storage" && healthy_storage_peers == 0) || other_healthy_hosts == 0 {
                sole_replica_volumes.push(entry.name.clone());
            }
        } else if rec.host.as_deref() == Some(id.as_str()) {
            sole_replica_volumes.push(entry.name.clone());
        }
    }
    sole_replica_volumes.sort();

    let (storage_tone, storage_detail, storage_blocked) = if !sole_replica_volumes.is_empty() {
        let msg = format!(
            "Blocked: {id} is the sole remaining healthy replica holder for volume(s): {}. Evacuate or restore another healthy replica before replacing (cannot override with --force-compromised).",
            sole_replica_volumes.join(", ")
        );
        (SafetyTone::Danger, msg.clone(), Some(msg))
    } else if role == "storage" && healthy_storage_peers == 0 {
        if effective_force {
            (
                SafetyTone::Warn,
                format!(
                    "No other healthy storage peers remain for {id}, but no sole-replica volumes were found; --force-compromised acknowledged."
                ),
                None,
            )
        } else {
            let msg = format!(
                "Blocked: no other healthy storage machines remain to receive reassigned replicas from {id}."
            );
            (SafetyTone::Danger, msg.clone(), Some(msg))
        }
    } else if role == "storage" {
        (
            SafetyTone::Ok,
            format!(
                "Replica safety verified: {healthy_storage_peers} healthy storage peer(s) remain to take reassigned replicas; no sole-replica volumes on {id}."
            ),
            None,
        )
    } else if replicated_count > 0 {
        (
            SafetyTone::Ok,
            format!(
                "No sole-replica volumes on {id}; {replicated_count} replicated volume(s) retain healthy copies on peers."
            ),
            None,
        )
    } else {
        (
            SafetyTone::Ok,
            format!("No sole-replica volumes are pinned exclusively to {id}."),
            None,
        )
    };

    // 3. Reason & combined submit gate.
    let reason_blocked = if reason_trimmed.is_empty() {
        Some(
            "Enter an incident or hardware failure reason (recorded in admission provenance)."
                .to_string(),
        )
    } else if reason_trimmed.len() > 500 {
        Some("Reason must be at most 500 bytes.".to_string())
    } else {
        None
    };

    let blocked = quorum_blocked.or(storage_blocked).or(reason_blocked);

    // 4. Exact `fx node replace` CLI equivalent.
    let reason_display = if reason_trimmed.is_empty() {
        "<reason>"
    } else {
        reason_trimmed
    };
    let mut command = format!(
        "fx node replace {id} --role {role} --reason {}",
        shell_quote(reason_display)
    );
    if effective_force {
        command.push_str(" --force-compromised");
    }
    if form.keep_evidence {
        command.push_str(" --keep-evidence");
    }
    if form.retire {
        command.push_str(" --retire");
    }
    command.push_str(" --yes --cut-off");

    // 5. Exact `ninelives:node/replace@1` JSON request preview.
    let mut body_lines = vec![
        format!("    \"role\": {}", json_str(role)),
        format!("    \"reason\": {}", json_str(reason_display)),
        format!("    \"mode\": {}", json_str(form.mode.as_str())),
    ];
    if effective_force {
        body_lines.push("    \"force_compromised\": true".to_string());
    }
    if form.keep_evidence {
        body_lines.push("    \"keep_evidence\": true".to_string());
    }
    if form.retire {
        body_lines.push("    \"retire\": true".to_string());
    }
    if role == "core" {
        body_lines.push(format!(
            "    \"quorum\": {{ \"total_cores\": {total_cores}, \"healthy_cores\": {healthy_cores_after} }}"
        ));
    }
    if role == "storage" || !sole_replica_volumes.is_empty() {
        let vols_json = sole_replica_volumes
            .iter()
            .map(|v| json_str(v))
            .collect::<Vec<_>>()
            .join(", ");
        body_lines.push(format!(
            "    \"storage\": {{ \"sole_replica_volumes\": [{vols_json}], \"healthy_storage_peers\": {healthy_storage_peers} }}"
        ));
    }
    let request_body = format!(
        "{{\n  \"type\": \"ninelives:node/replace@1\",\n  \"key\": {},\n  \"body\": {{\n{}\n  }}\n}}",
        json_str(id),
        body_lines.join(",\n")
    );

    // 6. Ordered S25 workflow summary & wipe/reimage instructions.
    let mut steps = vec![(
        "1",
        format!("Cut {id} off hard via BMC, hypervisor, or switch port"),
    )];
    if role == "core" {
        steps.push((
            "core",
            format!("Remove {id} from Raft voting membership before revocation"),
        ));
    }
    steps.push((
        "2-4",
        format!(
            "Revoke {id} at issuer, wait 150 s, revoke Felix principals & mark MachineIs::Gone"
        ),
    ));
    steps.push((
        "5",
        format!("Evict active leases held by {id} and verify workloads moved"),
    ));
    if role == "storage" {
        steps.push((
            "storage",
            format!("Reassign shard/volume replicas from {id} to healthy storage peers"),
        ));
    }
    if role == "core" {
        steps.push((
            "core",
            "Rotate Raft peer token, rotate every tenant signing key (no verify-only window), and rotate cluster/lease credentials".to_string(),
        ));
    } else {
        steps.push((
            "rotate",
            format!("Rotate shared cluster/lease credentials and external target credentials {id} could resolve"),
        ));
    }
    if form.keep_evidence {
        steps.push((
            "7",
            format!("Snapshot {id}'s disk via hypervisor/storage driver out of cluster reach"),
        ));
    }
    steps.push((
        "8",
        format!("Wipe {id} from outside: zero config partition and reimage data partition"),
    ));
    let wipe_instructions = if form.retire {
        format!(
            "Wipe {id}'s data partition and zero its config partition from outside (BMC/hypervisor). Marked --retire: do not mint a rejoin token."
        )
    } else {
        format!(
            "Wipe {id}'s data partition and zero its config partition from outside, then rejoin under a NEW node id (never reuse {id}): fx issuer make-token {role} <new-node-id> --out <path>"
        )
    };
    if !form.retire {
        steps.push((
            "9",
            format!("Rejoin under a new node id via fx issuer make-token {role} <new-node-id>"),
        ));
    }

    ReplacePreview {
        role,
        total_cores,
        healthy_cores_after,
        sole_replica_volumes,
        healthy_storage_peers,
        quorum_tone,
        quorum_detail,
        storage_tone,
        storage_detail,
        needs_force_compromised,
        blocked,
        command,
        target: "publish sys.intake (ninelives:node/replace@1)".to_string(),
        request_body,
        carrier: "admission (enforces quorum & replica safety and records structured provenance), followed by fx node replace --yes".to_string(),
        steps,
        wipe_instructions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::{Report, Says};
    use crate::volumes::kept::Record;

    fn mk_host(id: &str, role: &str, lost: bool, draining: bool) -> Host {
        let label = format!("role={role}");
        Host {
            id: id.to_string(),
            group: "Machines".to_string(),
            lost,
            word: if lost { "lost" } else { "0 of 8" }.to_string(),
            draining,
            holds: 0,
            report: if lost {
                Report::Gone { seen: None }
            } else {
                Report::Read(Box::new(Says {
                    version: "0.2.0".to_string(),
                    max: 8,
                    held: 0,
                    blocked: false,
                    acked_drain: false,
                    claims: if role == "core" { "system" } else { "all" },
                    labels: vec![label],
                    serves: Vec::new(),
                    abi: None,
                    reads: 0,
                    cores: Some(8),
                    memory_bytes: Some(1_610_612_736),
                    boot: Some("boot-1".to_string()),
                }))
            },
        }
    }

    fn mk_vol(name: &str, host: Option<&str>, twice: bool, storage: Option<&str>) -> VolumeEntry {
        VolumeEntry {
            name: name.to_string(),
            record: Ok(Record {
                id: format!("v-{name}"),
                length: 20_000_000_000,
                owner: "ops@example.com".to_string(),
                made: 10,
                image: None,
                host: host.map(str::to_string),
                twice,
                storage: storage.map(str::to_string),
                vm: None,
                deleting: false,
                refused: None,
            }),
        }
    }

    #[test]
    fn healthy_3_core_and_worker_replacement_previews_are_safe() {
        let c1 = mk_host("core-1", "core", false, false);
        let c2 = mk_host("core-2", "core", false, false);
        let c3 = mk_host("core-3", "core", false, false);
        let w1 = mk_host("worker-1", "worker", false, false);
        let cluster = vec![c1.clone(), c2, c3, w1.clone()];
        let form = ReplaceForm {
            mode: ReplaceMode::Compromised,
            reason: "suspicious login".to_string(),
            ..ReplaceForm::default()
        };

        let core_p = preview(&c1, &cluster, &[], &form);
        assert_eq!(core_p.role, "core");
        assert_eq!(core_p.quorum_tone, SafetyTone::Ok);
        assert_eq!(core_p.storage_tone, SafetyTone::Ok);
        assert!(core_p.blocked.is_none());
        assert!(core_p.request_body.contains("ninelives:node/replace@1"));
        assert!(core_p.request_body.contains("\"total_cores\": 3"));
        assert!(core_p.request_body.contains("\"healthy_cores\": 2"));
        assert!(
            core_p
                .command
                .contains("fx node replace core-1 --role core")
        );

        let worker_p = preview(&w1, &cluster, &[], &form);
        assert_eq!(worker_p.role, "worker");
        assert_eq!(worker_p.quorum_tone, SafetyTone::Ok);
        assert!(worker_p.blocked.is_none());
    }

    #[test]
    fn quorum_loss_on_3_core_cluster_is_blocked_even_with_force_compromised() {
        let c1 = mk_host("core-1", "core", false, false);
        let c2 = mk_host("core-2", "core", false, false);
        let c3_down = mk_host("core-3", "core", true, false);
        let cluster = vec![c1.clone(), c2, c3_down];

        for force in [false, true] {
            let form = ReplaceForm {
                mode: ReplaceMode::Compromised,
                reason: "compromised".to_string(),
                force_compromised: force,
                ..ReplaceForm::default()
            };
            let p = preview(&c1, &cluster, &[], &form);
            assert_eq!(p.quorum_tone, SafetyTone::Danger);
            assert!(p.blocked.is_some(), "force={force}");
            assert!(p.quorum_detail.contains("1 of 3"));
        }
    }

    #[test]
    fn degraded_5_core_requires_force_compromised_then_allows_when_quorum_holds() {
        let cores = [
            mk_host("core-1", "core", false, false),
            mk_host("core-2", "core", false, false),
            mk_host("core-3", "core", false, false),
            mk_host("core-4", "core", false, false),
            mk_host("core-5", "core", true, false),
        ];
        let mut form = ReplaceForm {
            mode: ReplaceMode::Compromised,
            reason: "compromised".to_string(),
            force_compromised: false,
            ..ReplaceForm::default()
        };
        let without_force = preview(&cores[0], &cores, &[], &form);
        assert!(without_force.needs_force_compromised);
        assert!(without_force.blocked.is_some());

        form.force_compromised = true;
        let with_force = preview(&cores[0], &cores, &[], &form);
        assert_eq!(with_force.quorum_tone, SafetyTone::Warn);
        assert!(with_force.blocked.is_none());
        assert!(with_force.command.contains("--force-compromised"));
    }

    #[test]
    fn sole_remaining_replica_holder_is_blocked_even_with_force_compromised() {
        let s1 = mk_host("storage-1", "storage", false, false);
        let s2 = mk_host("storage-2", "storage", false, false);
        let cluster = vec![s1.clone(), s2];
        let vols = vec![
            mk_vol("pgdata", Some("storage-1"), false, None),
            mk_vol("shared-box", Some("storage-1"), false, Some("ceph-pool")),
        ];

        for force in [false, true] {
            let form = ReplaceForm {
                mode: ReplaceMode::Compromised,
                reason: "compromised".to_string(),
                force_compromised: force,
                ..ReplaceForm::default()
            };
            let p = preview(&s1, &cluster, &vols, &form);
            assert_eq!(p.storage_tone, SafetyTone::Danger);
            assert_eq!(p.sole_replica_volumes, ["pgdata"]);
            assert!(p.blocked.is_some(), "force={force}");
        }

        // With only replicated volumes and a healthy storage peer, replacement is allowed.
        let safe_vols = vec![mk_vol("vault", None, true, None)];
        let form = ReplaceForm {
            mode: ReplaceMode::Compromised,
            reason: "compromised".to_string(),
            ..ReplaceForm::default()
        };
        let ok = preview(&s1, &cluster, &safe_vols, &form);
        assert_eq!(ok.storage_tone, SafetyTone::Ok);
        assert!(ok.sole_replica_volumes.is_empty());
        assert!(ok.blocked.is_none());
    }
}
