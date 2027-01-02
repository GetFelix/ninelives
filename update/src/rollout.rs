//! Quorum-safe staged rollout planner (S9, S22; #8, #66).
//!
//! Enforces NineLives's cluster upgrade safety invariants:
//!
//! - **Quorum protection:** never updates more core machines at once than the
//!   cluster can lose; strictly serializes core, storage, and issuer updates
//!   to **at most 1 node at a time** and refuses to start or advance while
//!   quorum is degraded.
//! - **Canary & rollback halt:** immediately halts the rollout if any node
//!   rolled back (`rolled_back == true`), entered `SlotState::Bad`, or became
//!   unhealthy.
//! - **Staged progression:** advances deterministically through
//!   `Canary -> Wave -> Remainder` waves, waiting for in-flight `PendingTrial`
//!   nodes to confirm `Good` before starting the next wave.
//! - **S9 deadline reporting:** identifies every cluster node whose running
//!   image is past its S9 patch deadline.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::manifest::{RoleProfile, evaluate_patch_deadline};
use crate::slots::SlotState;

/// Maximum serialized cluster snapshot size (1 MiB).
pub const MAX_CLUSTER_SNAPSHOT_BYTES: usize = 1024 * 1024;

/// Default maximum percentage of compute nodes updated in a single post-canary wave.
pub const DEFAULT_COMPUTE_WAVE_PERCENT: u32 = 25;

/// Observed state of one cluster machine for rollout planning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterNode {
    /// Unique machine identifier (e.g. `"core-1"`, `"compute-03"`).
    pub id: String,
    /// Machine role profile (`core`, `storage`, `compute`, `issuer`).
    pub role: RoleProfile,
    /// Currently running release version.
    pub current_version: String,
    /// Currently running S13 security epoch.
    pub current_epoch: u64,
    /// Whether the machine is currently healthy and reporting to the cluster.
    pub healthy: bool,
    /// Current A/B slot state of the machine's update lifecycle.
    pub slot_state: SlotState,
    /// Whether this node rolled back during the current rollout.
    #[serde(default)]
    pub rolled_back: bool,
    /// Optional S9 patch deadline for the currently running image (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_deadline_at: Option<u64>,
}

/// Cluster-wide inventory snapshot fed to [`plan_rollout`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSnapshot {
    /// Cluster identifier.
    pub cluster: String,
    /// All active machines in the cluster.
    pub nodes: Vec<ClusterNode>,
}

/// Policy knobs controlling staged rollout waves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPolicy {
    /// Target S13 security epoch to roll out.
    pub target_epoch: u64,
    /// Maximum percentage of compute nodes in a post-canary wave (`1..=50`).
    pub compute_wave_percent: u32,
}

impl RolloutPolicy {
    /// Creates a policy targeting `target_epoch` with default safe wave sizing.
    #[must_use]
    pub const fn new(target_epoch: u64) -> Self {
        Self {
            target_epoch,
            compute_wave_percent: DEFAULT_COMPUTE_WAVE_PERCENT,
        }
    }
}

/// Stage classification of a rollout wave.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveStage {
    /// Single canary machine verified before wider rollout.
    Canary,
    /// Intermediate bounded wave.
    Wave,
    /// Final remaining nodes.
    Remainder,
}

/// A planned wave of nodes that may be updated together once prior waves confirm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutWave {
    /// 1-based wave index.
    pub wave_index: usize,
    /// Role profile targeted by this wave.
    pub role: RoleProfile,
    /// Stage label (`canary`, `wave`, `remainder`).
    pub stage: WaveStage,
    /// Ordered node IDs in this wave.
    pub node_ids: Vec<String>,
}

/// Overall decision of the rollout planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStatus {
    /// Next wave is safe to dispatch now.
    Ready,
    /// One or more nodes are currently in `PendingTrial`; wait for confirmation.
    Waiting,
    /// Rollout halted due to degraded quorum, canary rollback, or unhealthy node.
    Halted,
    /// Every node is already healthy at `>= target_epoch`.
    Complete,
}

/// Quorum health summary included in every [`RolloutPlan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumSummary {
    /// Total core nodes in cluster.
    pub core_total: usize,
    /// Healthy core nodes.
    pub core_healthy: usize,
    /// Minimum core nodes required for Raft quorum (`core_total / 2 + 1`).
    pub core_quorum_required: usize,
    /// Core nodes currently updating (`PendingTrial`).
    pub core_in_flight: usize,
    /// Total storage nodes.
    pub storage_total: usize,
    /// Healthy storage nodes.
    pub storage_healthy: usize,
    /// Storage nodes currently updating (`PendingTrial`).
    pub storage_in_flight: usize,
    /// Total issuer nodes.
    pub issuer_total: usize,
    /// Healthy issuer nodes.
    pub issuer_healthy: usize,
    /// Total compute nodes.
    pub compute_total: usize,
    /// Healthy compute nodes.
    pub compute_healthy: usize,
}

/// One node flagged as past its S9 patch deadline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverdueNode {
    /// Machine ID.
    pub node_id: String,
    /// Machine role.
    pub role: RoleProfile,
    /// Running image version.
    pub current_version: String,
    /// Running security epoch.
    pub current_epoch: u64,
    /// Seconds past the S9 deadline.
    pub overdue_secs: u64,
}

/// Deterministic rollout plan emitted by [`plan_rollout`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutPlan {
    /// Cluster identifier.
    pub cluster: String,
    /// Target S13 security epoch.
    pub target_epoch: u64,
    /// Overall planner decision (`ready`, `waiting`, `halted`, `complete`).
    pub status: RolloutStatus,
    /// Human-readable reason when `status` is `halted` or `waiting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Nodes that triggered a halt (rolled back, `Bad`, or unhealthy).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offending_nodes: Vec<String>,
    /// Single next wave safe to dispatch immediately (present only when `status == Ready`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_wave: Option<RolloutWave>,
    /// Full remaining wave schedule (empty if `Complete` or `Halted`).
    pub waves: Vec<RolloutWave>,
    /// Cluster quorum health summary.
    pub quorum: QuorumSummary,
    /// Nodes past their S9 patch deadline at `now`.
    pub overdue_s9_nodes: Vec<OverdueNode>,
}

/// Errors validating cluster snapshot or rollout policy inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RolloutError {
    /// Input exceeded maximum size.
    Oversized { actual: usize, max: usize },
    /// JSON parse error.
    Json(String),
    /// Invalid snapshot or policy parameter.
    InvalidInput(String),
}

impl fmt::Display for RolloutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RolloutError::Oversized { actual, max } => {
                write!(f, "cluster snapshot size {actual} exceeds {max} bytes")
            }
            RolloutError::Json(msg) => write!(f, "json error: {msg}"),
            RolloutError::InvalidInput(msg) => write!(f, "invalid rollout input: {msg}"),
        }
    }
}

impl std::error::Error for RolloutError {}

/// Parses a [`ClusterSnapshot`] from bounded JSON bytes.
///
/// # Errors
///
/// Returns [`RolloutError`] on oversize, malformed JSON, or duplicate/empty node IDs.
pub fn parse_cluster_snapshot(bytes: &[u8]) -> Result<ClusterSnapshot, RolloutError> {
    if bytes.len() > MAX_CLUSTER_SNAPSHOT_BYTES {
        return Err(RolloutError::Oversized {
            actual: bytes.len(),
            max: MAX_CLUSTER_SNAPSHOT_BYTES,
        });
    }
    let snapshot: ClusterSnapshot =
        serde_json::from_slice(bytes).map_err(|e| RolloutError::Json(e.to_string()))?;
    validate_snapshot(&snapshot)?;
    Ok(snapshot)
}

fn validate_snapshot(snapshot: &ClusterSnapshot) -> Result<(), RolloutError> {
    if snapshot.cluster.is_empty() {
        return Err(RolloutError::InvalidInput(
            "cluster name must not be empty".to_owned(),
        ));
    }
    if snapshot.nodes.is_empty() {
        return Err(RolloutError::InvalidInput(
            "cluster must contain at least one node".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    for node in &snapshot.nodes {
        if node.id.is_empty() {
            return Err(RolloutError::InvalidInput(
                "node id must not be empty".to_owned(),
            ));
        }
        if !seen.insert(node.id.as_str()) {
            return Err(RolloutError::InvalidInput(format!(
                "duplicate node id `{}`",
                node.id
            )));
        }
    }
    Ok(())
}

/// Computes a quorum-safe staged [`RolloutPlan`] for `snapshot` targeting `policy.target_epoch`.
///
/// # Errors
///
/// Returns [`RolloutError::InvalidInput`] if `snapshot` or `policy` is malformed.
pub fn plan_rollout(
    snapshot: &ClusterSnapshot,
    policy: RolloutPolicy,
    now: u64,
) -> Result<RolloutPlan, RolloutError> {
    validate_snapshot(snapshot)?;
    if policy.target_epoch == 0 {
        return Err(RolloutError::InvalidInput(
            "target_epoch must be >= 1".to_owned(),
        ));
    }
    if policy.compute_wave_percent == 0 || policy.compute_wave_percent > 50 {
        return Err(RolloutError::InvalidInput(
            "compute_wave_percent must be within 1..=50".to_owned(),
        ));
    }

    let quorum = summarize_quorum(&snapshot.nodes);
    let overdue_s9_nodes = collect_overdue_s9(&snapshot.nodes, now);

    // 1. Check for rollbacks or Bad slots anywhere in the cluster -> HALT immediately.
    let mut rollback_nodes: Vec<String> = snapshot
        .nodes
        .iter()
        .filter(|n| n.rolled_back || n.slot_state == SlotState::Bad)
        .map(|n| n.id.clone())
        .collect();
    rollback_nodes.sort();
    if !rollback_nodes.is_empty() {
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Halted,
            reason: Some(format!(
                "rollout halted: node(s) rolled back or entered Bad slot state: {}",
                rollback_nodes.join(", ")
            )),
            offending_nodes: rollback_nodes,
            next_wave: None,
            waves: Vec::new(),
            quorum,
            overdue_s9_nodes,
        });
    }

    // 2. Check for any unhealthy node that was already upgraded (canary failure) -> HALT.
    let mut unhealthy_upgraded: Vec<String> = snapshot
        .nodes
        .iter()
        .filter(|n| !n.healthy && n.current_epoch >= policy.target_epoch)
        .map(|n| n.id.clone())
        .collect();
    unhealthy_upgraded.sort();
    if !unhealthy_upgraded.is_empty() {
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Halted,
            reason: Some(format!(
                "rollout halted: upgraded canary/wave node(s) became unhealthy: {}",
                unhealthy_upgraded.join(", ")
            )),
            offending_nodes: unhealthy_upgraded,
            next_wave: None,
            waves: Vec::new(),
            quorum,
            overdue_s9_nodes,
        });
    }

    // 3. Check cluster quorum safety BEFORE scheduling any updates.
    //    Core Raft quorum: healthy_core MUST strictly exceed core_quorum_required
    //    so losing 1 core node during reboot still maintains quorum!
    if quorum.core_total > 0 && quorum.core_healthy <= quorum.core_quorum_required {
        let mut unhealthy_core: Vec<String> = snapshot
            .nodes
            .iter()
            .filter(|n| n.role == RoleProfile::Core && !n.healthy)
            .map(|n| n.id.clone())
            .collect();
        unhealthy_core.sort();
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Halted,
            reason: Some(format!(
                "rollout halted: core quorum degraded or lacks fault tolerance ({}/{} healthy, quorum requires {})",
                quorum.core_healthy, quorum.core_total, quorum.core_quorum_required
            )),
            offending_nodes: unhealthy_core,
            next_wave: None,
            waves: Vec::new(),
            quorum,
            overdue_s9_nodes,
        });
    }

    // Storage redundancy check: if any storage node is already unhealthy, do not
    // take another storage node down for upgrade.
    if quorum.storage_total > 0 && quorum.storage_healthy < quorum.storage_total {
        let mut unhealthy_storage: Vec<String> = snapshot
            .nodes
            .iter()
            .filter(|n| n.role == RoleProfile::Storage && !n.healthy)
            .map(|n| n.id.clone())
            .collect();
        unhealthy_storage.sort();
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Halted,
            reason: Some(format!(
                "rollout halted: storage fault domain degraded ({}/{} healthy)",
                quorum.storage_healthy, quorum.storage_total
            )),
            offending_nodes: unhealthy_storage,
            next_wave: None,
            waves: Vec::new(),
            quorum,
            overdue_s9_nodes,
        });
    }

    // Issuer check: if multiple issuers exist and fewer than all are healthy, halt.
    if quorum.issuer_total > 1 && quorum.issuer_healthy < quorum.issuer_total {
        let mut unhealthy_issuer: Vec<String> = snapshot
            .nodes
            .iter()
            .filter(|n| n.role == RoleProfile::Issuer && !n.healthy)
            .map(|n| n.id.clone())
            .collect();
        unhealthy_issuer.sort();
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Halted,
            reason: Some(format!(
                "rollout halted: issuer redundancy degraded ({}/{} healthy)",
                quorum.issuer_healthy, quorum.issuer_total
            )),
            offending_nodes: unhealthy_issuer,
            next_wave: None,
            waves: Vec::new(),
            quorum,
            overdue_s9_nodes,
        });
    }

    // 4. If any node is currently in `PendingTrial`, wait before advancing to
    //    guarantee strictly serialized core/storage/issuer updates and canary
    //    confirmation before subsequent waves.
    let mut in_flight: Vec<String> = snapshot
        .nodes
        .iter()
        .filter(|n| n.slot_state == SlotState::PendingTrial)
        .map(|n| n.id.clone())
        .collect();
    in_flight.sort();
    if !in_flight.is_empty() {
        let waves = build_remaining_waves(&snapshot.nodes, policy);
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Waiting,
            reason: Some(format!(
                "waiting for in-flight PendingTrial node(s) to confirm Good: {}",
                in_flight.join(", ")
            )),
            offending_nodes: Vec::new(),
            next_wave: None,
            waves,
            quorum,
            overdue_s9_nodes,
        });
    }

    // 5. Build deterministic canary -> wave -> remainder schedule for all nodes
    //    still below `policy.target_epoch`.
    let waves = build_remaining_waves(&snapshot.nodes, policy);
    if waves.is_empty() {
        // Also check if any unhealthy older node was skipped; if all are healthy
        // and at target_epoch, the rollout is complete.
        let mut unhealthy_stale: Vec<String> = snapshot
            .nodes
            .iter()
            .filter(|n| !n.healthy && n.current_epoch < policy.target_epoch)
            .map(|n| n.id.clone())
            .collect();
        unhealthy_stale.sort();
        if !unhealthy_stale.is_empty() {
            return Ok(RolloutPlan {
                cluster: snapshot.cluster.clone(),
                target_epoch: policy.target_epoch,
                status: RolloutStatus::Halted,
                reason: Some(format!(
                    "rollout halted: remaining node(s) unhealthy: {}",
                    unhealthy_stale.join(", ")
                )),
                offending_nodes: unhealthy_stale,
                next_wave: None,
                waves: Vec::new(),
                quorum,
                overdue_s9_nodes,
            });
        }
        return Ok(RolloutPlan {
            cluster: snapshot.cluster.clone(),
            target_epoch: policy.target_epoch,
            status: RolloutStatus::Complete,
            reason: None,
            offending_nodes: Vec::new(),
            next_wave: None,
            waves: Vec::new(),
            quorum,
            overdue_s9_nodes,
        });
    }

    let next_wave = waves.first().cloned();
    Ok(RolloutPlan {
        cluster: snapshot.cluster.clone(),
        target_epoch: policy.target_epoch,
        status: RolloutStatus::Ready,
        reason: None,
        offending_nodes: Vec::new(),
        next_wave,
        waves,
        quorum,
        overdue_s9_nodes,
    })
}

fn summarize_quorum(nodes: &[ClusterNode]) -> QuorumSummary {
    let mut core_total = 0usize;
    let mut core_healthy = 0usize;
    let mut core_in_flight = 0usize;
    let mut storage_total = 0usize;
    let mut storage_healthy = 0usize;
    let mut storage_in_flight = 0usize;
    let mut issuer_total = 0usize;
    let mut issuer_healthy = 0usize;
    let mut compute_total = 0usize;
    let mut compute_healthy = 0usize;

    for n in nodes {
        match n.role {
            RoleProfile::Core => {
                core_total = core_total.saturating_add(1);
                if n.healthy {
                    core_healthy = core_healthy.saturating_add(1);
                }
                if n.slot_state == SlotState::PendingTrial {
                    core_in_flight = core_in_flight.saturating_add(1);
                }
            }
            RoleProfile::Storage => {
                storage_total = storage_total.saturating_add(1);
                if n.healthy {
                    storage_healthy = storage_healthy.saturating_add(1);
                }
                if n.slot_state == SlotState::PendingTrial {
                    storage_in_flight = storage_in_flight.saturating_add(1);
                }
            }
            RoleProfile::Issuer => {
                issuer_total = issuer_total.saturating_add(1);
                if n.healthy {
                    issuer_healthy = issuer_healthy.saturating_add(1);
                }
            }
            RoleProfile::Compute => {
                compute_total = compute_total.saturating_add(1);
                if n.healthy {
                    compute_healthy = compute_healthy.saturating_add(1);
                }
            }
        }
    }

    let core_quorum_required = if core_total == 0 {
        0
    } else {
        (core_total / 2).saturating_add(1)
    };

    QuorumSummary {
        core_total,
        core_healthy,
        core_quorum_required,
        core_in_flight,
        storage_total,
        storage_healthy,
        storage_in_flight,
        issuer_total,
        issuer_healthy,
        compute_total,
        compute_healthy,
    }
}

fn collect_overdue_s9(nodes: &[ClusterNode], now: u64) -> Vec<OverdueNode> {
    let mut out = Vec::new();
    for n in nodes {
        let status = evaluate_patch_deadline(n.patch_deadline_at, now);
        if status.overdue {
            out.push(OverdueNode {
                node_id: n.id.clone(),
                role: n.role,
                current_version: n.current_version.clone(),
                current_epoch: n.current_epoch,
                overdue_secs: status.overdue_secs,
            });
        }
    }
    out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    out
}

fn build_remaining_waves(nodes: &[ClusterNode], policy: RolloutPolicy) -> Vec<RolloutWave> {
    let mut waves = Vec::new();
    let mut next_index: usize = 1;

    // 1. Core nodes: strictly 1 node per wave (never concurrent).
    append_serial_role_waves(
        nodes,
        RoleProfile::Core,
        policy.target_epoch,
        &mut waves,
        &mut next_index,
    );

    // 2. Storage nodes: strictly 1 node per wave (never concurrent).
    append_serial_role_waves(
        nodes,
        RoleProfile::Storage,
        policy.target_epoch,
        &mut waves,
        &mut next_index,
    );

    // 3. Issuer nodes: strictly 1 node per wave.
    append_serial_role_waves(
        nodes,
        RoleProfile::Issuer,
        policy.target_epoch,
        &mut waves,
        &mut next_index,
    );

    // 4. Compute nodes: canary (1 node) -> bounded waves -> remainder.
    let mut pending_compute: Vec<String> = nodes
        .iter()
        .filter(|n| {
            n.role == RoleProfile::Compute
                && n.healthy
                && n.current_epoch < policy.target_epoch
                && n.slot_state != SlotState::PendingTrial
        })
        .map(|n| n.id.clone())
        .collect();
    pending_compute.sort();

    if !pending_compute.is_empty() {
        let already_upgraded_compute = nodes
            .iter()
            .filter(|n| {
                n.role == RoleProfile::Compute
                    && n.healthy
                    && n.current_epoch >= policy.target_epoch
            })
            .count();
        let total_compute = nodes
            .iter()
            .filter(|n| n.role == RoleProfile::Compute)
            .count();

        let mut offset = 0usize;
        // If no compute node has been upgraded to `target_epoch` yet, start with
        // a 1-node canary wave.
        if already_upgraded_compute == 0
            && let Some(canary_id) = pending_compute.first()
        {
            waves.push(RolloutWave {
                wave_index: next_index,
                role: RoleProfile::Compute,
                stage: WaveStage::Canary,
                node_ids: vec![canary_id.clone()],
            });
            next_index = next_index.saturating_add(1);
            offset = 1;
        }

        // Compute bounded wave size: ceil(total_compute * percent / 100), clamped
        // to [1, max(1, (total_compute - 1) / 2)] so at least a majority of compute
        // nodes always stay online.
        let pct = usize::try_from(policy.compute_wave_percent).unwrap_or(25);
        let pct_wave = total_compute.saturating_mul(pct).saturating_add(99) / 100;
        let max_majority_safe = total_compute.saturating_sub(1) / 2;
        let wave_size = pct_wave.max(1).min(max_majority_safe.max(1));

        while offset < pending_compute.len() {
            let end = offset.saturating_add(wave_size).min(pending_compute.len());
            let chunk = pending_compute
                .get(offset..end)
                .map(<[String]>::to_vec)
                .unwrap_or_default();
            let stage = if end == pending_compute.len() {
                WaveStage::Remainder
            } else {
                WaveStage::Wave
            };
            waves.push(RolloutWave {
                wave_index: next_index,
                role: RoleProfile::Compute,
                stage,
                node_ids: chunk,
            });
            next_index = next_index.saturating_add(1);
            offset = end;
        }
    }

    waves
}

fn append_serial_role_waves(
    nodes: &[ClusterNode],
    role: RoleProfile,
    target_epoch: u64,
    waves: &mut Vec<RolloutWave>,
    next_index: &mut usize,
) {
    let mut pending: Vec<String> = nodes
        .iter()
        .filter(|n| {
            n.role == role
                && n.healthy
                && n.current_epoch < target_epoch
                && n.slot_state != SlotState::PendingTrial
        })
        .map(|n| n.id.clone())
        .collect();
    pending.sort();

    let already_upgraded = nodes
        .iter()
        .filter(|n| n.role == role && n.healthy && n.current_epoch >= target_epoch)
        .count();

    let total = pending.len();
    for (idx, node_id) in pending.into_iter().enumerate() {
        let stage = if idx == 0 && already_upgraded == 0 {
            WaveStage::Canary
        } else if idx.saturating_add(1) == total {
            WaveStage::Remainder
        } else {
            WaveStage::Wave
        };
        waves.push(RolloutWave {
            wave_index: *next_index,
            role,
            stage,
            node_ids: vec![node_id],
        });
        *next_index = next_index.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, role: RoleProfile, epoch: u64) -> ClusterNode {
        ClusterNode {
            id: id.to_owned(),
            role,
            current_version: format!("0.{epoch}.0"),
            current_epoch: epoch,
            healthy: true,
            slot_state: SlotState::Active,
            rolled_back: false,
            patch_deadline_at: None,
        }
    }

    #[test]
    fn serializes_core_and_storage_and_stages_compute_canary_wave_remainder() {
        let snapshot = ClusterSnapshot {
            cluster: "prod-us-east".to_owned(),
            nodes: vec![
                node("core-1", RoleProfile::Core, 1),
                node("core-2", RoleProfile::Core, 1),
                node("core-3", RoleProfile::Core, 1),
                node("storage-1", RoleProfile::Storage, 1),
                node("storage-2", RoleProfile::Storage, 1),
                node("compute-1", RoleProfile::Compute, 1),
                node("compute-2", RoleProfile::Compute, 1),
                node("compute-3", RoleProfile::Compute, 1),
                node("compute-4", RoleProfile::Compute, 1),
                node("compute-5", RoleProfile::Compute, 1),
                node("compute-6", RoleProfile::Compute, 1),
                node("compute-7", RoleProfile::Compute, 1),
                node("compute-8", RoleProfile::Compute, 1),
            ],
        };

        let plan = plan_rollout(&snapshot, RolloutPolicy::new(2), 1_800_000_000).unwrap();
        assert_eq!(plan.status, RolloutStatus::Ready);
        let next = plan.next_wave.as_ref().unwrap();
        assert_eq!(next.role, RoleProfile::Core);
        assert_eq!(next.stage, WaveStage::Canary);
        assert_eq!(next.node_ids, vec!["core-1"]);

        // Verify every core and storage wave has strictly 1 node.
        for w in &plan.waves {
            if matches!(w.role, RoleProfile::Core | RoleProfile::Storage) {
                assert_eq!(w.node_ids.len(), 1);
            }
        }
        // Compute waves start with 1 canary, then bounded 25% waves (2 nodes), then remainder.
        let compute_waves: Vec<&RolloutWave> = plan
            .waves
            .iter()
            .filter(|w| w.role == RoleProfile::Compute)
            .collect();
        assert_eq!(compute_waves[0].stage, WaveStage::Canary);
        assert_eq!(compute_waves[0].node_ids.len(), 1);
        assert_eq!(compute_waves[1].stage, WaveStage::Wave);
        assert_eq!(compute_waves[1].node_ids.len(), 2);
        assert_eq!(compute_waves.last().unwrap().stage, WaveStage::Remainder);
    }

    #[test]
    fn blocks_concurrent_core_updates_while_one_is_pending_trial() {
        let mut n1 = node("core-1", RoleProfile::Core, 1);
        n1.slot_state = SlotState::PendingTrial;
        let snapshot = ClusterSnapshot {
            cluster: "prod".to_owned(),
            nodes: vec![
                n1,
                node("core-2", RoleProfile::Core, 1),
                node("core-3", RoleProfile::Core, 1),
            ],
        };

        let plan = plan_rollout(&snapshot, RolloutPolicy::new(2), 1_800_000_000).unwrap();
        assert_eq!(plan.status, RolloutStatus::Waiting);
        assert!(plan.next_wave.is_none());
    }

    #[test]
    fn halts_immediately_on_degraded_core_quorum() {
        let mut n3 = node("core-3", RoleProfile::Core, 1);
        n3.healthy = false;
        let snapshot = ClusterSnapshot {
            cluster: "prod".to_owned(),
            nodes: vec![
                node("core-1", RoleProfile::Core, 1),
                node("core-2", RoleProfile::Core, 1),
                n3,
            ],
        };

        let plan = plan_rollout(&snapshot, RolloutPolicy::new(2), 1_800_000_000).unwrap();
        assert_eq!(plan.status, RolloutStatus::Halted);
        assert_eq!(plan.offending_nodes, vec!["core-3"]);
        assert!(plan.waves.is_empty());
    }

    #[test]
    fn halts_immediately_on_canary_rollback() {
        let mut canary = node("core-1", RoleProfile::Core, 1);
        canary.rolled_back = true;
        canary.slot_state = SlotState::Bad;
        let snapshot = ClusterSnapshot {
            cluster: "prod".to_owned(),
            nodes: vec![
                canary,
                node("core-2", RoleProfile::Core, 1),
                node("core-3", RoleProfile::Core, 1),
            ],
        };

        let plan = plan_rollout(&snapshot, RolloutPolicy::new(2), 1_800_000_000).unwrap();
        assert_eq!(plan.status, RolloutStatus::Halted);
        assert_eq!(plan.offending_nodes, vec!["core-1"]);
    }

    #[test]
    fn reports_overdue_s9_nodes() {
        let mut stale = node("core-2", RoleProfile::Core, 1);
        stale.patch_deadline_at = Some(1_799_999_000);
        let snapshot = ClusterSnapshot {
            cluster: "prod".to_owned(),
            nodes: vec![
                node("core-1", RoleProfile::Core, 2),
                stale,
                node("core-3", RoleProfile::Core, 2),
            ],
        };

        let plan = plan_rollout(&snapshot, RolloutPolicy::new(2), 1_800_000_000).unwrap();
        assert_eq!(plan.overdue_s9_nodes.len(), 1);
        assert_eq!(plan.overdue_s9_nodes[0].node_id, "core-2");
        assert_eq!(plan.overdue_s9_nodes[0].overdue_secs, 1_000);
    }
}
