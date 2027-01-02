//! `fx node replace --yes`: S25 compromised-node replacement workflow (#75).
//!
//! Safety preconditions checked BEFORE any mutation:
//! - Reads the machine's role and membership table from the issuer and refuses
//!   a `--role` that disagrees.
//! - For a **core** machine: verifies voting core/broker quorum safety. Refuses
//!   if removing the node would drop remaining healthy cores below majority
//!   `(total_cores / 2) + 1`, even with `--force-compromised`. If another core
//!   is already down yet majority still holds (e.g. 5-core with 1 other down),
//!   requires explicit `--force-compromised`.
//! - For a **storage** machine (or any node holding replicated volumes/shards):
//!   verifies storage replica health. Refuses if the node is the sole remaining
//!   healthy replica holder for any volume/shard, even with `--force-compromised`.
//!
//! Ordered execution (docs/components/replace-compromised.md):
//! 1. Cut off (`--cut-off`).
//! 2. (Core only) Leave Raft voting membership BEFORE issuer revocation (R2).
//! 3. Revoke node at the issuer (checked before and after, idempotent R3).
//! 4. Wait out in-flight assertions (`ASSERTION_WAIT`, 150 s).
//! 5. Revoke all Felix service principals for the node's role and write the
//!    `MachineIs::Gone` rule so `nl-credentials` refuses it stored passwords.
//! 6. Revoke/evict active workload leases held by the node.
//! 7. Role-specific S25 steps:
//!    - Storage: reassign shard/volume replicas to healthy storage peers and
//!      rotate shared cluster/lease credentials.
//!    - Core: rotate Raft peer token, rotate every tenant's signing key with no
//!      verify-only window, and rotate shared cluster-admin/lease credentials.
//!    - Worker: rotate shared cluster/lease credentials.
//! 8. Emit structured `ninelives:node/replace@1` audit/provenance record.
//! 9. Run optional `--wipe-hook` for step 8 wipe/reimage, or emit clean
//!    wipe/reimage and rejoin (`fx issuer make-token`) instructions.

use std::time::Duration;

use ninelives_join::felixtoken::TokenService;
use ninelives_join::wire::admin::{Outcome, Row, Table};

use super::{Ask, Role};
use crate::controlplane::{
    ControlPlane, CoreQuorum, RaftLeave, ReplaceAuditRecord, Revoked, StorageReplicas, principal_id,
};
use crate::issuer::{self, Fail, Link};
use crate::render::escape;

/// Typed request kind emitted in structured `node/replace` audit records.
const NODE_REPLACE_KIND: &str = "ninelives:node/replace@1";

/// join.md, revocation step 2: the assertion lifetime, Felix's leeway on
/// upstream tokens and 30 s of clock difference.
pub(crate) const ASSERTION_WAIT: Duration = Duration::from_secs(150);

/// How one step ended in this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Result {
    /// Done by this run.
    Done,
    /// Already done, as its owner shows.
    Skipped,
    /// The run stopped here.
    Stopped,
    /// After the stop, or not run by fx yet.
    NotRun,
}

impl Result {
    fn name(self) -> &'static str {
        match self {
            Result::Done => "done",
            Result::Skipped => "already done",
            Result::Stopped => "stopped",
            Result::NotRun => "not run",
        }
    }
}

/// One line of the run's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) label: String,
    pub(crate) result: Result,
    pub(crate) said: String,
}

/// What the run did, its structured `ninelives:node/replace@1` provenance
/// record, wipe/reimage instructions, and its exit status:
/// - `0` when every automated step (including an injected wipe hook) succeeded,
/// - `1` when a safety precondition (quorum loss, sole replica holder), unknown
///   node, or issuer refusal blocked the replacement,
/// - `2` when a person must act (missing `--cut-off`, degraded core needing
///   `--force-compromised`, manual wipe/reimage, or control-plane error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) lines: Vec<Line>,
    pub(crate) audit: ReplaceAuditRecord,
    pub(crate) wipe_instructions: Vec<String>,
    pub(crate) exit: u8,
}

/// Programmatic wipe/reimage hook invoked at step 8 by drivers or tests.
/// Note: per `fx` invariant I13, `fx node replace` never spawns local child
/// processes directly; `--wipe-hook <path>` emits the exact structured wipe
/// command in [`Report::wipe_instructions`] for the operator or external driver.
pub(crate) trait WipeHook {
    fn wipe(
        &mut self,
        node: &str,
        role: Role,
        reason: &str,
        keep_evidence: bool,
    ) -> std::result::Result<String, String>;
}

struct Lines(Vec<Line>);

impl Lines {
    fn push(&mut self, label: &str, result: Result, said: String) {
        self.0.push(Line {
            label: label.to_owned(),
            result,
            said,
        });
    }

    fn end(
        self,
        exit: u8,
        mut audit: ReplaceAuditRecord,
        wipe_instructions: Vec<String>,
    ) -> Report {
        audit.outcome = match exit {
            0 => "completed",
            1 => "refused",
            _ => "stopped",
        }
        .to_owned();
        Report {
            lines: self.0,
            audit,
            wipe_instructions,
            exit,
        }
    }
}

/// One node record from the issuer's `Table::Nodes`.
#[derive(Clone, Debug)]
struct Node {
    id: String,
    role: ninelives_join::state::Role,
    incarnation: [u8; 16],
    not_after: u64,
    revoked: bool,
}

/// Outcome of the core-machine quorum safety check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QuorumEvaluation {
    total_cores: usize,
    healthy_cores_after: usize,
    majority: usize,
    other_cores_down: usize,
}

/// Outcome of the storage replica safety check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StorageEvaluation {
    sole_replica_volumes: Vec<String>,
    healthy_storage_peers: Option<usize>,
}

fn read_nodes(
    link: &mut dyn Link,
    id: &str,
) -> std::result::Result<(Option<Node>, Vec<Node>), Fail> {
    let got = issuer::run(link, &issuer::Ask::List(Table::Nodes))?;
    let mut all = Vec::new();
    let mut found = None;
    for row in got.rows {
        if let Row::Node {
            node,
            role,
            incarnation,
            not_after,
            revoked,
        } = row
        {
            let entry = Node {
                id: node.clone(),
                role,
                incarnation,
                not_after,
                revoked,
            };
            if node == id {
                found = Some(entry.clone());
            }
            all.push(entry);
        }
    }
    if found.is_none() && got.cut {
        return Err(Fail::Error(
            "the issuer's node table is longer than fx reads, and the machine was not in what it read"
                .to_owned(),
        ));
    }
    Ok((found, all))
}

fn wire_role(role: Role) -> ninelives_join::state::Role {
    match role {
        Role::Core => ninelives_join::state::Role::Core,
        Role::Storage => ninelives_join::state::Role::Storage,
        Role::Worker => ninelives_join::state::Role::Worker,
    }
}

fn evaluate_core_quorum(
    target: &str,
    all_nodes: &[Node],
    live: Option<&CoreQuorum>,
) -> QuorumEvaluation {
    if let Some(q) = live {
        let total_cores = q.total_cores;
        let majority = (total_cores / 2).saturating_add(1);
        let healthy_cores_after = q
            .healthy_cores
            .iter()
            .filter(|id| id.as_str() != target)
            .count();
        let other_cores_down = q
            .down_cores
            .iter()
            .filter(|id| id.as_str() != target)
            .count();
        return QuorumEvaluation {
            total_cores,
            healthy_cores_after,
            majority,
            other_cores_down,
        };
    }
    let other_active_cores = all_nodes
        .iter()
        .filter(|m| m.role == ninelives_join::state::Role::Core && !m.revoked && m.id != target)
        .count();
    let total_cores = other_active_cores.saturating_add(1);
    let majority = (total_cores / 2).saturating_add(1);
    QuorumEvaluation {
        total_cores,
        healthy_cores_after: other_active_cores,
        majority,
        other_cores_down: 0,
    }
}

fn evaluate_storage_safety(target: &str, live: Option<&StorageReplicas>) -> StorageEvaluation {
    let Some(s) = live else {
        return StorageEvaluation::default();
    };
    let mut sole_replica_volumes = Vec::new();
    for group in &s.groups {
        let target_holds = group.healthy_holders.iter().any(|h| h == target);
        let other_holds = group.healthy_holders.iter().any(|h| h != target);
        if target_holds && !other_holds {
            sole_replica_volumes.push(group.name.clone());
        }
    }
    let healthy_storage_peers = Some(
        s.healthy_storage_nodes
            .iter()
            .filter(|h| h.as_str() != target)
            .count(),
    );
    StorageEvaluation {
        sole_replica_volumes,
        healthy_storage_peers,
    }
}

fn default_wipe_instructions(ask: &Ask) -> Vec<String> {
    let n = &ask.node;
    let mut instructions = Vec::new();
    if ask.keep_evidence {
        instructions.push(format!(
            "Snapshot {n}'s data disk through the hypervisor or storage driver before wiping, and keep the snapshot out of every cluster machine's reach."
        ));
    }
    if let Some(hook) = ask.run.as_ref().and_then(|r| r.wipe_hook.as_ref()) {
        let keep = if ask.keep_evidence { "1" } else { "0" };
        instructions.push(format!(
            "Run your wipe/reimage hook: NL_REPLACE_NODE={n} NL_REPLACE_ROLE={} NL_REPLACE_KEEP_EVIDENCE={keep} {} --node {n} --role {}",
            ask.role.name(),
            escape(hook.to_string_lossy().as_bytes()),
            ask.role.name()
        ));
    } else {
        instructions.push(format!(
            "Wipe {n} from outside (BMC/IPMI, hypervisor, or PXE/reimage driver): zero the config partition and rewrite/reimage the data partition."
        ));
    }
    if !ask.retire {
        instructions.push(format!(
            "Once {n} is wiped, mint a rejoin token under a NEW node id (never reuse {n}): fx issuer make-token {} <new-node-id> --out <path>",
            ask.role.name()
        ));
    } else {
        instructions.push(format!(
            "{n} is marked --retire: decommission hardware after wiping; no rejoin token is issued."
        ));
    }
    instructions
}

fn failed(lines: &mut Lines, label: &str, fail: Fail) -> u8 {
    match fail {
        Fail::Answered(outcome) => {
            let said = match outcome {
                Outcome::NotFound => "the issuer answered not found",
                Outcome::Refused => "the issuer refused the command",
                Outcome::Done => "the issuer answered done, then could not be read",
            };
            lines.push(label, Result::Stopped, said.to_owned());
            1
        }
        Fail::Error(error) => {
            lines.push(label, Result::Stopped, error);
            2
        }
    }
}

fn base_audit(ask: &Ask) -> ReplaceAuditRecord {
    ReplaceAuditRecord {
        kind: NODE_REPLACE_KIND.to_owned(),
        node: ask.node.clone(),
        role: ask.role.name().to_owned(),
        reason: ask.reason.clone(),
        force_compromised: ask.force_compromised,
        keep_evidence: ask.keep_evidence,
        retire: ask.retire,
        total_cores: None,
        healthy_cores_after: None,
        sole_replica_volumes: Vec::new(),
        healthy_storage_peers: None,
        revoked_principals: Vec::new(),
        revoked_leases: 0,
        rotations: Vec::new(),
        wipe_executed: false,
        outcome: "stopped".to_owned(),
    }
}

/// Runs the steps for `ask` without a wipe hook. `wait` sleeps; tests pass one
/// that records.
#[cfg(test)]
pub(crate) fn run(
    ask: &Ask,
    cut_off: bool,
    link: &mut dyn Link,
    control_plane: Option<(&str, &mut dyn ControlPlane)>,
    wait: &mut dyn FnMut(Duration),
) -> Report {
    run_with_hook(ask, cut_off, link, control_plane, wait, None)
}

/// Runs the full S25 replacement workflow for `ask`, optionally invoking
/// `wipe_hook` at step 8.
pub(crate) fn run_with_hook(
    ask: &Ask,
    cut_off: bool,
    link: &mut dyn Link,
    mut control_plane: Option<(&str, &mut dyn ControlPlane)>,
    wait: &mut dyn FnMut(Duration),
    wipe_hook: Option<&mut dyn WipeHook>,
) -> Report {
    // A node id is a DNS label, checked by parse, so it needs no escaping.
    let n = &ask.node;
    let mut lines = Lines(Vec::new());
    let mut audit = base_audit(ask);
    let wipe_instructions = default_wipe_instructions(ask);

    // 1. Read the machine's role and node table from the issuer before anything changes.
    let (node, all_nodes) = match read_nodes(link, &ask.node) {
        Ok((Some(node), all)) => (node, all),
        Ok((None, _)) => {
            lines.push(
                "role",
                Result::Stopped,
                format!("the issuer has no node {n}; check the id with fx issuer list nodes"),
            );
            return lines.end(1, audit, wipe_instructions);
        }
        Err(fail) => {
            let exit = failed(&mut lines, "role", fail);
            return lines.end(exit, audit, wipe_instructions);
        }
    };
    if node.role != wire_role(ask.role) {
        lines.push(
            "role",
            Result::Stopped,
            format!(
                "the issuer says {n} joined as a {} machine, not {}: run again with --role {}",
                node.role.name(),
                ask.role.name(),
                node.role.name()
            ),
        );
        return lines.end(2, audit, wipe_instructions);
    }

    // Core-machine replacement requires the control plane to verify quorum,
    // leave Raft before step 2, and rotate shared control-plane secrets (S25).
    if ask.role == Role::Core && control_plane.is_none() {
        lines.push(
            "role",
            Result::Stopped,
            format!(
                "{n} is a core machine, which must verify Raft quorum and leave Raft before step 2: \
                 pass --control-plane (and its settings) or preview the steps without --yes"
            ),
        );
        return lines.end(2, audit, wipe_instructions);
    }

    lines.push(
        "role",
        Result::Done,
        format!(
            "the issuer's records say {n} joined as a {} machine",
            ask.role.name()
        ),
    );

    // 2. Safety preconditions BEFORE step 1 or any mutation:
    //    (a) Core/broker quorum majority check
    //    (b) Storage replica health check
    if ask.role == Role::Core {
        let live_quorum = if let Some((_, cp)) = control_plane.as_mut() {
            match cp.core_quorum() {
                Ok(q) => q,
                Err(error) => {
                    lines.push(
                        "safety",
                        Result::Stopped,
                        format!(
                            "could not verify core quorum safety before replacing {n}: {error}"
                        ),
                    );
                    return lines.end(2, audit, wipe_instructions);
                }
            }
        } else {
            None
        };
        let eval = evaluate_core_quorum(n, &all_nodes, live_quorum.as_ref());
        audit.total_cores = Some(eval.total_cores);
        audit.healthy_cores_after = Some(eval.healthy_cores_after);
        if eval.total_cores == 0 || eval.healthy_cores_after < eval.majority {
            let force_note = if ask.force_compromised {
                "; --force-compromised cannot bypass the quorum-safe majority precondition"
            } else {
                ""
            };
            lines.push(
                "safety",
                Result::Stopped,
                format!(
                    "refused: replacing core machine {n} would drop core/broker quorum to {} of {} \
                     voting cores (majority requires {}){force_note}",
                    eval.healthy_cores_after, eval.total_cores, eval.majority
                ),
            );
            audit.outcome = "refused".to_owned();
            if let Some((_, cp)) = control_plane.as_mut() {
                let _ = cp.record_replace(&audit);
            }
            return lines.end(1, audit, wipe_instructions);
        }
        if eval.other_cores_down > 0 && !ask.force_compromised {
            lines.push(
                "safety",
                Result::Stopped,
                format!(
                    "refused: {} other core machine(s) are already down ({} of {} remain healthy, \
                     majority {}); pass --force-compromised to proceed under quorum-safe preconditions",
                    eval.other_cores_down,
                    eval.healthy_cores_after,
                    eval.total_cores,
                    eval.majority
                ),
            );
            audit.outcome = "refused".to_owned();
            if let Some((_, cp)) = control_plane.as_mut() {
                let _ = cp.record_replace(&audit);
            }
            return lines.end(2, audit, wipe_instructions);
        }
        let forced = if ask.force_compromised && eval.other_cores_down > 0 {
            " (--force-compromised verified under quorum-safe preconditions)"
        } else {
            ""
        };
        lines.push(
            "safety",
            Result::Done,
            format!(
                "core quorum safe: {} of {} voting cores remain healthy (majority {}){forced}",
                eval.healthy_cores_after, eval.total_cores, eval.majority
            ),
        );
    }

    if let Some((_, cp)) = control_plane.as_mut() {
        let live_storage = match cp.storage_replicas() {
            Ok(s) => s,
            Err(error) => {
                lines.push(
                    "safety",
                    Result::Stopped,
                    format!(
                        "could not verify storage replica health before replacing {n}: {error}"
                    ),
                );
                return lines.end(2, audit, wipe_instructions);
            }
        };
        if live_storage.is_some() {
            let eval = evaluate_storage_safety(n, live_storage.as_ref());
            audit.sole_replica_volumes = eval.sole_replica_volumes.clone();
            audit.healthy_storage_peers = eval.healthy_storage_peers;
            if !eval.sole_replica_volumes.is_empty() {
                let force_note = if ask.force_compromised {
                    "; --force-compromised cannot override sole-replica data-loss protection"
                } else {
                    ""
                };
                lines.push(
                    "safety",
                    Result::Stopped,
                    format!(
                        "refused: {n} is the sole remaining healthy replica holder for {}; \
                         evacuate or restore another healthy replica before evicting{force_note}",
                        eval.sole_replica_volumes.join(", ")
                    ),
                );
                audit.outcome = "refused".to_owned();
                let _ = cp.record_replace(&audit);
                return lines.end(1, audit, wipe_instructions);
            }
            if ask.role == Role::Storage
                && eval.healthy_storage_peers == Some(0)
                && !ask.force_compromised
            {
                lines.push(
                    "safety",
                    Result::Stopped,
                    format!(
                        "refused: no other healthy storage machines remain to receive replicas from {n}; \
                         add a healthy storage peer or pass --force-compromised if no data remains"
                    ),
                );
                audit.outcome = "refused".to_owned();
                let _ = cp.record_replace(&audit);
                return lines.end(1, audit, wipe_instructions);
            }
            lines.push(
                "safety",
                Result::Done,
                format!(
                    "storage replica health verified: no sole-replica volumes on {n} ({} healthy storage peer(s))",
                    eval.healthy_storage_peers.unwrap_or(0)
                ),
            );
        }
    }

    // Step 1: no driver cuts a machine off yet, so it is the person's word.
    if !cut_off {
        lines.push(
            "1",
            Result::Stopped,
            format!(
                "cut {n} off by hand: power it off or unplug its network, see that it is off from \
                 outside it (its BMC, hypervisor or switch), then run again with --cut-off"
            ),
        );
        return lines.end(2, audit, wipe_instructions);
    }
    lines.push(
        "1",
        Result::Done,
        format!("{n} is cut off, on your word (--cut-off)"),
    );

    // Core step (before step 2): remove the machine from Raft voting membership
    // so it cannot vote on step 4 or any key rotation.
    if ask.role == Role::Core
        && let Some((_, cp)) = control_plane.as_mut()
    {
        match cp.remove_raft_member(n) {
            Ok(RaftLeave::Removed) => {
                lines.push(
                    "core",
                    Result::Done,
                    format!("removed {n} from Raft voting membership"),
                );
            }
            Ok(RaftLeave::AlreadyRemoved) => {
                lines.push(
                    "core",
                    Result::Skipped,
                    format!("{n} is already absent from Raft voting membership"),
                );
            }
            Err(error) => {
                lines.push(
                    "core",
                    Result::Stopped,
                    format!("could not remove {n} from Raft membership: {error}"),
                );
                return lines.end(2, audit, wipe_instructions);
            }
        }
    }

    // Step 2, checked at the issuer before and after.
    if node.revoked {
        lines.push(
            "2",
            Result::Skipped,
            format!("the issuer already shows {n} revoked"),
        );
    } else {
        if let Err(fail) = issuer::run(link, &issuer::Ask::RevokeNode(ask.node.clone())) {
            let exit = failed(&mut lines, "2", fail);
            return lines.end(exit, audit, wipe_instructions);
        }
        match read_nodes(link, &ask.node) {
            Ok((Some(after), _)) if after.revoked => lines.push(
                "2",
                Result::Done,
                format!(
                    "revoked {n} at the issuer; certificates it already holds work until {}",
                    issuer::millis(after.not_after.max(node.not_after))
                ),
            ),
            Ok(_) => {
                lines.push(
                    "2",
                    Result::Stopped,
                    format!("the issuer answered done but does not show {n} revoked; run again"),
                );
                return lines.end(2, audit, wipe_instructions);
            }
            Err(fail) => {
                let exit = failed(&mut lines, "2", fail);
                return lines.end(exit, audit, wipe_instructions);
            }
        }
    }

    // Step 3. An earlier run's revocation time is not in the issuer's
    // records, so a run that skipped step 2 waits the whole time too.
    wait(ASSERTION_WAIT);
    lines.push(
        "3",
        Result::Done,
        format!(
            "waited {} s for assertions issued before step 2 to expire",
            ASSERTION_WAIT.as_secs()
        ),
    );

    // Step 4..8 at the control plane, when fx can reach it.
    let mut stopped = false;
    let mut from = "4";
    if let Some((iss, cp)) = control_plane {
        let mut ended = Vec::new();
        // One that fails does not spare the others: the machine is believed
        // compromised, and each principal revoked is one less it can use.
        // A service with two tokens is one principal.
        let mut services: Vec<&str> = TokenService::of(ask.role.joined())
            .map(TokenService::dir)
            .collect();
        services.dedup();
        for service in services {
            let sub = format!("nl/{n}/{}/{service}", issuer::hex(&node.incarnation));
            let pid = principal_id(iss, &sub);
            let problem = match cp.revoke(&pid) {
                Ok(Revoked::Ended(count)) => {
                    ended.push(format!("{service} ({count} refresh tokens ended)"));
                    audit.revoked_principals.push(pid);
                    continue;
                }
                Ok(Revoked::Partly) => format!(
                    "the control plane revoked {service}'s refresh tokens but not its broker \
                     sessions, since a member predates revocations: run again once the \
                     control plane is upgraded"
                ),
                Err(error) => format!("{service} is not revoked: {error}"),
            };
            lines.push("4", Result::Stopped, problem);
            stopped = true;
        }
        // Its certificates work for some hours yet, and with one of them it
        // could still ask nl-credentials for a stored password.
        if let Err(error) = cp.left(n) {
            lines.push(
                "4",
                Result::Stopped,
                format!("{n} can still get stored credentials: {error}"),
            );
            stopped = true;
        }
        if stopped && !ended.is_empty() {
            lines.push(
                "4",
                Result::Done,
                format!("revoked at the control plane: {}", ended.join(", ")),
            );
        }
        if !stopped {
            lines.push(
                "4",
                Result::Done,
                format!(
                    "revoked {n}'s principals at the control plane, ending their refresh chains and \
                     broker streams: {}; it gets no stored credential any more",
                    ended.join(", ")
                ),
            );
            if ask.role == Role::Storage {
                lines.push(
                    "4",
                    Result::Skipped,
                    format!(
                        "left the node-{n} group's grant: Felix revokes every principal of the \
                         tenant when a group's grant is removed. Only the issuer can assert that \
                         group, and it refuses {n} now. Optional cleanup: DELETE \
                         /v1/tenants/<tenant>/rbac/policies {{\"subject\": \
                         \"group:{iss}#node-{n}\", \"object\": \"node:{n}\", \"action\": \
                         \"node.manage\"}}"
                    ),
                );
            }

            // Step 5: Evict/confirm active leases moved off the replaced node.
            match cp.revoke_leases(n) {
                Ok(eviction) => {
                    audit.revoked_leases = eviction.revoked_leases;
                    let mut detail =
                        format!("evicted {} active lease(s) on {n}", eviction.revoked_leases);
                    if !eviction.moved_workloads.is_empty() {
                        detail.push_str(&format!(
                            "; moved workloads: {}",
                            eviction.moved_workloads.join(", ")
                        ));
                    }
                    if !eviction.unplaced_workloads.is_empty() {
                        detail.push_str(&format!(
                            "; awaiting room: {}",
                            eviction.unplaced_workloads.join(", ")
                        ));
                    }
                    lines.push("5", Result::Done, detail);
                }
                Err(error) => {
                    lines.push(
                        "5",
                        Result::Stopped,
                        format!("could not revoke leases held by {n}: {error}"),
                    );
                    stopped = true;
                }
            }

            // Role-specific S25 replica reassignment & credential rotation.
            if !stopped && ask.role == Role::Storage {
                match cp.reassign_replicas(n) {
                    Ok(reassigned) => {
                        lines.push("storage", Result::Done, reassigned.detail);
                    }
                    Err(error) => {
                        lines.push(
                            "storage",
                            Result::Stopped,
                            format!("could not reassign storage replicas from {n}: {error}"),
                        );
                        stopped = true;
                    }
                }
            }

            if !stopped && ask.role == Role::Core {
                match cp.rotate_raft_peer_token() {
                    Ok(rot) => {
                        audit.rotations.push(rot.detail.clone());
                        lines.push("core", Result::Done, rot.detail);
                    }
                    Err(error) => {
                        lines.push(
                            "core",
                            Result::Stopped,
                            format!("could not rotate Raft peer token: {error}"),
                        );
                        stopped = true;
                    }
                }
                if !stopped {
                    match cp.rotate_tenant_signing_keys() {
                        Ok(rot) => {
                            audit.rotations.push(rot.detail.clone());
                            lines.push("core", Result::Done, rot.detail);
                        }
                        Err(error) => {
                            lines.push(
                                "core",
                                Result::Stopped,
                                format!("could not rotate tenant signing keys: {error}"),
                            );
                            stopped = true;
                        }
                    }
                }
            }

            if !stopped {
                match cp.rotate_cluster_credentials(n, ask.role.joined()) {
                    Ok(rot) => {
                        audit.rotations.push(rot.detail.clone());
                        let label = if ask.role == Role::Core {
                            "core"
                        } else {
                            "rotate"
                        };
                        lines.push(label, Result::Done, rot.detail);
                    }
                    Err(error) => {
                        let label = if ask.role == Role::Core {
                            "core"
                        } else {
                            "rotate"
                        };
                        lines.push(
                            label,
                            Result::Stopped,
                            format!("could not rotate shared cluster/lease credentials: {error}"),
                        );
                        stopped = true;
                    }
                }
            }

            // Optional wipe/reimage hook (step 8) when all revocations & rotations succeeded.
            let mut hook_ran = false;
            if !stopped && let Some(hook) = wipe_hook {
                match hook.wipe(n, ask.role, &ask.reason, ask.keep_evidence) {
                    Ok(msg) => {
                        audit.wipe_executed = true;
                        hook_ran = true;
                        lines.push("8", Result::Done, msg);
                    }
                    Err(error) => {
                        lines.push("8", Result::Stopped, error);
                        stopped = true;
                    }
                }
            }

            // Structured `ninelives:node/replace@1` audit & provenance record.
            audit.outcome = if !stopped && hook_ran {
                "completed".to_owned()
            } else {
                "stopped".to_owned()
            };
            match cp.record_replace(&audit) {
                Ok(()) => {
                    lines.push(
                        "audit",
                        Result::Done,
                        format!(
                            "recorded {} provenance for {n} ({} principal(s) revoked, {} rotation(s))",
                            audit.kind,
                            audit.revoked_principals.len(),
                            audit.rotations.len()
                        ),
                    );
                }
                Err(error) => {
                    lines.push(
                        "audit",
                        Result::Stopped,
                        format!("could not record {} audit provenance: {error}", audit.kind),
                    );
                    stopped = true;
                }
            }

            if !stopped && hook_ran {
                lines.push(
                    "6",
                    Result::NotRun,
                    format!(
                        "rotate any external target actuation credentials {n} could resolve (BMC, hypervisor, storage targets) at their targets"
                    ),
                );
                if !ask.retire {
                    lines.push(
                        "9",
                        Result::NotRun,
                        format!(
                            "once {n} is wiped: fx issuer make-token {} <new node id> --out <path>; {n} is never reused",
                            ask.role.name()
                        ),
                    );
                }
                return lines.end(0, audit, wipe_instructions);
            }
            if !stopped {
                from = "6";
            }
        }
    }

    // Remaining steps fx did not run automatically.
    for step in super::plan(ask).into_iter().skip_while(|s| s.label != from) {
        if step.label == "9" {
            lines.push(
                "9",
                Result::NotRun,
                format!(
                    "once {n} is wiped: fx issuer make-token {} <new node id> --out <path>; {n} is never reused",
                    ask.role.name()
                ),
            );
            continue;
        }
        if stopped {
            lines.push(
                &step.label,
                Result::NotRun,
                format!("{}: {}", step.what, step.request),
            );
            continue;
        }
        stopped = true;
        let how = if step.label == "4" {
            "fx does this step only with --control-plane; do it by hand, then the steps after it in order"
        } else {
            "manual or external action required; do it by hand, then the steps after it in order"
        };
        lines.push(
            &step.label,
            Result::Stopped,
            format!("{how}: {}: {}", step.what, step.request),
        );
    }
    lines.end(2, audit, wipe_instructions)
}

/// The report as text.
pub(crate) fn text(ask: &Ask, report: &Report) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Replacing {} ({}), because: {}",
        escape(ask.node.as_bytes()),
        ask.role.name(),
        escape(ask.reason.as_bytes())
    );
    for line in &report.lines {
        let _ = writeln!(
            out,
            "  {:>7}  {:<12} {}",
            line.label,
            line.result.name(),
            escape(line.said.as_bytes())
        );
    }
    if !report.wipe_instructions.is_empty() && report.exit != 1 {
        let _ = writeln!(out, "\nWipe & rejoin instructions:");
        for (idx, step) in report.wipe_instructions.iter().enumerate() {
            let _ = writeln!(
                out,
                "  {}. {}",
                idx.saturating_add(1),
                escape(step.as_bytes())
            );
        }
    }
    out
}

/// The report as JSON.
pub(crate) fn json(ask: &Ask, report: &Report) -> String {
    let steps: Vec<serde_json::Value> = report
        .lines
        .iter()
        .map(|l| {
            serde_json::json!({
                "label": l.label,
                "result": l.result.name(),
                "said": l.said,
            })
        })
        .collect();
    let value = serde_json::json!({
        "node": ask.node,
        "role": ask.role.name(),
        "reason": ask.reason,
        "force_compromised": ask.force_compromised,
        "preview": false,
        "steps": steps,
        "audit": report.audit.to_json(),
        "wipe_instructions": report.wipe_instructions,
        "exit": report.exit,
    });
    let mut out = crate::render::escaped(value).to_string();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests;
