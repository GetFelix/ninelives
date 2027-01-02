use ninelives_join::state::Role as WireRole;
use ninelives_join::wire::admin::{Answer, Command, Page};

use super::*;
use crate::issuer::Link;

/// An issuer that keeps one node table and answers List and Revoke node
/// as the real one does; `refuse` answers every Revoke node refused.
struct FakeIssuer {
    nodes: Vec<Row>,
    asked: Vec<Command>,
    refuse: bool,
    /// Answer done to Revoke node without recording it.
    lie: bool,
    down: bool,
}

impl FakeIssuer {
    fn new(role: WireRole, revoked: bool) -> Self {
        Self {
            nodes: vec![
                row("worker-1", WireRole::Worker, false),
                row("worker-2", role, revoked),
            ],
            asked: Vec::new(),
            refuse: false,
            lie: false,
            down: false,
        }
    }

    fn revokes(&self) -> usize {
        self.asked
            .iter()
            .filter(|c| matches!(c, Command::RevokeNode { .. }))
            .count()
    }
}

fn row(id: &str, role: WireRole, revoked: bool) -> Row {
    Row::Node {
        node: id.to_owned(),
        role,
        incarnation: [0xab; 16],
        not_after: 1_766_448_000_000,
        revoked,
    }
}

impl Link for FakeIssuer {
    fn ask(&mut self, command: &Command) -> std::result::Result<Answer, String> {
        self.asked.push(command.clone());
        if self.down {
            return Err("could not reach the issuer".to_owned());
        }
        match command {
            Command::List { .. } => Ok(Answer {
                outcome: Outcome::Done,
                config: None,
                page: Some(Page {
                    rows: self.nodes.clone(),
                    next: None,
                }),
                log: None,
            }),
            Command::RevokeNode { node } => {
                if self.refuse {
                    return Ok(Answer::bare(Outcome::Refused));
                }
                let mut found = false;
                for r in &mut self.nodes {
                    if let Row::Node {
                        node: n, revoked, ..
                    } = r
                        && n == node
                    {
                        found = true;
                        if !self.lie {
                            *revoked = true;
                        }
                    }
                }
                Ok(Answer::bare(if found {
                    Outcome::Done
                } else {
                    Outcome::NotFound
                }))
            }
            other => panic!("fx node replace sent {other:?}"),
        }
    }
}

fn ask(role: &str) -> Ask {
    let words: Vec<String> = [
        "replace", "worker-2", "--role", role, "--reason", "alert 12",
    ]
    .iter()
    .map(|w| (*w).to_owned())
    .collect();
    super::super::parse(&words, &|_| None).unwrap()
}

fn go(ask: &Ask, cut_off: bool, issuer: &mut FakeIssuer) -> (Report, Vec<Duration>) {
    let mut waited = Vec::new();
    let report = run(ask, cut_off, issuer, None, &mut |d| waited.push(d));
    (report, waited)
}

fn results(report: &Report) -> Vec<(&str, Result)> {
    report
        .lines
        .iter()
        .map(|l| (l.label.as_str(), l.result))
        .collect()
}

#[test]
fn a_worker_is_revoked_then_waited_out_then_stops_at_step_4() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let (report, waited) = go(&ask("worker"), true, &mut issuer);
    assert_eq!(
        results(&report),
        [
            ("role", Result::Done),
            ("1", Result::Done),
            ("2", Result::Done),
            ("3", Result::Done),
            ("4", Result::Stopped),
            ("5", Result::NotRun),
            ("6", Result::NotRun),
            ("8", Result::NotRun),
            ("9", Result::NotRun),
        ]
    );
    assert_eq!(report.exit, 2);
    assert_eq!(waited, [ASSERTION_WAIT]);
    assert_eq!(issuer.revokes(), 1);
    // Revoked only after the role was read, and checked afterwards.
    assert!(matches!(issuer.asked[0], Command::List { .. }));
    assert!(matches!(issuer.asked[1], Command::RevokeNode { ref node } if node == "worker-2"));
    assert!(matches!(issuer.asked[2], Command::List { .. }));
    let t = text(&ask("worker"), &report);
    assert!(t.contains("fx issuer make-token worker <new node id>"));
    assert!(t.contains("do it by hand"));
}

#[test]
fn a_second_run_skips_the_revocation_its_issuer_shows_and_still_waits() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let a = ask("worker");
    let _ = go(&a, true, &mut issuer);
    let (again, waited) = go(&a, true, &mut issuer);
    assert_eq!(again.lines[2].result, Result::Skipped);
    assert_eq!(issuer.revokes(), 1);
    assert_eq!(waited, [ASSERTION_WAIT]);
}

#[test]
fn without_cut_off_nothing_is_sent_but_the_read() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let (report, waited) = go(&ask("worker"), false, &mut issuer);
    assert_eq!(
        results(&report),
        [("role", Result::Done), ("1", Result::Stopped)]
    );
    assert_eq!(report.exit, 2);
    assert!(report.lines[1].said.contains("--cut-off"));
    assert_eq!(issuer.revokes(), 0);
    assert!(waited.is_empty());
}

#[test]
fn the_role_comes_from_the_issuer() {
    let mut issuer = FakeIssuer::new(WireRole::Storage, false);
    let (report, _) = go(&ask("worker"), true, &mut issuer);
    assert_eq!(results(&report), [("role", Result::Stopped)]);
    assert!(report.lines[0].said.contains("--role storage"));
    assert_eq!((report.exit, issuer.revokes()), (2, 0));

    // A storage machine the issuer agrees on runs as a worker does, with
    // its replica step listed for the person.
    let (report, _) = go(&ask("storage"), true, &mut issuer);
    assert_eq!(report.lines[2].result, Result::Done);
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.label == "storage" && l.result == Result::NotRun)
    );
}

#[test]
fn a_core_machine_is_refused_before_anything_is_sent() {
    let mut issuer = FakeIssuer::new(WireRole::Core, false);
    let (report, waited) = go(&ask("core"), true, &mut issuer);
    assert_eq!(results(&report), [("role", Result::Stopped)]);
    assert!(report.lines[0].said.contains("leave Raft"));
    assert_eq!((report.exit, issuer.revokes()), (2, 0));
    assert!(waited.is_empty());
}

#[test]
fn an_unknown_node_or_a_refusal_exits_1_and_an_unreachable_issuer_exits_2() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    issuer.nodes.remove(1);
    let (report, _) = go(&ask("worker"), true, &mut issuer);
    assert_eq!(report.exit, 1);
    assert!(report.lines[0].said.contains("no node worker-2"));

    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    issuer.refuse = true;
    let (report, waited) = go(&ask("worker"), true, &mut issuer);
    assert_eq!(report.lines.last().unwrap().label, "2");
    assert_eq!(report.exit, 1);
    assert!(waited.is_empty());

    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    issuer.down = true;
    let (report, _) = go(&ask("worker"), true, &mut issuer);
    assert_eq!(report.exit, 2);
}

#[test]
fn an_issuer_that_says_done_without_revoking_stops_the_run_before_the_wait() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    issuer.lie = true;
    let (report, waited) = go(&ask("worker"), true, &mut issuer);
    assert_eq!(report.lines.last().unwrap().result, Result::Stopped);
    assert!(report.lines.last().unwrap().said.contains("does not show"));
    assert_eq!(report.exit, 2);
    assert!(waited.is_empty());
}

#[test]
fn the_run_s_json_says_it_ran() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let a = ask("worker");
    let (report, _) = go(&a, true, &mut issuer);
    let j: serde_json::Value = serde_json::from_str(&json(&a, &report)).unwrap();
    assert_eq!(j["preview"], false);
    assert_eq!(j["exit"], 2);
    assert_eq!(j["steps"][2]["result"], "done");
}

/// A control plane that records every S25 call in order.
#[derive(Default)]
struct FakeControlPlane {
    revoked: Vec<String>,
    answer: Option<std::result::Result<Revoked, String>>,
    /// Fail the call with this index (from 0) as unreachable.
    fail_at: Option<usize>,
    /// How often it was told that the machine has left.
    left: u32,
    refuses_rules: bool,
    core_quorum: Option<CoreQuorum>,
    storage_replicas: Option<StorageReplicas>,
    raft_removed: Vec<String>,
    raft_already_removed: bool,
    leases_evicted: Vec<String>,
    lease_count: u64,
    reassigned: Vec<String>,
    raft_peer_rotated: u32,
    tenant_keys_rotated: u32,
    cluster_creds_rotated: Vec<(String, WireRole)>,
    fail_tenant_key_rotation: bool,
    audit_records: Vec<ReplaceAuditRecord>,
    /// Ordered trace of major phases for ordering verification.
    trace: Vec<String>,
}

impl ControlPlane for FakeControlPlane {
    fn revoke(&mut self, principal: &str) -> std::result::Result<Revoked, String> {
        self.trace.push("cp:revoke".to_owned());
        self.revoked.push(principal.to_owned());
        if self.fail_at == self.revoked.len().checked_sub(1) {
            return Err("could not reach the control plane".to_owned());
        }
        self.answer.clone().unwrap_or(Ok(Revoked::Ended(1)))
    }

    fn left(&mut self, node: &str) -> std::result::Result<(), String> {
        self.trace.push(format!("cp:left:{node}"));
        self.left = self.left.saturating_add(1);
        match self.refuses_rules {
            true => Err("it needs rbac.policy.manage over what it grants".to_owned()),
            false => Ok(()),
        }
    }

    fn core_quorum(&mut self) -> std::result::Result<Option<CoreQuorum>, String> {
        self.trace.push("cp:core_quorum".to_owned());
        Ok(self.core_quorum.clone())
    }

    fn storage_replicas(&mut self) -> std::result::Result<Option<StorageReplicas>, String> {
        self.trace.push("cp:storage_replicas".to_owned());
        Ok(self.storage_replicas.clone())
    }

    fn remove_raft_member(&mut self, node: &str) -> std::result::Result<RaftLeave, String> {
        self.trace.push(format!("cp:raft_leave:{node}"));
        self.raft_removed.push(node.to_owned());
        if self.raft_already_removed {
            Ok(RaftLeave::AlreadyRemoved)
        } else {
            Ok(RaftLeave::Removed)
        }
    }

    fn revoke_leases(
        &mut self,
        node: &str,
    ) -> std::result::Result<crate::controlplane::LeaseEviction, String> {
        self.trace.push(format!("cp:revoke_leases:{node}"));
        self.leases_evicted.push(node.to_owned());
        Ok(crate::controlplane::LeaseEviction {
            revoked_leases: self.lease_count,
            moved_workloads: if self.lease_count > 0 {
                vec!["billing-api".to_owned()]
            } else {
                Vec::new()
            },
            unplaced_workloads: Vec::new(),
        })
    }

    fn reassign_replicas(
        &mut self,
        node: &str,
    ) -> std::result::Result<crate::controlplane::ReplicaReassignment, String> {
        self.trace.push(format!("cp:reassign_replicas:{node}"));
        self.reassigned.push(node.to_owned());
        Ok(crate::controlplane::ReplicaReassignment {
            reassigned: vec!["shard-0".to_owned(), "shard-1".to_owned()],
            detail: format!("reassigned 2 replica(s) from {node}: shard-0, shard-1"),
        })
    }

    fn rotate_raft_peer_token(
        &mut self,
    ) -> std::result::Result<crate::controlplane::RotationOutcome, String> {
        self.trace.push("cp:rotate_raft_peer_token".to_owned());
        self.raft_peer_rotated = self.raft_peer_rotated.saturating_add(1);
        Ok(crate::controlplane::RotationOutcome {
            rotated: true,
            generation: Some("raft-gen-2".to_owned()),
            detail: "rotated Raft peer token (generation raft-gen-2)".to_owned(),
        })
    }

    fn rotate_tenant_signing_keys(
        &mut self,
    ) -> std::result::Result<crate::controlplane::RotationOutcome, String> {
        self.trace.push("cp:rotate_tenant_signing_keys".to_owned());
        if self.fail_tenant_key_rotation {
            return Err("signing key store unavailable".to_owned());
        }
        self.tenant_keys_rotated = self.tenant_keys_rotated.saturating_add(1);
        Ok(crate::controlplane::RotationOutcome {
            rotated: true,
            generation: Some("key-gen-9".to_owned()),
            detail: "rotated tenant signing keys (generation key-gen-9)".to_owned(),
        })
    }

    fn rotate_cluster_credentials(
        &mut self,
        node: &str,
        role: WireRole,
    ) -> std::result::Result<crate::controlplane::RotationOutcome, String> {
        self.trace.push(format!("cp:rotate_cluster_creds:{node}"));
        self.cluster_creds_rotated.push((node.to_owned(), role));
        Ok(crate::controlplane::RotationOutcome {
            rotated: true,
            generation: Some("cred-gen-4".to_owned()),
            detail: "rotated shared cluster and lease credentials (generation cred-gen-4)"
                .to_owned(),
        })
    }

    fn record_replace(&mut self, record: &ReplaceAuditRecord) -> std::result::Result<(), String> {
        self.trace.push(format!("cp:audit:{}", record.outcome));
        self.audit_records.push(record.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeWipeHook {
    calls: Vec<(String, Role, String, bool)>,
    fail: bool,
}

impl WipeHook for FakeWipeHook {
    fn wipe(
        &mut self,
        node: &str,
        role: Role,
        reason: &str,
        keep_evidence: bool,
    ) -> std::result::Result<String, String> {
        self.calls
            .push((node.to_owned(), role, reason.to_owned(), keep_evidence));
        if self.fail {
            Err(format!("bmc reimage refused for {node}"))
        } else {
            Ok(format!("wiped data partition and zeroed config on {node}"))
        }
    }
}

const ISS: &str = "issuer.cluster.example";

fn go_cp(ask: &Ask, issuer: &mut FakeIssuer, cp: &mut FakeControlPlane) -> Report {
    run(ask, true, issuer, Some((ISS, cp)), &mut |_| {})
}

fn ask_node(node: &str, role: &str, extra: &[&str]) -> Ask {
    let mut words = vec!["replace", node, "--role", role, "--reason", "alert 12"];
    words.extend_from_slice(extra);
    let owned: Vec<String> = words.into_iter().map(str::to_owned).collect();
    super::super::parse(&owned, &|_| None).unwrap()
}

fn principal(service: &str) -> String {
    principal_for("worker-2", service)
}

fn principal_for(node: &str, service: &str) -> String {
    principal_id(ISS, &format!("nl/{node}/{}/{service}", "ab".repeat(16)))
}

#[test]
fn with_the_control_plane_a_worker_s_principals_leases_and_creds_are_rotated() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let mut cp = FakeControlPlane {
        lease_count: 3,
        ..FakeControlPlane::default()
    };
    let report = go_cp(&ask("worker"), &mut issuer, &mut cp);
    assert_eq!(
        cp.revoked,
        [
            "felixd",
            "figures",
            "tunnel",
            "vm-qemu",
            "storage-local",
            "guest-dhcp",
            "vm-console",
            "storage-replicated",
            "storage-box",
            "vm-guest"
        ]
        .map(principal)
    );
    assert_eq!(cp.left, 1);
    assert_eq!(cp.leases_evicted, ["worker-2"]);
    assert_eq!(
        cp.cluster_creds_rotated,
        [("worker-2".to_owned(), WireRole::Worker)]
    );
    assert_eq!(cp.audit_records.len(), 1);
    assert_eq!(cp.audit_records[0].kind, "ninelives:node/replace@1");
    assert_eq!(cp.audit_records[0].revoked_leases, 3);
    assert_eq!(cp.audit_records[0].revoked_principals.len(), 10);
    assert!(report.lines.iter().any(|l| l.label == "4"
        && l.result == Result::Done
        && l.said.contains("felixd (1 refresh tokens ended)")));
    assert!(report.lines.iter().any(|l| l.label == "5"
        && l.result == Result::Done
        && l.said.contains("evicted 3 active lease(s)")));
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.label == "audit" && l.result == Result::Done)
    );
    // Without a wipe hook, stops at step 6 (external actuation creds / manual wipe) with exit 2.
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.label == "6" && l.result == Result::Stopped)
    );
    assert_eq!(report.exit, 2);

    // With a wipe hook, a healthy worker replacement completes cleanly with exit 0.
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let mut cp = FakeControlPlane {
        lease_count: 2,
        ..FakeControlPlane::default()
    };
    let mut hook = FakeWipeHook::default();
    let report = run_with_hook(
        &ask("worker"),
        true,
        &mut issuer,
        Some((ISS, &mut cp)),
        &mut |_| {},
        Some(&mut hook),
    );
    assert_eq!(report.exit, 0);
    assert!(report.audit.wipe_executed);
    assert_eq!(report.audit.outcome, "completed");
    assert_eq!(hook.calls.len(), 1);
    assert_eq!(hook.calls[0].0, "worker-2");
}

#[test]
fn a_machine_that_may_still_get_passwords_stops_the_run() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let mut cp = FakeControlPlane {
        refuses_rules: true,
        ..FakeControlPlane::default()
    };
    let report = go_cp(&ask("worker"), &mut issuer, &mut cp);
    let r = results(&report);
    assert_eq!(r[4..6], [("4", Result::Stopped), ("4", Result::Done)]);
    assert!(
        report.lines[4]
            .said
            .contains("can still get stored credentials")
    );
    assert_eq!(
        cp.revoked.len(),
        10,
        "its principals are revoked all the same"
    );
}

#[test]
fn a_storage_machine_s_grant_is_left_with_the_reason_and_replicas_reassigned() {
    let mut issuer = FakeIssuer::new(WireRole::Storage, false);
    let mut cp = FakeControlPlane::default();
    let report = go_cp(&ask("storage"), &mut issuer, &mut cp);
    assert_eq!(
        cp.revoked,
        ["felixd", "broker", "figures", "links"].map(principal)
    );
    assert!(report.lines.iter().any(|l| {
        l.label == "4"
            && l.said.contains("every principal of the tenant")
            && l.said
                .contains("group:issuer.cluster.example#node-worker-2")
    }));
    assert_eq!(cp.reassigned, ["worker-2"]);
    assert!(
        report
            .lines
            .iter()
            .any(|l| l.label == "storage" && l.result == Result::Done)
    );
}

#[test]
fn a_partial_or_failed_revocation_stops_at_step_4() {
    for answer in [
        Ok(Revoked::Partly),
        Err("could not reach the control plane".to_owned()),
    ] {
        let mut issuer = FakeIssuer::new(WireRole::Storage, false);
        let mut cp = FakeControlPlane {
            answer: Some(answer),
            ..FakeControlPlane::default()
        };
        let report = go_cp(&ask("storage"), &mut issuer, &mut cp);
        // The first principal's failure does not spare the others.
        assert_eq!(
            cp.revoked,
            ["felixd", "broker", "figures", "links"].map(principal)
        );
        let r = results(&report);
        assert_eq!(r[4..8], [("4", Result::Stopped); 4]);
        assert!(r[8..].iter().all(|(_, res)| *res == Result::NotRun));
        assert_eq!(report.exit, 2);
    }
}

#[test]
fn the_control_plane_is_not_asked_before_the_wait() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    issuer.lie = true;
    let mut cp = FakeControlPlane::default();
    let _ = go_cp(&ask("worker"), &mut issuer, &mut cp);
    assert!(cp.revoked.is_empty());
    let mut cp = FakeControlPlane::default();
    let _ = run(
        &ask("worker"),
        false,
        &mut FakeIssuer::new(WireRole::Worker, false),
        Some((ISS, &mut cp)),
        &mut |_| {},
    );
    assert!(cp.revoked.is_empty());
}

#[test]
fn a_run_stopped_between_its_revokes_finishes_both_when_run_again() {
    // Stopped after the issuer's revocation, before the control plane's
    // (here: the control plane could not be reached).
    let mut issuer = FakeIssuer::new(WireRole::Storage, false);
    let mut cp = FakeControlPlane {
        answer: Some(Err("could not reach the control plane".to_owned())),
        ..FakeControlPlane::default()
    };
    let first = go_cp(&ask("storage"), &mut issuer, &mut cp);
    assert_eq!(results(&first)[2], ("2", Result::Done));
    assert_eq!(results(&first)[4], ("4", Result::Stopped));

    // Run again: the issuer shows the node revoked, so step 2 is skipped,
    // the wait runs again in full, and both principals are revoked.
    let mut cp = FakeControlPlane::default();
    let mut waited = Vec::new();
    let again = run(
        &ask("storage"),
        true,
        &mut issuer,
        Some((ISS, &mut cp)),
        &mut |d| waited.push(d),
    );
    assert_eq!(results(&again)[2], ("2", Result::Skipped));
    assert_eq!(waited, [ASSERTION_WAIT]);
    assert_eq!(
        cp.revoked,
        ["felixd", "broker", "figures", "links"].map(principal)
    );
    assert_eq!(results(&again)[4], ("4", Result::Done));
    assert_eq!(issuer.revokes(), 1);

    // Stopped between the two principals: felixd revoked, broker not.
    let mut issuer = FakeIssuer::new(WireRole::Storage, false);
    let mut cp = FakeControlPlane {
        fail_at: Some(1),
        ..FakeControlPlane::default()
    };
    let first = go_cp(&ask("storage"), &mut issuer, &mut cp);
    assert_eq!(
        results(&first)[4..6],
        [("4", Result::Stopped), ("4", Result::Done)]
    );
    assert!(first.lines[4].said.contains("broker is not revoked"));
    assert_eq!(
        cp.revoked,
        ["felixd", "broker", "figures", "links"].map(principal)
    );
    // Running again revokes felixd a second time, which only moves its
    // cutoff later, then broker.
    let mut cp = FakeControlPlane::default();
    let again = go_cp(&ask("storage"), &mut issuer, &mut cp);
    assert_eq!(
        cp.revoked,
        ["felixd", "broker", "figures", "links"].map(principal)
    );
    assert_eq!(results(&again)[4], ("4", Result::Done));
}

#[test]
fn healthy_3_core_replacement_leaves_raft_revokes_rotates_and_emits_audit() {
    let mut issuer = FakeIssuer {
        nodes: vec![
            row("core-1", WireRole::Core, false),
            row("core-2", WireRole::Core, false),
            row("core-3", WireRole::Core, false),
        ],
        asked: Vec::new(),
        refuse: false,
        lie: false,
        down: false,
    };
    let mut cp = FakeControlPlane {
        core_quorum: Some(CoreQuorum {
            total_cores: 3,
            healthy_cores: vec![
                "core-1".to_owned(),
                "core-2".to_owned(),
                "core-3".to_owned(),
            ],
            down_cores: Vec::new(),
        }),
        lease_count: 1,
        ..FakeControlPlane::default()
    };
    let mut hook = FakeWipeHook::default();
    let mut waited = Vec::new();
    let req = ask_node("core-2", "core", &["--keep-evidence"]);
    let report = run_with_hook(
        &req,
        true,
        &mut issuer,
        Some((ISS, &mut cp)),
        &mut |d| waited.push(d),
        Some(&mut hook),
    );

    assert_eq!(report.exit, 0);
    assert_eq!(waited, [ASSERTION_WAIT]);
    assert_eq!(issuer.revokes(), 1);
    assert_eq!(cp.raft_removed, ["core-2"]);
    assert_eq!(cp.left, 1);
    assert_eq!(cp.leases_evicted, ["core-2"]);
    assert_eq!(cp.raft_peer_rotated, 1);
    assert_eq!(cp.tenant_keys_rotated, 1);
    assert_eq!(
        cp.cluster_creds_rotated,
        [("core-2".to_owned(), WireRole::Core)]
    );
    assert_eq!(hook.calls.len(), 1);
    assert!(hook.calls[0].3, "keep_evidence passed to wipe hook");

    // Verify S25 ordering: quorum check -> Raft leave -> revocations -> lease eviction
    // -> Raft peer token rotation -> tenant signing keys rotation -> cluster creds rotation -> audit.
    let pos = |needle: &str| cp.trace.iter().position(|e| e == needle).expect(needle);
    assert!(pos("cp:core_quorum") < pos("cp:raft_leave:core-2"));
    assert!(pos("cp:raft_leave:core-2") < pos("cp:revoke"));
    assert!(pos("cp:left:core-2") < pos("cp:revoke_leases:core-2"));
    assert!(pos("cp:revoke_leases:core-2") < pos("cp:rotate_raft_peer_token"));
    assert!(pos("cp:rotate_raft_peer_token") < pos("cp:rotate_tenant_signing_keys"));
    assert!(pos("cp:rotate_tenant_signing_keys") < pos("cp:rotate_cluster_creds:core-2"));
    assert!(pos("cp:rotate_cluster_creds:core-2") < pos("cp:audit:completed"));

    // Verify structured audit provenance record & JSON output.
    assert_eq!(cp.audit_records.len(), 1);
    let rec = &cp.audit_records[0];
    assert_eq!(rec.kind, "ninelives:node/replace@1");
    assert_eq!(rec.node, "core-2");
    assert_eq!(rec.role, "core");
    assert_eq!(rec.total_cores, Some(3));
    assert_eq!(rec.healthy_cores_after, Some(2));
    assert_eq!(rec.rotations.len(), 3);
    assert!(rec.wipe_executed);
    assert_eq!(rec.outcome, "completed");

    let j: serde_json::Value = serde_json::from_str(&json(&req, &report)).unwrap();
    assert_eq!(j["audit"]["type"], "ninelives:node/replace@1");
    assert_eq!(j["audit"]["quorum"]["total_cores"], 3);
    assert_eq!(j["audit"]["quorum"]["healthy_cores"], 2);
    assert_eq!(j["exit"], 0);
}

#[test]
fn quorum_loss_refusal_on_3_core_cluster_when_another_core_is_down() {
    for extra in [&[][..], &["--force-compromised"][..]] {
        let mut issuer = FakeIssuer {
            nodes: vec![
                row("core-1", WireRole::Core, false),
                row("core-2", WireRole::Core, false),
                row("core-3", WireRole::Core, false),
            ],
            asked: Vec::new(),
            refuse: false,
            lie: false,
            down: false,
        };
        let mut cp = FakeControlPlane {
            core_quorum: Some(CoreQuorum {
                total_cores: 3,
                healthy_cores: vec!["core-1".to_owned(), "core-2".to_owned()],
                down_cores: vec!["core-3".to_owned()],
            }),
            ..FakeControlPlane::default()
        };
        let mut hook = FakeWipeHook::default();
        let mut waited = Vec::new();
        let req = ask_node("core-2", "core", extra);
        let report = run_with_hook(
            &req,
            true,
            &mut issuer,
            Some((ISS, &mut cp)),
            &mut |d| waited.push(d),
            Some(&mut hook),
        );

        assert_eq!(report.exit, 1, "extra={extra:?}");
        assert!(report.lines.iter().any(|l| l.label == "safety"
            && l.result == Result::Stopped
            && l.said.contains("quorum to 1 of 3")));
        // Nothing was mutated: no Raft leave, no issuer revoke, no wait, no wipe.
        assert!(cp.raft_removed.is_empty());
        assert_eq!(issuer.revokes(), 0);
        assert!(waited.is_empty());
        assert!(cp.revoked.is_empty());
        assert!(hook.calls.is_empty());
        assert_eq!(cp.audit_records.len(), 1);
        assert_eq!(cp.audit_records[0].outcome, "refused");
    }

    // On a 5-core cluster with 1 other core down, 3 of 5 remain (>= majority 3).
    // Refused without --force-compromised, allowed WITH --force-compromised.
    let five_core_issuer = || FakeIssuer {
        nodes: vec![
            row("core-1", WireRole::Core, false),
            row("core-2", WireRole::Core, false),
            row("core-3", WireRole::Core, false),
            row("core-4", WireRole::Core, false),
            row("core-5", WireRole::Core, false),
        ],
        asked: Vec::new(),
        refuse: false,
        lie: false,
        down: false,
    };
    let five_core_cp = || FakeControlPlane {
        core_quorum: Some(CoreQuorum {
            total_cores: 5,
            healthy_cores: vec![
                "core-1".to_owned(),
                "core-2".to_owned(),
                "core-3".to_owned(),
                "core-4".to_owned(),
            ],
            down_cores: vec!["core-5".to_owned()],
        }),
        ..FakeControlPlane::default()
    };

    let mut issuer = five_core_issuer();
    let mut cp = five_core_cp();
    let blocked = go_cp(&ask_node("core-2", "core", &[]), &mut issuer, &mut cp);
    assert_eq!(blocked.exit, 2);
    assert!(
        blocked
            .lines
            .iter()
            .any(|l| l.label == "safety" && l.said.contains("--force-compromised"))
    );
    assert_eq!(issuer.revokes(), 0);

    let mut issuer = five_core_issuer();
    let mut cp = five_core_cp();
    let mut hook = FakeWipeHook::default();
    let allowed = run_with_hook(
        &ask_node("core-2", "core", &["--force-compromised"]),
        true,
        &mut issuer,
        Some((ISS, &mut cp)),
        &mut |_| {},
        Some(&mut hook),
    );
    assert_eq!(allowed.exit, 0);
    assert_eq!(issuer.revokes(), 1);
    assert_eq!(cp.raft_removed, ["core-2"]);
    assert_eq!(cp.raft_peer_rotated, 1);
    assert_eq!(cp.tenant_keys_rotated, 1);
}

#[test]
fn storage_replica_safety_refuses_evicting_sole_remaining_replica_holder() {
    for extra in [&[][..], &["--force-compromised"][..]] {
        let mut issuer = FakeIssuer {
            nodes: vec![
                row("storage-1", WireRole::Storage, false),
                row("storage-2", WireRole::Storage, false),
            ],
            asked: Vec::new(),
            refuse: false,
            lie: false,
            down: false,
        };
        let mut cp = FakeControlPlane {
            storage_replicas: Some(StorageReplicas {
                healthy_storage_nodes: vec!["storage-1".to_owned(), "storage-2".to_owned()],
                groups: vec![
                    crate::controlplane::ReplicaGroup {
                        name: "pgdata".to_owned(),
                        healthy_holders: vec!["storage-1".to_owned()],
                    },
                    crate::controlplane::ReplicaGroup {
                        name: "logs".to_owned(),
                        healthy_holders: vec!["storage-1".to_owned(), "storage-2".to_owned()],
                    },
                ],
            }),
            ..FakeControlPlane::default()
        };
        let mut hook = FakeWipeHook::default();
        let report = run_with_hook(
            &ask_node("storage-1", "storage", extra),
            true,
            &mut issuer,
            Some((ISS, &mut cp)),
            &mut |_| {},
            Some(&mut hook),
        );

        assert_eq!(report.exit, 1, "extra={extra:?}");
        assert!(report.lines.iter().any(|l| l.label == "safety"
            && l.said.contains("sole remaining healthy replica holder")
            && l.said.contains("pgdata")));
        assert_eq!(issuer.revokes(), 0);
        assert!(cp.revoked.is_empty());
        assert!(cp.reassigned.is_empty());
        assert!(hook.calls.is_empty());
        assert_eq!(cp.audit_records.len(), 1);
        assert_eq!(cp.audit_records[0].sole_replica_volumes, ["pgdata"]);
        assert_eq!(cp.audit_records[0].outcome, "refused");
    }

    // Once another healthy replica exists on storage-2, replacement proceeds cleanly.
    let mut issuer = FakeIssuer {
        nodes: vec![
            row("storage-1", WireRole::Storage, false),
            row("storage-2", WireRole::Storage, false),
        ],
        asked: Vec::new(),
        refuse: false,
        lie: false,
        down: false,
    };
    let mut cp = FakeControlPlane {
        storage_replicas: Some(StorageReplicas {
            healthy_storage_nodes: vec!["storage-1".to_owned(), "storage-2".to_owned()],
            groups: vec![crate::controlplane::ReplicaGroup {
                name: "pgdata".to_owned(),
                healthy_holders: vec!["storage-1".to_owned(), "storage-2".to_owned()],
            }],
        }),
        ..FakeControlPlane::default()
    };
    let mut hook = FakeWipeHook::default();
    let report = run_with_hook(
        &ask_node("storage-1", "storage", &[]),
        true,
        &mut issuer,
        Some((ISS, &mut cp)),
        &mut |_| {},
        Some(&mut hook),
    );
    assert_eq!(report.exit, 0);
    assert_eq!(issuer.revokes(), 1);
    assert_eq!(cp.reassigned, ["storage-1"]);
    assert_eq!(hook.calls.len(), 1);
    assert_eq!(cp.audit_records[0].outcome, "completed");
}

#[test]
fn failed_credential_rotation_stops_before_wipe_and_records_stopped_audit() {
    let mut issuer = FakeIssuer {
        nodes: vec![
            row("core-1", WireRole::Core, false),
            row("core-2", WireRole::Core, false),
            row("core-3", WireRole::Core, false),
        ],
        asked: Vec::new(),
        refuse: false,
        lie: false,
        down: false,
    };
    let mut cp = FakeControlPlane {
        core_quorum: Some(CoreQuorum {
            total_cores: 3,
            healthy_cores: vec![
                "core-1".to_owned(),
                "core-2".to_owned(),
                "core-3".to_owned(),
            ],
            down_cores: Vec::new(),
        }),
        fail_tenant_key_rotation: true,
        ..FakeControlPlane::default()
    };
    let mut hook = FakeWipeHook::default();
    let report = run_with_hook(
        &ask_node("core-2", "core", &[]),
        true,
        &mut issuer,
        Some((ISS, &mut cp)),
        &mut |_| {},
        Some(&mut hook),
    );

    assert_eq!(report.exit, 2);
    assert_eq!(cp.raft_peer_rotated, 1);
    assert_eq!(cp.tenant_keys_rotated, 0);
    assert!(
        hook.calls.is_empty(),
        "wipe hook must not run if rotation failed"
    );
    assert_eq!(cp.audit_records.len(), 1);
    assert_eq!(cp.audit_records[0].outcome, "stopped");
}
