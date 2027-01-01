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

/// A control plane that records the principals it was asked to revoke.
#[derive(Default)]
struct FakeControlPlane {
    revoked: Vec<String>,
    answer: Option<std::result::Result<Revoked, String>>,
    /// Fail the call with this index (from 0) as unreachable.
    fail_at: Option<usize>,
    /// How often it was told that the machine has left.
    left: u32,
    refuses_rules: bool,
}

impl ControlPlane for FakeControlPlane {
    fn revoke(&mut self, principal: &str) -> std::result::Result<Revoked, String> {
        self.revoked.push(principal.to_owned());
        if self.fail_at == self.revoked.len().checked_sub(1) {
            return Err("could not reach the control plane".to_owned());
        }
        self.answer.clone().unwrap_or(Ok(Revoked::Ended(1)))
    }

    fn left(&mut self, node: &str) -> std::result::Result<(), String> {
        assert_eq!(node, "worker-2");
        self.left = self.left.saturating_add(1);
        match self.refuses_rules {
            true => Err("it needs rbac.policy.manage over what it grants".to_owned()),
            false => Ok(()),
        }
    }
}

const ISS: &str = "issuer.cluster.example";

fn go_cp(ask: &Ask, issuer: &mut FakeIssuer, cp: &mut FakeControlPlane) -> Report {
    run(ask, true, issuer, Some((ISS, cp)), &mut |_| {})
}

fn principal(service: &str) -> String {
    principal_id(ISS, &format!("nl/worker-2/{}/{service}", "ab".repeat(16)))
}

#[test]
fn with_the_control_plane_a_worker_s_principal_is_revoked_and_the_run_stops_at_step_5() {
    let mut issuer = FakeIssuer::new(WireRole::Worker, false);
    let mut cp = FakeControlPlane::default();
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
    let r = results(&report);
    assert_eq!(r[4], ("4", Result::Done));
    assert_eq!(r[5], ("5", Result::Stopped));
    assert_eq!(cp.left, 1);
    assert!(
        report.lines[4]
            .said
            .contains("felixd (1 refresh tokens ended)")
    );
    assert_eq!(report.exit, 2);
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
fn a_storage_machine_s_grant_is_left_with_the_reason_and_the_request() {
    let mut issuer = FakeIssuer::new(WireRole::Storage, false);
    let mut cp = FakeControlPlane::default();
    let report = go_cp(&ask("storage"), &mut issuer, &mut cp);
    assert_eq!(
        cp.revoked,
        ["felixd", "broker", "figures", "links"].map(principal)
    );
    let r = results(&report);
    assert_eq!(r[4], ("4", Result::Done));
    assert_eq!(r[5], ("4", Result::Stopped));
    assert!(
        report.lines[5]
            .said
            .contains("every principal of the tenant")
    );
    assert!(
        report.lines[5]
            .said
            .contains("group:issuer.cluster.example#node-worker-2")
    );
    // Nothing after it is marked stopped a second time.
    assert!(r[6..].iter().all(|(_, res)| *res == Result::NotRun));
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
