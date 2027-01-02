//! Tests for `nl-approvals` invariants P1, P2, P3, and P4 (models-and-people.md, #552).
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nl_approvals::{
    Approvals, AskRequest, OptionChoice, Policy, SayError, SayRequest, Sender, WithdrawError,
};

const T0: u64 = 1_798_190_000_000_000;
const DAY: u64 = 86_400_000_000;

fn receipt_question(until: Option<u64>) -> AskRequest {
    AskRequest {
        title: "File a receipt over $500?".into(),
        facts: vec![
            ("From".into(), "Ana".into()),
            ("Amount".into(), "$1,240.00".into()),
            ("What".into(), "Two monitors".into()),
        ],
        options: vec![
            OptionChoice {
                id: "file".into(),
                label: "File it".into(),
            },
            OptionChoice {
                id: "refuse".into(),
                label: "Refuse".into(),
            },
        ],
        ask_for_text: Some("refuse".into()),
        for_person: Some("p:okta|ana".into()),
        until,
        then: until.map(|_| "refuse".into()),
    }
}

#[test]
fn p1_two_answers_at_once_first_wins_and_second_is_told_who() {
    let mut app = Approvals::new();
    let policy = Policy::parse("p:okta|lena; p:okta|marco").expect("policy");
    let q = app
        .ask(
            "w/receipts-desk",
            "c-41",
            receipt_question(Some(T0 + DAY)),
            T0,
        )
        .expect("ask");
    assert_eq!(q.n, 1);
    assert!(q.digest.starts_with("sha256:"));

    // Lena answers first.
    let said = app
        .say(
            &policy,
            &Sender::DirectPerson("p:okta|lena".into()),
            SayRequest {
                n: 1,
                said: "file".into(),
                text: String::new(),
                question: q.digest.clone(),
            },
            T0 + 10,
        )
        .expect("lena wins");
    assert_eq!(said.by.as_deref(), Some("p:okta|lena"));
    assert_eq!(said.output_key(), "w/receipts-desk/c-41");
    assert_eq!(app.waiting().len(), 0);

    // Marco answers second and is told Lena was first.
    let err = app
        .say(
            &policy,
            &Sender::DirectPerson("p:okta|marco".into()),
            SayRequest {
                n: 1,
                said: "refuse".into(),
                text: "too expensive".into(),
                question: q.digest,
            },
            T0 + 11,
        )
        .expect_err("already closed");
    assert!(matches!(
        err,
        SayError::AlreadyClosed {
            n: 1,
            closed_by: Some(ref who),
            said: Some(ref choice),
            ..
        } if who == "p:okta|lena" && choice == "file"
    ));
}

#[test]
fn p2_enforces_person_only_policy_groups_and_no_self_approval() {
    let mut app = Approvals::new();
    let policy = Policy::parse("p:okta|ana; p:okta|lena; group:finance").expect("policy");
    let q = app
        .ask("w/receipts-desk", "c-1", receipt_question(None), T0)
        .expect("ask");

    // A program/workload may NEVER answer even if its id is in the policy.
    let mut prog_policy = policy.clone();
    prog_policy.people.insert("w/receipts-desk".into());
    assert_eq!(
        app.say(
            &prog_policy,
            &Sender::Program("w/receipts-desk".into()),
            SayRequest {
                n: 1,
                said: "file".into(),
                text: String::new(),
                question: q.digest.clone(),
            },
            T0 + 1,
        ),
        Err(SayError::ProgramMayNotAnswer)
    );

    // Stranger not on the policy is refused.
    assert_eq!(
        app.say(
            &policy,
            &Sender::DirectPerson("p:okta|stranger".into()),
            SayRequest {
                n: 1,
                said: "file".into(),
                text: String::new(),
                question: q.digest.clone(),
            },
            T0 + 2,
        ),
        Err(SayError::NotAuthorized)
    );

    // Ana is in the policy, but `for` is Ana -> self-approval refused by default!
    assert_eq!(
        app.say(
            &policy,
            &Sender::DirectPerson("p:okta|ana".into()),
            SayRequest {
                n: 1,
                said: "file".into(),
                text: String::new(),
                question: q.digest.clone(),
            },
            T0 + 3,
        ),
        Err(SayError::SelfApprovalForbidden)
    );

    // Gateway-authenticated group member succeeds.
    let said = app
        .say(
            &policy,
            &Sender::GatewayPerson {
                principal: "p:okta|sam".into(),
                groups: vec!["finance".into()],
            },
            SayRequest {
                n: 1,
                said: "refuse".into(),
                text: "missing itemized invoice".into(),
                question: q.digest,
            },
            T0 + 4,
        )
        .expect("group member allowed");
    assert_eq!(said.by.as_deref(), Some("p:okta|sam"));
    assert_eq!(said.said, "refuse");
    assert_eq!(said.text, "missing itemized invoice");
}

#[test]
fn p3_stale_or_tampered_question_digest_is_refused_and_text_required_checked() {
    let mut app = Approvals::new();
    let policy = Policy::parse("p:okta|lena").expect("policy");
    let q = app
        .ask("w/receipts-desk", "c-9", receipt_question(None), T0)
        .expect("ask");

    // Stale/wrong digest refused.
    let err = app
        .say(
            &policy,
            &Sender::DirectPerson("p:okta|lena".into()),
            SayRequest {
                n: 1,
                said: "file".into(),
                text: String::new(),
                question: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
            },
            T0 + 1,
        )
        .expect_err("digest mismatch");
    assert!(matches!(err, SayError::DigestMismatch { .. }));

    // Option `refuse` has `ask_for_text = "refuse"` -> empty text is rejected.
    let err = app
        .say(
            &policy,
            &Sender::DirectPerson("p:okta|lena".into()),
            SayRequest {
                n: 1,
                said: "refuse".into(),
                text: "   ".into(),
                question: q.digest.clone(),
            },
            T0 + 2,
        )
        .expect_err("text required");
    assert_eq!(err, SayError::TextRequired("refuse".into()));

    // Valid digest + reason succeeds.
    assert!(
        app.say(
            &policy,
            &Sender::DirectPerson("p:okta|lena".into()),
            SayRequest {
                n: 1,
                said: "refuse".into(),
                text: "over department limit".into(),
                question: q.digest,
            },
            T0 + 3,
        )
        .is_ok()
    );
}

#[test]
fn p4_expiry_withdraw_and_restart_survival() {
    let mut app = Approvals::new();
    let q1 = app
        .ask(
            "w/receipts-desk",
            "c-exp",
            receipt_question(Some(T0 + DAY)),
            T0,
        )
        .expect("q1");
    let q2 = app
        .ask("w/receipts-desk", "c-wait", receipt_question(None), T0)
        .expect("q2");
    assert_eq!(app.next_alarm(), Some(T0 + DAY));

    // Simulate restarting every machine in turn via snapshot/restore.
    let snap = app.state();
    let mut restored = Approvals::restore(&snap).expect("restore");
    assert_eq!(restored, app);

    // Non-asker cannot withdraw q2.
    assert_eq!(
        restored.withdraw("w/other-prog", q2.n, T0 + 10),
        Err(WithdrawError::NotAsker)
    );
    // Original asker withdraws q2.
    assert!(restored.withdraw("w/receipts-desk", q2.n, T0 + 11).is_ok());

    // Advance past `until`: q1 expires with `then = "refuse"` and `by = None`.
    let expired = restored.tick(T0 + DAY);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].n, q1.n);
    assert_eq!(expired[0].said, "refuse");
    assert_eq!(expired[0].by, None);
    assert_eq!(expired[0].question, q1.digest);
    assert!(restored.waiting().is_empty());
    assert!(restored.audit_trail().len() >= 4);

    // Another snapshot/restore preserves closed questions and audit trail.
    let restored2 = Approvals::restore(&restored.state()).expect("restore 2");
    assert_eq!(restored2, restored);
}
