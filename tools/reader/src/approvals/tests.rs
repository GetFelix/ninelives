use super::*;
use crate::testing::{MemLog, run};
use felixd_core::views::{Entry as ViewEntry, Value as ViewValue};
use nl_approvals::{Approvals, AskRequest, OptionChoice};

fn sample_question() -> AskRequest {
    AskRequest {
        title: "File a receipt over $500?".into(),
        facts: vec![
            ("From".into(), "Ana".into()),
            ("Amount".into(), "$1,240.00".into()),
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
        until: Some(1_798_795_200_000_000),
        then: Some("refuse".into()),
    }
}

#[test]
fn parses_question_targets() {
    assert_eq!(
        parse_target("/app/receipts/approvals/41").unwrap(),
        ("receipts-approvals".into(), 41)
    );
    assert_eq!(
        parse_target("receipts/41").unwrap(),
        ("receipts-approvals".into(), 41)
    );
    assert_eq!(
        parse_target("/proc/custom-approvals/7").unwrap(),
        ("custom-approvals".into(), 7)
    );
    for bad in [
        "",
        "/app/receipts/approvals/0",
        "/app/receipts/other/1",
        "/app/BAD/approvals/1",
        "no-slash",
    ] {
        assert!(parse_target(bad).is_err(), "{bad}");
    }
}

#[test]
fn reads_and_verifies_waiting_questions_across_apps() {
    let mut state = Approvals::new();
    let q = state
        .ask("w/receipts-desk", "c-41", sample_question(), 100)
        .unwrap();
    let payload = serde_json::to_vec(&q.encode()).unwrap();
    let encoded = ViewEntry {
        at: 12,
        value: ViewValue::Payload(payload),
    }
    .encode();

    // Also include a deleted entry (already answered) and a tampered digest entry.
    let deleted = ViewEntry {
        at: 13,
        value: ViewValue::Deleted,
    }
    .encode();
    let mut tampered = q.encode();
    tampered["digest"] = serde_json::json!("sha256:bad");
    let bad_entry = ViewEntry {
        at: 14,
        value: ViewValue::Payload(serde_json::to_vec(&tampered).unwrap()),
    }
    .encode();

    let mut log = MemLog::default();
    log.caches.insert(
        (
            names::VIEWS.to_owned(),
            views::entry_key("receipts-approvals", WAITING_VIEW, "1"),
        ),
        encoded,
    );
    log.caches.insert(
        (
            names::VIEWS.to_owned(),
            views::entry_key("receipts-approvals", WAITING_VIEW, "2"),
        ),
        deleted,
    );
    log.caches.insert(
        (
            names::VIEWS.to_owned(),
            views::entry_key("other-approvals", WAITING_VIEW, "1"),
        ),
        bad_entry,
    );

    let all = run(waiting(&log, None)).unwrap();
    assert_eq!(all.items.len(), 1);
    assert_eq!(all.unreadable, 1);
    assert_eq!(all.items[0].path, "/app/receipts/approvals/1");
    assert_eq!(all.items[0].app.as_deref(), Some("receipts"));
    assert_eq!(all.items[0].question.digest, q.digest);

    let filtered = run(waiting(&log, Some("receipts"))).unwrap();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.unreadable, 0);

    let one = run(read_one(&log, "receipts-approvals", 1))
        .unwrap()
        .unwrap();
    assert_eq!(one.question, q);
}
