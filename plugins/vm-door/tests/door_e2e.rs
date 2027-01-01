//! End-to-end durable door workload tests for `nl-door` (#508).
//!
//! Verifies R4/R5:
//! - A durable call emits a `GuestEffect` record on the door's output stream
//!   before `nl-guest` touches the VM.
//! - When the guest/channel is killed mid-flight (`{"outcome":"unknown"}`),
//!   non-repeatable calls settle strictly as `CallAnswer::Unknown` (never
//!   double-fired or retried), while repeatable calls retry only while `by`
//!   allows and settle `Unknown` past deadline.
//! - Full snapshot/restore and deterministic offline replay require zero VM.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use nl_door::{Call, CallAnswer, DoorOutput, DoorState, EffectOutcome, GuestReply, Rules};

fn postgres_web_rules() -> Rules {
    Rules::read([
        ("vm", "notes-app"),
        (
            "answers",
            r#"[
                {"what": "web/status@1", "answer_index": 0, "repeat": true, "within_ms": 2000},
                {"what": "web/create-note@1", "answer_index": 1, "repeat": false, "within_ms": 5000}
            ]"#,
        ),
    ])
    .unwrap()
}

fn encode_call(id: &str, what: &str, by_ms: u64, body: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&Call {
        id: id.to_owned(),
        what: what.to_owned(),
        by_ms,
        content_type: "application/json".to_owned(),
        param: None,
        body: body.to_vec(),
    })
    .unwrap()
}

#[test]
fn mid_flight_kill_settles_unknown_for_non_repeatable_and_retries_only_repeatable() {
    let rules = postgres_web_rules();
    assert_eq!(rules.executor_kind(), "ninelives:app/vm-notes-app@0.1.0");

    let mut door = DoorState::default();

    // 1. Non-repeatable mutation: `web/create-note@1` (repeat = false).
    let call_1 = encode_call("note-1", "web/create-note@1", 20_000, br#"{"title":"hi"}"#);
    let out_1 = door.step_call(&rules, 1_000, 10, &call_1).unwrap();
    assert_eq!(out_1.len(), 1);
    match &out_1[0] {
        DoorOutput::GuestEffect { key, payload } => {
            assert_eq!(key, "note-1#1");
            assert_eq!(payload.answer, 1);
            assert_eq!(payload.deadline_ms, 20_000);
        }
        other => panic!("expected GuestEffect before guest sees bytes, got {other:?}"),
    }

    // Duplicate call with same id is ignored idempotently (R5).
    assert!(
        door.step_call(&rules, 1_050, 11, &call_1)
            .unwrap()
            .is_empty()
    );

    // Guest is killed mid-flight: nl-guest returns `{"outcome":"unknown"}`.
    let unknown_wire = serde_json::to_vec(&GuestReply::Unknown).unwrap();
    let settled_1 = door.step_response(1_500, 12, 10, 0, EffectOutcome::Ok(unknown_wire.clone()));
    assert_eq!(
        settled_1,
        vec![DoorOutput::Answer {
            key: "note-1".to_owned(),
            answer: CallAnswer::Unknown {
                id: "note-1".to_owned(),
                what: "web/create-note@1".to_owned(),
            },
        }]
    );
    assert_eq!(door.stats.unknown, 1);
    assert_eq!(door.stats.retried, 0);

    // 2. Repeatable query: `web/status@1` (repeat = true).
    let call_2 = encode_call("status-1", "web/status@1", 10_000, b"");
    let out_2 = door.step_call(&rules, 2_000, 20, &call_2).unwrap();
    assert!(matches!(
        &out_2[0],
        DoorOutput::GuestEffect { key, .. } if key == "status-1#1"
    ));

    // Guest is killed mid-flight while deadline still allows retry -> emits attempt #2.
    let retry_out = door.step_response(3_000, 21, 20, 0, EffectOutcome::Ok(unknown_wire.clone()));
    assert_eq!(retry_out.len(), 1);
    assert!(matches!(
        &retry_out[0],
        DoorOutput::GuestEffect { key, .. } if key == "status-1#2"
    ));
    assert_eq!(door.stats.retried, 1);

    // Snapshot/restore across holder failover before attempt #2 answers.
    let snap = door.snapshot_chunks();
    let mut restored = DoorState::restore_chunks(&snap).unwrap();
    assert_eq!(restored, door);

    // Guest answers cleanly after restart on attempt #2.
    let ok_wire = serde_json::to_vec(&GuestReply::Http {
        status: 200,
        content_type: "application/json".into(),
        body: br#"{"db":"ok","web":"ok"}"#.to_vec(),
    })
    .unwrap();
    let settled_2 = restored.step_response(3_500, 22, 21, 0, EffectOutcome::Ok(ok_wire));
    assert_eq!(
        settled_2,
        vec![DoorOutput::Answer {
            key: "status-1".to_owned(),
            answer: CallAnswer::Answered {
                id: "status-1".to_owned(),
                what: "web/status@1".to_owned(),
                status: 200,
                content_type: "application/json".to_owned(),
                body: br#"{"db":"ok","web":"ok"}"#.to_vec(),
            },
        }]
    );

    // 3. Repeatable query killed PAST its `by` deadline settles as Unknown (never retries).
    let call_3 = encode_call("status-2", "web/status@1", 5_000, b"");
    let _ = restored.step_call(&rules, 4_000, 30, &call_3).unwrap();
    let settled_3 = restored.step_response(5_001, 31, 30, 0, EffectOutcome::Ok(unknown_wire));
    assert_eq!(
        settled_3,
        vec![DoorOutput::Answer {
            key: "status-2".to_owned(),
            answer: CallAnswer::Unknown {
                id: "status-2".to_owned(),
                what: "web/status@1".to_owned(),
            },
        }]
    );
    assert_eq!(restored.inspect(Some(&rules))["in_flight"], 0);
}
