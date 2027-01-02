//! Unit tests for `heartbeat-watch` silence timeout, LWT detection, and recovery.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_heartbeat_watch::{ALERT, OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_156_800_000_000;
const MIN: u64 = 60_000_000;

fn parse(written: &[nl_heartbeat_watch::Written]) -> Vec<(&'static str, String, Value)> {
    written
        .iter()
        .map(|w| {
            (
                w.name,
                w.key.clone(),
                serde_json::from_slice(&w.payload).unwrap(),
            )
        })
        .collect()
}

#[test]
fn detects_silence_timeout_and_recovery() {
    let rules = Rules::read([("timeout".to_owned(), "2m".to_owned())]).unwrap();
    let mut state = State::default();

    let p1 = json!({"device": "pump-1", "value": 40.0}).to_string();
    let p2 = json!({"device": "pump-2", "value": 41.0}).to_string();

    let r0 = parse(&state.take(&rules, T, p1.as_bytes()).unwrap());
    assert_eq!(r0.len(), 1);
    assert_eq!(r0[0].0, OUT);
    assert_eq!(r0[0].2["state"], "online");

    // 1 minute later: pump-2 reports, pump-1 is still within 2m timeout.
    let r1 = parse(&state.take(&rules, T + MIN, p2.as_bytes()).unwrap());
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].1, "pump-2");

    // 2 minutes later (T + 2m): pump-2 reports; pump-1 hits 2m silence and goes offline.
    let r2 = parse(&state.take(&rules, T + 2 * MIN, p2.as_bytes()).unwrap());
    assert_eq!(r2.len(), 3);
    assert_eq!(r2[0].0, OUT);
    assert_eq!(r2[0].1, "pump-2");
    assert_eq!(r2[1].0, OUT);
    assert_eq!(r2[1].1, "pump-1");
    assert_eq!(r2[1].2["state"], "offline");
    assert_eq!(r2[1].2["silent_secs"], 120);
    assert_eq!(r2[2].0, ALERT);
    assert_eq!(r2[2].1, "pump-1");
    assert_eq!(r2[2].2["alert"], true);

    // 3 minutes later: pump-1 recovers!
    let r3 = parse(&state.take(&rules, T + 3 * MIN, p1.as_bytes()).unwrap());
    assert_eq!(r3.len(), 2);
    assert_eq!(r3[0].0, OUT);
    assert_eq!(r3[0].2["state"], "recovered");
    assert_eq!(r3[0].2["silent_secs"], 180);
    assert_eq!(r3[1].0, ALERT);
    assert_eq!(r3[1].2["state"], "recovered");
}

#[test]
fn detects_mqtt_lwt_offline_immediately() {
    let rules = Rules::read([
        ("lwt-field".to_owned(), "/status".to_owned()),
        ("lwt-value".to_owned(), "NDEATH".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    let alive = json!({"device": "plc-7", "status": "ONLINE"}).to_string();
    let _ = state.take(&rules, T, alive.as_bytes()).unwrap();

    let lwt = json!({"device": "plc-7", "status": "ndeath"}).to_string();
    let res = parse(&state.take(&rules, T + 5_000_000, lwt.as_bytes()).unwrap());
    assert_eq!(res.len(), 2);
    assert_eq!(res[0].0, OUT);
    assert_eq!(res[0].2["state"], "offline");
    assert_eq!(res[1].0, ALERT);
    assert_eq!(res[1].2["state"], "offline");
}

#[test]
fn enforces_max_keys_and_snapshot_round_trips() {
    let rules = Rules::read([("max-keys".to_owned(), "2".to_owned())]).unwrap();
    let mut state = State::default();
    let _ = state.take(&rules, T, br#"{"device":"d1"}"#).unwrap();
    let _ = state.take(&rules, T + 1, br#"{"device":"d2"}"#).unwrap();
    assert_eq!(
        state
            .take(&rules, T + 2, br#"{"device":"d3"}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );

    let chunks = state.chunks();
    let restored = State::restored(&chunks).unwrap();
    assert_eq!(state, restored);
}
