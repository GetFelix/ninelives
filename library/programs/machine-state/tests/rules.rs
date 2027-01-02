//! Unit tests for `machine-state` debouncing, run cycles, OEE metrics, and snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_machine_state::{CYCLE, OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_243_200_000_000;
const SEC: u64 = 1_000_000;

fn rules(pairs: &[(&str, &str)]) -> Rules {
    Rules::read(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    )
    .unwrap()
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn debounces_transient_spikes_and_emits_cycle_summary() {
    let r = rules(&[
        ("idle-above", "0.5"),
        ("run-above", "5"),
        ("fault-above", "25"),
        ("debounce", "10s"),
    ]);
    let mut state = State::default();

    // Initial observation: idle (2.0A) -> immediate emit on "out"
    let w = state
        .take(
            &r,
            T,
            json!({"device": "cnc-1", "value": 2.0})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].name, OUT);
    assert_eq!(parse(&w[0].payload)["state"], "idle");

    // Transient spike to 12A for 5s then back to 2A -> ignored (debounced!)
    assert!(
        state
            .take(
                &r,
                T + 5 * SEC,
                json!({"device": "cnc-1", "value": 12.0})
                    .to_string()
                    .as_bytes()
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        state
            .take(
                &r,
                T + 10 * SEC,
                json!({"device": "cnc-1", "value": 2.0})
                    .to_string()
                    .as_bytes()
            )
            .unwrap()
            .is_empty()
    );

    // Sustained running: t=20s (starts pending), t=30s (commits running!)
    assert!(
        state
            .take(
                &r,
                T + 20 * SEC,
                json!({"device": "cnc-1", "value": 10.0})
                    .to_string()
                    .as_bytes()
            )
            .unwrap()
            .is_empty()
    );
    let w = state
        .take(
            &r,
            T + 30 * SEC,
            json!({"device": "cnc-1", "value": 14.0})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].name, OUT);
    let out = parse(&w[0].payload);
    assert_eq!(out["state"], "running");
    assert_eq!(out["previous_state"], "idle");

    // Running sample at t=60s (18.0A), then dropping to idle at t=90s (pending), t=100s (commits idle + cycle!)
    assert!(
        state
            .take(
                &r,
                T + 60 * SEC,
                json!({"device": "cnc-1", "value": 18.0})
                    .to_string()
                    .as_bytes()
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        state
            .take(
                &r,
                T + 90 * SEC,
                json!({"device": "cnc-1", "value": 1.5})
                    .to_string()
                    .as_bytes()
            )
            .unwrap()
            .is_empty()
    );
    let w = state
        .take(
            &r,
            T + 100 * SEC,
            json!({"device": "cnc-1", "value": 1.5})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[0].name, CYCLE);
    assert_eq!(w[1].name, OUT);

    let cyc = parse(&w[0].payload);
    assert_eq!(cyc["device"], "cnc-1");
    assert_eq!(cyc["cycle"], 1);
    assert_eq!(cyc["cycle_secs"], 70.0);
    assert_eq!(cyc["avg_value"], 16.0);
    assert_eq!(cyc["peak_value"], 18.0);
    assert_eq!(cyc["runtime_secs"], 70.0);
    assert_eq!(cyc["next_state"], "idle");

    let trans = parse(&w[1].payload);
    assert_eq!(trans["state"], "idle");
    assert_eq!(trans["previous_state"], "running");
    assert_eq!(trans["cycle_count"], 1);
    assert_eq!(trans["runtime_secs"], 70.0);
}

#[test]
fn zero_debounce_transitions_immediately_including_faulted() {
    let r = rules(&[
        ("idle-above", "1"),
        ("run-above", "5"),
        ("fault-above", "20"),
        ("debounce", "0s"),
    ]);
    let mut state = State::default();
    let _ = state
        .take(&r, T, br#"{"device":"p1","value":0.0}"#)
        .unwrap();
    let w = state
        .take(&r, T + SEC, br#"{"device":"p1","value":25.0}"#)
        .unwrap();
    assert_eq!(parse(&w[0].payload)["state"], "faulted");
}

#[test]
fn rejects_invalid_inputs_and_settings() {
    let r = rules(&[("max-keys", "1")]);
    let mut state = State::default();
    assert_eq!(state.take(&r, T, b"nope").unwrap_err().code, code::NOT_JSON);
    assert_eq!(
        state.take(&r, T, br#"{"device":"m1"}"#).unwrap_err().code,
        code::NO_FIELD
    );
    assert!(state.take(&r, T, br#"{"device":"m1","value":1}"#).is_ok());
    assert_eq!(
        state
            .take(&r, T + SEC, br#"{"device":"m2","value":1}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );

    assert!(
        Rules::read([
            ("idle-above".to_owned(), "10".to_owned()),
            ("run-above".to_owned(), "5".to_owned())
        ])
        .is_err()
    );
    assert!(
        Rules::read([
            ("run-above".to_owned(), "10".to_owned()),
            ("fault-above".to_owned(), "8".to_owned())
        ])
        .is_err()
    );
}

#[test]
fn snapshot_roundtrip() {
    let r = rules(&[("debounce", "5s")]);
    let mut state = State::default();
    let _ = state.take(&r, T, br#"{"device":"m1","value":10}"#).unwrap();
    let chunks = state.chunks();
    let restored = State::restored(&chunks).unwrap();
    assert_eq!(state, restored);
}
