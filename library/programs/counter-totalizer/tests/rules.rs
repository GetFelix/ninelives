//! Unit tests for `counter-totalizer` integration, pulse rollover, buckets, and snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_counter_totalizer::{OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_243_200_000_000;
const SEC: u64 = 1_000_000;
const MIN: u64 = 60 * SEC;

fn rules(pairs: &[(&str, &str)]) -> Rules {
    Rules::read(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    )
    .unwrap()
}

fn take_json(state: &mut State, r: &Rules, at: u64, record: &Value) -> Value {
    let written = state.take(r, at, record.to_string().as_bytes()).unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].name, OUT);
    serde_json::from_slice(&written[0].payload).unwrap()
}

#[test]
fn trapezoidal_integration_kw_to_kwh_and_bucket_rollover() {
    let r = rules(&[
        ("mode", "integrate"),
        ("rate-unit", "per-hour"),
        ("bucket", "1h"),
        ("unit", "kWh"),
    ]);
    let mut state = State::default();

    let s1 = take_json(
        &mut state,
        &r,
        T,
        &json!({"device": "pump-1", "value": 10.0}),
    );
    assert_eq!(s1["delta"], 0.0);
    assert_eq!(s1["total"], 0.0);
    assert_eq!(s1["unit"], "kWh");

    // 30 minutes later at 20 kW -> avg 15 kW * 0.5h = 7.5 kWh
    let s2 = take_json(
        &mut state,
        &r,
        T + 30 * MIN,
        &json!({"device": "pump-1", "value": 20.0}),
    );
    assert_eq!(s2["delta"], 7.5);
    assert_eq!(s2["total"], 7.5);
    assert_eq!(s2["bucket_total"], 7.5);

    // Next hour bucket (60 minutes after T) at 20 kW -> avg 20 kW * 0.5h = 10 kWh
    let s3 = take_json(
        &mut state,
        &r,
        T + 60 * MIN,
        &json!({"device": "pump-1", "value": 20.0}),
    );
    assert_eq!(s3["delta"], 10.0);
    assert_eq!(s3["total"], 17.5);
    assert_eq!(s3["bucket_total"], 10.0);
}

#[test]
fn counter_mode_handles_monotonic_pulses_and_hardware_rollover() {
    let r = rules(&[("mode", "counter"), ("unit", "L")]);
    let mut state = State::default();

    let s1 = take_json(
        &mut state,
        &r,
        T,
        &json!({"device": "meter-1", "value": 100}),
    );
    assert_eq!(s1["delta"], 0.0);
    assert_eq!(s1["total"], 0.0);
    assert_eq!(s1["rollover"], false);

    let s2 = take_json(
        &mut state,
        &r,
        T + 10 * SEC,
        &json!({"device": "meter-1", "value": 145}),
    );
    assert_eq!(s2["delta"], 45.0);
    assert_eq!(s2["total"], 45.0);
    assert_eq!(s2["rollover"], false);
    assert_eq!(s2["resets"], 0);

    // Hardware meter resets to 0 and has counted 12 since reset -> delta = 12, total = 57
    let s3 = take_json(
        &mut state,
        &r,
        T + 20 * SEC,
        &json!({"device": "meter-1", "value": 12}),
    );
    assert_eq!(s3["delta"], 12.0);
    assert_eq!(s3["total"], 57.0);
    assert_eq!(s3["rollover"], true);
    assert_eq!(s3["resets"], 1);
}

#[test]
fn rejects_negative_counter_and_max_keys_overflow() {
    let r = rules(&[("mode", "counter"), ("max-keys", "1")]);
    let mut state = State::default();
    assert_eq!(
        state
            .take(&r, T, br#"{"device":"m1","value":-5}"#)
            .unwrap_err()
            .code,
        code::NO_FIELD
    );
    assert!(state.take(&r, T, br#"{"device":"m1","value":10}"#).is_ok());
    assert_eq!(
        state
            .take(&r, T + SEC, br#"{"device":"m2","value":10}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );
}

#[test]
fn snapshot_preserves_totals_across_failover() {
    let r = rules(&[("mode", "integrate"), ("rate-unit", "per-min")]);
    let mut state = State::default();
    let _ = take_json(
        &mut state,
        &r,
        T,
        &json!({"device": "flow-1", "value": 6.0}),
    );
    let _ = take_json(
        &mut state,
        &r,
        T + MIN,
        &json!({"device": "flow-1", "value": 6.0}),
    );

    let chunks = state.chunks();
    let mut restored = State::restored(&chunks).unwrap();
    assert_eq!(state, restored);

    let after = take_json(
        &mut restored,
        &r,
        T + 2 * MIN,
        &json!({"device": "flow-1", "value": 6.0}),
    );
    assert_eq!(after["total"], 12.0);
}
