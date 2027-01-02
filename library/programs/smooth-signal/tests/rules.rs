//! Unit tests for `smooth-signal`: EWMA, median, Hampel outlier replacement, and snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_smooth_signal::{OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_156_800_000_000;

fn step_val(state: &mut State, rules: &Rules, at: u64, val: f64) -> Value {
    let rec = json!({"device": "pump-1", "metric": "temp", "value": val}).to_string();
    let out = state.take(rules, at, rec.as_bytes()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, OUT);
    serde_json::from_slice(&out[0].payload).unwrap()
}

#[test]
fn ewma_smooths_step_and_preserves_raw_value() {
    let rules = Rules::read([
        ("method".to_owned(), "ewma".to_owned()),
        ("alpha".to_owned(), "0.5".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    let v0 = step_val(&mut state, &rules, T, 20.0);
    assert_eq!(v0["value"], 20.0);
    assert_eq!(v0["raw_value"], 20.0);

    let v1 = step_val(&mut state, &rules, T + 1_000_000, 30.0);
    assert_eq!(v1["value"], 25.0);
    assert_eq!(v1["raw_value"], 30.0);

    let v2 = step_val(&mut state, &rules, T + 2_000_000, 30.0);
    assert_eq!(v2["value"], 27.5);
    assert_eq!(v2["raw_value"], 30.0);
}

#[test]
fn median_rejects_transient_spike() {
    let rules = Rules::read([
        ("method".to_owned(), "median".to_owned()),
        ("window".to_owned(), "5".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    let samples = [20.0, 21.0, 99.0, 20.5, 21.5];
    let outputs: Vec<f64> = samples
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            step_val(&mut state, &rules, T + (i as u64) * 1_000_000, x)["value"]
                .as_f64()
                .unwrap()
        })
        .collect();
    assert_eq!(outputs, [20.0, 20.5, 21.0, 20.75, 21.0]);
}

#[test]
fn hampel_replaces_only_outliers() {
    let rules = Rules::read([
        ("method".to_owned(), "hampel".to_owned()),
        ("window".to_owned(), "5".to_owned()),
        ("hampel-sigma".to_owned(), "3.0".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    for (i, x) in [20.0, 20.2, 19.9, 20.1].into_iter().enumerate() {
        let out = step_val(&mut state, &rules, T + (i as u64) * 1_000_000, x);
        assert_eq!(out["outlier_replaced"], false);
        assert_eq!(out["value"], x);
    }
    let spike = step_val(&mut state, &rules, T + 4_000_000, 95.0);
    assert_eq!(spike["outlier_replaced"], true);
    assert_eq!(spike["value"], 20.1);
    assert_eq!(spike["raw_value"], 95.0);
}

#[test]
fn validates_settings_and_round_trips_snapshot() {
    assert!(Rules::read([("method".to_owned(), "kalman".to_owned())]).is_err());
    assert!(Rules::read([("alpha".to_owned(), "0.0".to_owned())]).is_err());
    assert!(Rules::read([("window".to_owned(), "2".to_owned())]).is_err());
    assert!(Rules::read([("hampel-sigma".to_owned(), "0.1".to_owned())]).is_err());

    let rules = Rules::read([("max-keys".to_owned(), "1".to_owned())]).unwrap();
    let mut state = State::default();
    assert_eq!(
        state.take(&rules, T, b"bad").unwrap_err().code,
        code::NOT_JSON
    );
    let _ = step_val(&mut state, &rules, T, 22.0);
    assert_eq!(
        state
            .take(&rules, T + 1, br#"{"device":"other","value":22.0}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );

    let chunks = state.chunks();
    assert_eq!(State::restored(&chunks).unwrap(), state);
}
