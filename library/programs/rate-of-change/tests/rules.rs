//! Unit tests for `rate-of-change`: slope rise/fall alerts, Welford drift sigma, and snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_rate_of_change::{ALERT, OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_156_800_000_000;
const MIN: u64 = 60_000_000;

fn parse(written: &[nl_rate_of_change::Written]) -> Vec<(&'static str, String, Value)> {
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
fn alerts_on_rapid_rise_and_rapid_fall() {
    let rules = Rules::read([
        ("max-rise".to_owned(), "5".to_owned()),
        ("max-fall".to_owned(), "4".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    let r0 = parse(
        &state
            .take(
                &rules,
                T,
                br#"{"device":"boiler","metric":"temp","value":60.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r0.len(), 1);
    assert_eq!(r0[0].2["state"], "ok");
    assert_eq!(r0[0].2["slope_per_min"], 0.0);

    // +8 deg in 1 minute -> exceeds max-rise 5
    let r1 = parse(
        &state
            .take(
                &rules,
                T + MIN,
                br#"{"device":"boiler","metric":"temp","value":68.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r1.len(), 2);
    assert_eq!(r1[0].0, OUT);
    assert_eq!(r1[0].2["state"], "alert");
    assert_eq!(r1[0].2["slope_per_min"], 8.0);
    assert_eq!(r1[1].0, ALERT);
    assert_eq!(r1[1].2["alert"], true);
    assert!(r1[1].2["reason"].as_str().unwrap().contains("Rising"));

    // -6 deg in 1 minute -> exceeds max-fall 4
    let r2 = parse(
        &state
            .take(
                &rules,
                T + 2 * MIN,
                br#"{"device":"boiler","metric":"temp","value":62.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r2.len(), 2);
    assert_eq!(r2[0].2["slope_per_min"], -6.0);
    assert!(r2[1].2["reason"].as_str().unwrap().contains("Falling"));
}

#[test]
fn detects_welford_baseline_drift_after_warmup() {
    let rules = Rules::read([
        ("drift-sigma".to_owned(), "3.0".to_owned()),
        ("warmup".to_owned(), "4".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    for (i, val) in [20.0, 20.2, 19.8, 20.1].into_iter().enumerate() {
        let rec = json!({"device": "chiller", "value": val}).to_string();
        let out = parse(
            &state
                .take(&rules, T + (i as u64) * MIN, rec.as_bytes())
                .unwrap(),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].2["state"], "ok");
    }

    // Sudden drift far above baseline mean (~20.025, stddev ~0.17)
    let drift_rec = json!({"device": "chiller", "value": 24.0}).to_string();
    let out = parse(
        &state
            .take(&rules, T + 4 * MIN, drift_rec.as_bytes())
            .unwrap(),
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].2["state"], "alert");
    assert!(out[0].2["drift_sigma"].as_f64().unwrap() > 10.0);
    assert!(out[1].2["reason"].as_str().unwrap().contains("drifted"));
}

#[test]
fn validates_settings_and_round_trips_snapshot() {
    assert!(Rules::read([]).is_err());
    assert!(Rules::read([("max-rise".to_owned(), "0".to_owned())]).is_err());
    assert!(Rules::read([("drift-sigma".to_owned(), "0.1".to_owned())]).is_err());

    let rules = Rules::read([
        ("max-rise".to_owned(), "5".to_owned()),
        ("max-keys".to_owned(), "1".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();
    assert_eq!(
        state.take(&rules, T, b"bad").unwrap_err().code,
        code::NOT_JSON
    );
    let _ = state
        .take(&rules, T, br#"{"device":"d1","value":10.0}"#)
        .unwrap();
    assert_eq!(
        state
            .take(&rules, T + MIN, br#"{"device":"d2","value":10.0}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );

    let chunks = state.chunks();
    assert_eq!(State::restored(&chunks).unwrap(), state);
}
