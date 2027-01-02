//! Unit tests for `sensor-correlate` divergence and guarded fault detection, plus snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_sensor_correlate::{ALERT, OUT, Rules, State, code};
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
fn divergence_mode_detects_probe_drift_and_recovery() {
    let r = rules(&[
        ("mode", "divergence"),
        ("primary", "/value"),
        ("secondary", "/backup_temp"),
        ("max-diff", "2"),
    ]);
    let mut state = State::default();

    // Both warm together (-10 vs -10.5) -> genuine process excursion, probes agree!
    let w = state
        .take(
            &r,
            T,
            br#"{"device":"freezer-1","value":-10.0,"backup_temp":-10.5}"#,
        )
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].name, OUT);
    assert_eq!(parse(&w[0].payload)["state"], "ok");
    assert_eq!(parse(&w[0].payload)["diff"], 0.5);

    // Primary drifts to -12 while backup reads -18 -> diff 6 > 2 -> ALERT!
    let w = state
        .take(
            &r,
            T + SEC,
            br#"{"device":"freezer-1","value":-12.0,"backup_temp":-18.0}"#,
        )
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[1].name, ALERT);
    let alert = parse(&w[1].payload);
    assert_eq!(alert["state"], "alert");
    assert_eq!(alert["diff"], 6.0);
    assert!(alert["reason"].as_str().unwrap().contains("diverged"));

    // Probes recalibrated -> recovery alert emitted!
    let w = state
        .take(
            &r,
            T + 2 * SEC,
            br#"{"device":"freezer-1","value":-18.1,"backup_temp":-18.0}"#,
        )
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[1].name, ALERT);
    assert_eq!(parse(&w[1].payload)["state"], "ok");
    assert!(
        parse(&w[1].payload)["reason"]
            .as_str()
            .unwrap()
            .contains("cleared")
    );
}

#[test]
fn guarded_mode_detects_compressor_fault_and_dry_run_pump() {
    // Freezer warm while door open -> OK; warm while door closed -> compressor fault!
    let freezer_rules = rules(&[
        ("mode", "guarded"),
        ("primary", "/value"),
        ("guard", "/door"),
        ("guard-value", "closed"),
        ("above", "-15"),
    ]);
    let mut state = State::default();

    let w = state
        .take(
            &freezer_rules,
            T,
            br#"{"device":"freezer-2","value":-10,"door":"open"}"#,
        )
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(parse(&w[0].payload)["state"], "ok");

    let w = state
        .take(
            &freezer_rules,
            T + SEC,
            br#"{"device":"freezer-2","value":-10,"door":"closed"}"#,
        )
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[1].name, ALERT);
    assert!(
        parse(&w[1].payload)["reason"]
            .as_str()
            .unwrap()
            .contains("exceeded -15")
    );

    // Dry-run pump: amps > 5 while flow == 0 (numeric 0.0 matches "0")
    let pump_rules = rules(&[
        ("mode", "guarded"),
        ("primary", "/amps"),
        ("guard", "/flow"),
        ("guard-value", "0"),
        ("above", "5"),
    ]);
    let mut pump_state = State::default();
    let w = pump_state
        .take(
            &pump_rules,
            T,
            br#"{"device":"pump-1","amps":8.4,"flow":0.0}"#,
        )
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[1].name, ALERT);
    assert_eq!(parse(&w[1].payload)["state"], "alert");
}

#[test]
fn rejects_bad_records_and_settings() {
    let r = rules(&[("mode", "divergence"), ("max-keys", "1")]);
    let mut state = State::default();
    assert_eq!(state.take(&r, T, b"bad").unwrap_err().code, code::NOT_JSON);
    assert_eq!(
        state
            .take(&r, T, br#"{"device":"d1","value":1}"#)
            .unwrap_err()
            .code,
        code::NO_FIELD
    );
    assert!(
        state
            .take(
                &r,
                T,
                json!({"device": "d1", "value": 1, "secondary": 1})
                    .to_string()
                    .as_bytes()
            )
            .is_ok()
    );
    assert_eq!(
        state
            .take(&r, T + SEC, br#"{"device":"d2","value":1,"secondary":1}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );

    assert!(Rules::read([("mode".to_owned(), "other".to_owned())]).is_err());
    assert!(Rules::read([("max-diff".to_owned(), "0".to_owned())]).is_err());
    assert!(
        Rules::read([
            ("above".to_owned(), "1".to_owned()),
            ("below".to_owned(), "5".to_owned())
        ])
        .is_err()
    );
}
