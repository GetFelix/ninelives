//! Unit tests for `excursion-budget` duration/degree-minute compliance, rolling expiry, and snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_excursion_budget::{ALERT, OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_243_200_000_000;
const MIN: u64 = 60_000_000;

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
fn tracks_cumulative_duration_and_degree_minutes_and_recovers_after_window() {
    let r = rules(&[
        ("above", "-15"),
        ("window", "10m"),
        ("budget", "3m"),
        ("max-degree-minutes", "12"),
    ]);
    let mut state = State::default();

    // t=0: -18C (ok)
    let w = state
        .take(&r, T, br#"{"device":"freezer-2","value":-18}"#)
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(parse(&w[0].payload)["state"], "ok");

    // t=1m: -12C (3C above limit, enters excursion)
    let w = state
        .take(&r, T + MIN, br#"{"device":"freezer-2","value":-12}"#)
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(parse(&w[0].payload)["state"], "excursion");

    // t=2m: -10C (5C above limit -> avg 4C * 1m = 4 deg-min, 60s)
    let w = state
        .take(&r, T + 2 * MIN, br#"{"device":"freezer-2","value":-10}"#)
        .unwrap();
    assert_eq!(w.len(), 1);
    let out = parse(&w[0].payload);
    assert_eq!(out["excursion_secs"], 60.0);
    assert_eq!(out["degree_minutes"], 4.0);
    assert_eq!(out["breached"], false);

    // t=3m: -10C (5C -> +5 deg-min = 9 deg-min, 120s)
    let w = state
        .take(&r, T + 3 * MIN, br#"{"device":"freezer-2","value":-10}"#)
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(parse(&w[0].payload)["degree_minutes"], 9.0);

    // t=4m: -10C (+5 deg-min = 14 deg-min >= 12 AND 180s >= 180s -> BREACH!)
    let w = state
        .take(&r, T + 4 * MIN, br#"{"device":"freezer-2","value":-10}"#)
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[0].name, OUT);
    assert_eq!(w[1].name, ALERT);
    assert_eq!(parse(&w[0].payload)["state"], "breach");
    let alert = parse(&w[1].payload);
    assert_eq!(alert["state"], "breach");
    assert_eq!(alert["excursion_secs"], 180.0);
    assert_eq!(alert["degree_minutes"], 14.0);
    assert!(alert["reason"].as_str().unwrap().contains("freezer-2"));

    // t=5m: returns to -18C (still within 10m window so remains breached without duplicate alert)
    let w = state
        .take(&r, T + 5 * MIN, br#"{"device":"freezer-2","value":-18}"#)
        .unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(parse(&w[0].payload)["breached"], true);

    // t=16m: past 10m window -> old excursions age out, recovery emitted on ALERT!
    let w = state
        .take(&r, T + 16 * MIN, br#"{"device":"freezer-2","value":-18}"#)
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[1].name, ALERT);
    assert_eq!(parse(&w[1].payload)["state"], "ok");
    assert_eq!(parse(&w[0].payload)["excursion_secs"], 0.0);
}

#[test]
fn degree_minutes_can_breach_before_duration_budget() {
    let r = rules(&[
        ("above", "0"),
        ("window", "1h"),
        ("budget", "30m"),
        ("max-degree-minutes", "10"),
    ]);
    let mut state = State::default();
    let _ = state
        .take(&r, T, br#"{"device":"box-1","value":12}"#)
        .unwrap();
    let w = state
        .take(&r, T + MIN, br#"{"device":"box-1","value":12}"#)
        .unwrap();
    assert_eq!(w.len(), 2);
    assert_eq!(w[1].name, ALERT);
    assert_eq!(parse(&w[1].payload)["degree_minutes"], 12.0);
}

#[test]
fn rejects_bad_settings_and_overflow() {
    assert!(Rules::read([]).is_err());
    assert!(
        Rules::read([
            ("above".to_owned(), "5".to_owned()),
            ("below".to_owned(), "10".to_owned())
        ])
        .is_err()
    );
    assert!(
        Rules::read([
            ("above".to_owned(), "5".to_owned()),
            ("window".to_owned(), "30s".to_owned())
        ])
        .is_err()
    );

    let r = rules(&[("below", "2"), ("max-keys", "1")]);
    let mut state = State::default();
    assert_eq!(state.take(&r, T, b"bad").unwrap_err().code, code::NOT_JSON);
    assert!(
        state
            .take(
                &r,
                T,
                json!({"device": "a", "value": 1}).to_string().as_bytes()
            )
            .is_ok()
    );
    assert_eq!(
        state
            .take(&r, T + MIN, br#"{"device":"b","value":1}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );
}
