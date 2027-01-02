//! Unit tests for `sensor-quality`: bounds, EMI spikes, stuck count/duration, and tag vs drop.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_sensor_quality::{OUT, QUARANTINE, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_156_800_000_000;
const MIN: u64 = 60_000_000;

fn parse(written: &[nl_sensor_quality::Written]) -> Vec<(&'static str, String, Value)> {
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
fn quarantines_out_of_range_spikes_and_stuck_readings() {
    let rules = Rules::read([
        ("min".to_owned(), "-40".to_owned()),
        ("max".to_owned(), "120".to_owned()),
        ("max-step".to_owned(), "15".to_owned()),
        ("stuck-count".to_owned(), "3".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    // 1. Clean reading -> out
    let r1 = parse(
        &state
            .take(
                &rules,
                T,
                br#"{"device":"p1","metric":"temp","value":42.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].0, OUT);
    assert_eq!(r1[0].1, "p1/temp");
    assert_eq!(r1[0].2["quality"], "ok");

    // 2. Physical bound breach -> quarantine only (default pass-bad = drop)
    let r2 = parse(
        &state
            .take(
                &rules,
                T + MIN,
                br#"{"device":"p1","metric":"temp","value":999.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r2.len(), 1);
    assert_eq!(r2[0].0, QUARANTINE);
    assert_eq!(r2[0].2["quality"], "out_of_range");

    // 3. EMI spike from 42.0 to 70.0 (> 15) -> quarantine only, last_good stays 42.0
    let r3 = parse(
        &state
            .take(
                &rules,
                T + 2 * MIN,
                br#"{"device":"p1","metric":"temp","value":70.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r3.len(), 1);
    assert_eq!(r3[0].0, QUARANTINE);
    assert_eq!(r3[0].2["quality"], "spike");

    // 4. Next reading 42.0 matches last_good (ok, same_count=2)
    let r4 = parse(
        &state
            .take(
                &rules,
                T + 3 * MIN,
                br#"{"device":"p1","metric":"temp","value":42.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r4.len(), 1);
    assert_eq!(r4[0].0, OUT);

    // 5. Third identical reading 42.0 -> stuck!
    let r5 = parse(
        &state
            .take(
                &rules,
                T + 4 * MIN,
                br#"{"device":"p1","metric":"temp","value":42.0}"#,
            )
            .unwrap(),
    );
    assert_eq!(r5.len(), 1);
    assert_eq!(r5[0].0, QUARANTINE);
    assert_eq!(r5[0].2["quality"], "stuck");
}

#[test]
fn stuck_for_and_pass_bad_tag_work() {
    let rules = Rules::read([
        ("stuck-for".to_owned(), "2m".to_owned()),
        ("pass-bad".to_owned(), "tag".to_owned()),
    ])
    .unwrap();
    let mut state = State::default();

    let rec = json!({"device": "probe-9", "value": 21.5}).to_string();
    let r0 = parse(&state.take(&rules, T, rec.as_bytes()).unwrap());
    assert_eq!(r0[0].0, OUT);
    let r1 = parse(&state.take(&rules, T + 2 * MIN, rec.as_bytes()).unwrap());
    assert_eq!(r1.len(), 2);
    assert_eq!(r1[0].0, OUT);
    assert_eq!(r1[0].2["quality"], "stuck");
    assert_eq!(r1[1].0, QUARANTINE);
    assert_eq!(r1[1].2["quarantined"], true);
}

#[test]
fn rejects_bad_inputs_and_settings_and_round_trips_snapshot() {
    assert!(
        Rules::read([
            ("min".to_owned(), "50".to_owned()),
            ("max".to_owned(), "10".to_owned())
        ])
        .is_err()
    );
    assert!(Rules::read([("max-step".to_owned(), "0".to_owned())]).is_err());
    assert!(Rules::read([("pass-bad".to_owned(), "keep".to_owned())]).is_err());

    let rules = Rules::read([("max-keys".to_owned(), "1".to_owned())]).unwrap();
    let mut state = State::default();
    assert_eq!(
        state.take(&rules, T, b"bad").unwrap_err().code,
        code::NOT_JSON
    );
    assert_eq!(
        state
            .take(&rules, T, br#"{"device":"d1","value":"abc"}"#)
            .unwrap_err()
            .code,
        code::NO_FIELD
    );
    let _ = state
        .take(&rules, T, br#"{"device":"d1","value":10.0}"#)
        .unwrap();
    assert_eq!(
        state
            .take(&rules, T, br#"{"device":"d2","value":10.0}"#)
            .unwrap_err()
            .code,
        code::TOO_MANY_KEYS
    );

    let chunks = state.chunks();
    assert_eq!(State::restored(&chunks).unwrap(), state);
}
