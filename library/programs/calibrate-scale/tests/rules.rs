//! Unit tests for `calibrate-scale` configuration, conversions, clamping, and snapshots.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_calibrate_scale::{OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_243_200_000_000;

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
fn linear_scale_offset_and_field_preservation() {
    let r = rules(&[
        ("scale", "0.1"),
        ("offset", "-40"),
        ("decimals", "1"),
        ("unit", "C"),
    ]);
    let mut state = State::default();
    let out = take_json(
        &mut state,
        &r,
        T,
        &json!({"device": "probe-1", "value": 625, "site": "coldroom-a", "ts": "2026-12-26T00:00:00Z"}),
    );
    assert_eq!(out["device"], "probe-1");
    assert_eq!(out["site"], "coldroom-a");
    assert_eq!(out["raw_value"], 625.0);
    assert_eq!(out["value"], 22.5);
    assert_eq!(out["unit"], "C");
    assert_eq!(out["ts"], "2026-12-26T00:00:00Z");
}

#[test]
fn presets_convert_units_and_tag_default_units() {
    let cases = [
        ("c-to-f", 0.0, 32.0, "F"),
        ("c-to-f", 100.0, 212.0, "F"),
        ("f-to-c", 32.0, 0.0, "C"),
        ("f-to-c", 212.0, 100.0, "C"),
        ("bar-to-psi", 1.0, 14.5, "psi"),
        ("psi-to-bar", 14.503_773_773, 1.0, "bar"),
        ("w-to-kw", 2500.0, 2.5, "kW"),
    ];
    for (preset, input, expected, expected_unit) in cases {
        let r = rules(&[("preset", preset), ("decimals", "2")]);
        let mut state = State::default();
        let out = take_json(&mut state, &r, T, &json!({"device": "s1", "value": input}));
        assert_eq!(out["value"], expected, "preset {preset}");
        assert_eq!(out["unit"], expected_unit, "preset {preset}");
        assert_eq!(out["raw_value"], input, "preset {preset}");
    }
}

#[test]
fn clamping_bounds_and_nested_value_pointer() {
    let r = rules(&[
        ("value", "/sensor/temp"),
        ("key", "/id"),
        ("clamp-min", "-20"),
        ("clamp-max", "50"),
        ("decimals", "0"),
    ]);
    let mut state = State::default();
    let low = take_json(
        &mut state,
        &r,
        T,
        &json!({"id": "s1", "sensor": {"temp": -99.4}}),
    );
    assert_eq!(low["sensor"]["temp"], -20.0);
    assert_eq!(low["raw_value"], -99.4);

    let high = take_json(
        &mut state,
        &r,
        T + 1_000_000,
        &json!({"id": "s1", "sensor": {"temp": 88.8}}),
    );
    assert_eq!(high["sensor"]["temp"], 50.0);
    assert_eq!(state.inspect()["clamped"], 2);
    assert_eq!(state.inspect()["processed"], 2);
}

#[test]
fn rejects_bad_records_and_bad_settings() {
    let r = rules(&[("key", "/device")]);
    let mut state = State::default();
    assert_eq!(
        state.take(&r, T, b"not json").unwrap_err().code,
        code::NOT_JSON
    );
    assert_eq!(
        state.take(&r, T, b"[1,2]").unwrap_err().code,
        code::NOT_JSON
    );
    assert_eq!(
        state.take(&r, T, br#"{"device":"s1"}"#).unwrap_err().code,
        code::NO_FIELD
    );
    assert_eq!(
        state.take(&r, T, br#"{"value":10}"#).unwrap_err().code,
        code::NO_FIELD
    );

    for bad in [
        vec![("preset", "k-to-c")],
        vec![("scale", "inf")],
        vec![("clamp-min", "10"), ("clamp-max", "5")],
        vec![("decimals", "7")],
        vec![("decimals", "1.5")],
        vec![("value", "value")],
        vec![("key", "device")],
        vec![("unknown", "1")],
    ] {
        let res = Rules::read(bad.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())));
        assert!(res.is_err());
    }
}

#[test]
fn snapshot_roundtrip() {
    let r = rules(&[("clamp-max", "10")]);
    let mut state = State::default();
    let _ = take_json(&mut state, &r, T, &json!({"device": "s1", "value": 15}));
    let chunks = state.chunks();
    let restored = State::restored(&chunks).unwrap();
    assert_eq!(state, restored);
    assert!(State::restored(&[]).is_err());
}
