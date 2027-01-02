//! Unit tests for `mqtt-normalize`: native Felix MQTT key+raw payloads,
//! JSON envelopes, Sparkplug B metric arrays, and nested flattening.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_mqtt_normalize::{OUT, Rules, State, code};
use serde_json::{Value, json};

const T: u64 = 1_798_156_800_000_000;

fn parse_out(written: &[nl_mqtt_normalize::Written]) -> Vec<(String, Value)> {
    written
        .iter()
        .map(|w| {
            assert_eq!(w.name, OUT);
            (w.key.clone(), serde_json::from_slice(&w.payload).unwrap())
        })
        .collect()
}

#[test]
fn handles_native_felix_mqtt_key_with_raw_scalar_and_bool_payloads() {
    let rules = Rules::read([]).unwrap();
    let mut state = State::default();

    // Native Felix MQTT PUBLISH: key = MQTT topic (5 segments, falls back cleanly), payload = raw bytes b"21.5"
    let out = parse_out(
        &state
            .take(&rules, T, Some(b"plant/7/line/3/temp"), b"21.5")
            .unwrap(),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, "plant/7/line/3");
    assert_eq!(out[0].1["device"], "plant/7/line/3");
    assert_eq!(out[0].1["metric"], "temp");
    assert_eq!(out[0].1["value"], 21.5);
    assert_eq!(out[0].1["topic"], "plant/7/line/3/temp");
    assert_eq!(out[0].1["quality"], "ok");
    assert_eq!(out[0].1["ts"], "2026-12-25T00:00:00Z");

    // Native Felix MQTT PUBLISH matching pattern with ON / OFF / "true"
    let on = parse_out(
        &state
            .take(&rules, T, Some(b"plant1/line2/pump04/running"), b"ON")
            .unwrap(),
    );
    assert_eq!(on[0].0, "pump04");
    assert_eq!(on[0].1["site"], "plant1");
    assert_eq!(on[0].1["zone"], "line2");
    assert_eq!(on[0].1["device"], "pump04");
    assert_eq!(on[0].1["metric"], "running");
    assert_eq!(on[0].1["value"], true);

    let off = parse_out(
        &state
            .take(&rules, T, Some(b"plant1/line2/pump04/running"), b"OFF")
            .unwrap(),
    );
    assert_eq!(off[0].1["value"], false);

    let quoted_bool = parse_out(
        &state
            .take(&rules, T, Some(b"plant1/line2/valve01/open"), br#""true""#)
            .unwrap(),
    );
    assert_eq!(quoted_bool[0].1["value"], true);

    // Native Felix MQTT PUBLISH with JSON object payload
    let json_payload = parse_out(
        &state
            .take(
                &rules,
                T,
                Some(b"plant1/line2/pump04/telemetry"),
                br#"{"temp": 21.5, "unit": "C"}"#,
            )
            .unwrap(),
    );
    assert_eq!(json_payload.len(), 1);
    assert_eq!(json_payload[0].0, "pump04");
    assert_eq!(json_payload[0].1["metric"], "temp");
    assert_eq!(json_payload[0].1["value"], 21.5);
    assert_eq!(json_payload[0].1["unit"], "C");
}

#[test]
fn parses_json_envelope_topic_pattern_and_scalar_payload() {
    let rules = Rules::read([]).unwrap();
    let mut state = State::default();
    let msg = json!({"topic": "plant1/line2/pump04/temp", "payload": 42.5});
    let out = parse_out(
        &state
            .take(&rules, T, None, msg.to_string().as_bytes())
            .unwrap(),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, "pump04");
    assert_eq!(out[0].1["site"], "plant1");
    assert_eq!(out[0].1["zone"], "line2");
    assert_eq!(out[0].1["device"], "pump04");
    assert_eq!(out[0].1["metric"], "temp");
    assert_eq!(out[0].1["value"], 42.5);
    assert_eq!(out[0].1["quality"], "ok");
    assert_eq!(out[0].1["ts"], "2026-12-25T00:00:00Z");
}

#[test]
fn unpacks_sparkplug_b_metrics_into_one_record_each() {
    let rules = Rules::read([(
        "pattern".to_owned(),
        "spBv1.0/{site}/DDATA/{zone}/{device}".to_owned(),
    )])
    .unwrap();
    let mut state = State::default();
    let msg = json!({
        "topic": "spBv1.0/plant1/DDATA/line2/pump04",
        "payload": {
            "metrics": [
                {"name": "temp", "value": 64.2, "unit": "C", "timestamp": 1_798_156_860_000_u64},
                {"name": "rpm", "value": 1750, "unit": "rpm"}
            ]
        }
    });
    let out = parse_out(
        &state
            .take(&rules, T, None, msg.to_string().as_bytes())
            .unwrap(),
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].0, "pump04");
    assert_eq!(out[0].1["metric"], "temp");
    assert_eq!(out[0].1["value"], 64.2);
    assert_eq!(out[0].1["unit"], "C");
    assert_eq!(out[0].1["ts"], "2026-12-25T00:01:00Z");
    assert_eq!(out[1].0, "pump04");
    assert_eq!(out[1].1["metric"], "rpm");
    assert_eq!(out[1].1["value"], 1750);
    assert_eq!(out[1].1["ts"], "2026-12-25T00:00:00Z");
}

#[test]
fn unpacks_stringified_json_and_nested_multi_key_payloads() {
    let rules = Rules::read([]).unwrap();
    let mut state = State::default();
    let msg = json!({
        "topic": "home/basement/boiler-1/telemetry",
        "payload": "{\"sensors\":{\"temp\":58.4,\"pressure\":2.1},\"unit\":\"SI\"}"
    });
    let out = parse_out(
        &state
            .take(&rules, T, None, msg.to_string().as_bytes())
            .unwrap(),
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].0, "boiler-1");
    assert_eq!(out[0].1["metric"], "sensors.pressure");
    assert_eq!(out[0].1["value"], 2.1);
    assert_eq!(out[0].1["unit"], "SI");
    assert_eq!(out[1].0, "boiler-1");
    assert_eq!(out[1].1["metric"], "sensors.temp");
    assert_eq!(out[1].1["value"], 58.4);
}

#[test]
fn rejects_invalid_json_and_missing_fields() {
    let rules = Rules::read([]).unwrap();
    let mut state = State::default();
    assert_eq!(
        state.take(&rules, T, None, b"not json").unwrap_err().code,
        code::NOT_JSON
    );
    assert_eq!(
        state.take(&rules, T, None, b"123").unwrap_err().code,
        code::NOT_JSON
    );
    assert_eq!(
        state
            .take(&rules, T, Some(b"plant/7/line/3/temp"), b"   ")
            .unwrap_err()
            .code,
        code::NO_FIELD
    );
    let no_payload = json!({"topic": "plant1/line2/pump04/temp"});
    assert_eq!(
        state
            .take(&rules, T, None, no_payload.to_string().as_bytes())
            .unwrap_err()
            .code,
        code::NO_FIELD
    );
}

#[test]
fn refuses_bad_settings_and_snapshot_round_trips() {
    assert!(Rules::read([("topic-field".to_owned(), "topic".to_owned())]).is_err());
    assert!(Rules::read([("pattern".to_owned(), "#/bad".to_owned())]).is_err());
    assert!(Rules::read([("unknown".to_owned(), "1".to_owned())]).is_err());

    let rules = Rules::read([]).unwrap();
    let mut state = State::default();
    let msg = json!({"topic": "plant1/line2/pump04/temp", "payload": "41.2"});
    let _ = state
        .take(&rules, T, None, msg.to_string().as_bytes())
        .unwrap();
    let chunks = state.chunks();
    let restored = State::restored(&chunks).unwrap();
    assert_eq!(state, restored);
    assert!(State::restored(&[]).is_err());
}
