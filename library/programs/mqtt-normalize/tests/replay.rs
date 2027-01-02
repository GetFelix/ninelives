//! Runs the built `mqtt-normalize` Wasm component in felixd's runtime and verifies
//! deterministic replay across snapshot/restore boundaries for BOTH native Felix
//! MQTT inputs (`key = Some(topic)`, raw payload bytes) and JSON-envelope inputs.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use felixd_core::guest_settings::GuestSettings;
use felixd_runtime::{Compiled, Emit, Input, Limits, LoadError, Runtime, Stepped, Workload};
use nl_mqtt_normalize::{Rules, State};
use serde_json::{Value, json};

const T: u64 = 1_798_156_800_000_000;

fn built() -> &'static (Runtime, Compiled) {
    static BUILT: OnceLock<(Runtime, Compiled)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| manifest.join("target"), PathBuf::from)
            .join("replay-wasm");
        let status = Command::new(env!("CARGO"))
            .current_dir(&manifest)
            .args(["build", "--release", "--quiet", "--locked", "--lib"])
            .args(["--target", "wasm32-unknown-unknown"])
            .arg("--target-dir")
            .arg(&target)
            .status()
            .expect("run cargo to build the module");
        assert!(status.success(), "building the module failed");
        let module = target.join("wasm32-unknown-unknown/release/nl_mqtt_normalize.wasm");
        let core = std::fs::read(module).expect("read the built module");
        let component = wit_component::ComponentEncoder::default()
            .module(&core)
            .expect("a workload module")
            .validate(true)
            .encode()
            .expect("wrap the module as a component");
        let runtime = Runtime::new().unwrap();
        let compiled = runtime.compile(&component).unwrap();
        (runtime, compiled)
    })
}

fn load(given: &[(&str, &str)]) -> Result<Workload, LoadError> {
    let (runtime, compiled) = built();
    let given: BTreeMap<String, String> = given
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let given: GuestSettings = given.try_into().unwrap();
    runtime.instantiate(compiled, Limits::default(), &given.into())
}

type Taken = Result<Vec<(String, String, Vec<u8>)>, u32>;

fn step(workload: &mut Workload, n: u64, key: Option<&[u8]>, payload: &[u8]) -> Taken {
    let input = Input {
        stream: "mqtt.raw",
        incarnation: 0,
        offset: n,
        timestamp_micros: T + n * 1_000_000,
        key,
        payload,
        publisher: Some("p:mqtt-bridge"),
        response: None,
        asker: None,
        step_offset: n,
    };
    match workload.step(input).unwrap() {
        Stepped::Outputs(outputs) => Ok(outputs
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => (
                    o.name,
                    String::from_utf8(o.key.unwrap()).unwrap(),
                    o.payload,
                ),
                Emit::Request(r) => panic!("unexpected effect {}", r.kind),
            })
            .collect()),
        Stepped::Rejected { code, .. } => Err(code),
    }
}

fn messages() -> Vec<(Option<Vec<u8>>, Vec<u8>)> {
    (0..150_u64)
        .map(|n| match n % 7 {
            0 => (None, b"bad-json".to_vec()),
            // Native Felix MQTT: topic in key, raw float payload
            1 => (
                Some(format!("plant/7/line/{}/temp", n % 5).into_bytes()),
                format!("{:.1}", 21.5 + (n % 10) as f64 * 0.5).into_bytes(),
            ),
            // Native Felix MQTT: topic matching pattern, raw ON/OFF payload
            2 => (
                Some(format!("plant1/line2/pump-{:02}/running", n % 6).into_bytes()),
                if n % 2 == 0 {
                    b"ON".to_vec()
                } else {
                    b"OFF".to_vec()
                },
            ),
            // Native Felix MQTT: topic in key, JSON object payload
            3 => (
                Some(format!("plant1/line1/motor-{:02}/telemetry", n % 7).into_bytes()),
                json!({"temp": 55.0 + (n % 10) as f64, "unit": "C"})
                    .to_string()
                    .into_bytes(),
            ),
            // JSON envelope with Sparkplug B metrics array
            4 => (
                None,
                json!({
                    "topic": format!("plant1/line1/motor-{:02}/telemetry", n % 7),
                    "payload": {
                        "metrics": [
                            {"name": "temp", "value": 55.0 + (n % 10) as f64},
                            {"name": "rpm", "value": 1800 + (n % 50)}
                        ]
                    }
                })
                .to_string()
                .into_bytes(),
            ),
            // JSON envelope with single value + unit
            5 => (
                None,
                json!({
                    "topic": format!("plant1/line2/tank-{:02}/level", n % 5),
                    "payload": {"value": 72.5, "unit": "pct"}
                })
                .to_string()
                .into_bytes(),
            ),
            // JSON envelope with multi-key object
            _ => (
                None,
                json!({
                    "topic": format!("plant1/line3/hvac-{:02}/env", n % 4),
                    "payload": {"temp": 21.5, "humidity": 48.0}
                })
                .to_string()
                .into_bytes(),
            ),
        })
        .collect()
}

#[test]
fn native_felix_mqtt_publish_normalizes_in_wasm_runtime() {
    let mut workload = load(&[]).unwrap();
    let out = step(&mut workload, 0, Some(b"plant/7/line/3/temp"), b"21.5").unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, "out");
    assert_eq!(out[0].1, "plant/7/line/3");
    let rec: Value = serde_json::from_slice(&out[0].2).unwrap();
    assert_eq!(rec["device"], "plant/7/line/3");
    assert_eq!(rec["metric"], "temp");
    assert_eq!(rec["value"], 21.5);
    assert_eq!(rec["topic"], "plant/7/line/3/temp");
    assert_eq!(rec["quality"], "ok");
}

#[test]
fn replays_deterministically_from_any_snapshot() {
    let rules = Rules::read([]).unwrap();
    let mut state = State::default();
    let msgs = messages();
    let native: Vec<Taken> = msgs
        .iter()
        .zip(0..)
        .map(|((key, msg), n)| {
            state
                .take(&rules, T + n * 1_000_000, key.as_deref(), msg)
                .map(|all| {
                    all.into_iter()
                        .map(|w| (w.name.to_owned(), w.key, w.payload))
                        .collect()
                })
                .map_err(|r| r.code)
        })
        .collect();

    let mut workload = load(&[]).unwrap();
    let mut snapshots = Vec::new();
    for ((key, msg), n) in msgs.iter().zip(0..) {
        if n % 37 == 5 {
            snapshots.push((n, workload.snapshot().unwrap()));
        }
        assert_eq!(
            step(&mut workload, n, key.as_deref(), msg),
            native[n as usize],
            "{n}"
        );
    }
    for (first, chunks) in snapshots {
        let mut restored = load(&[]).unwrap();
        let refs: Vec<&[u8]> = chunks.iter().map(|c| &c[..]).collect();
        restored.restore(&refs).unwrap();
        for ((key, msg), n) in msgs.iter().zip(0..).skip(first as usize) {
            assert_eq!(
                step(&mut restored, n, key.as_deref(), msg),
                native[n as usize],
                "snapshot@{first} step {n}"
            );
        }
    }
}

#[test]
fn refuses_bad_settings() {
    let Err(LoadError::Settings(why)) = load(&[("topic-field", "topic")]) else {
        panic!("expected settings error");
    };
    assert!(why.contains("topic-field"), "{why}");
}
