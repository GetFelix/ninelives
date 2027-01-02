//! Runs the built `sensor-quality` Wasm component in felixd's runtime and
//! verifies deterministic replay across snapshot/restore boundaries.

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
use nl_sensor_quality::{Rules, State};
use serde_json::json;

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
        let module = target.join("wasm32-unknown-unknown/release/nl_sensor_quality.wasm");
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

fn step(workload: &mut Workload, n: u64, payload: &[u8]) -> Taken {
    let input = Input {
        stream: "sensors.normalized",
        incarnation: 0,
        offset: n,
        timestamp_micros: T + n * 10_000_000,
        key: None,
        payload,
        publisher: None,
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

fn readings() -> Vec<Vec<u8>> {
    (0..180_u64)
        .map(|n| match n % 11 {
            0 => b"bad".to_vec(),
            3 => json!({"device": format!("s-{}", n % 5), "metric": "temp", "value": 250.0})
                .to_string()
                .into_bytes(),
            6 => json!({"device": format!("s-{}", n % 5), "metric": "temp", "value": 85.0})
                .to_string()
                .into_bytes(),
            _ => json!({
                "device": format!("s-{}", n % 5),
                "metric": "temp",
                "value": if n % 5 == 0 { 22.0 } else { 20.0 + (n % 4) as f64 }
            })
            .to_string()
            .into_bytes(),
        })
        .collect()
}

#[test]
fn replays_deterministically_from_any_snapshot() {
    let given = [
        ("min", "-20"),
        ("max", "100"),
        ("max-step", "25"),
        ("stuck-count", "4"),
    ];
    let rules = Rules::read(given.map(|(k, v)| (k.to_owned(), v.to_owned()))).unwrap();
    let mut state = State::default();
    let recs = readings();
    let native: Vec<Taken> = recs
        .iter()
        .zip(0..)
        .map(|(rec, n)| {
            state
                .take(&rules, T + n * 10_000_000, rec)
                .map(|all| {
                    all.into_iter()
                        .map(|w| (w.name.to_owned(), w.key, w.payload))
                        .collect()
                })
                .map_err(|r| r.code)
        })
        .collect();

    let mut workload = load(&given).unwrap();
    let mut snapshots = Vec::new();
    for (rec, n) in recs.iter().zip(0..) {
        if n % 43 == 11 {
            snapshots.push((n, workload.snapshot().unwrap()));
        }
        assert_eq!(step(&mut workload, n, rec), native[n as usize], "{n}");
    }
    for (first, chunks) in snapshots {
        let mut restored = load(&given).unwrap();
        let refs: Vec<&[u8]> = chunks.iter().map(|c| &c[..]).collect();
        restored.restore(&refs).unwrap();
        for (rec, n) in recs.iter().zip(0..).skip(first as usize) {
            assert_eq!(
                step(&mut restored, n, rec),
                native[n as usize],
                "snapshot@{first} step {n}"
            );
        }
    }
}

#[test]
fn refuses_bad_settings() {
    let Err(LoadError::Settings(why)) = load(&[("min", "50"), ("max", "10")]) else {
        panic!("expected settings error");
    };
    assert!(why.contains("max"), "{why}");
}
