//! Replay tests running the compiled `machine-state` Wasm component in `felixd-runtime`.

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
use nl_machine_state::{Rules, State};
use serde_json::json;

const T: u64 = 1_798_243_200_000_000;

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
        let module = target.join("wasm32-unknown-unknown/release/nl_machine_state.wasm");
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
        stream: "sensors",
        incarnation: 0,
        offset: n,
        timestamp_micros: T + n * 5_000_000,
        key: None,
        payload,
        publisher: Some("p:mqtt"),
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
                Emit::Request(r) => panic!("it asks for {}", r.kind),
            })
            .collect()),
        Stepped::Rejected { code, .. } => Err(code),
    }
}

#[test]
fn wasm_matches_native_across_snapshots() {
    let given = [
        ("idle-above", "0.5"),
        ("run-above", "5"),
        ("fault-above", "20"),
        ("debounce", "10s"),
    ];
    let rules = Rules::read(given.map(|(k, v)| (k.to_owned(), v.to_owned()))).unwrap();
    let records: Vec<Vec<u8>> = (0..180_u64)
        .map(|n| {
            let phase = (n / 12) % 4;
            let val = match phase {
                0 => 0.1,
                1 => 2.0,
                2 => 12.5 + (n % 5) as f64,
                _ => 24.0,
            };
            json!({"device": format!("cnc-{}", n % 3), "value": val})
                .to_string()
                .into_bytes()
        })
        .collect();

    let mut state = State::default();
    let native: Vec<Taken> = records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            state
                .take(&rules, T + (i as u64) * 5_000_000, rec)
                .map(|all| {
                    all.into_iter()
                        .map(|w| (w.name.to_owned(), w.key, w.payload))
                        .collect()
                })
                .map_err(|r| r.code)
        })
        .collect();

    let mut workload = load(&given).unwrap();
    let mut snaps = Vec::new();
    for (i, rec) in records.iter().enumerate() {
        if i % 39 == 11 {
            snaps.push((i, workload.snapshot().unwrap()));
        }
        assert_eq!(step(&mut workload, i as u64, rec), native[i], "step {i}");
    }
    for (first, chunks) in snaps {
        let mut again = load(&given).unwrap();
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        again.restore(&refs).unwrap();
        for (i, rec) in records.iter().enumerate().skip(first) {
            assert_eq!(
                step(&mut again, i as u64, rec),
                native[i],
                "restore {first} step {i}"
            );
        }
    }
}

#[test]
fn invalid_settings_are_rejected_at_load() {
    assert!(load(&[]).is_ok());
    let Err(LoadError::Settings(why)) = load(&[("debounce", "soon")]) else {
        panic!("expected settings error");
    };
    assert!(why.contains("debounce"), "{why}");
}
