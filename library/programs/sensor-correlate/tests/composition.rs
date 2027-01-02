//! Cross-module Connections composition tests running the real built Tier-2
//! Wasm components from `library/modules/` chained together inside `felixd-runtime`.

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

use felixd_core::guest_settings::GuestSettings;
use felixd_runtime::{Emit, Input, Limits, Runtime, Stepped, Workload};
use serde_json::{Value, json};

const T: u64 = 1_798_243_200_000_000;
const SEC: u64 = 1_000_000;
const MIN: u64 = 60 * SEC;

fn load_module(runtime: &Runtime, name: &str, settings: &[(&str, &str)]) -> Workload {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wasm_path = manifest.join("../../modules").join(format!("{name}.wasm"));
    let bytes = std::fs::read(&wasm_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()));
    let compiled = runtime.compile(&bytes).unwrap();
    let map: BTreeMap<String, String> = settings
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let guest: GuestSettings = map.try_into().unwrap();
    runtime
        .instantiate(&compiled, Limits::default(), &guest.into())
        .unwrap()
}

fn step_records(
    workload: &mut Workload,
    offset: u64,
    at: u64,
    payload: &[u8],
) -> Vec<(String, String, Value)> {
    let input = Input {
        stream: "pipeline",
        incarnation: 0,
        offset,
        timestamp_micros: at,
        key: None,
        payload,
        publisher: Some("p:mqtt"),
        response: None,
        asker: None,
        step_offset: offset,
    };
    match workload.step(input).unwrap() {
        Stepped::Outputs(outputs) => outputs
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(rec) => (
                    rec.name,
                    String::from_utf8(rec.key.unwrap()).unwrap(),
                    serde_json::from_slice(&rec.payload).unwrap(),
                ),
                Emit::Request(r) => panic!("unexpected effect request {}", r.kind),
            })
            .collect(),
        Stepped::Rejected { code, detail } => {
            panic!("unexpected rejection {code}: {detail}")
        }
    }
}

/// Cold-chain Connections graph:
///   raw Fahrenheit MQTT telemetry
///     -> `calibrate-scale` (f-to-c -> Celsius on "out", preserving `door` and `backup_c`)
///       -> `excursion-budget` (cumulative HACCP exposure + breach on "alert")
///       -> `sensor-correlate` (guarded door-closed compressor fault on "alert")
#[test]
fn cold_chain_pipeline_composes_calibrate_excursion_and_correlate() {
    let runtime = Runtime::new().unwrap();
    let mut cal = load_module(
        &runtime,
        "calibrate-scale",
        &[("preset", "f-to-c"), ("decimals", "1")],
    );
    let mut exc = load_module(
        &runtime,
        "excursion-budget",
        &[
            ("above", "-15"),
            ("window", "24h"),
            ("budget", "2m"),
            ("max-degree-minutes", "12"),
        ],
    );
    let mut corr = load_module(
        &runtime,
        "sensor-correlate",
        &[
            ("mode", "guarded"),
            ("primary", "/value"),
            ("guard", "/door"),
            ("guard-value", "closed"),
            ("above", "-15"),
        ],
    );

    // 4 readings one minute apart in Fahrenheit:
    //  t=0m: -0.4 F (-18.0 C), door closed -> ok
    //  t=1m: 14.0 F (-10.0 C), door open   -> excursion starts, NO compressor fault (door open)
    //  t=2m: 14.0 F (-10.0 C), door closed -> 60s / 5 deg-min, compressor fault fires!
    //  t=3m: 14.0 F (-10.0 C), door closed -> 120s / 10 deg-min -> HACCP budget breach fires!
    let inputs = [
        (
            0,
            json!({"device": "freezer-2", "value": -0.4, "door": "closed"}),
        ),
        (
            1,
            json!({"device": "freezer-2", "value": 14.0, "door": "open"}),
        ),
        (
            2,
            json!({"device": "freezer-2", "value": 14.0, "door": "closed"}),
        ),
        (
            3,
            json!({"device": "freezer-2", "value": 14.0, "door": "closed"}),
        ),
    ];

    let mut corr_alerts = Vec::new();
    let mut exc_alerts = Vec::new();

    for (i, (min, raw)) in inputs.iter().enumerate() {
        let at = T + (*min) * MIN;
        let cal_out = step_records(&mut cal, i as u64, at, raw.to_string().as_bytes());
        assert_eq!(cal_out.len(), 1);
        assert_eq!(cal_out[0].0, "out");
        assert_eq!(cal_out[0].2["unit"], "C");
        let calibrated_bytes = cal_out[0].2.to_string().into_bytes();

        for (name, _, val) in step_records(&mut exc, i as u64, at, &calibrated_bytes) {
            if name == "alert" {
                exc_alerts.push(val);
            }
        }
        for (name, _, val) in step_records(&mut corr, i as u64, at, &calibrated_bytes) {
            if name == "alert" {
                corr_alerts.push(val);
            }
        }
    }

    assert_eq!(corr_alerts.len(), 1);
    assert_eq!(corr_alerts[0]["state"], "alert");
    assert_eq!(corr_alerts[0]["device"], "freezer-2");
    assert_eq!(corr_alerts[0]["value"], -10.0);

    assert_eq!(exc_alerts.len(), 1);
    assert_eq!(exc_alerts[0]["state"], "breach");
    assert_eq!(exc_alerts[0]["excursion_secs"], 120.0);
    assert_eq!(exc_alerts[0]["degree_minutes"], 10.0);
}

/// Industrial motor Connections graph with mid-flight failover snapshot/restore:
///   raw power in Watts
///     -> `calibrate-scale` (`w-to-kw` -> kW on "out")
///       -> `counter-totalizer` (`integrate`, `per-hour` -> kWh on "out", restored mid-run!)
///       -> `machine-state` (off/idle/running/faulted on "out" + OEE cycle summary on "cycle")
#[test]
fn motor_pipeline_composes_calibrate_totalizer_and_machine_state_across_failover() {
    let runtime = Runtime::new().unwrap();
    let mut cal = load_module(
        &runtime,
        "calibrate-scale",
        &[("preset", "w-to-kw"), ("decimals", "3")],
    );
    let mut tot = load_module(
        &runtime,
        "counter-totalizer",
        &[
            ("mode", "integrate"),
            ("rate-unit", "per-hour"),
            ("unit", "kWh"),
        ],
    );
    let mut mach = load_module(
        &runtime,
        "machine-state",
        &[
            ("idle-above", "0.5"),
            ("run-above", "5"),
            ("fault-above", "25"),
            ("debounce", "0s"),
        ],
    );

    // Pump power in Watts over 90 minutes:
    //  t=0m:  1000 W (1 kW -> idle)
    //  t=30m: 11000 W (11 kW -> running; avg 6 kW * 0.5h = 3.0 kWh)
    //  --- simulate node failover via snapshot/restore on counter-totalizer & machine-state ---
    //  t=60m: 15000 W (15 kW -> still running; avg 13 kW * 0.5h = 6.5 kWh -> total 9.5 kWh)
    //  t=90m: 1000 W (1 kW -> idle + cycle summary; avg 8 kW * 0.5h = 4.0 kWh -> total 13.5 kWh)
    let first_half = [
        (0_u64, 0_u64, json!({"device": "pump-1", "value": 1000.0})),
        (1_u64, 30_u64, json!({"device": "pump-1", "value": 11000.0})),
    ];
    for (idx, min, raw) in first_half {
        let at = T + min * MIN;
        let cal_out = step_records(&mut cal, idx, at, raw.to_string().as_bytes());
        let bytes = cal_out[0].2.to_string().into_bytes();
        let _ = step_records(&mut tot, idx, at, &bytes);
        let _ = step_records(&mut mach, idx, at, &bytes);
    }

    // Failover: snapshot both stateful modules and restore into fresh instances
    let tot_snap = tot.snapshot().unwrap();
    let mach_snap = mach.snapshot().unwrap();
    let mut tot2 = load_module(
        &runtime,
        "counter-totalizer",
        &[
            ("mode", "integrate"),
            ("rate-unit", "per-hour"),
            ("unit", "kWh"),
        ],
    );
    let mut mach2 = load_module(
        &runtime,
        "machine-state",
        &[
            ("idle-above", "0.5"),
            ("run-above", "5"),
            ("fault-above", "25"),
            ("debounce", "0s"),
        ],
    );
    let tot_refs: Vec<&[u8]> = tot_snap.iter().map(Vec::as_slice).collect();
    let mach_refs: Vec<&[u8]> = mach_snap.iter().map(Vec::as_slice).collect();
    tot2.restore(&tot_refs).unwrap();
    mach2.restore(&mach_refs).unwrap();

    let second_half = [
        (2_u64, 60_u64, json!({"device": "pump-1", "value": 15000.0})),
        (3_u64, 90_u64, json!({"device": "pump-1", "value": 1000.0})),
    ];
    let mut last_total = Value::Null;
    let mut cycles = Vec::new();
    for (idx, min, raw) in second_half {
        let at = T + min * MIN;
        let cal_out = step_records(&mut cal, idx, at, raw.to_string().as_bytes());
        let bytes = cal_out[0].2.to_string().into_bytes();
        let tot_out = step_records(&mut tot2, idx, at, &bytes);
        last_total = tot_out[0].2.clone();
        for (name, _, val) in step_records(&mut mach2, idx, at, &bytes) {
            if name == "cycle" {
                cycles.push(val);
            }
        }
    }

    assert_eq!(last_total["total"], 13.5);
    assert_eq!(last_total["unit"], "kWh");
    assert_eq!(cycles.len(), 1);
    assert_eq!(cycles[0]["device"], "pump-1");
    assert_eq!(cycles[0]["cycle"], 1);
    assert_eq!(cycles[0]["cycle_secs"], 3600.0);
    assert_eq!(cycles[0]["total_runtime_hours"], 1.0);
    assert_eq!(cycles[0]["peak_value"], 15.0);
    assert_eq!(cycles[0]["avg_value"], 13.0);
}
