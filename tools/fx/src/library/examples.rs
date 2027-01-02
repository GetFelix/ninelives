//! Every entry's example is what its module writes. The modules are the one
//! NineLives builds, those among the fixtures and, with `NL_LIBRARY_MODULES`
//! naming a directory of felixd's released ones, all of them.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use felixd_core::guest_names::{Binding, Bound, Given};
use felixd_core::spec::Limits;
use felixd_runtime::{Emit, Input, Runtime, Stepped};
use nl_library::entry::{Entry, ExampleStep};
use nl_library::shipped::{self, SHIPPED};
use serde_json::Value;

use crate::at::tests::{JOIN, THRESHOLD};

/// 2026-12-25T00:00:00Z, in microseconds. The records come a minute apart.
const START: u64 = 1_798_156_800_000_000;
const MINUTE: u64 = 60_000_000;

/// The modules at hand, by their sha256.
fn modules() -> BTreeMap<String, Vec<u8>> {
    let mut all = vec![THRESHOLD.to_vec(), JOIN.to_vec()];
    if let Some(dir) = std::env::var_os("NL_LIBRARY_MODULES") {
        for file in std::fs::read_dir(dir).unwrap() {
            all.push(std::fs::read(file.unwrap().path()).unwrap());
        }
    }
    let named = |bytes: Vec<u8>| (felixd_core::module::hash(&bytes), bytes);
    all.into_iter().map(named).collect()
}

/// What `step` comes to: the records written, or why it was rejected.
fn taken(stepped: Stepped) -> Result<Vec<Value>, String> {
    match stepped {
        Stepped::Rejected { detail, .. } => Err(detail),
        Stepped::Outputs(all) => Ok(all
            .into_iter()
            .filter_map(|emit| match emit {
                // What it keeps for its page alone is not what comes out.
                Emit::Record(o) if o.name == "page" => None,
                Emit::Record(o) => Some(serde_json::from_slice(&o.payload).unwrap()),
                Emit::Request(r) => panic!("it asks for {}", r.kind),
            })
            .collect()),
    }
}

/// Whether every field `shown` has is in `written`, with the same value. An
/// example may leave out a field, such as a time, and never adds one.
fn within(shown: &Value, written: &Value) -> bool {
    match (shown, written) {
        (Value::Object(shown), Value::Object(written)) => shown.iter().all(|(field, value)| {
            let found = written.get(field);
            found.is_some_and(|found| within(value, found))
        }),
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        _ => shown == written,
    }
}

fn check(entry: &Entry, module: &[u8]) {
    let example = entry.example.as_ref().unwrap();
    let program = &entry.programs[0];
    let settings: BTreeMap<String, String> = example.set.iter().cloned().collect();
    let mut given: Given = felixd_core::guest_settings::GuestSettings::try_from(settings)
        .unwrap()
        .into();
    if program.by_name {
        let read = |stream: &str| Binding {
            to: Bound::Read(stream.to_owned()),
            from: None,
        };
        let names: BTreeMap<String, Binding> = program
            .names
            .iter()
            .map(|name| (name.name.clone(), read(&name.name)))
            .collect();
        given.names = names.try_into().unwrap();
    }
    let runtime = Runtime::new().unwrap();
    let mut workload = runtime
        .load_with(module, Limits::default(), &given)
        .unwrap();
    assert!(
        workload.failure().is_none(),
        "{}: {:?}",
        entry.id,
        workload.failure()
    );
    for (n, step) in (0..).zip(&example.steps) {
        let input = Input {
            stream: &step.to,
            incarnation: 0,
            offset: n,
            timestamp_micros: START.saturating_add(MINUTE.saturating_mul(n)),
            key: None,
            payload: step.record.as_bytes(),
            publisher: Some("p:shop"),
            response: None,
            asker: None,
            step_offset: n,
        };
        let found = taken(workload.step(input).unwrap());
        same(entry, step, found);
    }
}

fn same(entry: &Entry, step: &ExampleStep, found: Result<Vec<Value>, String>) {
    let (id, record) = (&entry.id, &step.record);
    let found = match (found, &step.rejected) {
        (Err(why), Some(shown)) => return assert_eq!(&why, shown, "{id}: {record}"),
        (Err(why), None) => panic!("{id} rejects {record}: {why}"),
        (Ok(found), _) => found,
    };
    assert!(step.rejected.is_none(), "{id} takes {record}: {found:?}");
    let shown = |text: &String| serde_json::from_str::<Value>(text).unwrap();
    let shown: Vec<Value> = step.out.iter().map(shown).collect();
    let all = shown.len() == found.len()
        && shown
            .iter()
            .zip(&found)
            .all(|(shown, found)| within(shown, found));
    let found: Vec<String> = found.iter().map(ToString::to_string).collect();
    assert!(all, "{id} writes {found:#?} for {record}");
}

#[test]
fn an_entrys_example_is_what_its_module_writes() {
    let (modules, mut checked, mut stream_entries) = (modules(), 0, 0);
    for text in SHIPPED {
        let entry = nl_library::read(text.as_bytes()).unwrap();
        // Container-in-VM entries run OCI images via nl-runner rather than a
        // Wasm stream module with step-by-step record examples.
        if entry.has_containers() {
            continue;
        }
        stream_entries += 1;
        assert!(entry.example.is_some(), "{} has no example", entry.id);
        let hash = &entry.programs[0].module;
        let own = shipped::module(hash).map(<[u8]>::to_vec);
        if let Some(module) = own.or_else(|| modules.get(hash).cloned()) {
            check(&entry, &module);
            checked += 1;
        }
    }
    let most = std::env::var_os("NL_LIBRARY_MODULES")
        .map_or(shipped::MODULES.len() + 2, |_| stream_entries);
    assert_eq!(checked, most);
}

/// A module that comes with NineLives is the one its hash says.
#[test]
fn the_modules_nine_lives_brings_have_their_hashes() {
    let entries = SHIPPED.map(|text| nl_library::read(text.as_bytes()).unwrap());
    let brought = entries.iter().filter_map(|entry| {
        let hash = &entry.programs[0].module;
        Some((hash, shipped::module(hash)?))
    });
    let mut count = 0;
    for (hash, bytes) in brought {
        assert_eq!(&felixd_core::module::hash(bytes), hash);
        count += 1;
    }
    assert_eq!(count, shipped::MODULES.len());
}

/// End-to-end cross-module composition test in `felixd-runtime`: proves a raw
/// native Felix MQTT message (`key = topic`, raw scalar payload) flows cleanly
/// through `mqtt-normalize -> sensor-quality -> smooth-signal -> rate-of-change`
/// AND branches into `heartbeat-watch`, using only the default `"out"` stream.
#[test]
fn sensor_pipeline_composes_end_to_end_in_wasm_runtime() {
    let runtime = Runtime::new().unwrap();
    let entries: Vec<Entry> = SHIPPED
        .iter()
        .map(|text| nl_library::read(text.as_bytes()).unwrap())
        .collect();
    let load = |id: &str, settings: &[(&str, &str)]| {
        let entry = entries.iter().find(|e| e.id.to_string() == id).unwrap();
        let bytes = shipped::module(&entry.programs[0].module).unwrap();
        let map: BTreeMap<String, String> = settings
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let given: Given = felixd_core::guest_settings::GuestSettings::try_from(map)
            .unwrap()
            .into();
        runtime.load_with(bytes, Limits::default(), &given).unwrap()
    };

    let mut normalize = load("getfelix/mqtt-normalize", &[]);
    let mut quality = load(
        "getfelix/sensor-quality",
        &[("min", "0"), ("max", "100"), ("max-step", "20")],
    );
    let mut smooth = load(
        "getfelix/smooth-signal",
        &[("method", "ewma"), ("alpha", "0.5")],
    );
    let mut roc = load("getfelix/rate-of-change", &[("max-rise", "4")]);
    let mut heartbeat = load("getfelix/heartbeat-watch", &[("timeout", "2m")]);

    let run = |w: &mut felixd_runtime::Workload,
               stream: &str,
               offset: u64,
               ts: u64,
               key: Option<&[u8]>,
               payload: &[u8]|
     -> Vec<(String, Option<Vec<u8>>, Vec<u8>)> {
        let input = Input {
            stream,
            incarnation: 0,
            offset,
            timestamp_micros: ts,
            key,
            payload,
            publisher: Some("p:mqtt"),
            response: None,
            asker: None,
            step_offset: offset,
        };
        match w.step(input).unwrap() {
            Stepped::Outputs(all) => all
                .into_iter()
                .map(|emit| match emit {
                    Emit::Record(o) => (o.name, o.key, o.payload),
                    Emit::Request(r) => panic!("unexpected effect {}", r.kind),
                })
                .collect(),
            Stepped::Rejected { code, detail } => panic!("{stream} rejected ({code}): {detail}"),
        }
    };

    // Native Felix MQTT stream inputs:
    // t=0m: 40.0 (clean)
    // t=1m: 999.0 (out of range -> quarantined by sensor-quality, dropped from out)
    // t=2m: 85.0 (EMI spike -> quarantined by sensor-quality, dropped from out)
    // t=3m: 42.0 (clean -> ewma 41.0 -> gentle slope)
    // t=4m: 58.0 (clean -> ewma 49.5 -> slope +8.5/min > 4 -> rate-of-change alert!)
    let feed = [
        (
            0_u64,
            b"plant1/line2/pump04/temp".as_slice(),
            b"40.0".as_slice(),
        ),
        (
            1,
            b"plant1/line2/pump04/temp".as_slice(),
            b"999.0".as_slice(),
        ),
        (
            2,
            b"plant1/line2/pump04/temp".as_slice(),
            b"85.0".as_slice(),
        ),
        (
            3,
            b"plant1/line2/pump04/temp".as_slice(),
            b"42.0".as_slice(),
        ),
        (
            4,
            b"plant1/line2/pump04/temp".as_slice(),
            b"58.0".as_slice(),
        ),
    ];

    let mut quarantined = Vec::new();
    let mut roc_alerts = Vec::new();
    let mut final_out = Vec::new();
    let mut hb_out = Vec::new();

    for (n, topic, payload) in feed {
        let ts = START.saturating_add(MINUTE.saturating_mul(n));
        let norm_records = run(&mut normalize, "mqtt.raw", n, ts, Some(topic), payload);
        assert_eq!(norm_records.len(), 1);
        for (name, key, bytes) in norm_records {
            assert_eq!(name, "out");
            assert_eq!(key.as_deref(), Some(b"pump04".as_slice()));

            // Fan-out branch A: heartbeat-watch reads mqtt-normalize `out`
            let hb = run(&mut heartbeat, "wl.norm.out", n, ts, key.as_deref(), &bytes);
            hb_out.extend(hb);

            // Pipeline stage 2: sensor-quality reads mqtt-normalize `out`
            let qual = run(&mut quality, "wl.norm.out", n, ts, key.as_deref(), &bytes);
            for (q_name, q_key, q_bytes) in qual {
                if q_name == "quarantine" {
                    quarantined.push(serde_json::from_slice::<Value>(&q_bytes).unwrap());
                    continue;
                }
                assert_eq!(q_name, "out");
                // Pipeline stage 3: smooth-signal reads sensor-quality `out`
                let sm = run(
                    &mut smooth,
                    "wl.qual.out",
                    n,
                    ts,
                    q_key.as_deref(),
                    &q_bytes,
                );
                for (s_name, s_key, s_bytes) in sm {
                    assert_eq!(s_name, "out");
                    // Pipeline stage 4: rate-of-change reads smooth-signal `out`
                    let rc = run(&mut roc, "wl.smooth.out", n, ts, s_key.as_deref(), &s_bytes);
                    for (r_name, _, r_bytes) in rc {
                        let parsed: Value = serde_json::from_slice(&r_bytes).unwrap();
                        if r_name == "alert" {
                            roc_alerts.push(parsed);
                        } else {
                            assert_eq!(r_name, "out");
                            final_out.push(parsed);
                        }
                    }
                }
            }
        }
    }

    assert_eq!(quarantined.len(), 2);
    assert_eq!(quarantined[0]["quality"], "out_of_range");
    assert_eq!(quarantined[1]["quality"], "spike");

    assert_eq!(final_out.len(), 3);
    assert_eq!(final_out[0]["device"], "pump04");
    assert_eq!(final_out[0]["site"], "plant1");
    assert_eq!(final_out[0]["metric"], "temp");
    assert_eq!(final_out[0]["value"], 40.0);
    assert_eq!(final_out[1]["value"], 41.0);
    assert_eq!(final_out[1]["raw_value"], 42.0);
    assert_eq!(final_out[2]["value"], 49.5);
    assert_eq!(final_out[2]["raw_value"], 58.0);
    assert_eq!(final_out[2]["state"], "alert");
    assert_eq!(final_out[2]["slope_per_min"], 8.5);

    assert_eq!(roc_alerts.len(), 1);
    assert_eq!(roc_alerts[0]["alert"], true);
    assert!(roc_alerts[0]["reason"].as_str().unwrap().contains("Rising"));
    assert_eq!(hb_out.len(), 5);
}
