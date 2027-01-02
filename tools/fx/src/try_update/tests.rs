use felixd_core::module;
use felixd_core::names;
use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::spec::Limits;
use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use felixd_runtime::{Emit, Input, Runtime, Stepped};
use ninelives_reader::apps;
use ninelives_reader::library as reader_lib;
use ninelives_reader::testing::{MemLog, run};

use super::*;
use crate::at::tests::{BASE, COUNTER, COUNTER_CHANGED, put_module, spec as make_spec};

fn env_conn(var: &str) -> Option<String> {
    match var {
        "FX_BROKERS" => Some("127.0.0.1:4433".into()),
        "FX_TENANT" => Some("acme".into()),
        "FX_NAMESPACE" => Some("default".into()),
        "FX_CA_FILE" => Some("/tmp/ca.pem".into()),
        "FX_SERVER_NAME" => Some("felix.local".into()),
        "FX_TOKEN_FILE" => Some("/tmp/token".into()),
        _ => None,
    }
}

#[test]
fn parses_fx_try_arguments_and_since_durations() {
    let args = |s: &[&str]| s.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
    let Command::Try(ask) = parse(
        &args(&[
            "receipts@1.5.0",
            "--since",
            "7d",
            "--program",
            "desk",
            "--set",
            "desk.above=500",
            "--json",
        ]),
        &env_conn,
    )
    .unwrap() else {
        panic!("expected Try");
    };
    assert_eq!(ask.app, "receipts");
    assert_eq!(ask.version, "1.5.0");
    assert_eq!(ask.since.as_deref(), Some("7d"));
    assert_eq!(ask.program.as_deref(), Some("desk"));
    assert_eq!(ask.form.set, vec![("desk.above".into(), "500".into())]);
    assert!(ask.json);
    assert_eq!(ask.timeout, Duration::from_secs(DEFAULT_TIMEOUT_SECS));

    let now = 1_798_200_000_000_000u64;
    assert_eq!(
        parse_since("24h", now).unwrap(),
        Target::Time(now - 24 * 3_600 * 1_000_000)
    );
    assert_eq!(parse_since("42", now).unwrap(), Target::Offset(42));

    for bad in [
        &["receipts"][..],
        &["BAD@1.0.0"][..],
        &["receipts@"][..],
        &["receipts@1.0.0", "--since", "0d"][..],
        &["receipts@1.0.0", "--entry", "a.toml", "--built-in"][..],
    ] {
        assert!(parse(&args(bad), &env_conn).is_err(), "{bad:?}");
    }
}

/// Synthetic multi-call replay trace over an app with two workloads (`desk`
/// upgraded from COUNTER to COUNTER_CHANGED, and `helper` unchanged).
#[test]
fn fx_try_replays_changed_app_workloads_call_by_call_and_renders_json() {
    let old_hash = module::hash(COUNTER);
    let new_hash = module::hash(COUNTER_CHANGED);
    let workload_id = "receipts-desk";
    let helper_id = "receipts-helper";

    // Build a synthetic call stream: 12 distinct calls, one repeated, and 1 non-call record.
    let call_rec = |id: usize| {
        let head = format!(
            r#"{{"call":1,"id":"r-{id}","what":"d:desk/file@1","key":"ana","by":999999999}}"#
        );
        [&(head.len() as u32).to_be_bytes()[..], head.as_bytes()].concat()
    };
    let mut inputs: Vec<Vec<u8>> = (0..12).map(call_rec).collect();
    inputs.push(call_rec(11));
    inputs.push(b"alarm".to_vec());

    let mut log = MemLog::default();
    let mut desk_spec = make_spec(COUNTER, &["receipts-in"]);
    desk_spec.output = names::output_stream(workload_id);
    log.cache.insert(workload_id.into(), desk_spec.encode());
    log.streams
        .insert(names::snapshot_stream(workload_id), Vec::new());

    // Unchanged helper workload (felixd creates both output and snapshot streams).
    let mut helper_spec = make_spec(COUNTER, &["receipts-in"]);
    helper_spec.output = names::output_stream(helper_id);
    log.cache.insert(helper_id.into(), helper_spec.encode());
    log.streams
        .insert(names::output_stream(helper_id), Vec::new());
    log.streams
        .insert(names::snapshot_stream(helper_id), Vec::new());

    // Store both Wasm modules in `modules` cache with their manifests.
    put_module(&mut log, COUNTER);
    put_module(&mut log, COUNTER_CHANGED);

    // Populate inputs and recorded output stream by running COUNTER once.
    let mut wl = Runtime::new()
        .unwrap()
        .load(COUNTER, Limits::default())
        .unwrap();
    let out_stream = names::output_stream(workload_id);
    log.streams.insert(out_stream.clone(), Vec::new());
    let mut out_offset = 0u64;
    for (at, bytes) in inputs.iter().enumerate() {
        let at_u64 = at as u64;
        log.put("receipts-in", at_u64, bytes.clone());
        let stepped = wl
            .step(Input {
                stream: "receipts-in",
                incarnation: 0,
                offset: at_u64,
                timestamp_micros: BASE + at_u64,
                key: None,
                payload: bytes,
                publisher: Some("p:okta|ana"),
                response: None,
                asker: None,
                step_offset: at_u64,
            })
            .unwrap();
        if let Stepped::Outputs(outputs) = stepped {
            for (idx, emit) in outputs.into_iter().enumerate() {
                if let Emit::Record(o) = emit {
                    let rec = output::encode_addressed(
                        OutputHeader {
                            input_offset: at_u64,
                            index: idx as u32,
                        },
                        1,
                        Addressed {
                            name: &o.name,
                            key: o.key.as_deref(),
                            payload: &o.payload,
                        },
                    )
                    .unwrap();
                    log.put(&out_stream, out_offset, rec);
                    out_offset += 1;
                }
            }
        }
    }

    // Populate admission's accepted `app/start@1` decision for `receipts` v1.0.0.
    let start_decision = json!({
        "outcome": "granted",
        "type": apps::START,
        "key": "receipts",
        "body": {
            "entry": "acme/receipts",
            "version": "1.0.0",
            "items": [
                {
                    "workload": {
                        "id": workload_id,
                        "replication_factor": 1,
                        "spec": {
                            "input": "receipts-in",
                            "settings": {}
                        }
                    }
                },
                {
                    "workload": {
                        "id": helper_id,
                        "replication_factor": 1,
                        "spec": {
                            "input": "receipts-in",
                            "settings": {}
                        }
                    }
                }
            ]
        }
    });
    let adm_rec = output::encode_addressed(
        OutputHeader {
            input_offset: 0,
            index: 0,
        },
        1,
        Addressed {
            name: "decision",
            key: Some(b"0"),
            payload: &serde_json::to_vec(&start_decision).unwrap(),
        },
    )
    .unwrap();
    log.put(&apps::stream(), 0, adm_rec);

    // Populate library view with `acme/receipts` version `1.5.0` upgrading `desk` to COUNTER_CHANGED
    // while keeping `helper` at COUNTER.
    let manifest_150 = format!(
        r#"format = 1
id = "acme/receipts"
version = "1.5.0"
name = "Receipts"
summary = "Receipt filing app"
licence = "MIT"
category = "alerts"
for = ["company"]
needs-client = 2

[needs]
level = 12

[[program]]
name = "desk"
kind = "stream"
module = "sha256:{new_hash}"

[program.names]
in = {{ read = "?", label = "Receipts" }}

[[program]]
name = "helper"
kind = "stream"
module = "sha256:{old_hash}"

[program.names]
in = {{ read = "?", label = "Receipts" }}

[watch]
healthy = "behind < 100"
"#
    );
    let entry = nl_library::read(manifest_150.as_bytes()).unwrap();
    let mut lib_entry_json = nl_library::view::json(
        &entry,
        &nl_library::view::State::Offered,
        "2026-12-26T00:00:00Z",
    );
    lib_entry_json["manifest"] = json!({
        "sha256": module::hash(manifest_150.as_bytes()),
        "text": manifest_150,
    });
    let lib_view = ViewEntry {
        at: 1,
        value: ViewValue::Payload(lib_entry_json.to_string().into_bytes()),
    }
    .encode();
    log.caches.insert(
        (
            names::VIEWS.to_owned(),
            views::entry_key(reader_lib::WORKLOAD, reader_lib::OUTPUT, "acme/receipts"),
        ),
        lib_view,
    );

    let Command::Try(ask) = parse(&["receipts@1.5.0".into(), "--json".into()], &env_conn).unwrap()
    else {
        panic!("expected Try");
    };
    let report = run(run_try(&log, &log, &ask, 1_798_200_000_000_000)).unwrap();
    assert_eq!(report.app, "receipts");
    assert_eq!(report.from_version, "1.0.0");
    assert_eq!(report.to_version, "1.5.0");
    assert!(!report.timed_out);
    assert_eq!(report.programs.len(), 2);
    assert!(matches!(
        report.programs[0].outcome,
        ProgramOutcome::Compared { .. }
    ));
    assert!(matches!(
        report.programs[1].outcome,
        ProgramOutcome::Unchanged { .. }
    ));
    // COUNTER_CHANGED differs from input 10 on: calls r-10 and r-11 differ, r-0..r-9 are same!
    assert_eq!(report.totals.total, 12);
    assert_eq!(report.totals.same, 10);
    assert_eq!(report.totals.changed, 2);
    assert_eq!(report.totals.cant_tell, 0);
    assert_eq!(report.totals.failed, 0);

    let text = try_text(&report);
    assert!(
        text.contains("try receipts (acme/receipts 1.0.0 -> 1.5.0)"),
        "{text}"
    );
    assert!(
        text.contains("10 decided the same, 2 decided differently, 0 can't tell, 0 failed"),
        "{text}"
    );
    assert!(
        text.contains("program helper (/proc/receipts-helper): unchanged"),
        "{text}"
    );

    let json_val: Value = serde_json::from_str(&try_json(&report)).unwrap();
    assert_eq!(json_val["complete"], true);
    assert_eq!(json_val["totals"]["same"], 10);
    assert_eq!(json_val["totals"]["changed"], 2);
    assert_eq!(
        json_val["programs"][0]["calls"]["listed"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(json_val["programs"][1]["status"], "unchanged");
}
