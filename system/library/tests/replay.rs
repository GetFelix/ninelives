//! Runs the built module in felixd's runtime, at the release fx links: it
//! writes what the native functions give, does so again from any snapshot, and
//! stays well within felixd's limits with a full library.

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

use felixd_runtime::{Compiled, Emit, Input, Limits, Runtime, Stepped, Workload};
use nl_library::shipped::SHIPPED;
use nl_library::state::{State, code};
use nl_library_workload::{DECISIONS, ENTRY, Refused, STREAM, step};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// 2026-12-26T00:00:00Z, in microseconds.
const T: u64 = 1_798_243_200_000_000;

/// The runtime with the module, built and compiled once.
fn built() -> &'static (Runtime, Compiled) {
    static BUILT: OnceLock<(Runtime, Compiled)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // A target directory of its own, so this build never waits on the one
        // running the tests.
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
        let module = target.join("wasm32-unknown-unknown/release/nl_library_workload.wasm");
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

fn load() -> Workload {
    let (runtime, compiled) = built();
    let none = Default::default();
    runtime
        .instantiate(compiled, Limits::default(), &none)
        .unwrap()
}

/// A stream and a record of it.
type Record = (&'static str, Vec<u8>);

/// What a record comes to: the view's changes, or the code and why.
type Taken = Result<Vec<(String, Value)>, (u32, String)>;

fn taken(workload: &mut Workload, at: u64, (stream, payload): &Record) -> Taken {
    let input = Input {
        stream,
        incarnation: 0,
        offset: at,
        timestamp_micros: T + at,
        key: None,
        payload,
        publisher: Some("p:ann"),
        response: None,
        asker: None,
        step_offset: at,
    };
    match workload.step(input).unwrap() {
        Stepped::Rejected { code, detail } => Err((code, detail)),
        Stepped::Outputs(all) => Ok(all
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => {
                    assert_eq!(o.name, ENTRY);
                    let key = String::from_utf8(o.key.unwrap()).unwrap();
                    (key, serde_json::from_slice(&o.payload).unwrap())
                }
                Emit::Request(r) => panic!("it asks for {}", r.kind),
            })
            .collect()),
    }
}

fn restarted(mut workload: Workload) -> Workload {
    let chunks = workload.snapshot().unwrap();
    let chunks: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    let mut next = load();
    next.restore(&chunks).unwrap();
    next
}

fn manifest(id: &str) -> String {
    let alert = SHIPPED.iter().find(|m| m.contains("threshold-alert"));
    alert
        .unwrap()
        .replace("\"getfelix/threshold-alert\"", &format!("{id:?}"))
}

fn put(manifest: &str) -> Record {
    (STREAM, format!("manifest\n{manifest}").into_bytes())
}

/// Admission's decision on an offer, or a withdrawal, of the entry `id`.
fn decision(ask: &str, id: &str) -> Record {
    let hash = Sha256::digest(manifest(id));
    let hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let decision = json!({
        "format": 1, "request": 9, "id": format!("library/{id}"), "requester": "p:ann",
        "reads": 14, "outcome": "granted", "type": format!("ninelives:library/{ask}@1"),
        "key": id.replace('/', "_"),
        "body": {"version": "1.1.0", "manifest": format!("sha256:{hash}")},
    });
    (DECISIONS, decision.to_string().into_bytes())
}

fn records() -> Vec<Record> {
    let accepted = json!({"format": 1, "id": "library", "outcome": "accepted", "spec": {}});
    let index = json!({"format": 1, "publisher": "getfelix", "number": 1, "entries": []});
    vec![
        // A new cluster's first decision: the program itself.
        (DECISIONS, accepted.to_string().into_bytes()),
        put(&manifest("acme/oven-alert")),
        decision("offer", "acme/oven-alert"),
        // Offered before its manifest is here.
        decision("offer", "acme/cellar-alert"),
        put(&manifest("acme/cellar-alert")),
        // Nobody can speak for GetFelix, signed or not.
        decision("offer", "getfelix/oven-alert"),
        (
            STREAM,
            format!("index ed25519:{}\n{index}", "0".repeat(128)).into_bytes(),
        ),
        (STREAM, b"manifest\nformat = 9".to_vec()),
        (STREAM, vec![0xff; 100]),
        decision("withdraw", "acme/oven-alert"),
    ]
}

#[test]
fn the_module_writes_what_the_library_gives_and_goes_on_from_any_snapshot() {
    let mut native = State::default();
    let mut workload = load();
    let mut other = load();
    let mut view = BTreeMap::new();
    let mut codes = Vec::new();
    for (at, record) in records().iter().enumerate() {
        let at = at as u64;
        let expected = match step(&mut native, record.0, &record.1, T + at) {
            Ok(changes) => Ok(changes),
            Err(Refused::Rejected { code, why }) => Err((code, why)),
            Err(other) => panic!("{other:?}"),
        };
        let here = taken(&mut workload, at, record);
        assert_eq!(here, expected, "record {at}");
        // One that starts again from a snapshot after every record.
        assert_eq!(taken(&mut other, at, record), expected, "record {at}");
        other = restarted(other);
        match here {
            Ok(changes) => view.extend(changes),
            Err((code, _)) => codes.push(code),
        }
    }
    assert_eq!(
        codes,
        [code::OFFER, code::UNSIGNED, code::MANIFEST, code::UNKNOWN]
    );
    let newest: Vec<&str> = view
        .keys()
        .map(String::as_str)
        .filter(|key| !key.contains('@'))
        .collect();
    assert_eq!(newest.len(), SHIPPED.len() + 2);
    assert_eq!(view["acme/oven-alert"]["state"], "withdrawn");
    assert_eq!(view["acme/cellar-alert"]["state"], "offered");
    assert_eq!(view["getfelix/join-streams"]["needs"]["level"], 14);
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    let expected_entries = SHIPPED.len() + 2;
    assert_eq!(
        seen,
        json!({
            "format": 1,
            "entries": expected_entries,
            "versions": expected_entries,
            "manifests": expected_entries,
        })
    );
    let snapshot = workload.snapshot().unwrap();
    assert_eq!(snapshot, other.snapshot().unwrap());
}

/// An input the spec should not have is the operator's mistake, so it stops
/// rather than passing records over.
#[test]
fn another_stream_stops_it() {
    let mut workload = load();
    let input = Input {
        stream: "readings",
        incarnation: 0,
        offset: 0,
        timestamp_micros: T,
        key: None,
        payload: b"{}",
        publisher: None,
        response: None,
        asker: None,
        step_offset: 0,
    };
    let stopped = workload.step(input).unwrap_err().to_string();
    assert!(
        stopped.contains("library doesn't read readings"),
        "{stopped}"
    );
}

/// A company with 300 entries of its own.
#[test]
fn a_large_library_stays_far_below_the_limits() {
    let mut workload = load();
    let mut most = 0;
    let mut at = 0;
    for n in 0..300 {
        let id = format!("acme/entry-{n}");
        for record in [put(&manifest(&id)), decision("offer", &id)] {
            taken(&mut workload, at, &record).unwrap();
            most = most.max(workload.step_fuel());
            at += 1;
        }
    }
    let limit = Limits::default().fuel_per_call;
    assert!(most < limit / 2, "{most} of {limit}");
    let restored = restarted(workload).inspect().unwrap();
    let expected_entries = 300 + SHIPPED.len();
    assert!(
        restored.contains(&format!(r#""entries":{expected_entries}"#)),
        "{restored}"
    );
}
