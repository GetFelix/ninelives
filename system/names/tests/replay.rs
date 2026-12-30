//! Runs the built `names` module in felixd's runtime, at the release fx
//! links, as felixd's own tests run its workloads: the component must
//! decide as the native logic does, give the same outputs on every run,
//! carry on identically from a snapshot, and render the tree its `entry`
//! outputs fold to (N4 to N6).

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

use felixd_runtime::{Emit, Input, Limits, Runtime, Stepped, Workload};
use nl_names::Tree;
use serde_json::{Value, json};

/// The module, built once per test binary with the test policy, which lists
/// `p:operator`.
fn component() -> &'static [u8] {
    static COMPONENT: OnceLock<Vec<u8>> = OnceLock::new();
    COMPONENT.get_or_init(|| {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // A target directory of its own, so this build never waits on the
        // one running the tests.
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| manifest.join("target"))
            .join("replay-wasm");
        let status = Command::new(env!("CARGO"))
            .current_dir(&manifest)
            .args([
                "build",
                "--release",
                "--quiet",
                "--locked",
                "--target",
                "wasm32-unknown-unknown",
                "--features",
                "test-operators",
                "--lib",
            ])
            .arg("--target-dir")
            .arg(&target)
            .status()
            .expect("run cargo to build the module");
        assert!(status.success(), "building the names module failed");
        let module = target.join("wasm32-unknown-unknown/release/nl_names.wasm");
        let core = std::fs::read(&module).expect("read the built module");
        wit_component::ComponentEncoder::default()
            .module(&core)
            .expect("a workload module")
            .validate(true)
            .encode()
            .expect("wrap the module as a component")
    })
}

fn load() -> Workload {
    Runtime::new()
        .unwrap()
        .load(component(), Limits::default())
        .unwrap()
}

fn input<'a>(offset: u64, publisher: Option<&'a str>, payload: &'a [u8]) -> Input<'a> {
    Input {
        stream: "sys.names.in",
        incarnation: 0,
        offset,
        timestamp_micros: offset * 1000,
        key: None,
        payload,
        publisher,
        response: None,
        asker: None,
        step_offset: offset,
    }
}

/// An output as `(name, key, payload)`.
type Out = (String, Vec<u8>, Vec<u8>);

fn outputs(stepped: Stepped) -> Vec<Out> {
    match stepped {
        Stepped::Outputs(outputs) => outputs
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => (o.name, o.key.expect("every output is keyed"), o.payload),
                Emit::Request(r) => panic!("asked for a {} effect", r.kind),
            })
            .collect(),
        Stepped::Rejected { code, detail } => panic!("rejected input with {code}: {detail}"),
    }
}

fn bind(view: &str, path: &str, target: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"format": 1, "op": "bind", "view": view, "path": path, "target": target}),
    )
    .unwrap()
}

fn unbind(view: &str, path: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"format": 1, "op": "unbind", "view": view, "path": path})).unwrap()
}

/// Requests from an operator, two principals and an unrecorded publisher:
/// binds, rebinds, unbinds and each kind of rejection.
fn history() -> Vec<(Option<&'static str>, Vec<u8>)> {
    let op = Some("p:operator");
    let alice = Some("p:alice");
    let bob = Some("bob");
    let mut requests = vec![
        (op, bind("root", "/svc/orders", json!({"stream": "orders"}))),
        (op, bind("root", "/svc/stats", json!({"workload": "stats"}))),
        (
            op,
            bind("root", "/svc/eur", json!({"cache": "prices", "key": "eur"})),
        ),
        (
            alice,
            bind("own", "/svc/orders", json!({"stream": "my-orders"})),
        ),
        (
            alice,
            bind("own", "/u/p_3aalice/today", json!({"stream": "today"})),
        ),
        (bob, bind("root", "/svc/orders", json!({"stream": "x"}))),
        (
            bob,
            bind("own", "/u/p_3aalice/today", json!({"stream": "x"})),
        ),
        (op, bind("root", "/proc/stats", json!({"stream": "x"}))),
        (op, bind("root", "/vm/web", json!({"stream": "x"}))),
        (alice, bind("own", "/svc/", json!({"stream": "x"}))),
        (alice, bind("own", "/svc/x", json!({"stream": "sys.specs"}))),
        (alice, unbind("own", "/svc/never")),
        (None, bind("own", "/svc/x", json!({"stream": "x"}))),
        (alice, b"{".to_vec()),
        (alice, vec![b' '; 5000]),
        (
            op,
            bind("root", "/svc/orders", json!({"stream": "orders-v2"})),
        ),
        (op, unbind("root", "/svc/stats")),
    ];
    for i in 0..300u32 {
        let who = [op, alice, bob][(i % 3) as usize];
        let path = format!("/svc/s{}", i % 17);
        let request = match i % 5 {
            0 | 2 => bind("root", &path, json!({"stream": format!("r{i}")})),
            1 | 3 => bind("own", &path, json!({"workload": format!("w{i}")})),
            _ => unbind(if i % 2 == 0 { "own" } else { "root" }, &path),
        };
        requests.push((who, request));
    }
    requests
}

/// What the module made of `requests` from offset 0, with its snapshot and
/// rendering at the end.
#[derive(Debug, PartialEq)]
struct Run {
    outputs: Vec<Vec<Out>>,
    snapshot: Vec<Vec<u8>>,
    inspect: String,
}

fn run_all(requests: &[(Option<&str>, Vec<u8>)]) -> Run {
    let mut wl = load();
    let outputs = requests
        .iter()
        .zip(0..)
        .map(|((who, payload), offset)| outputs(wl.step(input(offset, *who, payload)).unwrap()))
        .collect();
    Run {
        outputs,
        snapshot: wl.snapshot().unwrap(),
        inspect: wl.inspect().unwrap(),
    }
}

fn reason(out: &[Out]) -> Option<String> {
    let decision: Value = serde_json::from_slice(&out[0].2).unwrap();
    decision
        .get("reason")
        .map(|r| r.as_str().unwrap().to_owned())
}

#[test]
fn the_module_decides_as_the_logic_does() {
    let requests = history();
    let run = run_all(&requests);
    let mut tree = nl_names::Tree::default();
    let policy = nl_names::Policy {
        operators: &["p:operator"],
    };
    for ((who, payload), (offset, got)) in requests.iter().zip(run.outputs.iter().enumerate()) {
        let offset = u64::try_from(offset).unwrap();
        let want: Vec<Out> = nl_names::decide(&policy, &mut tree, offset, *who, payload)
            .into_iter()
            .map(|e| (e.name.to_owned(), e.key, e.payload))
            .collect();
        assert_eq!(got, &want, "request {offset}");
    }
    assert_eq!(run.inspect.as_bytes(), tree.encode().unwrap());
}

#[test]
fn each_reason_comes_out_of_the_module() {
    let run = run_all(&history());
    let reasons: Vec<Option<String>> = run.outputs[..17].iter().map(|o| reason(o)).collect();
    let want = [
        None,
        None,
        None,
        None,
        None,
        Some("not_operator"),
        Some("not_yours"),
        Some("built_in"),
        Some("built_in"),
        Some("bad_path"),
        Some("bad_target"),
        Some("not_bound"),
        Some("no_requester"),
        Some("unreadable"),
        Some("unreadable"),
        None,
        None,
    ];
    assert_eq!(reasons, want.map(|r| r.map(str::to_owned)));
    // Keys: the offset in decimal, and `<view>:<path>`.
    assert_eq!(run.outputs[3][0].1, b"3");
    assert_eq!(run.outputs[3][1].1, b"u:p_3aalice:/svc/orders");
    assert_eq!(
        run.outputs[4][1].2,
        br#"{"target":{"stream":"today"},"bound_by":"p:alice","request":4}"#
    );
    // The unbind of /svc/stats.
    assert_eq!(
        run.outputs[16][1],
        ("entry".to_owned(), b"root:/svc/stats".to_vec(), Vec::new())
    );
}

#[test]
fn the_same_requests_give_the_same_outputs_every_run() {
    let requests = history();
    assert_eq!(run_all(&requests), run_all(&requests));
}

#[test]
fn a_restored_snapshot_carries_on_the_same() {
    let requests = history();
    let cut = 150;
    let mut original = load();
    let mut expected = Vec::new();
    let mut snapshot = Vec::new();
    for ((who, payload), offset) in requests.iter().zip(0..) {
        if offset == cut {
            snapshot = original.snapshot().unwrap();
        }
        let out = outputs(original.step(input(offset, *who, payload)).unwrap());
        if offset >= cut {
            expected.push(out);
        }
    }
    let mut restored = load();
    let chunks: Vec<&[u8]> = snapshot.iter().map(Vec::as_slice).collect();
    restored.restore(&chunks).unwrap();
    let got: Vec<Vec<Out>> = requests
        .iter()
        .zip(0..)
        .skip(usize::try_from(cut).unwrap())
        .map(|((who, payload), offset)| {
            outputs(restored.step(input(offset, *who, payload)).unwrap())
        })
        .collect();
    assert_eq!(got, expected);
    assert_eq!(restored.inspect().unwrap(), original.inspect().unwrap());
    assert_eq!(restored.snapshot().unwrap(), original.snapshot().unwrap());
}

#[test]
fn the_rendering_is_the_entries_folded_by_key() {
    let requests = history();
    let mut wl = load();
    let mut folded: BTreeMap<String, Value> = BTreeMap::new();
    // The fold clients use, from the library, gives the same tree.
    let mut tree = Tree::default();
    for ((who, payload), offset) in requests.iter().zip(0..) {
        for (name, key, payload) in outputs(wl.step(input(offset, *who, payload)).unwrap()) {
            if name != "entry" {
                continue;
            }
            let key = String::from_utf8(key).unwrap();
            tree.apply(&key, &payload).unwrap();
            if payload.is_empty() {
                folded.remove(&key);
            } else {
                folded.insert(key, serde_json::from_slice(&payload).unwrap());
            }
        }
        if offset % 25 == 0 {
            let rendering: Value = serde_json::from_str(&wl.inspect().unwrap()).unwrap();
            assert_eq!(rendering["entries"], json!(folded), "after {offset}");
        }
    }
    let rendering: Value = serde_json::from_str(&wl.inspect().unwrap()).unwrap();
    assert_eq!(rendering["format"], 1);
    assert_eq!(rendering["entries"], json!(folded));
    assert!(!folded.is_empty());
    assert_eq!(tree.encode().unwrap(), wl.inspect().unwrap().into_bytes());
}

#[test]
fn the_module_declares_its_snapshot_layout() {
    let layouts = felixd_core::module::layouts(component())
        .unwrap()
        .expect("a felixd.snapshot section");
    assert_eq!(layouts.format, "ninelives.names.tree/1");
    assert!(layouts.reads.is_empty());
}
