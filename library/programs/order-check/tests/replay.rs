//! Runs the built module in felixd's runtime, at the release fx links: it
//! writes what the native functions give, does so again from any snapshot, and
//! stays within felixd's limits with as much as it ever remembers.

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
use nl_order_check::{Rules, State};
use serde_json::json;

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
        let module = target.join("wasm32-unknown-unknown/release/nl_order_check.wasm");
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

/// Name, key and payload of each output, or the code of a rejection.
type Taken = Result<Vec<(String, String, Vec<u8>)>, u32>;

fn step(workload: &mut Workload, n: u64, payload: &[u8]) -> Taken {
    let input = Input {
        stream: "orders",
        incarnation: 0,
        offset: n,
        timestamp_micros: T + n * 1_000_000,
        key: None,
        payload,
        publisher: Some("p:shop"),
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

/// Orders of every kind, some of them twice and some that are none.
fn orders() -> Vec<Vec<u8>> {
    let one = |n: u64| match n % 17 {
        0 => b"no order".to_vec(),
        k => json!({
            "order": format!("A-{}", if k == 1 { n - 1 } else { n }),
            "customer": "Mara Finch", "items": "1 desk lamp", "total": (n * 37 % 900) as f64 + 0.25,
            "card": format!("card-{}", n * n % 23), "card-country": "US",
            "ship-to": if k == 2 { "CA" } else { "US" },
        })
        .to_string()
        .into_bytes(),
    };
    (0..400).map(one).collect()
}

#[test]
fn the_module_writes_what_the_functions_give_from_any_snapshot() {
    let given = [("most-orders", "2"), ("within", "20s")];
    let rules = Rules::read(given.map(|(k, v)| (k.to_owned(), v.to_owned()))).unwrap();
    let mut state = State::default();
    let native: Vec<Taken> = orders()
        .iter()
        .zip(0..)
        .map(|(order, n)| {
            let taken = state.take(&rules, T + n * 1_000_000, order);
            let shown = |w: nl_order_check::Written| (w.name.to_owned(), w.key, w.payload);
            taken
                .map(|all| all.into_iter().map(shown).collect())
                .map_err(|refused| refused.code)
        })
        .collect();
    assert!(native.iter().any(Result::is_err));

    let mut workload = load(&given).unwrap();
    let mut from = Vec::new();
    for (order, n) in orders().iter().zip(0..) {
        if n % 131 == 7 {
            from.push((n, workload.snapshot().unwrap()));
        }
        assert_eq!(step(&mut workload, n, order), native[n as usize], "{n}");
    }
    for (first, chunks) in from {
        let mut again = load(&given).unwrap();
        let chunks: Vec<&[u8]> = chunks.iter().map(|c| &c[..]).collect();
        again.restore(&chunks).unwrap();
        for (order, n) in orders().iter().zip(0..).skip(first as usize) {
            assert_eq!(
                step(&mut again, n, order),
                native[n as usize],
                "{first} {n}"
            );
        }
    }
}

#[test]
fn settings_it_refuses_stop_the_start() {
    assert!(load(&[]).is_ok());
    let Err(LoadError::Settings(why)) = load(&[("within", "ten minutes")]) else {
        panic!("took them");
    };
    assert!(why.starts_with("within is a length of time"), "{why}");
}

/// With as many cards and orders as it remembers, one more of each still fits
/// a step's default fuel, and so does its snapshot.
#[test]
fn a_full_memory_stays_within_the_limits() {
    let mut workload = load(&[]).unwrap();
    for n in 0..10_050_u64 {
        let order = json!({
            "order": format!("order-with-a-long-number-{n:012}"), "total": 12.5,
            "card": format!("card-with-a-long-name-{n:012}"), "card-country": "US", "ship-to": "US",
        });
        let taken = step(&mut workload, n, order.to_string().as_bytes());
        assert!(taken.is_ok(), "{n}: {taken:?}");
    }
    let chunks = workload.snapshot().unwrap();
    let chunks: Vec<&[u8]> = chunks.iter().map(|c| &c[..]).collect();
    let mut again = load(&[]).unwrap();
    again.restore(&chunks).unwrap();
    assert!(again.failure().is_none(), "{:?}", again.failure());
}
