//! Runs the built modules in felixd's runtime, at the release that fx links:
//! each writes what its controller gives, does so again from any snapshot, and
//! stays within felixd's limits in a large cluster.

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

use felixd_core::guest_names::Given;
use felixd_core::guest_settings::GuestSettings;
use felixd_runtime::{Compiled, Emit, Input, Limits, LoadError, Runtime, Stepped, Workload};
use nl_ipam::alloc::MAX_NETWORKS;
use nl_ipam::controller::{Controller, DECISIONS, NotTaken, PLACEMENT, Read, Settings, To};
use serde_json::{Value, json};

/// 2026-12-26 00:00 UTC.
const T: u64 = 1_798_243_200_000;
const SET: &[(&str, &str)] = &[("lease-seconds", "600")];

#[path = "replay/tunnel.rs"]
mod tunnel;

/// The runtime with the address controller, built and compiled once.
fn built() -> &'static (Runtime, Compiled) {
    static BUILT: OnceLock<(Runtime, Compiled)> = OnceLock::new();
    BUILT.get_or_init(|| build("nl-ipam-workload"))
}

/// The runtime with the workload of the crate `package`.
fn build(package: &str) -> (Runtime, Compiled) {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    // A target directory of its own, so this build never waits on the one
    // running the tests.
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace.join("target"), PathBuf::from)
        .join("replay-wasm");
    let status = Command::new(env!("CARGO"))
        .current_dir(&workspace)
        .args(["build", "--release", "--quiet", "--locked", "--lib"])
        .args(["--target", "wasm32-unknown-unknown"])
        .args(["-p", package])
        .arg("--target-dir")
        .arg(&target)
        .status()
        .expect("run cargo to build the module");
    assert!(status.success(), "building the module failed");
    let file = format!("{}.wasm", package.replace('-', "_"));
    let built = target.join("wasm32-unknown-unknown/release").join(file);
    let core = std::fs::read(built).expect("read the built module");
    let component = wit_component::ComponentEncoder::default()
        .module(&core)
        .expect("a workload module")
        .validate(true)
        .encode()
        .expect("wrap the module as a component");
    let runtime = Runtime::new().unwrap();
    let compiled = runtime.compile(&component).unwrap();
    (runtime, compiled)
}

fn load_with(set: &[(&str, &str)]) -> Result<Workload, LoadError> {
    load(built(), set)
}

fn load(
    (runtime, compiled): &(Runtime, Compiled),
    set: &[(&str, &str)],
) -> Result<Workload, LoadError> {
    let set = set.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
    let set = GuestSettings::try_from(set.collect::<BTreeMap<_, _>>()).unwrap();
    let given = Given {
        settings: set,
        ..Given::default()
    };
    runtime.instantiate(compiled, Limits::default(), &given)
}

fn restarted(workload: &mut Workload, set: &[(&str, &str)]) -> Workload {
    moved(workload, load_with(set).unwrap())
}

/// `next`, going on from where `workload` is.
fn moved(workload: &mut Workload, mut next: Workload) -> Workload {
    let chunks = workload.snapshot().unwrap();
    let chunks: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    next.restore(&chunks).unwrap();
    next
}

/// One record that the controller reads.
struct Record {
    stream: &'static str,
    at: u64,
    key: String,
    payload: String,
}

fn asked(at: u64, kind: &str, name: &str, body: Value) -> Record {
    let decision = json!({"format": 1, "request": at, "id": format!("network/{name}"),
        "requester": "p:ann", "reads": 14, "outcome": "granted",
        "type": format!("ninelives:network/{kind}@1"), "key": name, "body": body});
    Record {
        stream: DECISIONS,
        at: T + at,
        key: format!("network/{name}"),
        payload: decision.to_string(),
    }
}

fn placed(at: u64, vm: &str, nics: Option<Value>) -> Record {
    let value = nics.map(|n| json!({"format": 1, "nics": n}).to_string());
    Record {
        stream: PLACEMENT,
        at: T + at,
        key: format!("nics/{vm}"),
        payload: value.unwrap_or_default(),
    }
}

/// 10.`n`.0.0/16, whole.
fn network(n: u64) -> Value {
    json!({"kind": "private", "subnet": format!("10.{n}.0.0/16"),
        "gateway": format!("10.{n}.0.1"), "dns": [format!("10.{n}.0.2")],
        "pool": [format!("10.{n}.1.0"), format!("10.{n}.255.0")]})
}

fn card(nic: u64, mac: u64, network: &str) -> Value {
    let [.., a, b, c, d] = mac.to_be_bytes();
    json!({"nic": nic, "mac": format!("02:4e:{a:02x}:{b:02x}:{c:02x}:{d:02x}"), "network": network})
}

/// A name of an output, a key and a value; or why the record wasn't taken.
type Taken = Result<Vec<(String, String, String)>, String>;

fn run(workload: &mut Workload, offset: u64, record: &Record) -> Taken {
    let input = Input {
        stream: record.stream,
        incarnation: 0,
        offset,
        timestamp_micros: record.at * 1000,
        key: Some(record.key.as_bytes()),
        payload: record.payload.as_bytes(),
        publisher: None,
        response: None,
    };
    let text = |bytes| String::from_utf8(bytes).unwrap();
    match workload.step(input).unwrap() {
        Stepped::Rejected { code, detail } => {
            assert_eq!(code, 1);
            Err(detail)
        }
        Stepped::Outputs(all) => Ok(all
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => (o.name, text(o.key.unwrap()), text(o.payload)),
                Emit::Request(r) => panic!("it asks for {}", r.kind),
            })
            .collect()),
    }
}

fn native(controller: &mut Controller, settings: &Settings, offset: u64, r: &Record) -> Taken {
    let read = Read {
        stream: r.stream,
        offset,
        at_ms: r.at,
        key: r.key.as_bytes(),
        payload: r.payload.as_bytes(),
    };
    match controller.step(settings, read) {
        Ok(out) => Ok(out
            .into_iter()
            .map(|w| {
                let name = match w.to {
                    To::Out => "out",
                    To::Answers => "answers",
                };
                let value = w.value.map(|v| v.to_string()).unwrap_or_default();
                (name.to_owned(), w.key, value)
            })
            .collect()),
        Err(NotTaken::Unreadable(why)) => Err(why.to_owned()),
        Err(NotTaken::Input(stream)) => panic!("{stream}"),
    }
}

/// Two hours of a small cluster: networks that come, change and go, and VMs
/// that come and go on them, some before their network.
fn records() -> Vec<Record> {
    let mut all = vec![placed(0, "early", Some(json!([card(0, 9999, "n3")])))];
    for n in 1..=5 {
        all.push(asked(n, "create", &format!("n{n}"), network(n)));
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut roll = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    for step in 0..400u64 {
        let at = 10 + step * 18_000;
        let (n, vm) = (1 + roll(6), format!("vm{}", roll(12)));
        let name = format!("n{n}");
        all.push(match roll(12) {
            0 => asked(at, "delete", &name, json!({})),
            1 => asked(at, "create", &name, network(n)),
            2 => {
                let mut body = network(n);
                let fields = body.as_object_mut().unwrap();
                fields.remove("kind");
                fields.insert(
                    "dns".to_owned(),
                    json!([format!("10.{n}.0.{}", 2 + roll(5))]),
                );
                asked(at, "change", &name, body)
            }
            3 => asked(at, "create", &name, json!({"kind": "wan"})),
            4 | 5 => placed(at, &vm, None),
            6 => Record {
                payload: "{".to_owned(),
                ..placed(at, &vm, None)
            },
            _ => {
                let cards = (0..=roll(3)).map(|i| {
                    let mut c = card(i, roll(40), &format!("n{}", 1 + roll(6)));
                    if roll(4) == 0 {
                        c["address"] = json!(format!("10.{n}.7.{}", 1 + roll(5)));
                    }
                    c
                });
                placed(at, &vm, Some(cards.collect()))
            }
        });
    }
    all
}

#[test]
fn the_module_writes_what_the_controller_gives_and_goes_on_from_any_snapshot() {
    let settings = Settings::read(SET.iter().copied()).unwrap();
    let mut controller = Controller::default();
    let mut workload = load_with(SET).unwrap();
    let mut other = load_with(SET).unwrap();
    let (mut answers, mut leases, mut rejected) = (0, 0, 0);
    for (n, record) in records().iter().enumerate() {
        let n = n as u64;
        let want = native(&mut controller, &settings, n, record);
        assert_eq!(run(&mut workload, n, record), want, "record {n}");
        // One that starts again from a snapshot after every record.
        assert_eq!(run(&mut other, n, record), want, "record {n}");
        other = restarted(&mut other, SET);
        match want {
            Ok(out) => {
                answers += out.iter().filter(|(name, ..)| name == "answers").count();
                leases += out
                    .iter()
                    .filter(|(.., v)| v.contains("\"address\":"))
                    .count();
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(answers > 100 && leases > 100 && rejected > 10);
    assert_eq!(workload.snapshot().unwrap(), other.snapshot().unwrap());
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(seen, controller.inspect());
}

#[test]
fn settings_are_checked_and_new_ones_hold_after_a_restart() {
    for bad in [&[][..], &[("lease-seconds", "1")], &[("vlans", "7-9")]] {
        assert!(load_with(bad).is_err(), "{bad:?}");
    }
    let mut workload = load_with(SET).unwrap();
    run(&mut workload, 0, &asked(1, "create", "n1", network(1))).unwrap();
    let mut workload = restarted(&mut workload, &[("lease-seconds", "60")]);
    let out = run(&mut workload, 1, &asked(2, "create", "n2", network(2))).unwrap();
    let written: Value = serde_json::from_str(&out[1].2).unwrap();
    assert_eq!(
        (out[1].1.as_str(), &written["vlan"]),
        ("network/n2", &json!(4097))
    );
}

#[test]
fn another_stream_stops_it() {
    let mut workload = load_with(SET).unwrap();
    let input = Input {
        stream: "readings",
        incarnation: 0,
        offset: 0,
        timestamp_micros: T * 1000,
        key: None,
        payload: b"{}",
        publisher: None,
        response: None,
    };
    let stopped = workload.step(input).unwrap_err().to_string();
    assert!(stopped.contains("ipam doesn't read readings"), "{stopped}");
}

/// 5,000 VMs with two cards each on 1,000 networks. A step that runs out of
/// fuel would stop the controller for everybody.
#[test]
fn a_large_cluster_stays_far_below_the_limits() {
    let mut workload = load_with(SET).unwrap();
    let mut offset = 0;
    let mut most = (0, String::new());
    let mut step = |workload: &mut Workload, record: Record| {
        offset += 1;
        let out = run(workload, offset, &record).unwrap();
        if workload.step_fuel() > most.0 {
            most = (
                workload.step_fuel(),
                format!("record {offset}, {}", record.key),
            );
        }
        out
    };
    let small = |n: u64| {
        let at = format!("10.{}.{}", 2 + n / 250, n % 250);
        json!({"kind": "private", "subnet": format!("{at}.0/24"),
            "pool": [format!("{at}.10"), format!("{at}.250")]})
    };
    for n in 1..1_000 {
        let name = format!("n{n}");
        step(&mut workload, asked(n, "create", &name, small(n)));
    }
    // Half of all cards are on one network, and wait for it.
    for vm in 0..5_000u64 {
        let other = format!("n{}", 1 + vm % 999);
        let cards = json!([card(0, vm * 2, "large"), card(1, vm * 2 + 1, &other)]);
        let name = format!("vm{vm:04}");
        step(&mut workload, placed(1_000 + vm, &name, Some(cards)));
    }
    let out = step(&mut workload, asked(9_000, "create", "large", network(1)));
    assert_eq!(out.len(), 102);
    for n in 0..49 {
        let out = step(&mut workload, placed(9_001 + n, "other", None));
        assert_eq!(out.len(), 100);
    }
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(
        (&seen["leases"], &seen["waiting"]),
        (&json!(10_000), &json!(0))
    );
    let mut body = network(1);
    body.as_object_mut().unwrap().remove("kind");
    step(&mut workload, asked(9_100, "change", "large", body));
    // All of them go, and come back once the quarantine is over.
    for vm in 0..5_000u64 {
        let name = format!("vm{vm:04}");
        step(&mut workload, placed(10_000 + vm, &name, None));
    }
    step(&mut workload, placed(2_000_000, "other", None));
    let limit = Limits::default().fuel_per_call;
    assert!(most.0 < limit / 3, "{most:?} of {limit}");
}

/// A network with no address left and many cards that wait for one: whatever
/// has them tried again, a step stays far below the limit.
#[test]
fn a_full_network_stays_far_below_the_limits() {
    let mut workload = load_with(SET).unwrap();
    let mut offset = 0;
    let mut most = (0, String::new());
    let mut step = |workload: &mut Workload, record: Record| {
        offset += 1;
        let out = run(workload, offset, &record).unwrap();
        if workload.step_fuel() > most.0 {
            most = (
                workload.step_fuel(),
                format!("record {offset}, {}", record.key),
            );
        }
        out
    };
    let full = |dns: &str| json!({"subnet": "10.9.0.0/16", "dns": [dns], "pool": ["10.9.0.10", "10.9.15.250"]});
    let mut body = full("10.9.0.1");
    body["kind"] = json!("private");
    step(&mut workload, asked(1, "create", "full", body));
    let leases = 15 * 256 + 240;
    for vm in 0..leases + 1_000 {
        let cards = json!([card(0, vm, "full")]);
        step(
            &mut workload,
            placed(vm, &format!("vm{vm:04}"), Some(cards)),
        );
    }
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(
        (&seen["leases"], &seen["waiting"]),
        (&json!(leases), &json!(1_000))
    );
    step(
        &mut workload,
        asked(10_000, "change", "full", full("10.9.0.2")),
    );
    step(&mut workload, placed(10_001, "vm0000", None));
    let out = step(&mut workload, placed(2_000_000, "other", None));
    assert_eq!(out.len(), 1, "{out:?}");
    let limit = Limits::default().fuel_per_call;
    assert!(most.0 < limit / 3, "{most:?} of {limit}");
}

/// As many networks as a cluster can have. Whoever may make networks would
/// otherwise make them until a request can't be answered within the limit.
#[test]
fn no_more_networks_than_stay_within_the_limits() {
    let mut workload = load_with(SET).unwrap();
    let small = |n: u64| {
        let (at, first) = (format!("10.{}.{}", n / 1024, n / 4 % 256), n % 4 * 64);
        let host = |h: u64| format!("{at}.{}", first + h);
        json!({"kind": "private", "subnet": format!("{at}.{first}/26"), "pool": [host(10), host(50)]})
    };
    let most = MAX_NETWORKS as u64;
    for n in 0..most {
        let out = run(
            &mut workload,
            n,
            &asked(n, "create", &format!("n{n}"), small(n)),
        )
        .unwrap();
        assert_eq!(out.len(), 2, "{out:?}");
    }
    let limit = Limits::default().fuel_per_call;
    let fuel = workload.step_fuel();
    assert!(fuel < limit / 3, "{fuel} of {limit}");
    let out = run(
        &mut workload,
        most,
        &asked(most, "create", "more", small(most)),
    )
    .unwrap();
    assert!(
        out.len() == 1 && out[0].2.contains("too_many_networks"),
        "{out:?}"
    );
    // One that is there can still be changed, and one that goes makes room.
    let mut body = small(most);
    body.as_object_mut().unwrap().remove("kind");
    for (n, record) in [
        asked(most + 1, "change", "n0", body),
        asked(most + 2, "delete", "n0", json!({})),
        asked(most + 3, "create", "more", small(most)),
    ]
    .iter()
    .enumerate()
    {
        let out = run(&mut workload, most + 1 + n as u64, record).unwrap();
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(workload.step_fuel() < limit / 3);
    }
}
