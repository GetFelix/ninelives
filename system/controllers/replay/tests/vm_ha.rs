//! `vm-ha`'s module writes what its step gives and does so again from any
//! snapshot, over machines that go away and come back, VMs placed, changed
//! and deleted, volumes of two copies and of one, and ports that move.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../runtime.rs"]
mod runtime;

use std::sync::OnceLock;

use nl_vm_ha::workload::{
    COPIES, NETWORK, NotTaken, OBSERVED, PLACEMENT, Read, Settings, Workload, principal,
};
use runtime::{Limits, Module, Record, T, Taken, Workload as Wasm, chance, run, step};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";
const SET: &[(&str, &str)] = &[("issuer", ISSUER)];
const MACHINES: [&str; 4] = ["a", "b", "c", "d"];

fn module() -> &'static Module {
    static BUILT: OnceLock<Module> = OnceLock::new();
    BUILT.get_or_init(|| Module::build("nl-vm-ha-workload"))
}

fn machine(name: &str) -> Record {
    let resource = format!("vm-qemu.host.{name}");
    Record {
        stream: OBSERVED,
        at: T,
        key: resource.clone(),
        payload: json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": {"incarnation": INC, "vcpus": 8, "memory_mib": 8192},
            "acted_on": 1, "epoch": 1, "host": name}}})
        .to_string(),
        publisher: principal(ISSUER, name, INC),
    }
}

fn out(stream: &'static str, key: String, value: Option<Value>) -> Record {
    Record {
        stream,
        at: T,
        key,
        payload: value.map(|v| v.to_string()).unwrap_or_default(),
        publisher: None,
    }
}

fn native(w: &mut Workload, settings: &Settings, offset: u64, r: &Record) -> Taken {
    let read = Read {
        stream: r.stream,
        offset,
        key: r.key.as_bytes(),
        payload: r.payload.as_bytes(),
        publisher: r.publisher.as_deref(),
        at_ms: r.at,
    };
    match w.step(settings, read) {
        Ok(out) => Ok(out
            .into_iter()
            .map(|w| {
                let value = String::from_utf8(w.value.unwrap_or_default()).unwrap();
                ("out".to_owned(), w.key, value)
            })
            .collect()),
        Err(NotTaken::Unreadable(why)) => Err(why.to_owned()),
        Err(NotTaken::Input(stream)) => panic!("{stream}"),
    }
}

#[test]
fn the_module_writes_what_the_step_gives_and_goes_on_from_any_snapshot() {
    let settings = Settings::read(SET.iter().copied()).unwrap();
    let mut native_w = Workload::default();
    let mut workload = module().load(SET).unwrap();
    let mut other = module().load(SET).unwrap();
    let mut roll = chance();
    let (mut moves, mut starts, mut lost, mut rejected) = (0, 0, 0, 0);
    let mut start = 0u64;
    for n in 0..1500u64 {
        // One machine at a time is away for a while.
        let away = MACHINES[usize::try_from((n / 300) % 4).unwrap()];
        let pick = |roll: &mut dyn FnMut(u64) -> u64| {
            let m = MACHINES[usize::try_from(roll(4)).unwrap()];
            if m == away && n % 300 > 100 { "a" } else { m }
        };
        let vm = format!("vm{}", roll(5));
        let mut record = match roll(10) {
            0..=4 => machine(pick(&mut roll)),
            5 | 6 => {
                start += 1;
                let disks: Vec<String> =
                    (0..1 + roll(2)).map(|_| format!("v{}", roll(6))).collect();
                let grace = [None, Some(30), Some(120)][usize::try_from(roll(3)).unwrap()];
                let (on, vcpus) = (pick(&mut roll), 1 + roll(4));
                let value = (roll(8) > 0).then(|| {
                    json!({"format": 1, "machine": on, "start": start,
                        "vcpus": vcpus, "memory_mib": 1024, "disks": disks,
                        "grace_s": grace})
                });
                out(PLACEMENT, format!("ha/{vm}"), value)
            }
            7 | 8 => {
                // Most volumes have two copies; a few have one, and say nothing here.
                let id = roll(6);
                if id == 5 {
                    machine(pick(&mut roll))
                } else {
                    let hosts = [pick(&mut roll), pick(&mut roll)];
                    out(
                        COPIES,
                        format!("volume/v{id}"),
                        Some(json!({"format": 1, "hosts": hosts, "record": {}})),
                    )
                }
            }
            _ => out(
                NETWORK,
                format!("port/{vm}"),
                Some(json!({"format": 1, "machine": pick(&mut roll)})),
            ),
        };
        record.at = T + n * 20_000;
        match roll(40) {
            0 if n > 10 => record.publisher = principal(ISSUER, "x", INC),
            1 if n > 10 => record.payload.truncate(9),
            _ => {}
        }
        let want = native(&mut native_w, &settings, n, &record);
        assert_eq!(run(&mut workload, n, &record), want, "record {n}");
        assert_eq!(run(&mut other, n, &record), want, "record {n}");
        other = module().restarted(&mut other, SET);
        match want {
            Ok(out) => {
                for (_, key, value) in &out {
                    if key.starts_with("port/") {
                        moves += 1;
                    }
                    if key.starts_with("moved/vm") {
                        starts += 1;
                    }
                    if value.contains("\"lost\"") {
                        lost += 1;
                    }
                }
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(
        moves > 5 && starts > 2 && lost > 2 && rejected > 20,
        "{moves} {starts} {lost} {rejected}"
    );
    assert_eq!(workload.snapshot().unwrap(), other.snapshot().unwrap());
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(seen, native_w.inspect());
}

#[test]
fn it_starts_only_with_an_issuer_and_stops_at_a_stream_it_doesnt_know() {
    assert!(module().load(&[]).is_err());
    let mut workload = module().load(SET).unwrap();
    let record = Record {
        stream: "readings",
        ..machine("a")
    };
    let stopped = step(&mut workload, 0, &record).unwrap_err();
    assert!(stopped.contains("vm-ha doesn't read readings"), "{stopped}");
}

/// 4,096 VMs on 64 machines, then one machine gone: its VMs move to their
/// disks' other copies while there is room and wait, looked at again each
/// step, where there isn't. No step, nor a snapshot, takes a quarter of the
/// fuel felixd gives one.
#[test]
fn a_large_cluster_with_a_machine_gone_stays_far_below_the_limits() {
    let mut limits = Limits::default();
    limits.snapshot_fuel /= 4;
    let mut workload = module().load_within(limits, SET).unwrap();
    let mut offset = 0;
    let mut most = (0, String::new());
    let mut step = |workload: &mut Wasm, record: &Record| {
        offset += 1;
        let out = run(workload, offset, record).unwrap();
        if workload.step_fuel() > most.0 {
            most = (
                workload.step_fuel(),
                format!("record {offset}, {}", record.key),
            );
        }
        out
    };
    let names: Vec<String> = (0..64).map(|n| format!("m{n:02}")).collect();
    // Room for its own 64 VMs and 32 more.
    let report = |name: &str, at: u64| {
        let resource = format!("vm-qemu.host.{name}");
        Record {
            at,
            key: resource.clone(),
            payload: json!({"format": 1, "value": {"resource": resource, "observed": {
                "status": {"incarnation": INC, "vcpus": 1024, "memory_mib": 96 * 1024},
                "acted_on": 1, "epoch": 1, "host": name}}})
            .to_string(),
            ..machine(name)
        }
    };
    let mut at = T;
    for name in &names {
        step(&mut workload, &report(name, at));
    }
    for n in 0..4096usize {
        let (on, other) = (&names[n % 64], &names[(n % 64 + 1) % 64]);
        let disk = format!("d{n:04}");
        let volume = json!({"format": 1, "hosts": [on, other], "record": {}});
        step(
            &mut workload,
            &out(COPIES, format!("volume/{disk}"), Some(volume)),
        );
        let placed = json!({"format": 1, "machine": on, "start": 1, "vcpus": 1,
            "memory_mib": 1024, "disks": [disk]});
        step(
            &mut workload,
            &out(PLACEMENT, format!("ha/vm{n:04}"), Some(placed)),
        );
    }
    // m00 says nothing more; the rest report every two minutes.
    let mut moving = 0;
    for round in 0..10 {
        at += 120_000;
        for name in &names[1..] {
            for (_, key, value) in step(&mut workload, &report(name, at)) {
                if key.starts_with("port/") && !value.is_empty() {
                    moving += 1;
                }
            }
        }
        if round == 5 {
            workload = module().restarted_within(limits, &mut workload, SET);
        }
    }
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(
        (moving, &seen["moving"], &seen["waiting"]),
        (32, &json!(32), &json!(32))
    );
    let limit = Limits::default().fuel_per_call;
    assert!(most.0 < limit / 4, "{most:?} of {limit}");
}
