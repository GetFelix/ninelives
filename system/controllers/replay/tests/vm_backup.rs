//! `vm-backup`'s module writes what its controller gives and does so again
//! from any snapshot, over a long run of schedules, backups now, machines
//! that move VMs and drivers that start, end, fail and go away.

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

use std::collections::BTreeMap;
use std::sync::OnceLock;

use nl_vm_backup::body::{NOW, SCHEDULE};
use nl_vm_backup::workload::{
    DECISIONS, NotTaken, OBSERVED, PLACEMENT, Read, Settings, To, Workload, principal,
};
use runtime::{Module, Record, T, Taken, chance, run, step};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";
const SET: &[(&str, &str)] = &[("issuer", ISSUER)];
const HOSTS: [&str; 3] = ["a", "b", "c"];

fn module() -> &'static Module {
    static BUILT: OnceLock<Module> = OnceLock::new();
    BUILT.get_or_init(|| Module::build("nl-vm-backup-workload"))
}

fn asked(at: u64, kind: &str, vm: &str, body: Value) -> Record {
    let decision = json!({"format": 1, "request": at, "id": vm, "requester": "p:ann",
        "reads": 14, "outcome": "granted", "type": kind, "key": vm, "body": body});
    Record {
        stream: DECISIONS,
        at: T,
        key: vm.to_owned(),
        payload: decision.to_string(),
        publisher: None,
    }
}

fn placed(vm: &str, host: Option<&str>) -> Record {
    Record {
        stream: PLACEMENT,
        at: T,
        key: format!("vm/{vm}"),
        payload: host
            .map(|h| json!({"format": 1, "host": h, "owner": "p:ann", "made": 1}).to_string())
            .unwrap_or_default(),
        publisher: None,
    }
}

fn said(host: &str, resource: &str, epoch: u64, status: &Value) -> Record {
    Record {
        stream: OBSERVED,
        at: T,
        key: resource.to_owned(),
        payload: json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": status, "acted_on": 1, "epoch": epoch, "host": host}}})
        .to_string(),
        publisher: principal(ISSUER, host, INC),
    }
}

fn machine(host: &str) -> Record {
    said(
        host,
        &format!("vm-backup.host.{host}"),
        1,
        &json!({"incarnation": INC}),
    )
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
                let name = match w.to {
                    To::Desired => "desired",
                    To::Out => "out",
                    To::Answers => "answers",
                };
                let value = String::from_utf8(w.value.unwrap_or_default()).unwrap();
                (name.to_owned(), w.key, value)
            })
            .collect()),
        Err(NotTaken::Unreadable(why)) => Err(why.to_owned()),
        Err(NotTaken::Input(stream)) => panic!("{stream}"),
    }
}

#[test]
fn the_module_writes_what_the_controller_gives_and_goes_on_from_any_snapshot() {
    let settings = Settings::read(SET.iter().copied()).unwrap();
    let mut native_w = Workload::default();
    let mut workload = module().load(SET).unwrap();
    let mut other = module().load(SET).unwrap();
    let mut roll = chance();
    // The steps each machine was asked for, and where each has got to.
    let mut steps: BTreeMap<String, (String, u8)> = BTreeMap::new();
    let (mut recorded, mut pruned, mut collected, mut rejected) = (0, 0, 0, 0);
    let mut first: Vec<Record> = HOSTS.iter().map(|h| machine(h)).collect();
    for n in 0..1500u64 {
        let mut record = if let Some(r) = first.pop() {
            r
        } else {
            match roll(10) {
                0 => {
                    let vm = format!("vm{}", roll(5));
                    if roll(4) == 0 {
                        asked(n, SCHEDULE, &vm, json!({"off": true}))
                    } else {
                        let body = json!({"every_s": 3600 * (1 + roll(24)),
                            "keep": {"last": 1 + roll(3), "daily": roll(3)}});
                        asked(n, SCHEDULE, &vm, body)
                    }
                }
                1 => asked(n, NOW, &format!("vm{}", roll(5)), json!({})),
                2 => {
                    let host = (roll(8) > 0).then(|| HOSTS[usize::try_from(roll(3)).unwrap()]);
                    placed(&format!("vm{}", roll(5)), host)
                }
                3 => machine(HOSTS[usize::try_from(roll(3)).unwrap()]),
                _ if !steps.is_empty() => {
                    let i = usize::try_from(roll(steps.len() as u64)).unwrap();
                    let (step, (host, stage)) = steps.iter_mut().nth(i).unwrap();
                    let kind = step.chars().next().unwrap();
                    let state = match (*stage, roll(12)) {
                        (0, _) => "started",
                        (_, 0) => "failed",
                        (_, 1) => "unknown",
                        _ if kind == 'b' => "backed_up",
                        _ if kind == 'p' => "pruned",
                        _ => "collected",
                    };
                    *stage = 1;
                    let status = if state == "failed" {
                        json!({"state": state, "reason": "the bucket said no"})
                    } else {
                        json!({"state": state})
                    };
                    said(&host.clone(), &format!("vm-backup.step.{step}"), 1, &status)
                }
                _ => machine(HOSTS[usize::try_from(roll(3)).unwrap()]),
            }
        };
        record.at = T + n * 600_000;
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
                for (name, key, value) in &out {
                    if name == "out" && key.starts_with("backup/") {
                        if value.is_empty() {
                            pruned += 1;
                        } else {
                            recorded += 1;
                        }
                    }
                    let Some(step) = key.strip_prefix("vm-backup.step.") else {
                        continue;
                    };
                    if name != "desired" {
                        continue;
                    }
                    match serde_json::from_str::<Value>(value) {
                        Ok(v) => {
                            if v["what"]["kind"] == "collect" {
                                collected += 1;
                            }
                            let host = v["host"].as_str().unwrap().to_owned();
                            // The go writes the entry again; the step goes on.
                            steps.entry(step.to_owned()).or_insert((host, 0));
                        }
                        Err(_) => {
                            steps.remove(step);
                        }
                    }
                }
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(
        recorded > 50 && pruned > 20 && collected > 0 && rejected > 20,
        "{recorded} {pruned} {collected} {rejected}"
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
    assert!(
        stopped.contains("vm-backup doesn't read readings"),
        "{stopped}"
    );
}
