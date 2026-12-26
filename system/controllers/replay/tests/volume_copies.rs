//! `volume-copies`' module writes what its controller gives and does so
//! again from any snapshot, over machines that come and go, volumes made
//! and deleted, starts from placement and vm-ha, and every request a
//! machine's service makes.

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

use nl_volume_copies::PLUGIN;
use nl_volume_copies::workload::{
    DECISIONS, HA, NotTaken, OBSERVED, PLACEMENT, Read, Settings, To, USE_COPY, Workload, principal,
};
use runtime::{Module, Record, T, Taken, chance, run, step};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";
const SET: &[(&str, &str)] = &[("issuer", ISSUER)];
const MACHINES: [&str; 4] = ["a", "b", "c", "d"];
const GIB: u64 = 1 << 30;

fn module() -> &'static Module {
    static BUILT: OnceLock<Module> = OnceLock::new();
    BUILT.get_or_init(|| Module::build("nl-volume-copies-workload"))
}

fn said(machine: &str, resource: &str, status: &Value) -> Record {
    Record {
        stream: OBSERVED,
        at: T,
        key: resource.to_owned(),
        payload: json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": status, "acted_on": 1, "epoch": 1, "host": machine}}})
        .to_string(),
        publisher: principal(ISSUER, machine, INC),
    }
}

fn machine(name: &str) -> Record {
    let status = json!({"incarnation": INC, "room_bytes": 64 * GIB,
        "labels": [format!("rack={name}")], "plugins": [PLUGIN]});
    said(name, &format!("storage-replicated.host.{name}"), &status)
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
    let (mut accepted, mut refused, mut rebuilt, mut rejected) = (0, 0, 0, 0);
    let mut start = 0u64;
    // d is away for a stretch in the middle, so its copies are made again.
    for n in 0..1500u64 {
        let away = (400..900).contains(&n);
        let pick = |roll: &mut dyn FnMut(u64) -> u64| {
            let m = MACHINES[usize::try_from(roll(4)).unwrap()];
            if m == "d" && away { "a" } else { m }
        };
        let volume = format!("v{}", roll(6));
        let mut record = match roll(12) {
            0..=3 => machine(pick(&mut roll)),
            4 => {
                let make =
                    (roll(6) > 0).then(|| json!({"format": 1, "length": GIB * (1 + roll(4))}));
                out(PLACEMENT, format!("copies/{volume}"), make)
            }
            5 => {
                start += 1;
                let stream = if roll(2) == 0 { PLACEMENT } else { HA };
                let value = json!({"format": 1, "number": start - roll(2),
                    "machine": pick(&mut roll)});
                out(stream, format!("start/{volume}"), Some(value))
            }
            6 => {
                let body = json!({"machine": pick(&mut roll), "confirmed_off": roll(2) == 0});
                let d = json!({"format": 1, "request": n, "outcome": "granted",
                    "type": USE_COPY, "key": volume, "body": body});
                out(DECISIONS, volume.clone(), Some(d))
            }
            _ => {
                let m = pick(&mut roll);
                let copy = format!("copy-{m}-{}", roll(2));
                let (epoch, generation) = (roll(4), roll(8));
                let ask = match roll(5) {
                    0 => json!({"ask": "made", "copy": copy}),
                    1 => json!({"ask": "open", "start": start, "copy": copy}),
                    2 => json!({"ask": "drop", "copy": copy, "epoch": epoch,
                        "generation": generation}),
                    3 => json!({"ask": "add", "copy": copy, "epoch": epoch,
                        "generation": generation}),
                    _ => json!({"ask": "close", "epoch": epoch, "generation": generation}),
                };
                said(m, &format!("storage-replicated.ask.{volume}"), &ask)
            }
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
                for (name, key, value) in &out {
                    if name == "answers" {
                        if value.contains("\"accepted\"") {
                            accepted += 1;
                        } else {
                            refused += 1;
                        }
                    }
                    if key.starts_with("rebuild/") {
                        rebuilt += 1;
                    }
                }
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(
        accepted > 20 && refused > 100 && rebuilt > 0 && rejected > 20,
        "{accepted} {refused} {rebuilt} {rejected}"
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
        stopped.contains("volume-copies doesn't read readings"),
        "{stopped}"
    );
}
