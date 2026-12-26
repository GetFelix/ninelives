//! `images`' module writes what its controller gives, does so again from any
//! snapshot, and stays within felixd's limits with as many images as there can
//! be.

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

use nl_vm_images::library::controller::{
    Controller, DECISIONS, MAX_IMAGES, NotTaken, Read, Settings, To, UPLOAD_MS,
};
use nl_vm_images::parts::PART;
use runtime::{Limits, Module, Record, T, Taken, chance, run, step};
use serde_json::{Value, json};

const SET: &[(&str, &str)] = &[("quota-gib", "2")];

fn module() -> &'static Module {
    static BUILT: OnceLock<Module> = OnceLock::new();
    BUILT.get_or_init(|| Module::build("nl-images-workload"))
}

fn asked(at: u64, by: &str, kind: &str, key: &str, body: Value) -> Record {
    let decision = json!({"format": 1, "request": at, "requester": by, "reads": 14,
        "outcome": "granted", "type": format!("ninelives:image/{kind}@1"), "key": key,
        "body": body});
    Record {
        stream: DECISIONS,
        at: T + at,
        key: format!("image/{key}"),
        payload: decision.to_string(),
        publisher: None,
    }
}

/// An image with the id `n`, of `gib` GiB with a gap in every eight blocks.
fn image(n: u64, gib: u64) -> Value {
    // Three bytes of 0xfe, 24 blocks, are four characters.
    assert!(gib.is_multiple_of(3));
    let bits = "/v7+".repeat(usize::try_from(gib * 128 / 3).unwrap());
    let object = gib * 1024 / 8 * 7 * ((1 << 20) + 16);
    let sum = format!("{n:064x}");
    let parts: Vec<&str> = (0..object.div_ceil(PART)).map(|_| sum.as_str()).collect();
    json!({"id": sum, "kind": "disk", "length": gib << 30, "present": bits,
        "key": "BwcH".repeat(20), "part": PART, "parts": parts, "upload": "up-1"})
}

fn native(controller: &mut Controller, settings: &Settings, offset: u64, r: &Record) -> Taken {
    let read = Read {
        stream: r.stream,
        offset,
        at_ms: r.at,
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

/// Twelve days of a few people's images, some never finished.
fn records() -> Vec<Record> {
    let mut roll = chance();
    let mut all = Vec::new();
    for n in 0..400 {
        let at = n * UPLOAD_MS / 33;
        let by = ["ann", "ben"][usize::try_from(roll(2)).unwrap()];
        let key = format!(
            "{}.image-{}",
            ["public", "team"][usize::try_from(roll(2)).unwrap()],
            roll(4)
        );
        all.push(match roll(8) {
            0 => asked(at, by, "delete", &key, json!({})),
            1 | 2 => asked(
                at,
                by,
                "finish",
                &key,
                json!({"id": format!("{:064x}", roll(4))}),
            ),
            3 => asked(at, by, "create", &key, json!({"id": "x"})),
            4 => Record {
                payload: "{".to_owned(),
                ..asked(at, by, "delete", &key, json!({}))
            },
            5 => asked(at, by, "create", "no-namespace", image(1, 3)),
            // 3 GiB is over the quota.
            _ if roll(6) == 0 => asked(at, by, "create", &key, image(9, 3)),
            _ => {
                let mut small = image(roll(4), 3);
                small["length"] = json!(8 << 20);
                small["present"] = json!("/g==");
                small["parts"] = json!([small["id"]]);
                asked(at, by, "create", &key, small)
            }
        });
    }
    all
}

#[test]
fn the_module_writes_what_the_controller_gives_and_goes_on_from_any_snapshot() {
    let settings = Settings::read(SET.iter().copied()).unwrap();
    let mut controller = Controller::default();
    let mut workload = module().load(SET).unwrap();
    let mut other = module().load(SET).unwrap();
    let mut said = std::collections::BTreeMap::<String, u32>::new();
    for (n, record) in records().iter().enumerate() {
        let n = n as u64;
        let want = native(&mut controller, &settings, n, record);
        assert_eq!(run(&mut workload, n, record), want, "record {n}");
        // One that starts again from a snapshot after every record.
        assert_eq!(run(&mut other, n, record), want, "record {n}");
        other = module().restarted(&mut other, SET);
        for (to, _, value) in want.iter().flatten() {
            let value: Value = serde_json::from_str(value).unwrap_or_default();
            let field = if to == "answers" {
                "outcome"
            } else {
                "refused"
            };
            let word = value["word"].as_str().or(value[field].as_str());
            *said.entry(word.unwrap_or("-").to_owned()).or_default() += 1;
        }
    }
    for word in [
        "written",
        "uploaded",
        "deleted",
        "incomplete",
        "exists",
        "quota",
        "has_name",
    ] {
        assert!(said.get(word).is_some_and(|n| *n > 2), "{word}: {said:?}");
    }
    assert_eq!(workload.snapshot().unwrap(), other.snapshot().unwrap());
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(seen, controller.inspect());
}

#[test]
fn as_many_images_as_there_can_be_stay_far_below_the_limits() {
    let mut limits = Limits::default();
    limits.snapshot_fuel /= 3;
    let set = &[("quota-gib", "1000000000")][..];
    let mut workload = module().load_within(limits, set).unwrap();
    let mut most = 0;
    let max = MAX_IMAGES as u64;
    for n in 0..max {
        // The first is as large as a request can have it.
        let gib = if n == 0 { 96 } else { 3 };
        let record = asked(
            n,
            "ann",
            "create",
            &format!("public.image-{n}"),
            image(n, gib),
        );
        let out = run(&mut workload, n, &record).unwrap();
        assert!(out.len() == 3 && out[2].2.contains("written"), "{out:?}");
        most = most.max(workload.step_fuel());
    }
    let one = |n| asked(n, "ann", "create", "team.one-more", image(n, 3));
    let out = run(&mut workload, max, &one(max)).unwrap();
    assert!(out[0].2.contains("too_many_images"), "{out:?}");
    let mut workload = module().restarted_within(limits, &mut workload, set);
    // Nobody finished one: all of them end, a hundred with each decision.
    let mut ended = 0;
    for n in 1..=41 {
        let out = run(&mut workload, max + n, &one(max + n + UPLOAD_MS)).unwrap();
        most = most.max(workload.step_fuel());
        ended += out.len() - 1;
    }
    assert_eq!(ended, MAX_IMAGES);
    let limit = Limits::default().fuel_per_call;
    assert!(most < limit / 3, "{most} of {limit}");
}

#[test]
fn another_stream_stops_it_and_settings_are_checked() {
    assert!(module().load(&[("quota-gib", "x")]).is_err());
    let mut workload = module().load(&[]).unwrap();
    let record = Record {
        stream: "readings",
        ..asked(0, "ann", "delete", "public.x", json!({}))
    };
    let stopped = step(&mut workload, 0, &record).unwrap_err();
    assert!(
        stopped.contains("images doesn't read readings"),
        "{stopped}"
    );
}
