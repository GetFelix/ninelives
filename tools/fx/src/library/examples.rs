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
