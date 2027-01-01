//! `fx at` against an in-memory log holding what felixd writes, with real
//! components built from felixd's example workloads (tests/fixtures).
//!
//! The ground truth for I10 is the state felixd-runtime reaches stepping
//! every input from the initial state on one instance: a deterministic
//! workload has one state after each input, so a replay from any snapshot,
//! or from the start, must reach it.

use felixd_core::merge::{self, Entry};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use felixd_core::alarm::Alarm;
use felixd_core::class::ErrorClass;
use felixd_core::guest_names::GuestNames;
use felixd_core::guest_settings::GuestSettings;
use felixd_core::keyed::Secret;
use felixd_core::node;
use felixd_core::output::{self, Addressed, EffectId, OutputHeader};
use felixd_core::response::{self, Outcome, Response};
use felixd_core::snapshot::{ChunkRef, SnapshotHeader};
use felixd_core::spec::{Effects, Limits, Upgrade, WorkloadState};
use felixd_core::trim::Trim;

use felixd_runtime::Workload;

use super::*;
use crate::render;
use ninelives_reader::testing::{MemLog, claim, run};

pub(crate) const COUNTER: &[u8] = include_bytes!("../../tests/fixtures/components/counter.wasm");
pub(crate) const COUNTER_CHANGED: &[u8] =
    include_bytes!("../../tests/fixtures/components/counter-changed.wasm");
pub(crate) const WINDOW: &[u8] = include_bytes!("../../tests/fixtures/components/window.wasm");
/// On workload contract 0.5: its limits are settings.
pub(crate) const THRESHOLD: &[u8] =
    include_bytes!("../../tests/fixtures/components/threshold.wasm");
/// On workload contract 0.6: it tells its two streams apart by name.
pub(crate) const JOIN: &[u8] = include_bytes!("../../tests/fixtures/components/join.wasm");
pub(crate) const FAULTY: &[u8] = include_bytes!("../../tests/fixtures/components/faulty.wasm");
/// Its state is everything each step was given (tests/fixtures/witness).
const WITNESS: &[u8] = include_bytes!("../../tests/fixtures/components/witness.wasm");

pub(crate) const ID: &str = "w";
pub(crate) const BASE: u64 = 1_700_000_000_000_000;

pub(crate) fn spec(module: &[u8], inputs: &[&str]) -> WorkloadSpec {
    WorkloadSpec {
        module: module::hash(module),
        inputs: inputs.iter().map(|s| (*s).to_owned()).collect(),
        output: names::output_stream(ID),
        snapshot_every: 1000,
        snapshot_every_ms: None,
        snapshot_every_fuel: None,
        keep_snapshots: None,
        archive_every: None,
        keep_archive: None,
        restart_intensity: None,
        upgrades: Vec::new(),
        settings: GuestSettings::default(),
        names: GuestNames::default(),
        state: WorkloadState::Running,
        group: None,
        limits: Limits::default(),
        effects: Effects::default(),
        skips: BTreeSet::new(),
        reads: 0,
        abi: None,
        on: BTreeMap::new(),
        labels: BTreeMap::new(),
        render: false,
        owner: None,
        failure: None,
        record: None,
        view: None,
        change: None,
        reads_output: BTreeMap::new(),
        answers: None,
        start_from: None,
    }
}

pub(crate) fn upgrade(at: u64, module: &[u8]) -> Upgrade {
    Upgrade {
        at,
        module: module::hash(module),
        abi: None,
        provisional: false,
        from_start: false,
        settings: None,
        names: None,
    }
}

/// Settings as `felixd run --set` gives them.
pub(crate) fn set(each: &[(&str, &str)]) -> GuestSettings {
    let each = each.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned()));
    each.collect::<BTreeMap<_, _>>().try_into().unwrap()
}

/// What a workload with only settings is given.
pub(crate) fn told(settings: GuestSettings) -> Told {
    let names = GuestNames::default();
    Told { settings, names }
}

/// `threshold` over `in`, told of what is above 80 from the first input on, and
/// above 90 from input `at` on: the module stays, its settings change.
pub(crate) fn raised_at(at: u64) -> WorkloadSpec {
    let mut spec = spec(THRESHOLD, &["in"]);
    spec.settings = set(&[("above", "80")]);
    let mut raised = upgrade(at, THRESHOLD);
    raised.settings = Some(set(&[("above", "90")]));
    spec.upgrades = vec![raised];
    spec
}

/// What `threshold` reads.
pub(crate) fn readings(values: &[u64]) -> Vec<Vec<u8>> {
    let reading = |v: &u64| format!(r#"{{"value":{v}}}"#).into_bytes();
    values.iter().map(reading).collect()
}

/// A log with `spec` cached for workload `ID` and `modules` in the cache.
pub(crate) fn log_with(spec: &WorkloadSpec, modules: &[&[u8]]) -> MemLog {
    let mut log = MemLog::default();
    log.cache.insert(ID.to_owned(), spec.encode());
    // felixd creates these with the workload.
    for stream in [names::output_stream(ID), names::snapshot_stream(ID)] {
        log.streams.insert(stream, Vec::new());
    }
    for bytes in modules {
        put_module(&mut log, bytes);
    }
    log
}

pub(crate) fn put_module(log: &mut MemLog, bytes: &[u8]) {
    let key = module::hash(bytes);
    let parts = module::split(bytes);
    for (chunk_key, chunk) in &parts.chunks {
        log.caches.insert(
            (names::MODULES.to_owned(), chunk_key.clone()),
            chunk.to_vec(),
        );
    }
    log.caches
        .insert((names::MODULES.to_owned(), key), parts.head.into_owned());
}

/// A window input: append time `ms` and `value`.
pub(crate) fn window_input(ms: u64, value: i64) -> Vec<u8> {
    let mut out = ms.to_le_bytes().to_vec();
    out.extend(value.to_le_bytes());
    out
}

/// Window inputs that open and close several windows.
pub(crate) fn window_inputs(n: u64) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| window_input(1_000 + i * 3_700, i as i64 * 7 - 20))
        .collect()
}

pub(crate) fn put_inputs(log: &mut MemLog, stream: &str, inputs: &[Vec<u8>]) {
    for (offset, payload) in inputs.iter().enumerate() {
        log.put(stream, offset as u64, payload.clone());
    }
}

pub(crate) fn input_of<'a>(
    stream: &'a str,
    offset: u64,
    payload: &'a [u8],
    publisher: &'a str,
) -> Input<'a> {
    Input {
        stream,
        incarnation: 0,
        offset,
        timestamp_micros: BASE + offset,
        key: None,
        payload,
        publisher: Some(publisher),
        response: None,
        asker: None,
        step_offset: offset,
    }
}

/// The instance after stepping `inputs[..end]` of `stream` from the initial
/// state: the ground truth.
pub(crate) fn stepped(module: &[u8], stream: &str, inputs: &[Vec<u8>], end: usize) -> Workload {
    let runtime = Runtime::new().unwrap();
    let mut workload = runtime.load(module, Limits::default()).unwrap();
    let publisher = format!("{stream}-writer");
    for (offset, payload) in inputs.iter().take(end).enumerate() {
        workload
            .step(input_of(stream, offset as u64, payload, &publisher))
            .unwrap();
    }
    workload
}

fn truth(module: &[u8], stream: &str, inputs: &[Vec<u8>], end: usize) -> String {
    stepped(module, stream, inputs, end).inspect().unwrap()
}

/// Appends a whole snapshot of `workload` taken after input `input`.
pub(crate) fn put_whole(log: &mut MemLog, offset: u64, input: u64, workload: &mut Workload) {
    let chunks = workload.snapshot().unwrap();
    assert_eq!(chunks.len(), 1);
    let header = SnapshotHeader {
        input_offset: input,
        output_tail: 0,
        outstanding: 0,
        alarm: None,
    };
    log.put(
        &names::snapshot_stream(ID),
        offset,
        snapshot::encode(header, 1, &chunks[0]),
    );
}

/// Appends a chunked snapshot of `workload` taken after input `input`: its
/// chunk records from `offset`, then the manifest. Returns the next offset.
pub(crate) fn put_chunked(
    log: &mut MemLog,
    offset: u64,
    input: u64,
    workload: &mut Workload,
) -> u64 {
    put_chunked_on(
        log,
        names::snapshot_stream(ID),
        (offset, None),
        input,
        workload,
    )
}

/// As [`put_chunked`], taken with `alarm` set.
pub(crate) fn put_alarmed(
    log: &mut MemLog,
    offset: u64,
    input: u64,
    workload: &mut Workload,
    alarm: Alarm,
) -> u64 {
    let stream = names::snapshot_stream(ID);
    put_chunked_on(log, stream, (offset, Some(alarm)), input, workload)
}

/// As felixd archives a snapshot: whole again on the archive, and stamped.
pub(crate) fn put_archived(log: &mut MemLog, input: u64, workload: &mut Workload) {
    let stream = names::archive_stream(ID);
    let next = put_chunked_on(log, stream.clone(), (0, None), input, workload);
    let stamp = snapshot::encode_stamp(1, input, BASE + input);
    log.put(&stream, next, stamp);
}

fn put_chunked_on(
    log: &mut MemLog,
    stream: String,
    (offset, alarm): (u64, Option<Alarm>),
    input: u64,
    workload: &mut Workload,
) -> u64 {
    let mut refs = Vec::new();
    let mut next = offset;
    for chunk in workload.snapshot().unwrap() {
        let sha = snapshot::sha256(&chunk);
        log.put(&stream, next, snapshot::encode_chunk(1, &sha, &chunk));
        refs.push(ChunkRef {
            sha256: sha,
            offset: next,
        });
        next += 1;
    }
    let manifest = Manifest {
        taken: Taken {
            header: SnapshotHeader {
                input_offset: input,
                output_tail: 0,
                outstanding: 0,
                alarm,
            },
            epoch: 1,
        },
        chunks: refs,
        abi: None,
        addresses: Vec::new(),
    };
    log.put(&stream, next, snapshot::encode_manifest(&manifest));
    next + 1
}

fn options(target: Target) -> Options {
    Options {
        target,
        from_start: false,
        max_inputs: crate::config::MAX_INPUTS,
    }
}

fn at_offset(log: &MemLog, offset: u64) -> Result<Replayed> {
    run(at(log, ID, options(Target::Offset(offset))))
}

#[test]
fn i10_every_offset_matches_stepping_from_the_start() {
    let inputs = window_inputs(12);
    let spec = spec(WINDOW, &["in"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    for target in 0..12u64 {
        let replayed = at_offset(&log, target).unwrap();
        assert_eq!(
            replayed.state,
            truth(WINDOW, "in", &inputs, target as usize + 1),
            "input {target}"
        );
        assert_eq!(replayed.end, target + 1);
        assert_eq!(replayed.steps, target + 1);
        assert_eq!(replayed.start, Start::Initial(Initial::NoSnapshot));
        assert_eq!(replayed.feed, "in");
        assert_eq!(replayed.last_time, Some(BASE + target));
        assert_eq!(replayed.modules, vec![(0, spec.module.clone())]);
    }
}

#[test]
fn held_is_the_state_a_snapshot_of_the_stepped_workload_holds() {
    let inputs = window_inputs(12);
    let spec = spec(WINDOW, &["in"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    put_whole(&mut log, 0, 3, &mut stepped(WINDOW, "in", &inputs, 4));
    for target in [0_u64, 3, 7, 11] {
        let (replayed, held) = run(held(&log, ID, options(Target::Offset(target)))).unwrap();
        let truth = stepped(WINDOW, "in", &inputs, target as usize + 1)
            .snapshot()
            .unwrap()
            .concat();
        assert_eq!(held, truth, "input {target}");
        assert_eq!(replayed.end, target + 1);
    }
}

#[test]
fn i10_whole_and_chunked_snapshots_reach_the_same_state() {
    let inputs = window_inputs(15);
    let spec = spec(WINDOW, &["in"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    put_whole(&mut log, 0, 3, &mut stepped(WINDOW, "in", &inputs, 4));
    put_chunked(&mut log, 1, 8, &mut stepped(WINDOW, "in", &inputs, 9));
    for target in 0..15u64 {
        let replayed = at_offset(&log, target).unwrap();
        assert_eq!(
            replayed.state,
            truth(WINDOW, "in", &inputs, target as usize + 1),
            "input {target}"
        );
        let (start, steps) = match target {
            0..=2 => (None, target + 1),
            3..=7 => (Some(3), target - 3),
            _ => (Some(8), target - 8),
        };
        assert_eq!(
            replayed.start.snapshot().map(|h| h.input_offset),
            start,
            "input {target}"
        );
        assert_eq!(replayed.steps, steps, "input {target}");
    }
}

#[test]
fn a_snapshot_is_restored_and_from_start_ignores_it() {
    // A snapshot whose state no stepping of these inputs reaches shows it
    // was restored.
    let inputs = vec![Vec::new(); 10];
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &inputs);
    let mut ahead = stepped(COUNTER, "in", &vec![Vec::new(); 100], 100);
    put_whole(&mut log, 0, 4, &mut ahead);

    assert_eq!(at_offset(&log, 6).unwrap().state, r#"{"count":102}"#);
    let mut asked = options(Target::Offset(6));
    asked.from_start = true;
    let replayed = run(at(&log, ID, asked)).unwrap();
    assert_eq!(replayed.state, r#"{"count":7}"#);
    assert_eq!(replayed.start, Start::Initial(Initial::Requested));
}

#[test]
fn an_upgrade_takes_over_at_its_input() {
    // counter-changed counts by two once the count reaches ten.
    let inputs = vec![Vec::new(); 15];
    let mut spec = spec(COUNTER, &["in"]);
    spec.upgrades = vec![upgrade(12, COUNTER_CHANGED)];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    put_inputs(&mut log, "in", &inputs);

    let before = at_offset(&log, 11).unwrap();
    assert_eq!(before.state, r#"{"count":12}"#);
    assert_eq!(before.modules.len(), 1);

    let after = at_offset(&log, 14).unwrap();
    assert_eq!(after.state, r#"{"count":18}"#);
    assert_eq!(
        after.modules,
        vec![
            (0, spec.module.clone()),
            (12, module::hash(COUNTER_CHANGED))
        ]
    );

    // From a snapshot of input 11 the old module is replaced before it runs
    // a step, so only the new one ran.
    put_whole(&mut log, 0, 11, &mut stepped(COUNTER, "in", &inputs, 12));
    let from_snapshot = at_offset(&log, 14).unwrap();
    assert_eq!(from_snapshot.state, r#"{"count":18}"#);
    assert_eq!(
        from_snapshot.modules,
        vec![(12, module::hash(COUNTER_CHANGED))]
    );
}

#[test]
fn merged_inputs_run_in_merge_log_order() {
    let a = window_inputs(4);
    let b: Vec<Vec<u8>> = (0..3)
        .map(|i| window_input(50_000 + i * 1_000, 100 + i as i64))
        .collect();
    let spec = spec(WINDOW, &["a", "b"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "a", &a);
    put_inputs(&mut log, "b", &b);
    let order: [(u16, u64); 7] = [(0, 0), (1, 0), (0, 1), (0, 2), (1, 1), (0, 3), (1, 2)];
    let merge = names::merge_stream(ID);
    let mut next = vec![0u64; 2];
    log.put(&merge, 0, merge::encode_claim(1, &next, "node-1"));
    for (n, (input, offset)) in order.iter().enumerate() {
        let entry = Entry {
            input: *input,
            offset: *offset,
            timestamp_micros: BASE + 500 + n as u64,
        };
        log.put(
            &merge,
            n as u64 + 1,
            merge::encode_entry(1, entry, &mut next),
        );
    }

    let replayed = at_offset(&log, 7).unwrap();
    assert_eq!(replayed.feed, merge);
    assert_eq!(replayed.steps, 7);

    let runtime = Runtime::new().unwrap();
    let mut expected = runtime.load(WINDOW, Limits::default()).unwrap();
    for (n, (input, offset)) in order.iter().enumerate() {
        let (stream, records) = if *input == 0 { ("a", &a) } else { ("b", &b) };
        let publisher = format!("{stream}-writer");
        let mut step = input_of(stream, *offset, &records[*offset as usize], &publisher);
        step.timestamp_micros = BASE + 500 + n as u64;
        expected.step(step).unwrap();
    }
    assert_eq!(replayed.state, expected.inspect().unwrap());
}

/// The steps of [`named_log`]: which of `a` and `b` each is from, and its
/// offset there.
const NAMED: [(u16, u64); 6] = [(1, 0), (0, 0), (1, 1), (0, 1), (1, 2), (0, 2)];

/// `join` over `a`, its records, and `b`, what it adds to them, until step 3
/// swaps what its two names are bound to. The module and its settings stay.
pub(crate) fn named_spec() -> WorkloadSpec {
    let names = |input: &str, reference: &str| -> GuestNames {
        let json = serde_json::json!({"in": {"read": input}, "reference": {"read": reference}});
        serde_json::from_value(json).unwrap()
    };
    let mut spec = spec(JOIN, &["a", "b"]);
    spec.settings = set(&[("key", "/id")]);
    spec.names = names("a", "b");
    let mut swapped = upgrade(3, JOIN);
    swapped.names = Some(names("b", "a"));
    spec.upgrades = vec![swapped];
    spec.say_reads();
    spec
}

pub(crate) fn named_log() -> MemLog {
    let mut log = log_with(&named_spec(), &[JOIN]);
    for stream in ["a", "b"] {
        put_inputs(&mut log, stream, &named_records(stream));
    }
    let merge = names::merge_stream(ID);
    let mut next = vec![0u64; 2];
    for (n, (input, offset)) in NAMED.into_iter().enumerate() {
        let entry = Entry {
            input,
            offset,
            timestamp_micros: BASE + n as u64,
        };
        let entry = merge::encode_entry(1, entry, &mut next);
        log.put(&merge, n as u64, entry);
    }
    log
}

/// Three records about one thing, each saying where it is from.
fn named_records(stream: &str) -> Vec<Vec<u8>> {
    let record = |n| format!(r#"{{"id":1,"of":"{stream}{n}"}}"#).into_bytes();
    (0..3).map(record).collect()
}

/// Hands the state of `from` to `next`, as a node does at an upgrade.
fn hand(from: &mut Workload, next: &mut Workload) {
    let state = from.snapshot().unwrap();
    let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
    next.restore(&state).unwrap();
}

/// Runs [`named_log`] as its owner did, handing each step to `each`.
pub(crate) fn as_named(mut each: impl FnMut(u64, &mut Workload, Input<'_>)) {
    let spec = named_spec();
    let runtime = Runtime::new().unwrap();
    let load = |at| runtime.load_with(JOIN, Limits::default(), &spec.given_at(at));
    let mut owner = load(0).unwrap();
    for (n, (input, offset)) in NAMED.into_iter().enumerate() {
        let at = n as u64;
        if at == 3 {
            let mut next = load(at).unwrap();
            hand(&mut owner, &mut next);
            owner = next;
        }
        let stream = ["a", "b"][usize::from(input)];
        let records = named_records(stream);
        let publisher = format!("{stream}-writer");
        let mut step = input_of(stream, offset, &records[offset as usize], &publisher);
        step.timestamp_micros = BASE + at;
        each(at, &mut owner, step);
    }
}

#[test]
fn a_workload_that_goes_by_names_is_replayed_under_the_ones_in_force() {
    let log = named_log();
    let mut states = Vec::new();
    as_named(|_, owner, input| {
        owner.step(input).unwrap();
        states.push(owner.inspect().unwrap());
    });
    // `b` was added to the one record of `a` among the first three, and each
    // of `a` to the record of `b` after it from then on.
    assert_eq!(states[2], r#"{"held":1,"joined":1,"missed":0}"#);
    for (at, state) in states.iter().enumerate() {
        let replayed = at_offset(&log, at as u64).unwrap();
        assert_eq!(replayed.state, *state, "step {at}");
    }
    let replayed = at_offset(&log, 5).unwrap();
    let text = render::at_text(&replayed);
    let said = "settings key=\"/id\" from input 0\n\
                names in reads a, reference reads b from input 0\n\
                names in reads b, reference reads a from input 3\n";
    assert!(text.contains(said), "{text}");
    let json: serde_json::Value = serde_json::from_str(&render::at_json(&replayed)).unwrap();
    assert_eq!(
        json["names"][1],
        serde_json::json!({"from": 3,
            "names": {"in": {"read": "b"}, "reference": {"read": "a"}}})
    );
    // They are said once, though the names changed.
    assert_eq!(json["settings"].as_array().unwrap().len(), 1);
}

#[test]
fn what_a_name_asks_for_is_said() {
    let model = serde_json::json!({"ask": {"kind": "felixd:http/fetch@0.1.0",
        "target": "https://models.example/v1/", "credential": "model-key"}});
    let names = serde_json::json!({"in": {"read": "a"}, "model": model});
    let mut replayed = at_offset(&named_log(), 0).unwrap();
    replayed.given[0].1.names = serde_json::from_value(names.clone()).unwrap();
    let text = render::at_text(&replayed);
    let said = "names in reads a, model asks felixd:http/fetch@0.1.0 on \
                https://models.example/v1/ with credential model-key from input 0\n";
    assert!(text.contains(said), "{text}");
    let json: serde_json::Value = serde_json::from_str(&render::at_json(&replayed)).unwrap();
    assert_eq!(json["names"][0]["names"], names);
}

#[test]
fn another_workloads_output_gives_only_its_default_name() {
    let source = names::output_stream("src");
    let spec = spec(COUNTER, &[&source]);
    let mut log = log_with(&spec, &[COUNTER]);
    for offset in 0..6u64 {
        let name = if offset % 2 == 0 {
            DEFAULT_NAME
        } else {
            "audit"
        };
        let header = OutputHeader {
            input_offset: offset,
            index: 0,
        };
        let addressed = Addressed {
            name,
            key: None,
            payload: b"x",
        };
        log.put(
            &source,
            offset,
            output::encode_addressed(header, 1, addressed).unwrap(),
        );
    }
    let replayed = at_offset(&log, 5).unwrap();
    assert_eq!(replayed.steps, 3);
    assert_eq!(replayed.state, r#"{"count":3}"#);
}

#[test]
fn the_spec_the_output_stream_was_written_under_picks_the_input() {
    // The cache now names another input; the first claim names the spec
    // record the stream was written under, which reads `in`.
    let first = spec(COUNTER, &["in"]);
    let mut cached = spec(COUNTER, &["elsewhere"]);
    cached.record = Some(3);
    let mut log = log_with(&cached, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 4]);
    log.put(names::SPECS, 2, SpecRecord::new(ID, first).encode());
    log.put(
        &names::output_stream(ID),
        0,
        output::encode_claim_under(1, 2, 0, "node-1"),
    );
    let replayed = at_offset(&log, 3).unwrap();
    assert_eq!(replayed.feed, "in");
    assert_eq!(replayed.state, r#"{"count":4}"#);
}

#[test]
fn a_time_stops_before_the_first_input_appended_at_or_after_it() {
    let inputs = vec![Vec::new(); 8];
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &inputs);
    let at_time = |micros| run(at(&log, ID, options(Target::Time(micros)))).unwrap();
    let replayed = at_time(BASE + 5);
    assert_eq!(replayed.end, 5);
    assert_eq!(replayed.state, r#"{"count":5}"#);
    // A time past every input gives every input.
    assert_eq!(at_time(BASE + 1_000).end, 8);
}

#[test]
fn an_offset_past_the_tail_is_refused() {
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
    let error = at_offset(&log, 3).unwrap_err().to_string();
    assert!(
        error.contains("input 3 is not on in: its next offset is 3"),
        "{error}"
    );
}

#[test]
fn i11_a_module_that_does_not_match_its_hash_is_not_run() {
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[]);
    log.caches.insert(
        (names::MODULES.to_owned(), spec.module.clone()),
        COUNTER_CHANGED.to_vec(),
    );
    put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
    let error = at_offset(&log, 2).unwrap_err().to_string();
    assert!(error.contains("does not match its hash"), "{error}");
}

#[test]
fn i11_a_chunked_module_is_joined_and_checked() {
    let padded = padded(COUNTER, module::MAX_WHOLE_BYTES + 4096);
    let spec = spec(&padded, &["in"]);
    let mut log = log_with(&spec, &[&padded]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
    assert_eq!(at_offset(&log, 2).unwrap().state, r#"{"count":3}"#);

    // A chunk swapped for other bytes is caught.
    let chunk = module::chunk_key(&spec.module, 1);
    log.caches
        .insert((names::MODULES.to_owned(), chunk), vec![0; 4096]);
    let error = at_offset(&log, 2).unwrap_err().to_string();
    assert!(error.contains("chunk 1"), "{error}");
}

/// A log of a module of more than one cache value, whose chunks are under keyed
/// addresses, and the addresses.
fn keyed_log() -> (MemLog, Vec<String>) {
    let padded = padded(COUNTER, module::MAX_WHOLE_BYTES + 4096);
    let mut log = log_with(&spec(&padded, &["in"]), &[]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
    let parts = module::split_keyed(&padded, &Secret::new([7; 32]));
    let mut put = |cache: &str, key: &str, value: &[u8]| {
        let at = (cache.to_owned(), key.to_owned());
        log.caches.insert(at, value.to_vec());
    };
    put(names::MODULES, &module::hash(&padded), &parts.head);
    let mut keys = Vec::new();
    for (key, chunk) in &parts.chunks {
        put(names::CHUNKS, key, chunk);
        keys.push(key.clone());
    }
    (log, keys)
}

#[test]
fn i11_a_module_with_keyed_chunks_is_read_without_the_secret() {
    let (mut log, keys) = keyed_log();
    log.refused = vec![names::SECRETS.to_owned()];
    assert_eq!(at_offset(&log, 2).unwrap().state, r#"{"count":3}"#);

    // Checked like any other, and named where it is missing.
    let chunk = (names::CHUNKS.to_owned(), keys[1].clone());
    log.caches.insert(chunk.clone(), vec![0; 4096]);
    let error = at_offset(&log, 2).unwrap_err().to_string();
    assert!(error.contains("chunk 1"), "{error}");
    log.caches.remove(&chunk);
    let error = at_offset(&log, 2).unwrap_err().to_string();
    assert!(error.ends_with("is not in the chunks cache"), "{error}");
}

#[test]
fn a_cache_nobody_let_the_person_read_is_not_a_missing_module() {
    for cache in [names::CHUNKS, names::MODULES] {
        let (mut log, _) = keyed_log();
        log.refused = vec![cache.to_owned()];
        let error = format!("{:#}", at_offset(&log, 2).unwrap_err());
        let grant = format!("you may not read the {cache} cache");
        assert!(error.contains(&grant), "{error}");
        assert!(!error.contains("is not in"), "{error}");
    }
}

/// A field felixd adds later is dropped by the decoder, and may change how an
/// input runs.
#[test]
fn a_spec_above_the_level_fx_reads_is_refused() {
    let newer = node::READS + 1;
    let spec = spec(COUNTER, &["in"]);
    let mut above = spec.clone();
    above.reads = newer;
    // The spec the output was written under, and the one in force now, whose
    // upgrades and skips apply.
    for (written, cached) in [(&above, &spec), (&spec, &above)] {
        let mut log = log_with(cached, &[COUNTER]);
        put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
        let record = SpecRecord::new(ID, written.clone());
        log.put(names::SPECS, 7, record.encode());
        log.put(&names::output_stream(ID), 0, claim(1, Some(7), "node-1"));
        let error = at_offset(&log, 2).unwrap_err().to_string();
        let says = format!(
            "record level {newer}, and this fx reads up to level {}",
            node::READS
        );
        assert!(
            error.contains(&says) && error.ends_with("use a newer fx"),
            "{error}"
        );
    }
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
    assert!(at_offset(&log, 2).is_ok());
}

/// `keep_snapshots` drops what the archive keeps.
#[test]
fn an_archived_snapshot_is_where_the_snapshot_stream_no_longer_reaches() {
    let mut spec = spec(COUNTER, &["in"]);
    let inputs = vec![Vec::new(); 12];
    for archives in [Some(1), None] {
        spec.archive_every = archives;
        let mut log = log_with(&spec, &[COUNTER]);
        put_inputs(&mut log, "in", &inputs);
        put_archived(&mut log, 3, &mut stepped(COUNTER, "in", &inputs, 4));
        put_whole(&mut log, 0, 9, &mut stepped(COUNTER, "in", &inputs, 10));
        // The inputs before the archived one are gone too.
        log.floors.insert("in".to_owned(), 4);
        log.streams.get_mut("in").unwrap().retain(|r| r.offset >= 4);
        let replayed = at_offset(&log, 6).unwrap();
        assert_eq!(replayed.start.snapshot().map(|h| h.input_offset), Some(3));
        assert_eq!(
            (replayed.steps, replayed.state.as_str()),
            (3, r#"{"count":7}"#)
        );
        let late = at_offset(&log, 10).unwrap();
        assert_eq!(late.start.snapshot().map(|h| h.input_offset), Some(9));
    }
}

/// An archive keeps its chunks in the `chunks` cache, by keyed addresses.
#[test]
fn i11_an_archive_whose_chunks_are_in_the_cache_is_read_and_checked() {
    let inputs = vec![Vec::new(); 6];
    let mut log = log_with(&spec(COUNTER, &["in"]), &[COUNTER]);
    put_inputs(&mut log, "in", &inputs);
    let state = stepped(COUNTER, "in", &inputs, 4).snapshot().unwrap();
    let addresses: Vec<[u8; 32]> = (0..state.len()).map(|n| [n as u8 + 1; 32]).collect();
    let key = |address: &[u8; 32]| -> (String, String) {
        let hex = address.iter().map(|b| format!("{b:02x}")).collect();
        (names::CHUNKS.to_owned(), hex)
    };
    let mut refs = Vec::new();
    for (chunk, address) in state.iter().zip(&addresses) {
        log.caches.insert(key(address), chunk.clone());
        refs.push(ChunkRef {
            sha256: snapshot::sha256(chunk),
            offset: 0,
        });
    }
    let manifest = Manifest {
        taken: Taken {
            header: SnapshotHeader {
                input_offset: 3,
                output_tail: 0,
                outstanding: 0,
                alarm: None,
            },
            epoch: 1,
        },
        chunks: refs,
        abi: None,
        addresses: addresses.clone(),
    };
    let archive = names::archive_stream(ID);
    // Its stream no longer holds the records before it, and needs none.
    log.put(&archive, 9, snapshot::encode_manifest(&manifest));
    let replayed = at_offset(&log, 5).unwrap();
    assert_eq!(replayed.start.snapshot().map(|h| h.input_offset), Some(3));
    assert_eq!(replayed.state, r#"{"count":6}"#);

    let first = key(&addresses[0]);
    log.caches.insert(first.clone(), b"another".to_vec());
    let error = at_offset(&log, 5).unwrap_err().to_string();
    assert!(error.contains("is not the one the snapshot"), "{error}");
    log.caches.remove(&first);
    let error = at_offset(&log, 5).unwrap_err().to_string();
    assert!(error.ends_with("is not in the chunks cache"), "{error}");
}

#[test]
fn a_snapshot_on_both_streams_is_read_from_the_snapshot_stream() {
    // As a node resumes. The archived copy here holds another state.
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    let inputs = vec![Vec::new(); 6];
    put_inputs(&mut log, "in", &inputs);
    put_archived(&mut log, 3, &mut stepped(COUNTER, "in", &inputs, 1));
    put_whole(&mut log, 0, 3, &mut stepped(COUNTER, "in", &inputs, 4));
    assert_eq!(at_offset(&log, 4).unwrap().state, r#"{"count":5}"#);
}

#[test]
fn an_archive_the_spec_keeps_is_waited_for_and_not_taken_for_none() {
    let mut spec = spec(COUNTER, &["in"]);
    spec.archive_every = Some(1);
    let mut log = log_with(&spec, &[COUNTER]);
    let inputs = vec![Vec::new(); 6];
    put_inputs(&mut log, "in", &inputs);
    let archive = names::archive_stream(ID);
    let error = at_offset(&log, 4).unwrap_err().to_string();
    assert!(error.contains(&archive), "{error}");
    put_archived(&mut log, 3, &mut stepped(COUNTER, "in", &inputs, 4));
    log.unserved.borrow_mut().insert(archive, 3);
    let replayed = at_offset(&log, 4).unwrap();
    assert_eq!(replayed.start.snapshot().map(|h| h.input_offset), Some(3));
}

#[test]
fn a_stamp_is_no_snapshot() {
    // felixd writes them after archived snapshots, one a record.
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    let inputs = vec![Vec::new(); 6];
    put_inputs(&mut log, "in", &inputs);
    put_whole(&mut log, 0, 3, &mut stepped(COUNTER, "in", &inputs, 4));
    let stamp = snapshot::encode_stamp(1, 3, BASE + 3);
    log.put(&names::snapshot_stream(ID), 1, stamp);
    let replayed = at_offset(&log, 5).unwrap();
    assert_eq!(replayed.start.snapshot().map(|h| h.input_offset), Some(3));
    assert_eq!(replayed.state, r#"{"count":6}"#);
}

#[test]
fn i11_a_replay_over_max_inputs_runs_nothing() {
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 10]);
    let mut capped = options(Target::Offset(9));
    capped.max_inputs = 4;
    let error = run(at(&log, ID, capped)).unwrap_err().to_string();
    assert_eq!(
        error,
        "this replay would run 10 inputs from the initial state, more than --max-inputs 4"
    );
    // A snapshot near enough brings it under the cap.
    put_whole(
        &mut log,
        0,
        6,
        &mut stepped(COUNTER, "in", &vec![Vec::new(); 7], 7),
    );
    assert_eq!(run(at(&log, ID, capped)).unwrap().state, r#"{"count":10}"#);
}

#[test]
fn a_rejected_input_is_a_step() {
    let mut inputs = window_inputs(5);
    inputs[2] = b"short".to_vec();
    let spec = spec(WINDOW, &["in"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    let replayed = at_offset(&log, 4).unwrap();
    assert_eq!(replayed.steps, 5);
    assert_eq!(replayed.state, truth(WINDOW, "in", &inputs, 5));
}

#[test]
fn trimmed_inputs_explain_where_a_replay_can_start() {
    let inputs = vec![Vec::new(); 10];
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &inputs);
    log.floors.insert("in".to_owned(), 5);
    put_whole(&mut log, 0, 6, &mut stepped(COUNTER, "in", &inputs, 7));

    let error = at_offset(&log, 3).unwrap_err().to_string();
    assert!(
        error.contains("older than the oldest snapshot fx at can restore, which is of input 6"),
        "{error}"
    );
    let mut asked = options(Target::Offset(8));
    asked.from_start = true;
    let error = run(at(&log, ID, asked)).unwrap_err().to_string();
    assert!(
        error.contains("without --from-start it starts from a snapshot"),
        "{error}"
    );
    assert_eq!(at_offset(&log, 8).unwrap().state, r#"{"count":9}"#);
}

#[test]
fn a_workload_not_in_the_cache_is_named() {
    let log = MemLog::default();
    let error = at_offset(&log, 0).unwrap_err().to_string();
    assert_eq!(error, "no workload w in the workloads cache");
}

/// A workload that binds effects: its merge log numbers its input and its
/// response stream, which holds an executor's claim and start before the
/// answer.
pub(crate) fn effects_log() -> MemLog {
    let mut bound = spec(FAULTY, &["in"]);
    bound.effects = Effects {
        kinds: BTreeSet::from(["felixd:http/fetch@0.1.0".to_owned()]),
        credentials: BTreeSet::new(),
        max_outstanding: None,
    };
    let mut log = log_with(&bound, &[FAULTY]);
    let inputs = [&b"chunks:1"[..], b"request", b"touch:0"].map(<[u8]>::to_vec);
    put_inputs(&mut log, "in", &inputs);
    let request = EffectId {
        header: OutputHeader {
            input_offset: 1,
            index: 0,
        },
        epoch: 1,
    };
    let responses = names::response_stream(ID);
    let answer = Response {
        request,
        outcome: Outcome::Ok(b"21.5".to_vec()),
    };
    log.put(&responses, 0, response::encode_claim(1, "node-1"));
    log.put(&responses, 1, response::encode_started(1, &request));
    log.put(&responses, 2, response::encode(1, &answer));
    let merge = names::merge_stream(ID);
    let mut next = vec![0u64; 2];
    for (n, (input, offset)) in [(0u16, 0u64), (0, 1), (1, 2), (0, 2)].iter().enumerate() {
        let entry = Entry {
            input: *input,
            offset: *offset,
            timestamp_micros: BASE + n as u64,
        };
        log.put(&merge, n as u64, merge::encode_entry(1, entry, &mut next));
    }
    log
}

#[test]
fn a_workload_that_binds_effects_steps_its_responses_after_its_inputs() {
    let log = effects_log();
    let replayed = at_offset(&log, 3).unwrap();
    assert_eq!(replayed.feed, names::merge_stream(ID));
    assert_eq!(replayed.steps, 4);
    assert_eq!(replayed.state, r#"{"chunks":[1]}"#);
}

#[test]
fn a_response_is_given_to_the_step_as_an_answer_and_claims_are_not() {
    let log = effects_log();
    let stream = names::response_stream(ID);
    let records = &log.streams[&stream];
    let read = |n: usize| StepInput::read(&stream, n as u64, 0, None, &records[n].payload);
    assert!(read(0).unwrap().is_none());
    assert!(read(1).unwrap().is_none());
    let answered = read(2).unwrap().unwrap();
    assert!(answered.as_input(2).response.is_some());
    assert!(answered.as_input(2).payload.is_empty());
}

#[test]
fn a_skipped_input_is_not_run() {
    let mut spec = spec(COUNTER, &["in"]);
    spec.skips = BTreeSet::from([1, 3]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 6]);
    let replayed = at_offset(&log, 5).unwrap();
    assert_eq!(replayed.state, r#"{"count":4}"#);
    assert_eq!(replayed.steps, 4);
}

#[test]
fn a_replay_past_a_provisional_upgrade_says_no_node_held_the_state() {
    // As `felixd replay` does, a replay past it runs the new module.
    let mut spec = spec(COUNTER, &["in"]);
    let mut provisional = upgrade(12, COUNTER_CHANGED);
    provisional.provisional = true;
    spec.upgrades = vec![provisional];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 15]);
    let past = at_offset(&log, 14).unwrap();
    assert_eq!(past.state, r#"{"count":18}"#);
    assert_eq!(past.provisional, Some(12));
    let text = render::at_text(&past);
    assert!(
        text.contains("note: the upgrade at input 12 is provisional"),
        "{text}"
    );
    let json: serde_json::Value = serde_json::from_str(&render::at_json(&past)).unwrap();
    assert_eq!(json["provisional_upgrade"], 12);

    // Nodes have run every input before it.
    let before = at_offset(&log, 11).unwrap();
    assert_eq!(before.provisional, None);
    assert!(!render::at_text(&before).contains("note:"));

    // Settled, it is history like any other.
    spec.upgrades[0].provisional = false;
    log.cache.insert(ID.to_owned(), spec.encode());
    assert_eq!(at_offset(&log, 14).unwrap().provisional, None);
}

#[test]
fn inputs_that_ran_under_another_abi_are_noted() {
    let mut spec = spec(COUNTER, &["in"]);
    spec.abi = Some("felixd-0/wasmtime-1.0.0/x86_64".to_owned());
    let mut moved = upgrade(12, COUNTER_CHANGED);
    moved.abi = Some(felixd_runtime::abi());
    spec.upgrades = vec![moved];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    let inputs = vec![Vec::new(); 15];
    put_inputs(&mut log, "in", &inputs);
    put_whole(&mut log, 0, 3, &mut stepped(COUNTER, "in", &inputs, 4));
    let replayed = at_offset(&log, 14).unwrap();
    // From the snapshot of input 3, up to the upgrade onto this ABI.
    assert_eq!(
        replayed.other_abis,
        vec![(4..12, "felixd-0/wasmtime-1.0.0/x86_64".to_owned())]
    );
    let text = render::at_text(&replayed);
    assert!(
        text.contains(
            "note: inputs 4 below 12 ran under determinism ABI felixd-0/wasmtime-1.0.0/x86_64; \
             replayed under this build's felixd-"
        ),
        "{text}"
    );
    let json: serde_json::Value = serde_json::from_str(&render::at_json(&replayed)).unwrap();
    assert_eq!(
        json["other_abis"],
        serde_json::json!([{ "from": 4, "below": 12, "abi": "felixd-0/wasmtime-1.0.0/x86_64" }])
    );
    // A state that ran nothing under it has no note.
    put_whole(&mut log, 1, 13, &mut stepped(COUNTER, "in", &inputs, 14));
    assert!(at_offset(&log, 14).unwrap().other_abis.is_empty());
}

#[test]
fn an_upgrade_from_the_start_runs_the_new_module_over_every_earlier_input() {
    // Restoring the old state at input 12 gives 18. Run from the start, the
    // new module has counted by two since ten: 14 after 12 inputs.
    let mut spec = spec(COUNTER, &["in"]);
    let mut from_start = upgrade(12, COUNTER_CHANGED);
    from_start.from_start = true;
    spec.upgrades = vec![from_start];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    let inputs = vec![Vec::new(); 15];
    put_inputs(&mut log, "in", &inputs);
    let expected = truth(COUNTER_CHANGED, "in", &inputs, 15);
    let replayed = at_offset(&log, 14).unwrap();
    assert_eq!(replayed.state, expected);
    assert_eq!(replayed.modules.len(), 2);

    // The inputs run again count against the cap (I11).
    let mut capped = options(Target::Offset(14));
    capped.max_inputs = 20;
    let error = run(at(&log, ID, capped)).unwrap_err().to_string();
    assert!(error.contains("would run 27 inputs"), "{error}");
}

/// What `threshold` holds: whether the last reading is past the limit, and how
/// many alerts it has written.
fn alerts(past: u8, alerts: u8) -> String {
    format!(r#"{{"alerting":{past},"alerts":{alerts},"past-limit":{past}}}"#)
}

#[test]
fn i10_each_input_runs_under_the_settings_in_force() {
    let spec = raised_at(3);
    let mut log = log_with(&spec, &[THRESHOLD]);
    put_inputs(&mut log, "in", &readings(&[85, 70, 85, 85, 85, 95]));
    // 85 is past 80 and not past 90, so from input 3 on it is no alert, and the
    // state of the inputs before is kept.
    let expected = [(1, 1), (0, 1), (1, 2), (0, 2), (0, 2), (1, 3)];
    for (target, (past, count)) in expected.into_iter().enumerate() {
        let replayed = at_offset(&log, target as u64).unwrap();
        assert_eq!(replayed.state, alerts(past, count), "input {target}");
    }

    // Both are said, each from where it began.
    let replayed = at_offset(&log, 4).unwrap();
    let (first, then) = (told(set(&[("above", "80")])), told(set(&[("above", "90")])));
    assert_eq!(replayed.given, [(0, first.clone()), (3, then.clone())]);
    let text = render::at_text(&replayed);
    assert!(
        text.contains("settings above=\"80\" from input 0\nsettings above=\"90\" from input 3\n"),
        "{text}"
    );
    let json: serde_json::Value = serde_json::from_str(&render::at_json(&replayed)).unwrap();
    assert_eq!(
        json["settings"][1],
        serde_json::json!({"from": 3, "settings": {"above": "90"}})
    );
    // The state after input 2 has not seen the change.
    assert_eq!(at_offset(&log, 2).unwrap().given, [(0, first)]);
}

#[test]
fn i10_a_snapshot_is_restored_under_the_settings_of_its_input() {
    // Taken after input 3, which ran under the new limit. The next reading is an
    // alert under the first one only.
    let spec = raised_at(3);
    let mut log = log_with(&spec, &[THRESHOLD]);
    let inputs = readings(&[70, 70, 70, 70, 85]);
    put_inputs(&mut log, "in", &inputs);
    let runtime = Runtime::new().unwrap();
    let mut owner = runtime
        .load_with(THRESHOLD, Limits::default(), &told(set(&[("above", "90")])))
        .unwrap();
    put_chunked(&mut log, 0, 3, &mut owner);
    let replayed = at_offset(&log, 4).unwrap();
    assert_eq!(replayed.start.snapshot().map(|h| h.input_offset), Some(3));
    assert_eq!(replayed.state, alerts(0, 0));
    assert_eq!(replayed.given, [(4, told(set(&[("above", "90")])))]);
    // With nothing to run, the settings are still those of the snapshot.
    let held = at_offset(&log, 3).unwrap();
    assert_eq!((held.steps, held.given), (0, replayed.given));
}

#[test]
fn settings_no_input_ran_under_are_not_said() {
    // The input they start at is skipped, and nothing after it ran.
    let mut spec = raised_at(3);
    spec.skips = BTreeSet::from([3]);
    let mut log = log_with(&spec, &[THRESHOLD]);
    put_inputs(&mut log, "in", &readings(&[85, 70, 85, 85, 85]));
    let (first, then) = (told(set(&[("above", "80")])), told(set(&[("above", "90")])));
    let replayed = at_offset(&log, 3).unwrap();
    assert_eq!(replayed.state, alerts(1, 2));
    assert_eq!(replayed.given, [(0, first.clone())]);
    assert_eq!(replayed.modules.len(), 1);
    let replayed = at_offset(&log, 4).unwrap();
    assert_eq!(replayed.given, [(0, first), (3, then)]);
}

#[test]
fn i10_an_upgrade_from_the_start_runs_every_input_under_its_settings() {
    // Restored, the state has the alert of input 0 under the old limit.
    let mut spec = raised_at(2);
    let mut log = log_with(&spec, &[THRESHOLD]);
    put_inputs(&mut log, "in", &readings(&[85, 70, 95]));
    assert_eq!(at_offset(&log, 2).unwrap().state, alerts(1, 2));
    spec.upgrades[0].from_start = true;
    log.cache.insert(ID.to_owned(), spec.encode());
    assert_eq!(at_offset(&log, 2).unwrap().state, alerts(1, 1));
}

#[test]
fn an_upgrade_with_no_settings_of_its_own_keeps_the_ones_before() {
    let other = padded(THRESHOLD, THRESHOLD.len() + 64);
    let mut spec = raised_at(1);
    spec.upgrades.push(upgrade(3, &other));
    let mut log = log_with(&spec, &[THRESHOLD, &other]);
    put_inputs(&mut log, "in", &readings(&[70, 70, 70, 85]));
    let replayed = at_offset(&log, 3).unwrap();
    assert_eq!(replayed.state, alerts(0, 0));
    assert_eq!(replayed.modules.last(), Some(&(3, module::hash(&other))));
    assert_eq!(replayed.given.len(), 2);
}

#[test]
fn settings_a_module_does_not_take_stop_the_replay() {
    let mut spec = spec(COUNTER, &["in"]);
    spec.settings = set(&[("above", "80")]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &[Vec::new()]);
    let error = at_offset(&log, 0).unwrap_err().to_string();
    assert!(error.contains("takes none"), "{error}");
}

#[test]
fn upgrades_reached_together_switch_through_each_module_in_turn() {
    // Input 11 is skipped, so both upgrades are due at input 12. The first
    // module cannot restore a counter's state, and felixd says so instead of
    // going straight to the last.
    let mut spec = spec(COUNTER, &["in"]);
    spec.upgrades = vec![upgrade(11, WINDOW), upgrade(12, COUNTER)];
    spec.skips = BTreeSet::from([11]);
    let mut log = log_with(&spec, &[COUNTER, WINDOW]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 14]);
    let error = at_offset(&log, 13).unwrap_err().to_string();
    assert!(
        error.contains("the module of input 11 could not restore the state"),
        "{error}"
    );
}

/// `module` with a custom section appended so it is `len` bytes long, still
/// the same component, as felixd-testkit pads one.
pub(crate) fn padded(module: &[u8], len: usize) -> Vec<u8> {
    const NAME: &[u8] = b"padding";
    // A section id, four size bytes whatever the length, the name's length and
    // the name.
    let data = len - module.len() - 1 - 4 - 1 - NAME.len();
    let size = 1 + NAME.len() + data;
    let mut out = module.to_vec();
    out.push(0);
    let seven = |n: usize| (size >> (7 * n)) as u8 & 0x7f;
    out.extend([seven(0) | 0x80, seven(1) | 0x80, seven(2) | 0x80, seven(3)]);
    out.push(NAME.len() as u8);
    out.extend_from_slice(NAME);
    out.extend(std::iter::repeat_n(0xa5, data));
    assert_eq!(out.len(), len, "the padding does not fit");
    out
}

/// The name and version of each package in Cargo.lock.
fn locked_versions(lock: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut name = None;
    for line in lock.lines() {
        if line == "[[package]]" {
            name = None;
        } else if let Some(n) = line.strip_prefix("name = ") {
            name = Some(n.trim_matches('"'));
        } else if let (Some(n), Some(v)) = (name, line.strip_prefix("version = ")) {
            out.push((n, v.trim_matches('"')));
        }
    }
    out
}

#[test]
fn the_linked_felixd_is_one_fx_reads_the_records_of() {
    let locked = locked_versions(include_str!("../../Cargo.lock"));
    for krate in ["felixd-core", "felixd-runtime"] {
        let versions: Vec<_> = locked
            .iter()
            .filter(|(n, _)| *n == krate)
            .map(|(_, v)| *v)
            .collect();
        assert_eq!(versions, [LINKED], "{krate} in Cargo.lock");
    }
    // I9: `fx at` replays as the felixd the images run, or as the next one: a
    // pin moves in a pull request of its own (I12), after fx has.
    let pinned = ninelives_reader::testing::pinned_felixd(include_str!(
        "../../../../images/components.toml"
    ))
    .unwrap();
    assert!(
        may_ship(&pinned),
        "images/components.toml pins felixd {pinned}, fx links {LINKED}"
    );
    // `fx at` replays records that `fx why` must be able to read too.
    assert_eq!(ninelives_reader::formats::NEWEST, LINKED);
}

/// Whether images with felixd `pinned` may ship beside this fx: it is the
/// release fx links or the one before.
fn may_ship(pinned: &str) -> bool {
    let read = ninelives_reader::formats::FELIXD;
    read.iter().rev().take(2).any(|v| *v == pinned)
}

#[test]
fn i9_the_images_are_at_most_one_felixd_behind_fx() {
    assert!(may_ship(LINKED));
    assert!(may_ship("0.2.0-preview.7"));
    assert!(!may_ship("0.2.0-preview.6"));
    assert!(!may_ship("0.2.0-preview.9"));
}

#[test]
fn i10_short_and_empty_pages_give_the_same_state() {
    // Each of felixd's reads: inputs, a merge log and its sources, the
    // snapshots, the output stream's claim and a rebuild from the start.
    let cut = |log: &MemLog, streams: &[&str]| {
        for stream in streams {
            log.cuts
                .borrow_mut()
                .insert((*stream).to_owned(), VecDeque::from([0, 1, 0, 0, 2, 0]));
        }
    };
    let used = |log: &MemLog| log.cuts.borrow().values().all(|c| c.len() < 6);

    let inputs = window_inputs(12);
    let mut one = spec(WINDOW, &["in"]);
    one.record = Some(2);
    let mut log = log_with(&one, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    put_chunked(&mut log, 0, 3, &mut stepped(WINDOW, "in", &inputs, 4));
    log.put(names::SPECS, 2, SpecRecord::new(ID, one).encode());
    let output = names::output_stream(ID);
    log.put(
        &output,
        0,
        output::encode_degraded(1, 2, ErrorClass::Transient, "n", "d"),
    );
    log.put(&output, 1, output::encode_claim_under(1, 2, 0, "node-1"));
    cut(
        &log,
        &["in", &names::snapshot_stream(ID), &output, names::SPECS],
    );
    let replayed = at_offset(&log, 11).unwrap();
    assert_eq!(replayed.state, truth(WINDOW, "in", &inputs, 12));
    assert_eq!(replayed.steps, 8);
    assert!(used(&log));

    let (log, expected) = witness_merge();
    cut(&log, &["a", "wl.src.out", &names::merge_stream(ID)]);
    assert_eq!(at_offset(&log, 5).unwrap().state, expected);
    assert!(used(&log));

    let mut spec = spec(COUNTER, &["in"]);
    let mut from_start = upgrade(12, COUNTER_CHANGED);
    from_start.from_start = true;
    spec.upgrades = vec![from_start];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    let inputs = vec![Vec::new(); 15];
    put_inputs(&mut log, "in", &inputs);
    // The first two pages are the run's: whole, up to the rebuild.
    log.cuts
        .borrow_mut()
        .insert("in".to_owned(), VecDeque::from([256, 0, 5, 0, 0, 1]));
    assert_eq!(
        at_offset(&log, 14).unwrap().state,
        truth(COUNTER_CHANGED, "in", &inputs, 15)
    );
    assert!(log.cuts.borrow()["in"].is_empty());
}

#[test]
fn inputs_that_are_never_committed_stop_the_replay() {
    // The tail counts ten inputs, and Felix serves six.
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 10]);
    log.commits.insert("in".to_owned(), 6);
    assert_eq!(at_offset(&log, 5).unwrap().state, r#"{"count":6}"#);
    let error = at_offset(&log, 9).unwrap_err().to_string();
    assert_eq!(
        error,
        "reading in: reading in made no progress past offset 6"
    );
}

#[test]
fn a_stream_felix_does_not_serve_is_asked_again_and_then_refused() {
    let streams = [
        "in".to_owned(),
        names::output_stream(ID),
        names::snapshot_stream(ID),
    ];
    for stream in &streams {
        let spec = spec(COUNTER, &["in"]);
        let mut log = log_with(&spec, &[COUNTER]);
        put_inputs(&mut log, "in", &vec![Vec::new(); 3]);
        log.unserved.borrow_mut().insert(stream.clone(), 5);
        for target in [Target::Offset(2), Target::Time(BASE + 100)] {
            let replayed = run(at(&log, ID, options(target))).unwrap();
            assert_eq!(replayed.state, r#"{"count":3}"#, "{stream}");
        }
        log.streams.remove(stream);
        // Not an empty stream: before any input, or no snapshot.
        let error = run(at(&log, ID, options(Target::Time(BASE + 100))))
            .unwrap_err()
            .to_string();
        let says = format!("Felix knows no stream {stream}, or it was made a moment ago");
        assert_eq!(error, says);
    }
}

/// A workload reading `a` and workload `src`'s output through a merge log,
/// and the state its steps end in: what `felixd` gives each.
fn witness_merge() -> (MemLog, String) {
    let source = names::output_stream("src");
    let spec = spec(WITNESS, &["a", &source]);
    let mut log = log_with(&spec, &[WITNESS]);
    put_inputs(&mut log, "a", &[b"a0".to_vec(), b"a1".to_vec()]);
    let addressed = |name, key, payload| {
        let header = OutputHeader {
            input_offset: 0,
            index: 0,
        };
        output::encode_addressed(header, 1, Addressed { name, key, payload }).unwrap()
    };
    log.put(&source, 0, addressed(DEFAULT_NAME, Some(&b"k0"[..]), b"b0"));
    log.put(&source, 1, addressed("audit", None, b"b1"));
    log.put(&source, 2, addressed(DEFAULT_NAME, None, b"b2"));
    let merge = names::merge_stream(ID);
    let mut next = vec![0u64; 2];
    log.put(&merge, 0, merge::encode_claim(1, &next, "node-1"));
    for (n, (input, offset)) in [(1u16, 0u64), (0, 0), (1, 1), (1, 2), (0, 1)]
        .iter()
        .enumerate()
    {
        let entry = Entry {
            input: *input,
            offset: *offset,
            timestamp_micros: 5000 + n as u64,
        };
        log.put(
            &merge,
            n as u64 + 1,
            merge::encode_entry(1, entry, &mut next),
        );
    }
    // The merge entry's time, not the record's; a key and no publisher from
    // another workload, and a publisher and no key from outside.
    let expected = "wl.src.out 0 5000 key=6b30 publisher=- payload=6230\n\
                    a 0 5001 key=- publisher=a-writer payload=6130\n\
                    wl.src.out 2 5003 key=- publisher=- payload=6232\n\
                    a 1 5004 key=- publisher=a-writer payload=6131\n";
    (log, expected.to_owned())
}

#[test]
fn i10_a_merged_step_is_given_what_a_node_gives_it() {
    let (log, expected) = witness_merge();
    let replayed = at_offset(&log, 5).unwrap();
    assert_eq!(replayed.state, expected);
    // The entry of the output named "audit" is no step of the workload.
    assert_eq!(replayed.steps, 4);
}

#[test]
fn a_merge_log_claim_is_no_step_and_reaches_no_upgrade() {
    let mut spec = spec(COUNTER, &["a", "b"]);
    spec.upgrades = vec![upgrade(2, COUNTER_CHANGED)];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    put_inputs(&mut log, "a", &vec![Vec::new(); 3]);
    put_inputs(&mut log, "b", &[Vec::new()]);
    let merge = names::merge_stream(ID);
    let mut next = vec![0u64; 2];
    let entry = |offset| Entry {
        input: 0,
        offset,
        timestamp_micros: BASE,
    };
    log.put(&merge, 0, merge::encode_entry(1, entry(0), &mut next));
    log.put(&merge, 1, merge::encode_entry(1, entry(1), &mut next));
    log.put(&merge, 2, merge::encode_claim(2, &next, "node-2"));
    log.put(&merge, 3, merge::encode_entry(2, entry(2), &mut next));
    assert_eq!(at_offset(&log, 2).unwrap().modules.len(), 1);
    assert_eq!(at_offset(&log, 3).unwrap().modules.len(), 2);
}

#[test]
fn i10_a_response_reaches_the_state_as_its_answer() {
    let mut bound = spec(WITNESS, &["in"]);
    bound.effects = Effects {
        kinds: BTreeSet::from(["felixd:http/fetch@0.1.0".to_owned()]),
        credentials: BTreeSet::new(),
        max_outstanding: None,
    };
    let mut log = log_with(&bound, &[WITNESS]);
    put_inputs(&mut log, "in", &[b"ask".to_vec()]);
    let request = |index| EffectId {
        header: OutputHeader {
            input_offset: 0,
            index,
        },
        epoch: 3,
    };
    let responses = names::response_stream(ID);
    let answers = [(0, Outcome::Ok(b"21.5".to_vec())), (1, Outcome::Timeout)];
    for (n, (index, outcome)) in answers.into_iter().enumerate() {
        let answer = Response {
            request: request(index),
            outcome,
        };
        log.put(&responses, n as u64, response::encode(3, &answer));
    }
    let merge = names::merge_stream(ID);
    let mut next = vec![0u64; 2];
    for (n, (input, offset)) in [(0u16, 0u64), (1, 0), (1, 1)].iter().enumerate() {
        let entry = Entry {
            input: *input,
            offset: *offset,
            timestamp_micros: 5000 + n as u64,
        };
        log.put(&merge, n as u64, merge::encode_entry(3, entry, &mut next));
    }
    assert_eq!(
        at_offset(&log, 2).unwrap().state,
        "in 0 5000 key=- publisher=in-writer payload=61736b\n\
         wl.w.resp 0 5001 answers=0:0:3 ok:32312e35\n\
         wl.w.resp 1 5002 answers=0:1:3 timeout\n"
    );
}

#[test]
fn i10_upgrades_reached_together_each_run_in_turn() {
    // Input 11 is skipped, so both are due at input 12. The first builds its
    // state from the start, counting by two from ten: 12 after inputs 0 to
    // 10. The second carries it on by one. Going straight to the last module
    // would carry on the first module's 11.
    let mut spec = spec(COUNTER, &["in"]);
    let mut from_start = upgrade(11, COUNTER_CHANGED);
    from_start.from_start = true;
    spec.upgrades = vec![from_start, upgrade(12, COUNTER)];
    spec.skips = BTreeSet::from([11]);
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 14]);
    let replayed = at_offset(&log, 13).unwrap();
    assert_eq!(replayed.state, r#"{"count":14}"#);
    assert_eq!(
        replayed.modules,
        vec![(0, module::hash(COUNTER)), (12, module::hash(COUNTER))]
    );
}

#[test]
fn a_snapshot_chunk_that_does_not_match_its_manifest_is_refused() {
    let inputs = window_inputs(6);
    let spec = spec(WINDOW, &["in"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    put_chunked(&mut log, 0, 3, &mut stepped(WINDOW, "in", &inputs, 4));
    // Another state's chunk, whole and well formed, where the manifest names
    // this one's.
    let other = stepped(WINDOW, "in", &inputs, 2).snapshot().unwrap();
    let stream = names::snapshot_stream(ID);
    log.streams.get_mut(&stream).unwrap()[0].payload =
        snapshot::encode_chunk(1, &snapshot::sha256(&other[0]), &other[0]);
    let error = at_offset(&log, 5).unwrap_err().to_string();
    assert!(error.starts_with("snapshot on wl.w.snap: "), "{error}");
}

#[test]
fn a_snapshot_whose_chunks_were_trimmed_is_passed_over() {
    let inputs = window_inputs(12);
    let spec = spec(WINDOW, &["in"]);
    let mut log = log_with(&spec, &[WINDOW]);
    put_inputs(&mut log, "in", &inputs);
    let next = put_chunked(&mut log, 0, 7, &mut stepped(WINDOW, "in", &inputs, 8));
    let manifest = next - 1;
    put_whole(&mut log, next, 3, &mut stepped(WINDOW, "in", &inputs, 4));
    log.floors.insert(names::snapshot_stream(ID), manifest);
    let replayed = at_offset(&log, 11).unwrap();
    assert_eq!(replayed.start.snapshot().unwrap().input_offset, 3);
    assert_eq!(replayed.state, truth(WINDOW, "in", &inputs, 12));
}

/// A log whose cached spec reads `elsewhere` and whose spec record 2 reads
/// `in`, and its output stream trimmed below 5.
fn trimmed_output(records: &[Vec<u8>]) -> MemLog {
    let mut cached = spec(COUNTER, &["elsewhere"]);
    cached.record = Some(3);
    let mut log = log_with(&cached, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 4]);
    log.put(
        names::SPECS,
        2,
        SpecRecord::new(ID, spec(COUNTER, &["in"])).encode(),
    );
    let output = names::output_stream(ID);
    for (n, record) in records.iter().enumerate() {
        log.put(&output, 5 + n as u64, record.clone());
    }
    log.floors.insert(output, 5);
    log
}

#[test]
fn a_trimmed_output_streams_spec_comes_from_a_record_that_carries_it() {
    let header = OutputHeader {
        input_offset: 1,
        index: 0,
    };
    let output = output::encode(header, 1, b"x");
    let trim = output::encode_trim(
        2,
        &Trim {
            snapshot: 0,
            step: 1,
            snap_floor: 0,
            merge_floor: 0,
            input_floors: vec![0],
            first_spec: Some(2),
            claimed: Some(2),
        },
    );
    for carrier in [trim, output::encode_claim_under(2, 2, 2, "node-2")] {
        let replayed = at_offset(&trimmed_output(&[output.clone(), carrier]), 3).unwrap();
        assert_eq!(replayed.feed, "in");
        assert_eq!(replayed.state, r#"{"count":4}"#);
    }
}

#[test]
fn records_that_ran_nothing_do_not_say_what_a_stream_was_written_under() {
    // Each names or stands before the claim of spec record 2, on a stream
    // whose first records ran nothing.
    for first in [
        output::encode_host_trap(1, 3, 0, "node-1", "out of memory"),
        output::encode_degraded(1, 3, ErrorClass::Transient, "node-1", "busy"),
    ] {
        let mut log = trimmed_output(&[first, output::encode_claim_under(1, 2, 0, "node-1")]);
        log.floors.clear();
        assert_eq!(at_offset(&log, 3).unwrap().feed, "in");
    }
}

/// A log of counter inputs appended at `times` after [`BASE`].
fn timed(times: &[u64]) -> MemLog {
    let spec = spec(COUNTER, &["in"]);
    let mut log = log_with(&spec, &[COUNTER]);
    put_inputs(&mut log, "in", &vec![Vec::new(); times.len()]);
    for (record, time) in log.streams.get_mut("in").unwrap().iter_mut().zip(times) {
        record.timestamp_micros = BASE + time;
    }
    log
}

fn at_time(log: &MemLog, time: u64) -> Result<Replayed> {
    run(at(log, ID, options(Target::Time(BASE + time))))
}

#[test]
fn a_time_with_equal_or_out_of_order_append_times() {
    // Inputs appended at the time itself are not before it.
    let log = timed(&[1, 5, 5, 5, 9]);
    for (time, end) in [(1, 0), (5, 1), (6, 4), (9, 4), (10, 5)] {
        assert_eq!(at_time(&log, time).unwrap().end, end, "{time}");
    }
    // A leader's clock stepped back at input 2. The replay stops before the
    // first input at or after the time.
    let mut log = timed(&[1, 8, 5, 6, 9]);
    assert_eq!(at_time(&log, 7).unwrap().end, 1);
    // Felix looks by halves and may answer a later place, past an input
    // appended after the time.
    log.time_answer = Some(Some(4));
    let error = at_time(&log, 7).unwrap_err().to_string();
    assert!(
        error.starts_with("record 1 on in was appended at "),
        "{error}"
    );
    assert!(error.contains("give an input offset instead"), "{error}");
}

#[test]
fn a_record_committed_while_fx_looks_is_not_counted_before_an_earlier_time() {
    // Felix found no committed record at or after the time, but the tail
    // counts one appended after it.
    let mut log = timed(&[1, 2, 30]);
    log.time_answer = Some(None);
    // With a snapshot past it, only the check of the last input sees it.
    put_whole(
        &mut log,
        0,
        2,
        &mut stepped(COUNTER, "in", &vec![Vec::new(); 3], 3),
    );
    // One appended at the time itself is not before it either.
    for time in [20, 30] {
        let error = at_time(&log, time).unwrap_err().to_string();
        assert!(
            error.starts_with("record 2 on in was appended at "),
            "{error}"
        );
    }
}

#[test]
fn a_time_before_the_retained_history_is_refused() {
    // The snapshot of input 4 would give the state of input 4 for any time
    // before input 5, which may be days off.
    let mut log = timed(&[1, 2, 3, 4, 5, 6, 7, 8]);
    log.floors.insert("in".to_owned(), 5);
    put_whole(
        &mut log,
        0,
        4,
        &mut stepped(COUNTER, "in", &vec![Vec::new(); 5], 5),
    );
    log.time_answer = Some(Some(5));
    let error = at_time(&log, 2).unwrap_err().to_string();
    assert!(
        error.starts_with("in no longer holds records below offset 5"),
        "{error}"
    );
    // An offset says which input, and a time after a held one is known.
    assert_eq!(at_offset(&log, 4).unwrap().state, r#"{"count":5}"#);
    log.time_answer = None;
    assert_eq!(at_time(&log, 7).unwrap().state, r#"{"count":6}"#);
    // Everything trimmed: nothing says when the last input was.
    log.floors.insert("in".to_owned(), 8);
    log.time_answer = Some(None);
    assert!(at_time(&log, 100).is_err());
    // An offset with no record under the place Felix gave says nothing.
    log.floors.insert("in".to_owned(), 5);
    log.streams.get_mut("in").unwrap().retain(|r| r.offset != 5);
    log.time_answer = Some(Some(6));
    assert!(at_time(&log, 2).is_err());
}

#[test]
fn the_components_are_those_their_sums_name() {
    let sums = include_str!("../../tests/fixtures/components/SHA256SUMS");
    let listed: BTreeMap<&str, &str> = sums
        .lines()
        .map(|l| l.split_once("  ").unwrap())
        .map(|(sum, file)| (file, sum))
        .collect();
    let built = [
        ("counter.wasm", COUNTER),
        ("counter-changed.wasm", COUNTER_CHANGED),
        ("faulty.wasm", FAULTY),
        ("join.wasm", JOIN),
        ("threshold.wasm", THRESHOLD),
        ("window.wasm", WINDOW),
        ("witness.wasm", WITNESS),
    ];
    assert_eq!(listed.len(), built.len());
    for (file, bytes) in built {
        // A module's hash is its sha256.
        assert_eq!(listed[file], module::hash(bytes), "{file}");
    }
}

#[test]
fn fx_at_takes_a_workload_and_an_offset_or_time() {
    assert_eq!(parse_workload("/proc/stats").unwrap(), "stats");
    for bad in ["/stream/in", "/proc/", "/proc/Stats", "/proc/a@1", "stats"] {
        assert!(parse_workload(bad).is_err(), "{bad}");
    }
    assert_eq!(parse_position("41").unwrap(), Target::Offset(41));
    assert_eq!(parse_position("0").unwrap(), Target::Offset(0));
    assert!(parse_position("18446744073709551616").is_err());
    let secs = |s: u64| Target::Time(s * 1_000_000);
    assert_eq!(parse_position("1970-01-01T00:00:00Z").unwrap(), secs(0));
    assert_eq!(
        parse_position("2026-10-24T14:02:00Z").unwrap(),
        secs(1_792_850_520)
    );
    assert_eq!(
        parse_position("2026-10-24T07:02:00-07:00").unwrap(),
        secs(1_792_850_520)
    );
    assert_eq!(
        parse_position("2026-10-24T15:32:00+01:30").unwrap(),
        secs(1_792_850_520)
    );
    assert_eq!(
        parse_position("2024-02-29T23:59:59Z").unwrap(),
        secs(1_709_251_199)
    );
    assert_eq!(
        parse_position("9999-12-31T23:59:59Z").unwrap(),
        secs(253_402_300_799)
    );
    assert_eq!(
        parse_position("1970-01-01T00:00:00.5Z").unwrap(),
        Target::Time(500_000)
    );
    // Below a microsecond is dropped.
    assert_eq!(
        parse_position("1970-01-01T00:00:01.123456789Z").unwrap(),
        Target::Time(1_123_456)
    );
    for bad in [
        "",
        "41x",
        "-1",
        "2026-10-24 14:02:00Z",
        "2026-10-24T14:02:00",
        "2026-10-24T14:02Z",
        "2026-10-24T24:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "1970-01-01T00:00:00+00:01",
        "2026-10-24T14:02:00+0700",
        "2026-10-24T14:02:00.Z",
        "2026-10-24T14:02:00.1234567890Z",
        "2026-10-24T14:02:00Zjunk",
        "２026-10-24T14:02:00Z",
    ] {
        assert!(parse_position(bad).is_err(), "{bad}");
    }
}
