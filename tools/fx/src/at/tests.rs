//! `fx at` against an in-memory log holding what felixd writes, with real
//! components built from felixd's example workloads (tests/fixtures).
//!
//! The ground truth for I10 is the state felixd-runtime reaches stepping
//! every input from the initial state on one instance: a deterministic
//! workload has one state after each input, so a replay from any snapshot,
//! or from the start, must reach it.

use felixd_core::merge::{self, Entry};
use std::collections::{BTreeMap, BTreeSet};

use felixd_core::output::{self, Addressed, EffectId, OutputHeader};
use felixd_core::response::{self, Outcome, Response};
use felixd_core::snapshot::{ChunkRef, SnapshotHeader};
use felixd_core::spec::{Effects, Limits, Upgrade, WorkloadState};

use super::*;
use crate::walk::tests::{MemLog, run};

const COUNTER: &[u8] = include_bytes!("../../tests/fixtures/components/counter.wasm");
const COUNTER_CHANGED: &[u8] =
    include_bytes!("../../tests/fixtures/components/counter-changed.wasm");
const WINDOW: &[u8] = include_bytes!("../../tests/fixtures/components/window.wasm");
const FAULTY: &[u8] = include_bytes!("../../tests/fixtures/components/faulty.wasm");

const ID: &str = "w";
const BASE: u64 = 1_700_000_000_000_000;

fn spec(module: &[u8], inputs: &[&str]) -> WorkloadSpec {
    WorkloadSpec {
        module: module::hash(module),
        inputs: inputs.iter().map(|s| (*s).to_owned()).collect(),
        output: names::output_stream(ID),
        snapshot_every: 1000,
        snapshot_every_ms: None,
        snapshot_every_fuel: None,
        keep_snapshots: None,
        restart_intensity: None,
        upgrades: Vec::new(),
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
    }
}

fn upgrade(at: u64, module: &[u8]) -> Upgrade {
    Upgrade {
        at,
        module: module::hash(module),
        abi: None,
        provisional: false,
        from_start: false,
    }
}

/// A log with `spec` cached for workload `ID` and `modules` in the cache.
fn log_with(spec: &WorkloadSpec, modules: &[&[u8]]) -> MemLog {
    let mut log = MemLog::default();
    log.cache.insert(ID.to_owned(), spec.encode());
    for bytes in modules {
        put_module(&mut log, bytes);
    }
    log
}

fn put_module(log: &mut MemLog, bytes: &[u8]) {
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
fn window_input(ms: u64, value: i64) -> Vec<u8> {
    let mut out = ms.to_le_bytes().to_vec();
    out.extend(value.to_le_bytes());
    out
}

/// Window inputs that open and close several windows.
fn window_inputs(n: u64) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| window_input(1_000 + i * 3_700, i as i64 * 7 - 20))
        .collect()
}

fn put_inputs(log: &mut MemLog, stream: &str, inputs: &[Vec<u8>]) {
    for (offset, payload) in inputs.iter().enumerate() {
        log.put(stream, offset as u64, payload.clone());
    }
}

fn input_of<'a>(stream: &'a str, offset: u64, payload: &'a [u8], publisher: &'a str) -> Input<'a> {
    Input {
        stream,
        incarnation: 0,
        offset,
        timestamp_micros: BASE + offset,
        key: None,
        payload,
        publisher: Some(publisher),
    }
}

/// The instance after stepping `inputs[..end]` of `stream` from the initial
/// state: the ground truth.
fn stepped(module: &[u8], stream: &str, inputs: &[Vec<u8>], end: usize) -> Workload {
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
fn put_whole(log: &mut MemLog, offset: u64, input: u64, workload: &mut Workload) {
    let chunks = workload.snapshot().unwrap();
    assert_eq!(chunks.len(), 1);
    let header = SnapshotHeader {
        input_offset: input,
        output_tail: 0,
        outstanding: 0,
    };
    log.put(
        &names::snapshot_stream(ID),
        offset,
        snapshot::encode(header, 1, &chunks[0]),
    );
}

/// Appends a chunked snapshot of `workload` taken after input `input`: its
/// chunk records from `offset`, then the manifest. Returns the next offset.
fn put_chunked(log: &mut MemLog, offset: u64, input: u64, workload: &mut Workload) -> u64 {
    let stream = names::snapshot_stream(ID);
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
            },
            epoch: 1,
        },
        chunks: refs,
        abi: None,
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
fn effects_log() -> MemLog {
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
    assert!(answered.as_input().response.is_some());
    assert!(answered.as_input().payload.is_empty());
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
fn a_provisional_upgrade_replays_like_any_other() {
    // As `felixd replay` does: no node steps its input until it is settled,
    // but a replay past it runs the new module.
    let mut spec = spec(COUNTER, &["in"]);
    let mut provisional = upgrade(12, COUNTER_CHANGED);
    provisional.provisional = true;
    spec.upgrades = vec![provisional];
    let mut log = log_with(&spec, &[COUNTER, COUNTER_CHANGED]);
    put_inputs(&mut log, "in", &vec![Vec::new(); 15]);
    assert_eq!(at_offset(&log, 14).unwrap().state, r#"{"count":18}"#);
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
fn padded(module: &[u8], len: usize) -> Vec<u8> {
    const NAME: &[u8] = b"padding";
    let leb = |mut n: usize| {
        let mut bytes = Vec::new();
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                bytes.push(byte);
                return bytes;
            }
            bytes.push(byte | 0x80);
        }
    };
    // A section id, four size bytes at this length, the name's length and
    // the name.
    let data = len - module.len() - 1 - 4 - 1 - NAME.len();
    let size = 1 + NAME.len() + data;
    let mut out = module.to_vec();
    out.push(0);
    out.extend(leb(size));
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
    // `fx at` replays records that `fx why` must be able to read too.
    assert!(crate::records::FELIXD.contains(&LINKED));
}
