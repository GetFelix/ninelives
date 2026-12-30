//! `fx what-if` against an in-memory log whose output stream holds the
//! decisions the recorded module made, written with felixd-core's encoders
//! from what felixd-runtime stepped, with real components (tests/fixtures).

use std::collections::BTreeSet;

use felixd_core::alarm::{self, Alarm};
use felixd_core::merge::{self, Entry};
use felixd_core::module;
use felixd_core::names;
use felixd_core::output::{EffectId, OutputHeader, Rejected, Requested};
use felixd_core::response::{self, Outcome, Response};
use felixd_core::spec::{Limits, SpecRecord, WorkloadSpec};
use felixd_core::whatif::ChangeKind;
use felixd_runtime::{Input, Runtime, Workload};

use super::*;
use crate::at::tests::{
    BASE, COUNTER, COUNTER_CHANGED, FAULTY, ID, JOIN, THRESHOLD, WINDOW, as_named, effects_log,
    input_of, log_with, named_log, padded, put_alarmed, put_archived, put_chunked, put_inputs,
    put_whole, raised_at, readings, set, spec, stepped, told,
};
use crate::render;
use ninelives_reader::by_call::Verdict;
use ninelives_reader::testing::{MemLog, claim, run};

/// The record the output stream holds for `decision` at `header`.
fn record(header: OutputHeader, decision: &Produced) -> Vec<u8> {
    match decision {
        Produced::Output { name, key, payload } => output::encode_addressed(
            header,
            1,
            output::Addressed {
                name,
                key: key.as_deref(),
                payload,
            },
        )
        .unwrap(),
        Produced::Rejection { code, detail } => output::encode_rejection(
            header.input_offset,
            1,
            Rejected {
                code: *code,
                detail,
            },
        ),
        Produced::Request {
            kind,
            credential,
            target,
            key,
            body,
            held,
        } => output::encode_request(
            header,
            1,
            Requested {
                kind,
                credential: credential.as_deref(),
                target: target.as_deref(),
                key: key.as_deref(),
                body,
                held: *held,
            },
        )
        .unwrap(),
    }
}

/// Steps `input` on `workload` and appends its decisions to the output
/// stream from `offset`, returning the next offset.
fn record_step(
    log: &mut MemLog,
    workload: &mut Workload,
    at: u64,
    input: Input<'_>,
    offset: u64,
) -> u64 {
    let decisions = produced(workload.step(input).unwrap());
    let mut next = offset;
    for (index, decision) in decisions.iter().enumerate() {
        let header = OutputHeader {
            input_offset: at,
            index: index as u32,
        };
        log.put(&names::output_stream(ID), next, record(header, decision));
        next += 1;
    }
    next
}

/// A log of `spec`, whose one input `in` holds `inputs`, and whose output
/// stream holds what its module decided at each of the first `recorded`.
fn recorded_log(
    spec: &WorkloadSpec,
    modules: &[&[u8]],
    inputs: &[Vec<u8>],
    recorded: usize,
) -> MemLog {
    let mut log = log_with(spec, modules);
    put_inputs(&mut log, "in", inputs);
    let mut workload = Runtime::new()
        .unwrap()
        .load(modules[0], Limits::default())
        .unwrap();
    let mut offset = 0;
    for (at, payload) in inputs.iter().take(recorded).enumerate() {
        let input = Input {
            stream: "in",
            incarnation: 0,
            offset: at as u64,
            timestamp_micros: BASE + at as u64,
            key: None,
            payload,
            publisher: Some("in-writer"),
            response: None,
            asker: None,
            step_offset: at as u64,
        };
        offset = record_step(&mut log, &mut workload, at as u64, input, offset);
    }
    log
}

fn of(bytes: &[u8]) -> Candidate {
    Candidate {
        hash: module::hash(bytes),
        bytes: bytes.to_vec(),
        set: Default::default(),
    }
}

fn options() -> Options {
    Options {
        from: Target::Offset(0),
        to: None,
        max_inputs: crate::config::MAX_INPUTS,
        calls: false,
    }
}

fn compare(log: &MemLog, module: &[u8], options: Options) -> Result<Compared> {
    run(what_if(log, ID, of(module), options))
}

fn counter_log(recorded: usize) -> MemLog {
    let spec = spec(COUNTER, &["in"]);
    recorded_log(
        &spec,
        &[COUNTER, COUNTER_CHANGED],
        &vec![Vec::new(); 15],
        recorded,
    )
}

fn changed_inputs(c: &Compared) -> Vec<u64> {
    c.report.changed.iter().map(|i| i.input_offset).collect()
}

#[test]
fn i12_the_recorded_module_changes_nothing() {
    let log = counter_log(15);
    let c = compare(&log, COUNTER, options()).unwrap();
    assert!(c.report.changed.is_empty(), "{:?}", c.report.changed);
    assert_eq!((c.report.from, c.report.end, c.report.inputs), (0, 15, 15));
    assert_eq!(c.steps, 15);
    assert_eq!(c.module, module::hash(COUNTER));
    assert_eq!(c.start, Start::Initial(Initial::NoSnapshot));
    assert!(render::whatif_text(&c, "counter.wasm").contains("every decision as recorded"));
}

#[test]
fn i12_another_module_shows_each_decision_it_makes_otherwise() {
    // counter-changed counts by two once the count reaches ten: inputs 10 to
    // 14 decide otherwise.
    let log = counter_log(15);
    let c = compare(&log, COUNTER_CHANGED, options()).unwrap();
    assert_eq!(changed_inputs(&c), vec![10, 11, 12, 13, 14]);
    let first = &c.report.changed[0].changes[0];
    assert_eq!(first.kind(), ChangeKind::Changed);
    assert_eq!(
        first.recorded,
        Some(Produced::unnamed(11u64.to_be_bytes().to_vec()))
    );
    assert_eq!(
        first.candidate,
        Some(Produced::unnamed(12u64.to_be_bytes().to_vec()))
    );
    assert_eq!(c.report.total().changed, 5);

    let text = render::whatif_text(&c, "counter-changed.wasm");
    assert!(
        text.contains("inputs 0 below 15: 15 inputs, 5 with a changed decision; 5 changed"),
        "{text}"
    );
    assert!(text.contains("input 10 output 0: changed"), "{text}");
    let json: serde_json::Value =
        serde_json::from_str(&render::whatif_json(&c, "counter-changed.wasm")).unwrap();
    assert_eq!(json["complete"], true);
    assert_eq!(json["module"], module::hash(COUNTER_CHANGED));
    assert_eq!(json["inputs_run"], 15);
}

/// The counter with the calls of two people as its inputs, one of them sent
/// again. What it decides differently is told once for each call.
#[test]
fn a_what_if_is_told_call_by_call() {
    let call = |id: usize| {
        let head = format!(r#"{{"call":1,"id":"c{id}","what":"c:counter/add@1","by":1}}"#);
        [&(head.len() as u32).to_be_bytes()[..], head.as_bytes()].concat()
    };
    let mut inputs: Vec<Vec<u8>> = (0..12).map(call).collect();
    inputs.push(call(11));
    inputs.push(b"no call".to_vec());
    let spec = spec(COUNTER, &["in"]);
    let log = recorded_log(&spec, &[COUNTER, COUNTER_CHANGED], &inputs, inputs.len());
    let by_call = Options {
        calls: true,
        ..options()
    };

    let same = compare(&log, COUNTER, by_call).unwrap();
    let calls = same.calls.as_ref().unwrap();
    assert_eq!((calls.calls.len(), calls.count(Verdict::Same)), (12, 12));
    assert_eq!((calls.between, calls.between_changed), (1, 0));
    let text = render::whatif_text(&same, "counter.wasm");
    let line = "12 calls: 12 decided the same, 0 decided differently, 0 can't be told, 0 failed\n";
    assert!(text.contains(line), "{text}");

    let other = compare(&log, COUNTER_CHANGED, by_call).unwrap();
    let calls = other.calls.as_ref().unwrap();
    let different = calls
        .calls
        .iter()
        .filter(|c| c.verdict == Verdict::Different);
    let different: Vec<&[u64]> = different.map(|c| &c.inputs[..]).collect();
    assert_eq!(different, [&[10][..], &[11, 12]]);
    assert_eq!((calls.between, calls.between_changed), (1, 1));
    let text = render::whatif_text(&other, "changed.wasm");
    assert!(
        text.contains("from p/in-writer, c:counter/add@1: decided differently"),
        "{text}"
    );
    assert!(
        !text.contains(" output 0: changed"),
        "calls in place of inputs: {text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&render::whatif_json(&other, "changed.wasm")).unwrap();
    assert_eq!(json["calls"]["count"], 12);
    assert_eq!(json["calls"]["listed"][0]["verdict"], "different");
    assert!(json["changes"].is_array(), "the inputs are still there");

    // From a later input on, the calls before it are left out.
    let late = Options {
        from: Target::Offset(10),
        ..by_call
    };
    let late = compare(&log, COUNTER, late).unwrap().calls.unwrap();
    assert_eq!((late.calls.len(), late.earlier), (2, 10));
    assert!(compare(&log, COUNTER, options()).unwrap().calls.is_none());
}

#[test]
fn from_and_to_bound_the_comparison() {
    let log = counter_log(15);
    let mut bounded = options();
    bounded.from = Target::Offset(12);
    bounded.to = Some(Target::Offset(13));
    let c = compare(&log, COUNTER_CHANGED, bounded).unwrap();
    assert_eq!((c.report.from, c.report.end), (12, 14));
    assert_eq!(changed_inputs(&c), vec![12, 13]);
    // With no snapshot, the inputs before `from` still run to build the state.
    assert_eq!(c.steps, 14);

    let mut by_time = options();
    by_time.from = Target::Time(BASE + 12);
    let c = compare(&log, COUNTER_CHANGED, by_time).unwrap();
    assert_eq!(c.report.from, 12);
}

#[test]
fn it_stops_at_the_last_input_with_a_recorded_decision() {
    // The workload has not decided past input 9 yet.
    let log = counter_log(10);
    let c = compare(&log, COUNTER_CHANGED, options()).unwrap();
    assert_eq!(c.report.end, 10);
    assert!(c.report.changed.is_empty());
}

#[test]
fn a_to_past_the_last_recorded_decision_says_where_it_stopped() {
    let log = counter_log(10);
    let mut past = options();
    past.to = Some(Target::Offset(13));
    let c = compare(&log, COUNTER_CHANGED, past).unwrap();
    assert_eq!((c.report.end, c.asked_end), (10, Some(14)));
    let text = render::whatif_text(&c, "counter-changed.wasm");
    assert!(
        text.contains(
            "stopped at input 9, the last with a recorded decision; --to asked for input 13"
        ),
        "{text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&render::whatif_json(&c, "counter-changed.wasm")).unwrap();
    assert_eq!(json["to_asked"], 13);

    // A --to inside the recorded decisions, or none at all, says nothing.
    let mut inside = options();
    inside.to = Some(Target::Offset(5));
    let c = compare(&log, COUNTER_CHANGED, inside).unwrap();
    assert_eq!(c.asked_end, None);
    assert!(!render::whatif_text(&c, "x").contains("stopped at"));
    let c = compare(&log, COUNTER_CHANGED, options()).unwrap();
    assert_eq!(c.asked_end, None);
    let json: serde_json::Value = serde_json::from_str(&render::whatif_json(&c, "x")).unwrap();
    assert_eq!(json["to_asked"], serde_json::Value::Null);
}

#[test]
fn a_what_if_that_compares_nothing_fails() {
    let error =
        |log: &MemLog, o: Options| format!("{:#}", compare(log, COUNTER_CHANGED, o).unwrap_err());
    // --from past the end of the input stream.
    let log = counter_log(15);
    let mut past = options();
    past.from = Target::Offset(40);
    assert!(error(&log, past).contains("no input at or after --from 40"));
    // --from past the last recorded decision.
    let decided = counter_log(10);
    let mut after = options();
    after.from = Target::Offset(12);
    assert!(
        error(&decided, after).contains("last recorded decision is for input 9, below --from 12")
    );
    // --to before --from.
    let mut backwards = options();
    backwards.from = Target::Offset(8);
    backwards.to = Some(Target::Offset(3));
    assert!(error(&log, backwards).contains("--to ends the comparison at or before --from 8"));
    // A workload that has decided nothing yet.
    let none = counter_log(0);
    assert!(error(&none, options()).contains("no decision is recorded"));
}

/// `threshold` over inputs its limit changed among, with what it decided, and a
/// snapshot of input 3, on either side of which 85 is judged differently.
fn threshold_log() -> MemLog {
    let spec = raised_at(3);
    // Input 2 leaves it past its limit, so the state handed over at 3 decides
    // that 3 is the end of an alert.
    let inputs = readings(&[70, 85, 85, 85, 70, 85, 95]);
    let mut log = log_with(&spec, &[THRESHOLD]);
    put_inputs(&mut log, "in", &inputs);
    let runtime = Runtime::new().unwrap();
    let under = |limit| {
        let settings = told(set(&[("above", limit)]));
        runtime.load_with(THRESHOLD, Limits::default(), &settings)
    };
    let mut owner = under("80").unwrap();
    let mut offset = 0;
    for (at, payload) in inputs.iter().enumerate() {
        if at == 3 {
            let state = owner.snapshot().unwrap();
            let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
            owner = under("90").unwrap();
            owner.restore(&state).unwrap();
        }
        let input = input_of("in", at as u64, payload, "in-writer");
        offset = record_step(&mut log, &mut owner, at as u64, input, offset);
        if at == 3 {
            put_chunked(&mut log, 0, 3, &mut owner);
        }
    }
    // The alert of input 1, its end, and the alert of input 6.
    assert_eq!(offset, 3);
    log
}

#[test]
fn i12_another_module_is_compared_under_the_recorded_settings() {
    // The same code under another hash decides as recorded, over the change of
    // the limit and from a snapshot after it.
    let log = threshold_log();
    let other = padded(THRESHOLD, THRESHOLD.len() + 64);
    let whole = compare(&log, &other, options()).unwrap();
    assert_eq!(whole.start, Start::Initial(Initial::NoSnapshot));
    let late = Options {
        from: Target::Offset(4),
        ..options()
    };
    let late = compare(&log, &other, late).unwrap();
    assert_eq!(late.start.snapshot().map(|h| h.input_offset), Some(3));
    for c in [whole, late] {
        assert!(c.report.changed.is_empty(), "{:?}", c.report.changed);
        assert_eq!(c.report.end, 7);
    }
}

#[test]
fn a_changed_setting_is_tried_on_every_input() {
    // The recorded limits were 80 and, from input 3 on, 90.
    let log = threshold_log();
    let tried = |limit: &str| {
        let mut own = run(candidate(&log, ID, None)).unwrap();
        assert_eq!(own.bytes, THRESHOLD);
        own.set = set(&[("above", limit)]);
        run(what_if(&log, ID, own, options())).unwrap()
    };
    // At 90 from the start, 85 is no alert: the first one and its end are gone.
    let mut c = tried("90");
    assert_eq!(c.start, Start::Initial(Initial::NoSnapshot));
    assert_eq!(changed_inputs(&c), [1, 3]);
    let text = render::whatif_text(&c, "/proc/x");
    assert!(text.contains("with above=90"), "{text}");
    // Only the outputs of one name, and none has another.
    only(&mut c, "nothing");
    assert!(c.report.changed.is_empty());
    let text = render::whatif_text(&c, "/proc/x");
    assert!(text.contains("every nothing as recorded"), "{text}");
    assert_eq!(changed_inputs(&tried("80")), [3, 4, 5, 6]);
}

#[test]
fn i12_another_module_is_compared_under_the_recorded_names() {
    let mut log = named_log();
    let mut offset = 0;
    let recorded = &mut log;
    as_named(|at, owner, input| offset = record_step(recorded, owner, at, input, offset));
    // One record of `a` had something to add, and so had one of `b`.
    assert_eq!(offset, 2);
    let c = compare(&log, &padded(JOIN, JOIN.len() + 64), options()).unwrap();
    assert!(c.report.changed.is_empty(), "{:?}", c.report.changed);
    // The last step only adds what `a` said, so the last decision is of step 4.
    assert_eq!(c.report.end, 5);
    // A module that takes no names can't tell its streams apart.
    let error = compare(&log, THRESHOLD, options()).unwrap_err();
    assert!(error.to_string().contains("which takes none"), "{error}");
}

#[test]
fn it_starts_from_an_archived_snapshot_when_that_is_the_nearest() {
    let mut log = counter_log(15);
    let inputs = vec![Vec::new(); 15];
    put_archived(&mut log, 8, &mut stepped(COUNTER, "in", &inputs, 9));
    let mut late = options();
    late.from = Target::Offset(9);
    let c = compare(&log, COUNTER_CHANGED, late).unwrap();
    assert_eq!(c.start.snapshot().map(|h| h.input_offset), Some(8));
    assert_eq!(changed_inputs(&c), vec![10, 11, 12, 13, 14]);
}

/// Every spec a claim names is judged by, not only the first.
#[test]
fn a_spec_above_the_level_fx_reads_is_not_compared() {
    let mut log = counter_log(15);
    assert!(compare(&log, COUNTER_CHANGED, options()).is_ok());
    let mut above = spec(COUNTER, &["in"]);
    above.reads = felixd_core::node::READS + 1;
    let out = names::output_stream(ID);
    let next = log.streams[&out].len() as u64;
    log.put(names::SPECS, 0, SpecRecord::new(ID, above.clone()).encode());
    log.put(&out, next, claim(2, Some(0), "node-1"));
    let error = compare(&log, COUNTER_CHANGED, options()).unwrap_err();
    assert!(error.to_string().ends_with("use a newer fx"), "{error}");
    let mut log = counter_log(15);
    log.cache.insert(ID.to_owned(), above.encode());
    let error = compare(&log, COUNTER_CHANGED, options()).unwrap_err();
    assert!(error.to_string().ends_with("use a newer fx"), "{error}");
}

#[test]
fn a_module_that_takes_no_settings_is_not_compared_without_them() {
    let error = compare(&threshold_log(), COUNTER, options()).unwrap_err();
    assert!(error.to_string().contains("takes none"), "{error}");
}

#[test]
fn it_starts_from_a_snapshot_the_module_can_read() {
    let mut log = counter_log(15);
    let inputs = vec![Vec::new(); 15];
    put_whole(&mut log, 0, 8, &mut stepped(COUNTER, "in", &inputs, 9));
    let mut late = options();
    late.from = Target::Offset(9);
    let c = compare(&log, COUNTER_CHANGED, late).unwrap();
    assert_eq!(c.start.snapshot().map(|h| h.input_offset), Some(8));
    assert_eq!(c.steps, 6);
    assert_eq!(changed_inputs(&c), vec![10, 11, 12, 13, 14]);
}

#[test]
fn a_module_that_cannot_read_the_snapshots_starts_from_the_initial_state() {
    let mut log = counter_log(15);
    let inputs = vec![Vec::new(); 15];
    put_whole(&mut log, 0, 8, &mut stepped(COUNTER, "in", &inputs, 9));
    let mut late = options();
    late.from = Target::Offset(9);
    let c = compare(&log, WINDOW, late).unwrap();
    assert!(
        matches!(c.start, Start::Initial(Initial::Unreadable(_))),
        "{}",
        c.start
    );
    assert_eq!(c.steps, 15);
    // window takes 16 bytes and rejects each empty input.
    assert_eq!(changed_inputs(&c), vec![9, 10, 11, 12, 13, 14]);
}

#[test]
fn i11_a_what_if_over_max_inputs_runs_nothing() {
    let log = counter_log(15);
    let mut capped = options();
    capped.max_inputs = 4;
    let error = compare(&log, COUNTER_CHANGED, capped)
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "this replay would run 15 inputs from the initial state, more than --max-inputs 4"
    );
}

#[test]
fn a_module_named_by_hash_comes_from_the_cache_checked() {
    let log = counter_log(15);
    let found = run(candidate(
        &log,
        "stats",
        Some(&module::hash(COUNTER_CHANGED)),
    ))
    .unwrap();
    assert_eq!(found.bytes, COUNTER_CHANGED);
    let missing = run(candidate(&log, "stats", Some(&"0".repeat(64))))
        .err()
        .unwrap()
        .to_string();
    assert!(missing.contains("not in the modules cache"), "{missing}");
    assert!(is_hash(&"a".repeat(64)));
    assert!(!is_hash("policy.wasm"));
    assert!(!is_hash(&"A".repeat(64)));
}

#[test]
fn a_component_file_is_read_and_hashed() {
    let dir = std::env::temp_dir().join(format!("fx-whatif-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("counter.wasm");
    std::fs::write(&path, COUNTER).unwrap();
    let read = read_file(path.to_str().unwrap()).unwrap();
    assert_eq!(read.hash, module::hash(COUNTER));
    let error = read_file(dir.join("none.wasm").to_str().unwrap())
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("give the sha256"), "{error}");
}

enum Given {
    In(u64),
    Answer,
}

#[test]
fn effects_are_record_only() {
    // faulty asked for an effect at merge step 1 and its answer came at step
    // 2. Run as recorded, the module asks the same request and steps the
    // recorded answer. counter never asks, so the answer is withheld.
    let mut log = effects_log();
    let responses = names::response_stream(ID);
    let answer = match felixd_core::response::decode(&log.streams[&responses][2].payload).unwrap() {
        felixd_core::response::Record::Response { response, .. } => response,
        _ => panic!("the answer"),
    };
    let spec = WorkloadSpec::decode(&log.cache[ID]).unwrap();
    let mut workload = Runtime::new()
        .unwrap()
        .load(FAULTY, Limits::default())
        .unwrap();
    workload.set_effects(spec.effects.clone());
    let inputs = [&b"chunks:1"[..], b"request", b"touch:0"];
    let mut offset = 0;
    let steps = [
        (0u64, Given::In(0)),
        (1, Given::In(1)),
        (2, Given::Answer),
        (3, Given::In(2)),
    ];
    for (step, given) in steps {
        let input = match given {
            Given::In(n) => Input {
                stream: "in",
                incarnation: 0,
                offset: n,
                timestamp_micros: BASE + step,
                key: None,
                payload: inputs[n as usize],
                publisher: Some("in-writer"),
                response: None,
                asker: None,
                step_offset: step,
            },
            Given::Answer => Input {
                stream: &responses,
                incarnation: 0,
                offset: 2,
                timestamp_micros: BASE + step,
                key: None,
                payload: &[],
                publisher: None,
                response: Some(&answer),
                asker: None,
                step_offset: step,
            },
        };
        offset = record_step(&mut log, &mut workload, step, input, offset);
    }

    let same = compare(&log, FAULTY, options()).unwrap();
    assert!(same.report.changed.is_empty(), "{:?}", same.report.changed);
    assert!(same.report.withheld.is_empty());

    let other = compare(&log, COUNTER, options()).unwrap();
    assert_eq!(other.report.withheld.len(), 1);
    assert_eq!(other.report.withheld[0].merge_offset, 2);
    let text = render::whatif_text(&other, "counter.wasm");
    assert!(text.contains("recorded responses withheld"), "{text}");
    let asked = other
        .report
        .changed
        .iter()
        .find(|i| i.input_offset == 1)
        .expect("the request is not asked");
    assert!(
        asked
            .changes
            .iter()
            .any(|c| c.kind() == ChangeKind::Changed || c.kind() == ChangeKind::Removed),
        "{:?}",
        asked.changes
    );
}

#[test]
fn i2_decisions_are_printed_escaped() {
    let spec = spec(FAULTY, &["in"]);
    let inputs = vec![b"\x1b]52;c;x\x07\x1b[2J\xe2\x80\xae".to_vec()];
    let log = recorded_log(&spec, &[FAULTY, COUNTER], &inputs, 1);
    let c = compare(&log, COUNTER, options()).unwrap();
    assert_eq!(c.report.changed.len(), 1);
    let text = render::whatif_text(&c, "c\x1b[31m.wasm");
    assert!(
        text.bytes()
            .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)),
        "{text}"
    );
    let json = render::whatif_json(&c, "c\x1b[31m.wasm");
    assert!(json.is_ascii() && !json.contains('\u{1b}'), "{json}");
}

#[test]
fn a_long_report_lists_the_first_inputs_and_counts_the_rest() {
    let n = render::LISTED + 25;
    let spec = spec(COUNTER, &["in"]);
    let inputs = vec![Vec::new(); n];
    let log = recorded_log(&spec, &[COUNTER, WINDOW], &inputs, n);
    let c = compare(&log, WINDOW, options()).unwrap();
    assert_eq!(c.report.changed.len(), n);
    let text = render::whatif_text(&c, "window.wasm");
    assert!(
        text.contains("and 25 more changed inputs, not listed"),
        "{text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&render::whatif_json(&c, "window.wasm")).unwrap();
    assert_eq!(json["changes"].as_array().unwrap().len(), render::LISTED);
    assert_eq!(json["not_listed"]["changes"], 25);
}

/// The payload that has the fixture ask to be woken at `due`.
fn wake_at(due: u64) -> Vec<u8> {
    let mut payload = format!("request:{}::", alarm::KIND).into_bytes();
    payload.extend(due.to_be_bytes());
    payload
}

/// A log whose owner set an alarm, replaced it, and read the firing of each.
/// The first had crossed the step that replaced it, so it was given to no
/// step.
fn alarm_log() -> (MemLog, Workload) {
    let mut spec = spec(FAULTY, &["in"]);
    spec.effects.kinds = BTreeSet::from([alarm::KIND.to_owned()]);
    let mut log = log_with(&spec, &[FAULTY]);
    let inputs = [b"chunks:1".to_vec(), wake_at(BASE), wake_at(BASE + 1)];
    put_inputs(&mut log, "in", &inputs);
    let set = |input_offset| EffectId {
        header: OutputHeader {
            input_offset,
            index: 0,
        },
        epoch: 1,
    };
    let firings = [1, 2].map(|input_offset| Response {
        request: set(input_offset),
        outcome: Outcome::Fired { at: BASE + 5 },
    });
    let responses = names::response_stream(ID);
    for (offset, firing) in (0..).zip(&firings) {
        log.put(&responses, offset, response::encode(1, firing));
    }
    let mut next = vec![0u64; 2];
    let order = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1)];
    for (at, (input, offset)) in (0..).zip(order) {
        let entry = Entry {
            input,
            offset,
            timestamp_micros: BASE + at,
        };
        let entry = merge::encode_entry(1, entry, &mut next);
        log.put(&names::merge_stream(ID), at, entry);
    }
    let runtime = Runtime::new().unwrap();
    let mut owner = runtime.load(FAULTY, Limits::default()).unwrap();
    owner.set_effects(spec.effects.clone());
    let input = |stream, at: u64, payload, response| Input {
        stream,
        incarnation: 0,
        offset: at,
        timestamp_micros: BASE + at,
        key: None,
        payload,
        publisher: Some("in-writer"),
        response,
        asker: None,
        step_offset: at,
    };
    let mut written = 0;
    for (at, payload) in (0..).zip(&inputs) {
        let step = input("in", at, payload, None);
        written = record_step(&mut log, &mut owner, at, step, written);
    }
    let step = input(&responses, 1, b"", Some(&firings[1]));
    let fired = Input {
        publisher: None,
        timestamp_micros: BASE + 4,
        ..step
    };
    record_step(&mut log, &mut owner, 4, fired, written);
    (log, owner)
}

#[test]
fn i10_a_firing_that_crossed_its_replacement_is_not_stepped() {
    let (log, _) = alarm_log();
    let c = compare(&log, FAULTY, options()).unwrap();
    assert!(c.report.changed.is_empty(), "{:?}", c.report.changed);
    assert_eq!((c.steps, c.report.end), (5, 5));
}

#[test]
fn i10_a_restored_snapshot_carries_its_alarm() {
    let (mut log, mut owner) = alarm_log();
    let set = Alarm {
        request: OutputHeader {
            input_offset: 2,
            index: 0,
        },
        due: BASE + 1,
    };
    // Neither the alarms nor the firings change the fixture's state.
    put_alarmed(&mut log, 0, 2, &mut owner, set);
    let late = Options {
        from: Target::Offset(3),
        ..options()
    };
    let c = compare(&log, FAULTY, late).unwrap();
    assert_eq!(c.start.snapshot().and_then(|h| h.alarm), Some(set));
    assert!(c.report.changed.is_empty(), "{:?}", c.report.changed);
}

#[test]
fn a_restored_snapshot_carries_its_outstanding_requests() {
    // At a bound of one outstanding request, a snapshot taken with one
    // outstanding holds the next request. The module restored from it must
    // hold it too, or it decides otherwise than the owner did.
    let mut spec = spec(FAULTY, &["in"]);
    spec.effects = felixd_core::spec::Effects {
        kinds: std::collections::BTreeSet::from(["felixd:http/fetch@0.1.0".to_owned()]),
        credentials: std::collections::BTreeSet::new(),
        max_outstanding: Some(1),
    };
    let mut log = log_with(&spec, &[FAULTY]);
    let inputs = vec![b"chunks:1".to_vec(), b"request".to_vec()];
    put_inputs(&mut log, "in", &inputs);
    // Binding effects merges the input with the response stream.
    let mut next_of = vec![0u64; 2];
    for n in 0..2u64 {
        let entry = felixd_core::merge::Entry {
            input: 0,
            offset: n,
            timestamp_micros: BASE + n,
        };
        log.put(
            &names::merge_stream(ID),
            n,
            felixd_core::merge::encode_entry(1, entry, &mut next_of),
        );
    }
    let runtime = Runtime::new().unwrap();
    let mut owner = runtime.load(FAULTY, Limits::default()).unwrap();
    owner.set_effects(spec.effects.clone());
    let input = |n: usize| Input {
        stream: "in",
        incarnation: 0,
        offset: n as u64,
        timestamp_micros: BASE + n as u64,
        key: None,
        payload: &inputs[n],
        publisher: Some("in-writer"),
        response: None,
        asker: None,
        step_offset: n as u64,
    };
    let next = record_step(&mut log, &mut owner, 0, input(0), 0);
    // A snapshot of input 0 taken with one request outstanding.
    let stream = names::snapshot_stream(ID);
    let chunks = owner.snapshot().unwrap();
    let mut refs = Vec::new();
    for (n, chunk) in chunks.iter().enumerate() {
        let sha = felixd_core::snapshot::sha256(chunk);
        log.put(
            &stream,
            n as u64,
            felixd_core::snapshot::encode_chunk(1, &sha, chunk),
        );
        refs.push(felixd_core::snapshot::ChunkRef {
            sha256: sha,
            offset: n as u64,
        });
    }
    let header = felixd_core::snapshot::SnapshotHeader {
        input_offset: 0,
        output_tail: next,
        outstanding: 1,
        alarm: None,
    };
    let manifest = felixd_core::snapshot::Manifest {
        taken: felixd_core::snapshot::Taken { header, epoch: 1 },
        chunks: refs,
        abi: None,
        addresses: Vec::new(),
    };
    log.put(
        &stream,
        chunks.len() as u64,
        felixd_core::snapshot::encode_manifest(&manifest),
    );
    owner.set_outstanding(1);
    record_step(&mut log, &mut owner, 1, input(1), next);
    let held = log.streams[&names::output_stream(ID)]
        .last()
        .unwrap()
        .clone();
    assert!(
        matches!(
            Produced::of(&output::decode(&held.payload).unwrap()),
            Some(Produced::Request { held: true, .. })
        ),
        "the owner held the request"
    );

    let mut late = options();
    late.from = Target::Offset(1);
    let c = compare(&log, FAULTY, late).unwrap();
    assert_eq!(c.start.snapshot().map(|h| h.outstanding), Some(1));
    assert!(c.report.changed.is_empty(), "{:?}", c.report.changed);
}
