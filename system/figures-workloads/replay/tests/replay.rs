//! Runs both built modules in felixd's runtime, at the release that fx links:
//! each writes what the library's functions give, does so again from any
//! snapshot, and stays within felixd's limits for a small cluster.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use felixd_core::guest_settings::GuestSettings;
use felixd_core::output::{EffectId, OutputHeader};
use felixd_core::response::{Outcome, Response};
use felixd_core::spec::Effects;
use felixd_runtime::{Compiled, Emit, Input, Limits, LoadError, Runtime, Stepped, Workload};
use nl_figures::history::History;
use nl_figures::report::{self, Report, principal};
use nl_figures::watch::{Alerts, DECISIONS};
use nl_figures::{Figure, Figures, place};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const ALARM: &str = "felixd:time/alarm@0.1.0";
/// 2026-12-24 21:00 UTC.
const T: u64 = 1_798_146_000_000;

/// The runtime with both components, built and compiled once.
fn built() -> &'static (Runtime, BTreeMap<&'static str, Compiled>) {
    static BUILT: OnceLock<(Runtime, BTreeMap<&str, Compiled>)> = OnceLock::new();
    BUILT.get_or_init(|| {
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
            .args(["-p", "nl-figures-workload", "-p", "nl-alerts-workload"])
            .arg("--target-dir")
            .arg(&target)
            .status()
            .expect("run cargo to build the modules");
        assert!(status.success(), "building the modules failed");
        let runtime = Runtime::new().unwrap();
        let component = |name| {
            let file = format!("wasm32-unknown-unknown/release/nl_{name}_workload.wasm");
            let core = std::fs::read(target.join(file)).expect("read the built module");
            let component = wit_component::ComponentEncoder::default()
                .module(&core)
                .expect("a workload module")
                .validate(true)
                .encode()
                .expect("wrap the module as a component");
            (name, runtime.compile(&component).unwrap())
        };
        let compiled = ["figures", "alerts"].map(component).into();
        (runtime, compiled)
    })
}

fn load_with(name: &str, set: &[(&str, &str)]) -> Result<Workload, LoadError> {
    let (runtime, compiled) = built();
    let set = set.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
    let set = GuestSettings::try_from(set.collect::<BTreeMap<_, _>>()).unwrap();
    runtime.instantiate(&compiled[name], Limits::default(), &set.into())
}

fn load(name: &str) -> Workload {
    let mut workload = load_with(name, &[("issuer", ISSUER)]).unwrap();
    if name == "alerts" {
        workload.set_effects(Effects {
            kinds: [ALARM.to_owned()].into(),
            ..Effects::default()
        });
    }
    workload
}

/// One record that a workload reads.
#[derive(Clone)]
struct Record {
    stream: &'static str,
    at: u64,
    key: Option<Vec<u8>>,
    payload: Vec<u8>,
    publisher: Option<String>,
}

fn reported(machine: &str, at: u64, node: u64, vms: &[(&str, u64)]) -> Record {
    let cpu = |value| {
        let mut out = Figures::default();
        out.set(Figure::Cpu, Some(value));
        out.set(Figure::Rx, Some(value * 1000));
        out
    };
    let report = Report {
        machine: machine.to_owned(),
        incarnation: INC.to_owned(),
        boot: "b".to_owned(),
        up_ms: at - T + 1,
        span_ms: 10_000,
        ago_ms: 0,
        node: cpu(node),
        vms: vms
            .iter()
            .map(|(n, v)| ((*n).to_owned(), cpu(*v)))
            .collect(),
        services: BTreeMap::new(),
    };
    Record {
        stream: report::STREAM,
        at,
        key: None,
        payload: report.write().unwrap(),
        publisher: principal(ISSUER, machine, INC),
    }
}

fn placed(name: &str, at: u64, value: Option<Value>) -> Record {
    Record {
        stream: place::STREAM,
        at,
        key: Some(format!("vm/{name}").into_bytes()),
        payload: value
            .map(|v| v.to_string().into_bytes())
            .unwrap_or_default(),
        publisher: None,
    }
}

fn rule(name: &str, at: u64, who: &str, body: Value) -> Record {
    let decision = json!({"format": 1, "request": 3, "id": format!("alert/{name}"),
        "requester": who, "reads": 14, "outcome": "granted",
        "type": "ninelives:alert/set@1", "key": name, "body": body});
    Record {
        stream: DECISIONS,
        at,
        key: Some(format!("alert/{name}").into_bytes()),
        payload: decision.to_string().into_bytes(),
        publisher: None,
    }
}

/// Two machines, one of which is off for a while, and a VM that moves.
fn records() -> Vec<Record> {
    let vm = |host: &str| Some(json!({"format": 1, "host": host, "owner": "ann", "made": 7}));
    let mut all = vec![
        rule(
            "off",
            T,
            "op",
            json!({"of": "node/*", "figure": "quiet", "above": 60, "tell": "oncall"}),
        ),
        rule(
            "busy",
            T,
            "ann",
            json!({"of": "vm/*", "figure": "cpu", "above": 900, "for_s": 20, "tell": "ann"}),
        ),
        placed("shop", T + 1, vm("a")),
    ];
    for n in 1..=800u64 {
        let at = T + n * 10_000;
        if n == 400 {
            all.push(placed("shop", at - 1, vm("b")));
        }
        if n == 700 {
            all.push(placed("shop", at - 1, None));
        }
        let shop = if n / 60 % 2 == 1 { 990 } else { 10 };
        all.push(reported("a", at, n, &[("shop", shop)]));
        if !(100..160).contains(&n) {
            all.push(reported("b", at + 7, n * 3 % 1000, &[("shop", shop)]));
        }
        if n % 200 == 0 {
            // From somebody else, and one that isn't a report.
            let mut false_one = reported("a", at + 8, 1000, &[]);
            false_one.publisher = principal(ISSUER, "b", INC);
            all.push(false_one);
            let mut none = reported("b", at + 9, 0, &[]);
            none.payload = b"{".to_vec();
            all.push(none);
        }
    }
    all
}

/// An output as its name, key and value, or the time an alarm is set to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Out {
    Record(String, String, String),
    Alarm(u64),
    Rejected(u32, String),
}

/// The answer to the one request that is out. Which one that is, the workloads
/// don't ask.
fn answer(outcome: Outcome) -> Response {
    let header = OutputHeader {
        input_offset: 0,
        index: 0,
    };
    Response {
        request: EffectId { header, epoch: 1 },
        outcome,
    }
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

fn outputs(stepped: Stepped) -> Vec<Out> {
    match stepped {
        Stepped::Outputs(all) => all
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => Out::Record(o.name, text(o.key.unwrap()), text(o.payload)),
                Emit::Request(r) => {
                    assert_eq!(r.kind, ALARM);
                    let micros = u64::from_be_bytes(r.body.try_into().unwrap());
                    assert_eq!(micros % 1000, 0);
                    Out::Alarm(micros / 1000)
                }
            })
            .collect(),
        Stepped::Rejected { code, detail } => vec![Out::Rejected(code, detail)],
    }
}

/// Runs `name` over the records, with felixd's part of the alarm played here,
/// and from a snapshot in a new instance after every `restart` records. Gives
/// what it wrote, its last snapshot and the most fuel that a step took.
fn run(name: &str, records: &[Record], restart: Option<usize>) -> (Vec<Out>, Vec<Vec<u8>>, u64) {
    let mut workload = load(name);
    let mut out = Vec::new();
    let mut alarm: Option<u64> = None;
    let mut offset = 0;
    let mut fuel = 0;
    let mut most = |workload: &Workload| fuel = workload.step_fuel().max(fuel);
    for (n, record) in records.iter().enumerate() {
        while let Some(due) = alarm.filter(|due| *due <= record.at) {
            let response = answer(Outcome::Ok((due * 1000).to_be_bytes().to_vec()));
            let input = Input {
                stream: "wl.alerts.resp",
                incarnation: 0,
                offset,
                timestamp_micros: due * 1000,
                key: None,
                payload: b"",
                publisher: None,
                response: Some(&response),
                asker: None,
                step_offset: offset,
            };
            let step = outputs(workload.step(input).unwrap());
            most(&workload);
            offset += 1;
            alarm = step.iter().find_map(alarm_of);
            out.extend(step);
        }
        let input = Input {
            stream: record.stream,
            incarnation: 0,
            offset,
            timestamp_micros: record.at * 1000,
            key: record.key.as_deref(),
            payload: &record.payload,
            publisher: record.publisher.as_deref(),
            response: None,
            asker: None,
            step_offset: offset,
        };
        let step = outputs(workload.step(input).unwrap());
        most(&workload);
        offset += 1;
        alarm = step.iter().find_map(alarm_of).or(alarm);
        out.extend(step);
        if restart.is_some_and(|every| n % every == every - 1) {
            let chunks = workload.snapshot().unwrap();
            workload = load(name);
            let chunks: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
            workload.restore(&chunks).unwrap();
        }
    }
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(seen["format"], 1);
    (out, workload.snapshot().unwrap(), fuel)
}

fn alarm_of(out: &Out) -> Option<u64> {
    match out {
        Out::Alarm(at) => Some(*at),
        _ => None,
    }
}

#[test]
fn the_history_is_what_the_library_folds() {
    let records: Vec<Record> = records().into_iter().skip(2).collect();
    let (out, state, fuel) = run("figures", &records, None);
    let mut history = History::default();
    let mut want = Vec::new();
    for r in &records {
        let key = r.key.clone().unwrap_or_default();
        let publisher = r.publisher.clone().unwrap_or_default();
        let step = match r.stream {
            place::STREAM => history.placed(&key, &r.payload).unwrap(),
            _ => match history.reported(&r.payload, ISSUER, &publisher, r.at) {
                Ok(out) => out,
                Err(no) => {
                    want.push(Out::Rejected(1, no.word().to_owned()));
                    continue;
                }
            },
        };
        want.extend(
            step.into_iter()
                .map(|o| Out::Record("out".to_owned(), o.key, o.value.unwrap_or_default())),
        );
    }
    assert!(out == want);
    assert_eq!(state, nl_figures::state::write(&history).unwrap());
    assert_eq!(
        out.iter()
            .filter(|o| matches!(o, Out::Rejected(..)))
            .count(),
        8
    );
    for restart in [1000, 37] {
        let again = run("figures", &records, Some(restart));
        assert!((&out, &state) == (&again.0, &again.1), "{restart}");
    }
    eprintln!("figures: at most {fuel} fuel for a step");
    assert!(fuel < Limits::default().fuel_per_call / 5);
}

#[test]
fn the_alerts_come_and_go() {
    let (out, state, fuel) = run("alerts", &records(), None);
    let of = |name: &str| {
        let mut all = Vec::new();
        for o in &out {
            if let Out::Record(n, key, value) = o
                && n == name
            {
                let value = serde_json::from_str(value).unwrap_or(Value::Null);
                all.push((key.as_str(), value));
            }
        }
        all
    };
    let off: Vec<_> = of("out")
        .into_iter()
        .filter(|(_, v)| v["rule"] == "off")
        .collect();
    let words: Vec<_> = off
        .iter()
        .map(|(k, v)| (*k, v["event"].as_str().unwrap()))
        .collect();
    assert_eq!(
        words,
        [("op/off/node/b", "start"), ("op/off/node/b", "end")]
    );
    // Its last report was the 99th, and it is quiet for a minute later.
    assert_eq!(off[0].1["at"], json!(T + 990_000 + 7 + 60_000));
    // Over the limit 6 times by then, across the move, and deleted at the end.
    let busy = of("out")
        .into_iter()
        .filter(|(_, v)| v["rule"] == "busy")
        .count();
    assert_eq!(busy, 12);
    let told: Vec<_> = of("message")
        .iter()
        .map(|(tell, _)| (*tell).to_owned())
        .collect();
    assert_eq!(told.iter().filter(|t| *t == "oncall").count(), 2);
    // What is on the list at the end is what the state says is firing.
    let mut list = BTreeMap::new();
    for (key, value) in of("firing") {
        match value {
            Value::Null => list.remove(key),
            value => list.insert(key, value),
        };
    }
    assert!(list.is_empty(), "{list:?}");
    let native: Alerts = nl_figures::state::read(&state).unwrap();
    assert_eq!(nl_figures::state::write(&native).unwrap(), state);
    for restart in [1000, 37] {
        let again = run("alerts", &records(), Some(restart));
        assert!((&out, &state) == (&again.0, &again.1), "{restart}");
    }
    eprintln!("alerts: at most {fuel} fuel for a step");
    assert!(fuel < Limits::default().fuel_per_call / 5);
}

#[test]
fn it_starts_only_with_an_issuer() {
    for (set, why) in [
        (&[][..], "issuer is not set"),
        (&[("issuer", "")], "issuer is empty"),
        (
            &[("issuer", "x"), ("limit", "3")],
            "no setting is called limit",
        ),
    ] {
        for name in ["figures", "alerts"] {
            let got = load_with(name, set);
            let no: LoadError = got.err().expect("it loaded");
            assert!(no.to_string().contains(why), "{no}");
        }
    }
}

/// On a felixd that has no alarm the request is answered with an error, and the
/// workload stops, rather than say nothing of a machine that is off.
#[test]
fn without_an_alarm_it_stops() {
    let mut workload = load("alerts");
    let response = answer(Outcome::Error {
        code: 1,
        detail: "no executor".to_owned(),
    });
    let input = Input {
        stream: "wl.alerts.resp",
        incarnation: 0,
        offset: 0,
        timestamp_micros: 0,
        key: None,
        payload: b"",
        publisher: None,
        response: Some(&response),
        asker: None,
        step_offset: 0,
    };
    let no = workload.step(input).unwrap_err();
    assert!(no.to_string().contains("no alarm"), "{no}");
}

/// What one step costs with 1,000 VMs on 20 machines, for the limits that the
/// workload is given.
#[test]
fn a_large_cluster() {
    let mut records = Vec::new();
    let names: Vec<String> = (0..1000).map(|n| format!("vm-{n}")).collect();
    for (n, name) in names.iter().enumerate() {
        let host = format!("m{}", n / 50);
        let vm = json!({"format": 1, "host": host, "owner": "ann", "made": n});
        records.push(placed(name, T, Some(vm)));
    }
    let every = json!({"of": "vm/*", "figure": "quiet", "above": 60, "tell": "x"});
    let mut rules = vec![rule("quiet", T, "ann", every)];
    for n in 0..10 {
        let body = json!({"of": "vm/*", "figure": "cpu", "above": 100 * n, "tell": "x"});
        rules.push(rule(&format!("r{n}"), T, "ann", body));
    }
    for n in 1..=130u64 {
        for m in 0..20usize {
            let vms: Vec<_> = names[m * 50..(m + 1) * 50]
                .iter()
                .map(|name| (name.as_str(), n * 13 % 1000))
                .collect();
            records.push(reported(
                &format!("m{m}"),
                T + n * 30_000 + m as u64,
                n,
                &vms,
            ));
        }
    }
    let (_, _, fuel) = run("figures", &records, None);
    eprintln!("figures, 1,000 VMs: at most {fuel} fuel for a step");
    assert!(fuel < Limits::default().fuel_per_call);
    let all = [rules, records].concat();
    let (_, _, fuel) = run("alerts", &all, None);
    eprintln!("alerts, 1,000 VMs and 11 rules: at most {fuel} fuel for a step");
    assert!(fuel < Limits::default().fuel_per_call);
}
