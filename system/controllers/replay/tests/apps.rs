//! `apps`' module carries updates out as its library says, goes on from any
//! snapshot, and stays within felixd's limits in a large cluster. Admission is
//! `nl_library::app`, which NineLives' own decides with; its rules' tests are
//! in `system/admission`.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    dead_code
)]

#[path = "../runtime.rs"]
mod runtime;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use felixd_core::output::{EffectId, OutputHeader};
use felixd_core::response::{Outcome, Response};
use felixd_core::spec::Effects;
use felixd_runtime::{Emit, Input, Stepped};
use nl_library::app::{Apps, State};
use nl_library::carry::{
    ALARM, ASK, Carry, DECISIONS, LOOK, Out, PLACEMENT, STEP, TOLD, Watched, write_asked,
    write_found,
};
use nl_library::drive::{Ask, WAIT};
use runtime::{Limits, Module, T, Workload};
use serde_json::{Value, json};

const ANN: &str = "p:ann";

fn module() -> &'static Module {
    static BUILT: OnceLock<Module> = OnceLock::new();
    BUILT.get_or_init(|| Module::build("nl-apps-workload"))
}

fn allowed(mut workload: Workload) -> Workload {
    let kinds = [ASK, LOOK, ALARM].map(str::to_owned);
    workload.set_effects(Effects {
        kinds: kinds.into(),
        ..Effects::default()
    });
    workload
}

fn workload(id: &str, module: u32) -> Value {
    json!({"workload": {
        "format": 1, "id": id, "module_bytes": 1000, "replication_factor": 3,
        "spec": {
            "module": format!("{module:064x}"),
            "input": format!("wl.{id}.in"),
            "output": format!("wl.{id}.out"),
            "snapshot_every": 100,
            "limits": {"fuel_per_call": 50_000_000, "max_memory_bytes": 1 << 26,
                "snapshot_fuel": 500_000_000},
            "settings": {"above": "80", "for": "3m", "field": "temperature"},
            "labels": {"library.entry": "getfelix/shop", "library.version": "1.0.0"},
            "state": "running",
        },
    }})
}

fn app(version: u32, items: &[Value]) -> Value {
    json!({
        "entry": "getfelix/shop",
        "version": format!("{version}.0.0"),
        "manifest": format!("sha256:{version:064x}"),
        "items": items,
    })
}

/// What the module and the library's own function both write for an input.
fn emitted(emit: Emit) -> (String, Option<String>, String) {
    match emit {
        Emit::Record(o) => {
            let key = o.key.map(|key| String::from_utf8(key).unwrap());
            (o.name, key, String::from_utf8(o.payload).unwrap())
        }
        Emit::Request(r) => (r.kind, None, shown(r.body)),
    }
}

fn shown(body: Vec<u8>) -> String {
    String::from_utf8(body.clone()).unwrap_or_else(|_| format!("{body:?}"))
}

fn native(out: Out) -> (String, Option<String>, String) {
    match out {
        Out::Ask(body) => (ASK.to_owned(), None, shown(body)),
        Out::Look(body) => (LOOK.to_owned(), None, shown(body)),
        Out::Alarm(ms) => {
            let body = (ms * 1000).to_be_bytes().to_vec();
            (ALARM.to_owned(), None, shown(body))
        }
        Out::Told { app, value } => (TOLD.to_owned(), Some(app), shown(value)),
    }
}

/// A record's stream, key and value.
type Record<'a> = (&'static str, &'a str, &'a Value);
/// An effect, by the place of its step and its own in that, and what came of it.
type Answer = ((u64, u32), Outcome);

/// The module, admission and the service beside it.
struct World {
    runs: Workload,
    /// The same by the library's own function.
    carry: Carry,
    /// Whether the module starts anew from a snapshot after each input.
    restarts: bool,
    admission: Apps,
    now: u64,
    /// The place of the last step among all, by which felixd names an effect. The
    /// module isn't told it.
    entry: u64,
    /// The last offset on each stream.
    offsets: BTreeMap<&'static str, u64>,
    requests: u64,
    asks: Vec<((u64, u32), Vec<u8>)>,
    looks: Vec<((u64, u32), Vec<u8>)>,
    alarm: Option<((u64, u32), u64)>,
    told: Vec<Value>,
    /// When the last was told.
    last: u64,
    ill: Vec<&'static str>,
    fuel: u64,
}

impl World {
    fn new(restarts: bool) -> World {
        World {
            runs: allowed(module().load(&[]).unwrap()),
            carry: Carry::default(),
            restarts,
            admission: Apps::default(),
            now: T,
            entry: 0,
            offsets: BTreeMap::new(),
            requests: 0,
            asks: Vec::new(),
            looks: Vec::new(),
            alarm: None,
            told: Vec::new(),
            last: 0,
            ill: Vec::new(),
            fuel: 0,
        }
    }

    /// One input: a record, or the answer to an effect.
    fn input(&mut self, input: Result<Record, Answer>) {
        // A claim is an entry too, now and then.
        self.entry += 1 + u64::from(self.entry.is_multiple_of(5));
        let (stream, key, payload) = match &input {
            Ok((stream, key, value)) => (*stream, *key, value.to_string().into_bytes()),
            Err(_) => ("wl.apps.resp", "", Vec::new()),
        };
        let offset = self.offsets.entry(stream).or_default();
        *offset += 1;
        let offset = *offset;
        let response = input
            .err()
            .map(|((input_offset, index), outcome)| Response {
                request: EffectId {
                    header: OutputHeader {
                        input_offset,
                        index,
                    },
                    epoch: 1,
                },
                outcome,
            });
        let own = match &response {
            None if stream == DECISIONS => self.carry.decided(self.now, &payload),
            None => self.carry.placed(self.now, key.as_bytes(), &payload),
            Some(r) => {
                let answer = match &r.outcome {
                    Outcome::Ok(body) => Some(body.as_slice()),
                    _ => None,
                };
                self.carry.answered(self.now, answer)
            }
        };
        let stepped = self.runs.step(Input {
            stream,
            incarnation: 0,
            offset,
            timestamp_micros: self.now * 1000,
            key: (!key.is_empty()).then_some(key.as_bytes()),
            payload: &payload,
            publisher: None,
            response: response.as_ref(),
            asker: None,
            step_offset: offset,
        });
        self.fuel = self.fuel.max(self.runs.step_fuel());
        let Stepped::Outputs(all) = stepped.unwrap() else {
            panic!("it was rejected");
        };
        let mut wrote = Vec::new();
        for (index, emit) in (0..).zip(all) {
            let at = (self.entry, index);
            if let Emit::Request(r) = &emit {
                match r.kind.as_str() {
                    ASK => self.asks.push((at, r.body.clone())),
                    LOOK => self.looks.push((at, r.body.clone())),
                    _ => {
                        let micros = <[u8; 8]>::try_from(r.body.as_slice()).unwrap();
                        self.alarm = Some((at, u64::from_be_bytes(micros) / 1000));
                    }
                }
            }
            let one = emitted(emit);
            if one.0 == TOLD {
                self.last = self.now;
                self.told.push(serde_json::from_str(&one.2).unwrap());
            }
            wrote.push(one);
        }
        let own: Vec<_> = own.unwrap().into_iter().map(native).collect();
        assert_eq!(wrote, own);
        if self.restarts {
            self.runs = allowed(module().restarted(&mut self.runs, &[]));
        }
    }

    /// A request about an app, decided as admission does.
    fn request(&mut self, by: &str, kind: &str, key: &str, body: &Value) -> u64 {
        self.requests += 1;
        let at = self.requests;
        let mut decision = json!({"format": 1, "request": at, "id": format!("app/{key}"),
            "requester": by, "reads": 14});
        let more = match self.admission.take(at, by, kind, key, body) {
            Ok(_) => json!({"outcome": "granted", "type": kind, "key": key, "body": body}),
            Err(no) => json!({"outcome": "rejected", "reason": "refused", "word": no.reason,
                "detail": no.detail}),
        };
        let more = more.as_object().unwrap().clone();
        decision.as_object_mut().unwrap().extend(more);
        self.now += 5;
        self.input(Ok((DECISIONS, "", &decision)));
        at
    }

    /// Answers all that it asks for, and lets its alarm go off, until it has
    /// nothing left to do.
    fn run(&mut self) {
        loop {
            self.now += 5;
            if !self.asks.is_empty() {
                let (at, body) = self.asks.remove(0);
                let ask = Ask::read(&body).unwrap();
                let request = self.request("p:apps", STEP, &ask.key, &ask.body);
                let body = write_asked(ask.n, request);
                self.input(Err((at, Outcome::Ok(body))));
            } else if !self.looks.is_empty() {
                let (at, body) = self.looks.remove(0);
                let watched = Watched::read(&body).unwrap();
                let found = watched.programs.keys().map(|name| {
                    let ill = self.ill.contains(&name.as_str());
                    (name.clone(), ill.then(|| "it restarts".to_owned()))
                });
                let found = write_found(watched.n, &found.collect::<BTreeMap<_, _>>());
                self.input(Err((at, Outcome::Ok(found))));
            } else if let Some((at, due)) = self.alarm.take() {
                self.now = self.now.max(due);
                let body = (due * 1000).to_be_bytes().to_vec();
                self.input(Err((at, Outcome::Ok(body))));
            } else {
                assert_eq!(self.carry.drive().apps(), &self.admission);
                return;
            }
        }
    }

    fn states(&self) -> Vec<&str> {
        let states = self.told.iter().map(|told| told["state"].as_str());
        states.map(Option::unwrap).collect()
    }
}

fn shop() -> Value {
    app(1, &[workload("shop-desk", 1), workload("shop-mail", 1)])
}

fn next() -> Value {
    app(2, &[workload("shop-desk", 1), workload("shop-search", 1)])
}

fn updated(restarts: bool, ill: &[&'static str]) -> World {
    let mut world = World::new(restarts);
    world.ill = ill.to_vec();
    world.request(ANN, "ninelives:app/start@1", "shop", &shop());
    world.run();
    assert_eq!(world.told, [Value::Null; 0]);
    world.request(ANN, "ninelives:app/update@1", "shop", &next());
    world.run();
    world
}

#[test]
fn an_update_is_carried_out_and_one_that_fails_goes_back() {
    for restarts in [false, true] {
        let well = updated(restarts, &[]);
        assert_eq!(well.states(), ["changing", "waiting", "ending", "done"]);
        let shop = well.admission.get("shop").unwrap();
        assert_eq!(
            (&shop.state, shop.app.entry.version.0),
            (&State::Running, 2)
        );
        let names: Vec<&str> = shop.app.items.iter().map(|i| i.name()).collect();
        assert_eq!(names, ["shop-desk", "shop-search"]);
        assert!(well.last < T + 30_000, "{}", well.last - T);

        let ill = updated(restarts, &["shop-search"]);
        let states = ["changing", "waiting", "waiting", "going-back", "went-back"];
        assert_eq!(ill.states(), states);
        assert_eq!(ill.told[2]["ill"], json!({"shop-search": "it restarts"}));
        let why = "shop-search was not healthy after 10 minutes: it restarts";
        assert_eq!(ill.told[4]["why"], why);
        let shop = ill.admission.get("shop").unwrap();
        assert_eq!(
            (&shop.state, shop.app.entry.version.0),
            (&State::Running, 1)
        );
        assert!((T + WAIT..T + WAIT + 60_000).contains(&ill.last));
    }
}

/// Once vm-placement says that nothing is left of a copy, its name is free.
#[test]
fn a_copy_that_is_gone_is_let_go() {
    for restarts in [false, true] {
        let mut world = World::new(restarts);
        let vm = json!({"type": "ninelives:vm/create@1", "key": "shop-db", "body": {}});
        world.request(ANN, "ninelives:app/start@1", "shop", &app(1, &[vm]));
        let copy = json!({"of": "shop"});
        let copy = world.request(ANN, "ninelives:app/copy@1", "shop-try", &copy);
        let at = json!({"format": 1, "host": "node-1"});
        world.input(Ok((PLACEMENT, "vm/shop-try-db", &at)));
        for (request, state) in [(copy, "making"), (copy, "made"), (1, "over")] {
            let said = json!({"format": 1, "request": request, "state": state});
            world.input(Ok((PLACEMENT, "copy/shop-try", &said)));
        }
        world.run();
        assert!(world.admission.get("shop-try").is_some());
        let over = json!({"format": 1, "request": copy, "state": "over"});
        world.input(Ok((PLACEMENT, "copy/shop-try", &over)));
        // The service is down for a moment.
        let (at, _) = world.asks.remove(0);
        world.input(Err((at, Outcome::Unknown)));
        world.run();
        assert!(world.admission.get("shop-try").is_none());
        assert!(world.admission.get("shop").is_some());
    }
}

/// It never goes on without an alarm, and takes nothing that isn't its own.
#[test]
fn what_it_does_not_take() {
    let mut world = World::new(false);
    world.request(ANN, "ninelives:app/start@1", "shop", &shop());
    world.request(ANN, "ninelives:app/update@1", "shop", &next());
    world.run();
    let mut step = |stream: &str, payload: &[u8], response: Option<&Response>| {
        let input = Input {
            stream,
            incarnation: 0,
            offset: 1_000,
            timestamp_micros: T * 1000,
            key: None,
            payload,
            publisher: None,
            response,
            asker: None,
            step_offset: 1_000,
        };
        world.runs.step(input).map_err(|e| e.to_string())
    };
    let rejected = |stepped| matches!(stepped, Ok(Stepped::Rejected { code: 1, .. }));
    assert!(rejected(step(DECISIONS, b"{", None)));
    assert!(rejected(step(DECISIONS, br#"{"format":2}"#, None)));
    let nothing = |stepped| matches!(stepped, Ok(Stepped::Outputs(all)) if all.is_empty());
    let accepted = json!({"format": 1, "request": 9, "id": "shop-desk", "outcome": "accepted"});
    assert!(nothing(step(
        DECISIONS,
        accepted.to_string().as_bytes(),
        None
    )));
    let refused = Response {
        request: EffectId {
            header: OutputHeader {
                input_offset: 2,
                index: 9,
            },
            epoch: 1,
        },
        outcome: Outcome::Unknown,
    };
    let no = step("wl.apps.resp", b"", Some(&refused)).unwrap_err();
    assert!(no.contains("no alarm"), "{no}");
    let mut other = module().load(&[]).unwrap();
    let no = runtime::step(
        &mut other,
        1,
        &runtime::Record {
            stream: "orders",
            at: T,
            key: String::new(),
            payload: "{}".to_owned(),
            publisher: None,
        },
    );
    assert!(no.unwrap_err().contains("doesn't read orders"));
    assert!(module().load(&[("issuer", "x")]).is_err());
}

/// 200 apps with 1,000 programs, each of which was updated once, and an update of
/// 32 programs.
#[test]
fn a_large_cluster_fits() {
    let mut world = World::new(false);
    for n in 0..200 {
        let name = format!("app{n}");
        let items = |v: u32| {
            let all = (0..5).map(|i| workload(&format!("{name}-{}", i * v), 1));
            app(v, &all.collect::<Vec<_>>())
        };
        world.request(ANN, "ninelives:app/start@1", &name, &items(1));
    }
    let big = |from: u32, version| {
        let all = (from..from + 32).map(|i| workload(&format!("big-{i}"), 1));
        app(version, &all.collect::<Vec<_>>())
    };
    world.request(ANN, "ninelives:app/start@1", "big", &big(0, 1));
    world.request(ANN, "ninelives:app/update@1", "big", &big(32, 2));
    world.run();
    let last = world.told.last().unwrap();
    assert_eq!(last["state"], "done");
    // A quarter of felixd's default for a snapshot, which is for a restore too.
    let mut limits = Limits::default();
    limits.snapshot_fuel /= 4;
    let mut again = module().restarted_within(limits, &mut world.runs, &[]);
    let mut third = module().restarted_within(limits, &mut again, &[]);
    assert_eq!(world.runs.snapshot().unwrap(), third.snapshot().unwrap());
    let limit = limits.fuel_per_call;
    assert!(world.fuel < limit / 6, "{} of {limit}", world.fuel);
}
