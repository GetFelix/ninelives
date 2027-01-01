//! `fx app` against `system` in memory. The bodies are compared with what
//! `nl_library::start::body` makes, the function admission's own tests start
//! an entry with (branch admission/rules, system/admission/tests/rules.rs, "an
//! entry that ships is started"). Decisions are felixd's `Decision` as it
//! serializes one at the commit admission pins (crates/core/src/admission.rs,
//! 9d2855a1: `format`, `request`, `id`, `requester`, and `outcome` with
//! `type`, `key` and `body` for a grant, or `reason`, `detail` and `word`
//! for a refusal). The progress of an update is what `nl_library::drive`'s
//! `tell` writes (branch apps/program, library/src/drive.rs), on the view
//! `apps/update/<app>`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;

use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::views::{Entry as ViewEntry, Value as ViewValue};
use ninelives_reader::copies::Machines;
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::Page;
use ninelives_start::writes::{Published, WriteError};
use nl_library::shipped::SHIPPED;
use nl_library::view::State;

use super::*;
use crate::at::tests::THRESHOLD;
use crate::config::parse as parse_all;

const DECIDED: &str = "wl.admission.out";
const ALERT: &str = "getfelix/threshold-alert";

fn env(var: &str) -> Option<String> {
    let value = match var {
        "FX_BROKERS" => "10.0.0.1:7000",
        "FX_SERVER_NAME" => "felix.example",
        "FX_TENANT" => "t1",
        "FX_TOKEN_FILE" => "/tmp/token",
        "FX_CA_FILE" => "/tmp/ca.pem",
        _ => return None,
    };
    Some(value.to_owned())
}

fn given(words: &[&str]) -> Result<Given, String> {
    let args: Vec<String> = ["app"]
        .iter()
        .chain(words)
        .map(|w| (*w).to_owned())
        .collect();
    match parse_all(&args, &env)? {
        Command::App(given) => Ok(*given),
        other => panic!("{other:?}"),
    }
}

fn asked(words: &[&str]) -> Ask {
    given(words).unwrap().ask
}

/// A file of this test's own.
fn file(name: &str, bytes: &[u8]) -> String {
    let name = format!("fx-app-{}-{name}", std::process::id());
    let path: PathBuf = std::env::temp_dir().join(name);
    std::fs::write(&path, bytes).unwrap();
    path.display().to_string()
}

/// The alert's manifest as fx carries it, at `version`, naming the module
/// `THRESHOLD`.
fn alert(version: &str) -> String {
    let text = SHIPPED.iter().find(|t| t.contains(ALERT)).unwrap();
    let (before, rest) = text.split_once("\"sha256:").unwrap();
    let (_, after) = rest.split_once('"').unwrap();
    let hash = felixd_core::module::hash(THRESHOLD);
    let text = format!("{before}\"sha256:{hash}\"{after}");
    let was = format!("version = \"{}\"", entry_of(&text).version);
    text.replace(&was, &format!("version = \"{version}\""))
}

/// [`alert`] with a second program, `again`, that reads the first's output,
/// as nl-library's own test of two programs makes it (library/tests/start.rs),
/// without the example, which is about the first's one stream.
fn two(version: &str) -> String {
    let text = alert(version);
    let (before, rest) = text.split_once("[example]").unwrap();
    let text = before.to_owned() + &rest[rest.find("[watch]").unwrap()..];
    let first = text.find("[[program]]").unwrap();
    let rest = text.find("[watch]").unwrap();
    let second = text[first..rest]
        .replace("name = \"alert\"", "name = \"again\"")
        .replace(
            "in = { read = \"?\", label = \"Readings\" }",
            "in = { read = \"./alert\", label = \"Alerts\" }",
        );
    let watch = text[rest..]
        .replace("of = \"", "program = \"alert\"\nof = \"")
        .replace("[watch.table]", "[watch.table]\nprogram = \"alert\"");
    format!("{}{second}{watch}", &text[..rest])
}

fn entry_of(text: &str) -> Entry {
    nl_library::read(text.as_bytes()).unwrap()
}

fn hash_of(text: &str) -> String {
    felixd_core::module::hash(text.as_bytes())
}

/// An output named `name` keyed `key` at the step of `input`.
fn out(input: u64, name: &str, key: &str, value: &Value) -> Vec<u8> {
    let payload = value.to_string().into_bytes();
    let header = OutputHeader {
        input_offset: input,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: &payload,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// What admission does with the next request.
#[derive(Clone, Copy)]
enum Admission {
    Grants,
    /// felixd's reason, the rule's word and the detail.
    Refuses(&'static str, &'static str, &'static str),
}

/// `system` in memory: admission deciding what lands on its intake, the
/// modules cache, the library's view and `apps`' view of app `boiler`,
/// which gives its values one a read and then keeps the last.
struct System {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    admission: Admission,
    progress: RefCell<VecDeque<Vec<u8>>>,
}

impl System {
    fn new(admission: Admission) -> System {
        let mut log = MemLog {
            machines: Some(Machines { up: 3, named: 3 }),
            ..MemLog::default()
        };
        // Something else admission decided before, which is read past.
        let other = json!({"format": 1, "request": 0, "id": "vm/db", "requester": "p:ann",
            "outcome": "granted", "type": "ninelives:vm/start@1", "key": "db", "body": {}});
        log.put(DECIDED, 0, out(0, "out", "vm/db", &other));
        let hash = felixd_core::module::hash(THRESHOLD);
        let at = ("modules".to_owned(), hash);
        log.caches.insert(at, THRESHOLD.to_vec());
        System {
            log: RefCell::new(log),
            intake: RefCell::new(vec![json!({})]),
            admission,
            progress: RefCell::default(),
        }
    }

    /// A decision about an earlier request on admission's stream.
    fn decided(&self, request: u64, kind: &str, key: &str, body: Value) {
        let mut log = self.log.borrow_mut();
        let at = next(&log);
        let decision = json!({"format": 1, "request": request, "id": format!("app/{key}"),
            "requester": "p:ann", "outcome": "granted", "type": kind, "key": key,
            "body": body});
        log.put(
            DECIDED,
            at,
            out(request, "out", &format!("app/{key}"), &decision),
        );
    }

    /// The alert's manifest `text` in the library's view, under the entry's
    /// own name when `newest`, else under `<name>@<version>`.
    fn offers(&self, text: &str, newest: bool) {
        let entry = entry_of(text);
        let mut value = nl_library::view::json(&entry, &State::Offered, "2026-12-26T00:00:00Z");
        value["manifest"] = json!({"sha256": hash_of(text), "text": text});
        let key = match newest {
            true => "library/entry/getfelix/threshold-alert".to_owned(),
            false => format!("library/entry/getfelix/threshold-alert@{}", entry.version),
        };
        let view = ViewEntry {
            at: 1,
            value: ViewValue::Payload(value.to_string().into_bytes()),
        };
        let at = ("views".to_owned(), key);
        self.log.borrow_mut().caches.insert(at, view.encode());
    }

    /// What `apps` tells of app `boiler`'s update, one value a read, at
    /// wl.apps.out@100 on.
    fn tells(&self, values: &[Value]) {
        let mut progress = self.progress.borrow_mut();
        for (at, value) in (100..).zip(values) {
            let entry = ViewEntry {
                at,
                value: ViewValue::Payload(value.to_string().into_bytes()),
            };
            progress.push_back(entry.encode());
        }
    }
}

fn next(log: &MemLog) -> u64 {
    log.streams[DECIDED]
        .iter()
        .map(|r| r.offset + 1)
        .max()
        .unwrap()
}

impl Log for System {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        if cache == "views" && key.starts_with("apps/update/") {
            let mut progress = self.progress.borrow_mut();
            let value = match progress.len() {
                0 | 1 => progress.front().cloned(),
                _ => progress.pop_front(),
            };
            return Ok(value.filter(|_| key == "apps/update/boiler"));
        }
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("no time is asked for")
    }
}

impl Caches for System {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        self.log.borrow().entries(cache).await
    }

    async fn version(&self, _: &str, _: &str) -> Result<Option<u64>, ReadError> {
        panic!("no version is asked for")
    }

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        self.log.borrow().storage_machines().await
    }
}

impl Requests for System {
    async fn publish_typed(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let tail = self.intake.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let request: Value = serde_json::from_slice(&payload).unwrap();
        self.intake.borrow_mut().push(request.clone());
        let key = request["key"].as_str().unwrap();
        let id = format!("app/{key}");
        let decision = match self.admission {
            Admission::Grants => json!({"format": 1, "request": tail, "id": id,
                "requester": "p:ann", "outcome": "granted", "type": request["type"],
                "key": key, "body": request["body"]}),
            Admission::Refuses(reason, word, detail) => json!({"format": 1, "request": tail,
                "id": id, "requester": "p:ann", "outcome": "rejected", "reason": reason,
                "word": word, "detail": detail}),
        };
        let mut log = self.log.borrow_mut();
        let at = next(&log);
        log.put(DECIDED, at, out(tail, "out", &id, &decision));
        // Each program's own decision follows the app's, naming the same
        // request: it is not the app's.
        let item = json!({"format": 1, "request": tail, "id": format!("{key}-alert"),
            "requester": "p:ann", "outcome": "rejected", "reason": "invalid_spec",
            "detail": "an item's"});
        log.put(DECIDED, at + 1, out(tail, "out", "item", &item));
        Ok(Published::Written(tail))
    }
}

/// What `fx app` does with `words` on `system`, up to the decision.
fn sent(system: &System, words: &[&str]) -> Result<Done, NotSent> {
    let ask = asked(words);
    let early = early(&ask).transpose().map_err(NotSent::Form)?;
    let prepared = run(prepare(system, &ask, early))?;
    let decide = send(system, system, &prepared, Duration::from_secs(5));
    let (sent, settled) = run(decide).unwrap();
    Ok(Done {
        prepared,
        sent,
        settled,
        states: Vec::new(),
        followed: Followed::Not,
    })
}

/// The alert started as `boiler` from `text`, filled in as `filled`, as the
/// library makes it with this module.
fn library_body(text: &str, filled: &[(&str, Filled)], copies: u32) -> Value {
    let given: BTreeMap<String, Filled> = filled
        .iter()
        .map(|(name, f)| {
            let mut f = f.clone();
            f.module_bytes = THRESHOLD.len() as u64;
            ((*name).to_owned(), f)
        })
        .collect();
    body(&entry_of(text), &hash_of(text), "boiler", &given, copies).unwrap()
}

fn filled(settings: &[(&str, &str)], streams: &[(&str, Stream)]) -> Filled {
    Filled {
        settings: settings
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        streams: streams
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
        module_bytes: 0,
    }
}

#[test]
fn the_words_and_flags_are_read() {
    let start = asked(&[
        "start",
        "boiler",
        ALERT,
        "--set",
        "above=80",
        "--in",
        "in=readings",
    ]);
    let Ask::Start {
        app,
        id,
        form,
        copies,
    } = start
    else {
        panic!("{start:?}")
    };
    assert_eq!((app.as_str(), id.as_str(), copies), ("boiler", ALERT, None));
    assert_eq!(form.set, [("above".to_owned(), "80".to_owned())]);
    assert_eq!(form.streams, [("in".to_owned(), "readings".to_owned())]);
    let update = given(&["update", "boiler", "1.1.0", "--follow-secs", "0"]).unwrap();
    assert_eq!(update.follow, Duration::ZERO);
    assert!(matches!(
        update.ask,
        Ask::Update { to: To::Version { ref version, .. }, .. } if version == "1.1.0"
    ));
    let follow = given(&["update", "boiler", "1.1.0"]).unwrap().follow;
    assert_eq!(follow.as_secs(), FOLLOW_SECS);
    assert!(matches!(
        asked(&["update", "boiler", "-f", "body.json"]),
        Ask::Update {
            to: To::File(_),
            ..
        }
    ));
    assert_eq!(
        asked(&["stop", "boiler"]),
        Ask::Stop {
            app: "boiler".to_owned()
        }
    );
    assert!(given(&["describe", "boiler", "--json"]).unwrap().json);

    let wrong = |words: &[&str]| given(words).unwrap_err();
    assert!(wrong(&["delete", "boiler"]).contains("there is no fx app delete"));
    assert!(wrong(&["delete", "boiler"]).contains("fx volume delete"));
    assert_eq!(
        wrong(&["update", "boiler", "1.1.0", "-f", "b.json"]),
        "give a version or -f, not both"
    );
    assert_eq!(
        wrong(&["update", "boiler"]),
        "give the version to update to, or the body with -f"
    );
    assert_eq!(
        wrong(&["stop", "boiler", "--set", "a=1"]),
        "--set is not for fx app stop"
    );
    assert_eq!(
        wrong(&["update", "boiler", "-f", "b.json", "--in", "in=x"]),
        "--in is not for fx app update"
    );
    assert_eq!(
        wrong(&["stop", "boiler", "--copies", "2"]),
        "--copies is not for fx app stop"
    );
    assert_eq!(
        wrong(&["start", "boiler", ALERT, "--follow-secs", "9"]),
        "--follow-secs is not for fx app start"
    );
    assert_eq!(
        wrong(&["describe", "boiler", "--wait-secs", "9"]),
        "--wait-secs is not for fx app describe"
    );
    assert!(wrong(&["start", &"a".repeat(49), ALERT]).contains("1 to 48 of a-z"));
    assert!(wrong(&["start", "boiler", "threshold-alert"]).contains("<publisher>/<name>"));
    assert!(wrong(&["update", "boiler", "1.01.0"]).contains("not a version"));
    assert!(wrong(&["start", "boiler", ALERT, "--set", "above"]).contains("has no ="));
    assert!(wrong(&["stop", "boiler", "--yes"]).contains("unknown flag"));
    assert_eq!(
        wrong(&["start", "boiler", ALERT, "--entry", "e", "--built-in"]),
        "give --entry or --built-in, not both"
    );
    assert_eq!(
        wrong(&["update", "boiler", "1.0.0", "--follow-secs", "86401"]),
        "--follow-secs is 0 to 86400"
    );
    assert!(wrong(&["restart", "boiler"]).starts_with("give fx app start"));
}

#[test]
fn a_start_sends_the_app_whole_as_the_library_makes_it() {
    let system = System::new(Admission::Grants);
    let path = file("start.toml", alert("1.0.0").as_bytes());
    let words = [
        "start", "boiler", ALERT, "--entry", &path, "--set", "above=80",
    ];
    let done = sent(&system, &words).unwrap();
    std::fs::remove_file(&path).unwrap();
    let request = system.intake.borrow()[1].clone();
    assert_eq!(request["type"], "ninelives:app/start@1");
    assert_eq!(request["key"], "boiler");
    assert_eq!(request.get("if"), None);
    let library = library_body(
        &alert("1.0.0"),
        &[("alert", filled(&[("above", "80")], &[("in", Stream::New)]))],
        3,
    );
    assert_eq!(request["body"], library);
    assert_eq!(
        request["body"]["items"][0]["workload"]["id"],
        "boiler-alert"
    );
    assert_eq!(done.code(), 0);
    assert_eq!(
        text(&done),
        "app start boiler: ninelives:app/start@1, getfelix/threshold-alert 1.0.0\n\
         request sys.intake:1 in system\n\
         granted by wl.admission.out:1: its program alert starts from the decisions after it; \
         fx app describe boiler shows them\n"
    );
    let json: Value = serde_json::from_str(&json(&done)).unwrap();
    assert_eq!(
        (&json["outcome"], &json["decision"], &json["intake"]),
        (&json!("granted"), &json!(1), &json!(1))
    );
    assert_eq!(json["request"]["body"], library);
}

#[test]
fn a_start_makes_no_more_copies_than_there_are_storage_machines() {
    let words = |path: &str, copies: Option<&str>| {
        let mut words = vec![
            "start", "boiler", ALERT, "--entry", path, "--set", "above=80",
        ];
        words.extend(copies.into_iter().flat_map(|n| ["--copies", n]));
        words.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let path = file("one-machine.toml", alert("1.0.0").as_bytes());
    let start = |copies| {
        let system = System::new(Admission::Grants);
        system.log.borrow_mut().machines = Some(Machines { up: 1, named: 1 });
        let words = words(&path, copies);
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let done = sent(&system, &words);
        let bodies = system
            .intake
            .borrow()
            .iter()
            .skip(1)
            .cloned()
            .collect::<Vec<_>>();
        (done, bodies)
    };
    // Left out, it is what the cluster can hold.
    let (done, sent) = start(None);
    assert_eq!(done.unwrap().code(), 0);
    let spec = &sent[0]["body"]["items"][0]["workload"];
    assert_eq!(spec["replication_factor"], 1, "{spec}");
    // Asked for, it is refused before anything is sent.
    let (done, sent) = start(Some("3"));
    let why = match done {
        Ok(done) => text(&done),
        Err(why) => format!("{why:?}"),
    };
    assert!(
        why.contains("3 copies") && why.contains("1 storage machine"),
        "{why}"
    );
    assert!(sent.is_empty(), "{sent:?}");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn several_programs_are_filled_in_by_their_names() {
    let system = System::new(Admission::Grants);
    let path = file("two.toml", two("1.0.0").as_bytes());
    let start = |more: &[&str]| {
        let words = [&["start", "boiler", ALERT, "--entry", path.as_str()], more].concat();
        sent(&system, &words)
    };
    let Err(NotSent::Form(wrong)) = start(&["--set", "above=80", "--in", "x=y"]) else {
        panic!("it was sent")
    };
    assert_eq!(
        wrong[..2],
        [
            "--set above: getfelix/threshold-alert has the programs alert, again, so give it as \
             <program>.above",
            "--in x: getfelix/threshold-alert has the programs alert, again, so give it as \
             <program>.x",
        ]
    );
    // And with nothing set, each program lacks its limit.
    assert_eq!(wrong.len(), 4, "{wrong:?}");
    assert!(
        wrong[2].starts_with("--set alert.above: one of"),
        "{wrong:?}"
    );
    let Err(NotSent::Form(wrong)) = start(&["--set", "alert.above=80", "--set", "again.below=x"])
    else {
        panic!("it was sent")
    };
    assert!(
        wrong.iter().any(|w| w.starts_with("--set again.below: ")),
        "{wrong:?}"
    );

    let done = start(&["--set", "alert.above=80", "--set", "again.above=1"]).unwrap();
    let request = system.intake.borrow()[1].clone();
    let library = library_body(
        &two("1.0.0"),
        &[
            ("alert", filled(&[("above", "80")], &[("in", Stream::New)])),
            ("again", filled(&[("above", "1")], &[])),
        ],
        3,
    );
    assert_eq!(request["body"], library);
    let inputs: Vec<&Value> = (0..2)
        .map(|n| &request["body"]["items"][n]["workload"]["spec"]["input"])
        .collect();
    assert_eq!(
        inputs,
        [&json!("wl.boiler-alert.in"), &json!("wl.boiler-alert.out")]
    );
    assert_eq!(done.prepared.programs, ["alert", "again"]);
    assert!(text(&done).contains("its programs alert and again start"));

    // A cluster without the module.
    system.log.borrow_mut().caches.clear();
    let Err(NotSent::NotReady(missing)) = start(&["--set", "alert.above=80"]) else {
        panic!("it was sent")
    };
    assert_eq!(missing.len(), 2);
    assert!(
        missing[0].starts_with("its program alert: the cluster does not have its module"),
        "{missing:?}"
    );
    std::fs::remove_file(&path).unwrap();
    assert_eq!(system.intake.borrow().len(), 2);
}

#[test]
fn a_refusal_shows_its_word_and_reason_and_exits_1() {
    let system = System::new(Admission::Refuses("refused", "exists", "boiler is there"));
    let path = file("refused.toml", alert("1.0.0").as_bytes());
    let words = [
        "start", "boiler", ALERT, "--entry", &path, "--set", "above=1",
    ];
    let done = sent(&system, &words).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(done.code(), 1);
    assert!(
        text(&done).ends_with("refused by wl.admission.out:1: exists: boiler is there\n"),
        "{}",
        text(&done)
    );
    let json: Value = serde_json::from_str(&json(&done)).unwrap();
    assert_eq!(
        (&json["word"], &json["reason"]),
        (&json!("exists"), &json!("refused"))
    );
}

/// `boiler` started at 1.0.0 reading `readings`, with a setting that 1.1.0
/// has, one it doesn't, and 2 copies; the cluster offers 1.1.0, and has 1.0.0
/// under its version.
fn running(admission: Admission) -> System {
    let system = System::new(admission);
    let mut body = library_body(
        &alert("1.0.0"),
        &[(
            "alert",
            filled(
                &[("above", "80")],
                &[("in", Stream::Named("readings".to_owned()))],
            ),
        )],
        2,
    );
    body["items"][0]["workload"]["spec"]["settings"]["old-knob"] = json!("7");
    system.decided(1, apps::START, "boiler", body);
    system.intake.borrow_mut().push(json!({}));
    system.offers(&alert("1.1.0"), true);
    system.offers(&alert("1.0.0"), false);
    system
}

fn told(update: u64, state: &str) -> Value {
    json!({"format": 1, "update": update, "state": state})
}

fn ill(update: u64, why: &str) -> Value {
    json!({"format": 1, "update": update, "state": "waiting", "ill": {"boiler-alert": why}})
}

/// `fx app update` on `system`: sent, and read until it ends.
fn updated(system: &System, words: &[&str], within: Duration) -> Done {
    let mut done = sent(system, words).unwrap();
    let mut states = Vec::new();
    let mut seen = |p: &Progress| states.push(p.clone());
    let update = done.sent;
    done.followed = run(follow(system, "boiler", update, within, POLL, &mut seen));
    done.states = states;
    done
}

#[test]
fn an_update_carries_what_the_app_has_and_is_followed_to_done() {
    let system = running(Admission::Grants);
    // An earlier update's end is there first, and is no news of this one.
    system.tells(&[
        told(1, "done"),
        told(2, "changing"),
        ill(2, "it restarts"),
        ill(2, "it restarts"),
        told(2, "ending"),
        told(2, "done"),
    ]);
    let done = updated(
        &system,
        &["update", "boiler", "1.1.0"],
        Duration::from_secs(60),
    );
    let request = system.intake.borrow()[2].clone();
    assert_eq!(request["type"], "ninelives:app/update@1");
    let library = library_body(
        &alert("1.1.0"),
        &[(
            "alert",
            filled(
                &[("above", "80")],
                &[("in", Stream::Named("readings".to_owned()))],
            ),
        )],
        2,
    );
    assert_eq!(request["body"], library);
    assert_eq!(
        done.prepared.left_out,
        ["alert's setting old-knob = 7, which version 1.1.0 doesn't have"]
    );
    let states: Vec<&str> = done.states.iter().map(|p| p.state.as_str()).collect();
    assert_eq!(states, ["changing", "waiting", "ending", "done"]);
    assert!(matches!(&done.followed, Followed::Ended(p) if p.at == 105));
    assert_eq!(done.code(), 0);
    assert_eq!(
        text(&done),
        "app update boiler: ninelives:app/update@1, getfelix/threshold-alert 1.1.0\n\
         left out: alert's setting old-knob = 7, which version 1.1.0 doesn't have\n\
         request sys.intake:2 in system\n\
         granted by wl.admission.out:2: apps carries it out, and says how far it is on \
         apps/update/boiler\n\
         apps: changing\n\
         apps: waiting; not healthy yet: boiler-alert: it restarts\n\
         apps: ending\n\
         apps: done\n\
         done: every program is on the new version (wl.apps.out@105)\n"
    );
    let json: Value = serde_json::from_str(&json(&done)).unwrap();
    assert_eq!(
        (&json["followed"], &json["ended"]),
        (&json!("ended"), &json!("done"))
    );
    assert_eq!(json["progress"][1]["ill"]["boiler-alert"], "it restarts");

    // To the older version, which the view keeps under its number, with a
    // setting and a stream given, and not followed.
    let system = running(Admission::Grants);
    let words = [
        "update", "boiler", "1.0.0", "--set", "for=3m", "--in", "in=other",
    ];
    let done = updated(&system, &words, Duration::ZERO);
    let body = system.intake.borrow()[2]["body"].clone();
    assert_eq!(body["version"], "1.0.0");
    let spec = &body["items"][0]["workload"]["spec"];
    assert_eq!(spec["settings"], json!({"above": "80", "for": "3m"}));
    assert_eq!(spec["input"], "other");
    assert_eq!(done.followed, Followed::Not);
    assert_eq!(done.code(), 0);
    assert!(text(&done).ends_with("fx app describe boiler shows how far it is\n"));
}

#[test]
fn an_update_that_goes_back_halfway_is_stopped_or_is_silent_exits_1() {
    let back = json!({"format": 1, "update": 2, "state": "went-back",
        "why": "boiler-alert: not healthy within 10 minutes"});
    let ends = [
        (
            vec![told(2, "changing"), told(2, "going-back"), back],
            "it went back: every program is on the version before (wl.apps.out@102)\n",
        ),
        (
            vec![told(2, "changing"), told(2, "halfway")],
            "it is halfway: some programs are on each version, and going back is a person's \
             choice (wl.apps.out@101)\n",
        ),
        (
            vec![ill(2, "no answer"), told(2, "stopped")],
            "the app was stopped before the update ended (wl.apps.out@101)\n",
        ),
        (
            vec![told(2, "changing"), told(3, "changing")],
            "a later update, sys.intake:3, took its place before its end was read; fx app \
             describe boiler shows it\n",
        ),
        (
            vec![told(2, "waiting")],
            "still waiting after 30 seconds; fx app describe boiler shows how far it is\n",
        ),
        (
            vec![told(1, "done")],
            "apps said nothing of it on apps/update/boiler in system within 30 seconds: is it \
             running?\n",
        ),
        (
            vec![json!({"format": 2, "update": 2})],
            "how far it is can't be read: wl.apps.out@100 is not an update's progress as this \
             build reads it\n",
        ),
    ];
    for (told, said) in ends {
        let system = running(Admission::Grants);
        system.tells(&told);
        let words = ["update", "boiler", "1.1.0"];
        let done = updated(&system, &words, Duration::from_secs(30));
        assert_eq!(end(&done), said);
        assert_eq!(done.code(), 1, "{said}");
    }
    let system = running(Admission::Grants);
    system.tells(&[
        told(2, "changing"),
        json!({"format": 1, "update": 2, "state": "going-back", "why": "a step was refused"}),
        told(2, "went-back"),
    ]);
    let words = ["update", "boiler", "1.1.0"];
    let done = updated(&system, &words, Duration::from_secs(30));
    assert!(text(&done).contains("apps: going-back; why: a step was refused\n"));
}

#[test]
fn an_update_admission_refuses_is_not_followed() {
    let system = running(Admission::Refuses(
        "refused",
        "not_supported",
        "the module of boiler-alert would change while it runs",
    ));
    let done = sent(&system, &["update", "boiler", "1.1.0"]).unwrap();
    assert!(!granted(&done.settled));
    assert_eq!(done.code(), 1);
    assert!(text(&done).ends_with(
        "refused by wl.admission.out:2: not_supported: the module of boiler-alert would change \
         while it runs\n"
    ));
}

#[test]
fn an_update_sends_nothing_when_it_cant_be_made() {
    let system = running(Admission::Grants);
    let wrong = |words: &[&str]| match sent(&system, words) {
        Err(NotSent::Form(wrong)) => wrong.join("\n"),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        wrong(&["update", "web", "1.1.0"]),
        "admission in system has granted no app web"
    );
    assert_eq!(
        wrong(&["update", "boiler", "2.0.0"]),
        "the cluster's library has no version 2.0.0 of getfelix/threshold-alert; --entry \
         <file> or --built-in gives it from elsewhere"
    );
    assert!(wrong(&["update", "boiler", "1.1.0", "--set", "nope=1"]).starts_with("--set nope: "));
    let path = file("other.toml", alert("1.2.0").as_bytes());
    assert_eq!(
        wrong(&["update", "boiler", "1.1.0", "--entry", &path]),
        "getfelix/threshold-alert from the file is version 1.2.0, not 1.1.0"
    );
    std::fs::remove_file(&path).unwrap();
    system.decided(2, apps::STOP, "boiler", json!({}));
    assert!(
        wrong(&["update", "boiler", "1.1.0"])
            .starts_with("app boiler was stopped by wl.admission.out@2; fx app start")
    );
    assert_eq!(system.intake.borrow().len(), 2);
}

#[test]
fn an_update_given_whole_is_sent_as_it_is() {
    let system = running(Admission::Grants);
    let body = json!({"entry": ALERT, "version": "9.0.0", "manifest": "sha256:00",
        "items": [{"workload": {"id": "boiler-alert"}}, {"type": "ninelives:vm/create@1",
        "key": "boiler-db", "body": {}}]});
    let path = file("body.json", body.to_string().as_bytes());
    system.tells(&[told(2, "done")]);
    let words = ["update", "boiler", "-f", &path];
    let done = updated(&system, &words, Duration::from_secs(5));
    assert_eq!(system.intake.borrow()[2]["body"], body);
    assert_eq!(done.prepared.programs, ["alert", "db"]);
    assert_eq!(done.prepared.needs, None);
    assert_eq!(done.code(), 0);
    std::fs::write(&path, b"[1]").unwrap();
    assert!(matches!(
        sent(&system, &["update", "boiler", "-f", &path]),
        Err(NotSent::Form(w)) if w[0].ends_with("not a JSON object, as an app/update@1 body is")
    ));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_stop_keeps_streams_and_volumes_and_says_so() {
    let system = running(Admission::Grants);
    let done = sent(&system, &["stop", "boiler"]).unwrap();
    let request = system.intake.borrow()[2].clone();
    assert_eq!(
        (&request["type"], &request["body"]),
        (&json!("ninelives:app/stop@1"), &json!({}))
    );
    assert_eq!(done.code(), 0);
    assert_eq!(
        text(&done),
        "app stop boiler: ninelives:app/stop@1, getfelix/threshold-alert 1.0.0\n\
         request sys.intake:2 in system\n\
         granted by wl.admission.out:2: its program alert stops. Its streams and volumes stay, \
         each deleted by its own request\n"
    );
}

#[test]
fn describe_shows_the_app_and_its_latest_update() {
    let system = running(Admission::Grants);
    let described = run(describe(&system, "boiler")).unwrap();
    assert_eq!(
        described_text(&described),
        "app boiler: getfelix/threshold-alert 1.0.0, set by wl.admission.out@1 in system\n\
         \x20 alert  /proc/boiler-alert\n\
         no update, by apps/update/boiler in system\n"
    );
    system.tells(&[ill(7, "behind by 400 \x1b[2J")]);
    system.decided(8, apps::STOP, "boiler", json!({}));
    let described = run(describe(&system, "boiler")).unwrap();
    assert_eq!(
        described_text(&described),
        "app boiler: getfelix/threshold-alert 1.0.0, set by wl.admission.out@1 in system\n\
         stopped by wl.admission.out@2: its streams and volumes stay\n\
         \x20 alert  /proc/boiler-alert\n\
         latest update: sys.intake:7, waiting; not healthy yet: boiler-alert: behind by 400 \
         \\x1b[2J\n\
         \x20 as wl.apps.out@100\n"
    );
    let json: Value = serde_json::from_str(&described_json(&described)).unwrap();
    assert_eq!(json["items"]["alert"], "/proc/boiler-alert");
    assert_eq!(
        (&json["decision"], &json["stopped"]),
        (&json!(1), &json!(2))
    );
    assert_eq!(json["update"]["state"], "waiting");
    assert_eq!(json["update"]["update"], 7);
    assert_eq!(
        run(describe(&system, "web")).unwrap_err(),
        "admission in system has granted no app web"
    );
}

#[test]
fn app_copy_keep_and_end_build_and_send_requests() {
    let system = running(Admission::Grants);
    let seed_file =
        std::env::temp_dir().join(format!("fx-app-copy-seed-{}.json", std::process::id()));
    let seed_json = json!({
        "workload": "boiler-alert",
        "at": 5,
        "module": "1".repeat(64),
        "chunks": [{"sha256": "a".repeat(64), "address": "b".repeat(64)}]
    });
    std::fs::write(&seed_file, seed_json.to_string()).unwrap();

    let done = sent(
        &system,
        &[
            "copy",
            "boiler",
            "boiler-try",
            "--hours",
            "6",
            "--without",
            "boiler-extra",
            "--less",
            "boiler-db=2v,4GiB",
            "--seed",
            &format!("boiler-alert={}", seed_file.display()),
            "--seed",
            "boiler-aux=null",
        ],
    )
    .unwrap();
    std::fs::remove_file(&seed_file).unwrap();
    assert_eq!(done.code(), 0);
    let req = system.intake.borrow()[2].clone();
    assert_eq!(req["type"], "ninelives:app/copy@1");
    assert_eq!(req["key"], "boiler-try");
    assert_eq!(req["body"]["of"], "boiler");
    assert_eq!(req["body"]["hours"], 6);
    assert_eq!(req["body"]["without"], json!(["boiler-extra"]));
    assert_eq!(
        req["body"]["less"],
        json!({"boiler-db": {"vcpus": 2, "memory_mib": 4096}})
    );
    assert_eq!(req["body"]["seeds"]["boiler-alert"], seed_json);
    assert_eq!(req["body"]["seeds"]["boiler-aux"], Value::Null);

    // Keep and end send empty bodies under the copy's key.
    let kept = sent(&system, &["keep", "boiler-try"]).unwrap();
    assert_eq!(kept.code(), 0);
    assert_eq!(system.intake.borrow()[3]["type"], "ninelives:app/keep@1");
    assert_eq!(system.intake.borrow()[3]["key"], "boiler-try");

    let ended = sent(&system, &["end", "boiler-try"]).unwrap();
    assert_eq!(ended.code(), 0);
    assert_eq!(system.intake.borrow()[4]["type"], "ninelives:app/end@1");
    assert_eq!(system.intake.borrow()[4]["key"], "boiler-try");
}
