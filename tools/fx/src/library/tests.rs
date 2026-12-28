#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;

use ninelives_reader::testing::{MemLog, run as on_paused_clock};
use ninelives_start::writes::{Published, WriteError};

use super::*;
use crate::at::tests::{COUNTER, FAULTY, JOIN, THRESHOLD};
use crate::config::parse;

const ALERT: &str = "getfelix/threshold-alert";

fn args(list: &[&str]) -> Vec<String> {
    let words = ["library"].iter().chain(list);
    words.map(|s| (*s).to_owned()).collect()
}

/// The connection settings, from the environment.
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

fn starting(more: &[&str]) -> StartAsk {
    let list = [&["start", ALERT, "--as", "boiler"], more].concat();
    match parse(&args(&list), &env) {
        Ok(Command::Library(Ask::Start(ask))) => *ask,
        other => panic!("{other:?}"),
    }
}

fn wrong(list: &[&str]) -> String {
    match parse(&args(list), &env) {
        Err(why) => why,
        Ok(other) => panic!("{other:?}"),
    }
}

/// A file of this test's own.
fn file(name: &str, bytes: &[u8]) -> PathBuf {
    let name = format!("fx-library-{}-{name}", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// [`manifest_of`] without the rule that above is not less than below, which
/// leaves the module to say so.
fn unordered(module: &[u8]) -> String {
    let rule = "ordered = [[\"below\", \"above\"]]\n";
    let text = manifest_of(module);
    assert!(text.contains(rule));
    text.replace(rule, "")
}

/// The alert's manifest, naming `module`.
fn manifest_of(module: &[u8]) -> String {
    let text = SHIPPED.iter().find(|t| t.contains(ALERT)).unwrap();
    naming(text, &felixd_core::module::hash(module))
}

/// `text`, a manifest with one program, naming the module `hash`.
fn naming(text: &str, hash: &str) -> String {
    let (before, rest) = text.split_once("\"sha256:").unwrap();
    let (_, after) = rest.split_once('"').unwrap();
    format!("{before}\"sha256:{hash}\"{after}")
}

/// As `fx library start` does, on what this fx carries when no file is given.
fn checked(ask: &StartAsk) -> Result<Prepared, Vec<String>> {
    let kept = given(ask).unwrap_or_else(|| find(&ask.id, None).map_err(|why| vec![why]))?;
    prepare(ask, kept)
}

#[test]
fn fx_carries_every_entry_in_the_library() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../library/entries/getfelix"
    );
    let mut there: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "toml"))
        .map(|path| format!("getfelix/{}", path.file_stem().unwrap().display()))
        .collect();
    there.sort();
    let carried: Vec<String> = shipped(None)
        .all
        .iter()
        .map(|k| k.entry.id.to_string())
        .collect();
    assert_eq!(carried, there);
    assert_eq!(carried.len(), SHIPPED.len());
}

#[test]
fn list_and_show_need_no_connection() {
    let none = |_: &str| None;
    let list = |json, conn| Ok(Command::Library(Ask::List { json, conn }));
    let show = |conn| {
        let (id, json) = (ALERT.to_owned(), false);
        Ok(Command::Library(Ask::Show { id, json, conn }))
    };
    assert_eq!(parse(&args(&["list", "--json"]), &none), list(true, None));
    assert_eq!(parse(&args(&["show", ALERT]), &none), show(None));
    // With one, they read the cluster's library, unless told not to.
    let conn = Some(starting(&[]).conn);
    assert_eq!(parse(&args(&["list"]), &env), list(false, conn.clone()));
    assert_eq!(parse(&args(&["show", ALERT]), &env), show(conn));
    assert_eq!(
        parse(&args(&["list", "--built-in"]), &env),
        list(false, None)
    );
    assert_eq!(
        parse(&args(&["show", ALERT, "--built-in"]), &env),
        show(None)
    );
    // Half of one is a mistake, not a reason to read fx's own.
    let half = parse(&args(&["list", "--tenant", "home"]), &none).unwrap_err();
    assert!(half.contains("is required"), "{half}");
    assert!(parse(&args(&["start", ALERT, "--as", "boiler"]), &none).is_err());
}

#[test]
fn a_start_reads_its_flags() {
    let ask = starting(&[]);
    assert_eq!((ask.id.as_str(), ask.app.as_str()), (ALERT, "boiler"));
    assert_eq!((ask.copies, ask.wait), (None, Duration::from_secs(60)));
    assert!(ask.set.is_empty() && ask.streams.is_empty() && !ask.json);
    let ask = starting(&[
        "--set",
        "for=3m",
        "--set",
        "value=/a=b",
        "--in",
        "in=orders",
        "--copies",
        "1",
        "--wait-secs",
        "5",
        "--entry",
        "a.toml",
        "--module",
        "a.wasm",
        "--json",
    ]);
    // `for` is a setting like any other, and a value may hold a `=`.
    assert_eq!(ask.set["for"], "3m");
    assert_eq!(ask.set["value"], "/a=b");
    assert_eq!(ask.streams["in"], "orders");
    assert_eq!((ask.copies, ask.wait), (Some(1), Duration::from_secs(5)));
    assert_eq!(ask.entry.as_deref(), Some("a.toml"));
    assert_eq!(ask.module.as_deref(), Some("a.wasm"));
    assert!(ask.json);
    // A stream may be given by the path the other commands take.
    let ask = starting(&["--in", "in=/proc/prices/latest"]);
    assert_eq!(ask.streams["in"], "/proc/prices/latest");
    let ask = starting(&["--in", "in=/proc/prices"]);
    assert_eq!(ask.streams["in"], "wl.prices.out");
}

#[test]
fn a_wrong_command_says_what_to_write() {
    for (list, says) in [
        (&["start", ALERT][..], "--as <app>"),
        (&["start"], "<publisher>/<name>"),
        (&["show"], "give one entry"),
        (&["remove", ALERT], "fx library list"),
        (&["list", "--as", "x"], "--as is for fx library start"),
        (&["show", ALERT, "--set", "a=b"], "--set is for fx library"),
        (
            &["start", ALERT, "--as", "a", "--as", "b"],
            "--as given twice",
        ),
        (&["start", ALERT, "--as", "a", "--set", "for"], "has no ="),
        (&["start", ALERT, "--as", "a", "--set", "=3m"], "has no ="),
        (
            &["start", ALERT, "--as", "a", "--in", "in=/sys/specs"],
            "no system stream",
        ),
        (
            &["start", ALERT, "--as", "a", "--copies", "0"],
            "--copies is 1 to",
        ),
        (
            &["start", ALERT, "--as", "a", "--wait-secs", "0"],
            "1 to 3600",
        ),
        (&["start", ALERT, "--as", "a", "--nope"], "unknown flag"),
        (&["start", ALERT, "--as"], "--as needs a value"),
    ] {
        let why = wrong(list);
        assert!(why.contains(says), "{list:?}: {why}");
    }
    let twice = [
        "start", ALERT, "--as", "a", "--set", "for=1s", "--set", "for=2s",
    ];
    assert_eq!(wrong(&twice), "--set for given twice");
}

#[test]
fn every_problem_is_said_at_once_by_its_flag() {
    let mut ask = starting(&["--set", "for=3", "--set", "abvoe=8", "--in", "in=sys.specs"]);
    ask.app = "Not An App".to_owned();
    let text = SHIPPED.iter().find(|t| t.contains(ALERT)).unwrap();
    let entry = file("unpublished.toml", naming(text, &"0".repeat(64)).as_bytes());
    ask.entry = Some(entry.display().to_string());
    let wrong = checked(&ask).unwrap_err();
    std::fs::remove_file(&entry).unwrap();
    assert!(wrong[0].contains("not published"), "{wrong:?}");
    // The name is wrong by itself, and so is the workload's id it makes.
    for (flag, times) in [
        ("--as: ", 2),
        ("--set abvoe: ", 1),
        ("--set for: ", 1),
        ("--in in: ", 1),
    ] {
        let said = wrong.iter().filter(|w| w.starts_with(flag)).count();
        assert_eq!(said, times, "{flag}: {wrong:?}");
    }
    // Neither side of the limit was given.
    assert!(wrong.iter().any(|w| w.contains("above")), "{wrong:?}");
}

#[test]
fn an_entry_and_its_module_come_from_files() {
    let entry = file("entry.toml", manifest_of(THRESHOLD).as_bytes());
    let module = file("threshold.wasm", THRESHOLD);
    let mut ask = starting(&["--set", "above=80"]);
    ask.entry = Some(entry.display().to_string());
    ask.module = Some(module.display().to_string());
    let prepared = checked(&ask).unwrap();
    assert_eq!(prepared.given.streams["in"], Stream::New);
    assert_eq!(prepared.module.unwrap().bytes, THRESHOLD);
    assert_eq!(
        prepared.kept.manifest,
        felixd_core::module::hash(manifest_of(THRESHOLD).as_bytes())
    );

    // A module the entry does not name, and one felixd would refuse.
    std::fs::write(&module, FAULTY).unwrap();
    let wrong = checked(&ask).unwrap_err();
    assert!(
        wrong[0].contains(&felixd_core::module::hash(FAULTY)),
        "{wrong:?}"
    );
    std::fs::write(&module, b"not wasm").unwrap();
    let wrong = checked(&ask).unwrap_err();
    assert!(wrong[0].contains("not a module felixd runs"), "{wrong:?}");

    // Another entry, one that is not an entry, and one that is not there.
    ask.id = "getfelix/only-changes".to_owned();
    let wrong = checked(&ask).unwrap_err();
    assert!(wrong[0].contains("it is getfelix/threshold-alert, not getfelix/only"));
    std::fs::write(&entry, b"format = 1\n").unwrap();
    assert!(checked(&ask).unwrap_err().len() > 1);
    std::fs::write(&entry, vec![b' '; manifest::MAX_BYTES * 2]).unwrap();
    assert_eq!(checked(&ask).unwrap_err().len(), 1);
    std::fs::remove_file(&entry).unwrap();
    assert!(checked(&ask).is_err());
    std::fs::remove_file(&module).unwrap();
}

/// Each setting is right by itself, so only the module knows, and every node
/// would find out in turn.
#[test]
fn settings_the_module_refuses_are_refused_before_connecting() {
    let asking = |name: &str, module: &[u8], set: &[&str]| {
        let entry = file(&format!("{name}.toml"), unordered(module).as_bytes());
        let wasm = file(&format!("{name}.wasm"), module);
        let mut ask = starting(set);
        ask.entry = Some(entry.display().to_string());
        ask.module = Some(wasm.display().to_string());
        let prepared = checked(&ask);
        std::fs::remove_file(&entry).unwrap();
        std::fs::remove_file(&wasm).unwrap();
        prepared.map(drop)
    };
    let crossed = ["--set", "above=10", "--set", "below=90"];
    let wrong = asking("crossed", THRESHOLD, &crossed).unwrap_err();
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(
        wrong[0].starts_with("--module: ") && wrong[0].contains("every reading is an alert"),
        "{wrong:?}"
    );
    let apart = ["--set", "above=90", "--set", "below=10"];
    assert_eq!(asking("apart", THRESHOLD, &apart), Ok(()));
    // A module on a contract without settings.
    let wrong = asking("plain", COUNTER, &apart).unwrap_err();
    assert!(wrong[0].contains("takes none"), "{wrong:?}");
}

/// The entry names the module that the release ships, and it takes what the
/// form gives it, names included.
#[test]
fn the_released_join_takes_its_two_streams_by_name() {
    let wasm = file("join.wasm", JOIN);
    let path = wasm.display().to_string();
    let asking = |more: &[&str]| {
        let id = "getfelix/join-streams";
        let list = ["start", id, "--as", "shop", "--set", "key=/sku", "--module"];
        match parse(&args(&[&list[..], &[path.as_str()], more].concat()), &env) {
            Ok(Command::Library(Ask::Start(ask))) => checked(&ask).map(drop),
            other => panic!("{other:?}"),
        }
    };
    let (sales, products) = ("in=shop.sales", "reference=shop.products");
    assert_eq!(asking(&["--in", sales, "--in", products]), Ok(()));
    // One of them can be made with it, and the other is named.
    assert_eq!(asking(&["--in", products]), Ok(()));
    let wrong = asking(&[]).unwrap_err();
    assert!(
        wrong.len() == 1 && wrong[0].starts_with("--in reference: needs a stream there is"),
        "{wrong:?}"
    );
    std::fs::remove_file(&wasm).unwrap();
}

/// An intake nothing may reach.
struct Closed;

impl Intake for Closed {
    async fn put_module(&self, _: &str, _: Vec<u8>) -> Result<(), WriteError> {
        panic!("it puts a module")
    }

    async fn publish_request(&self, _: Vec<u8>, _: u64) -> Result<Published, WriteError> {
        panic!("it asks")
    }
}

/// Without `--module` nobody ran it, and the cluster has a copy to run.
#[test]
fn settings_the_clusters_module_refuses_are_refused_before_asking() {
    let entry = file("cluster.toml", unordered(THRESHOLD).as_bytes());
    let mut ask = starting(&["--set", "above=10", "--set", "below=90"]);
    ask.entry = Some(entry.display().to_string());
    let prepared = checked(&ask).unwrap();
    std::fs::remove_file(&entry).unwrap();
    let mut log = MemLog::default();
    let admission =
        br#"{"module":"a","input":"sys.intake","output":"wl.admission.out","state":"running"}"#;
    log.cache.insert("admission".to_owned(), admission.to_vec());
    let node = br#"{"version":"0","max_workloads":8,"held":1,"reads":12}"#;
    let hash = felixd_core::module::hash(THRESHOLD);
    for (cache, key, value) in [
        ("nodes", "node-a", node.as_slice()),
        ("modules", &hash, THRESHOLD),
    ] {
        let at = (cache.to_owned(), key.to_owned());
        log.caches.insert(at, value.to_vec());
    }
    let started = on_paused_clock(start(&log, &Closed, &ask, &prepared));
    let Err(NotStarted::Stopped(Stopped::Unasked(why))) = started else {
        panic!("{started:?}")
    };
    let why = format!("{why:#}");
    assert!(
        why.starts_with("the cluster's copy of the entry's module: ")
            && why.contains("every reading is an alert"),
        "{why}"
    );
}

/// The form says it by itself, so mission control does too.
#[test]
fn crossed_limits_are_said_at_the_setting() {
    let wrong = checked(&starting(&["--set", "above=10", "--set", "below=90"])).unwrap_err();
    assert_eq!(
        wrong,
        ["--set above: is less than \"Alert below\" (below), which is 90"]
    );
}

#[test]
fn an_entry_fx_does_not_have_is_said() {
    let why = find("getfelix/none\u{1b}", None).unwrap_err();
    assert!(why.contains("no entry getfelix/none\\x1b"), "{why}");
}

/// All that fx ships, with `id` as it is before a release has its module.
fn with_one_unpublished(id: &str) -> Shelf {
    let mut all = shipped(None);
    let kept = all.all.iter_mut().find(|k| k.entry.id.to_string() == id);
    kept.unwrap().entry.programs[0].module = "0".repeat(64);
    all
}

#[test]
fn list_says_what_each_entry_does() {
    const MASK: &str = "getfelix/mask-fields";
    let all = with_one_unpublished(MASK);
    let text = list_text(&all);
    let line = text.lines().find(|l| l.starts_with(ALERT)).unwrap();
    assert!(
        line.contains("alerts") && line.contains("Tells you when a number"),
        "{line}"
    );
    // One that can't be started says so on its own line, and the others don't.
    let off = |id: &str| {
        let line = text.lines().find(|l| l.starts_with(id)).unwrap();
        line.ends_with("(can't be started yet)")
    };
    assert!(!off(ALERT) && off(MASK), "{text}");
    let json: Value = serde_json::from_str(&list_json(&all)).unwrap();
    assert_eq!(json["entries"].as_array().unwrap().len(), SHIPPED.len());
    let published = |id: &str| {
        let all = json["entries"].as_array().unwrap();
        all.iter().find(|e| e["id"] == id).unwrap()["published"].clone()
    };
    assert_eq!(published(ALERT), true);
    assert_eq!(published(MASK), false);
    assert_eq!(json["complete"], true);
}

#[test]
fn show_says_what_an_entry_reads_and_takes() {
    let text = show_text(&find(ALERT, None).unwrap());
    for says in [
        "  in: Readings\n",
        "  for: For at least\n",
        "when left out: 0s",
        "at least one of above, below is needed",
        "above is not less than below",
    ] {
        assert!(text.contains(says), "{says:?} in {text}");
    }
    assert!(!text.contains("can't be started"), "{text}");
    let kept = with_one_unpublished("getfelix/mask-fields");
    let off = kept
        .all
        .iter()
        .map(show_text)
        .find(|t| t.contains("mask-fields"));
    let off = off.unwrap();
    assert!(off.contains("can't be started yet"), "{off}");
    let json: Value = serde_json::from_str(&show_json(&find(ALERT, None).unwrap())).unwrap();
    assert_eq!(json["id"], ALERT);
    assert_eq!(json["programs"][0]["one-of"], json!([["above", "below"]]));
    assert_eq!(json["published"], true);
    // What only a cluster's own library says is not made up here.
    assert!(json.get("state").is_none() && json.get("since").is_none());
}

fn started(settled: Settled) -> Started {
    let read = |name: &str, stream: &str, new| ninelives_start::Read {
        name: name.to_owned(),
        stream: stream.to_owned(),
        new,
    };
    Started {
        id: "boiler-alert".to_owned(),
        module: "c".repeat(64),
        module_bytes: 9,
        reads: vec![
            read("in", "wl.boiler-alert.in", true),
            read("limits", "limits", false),
        ],
        output: "wl.boiler-alert.out".to_owned(),
        copies: 1,
        request: 7,
        settled,
        unchecked: vec!["the machines\u{1b}[2J".to_owned()],
    }
}

#[test]
fn an_accepted_start_says_where_to_send_records() {
    let ask = starting(&[]);
    let accepted = started(Settled::Accepted {
        decision: 8,
        record: 9,
    });
    let text = started_text(&ask, &find(ALERT, None).unwrap(), &accepted);
    for says in [
        "request sys.intake:7\n",
        "accepted by wl.admission.out:8, recorded at sys.specs:9\n",
        "reads in from wl.boiler-alert.in, a new and empty stream: send its records there. An \
         operator has to grant whoever sends them publish on it\n",
        "reads limits from limits\n",
        "writes wl.boiler-alert.out\n",
        "copies 1 of each stream\n",
        "not checked: the machines\\x1b[2J\n",
    ] {
        assert!(text.contains(says), "{says:?} in {text}");
    }
    let json: Value =
        serde_json::from_str(&started_json(&ask, &find(ALERT, None).unwrap(), &accepted)).unwrap();
    assert_eq!(json["outcome"], "accepted");
    assert_eq!((&json["decision"], &json["record"]), (&json!(8), &json!(9)));
    assert_eq!(
        json["reads"][0],
        json!({"name": "in", "stream": "wl.boiler-alert.in", "new": true})
    );
}

#[test]
fn a_rejected_start_names_no_stream_to_send_to() {
    let ask = starting(&[]);
    let rejected = started(Settled::Rejected {
        decision: 8,
        reason: "not_reader".to_owned(),
        detail: "no\ngrant".to_owned(),
    });
    let text = started_text(&ask, &find(ALERT, None).unwrap(), &rejected);
    assert!(text.contains("rejected by wl.admission.out:8: not_reader: no\\x0agrant\n"));
    assert!(!text.contains("send its records"), "{text}");
    let json: Value =
        serde_json::from_str(&started_json(&ask, &find(ALERT, None).unwrap(), &rejected)).unwrap();
    assert_eq!(json["outcome"], "rejected");
}

#[test]
fn what_the_cluster_lacks_is_a_word_and_a_sentence() {
    let id = "boiler-alert".to_owned();
    let reasons = [Reason::NoAdmission, Reason::Taken { id }];
    let json: Value = serde_json::from_str(&not_ready_json(&reasons)).unwrap();
    assert_eq!(json["reasons"][1]["reason"], "name_taken");
    assert_eq!(json["reasons"][1]["detail"], reasons[1].to_string());
    assert_eq!(
        (&json["complete"], &json["request"]),
        (&json!(false), &Value::Null)
    );
}

/// The `system` namespace with `entries` in the library program's view, each
/// a manifest and the state it is in.
fn in_view(entries: &[(&str, State)]) -> MemLog {
    use felixd_core::views::{Entry as ViewEntry, Value as ViewValue};
    let mut log = MemLog::default();
    for (text, state) in entries {
        let entry = manifest::read(text.as_bytes()).unwrap();
        let mut value = view::json(&entry, state, "2026-12-26T00:00:00Z");
        let sha256 = felixd_core::module::hash(text.as_bytes());
        value["manifest"] = json!({"sha256": sha256, "text": text});
        let id = entry.id.to_string();
        let (publisher, name) = id.split_once('/').unwrap();
        let key = ninelives_reader::library::view_key(publisher, name);
        let value = ViewEntry {
            at: 3,
            value: ViewValue::Payload(value.to_string().into_bytes()),
        };
        log.caches.insert(("views".to_owned(), key), value.encode());
    }
    log
}

/// The threshold alert, as an entry of acme's at another version.
fn acmes() -> String {
    manifest_of(THRESHOLD)
        .replace("\"getfelix/threshold-alert\"", "\"acme/boiler\"")
        .replace("version = \"1.0.0\"", "version = \"3.1.0\"")
}

#[test]
fn the_clusters_entries_are_the_ones_listed_and_started() {
    let withdrawn = State::Withdrawn {
        why: "It loses\u{1b} alerts".to_owned(),
        instead: Some("acme/boiler".to_owned()),
    };
    let (new, old) = (acmes(), manifest_of(THRESHOLD));
    let log = in_view(&[(&new, State::Offered), (&old, withdrawn)]);
    let shelf = on_paused_clock(list(&log));
    let text = list_text(&shelf);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].starts_with("acme/boiler"), "{text}");
    let ended = "(withdrawn: It loses\\x1b alerts; acme/boiler takes its place)";
    assert!(lines[1].ends_with(ended), "{text}");
    let json: Value = serde_json::from_str(&list_json(&shelf)).unwrap();
    assert_eq!(
        (&json["from"], &json["not-cluster"]),
        (&json!("cluster"), &Value::Null)
    );
    assert_eq!(json["entries"][0]["state"], "offered");
    assert_eq!(json["entries"][0]["since"], "2026-12-26T00:00:00Z");
    assert_eq!(json["entries"][1]["replaced-by"], "acme/boiler");

    let kept = on_paused_clock(entry(&log, "acme/boiler", false)).unwrap();
    assert!(show_text(&kept).contains("in the cluster's library since 2026-12-26T00:00:00Z\n"));
    let json: Value = serde_json::from_str(&show_json(&kept)).unwrap();
    assert_eq!(
        (&json["from"], &json["state"]),
        (&json!("cluster"), &json!("offered"))
    );
    let mut ask = starting(&["--set", "above=80"]);
    ask.id = "acme/boiler".to_owned();
    let prepared = prepare(&ask, kept).unwrap();
    assert_eq!(
        prepared.kept.manifest,
        felixd_core::module::hash(new.as_bytes())
    );

    // One the publisher took back is not started, though fx carries it.
    ask.id = ALERT.to_owned();
    let kept = on_paused_clock(entry(&log, ALERT, false)).unwrap();
    let wrong = prepare(&ask, kept).unwrap_err();
    assert_eq!(wrong.len(), 1);
    assert!(
        wrong[0].starts_with("getfelix/threshold-alert was withdrawn: "),
        "{wrong:?}"
    );
    // Unless somebody says that they want fx's.
    ask.built_in = true;
    assert_eq!(given(&ask).unwrap().unwrap().from, From::Fx { why: None });
}

#[test]
fn without_the_clusters_entries_fx_says_that_these_are_its_own() {
    let none = MemLog::default();
    let mut refused = MemLog::default();
    refused.refused.push("views".to_owned());
    for (log, why) in [(&none, "keeps no library"), (&refused, "can't be read")] {
        let shelf = on_paused_clock(list(log));
        assert_eq!(shelf.all.len(), SHIPPED.len());
        let text = list_text(&shelf);
        let last = text.lines().last().unwrap();
        assert!(
            last.starts_with("these came with this fx: ") && last.contains(why),
            "{last}"
        );
        let json: Value = serde_json::from_str(&list_json(&shelf)).unwrap();
        assert_eq!(json["from"], "fx");
        assert!(json["not-cluster"].as_str().unwrap().contains(why));
    }
    for (log, why) in [(&none, "does not have it"), (&refused, "can't be read")] {
        let kept = on_paused_clock(entry(log, ALERT, false)).unwrap();
        assert!(show_text(&kept).contains(why));
        let gone = on_paused_clock(entry(log, "acme/none", false)).unwrap_err();
        assert!(gone.contains("no entry acme/none in this fx, and ") && gone.contains(why));
    }
    // Nothing is started for a library that may have it withdrawn.
    on_paused_clock(entry(&none, ALERT, true)).unwrap();
    let why = on_paused_clock(entry(&refused, ALERT, true)).unwrap_err();
    assert!(
        why.contains("can't be read") && why.contains("--built-in"),
        "{why}"
    );
}

#[test]
fn an_entry_this_fx_cannot_use_is_listed_and_not_replaced_by_its_own() {
    use felixd_core::views::{Entry as ViewEntry, Value as ViewValue};
    let mut log = in_view(&[(&manifest_of(THRESHOLD), State::Offered)]);
    let value = log.caches.values_mut().next().unwrap();
    let mut entry_now = ViewEntry::decode(value).unwrap();
    let ViewValue::Payload(json) = &mut entry_now.value else {
        panic!("{entry_now:?}")
    };
    let mut newer: Value = serde_json::from_slice(json).unwrap();
    newer["format"] = json!(2);
    *json = newer.to_string().into_bytes();
    *value = entry_now.encode();
    let shelf = on_paused_clock(list(&log));
    assert!(shelf.all.is_empty());
    let text = list_text(&shelf);
    assert!(
        text.starts_with("getfelix/threshold-alert: this fx can't use it: it is of a format"),
        "{text}"
    );
    let json: Value = serde_json::from_str(&list_json(&shelf)).unwrap();
    assert_eq!(
        (&json["complete"], &json["unread"][0]["id"]),
        (&json!(false), &json!(ALERT))
    );
    let why = on_paused_clock(entry(&log, ALERT, false)).unwrap_err();
    assert!(why.contains("this fx can't use it"), "{why}");
}
