//! What each app is, folded from requests, and what an update does to it.

#![deny(unsafe_code)]
// Helpers outside a #[test] are not covered by clippy.toml's allowances.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};

use nl_library::app::{Act, Apps, Change, Do, State, Step};
use nl_library::request::{self, Item};
use serde_json::{Value, json};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The workload `name`, on version `v` of its module.
fn workload(name: &str, v: u32) -> Value {
    json!({"workload": {"format": 1, "id": name, "module_bytes": 1, "replication_factor": 3, "spec": {
        "module": format!("{v:064}"),
        "input": format!("wl.{name}.in"),
        "output": format!("wl.{name}.out"),
        "labels": {"library.version": format!("{v}.0.0")},
        "reads": 12,
    }}})
}

fn vm(name: &str, vcpus: u32) -> Value {
    json!({"type": "ninelives:vm/create@1", "key": name, "body": {"vcpus": vcpus}})
}

fn body(version: u32, items: &[Value]) -> Value {
    json!({
        "entry": "getfelix/receipts",
        "version": format!("{version}.0.0"),
        "manifest": format!("sha256:{HASH}"),
        "items": items,
    })
}

/// A desk, a reader and a VM, on version 1 of each.
fn first() -> Value {
    body(
        1,
        &[workload("r-desk", 1), workload("r-read", 1), vm("r-db", 1)],
    )
}

/// The desk stays, the reader changes, the VM grows, and a mailer is new.
fn second() -> Value {
    let mut desk = workload("r-desk", 1);
    desk["workload"]["spec"]["labels"]["library.version"] = json!("2.0.0");
    body(
        2,
        &[
            desk,
            workload("r-read", 2),
            vm("r-db", 2),
            workload("r-mail", 1),
        ],
    )
}

fn started() -> Apps {
    let mut apps = Apps::default();
    apps.start(10, "ana", "r", &first()).unwrap();
    apps
}

fn updating(to: &Value) -> Apps {
    let mut apps = started();
    assert_eq!(apps.update(20, "ben", "r", to), Ok(Vec::new()));
    apps
}

fn step(does: &str, program: &str) -> Value {
    json!({"update": 20, "do": does, "program": program})
}

fn end() -> Value {
    json!({"update": 20, "do": "end"})
}

fn reason<T: std::fmt::Debug>(result: Result<T, request::Refused>) -> &'static str {
    result.unwrap_err().reason
}

/// Which version of each program runs, by the last digit of its module or its
/// number of processors.
fn versions(apps: &Apps) -> Vec<(String, u64)> {
    let version = |item: &Item| match item {
        Item::Workload { request, .. } => {
            let module = request["spec"]["module"].as_str().unwrap();
            module.trim_start_matches('0').parse().unwrap()
        }
        Item::Resource { body, .. } => body["vcpus"].as_u64().unwrap(),
    };
    let runs = apps.running("r");
    runs.iter()
        .map(|item| (item.name().to_owned(), version(item)))
        .collect()
}

fn are(expected: &[(&str, u64)]) -> Vec<(String, u64)> {
    let own = |(name, version): &(&str, u64)| ((*name).to_owned(), *version);
    expected.iter().map(own).collect()
}

#[test]
fn an_app_starts_whole_and_stops_whole() {
    let mut apps = Apps::default();
    let acts = apps.start(10, "ana", "r", &first()).unwrap();
    assert_eq!(acts.len(), 3);
    assert!(acts.iter().all(|act| matches!(act, Act::Run(_))));
    assert_eq!(apps.whose("r-desk"), Some("r"));
    let kept = apps.get("r").unwrap();
    assert_eq!((kept.at, kept.by.as_str()), (10, "ana"));
    assert_eq!(reason(apps.start(11, "ana", "r", &first())), "exists");
    assert_eq!(reason(apps.stop(11, "ana", "s", &json!({}))), "no_such");

    let acts = apps.stop(12, "ben", "r", &json!({})).unwrap();
    assert_eq!(acts.len(), 3);
    assert!(acts.iter().all(|act| matches!(act, Act::Stop(_))));
    assert_eq!(apps.running("r"), []);
    assert_eq!(reason(apps.stop(13, "ana", "r", &json!({}))), "not_running");
    assert_eq!(
        reason(apps.update(13, "ana", "r", &second())),
        "not_running"
    );

    // Again under its name, on its own streams, even as a newer version.
    apps.start(14, "ana", "r", &second()).unwrap();
    assert_eq!(apps.running("r").len(), 4);
    let before = apps.get("r").unwrap().before.clone().unwrap();
    assert_eq!(before.entry.version.to_string(), "1.0.0");
}

/// `web-db-x` reads as a program of `web` and of `web-db`.
#[test]
fn a_program_is_of_one_app_even_when_it_is_gone() {
    let of = |app: &str, names: &[&str]| {
        let items: Vec<Value> = names
            .iter()
            .map(|n| workload(&format!("{app}-{n}"), 1))
            .collect();
        body(1, &items)
    };
    let mut apps = Apps::default();
    apps.start(1, "ana", "web", &of("web", &["db-x", "y"]))
        .unwrap();
    let other = of("web-db", &["x"]);
    assert_eq!(reason(apps.start(2, "eve", "web-db", &other)), "exists");
    apps.stop(3, "ana", "web", &json!({})).unwrap();
    assert_eq!(reason(apps.start(4, "eve", "web-db", &other)), "exists");
    assert_eq!(apps.whose("web-db-x"), Some("web"));

    // Held from the update on, not from the step that starts it.
    let mut apps = Apps::default();
    apps.start(1, "ana", "web", &of("web", &["y"])).unwrap();
    apps.update(2, "ana", "web", &of("web", &["y", "db-x"]))
        .unwrap();
    assert_eq!(reason(apps.start(3, "eve", "web-db", &other)), "exists");

    // Only until the update ends, when it never came to that step: nothing of
    // it ran, so it may start with other streams next time, or be another's.
    let end = json!({"update": 2, "do": "end"});
    for (kind, last) in [("step", end), ("stop", json!({}))] {
        let mut apps = apps.clone();
        let kind = format!("ninelives:app/{kind}@1");
        apps.take(3, "ana", &kind, "web", &last).unwrap();
        assert_eq!(apps.whose("web-db-x"), None);
        apps.start(4, "eve", "web-db", &other).unwrap();
    }
    apps.step("web", &json!({"update": 2, "do": "end"}))
        .unwrap();
    let mut corrected = of("web", &["y", "db-x"]);
    corrected["items"][1]["workload"]["spec"]["input"] = json!("another");
    apps.update(3, "ana", "web", &corrected).unwrap();
}

#[test]
fn an_update_says_what_changes_and_leaves_the_rest() {
    let apps = started();
    let next = request::start("r", &second()).unwrap();
    let changes = apps.changes("r", &next).unwrap();
    let own = |name: &str, change: Change| (name.to_owned(), change);
    assert_eq!(
        changes,
        [
            own("r-desk", Change::Same),
            own("r-read", Change::Changed(vec!["module".to_owned()])),
            own("r-db", Change::Changed(vec!["vcpus".to_owned()])),
            own("r-mail", Change::New),
        ]
    );
    let fewer = body(3, &[workload("r-desk", 1)]);
    let next = request::start("r", &fewer).unwrap();
    assert_eq!(
        apps.changes("r", &next).unwrap(),
        [
            own("r-desk", Change::Same),
            own("r-read", Change::Gone),
            own("r-db", Change::Gone),
        ]
    );
}

/// Each field by itself: what changes, and what an update may not.
#[test]
fn each_field_of_a_workload_changes_or_is_refused() {
    let apps = started();
    let with = |change: &dyn Fn(&mut Value)| {
        let mut next = first();
        change(&mut next["items"][0]["workload"]);
        apps.changes("r", &request::start("r", &next).unwrap())
            .map(|changes| changes[0].1.clone())
            .map_err(|refused| refused.reason)
    };
    let changed = |field: &str| Ok(Change::Changed(vec![field.to_owned()]));
    for field in ["settings", "names", "view", "limits", "on"] {
        let found = with(&|w| w["spec"][field] = json!({"a": "b"}));
        assert_eq!(found, changed(field));
    }
    assert_eq!(
        with(&|w| w["spec"]["settings"] = json!({})),
        Ok(Change::Same)
    );
    assert_eq!(
        with(&|w| w["spec"]["labels"]["team"] = json!("a")),
        changed("labels")
    );
    for field in ["input", "output"] {
        let found = with(&|w| w["spec"][field] = json!("other"));
        assert_eq!(found, Err("other_streams"));
    }
    assert_eq!(
        with(&|w| w["replication_factor"] = json!(1)),
        Err("other_streams")
    );
    assert_eq!(
        with(&|w| w["spec"]["inputs"] = json!(["a", "b"])),
        Err("other_streams")
    );
}

#[test]
fn an_update_that_is_not_this_apps_is_refused() {
    let mut apps = started();
    let mut other = second();
    other["entry"] = json!("getfelix/other");
    assert_eq!(reason(apps.update(20, "ana", "r", &other)), "another_entry");
    assert_eq!(
        reason(apps.update(20, "ana", "s", &body(1, &[workload("s-a", 1)]))),
        "no_such"
    );
    let mut kind = first();
    kind["items"][0] = vm("r-desk", 1);
    assert_eq!(reason(apps.update(20, "ana", "r", &kind)), "another_kind");
    apps.update(20, "ana", "r", &second()).unwrap();
    assert_eq!(
        reason(apps.update(21, "ana", "r", &second())),
        "update_running"
    );
}

#[test]
fn an_update_goes_by_its_steps_in_order() {
    let mut apps = updating(&second());
    let State::Updating(update) = &apps.get("r").unwrap().state else {
        panic!("it is being updated");
    };
    let steps: Vec<(Do, String)> = update
        .steps
        .iter()
        .map(|Step { does, program }| (*does, program.clone()))
        .collect();
    let expected = [
        (Do::Change, "r-read"),
        (Do::BackUp, "r-db"),
        (Do::Change, "r-db"),
        (Do::Change, "r-mail"),
    ];
    assert_eq!(steps, expected.map(|(does, name)| (does, name.to_owned())));

    for (does, program) in [("change", "r-db"), ("back-up", "r-db"), ("stop", "r-db")] {
        assert_eq!(reason(apps.step("r", &step(does, program))), "not_next");
    }
    let mut old = step("change", "r-read");
    old["update"] = json!(10);
    assert_eq!(reason(apps.step("r", &old)), "no_such_update");

    apps.step("r", &step("change", "r-read")).unwrap();
    let acts = apps.step("r", &step("back-up", "r-db")).unwrap();
    assert_eq!(acts, [Act::BackUp("r-db".to_owned())]);
    // The same request twice does it once.
    assert_eq!(reason(apps.step("r", &step("back-up", "r-db"))), "not_next");
    assert_eq!(
        versions(&apps),
        are(&[("r-desk", 1), ("r-read", 2), ("r-db", 1)])
    );
    apps.step("r", &step("change", "r-db")).unwrap();
    apps.step("r", &step("change", "r-mail")).unwrap();
    apps.step("r", &end()).unwrap();
    assert_eq!(
        versions(&apps),
        are(&[("r-desk", 1), ("r-read", 2), ("r-db", 2), ("r-mail", 1)])
    );
    let kept = apps.get("r").unwrap();
    assert_eq!(kept.state, State::Running);
    assert_eq!(kept.app.entry.version.to_string(), "2.0.0");
    assert_eq!(reason(apps.step("r", &end())), "no_such_update");
}

#[test]
fn an_update_goes_back_to_what_was() {
    let mut apps = updating(&second());
    let was = started();
    assert_eq!(reason(apps.step("r", &step("back", "r-read"))), "not_next");
    for (does, program) in [
        ("change", "r-read"),
        ("back-up", "r-db"),
        ("change", "r-db"),
        ("change", "r-mail"),
    ] {
        apps.step("r", &step(does, program)).unwrap();
    }
    let act = |apps: &mut Apps, program| apps.step("r", &step("back", program)).unwrap().remove(0);
    assert!(matches!(act(&mut apps, "r-mail"), Act::Stop(item) if item.name() == "r-mail"));
    assert!(matches!(act(&mut apps, "r-db"), Act::Restore(item) if item.name() == "r-db"));
    assert_eq!(reason(apps.step("r", &step("back", "r-db"))), "not_next");
    assert_eq!(reason(apps.step("r", &step("back", "r-desk"))), "not_next");
    assert!(matches!(act(&mut apps, "r-read"), Act::Run(item) if item.name() == "r-read"));
    apps.step("r", &end()).unwrap();
    assert_eq!(apps.running("r"), was.running("r"));
    let kept = apps.get("r").unwrap();
    assert_eq!(kept.state, State::Running);
    assert_eq!(kept.app.entry.version.to_string(), "1.0.0");
}

/// It ends with a VM on the new version and the workload back on the old one.
/// The next update starts from what is there.
#[test]
fn an_update_that_stops_halfway_says_what_runs() {
    let mut apps = updating(&second());
    for (does, program) in [
        ("change", "r-read"),
        ("back-up", "r-db"),
        ("change", "r-db"),
        ("back", "r-read"),
    ] {
        apps.step("r", &step(does, program)).unwrap();
    }
    // Once it goes back it doesn't go on.
    assert_eq!(
        reason(apps.step("r", &step("change", "r-mail"))),
        "not_next"
    );
    apps.step("r", &end()).unwrap();
    assert_eq!(apps.get("r").unwrap().state, State::Halfway);
    let now = are(&[("r-desk", 1), ("r-read", 1), ("r-db", 2)]);
    assert_eq!(versions(&apps), now);

    let next = request::start("r", &second()).unwrap();
    let changes = apps.changes("r", &next).unwrap();
    assert_eq!(changes[2], ("r-db".to_owned(), Change::Same));
    assert_eq!(changes[3], ("r-mail".to_owned(), Change::New));
}

/// What is gone stops last, and starts again when the update goes back.
#[test]
fn what_is_gone_stops_last() {
    let mut apps = updating(&body(2, &[workload("r-desk", 2)]));
    apps.step("r", &step("change", "r-desk")).unwrap();
    let acts = apps.step("r", &step("stop", "r-read")).unwrap();
    assert!(matches!(&acts[..], [Act::Stop(item)] if item.name() == "r-read"));
    assert_eq!(versions(&apps), are(&[("r-desk", 2), ("r-db", 1)]));
    let acts = apps.step("r", &step("back", "r-read")).unwrap();
    assert!(matches!(&acts[..], [Act::Run(item)] if item.name() == "r-read"));
}

/// Any order of requests, taken or refused: what the acts did to a cluster is
/// what the app says runs, and a fold of the accepted ones alone is the same.
#[test]
fn what_an_app_says_runs_is_what_was_done() {
    let bodies = [first(), second(), body(3, &[workload("r-read", 3)])];
    // How often an update ended done, back and halfway.
    let mut ended = [0; 3];
    for seed in 1..=300_u64 {
        let mut random = seed;
        let mut pick = |n: usize| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(random >> 33).unwrap() % n
        };
        let (mut apps, mut folded) = (Apps::default(), Apps::default());
        let mut cluster: BTreeMap<String, Item> = BTreeMap::new();
        // The VMs that a backup stopped and nothing started since.
        let mut stopped: BTreeSet<String> = BTreeSet::new();
        for at in 0..60_u64 {
            let programs = ["r-desk", "r-read", "r-db", "r-mail"];
            let does = ["back-up", "change", "change", "stop", "back"];
            let update = apps.get("r").map_or(0, |kept| kept.at);
            // Mostly the next step, or no update would ever get far.
            let next = apps.get("r").and_then(|kept| match &kept.state {
                State::Updating(update) => update.steps.get(update.decided).cloned(),
                _ => None,
            });
            let (kind, body) = match (pick(12), next) {
                (0, _) => ("start", bodies[pick(3)].clone()),
                (1 | 2, _) => ("update", bodies[pick(3)].clone()),
                (3, _) if pick(4) == 0 => ("stop", json!({})),
                (4, _) => ("step", json!({"update": update, "do": "end"})),
                (5.., Some(next)) => (
                    "step",
                    json!({"update": update, "do": next.does.as_str(), "program": next.program}),
                ),
                _ => (
                    "step",
                    json!({"update": update, "do": does[pick(5)], "program": programs[pick(4)]}),
                ),
            };
            let kind = format!("ninelives:app/{kind}@1");
            let was = apps.clone();
            match apps.take(at, "ana", &kind, "r", &body) {
                Err(_) => assert_eq!(apps, was, "a refused request changes nothing"),
                Ok(acts) => {
                    if let State::Updating(update) =
                        &was.get("r").map_or(State::Stopped, |k| k.state.clone())
                        && body["do"] == "end"
                    {
                        let how = match apps.get("r").unwrap().state {
                            State::Halfway => 2,
                            _ if update.back.is_empty() && update.decided > 0 => 0,
                            _ => 1,
                        };
                        ended[how] += 1;
                    }
                    assert_eq!(folded.take(at, "ana", &kind, "r", &body).unwrap(), acts);
                    for act in acts {
                        match act {
                            Act::Run(item) | Act::Restore(item) => {
                                stopped.remove(item.name());
                                cluster.insert(item.name().to_owned(), item);
                            }
                            Act::Stop(item) => {
                                stopped.remove(item.name());
                                assert!(cluster.remove(item.name()).is_some(), "it ran");
                            }
                            Act::BackUp(name) => {
                                assert!(cluster.contains_key(&name) && stopped.insert(name));
                            }
                            Act::Copy(_) | Act::Keep | Act::End => panic!("nobody asked"),
                        }
                    }
                }
            }
            let updating = apps
                .get("r")
                .is_some_and(|kept| matches!(kept.state, State::Updating(_)));
            assert!(updating || stopped.is_empty(), "{stopped:?} were left");
            let mut says = apps.running("r");
            says.sort_by(|a, b| a.name().cmp(b.name()));
            assert_eq!(says, cluster.values().cloned().collect::<Vec<Item>>());
            assert_eq!(apps, folded);
        }
    }
    assert!(ended.iter().all(|n| *n > 50), "{ended:?}");
}

/// Admission keeps one value for each app and makes the whole of them again
/// for each request, at any point of an update, with one app's programs beside
/// another's.
#[test]
fn what_is_kept_of_each_app_makes_the_same_apps() {
    let again = |apps: &Apps| {
        let kept: BTreeMap<String, Value> = apps
            .iter()
            .map(|(name, _)| (name.to_owned(), apps.keep(name).unwrap()))
            .collect();
        let read = Apps::from_kept(kept.iter().map(|(name, value)| (name.as_str(), value)));
        assert_eq!(&read.unwrap(), apps);
        kept
    };
    let mut apps = updating(&second());
    let mut other = first();
    other["items"] = json!([workload("web-r", 1)]);
    apps.start(3, "p:bob", "web", &other).unwrap();
    again(&apps);
    for asked in [
        step("change", "r-read"),
        step("back-up", "r-db"),
        step("change", "r-db"),
        step("back", "r-db"),
        step("back", "r-read"),
        end(),
    ] {
        apps.step("r", &asked).unwrap();
        again(&apps);
    }
    apps.stop(9, "p:bob", "web", &json!({})).unwrap();
    let kept = again(&apps);
    assert_eq!(apps.keep("none"), None);

    // A request about one app is decided by those it may clash with. An
    // update's new program is its app's before it runs.
    let all = |kept: &BTreeMap<String, Value>, key: &str, body: &Value| {
        let kept = kept.iter().map(|(name, value)| (name.as_str(), value));
        let some = Apps::for_request(key, body, kept).unwrap();
        some.iter()
            .map(|(name, _)| name.to_owned())
            .collect::<Vec<_>>()
    };
    let items = |name: &str| json!({"items": [workload("x-1", 1), workload(name, 1)]});
    assert_eq!(all(&kept, "x", &items("x-2")), [""; 0]);
    assert_eq!(all(&kept, "x", &items("web-r")), ["web"]);
    assert_eq!(all(&kept, "x", &json!({"items": [vm("r-db", 1)]})), ["r"]);
    assert_eq!(all(&kept, "web", &json!({})), ["web"]);
    let updating = again(&updating(&second()));
    assert_eq!(all(&updating, "x", &items("r-mail")), ["r"]);

    // A copy is decided by the app it is of too, and by whoever has a name that
    // one of its programs would.
    let mut apps = Apps::default();
    apps.start(1, "ana", "shop", &shop()).unwrap();
    let theirs = body(1, &[vm("s-x-db", 1)]);
    apps.start(2, "ana", "s", &theirs).unwrap();
    apps.copy(3, "ana", "t", &copy_of("shop")).unwrap();
    let copied = again(&apps);
    assert_eq!(all(&copied, "u", &copy_of("shop")), ["shop"]);
    assert_eq!(all(&copied, "s-x", &copy_of("shop")), ["s", "shop"]);
    assert_eq!(all(&copied, "u", &copy_of("none")), [""; 0]);

    // One that doesn't read is said, not left out.
    for (at, bad) in [
        ("/state", json!("asleep")),
        ("/programs", json!([])),
        ("/app/items/0", json!({})),
        ("/at", json!("9")),
    ] {
        let mut web = kept["web"].clone();
        *web.pointer_mut(at).unwrap() = bad;
        assert!(Apps::from_kept([("web", &web)]).is_err(), "{at}");
    }
}

/// An app of two VMs on three networks.
fn shop() -> Value {
    let machine = |name: &str, networks: &[&str]| {
        let nics: Vec<Value> = networks.iter().map(|n| json!({"network": n})).collect();
        json!({"type": "ninelives:vm/create@1", "key": name,
            "body": {"vcpus": 4, "memory_mib": 8192, "nics": nics}})
    };
    body(
        1,
        &[
            machine("shop-db", &["shop-net", "backup"]),
            machine("shop-web", &["shop-net", "home"]),
        ],
    )
}

fn copy_of(of: &str) -> Value {
    json!({"of": of})
}

#[test]
fn a_copy_is_an_app_with_the_same_description() {
    let mut apps = Apps::default();
    apps.start(10, "ana", "shop", &shop()).unwrap();
    let ask = json!({"of": "shop", "hours": 2, "less": {"shop-db": {"memory_mib": 4096}}});
    let acts = apps.copy(20, "ben", "shop-try", &ask).unwrap();
    let [Act::Copy(copying)] = &acts[..] else {
        panic!("{acts:?}");
    };
    assert_eq!(copying.hours, 2);
    let networks: Vec<&str> = copying.networks.iter().map(String::as_str).collect();
    assert_eq!(networks, ["backup", "home", "shop-net"]);
    let vms = copying.vms.iter();
    let vms: Vec<_> = vms
        .map(|(name, vm)| (name.as_str(), vm.of.as_str(), vm.less.memory_mib))
        .collect();
    let db = ("shop-try-db", "shop-db", Some(4096));
    assert_eq!(vms, [db, ("shop-try-web", "shop-web", None)]);

    let kept = apps.get("shop-try").unwrap();
    assert_eq!((kept.at, kept.by.as_str()), (20, "ben"));
    assert_eq!(kept.state, State::Running);
    let copy = kept.copy.clone().unwrap();
    assert_eq!((copy.of.as_str(), copy.at, copy.hours), ("shop", 20, 2));
    assert_eq!(kept.app.entry, apps.get("shop").unwrap().app.entry);
    assert_eq!(apps.whose("shop-try-db"), Some("shop-try"));

    // What the app would get is the same for its copy: here nothing but the
    // memory that was given to it.
    let mut again = shop();
    for (n, name) in ["shop-try-db", "shop-try-web"].into_iter().enumerate() {
        again["items"][n]["key"] = json!(name);
    }
    let next = request::start("shop-try", &again).unwrap();
    let changes = apps.changes("shop-try", &next).unwrap();
    assert_eq!(
        changes,
        [
            (
                "shop-try-db".to_owned(),
                Change::Changed(vec!["memory_mib".to_owned()])
            ),
            ("shop-try-web".to_owned(), Change::Same)
        ]
    );

    // It is a copy also after a stop and a start.
    let same = {
        let mut same = again;
        same["items"][0]["body"]["memory_mib"] = json!(4096);
        same
    };
    apps.stop(21, "ben", "shop-try", &json!({})).unwrap();
    apps.start(22, "ben", "shop-try", &same).unwrap();
    assert_eq!(apps.get("shop-try").unwrap().copy, Some(copy));
    let none = json!({});
    assert_eq!(apps.keep_copy("shop-try", &none), Ok(vec![Act::Keep]));
    assert_eq!(apps.end_copy("shop-try", &none), Ok(vec![Act::End]));
    assert_eq!(reason(apps.end_copy("shop", &none)), "not_a_copy");
    assert_eq!(reason(apps.keep_copy("shap", &none)), "no_such");

    // Its name is free once nothing is left of it, and not before.
    let gone = |update: u64| json!({"update": update, "do": "gone"});
    assert_eq!(
        reason(apps.copy(23, "ben", "shop-try", &copy_of("shop"))),
        "exists"
    );
    assert_eq!(reason(apps.step("shop-try", &gone(22))), "no_such");
    assert_eq!(reason(apps.step("shop", &gone(10))), "not_a_copy");
    assert_eq!(apps.step("shop-try", &gone(20)), Ok(Vec::new()));
    assert_eq!(apps.whose("shop-try-db"), None);
    let mut only = Apps::default();
    only.start(10, "ana", "shop", &shop()).unwrap();
    assert_eq!(apps, only);
    apps.copy(24, "ben", "shop-try", &copy_of("shop")).unwrap();
}

#[test]
fn a_copy_that_cannot_be_is_refused() {
    let mut apps = Apps::default();
    apps.start(10, "ana", "shop", &shop()).unwrap();
    apps.start(11, "ana", "r", &first()).unwrap();
    apps.copy(12, "ana", "t", &copy_of("shop")).unwrap();
    // Its one program has the name that one of a copy `s-x` would have.
    let theirs = body(1, &[vm("s-x-db", 1)]);
    apps.start(14, "ana", "s", &theirs).unwrap();
    for (key, ask, why) in [
        ("u", copy_of("shap"), "no_such"),
        ("shop", copy_of("shop"), "exists"),
        ("s-x", copy_of("shop"), "exists"),
        ("u", copy_of("t"), "is_copy"),
        ("U", copy_of("shop"), "invalid_key"),
        ("u", copy_of("a/b"), "invalid_body"),
        ("u", json!({}), "invalid_body"),
        ("u", json!({"of": "shop", "hours": 0}), "invalid_body"),
        ("u", json!({"of": "shop", "hours": 169}), "invalid_body"),
        ("u", json!({"of": "shop", "days": 1}), "invalid_body"),
        (
            "u",
            json!({"of": "shop", "allow": ["mail"]}),
            "not_supported",
        ),
        ("u", json!({"of": "shop", "without": ["db"]}), "no_such"),
        ("u", json!({"of": "shop", "less": {"db": {}}}), "no_such"),
        (
            "u",
            json!({"of": "shop", "less": {"shop-db": {"disks": 1}}}),
            "invalid_body",
        ),
        (
            "u",
            json!({"of": "shop", "without": ["shop-db", "shop-web"]}),
            "invalid_body",
        ),
        // Copied Wasm programs require an explicit seed (or null) in `seeds`.
        ("u", copy_of("r"), "invalid_body"),
        (
            "u",
            json!({"of": "r", "seeds": {"r-db": null}}),
            "invalid_body",
        ),
        (
            "u",
            json!({"of": "r", "less": {"r-desk": {"vcpus": 1}}, "seeds": {"r-desk": null, "r-read": null}}),
            "invalid_body",
        ),
        (
            "u",
            json!({"of": "r", "without": ["r-desk"], "seeds": {"r-desk": null, "r-read": null}}),
            "invalid_body",
        ),
        (
            "u",
            json!({"of": "r", "seeds": {"r-desk": {"bad": true}, "r-read": null}}),
            "invalid_body",
        ),
    ] {
        let was = apps.clone();
        assert_eq!(reason(apps.copy(20, "ana", key, &ask)), why, "{key} {ask}");
        assert_eq!(apps, was);
    }
    let vms = json!({"of": "r", "without": ["r-desk", "r-read"]});
    apps.copy(20, "ana", "u", &vms).unwrap();
    assert_eq!(apps.running("u").len(), 1);
    // One that is off is copied as it is.
    apps.stop(22, "ana", "shop", &json!({})).unwrap();
    apps.copy(23, "ana", "v", &copy_of("shop")).unwrap();
    assert_eq!(apps.get("v").unwrap().state, State::Stopped);
}

#[test]
fn a_copy_with_wasm_programs_isolates_streams_strips_effects_and_attaches_seeds() {
    let mut apps = Apps::default();
    let desk_mod = format!("{:064}", 1);
    let read_mod = format!("{:064}", 2);
    let desk = json!({"workload": {
        "format": 1, "id": "r-desk", "module_bytes": 1, "replication_factor": 3,
        "spec": {
            "module": desk_mod,
            "inputs": ["orders.in", "wl.r-read.out"],
            "output": "wl.r-desk.out",
            "reads_output": {"wl.r-read.out": "summary", "orders.in": "raw"},
            "names": {
                "orders": {"read": "orders.in", "from": "orders.in"},
                "feed": {"read": "wl.r-read.out", "from": "/proc/r-read/summary"},
                "mail": {"ask": "felixd:http/fetch@0.1.0", "credential": "smtp-key"}
            },
            "effects": {
                "kinds": ["felixd:http/fetch@0.1.0"],
                "credentials": ["smtp-key"]
            },
            "reads": 12
        }
    }});
    let reader = json!({"workload": {
        "format": 1, "id": "r-read", "module_bytes": 1, "replication_factor": 3,
        "spec": {
            "module": read_mod,
            "input": "wl.r-desk.out",
            "output": "wl.r-read.out",
            "reads": 12
        }
    }});
    apps.start(10, "ana", "r", &body(1, &[desk, reader, vm("r-db", 2)]))
        .unwrap();

    let seed = json!({
        "workload": "r-desk",
        "at": 42,
        "module": desk_mod,
        "chunks": [{"sha256": HASH, "address": "10.0.0.1:9000"}]
    });
    let acts = apps
        .copy(
            20,
            "ben",
            "r-try",
            &json!({
                "of": "r",
                "hours": 4,
                "seeds": {
                    "r-desk": seed,
                    "r-read": null
                }
            }),
        )
        .unwrap();
    let [Act::Copy(copying)] = acts.as_slice() else {
        panic!("{acts:?}");
    };
    assert_eq!(copying.vms.len(), 1);
    assert_eq!(copying.workloads.len(), 2);

    let copied_desk = &copying.workloads[0];
    assert_eq!(
        (copied_desk.of.as_str(), copied_desk.id.as_str()),
        ("r-desk", "r-try-desk")
    );
    let dspec = &copied_desk.request["spec"];
    assert_eq!(dspec["output"], "wl.r-try-desk.out");
    assert_eq!(
        dspec["inputs"],
        json!(["wl.r-try-desk.in", "wl.r-try-read.out"])
    );
    assert_eq!(
        dspec["reads_output"],
        json!({"wl.r-try-read.out": "summary"})
    );
    assert_eq!(
        dspec["names"],
        json!({
            "orders": {"read": "wl.r-try-desk.in"},
            "feed": {"read": "wl.r-try-read.out"}
        })
    );
    assert!(dspec.get("effects").is_none());
    assert_eq!(dspec["start_from"], seed);
    assert_eq!(dspec["reads"], 18);
    assert_eq!(dspec["state"], "running");

    let copied_read = &copying.workloads[1];
    assert_eq!(
        (copied_read.of.as_str(), copied_read.id.as_str()),
        ("r-read", "r-try-read")
    );
    let rspec = &copied_read.request["spec"];
    assert_eq!(rspec["input"], "wl.r-try-desk.out");
    assert_eq!(rspec["output"], "wl.r-try-read.out");
    assert!(rspec.get("start_from").is_none());
    assert_eq!(rspec["reads"], 12);

    // Ending a mixed copy stops its Wasm workloads immediately and emits Act::End for its VMs.
    let end_acts = apps.end_copy("r-try", &json!({})).unwrap();
    assert_eq!(
        end_acts
            .iter()
            .filter(|a| matches!(a, Act::Stop(Item::Workload { .. })))
            .count(),
        2
    );
    assert!(end_acts.contains(&Act::End));
    // And step(gone) cleans up the copy record once VMs are gone.
    let gone_acts = apps
        .step("r-try", &json!({"update": 20, "do": "gone"}))
        .unwrap();
    assert_eq!(gone_acts.len(), 2);
    assert!(apps.get("r-try").is_none());

    // A workloads-only copy (omitting the VM) ends and keeps cleanly without vm-placement.
    apps.copy(
        30,
        "ben",
        "r-wl",
        &json!({
            "of": "r",
            "without": ["r-db"],
            "seeds": {"r-desk": seed, "r-read": null}
        }),
    )
    .unwrap();
    assert_eq!(apps.keep_copy("r-wl", &json!({})).unwrap(), vec![]);
    assert!(apps.get("r-wl").unwrap().copy.is_none());

    apps.copy(
        31,
        "ben",
        "r-wl2",
        &json!({
            "of": "r",
            "without": ["r-db"],
            "seeds": {"r-desk": null, "r-read": null}
        }),
    )
    .unwrap();
    let ended = apps.end_copy("r-wl2", &json!({})).unwrap();
    assert_eq!(ended.len(), 2);
    assert!(
        ended
            .iter()
            .all(|a| matches!(a, Act::Stop(Item::Workload { .. })))
    );
    assert!(apps.get("r-wl2").is_none());
    assert_eq!(apps.whose("r-wl2-desk"), None);
}
