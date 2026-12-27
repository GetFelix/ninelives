//! What a client asks admission for when a person starts an entry.

#![deny(unsafe_code)]
// Helpers outside a #[test] are not covered by clippy.toml's allowances.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use nl_library::start::{Given, SETTINGS_LEVEL, Stream, body, id, level, new_stream};
use nl_library::{Entry, read, request};
use serde_json::{Value, json};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ALERT: &str = include_str!("../entries/getfelix/threshold-alert.toml");

/// The alert without its example, which is about the one stream it reads.
fn plain() -> String {
    let (before, rest) = ALERT.split_once("[example]").unwrap();
    before.to_owned() + &rest[rest.find("[watch]").unwrap()..]
}

fn entry(text: &str) -> Entry {
    read(text.as_bytes()).unwrap()
}

fn boiler() -> Given {
    let set = |(id, value): (&str, &str)| (id.to_owned(), value.to_owned());
    Given {
        settings: [("above", "80"), ("for", "3m"), ("key", "")]
            .map(set)
            .into(),
        streams: [("in".to_owned(), Stream::New)].into(),
        module_bytes: 90_112,
    }
}

fn one(given: Given) -> BTreeMap<String, Given> {
    [("alert".to_owned(), given)].into()
}

/// Everything wrong with starting the alert as `app` with `change` made.
fn wrong(app: &str, change: impl FnOnce(&mut Given)) -> Vec<String> {
    let mut given = boiler();
    change(&mut given);
    let problems = body(&entry(ALERT), HASH, app, &one(given), 3).unwrap_err();
    problems.iter().map(ToString::to_string).collect()
}

/// felixd's own `Request` reads this one, and its admission accepts it.
#[test]
fn an_entry_starts_as_the_workload_felixd_reads() {
    let body = body(&entry(ALERT), HASH, "boiler", &one(boiler()), 3).unwrap();
    assert_eq!(
        body,
        json!({
            "entry": "getfelix/threshold-alert",
            "version": "1.1.0",
            "manifest": format!("sha256:{HASH}"),
            "items": [{"workload": {
                "format": 1,
                "id": "boiler-alert",
                "spec": {
                    "module": entry(ALERT).programs[0].module,
                    "input": "wl.boiler-alert.in",
                    "output": "wl.boiler-alert.out",
                    "settings": {"above": "80", "for": "3m"},
                    "state": "running",
                    "limits": {"fuel_per_call": 50_000_000, "max_memory_bytes": 67_108_864},
                    "labels": {
                        "library.publisher": "getfelix",
                        "library.entry": "threshold-alert",
                        "library.version": "1.1.0",
                        "library.program": "alert",
                    },
                    "reads": 12,
                    "view": "alert",
                },
                "module_bytes": 90_112,
                "replication_factor": 3,
            }}],
        })
    );
    assert_eq!(new_stream(&id("boiler", "alert")), "wl.boiler-alert.in");
}

/// What this makes is what admission's checks take.
#[test]
fn the_request_passes_the_checks_of_its_type() {
    let body = body(&entry(ALERT), HASH, "boiler", &one(boiler()), 3).unwrap();
    let app = request::start("boiler", &body).unwrap();
    assert_eq!(app.entry.entry.to_string(), "getfelix/threshold-alert");
    assert_eq!(app.items[0].name(), "boiler-alert");
}

/// All of it is said at once, each by its place in the entry.
#[test]
fn everything_wrong_with_the_form_is_said_by_its_place() {
    let named = |name: &str| {
        let stream = Stream::Named(name.to_owned());
        move |given: &mut Given| {
            given.streams.insert("in".to_owned(), stream);
        }
    };
    let system = ["program.alert.names.in: is one of the system's own streams"];
    assert_eq!(wrong("boiler", named("sys.intake")), system);
    assert_eq!(wrong("boiler", named("wl.admission.out")), system);
    assert_eq!(
        wrong("boiler", named("wl.boiler-alert.out")),
        ["program.alert.names.in: is what this program writes, so it would feed itself"]
    );
    for bad in ["", "a b", "a/b", "*", "a\u{202e}b", &"a".repeat(257)] {
        assert_eq!(
            wrong("boiler", named(bad)),
            ["program.alert.names.in: is not the name of a stream"]
        );
    }
    assert_eq!(
        wrong("", |given| *given = Given::default()),
        [
            "app: is 1 to 48 of a-z, 0-9 and -",
            "program.alert.module: is not in this cluster, so sync the library first",
            r#"program.alert.setting.above: one of "Alert above" (above), "Alert below" (below) is needed"#,
            "program.alert.names.in: is needed",
        ]
    );
    assert_eq!(
        wrong("boiler", |given| {
            given.settings.insert("abvoe".to_owned(), "80".to_owned());
            given.streams.insert("inn".to_owned(), Stream::New);
        }),
        [
            "program.alert.setting.abvoe: is not a setting of this program",
            "program.alert.names.inn: is not a stream this program asks for",
        ]
    );
}

/// A program that reads another of its entry follows it, whatever the app is
/// called, and nobody is asked for that stream.
#[test]
fn programs_of_one_entry_read_each_other() {
    let alert = plain();
    let first = alert.find("[[program]]").unwrap();
    let rest = alert.find("[watch]").unwrap();
    let second = alert[first..rest]
        .replace("name = \"alert\"", "name = \"again\"")
        .replace(
            "in = { read = \"?\", label = \"Readings\" }",
            "in = { read = \"./alert\", label = \"Alerts\" }",
        );
    let watch = alert[rest..]
        .replace("of = \"", "program = \"alert\"\nof = \"")
        .replace("[watch.table]", "[watch.table]\nprogram = \"alert\"");
    let text = format!("{}{second}{watch}", &alert[..rest]);
    let mut again = boiler();
    again.streams.clear();
    let mut given = one(boiler());
    given.insert("again".to_owned(), again.clone());

    let inputs = |given: &BTreeMap<String, Given>| {
        let body = body(&entry(&text), HASH, "boiler", given, 1).unwrap();
        let items = body["items"].as_array().unwrap().clone();
        items
            .iter()
            .map(|item| item["workload"]["spec"]["input"].clone())
            .collect::<Vec<Value>>()
    };
    assert_eq!(
        inputs(&given),
        ["wl.boiler-alert.in", "wl.boiler-alert.out"]
    );

    again.streams.insert("in".to_owned(), Stream::New);
    given.insert("again".to_owned(), again);
    given.insert("third".to_owned(), Given::default());
    let problems = body(&entry(&text), HASH, "boiler", &given, 1).unwrap_err();
    let said: Vec<String> = problems.iter().map(ToString::to_string).collect();
    assert_eq!(
        said,
        [
            "program.third: is not a program of this entry",
            "program.again.names.in: is not a stream this program asks for",
        ]
    );
}

/// An entry may ask for less than what a person fills in takes: an older felixd
/// would drop the settings and make no stream.
#[test]
fn settings_and_a_new_stream_raise_the_level_a_start_needs() {
    let text = ALERT
        .replace("level = 12", "level = 7")
        .replace("one-of = [[\"above\", \"below\"]]\n", "");
    let low = entry(&text);
    let filled = |above: &str, stream: Stream| Given {
        settings: [("above".to_owned(), above.to_owned())].into(),
        streams: [("in".to_owned(), stream)].into(),
        module_bytes: 9,
    };
    let old = || Stream::Named("readings".to_owned());
    for (given, needs) in [
        (filled("", old()), 7),
        (filled("80", old()), SETTINGS_LEVEL),
        (filled("", Stream::New), SETTINGS_LEVEL),
    ] {
        assert_eq!(level(&low, &given), needs, "{given:?}");
        let body = body(&low, HASH, "boiler", &one(given), 3).unwrap();
        assert_eq!(body["items"][0]["workload"]["spec"]["reads"], needs);
    }
    // One that asks for more keeps its own.
    let high = entry(&ALERT.replace("level = 12", "level = 13"));
    assert_eq!(level(&high, &boiler()), 13);
}

/// Several streams go in the order of the program's names, and none twice.
#[test]
fn several_streams_keep_the_order_of_their_names() {
    let text = plain().replace(
        "in = { read = \"?\", label = \"Readings\" }",
        "north = { read = \"?\", label = \"North\" }\neast = { read = \"?\", label = \"East\" }",
    );
    let streams = |north: Stream, east: Stream| Given {
        streams: [("north".to_owned(), north), ("east".to_owned(), east)].into(),
        ..boiler()
    };
    let named = |name: &str| Stream::Named(name.to_owned());
    let made = one(streams(named("readings.north"), Stream::New));
    let body_of = |given| body(&entry(&text), HASH, "boiler", given, 1);
    let spec = body_of(&made).unwrap()["items"][0]["workload"]["spec"].clone();
    assert_eq!(
        spec["inputs"],
        json!(["wl.boiler-alert.in", "readings.north"])
    );
    assert_eq!(spec.get("input"), None);

    let twice = body_of(&one(streams(Stream::New, Stream::New))).unwrap_err();
    assert_eq!(
        twice[0].to_string(),
        "program.alert.names.north: needs a stream there is: only one can be made with the program"
    );
}

/// The longest names that fit do, and one more is said, not cut.
#[test]
fn names_that_do_not_fit_are_refused() {
    let app = "a".repeat(48);
    assert!(body(&entry(ALERT), HASH, &app, &one(boiler()), 1).is_ok());
    let long = ALERT.replace(
        "name = \"alert\"",
        &format!("name = \"{}\"", "p".repeat(20)),
    );
    let given = [("p".repeat(20), boiler())].into();
    let problems = body(&entry(&long), HASH, &app, &given, 1).unwrap_err();
    assert!(
        problems[0].what.ends_with("at most 64 characters"),
        "{problems:?}"
    );
    let short = "HASH".to_owned();
    let problems = body(&entry(ALERT), &short, "boiler", &one(boiler()), 0).unwrap_err();
    assert_eq!(problems.len(), 2);
}

/// A program that goes by names gets them in its spec, and nothing else of it
/// changes: felixd's `Request` reads this one, and its admission accepts it.
#[test]
fn a_program_that_goes_by_names_has_them_in_its_spec() {
    let join = include_str!("../entries/getfelix/join-streams.toml");
    let named = |name: &str| Stream::Named(name.to_owned());
    let given = Given {
        settings: [("key".to_owned(), "/sku".to_owned())].into(),
        streams: [
            ("in".to_owned(), Stream::New),
            ("reference".to_owned(), named("wl.shop-products.out")),
        ]
        .into(),
        module_bytes: 90_112,
    };
    let given = [("join".to_owned(), given)].into();
    let body = body(&entry(join), HASH, "sales", &given, 3).unwrap();
    let spec = &body["items"][0]["workload"]["spec"];
    assert_eq!(
        spec["names"],
        json!({
            "in": {"read": "wl.sales-join.in"},
            "reference": {"read": "wl.shop-products.out"},
        })
    );
    assert_eq!(
        spec["inputs"],
        json!(["wl.sales-join.in", "wl.shop-products.out"])
    );
    assert_eq!(spec["reads"], 14);
}
