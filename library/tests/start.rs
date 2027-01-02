//! What a client asks admission for when a person starts an entry.

#![deny(unsafe_code)]
// Helpers outside a #[test] are not covered by clippy.toml's allowances.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use nl_library::start::{Given, OUTPUT_LEVEL, SETTINGS_LEVEL, Stream, body, id, level, new_stream};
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
    let output = Stream::of("/proc/load-summary/summary");
    assert_eq!(level(&low, &filled("", output)), OUTPUT_LEVEL);
    assert_eq!(
        level(&low, &filled("", Stream::of("/proc/load-summary"))),
        7
    );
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

/// A stream a person names, read as a program's output where its path is given.
#[test]
fn a_path_of_a_program_is_its_output() {
    let output = |id: &str, output: &str| Stream::Output {
        id: id.to_owned(),
        output: output.to_owned(),
    };
    for (text, want) in [
        (
            "/proc/load-summary/summary",
            output("load-summary", "summary"),
        ),
        ("/proc/load-summary", output("load-summary", "out")),
    ] {
        let stream = Stream::of(text);
        assert_eq!(stream, want);
        assert_eq!(stream.shown("x"), text);
        assert_eq!(stream.name("x"), "wl.load-summary.out");
        assert_eq!(stream.writer(), Some("load-summary"));
    }
    let own = Stream::of("wl.load-summary.out");
    assert_eq!(
        (own.writer(), own.shown("x")),
        (Some("load-summary"), "wl.load-summary.out".into())
    );
    assert_eq!(Stream::of("readings").writer(), None);
    // What is no such path is no stream's name either, which the form says.
    for text in [
        "/proc/",
        "/proc/Load",
        "/proc/load/",
        "/proc/load/a/b",
        "/proc/load/Out",
        "/sys/specs",
    ] {
        assert_eq!(Stream::of(text), Stream::Named(text.to_owned()));
        let said = wrong("boiler", |given| {
            given.streams.insert("in".to_owned(), Stream::of(text));
        });
        assert_eq!(
            said,
            ["program.alert.names.in: is not the name of a stream"],
            "{text}"
        );
    }
}

/// The spec names the output and asks for a felixd that reads the name: an
/// older one would give the program what is called `out`, which is nothing.
#[test]
fn a_programs_named_output_is_in_the_spec_that_reads_it() {
    let spec = |stream: &str| {
        let mut given = boiler();
        given.streams.insert("in".to_owned(), Stream::of(stream));
        let body = body(&entry(ALERT), HASH, "boiler", &one(given), 3).unwrap();
        body["items"][0]["workload"]["spec"].clone()
    };
    let named = spec("/proc/load-summary/summary");
    assert_eq!(named["input"], "wl.load-summary.out");
    assert_eq!(
        named["reads_output"],
        json!({"wl.load-summary.out": "summary"})
    );
    assert_eq!(named["reads"], OUTPUT_LEVEL);
    let usual = spec("/proc/load-summary");
    assert_eq!(usual, spec("wl.load-summary.out"));
    assert_eq!(usual.get("reads_output"), None);
    assert_eq!(usual["reads"], SETTINGS_LEVEL);
    let own = wrong("boiler", |given| {
        let own = Stream::of("/proc/boiler-alert/alert");
        given.streams.insert("in".to_owned(), own);
    });
    assert!(own[0].ends_with("so it would feed itself"), "{own:?}");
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

#[test]
fn forgejo_container_app_builds_vm_create_and_runner_description() {
    let forgejo = include_str!("../entries/getfelix/forgejo.toml");
    let entry = entry(forgejo);
    assert!(entry.is_container_only());

    let given = Given {
        settings: [
            ("domain".to_owned(), "git.home.arpa".to_owned()),
            ("network".to_owned(), "lan".to_owned()),
            ("data-gib".to_owned(), "50".to_owned()),
            ("vcpus".to_owned(), "4".to_owned()),
            ("memory-mib".to_owned(), "4096".to_owned()),
        ]
        .into(),
        streams: Default::default(),
        module_bytes: 0,
    };
    let map = [("forgejo".to_owned(), given.clone())].into();
    let built = body(&entry, HASH, "git", &map, 1).unwrap();
    // Admission's app/start@1 validator accepts the generated VM create item.
    let parsed = nl_library::request::start("git", &built).unwrap();
    assert_eq!(parsed.entry.entry.to_string(), "getfelix/forgejo");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(built["items"][0]["type"], "ninelives:vm/create@1");
    assert_eq!(built["items"][0]["key"], "git-forgejo");
    assert_eq!(built["items"][0]["body"]["vcpus"], 4);
    assert_eq!(built["items"][0]["body"]["memory_mib"], 4096);
    assert_eq!(
        built["items"][0]["body"]["nics"],
        json!([{"network": "lan"}])
    );
    assert_eq!(
        built["items"][0]["body"]["disks"],
        json!([
            {"image": "system/nl-runner", "serial": "runner", "boot": true, "read_only": true},
            {"image": "system/app-forgejo", "serial": "c0", "read_only": true},
            {"size_gib": 50, "name": "git-forgejo-data", "serial": "v-data"}
        ])
    );

    // Generated nl-runner description is embedded directly in body["app"] and
    // substitutes settings into container env.
    let desc = nl_library::start::app_description(&entry.programs[0], &given.settings).unwrap();
    assert_eq!(built["items"][0]["body"]["app"], desc);
    assert_eq!(desc["format"], 1);
    assert_eq!(desc["containers"][0]["name"], "forgejo");
    assert_eq!(desc["containers"][0]["disk"], "c0");
    assert_eq!(
        desc["containers"][0]["env"]["FORGEJO__server__DOMAIN"],
        "git.home.arpa"
    );
    assert_eq!(
        desc["containers"][0]["env"]["FORGEJO__server__ROOT_URL"],
        "https://git.home.arpa/"
    );
    assert_eq!(
        desc["containers"][0]["env"]["FORGEJO__server__SSH_PORT"],
        "2222"
    );
    assert_eq!(desc["volumes"], json!(["data"]));
    assert_eq!(desc["generate"].as_array().unwrap().len(), 2);

    // Missing required domain is refused cleanly.
    let missing = [("forgejo".to_owned(), Given::default())].into();
    let problems = body(&entry, HASH, "git", &missing, 1).unwrap_err();
    assert!(
        problems
            .iter()
            .any(|p| p.at == "program.forgejo.setting.domain"),
        "{problems:?}"
    );
}

#[test]
fn caddy_container_app_expands_settings_in_args() {
    let caddy = include_str!("../entries/getfelix/caddy.toml");
    let entry = entry(caddy);
    let given = Given {
        settings: [
            ("domain".to_owned(), "vault.internal".to_owned()),
            ("upstream".to_owned(), "10.20.0.10:8200".to_owned()),
        ]
        .into(),
        streams: Default::default(),
        module_bytes: 0,
    };
    let desc = nl_library::start::app_description(&entry.programs[0], &given.settings).unwrap();
    let args = desc["containers"][0]["args"].as_array().unwrap();
    assert_eq!(args[0], "/bin/sh");
    assert_eq!(args[1], "-c");
    let script = args[2].as_str().unwrap();
    assert!(script.contains("admin 127.0.0.1:2019"), "{script}");
    assert!(script.contains("vault.internal"), "{script}");
    assert!(script.contains("reverse_proxy 10.20.0.10:8200"), "{script}");
    assert!(
        script.contains("caddy run --config /tmp/Caddyfile"),
        "{script}"
    );
}
