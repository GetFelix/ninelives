//! What a manifest may not hold, one change at a time to one that reads.

#![deny(unsafe_code)]
// Helpers outside a #[test] are not covered by clippy.toml's allowances.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use nl_library::entry::{Source, Version};
use nl_library::view::{State, json};
use nl_library::{Entry, read};

const GOOD: &str = include_str!("../entries/getfelix/threshold-alert.toml");

fn problems(text: &str) -> Vec<String> {
    match read(text.as_bytes()) {
        Ok(_) => Vec::new(),
        Err(problems) => problems.iter().map(ToString::to_string).collect(),
    }
}

/// `GOOD` with `from` written as `to`, once.
fn with(from: &str, to: &str) -> String {
    assert!(GOOD.contains(from), "{from:?} is not in the manifest");
    GOOD.replacen(from, to, 1)
}

fn good() -> Entry {
    read(GOOD.as_bytes()).unwrap()
}

/// Each change is refused, for one reason, at the place it was made.
#[test]
fn each_change_is_refused_where_it_is() {
    let module = format!("module = \"sha256:{}\"", good().programs[0].module);
    let cases: &[(&str, &str, &str)] = &[
        ("format = 1", "format = 2", "format 2 is not 1"),
        ("format = 1\n", "", "format = 1 is missing"),
        (
            "id = \"getfelix/threshold-alert\"",
            "id = \"index/threshold-alert\"",
            "id: index is not",
        ),
        (
            "id = \"getfelix/threshold-alert\"",
            "id = \"threshold-alert\"",
            "id: ",
        ),
        (
            "id = \"getfelix/threshold-alert\"",
            "id = \"GetFelix/threshold-alert\"",
            "id: ",
        ),
        (
            "id = \"getfelix/threshold-alert\"",
            "id = \"getfelix/a/b\"",
            "id: ",
        ),
        ("version = \"1.1.0\"", "version = \"1.0\"", "version: "),
        ("version = \"1.1.0\"", "version = \"1.0.00\"", "version: "),
        (
            "version = \"1.1.0\"",
            "version = \"1.0.0-beta\"",
            "version: ",
        ),
        ("version = \"1.1.0\"", "version = \"latest\"", "version: "),
        (
            "name = \"Threshold alert\"",
            "name = \"<b>Threshold</b>\"",
            "name: holds <",
        ),
        (
            "name = \"Threshold alert\"",
            "name = \"Threshold\\u202Ealert\"",
            "name: holds U+202E",
        ),
        (
            "name = \"Threshold alert\"",
            "name = 5",
            "name: is not text",
        ),
        ("licence = \"MIT\"\n", "", "licence: is missing"),
        (
            "category = \"alerts\"",
            "category = \"Alerts & more\"",
            "category: ",
        ),
        (
            "for = [\"home\", \"company\"]",
            "for = [\"everyone\"]",
            "for: ",
        ),
        (
            "for = [\"home\", \"company\"]",
            "for = [\"home\", \"home\"]",
            "for: lists",
        ),
        ("needs-client = 2", "needs-client = 3", "needs-client: "),
        (
            "needs-client = 2",
            "needs-client = 2\nscript = \"x\"",
            "script: is not a field",
        ),
        ("level = 12", "level = -1", "needs.level: "),
        (
            "kind = \"stream\"",
            "kind = \"stream\"\ncontract = \"0.4\"",
            "program.alert.contract: ",
        ),
        (
            "kind = \"stream\"",
            "kind = \"stream\"\ncontract = \"0.6\"",
            "needs.level: is at least 14",
        ),
        (
            "level = 12",
            "level = 12\ninterfaces = [\"vm\"]",
            "needs.interfaces: ",
        ),
        (
            "kind = \"stream\"",
            "kind = \"container\"",
            "program.alert.kind: \"container\" cannot be started yet",
        ),
        (
            "kind = \"stream\"",
            "kind = \"script\"",
            "program.alert.kind: \"script\" is not",
        ),
        (
            &module,
            "module = \"threshold:latest\"",
            "program.alert.module: ",
        ),
        (
            &module,
            "module = \"sha256:ABCD\"",
            "program.alert.module: ",
        ),
        (
            &module,
            &format!("{module}\nrun = \"sh\""),
            "program.alert.run: is not a field",
        ),
        (
            "view = \"alert\"",
            "view = \"Alert\"",
            "program.alert.view: ",
        ),
        (
            "[\"above\", \"below\"]",
            "[\"above\", \"over\"]",
            "program.alert.one-of: \"over\"",
        ),
        (
            "[[\"above\", \"below\"]]",
            "[\"above\"]",
            "program.alert.one-of: ",
        ),
        (
            "[[\"below\", \"above\"]]",
            "[\"below\", \"above\"]",
            "program.alert.ordered: holds something that is not two settings",
        ),
        (
            "[[\"below\", \"above\"]]",
            "[[\"above\", \"above\"]]",
            "program.alert.ordered: holds something that is not two settings",
        ),
        (
            "ordered = [[\"below\", \"above\"]]",
            "then-needs = [[\"for\", \"over\"]]",
            "program.alert.then-needs: \"over\" is not a setting",
        ),
        (
            "[[\"below\", \"above\"]]",
            "[[\"below\", \"over\"]]",
            "program.alert.ordered: \"over\" is not a setting",
        ),
        (
            "[[\"below\", \"above\"]]",
            "[[\"for\", \"above\"]]",
            "program.alert.ordered: \"for\" is not a number",
        ),
        (
            "[[\"below\", \"above\"]]",
            "[[\"below\", \"above\"]]\norder = 1",
            "program.alert.order: is not a field",
        ),
        (
            "read = \"?\"",
            "read = \"wl.other.out\"",
            "program.alert.names.in.read: ",
        ),
        (
            "read = \"?\"",
            "read = \"./alert\"",
            "program.alert: in reads the program itself",
        ),
        (
            "read = \"?\"",
            "read = \"./other\"",
            "program.alert: in reads ./other",
        ),
        (
            "read = \"?\"",
            "write = \"?\"",
            "program.alert.names.in.read: is missing",
        ),
        (
            "type = \"number\"",
            "type = \"password\"",
            "program.alert.setting.above.type: ",
        ),
        (
            "id = \"below\"",
            "id = \"above\"",
            "program.alert.setting: above is listed twice",
        ),
        (
            "min = 1\n",
            "min = 20000\n",
            "program.alert.setting.max-keys.min: is over max",
        ),
        (
            "min = 1\n",
            "min = nan\n",
            "program.alert.setting.max-keys.min: is not a number",
        ),
        (
            "default = \"0s\"",
            "default = \"0s\"\nmin = \"soon\"",
            "program.alert.setting.for.min: ",
        ),
        (
            "default = \"0s\"",
            "default = \"0s\"\nrequired = true",
            "program.alert.setting.for.default: ",
        ),
        (
            "default = \"0s\"",
            "default = \"0s\"\nwhole = true",
            "program.alert.setting.for.whole: is not a field",
        ),
        ("behind < 100", "cpu < 100", "watch.healthy: "),
        (
            "show = \"count\"",
            "show = \"average\"",
            "watch.figure.over.show: ",
        ),
        ("of = \"state\"\n", "", "watch.figure.over.of: is missing"),
        ("bad = \"> 0\"", "bad = \"any\"", "watch.figure.over.bad: "),
        (
            "id = \"seen\"",
            "id = \"over\"",
            "watch.figure: over is listed twice",
        ),
        (
            "type = \"state\"",
            "type = \"html\"",
            "watch.table.column[1].type: ",
        ),
        (
            "when = \"over > 0\"",
            "when = \"under > 0\"",
            "watch.alert[0].when: under",
        ),
        ("{key} is past", "{value} is past", "watch.alert[0].say: "),
    ];
    for (from, to, expected) in cases {
        let found = problems(&with(from, to));
        assert!(
            found.iter().any(|p| p.starts_with(expected)),
            "{from:?} as {to:?}: {found:#?}"
        );
    }
}

#[test]
fn every_problem_is_told_at_once() {
    let text = with("licence = \"MIT\"\n", "")
        .replacen("level = 12", "level = \"new\"", 1)
        .replacen("healthy = ", "health = ", 1);
    let found = problems(&text);
    assert_eq!(
        found,
        [
            "licence: is missing",
            "needs.level: is not a whole number from 0 to 4294967295",
            "watch.healthy: is missing",
            "watch.health: is not a field this build knows",
        ]
    );
}

#[test]
fn a_manifest_is_bounded() {
    let long = format!("{GOOD}\n#{}", "x".repeat(nl_library::manifest::MAX_BYTES));
    assert!(problems(&long)[0].contains("over 65536"));
    assert_eq!(
        read(b"\xff").unwrap_err()[0].what,
        "the manifest is not UTF-8"
    );
    assert!(problems("format = ")[0].starts_with("not TOML"));
    let deep = format!(
        "format = 1\nx = {}{}",
        "[".repeat(30_000),
        "]".repeat(30_000)
    );
    assert!(problems(&deep)[0].starts_with("not TOML"));
    let figures: String = (0..5)
        .map(|n| format!("\n[[watch.figure]]\nid = \"f{n}\"\nlabel = \"F\"\nshow = \"count\"\n"))
        .collect();
    assert_eq!(
        problems(&format!("{GOOD}{figures}"))[0],
        "watch.figure: has 7, over 6"
    );
}

/// An entry can hold several programs, one reading what another writes.
#[test]
fn an_entry_can_hold_several_programs() {
    let second = "
[[program]]
name = \"summary\"
kind = \"stream\"
module = \"sha256:1111111111111111111111111111111111111111111111111111111111111111\"
view = \"summary\"

[program.names]
b = { read = \"?\", label = \"More\" }
a = { read = \"./alert\", label = \"Alerts\" }

[watch]";
    let two = with("\n[watch]", second);
    // Its figures no longer say whose view they read.
    assert!(
        problems(&two)
            .contains(&"watch.figure.over.program: is missing: the entry has several".to_owned())
    );
    let two = two
        .replace("show = \"count\"", "show = \"count\"\nprogram = \"alert\"")
        .replace("[watch.table]", "[watch.table]\nprogram = \"alert\"");
    let entry = read(two.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let names: Vec<&str> = entry.programs.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["alert", "summary"]);
    // In the order of the names, however they were written, since that is the
    // order of the streams in the workload's spec.
    let reads: Vec<(&str, &Source)> = entry.programs[1]
        .names
        .iter()
        .map(|n| (n.name.as_str(), &n.read))
        .collect();
    assert_eq!(
        reads,
        [
            ("a", &Source::Program("alert".to_owned())),
            ("b", &Source::Asked)
        ]
    );
}

#[test]
fn versions_are_ordered_as_numbers() {
    let of = |text: &str| read(with("1.1.0", text).as_bytes()).unwrap().version;
    assert_eq!(of("1.10.0"), Version(1, 10, 0));
    assert!(of("1.10.0") > of("1.9.9"));
}

#[test]
fn clients_read_the_envelope_and_the_state() {
    let shown = json(
        &good(),
        &State::Blocked {
            why: "It loses records.".to_owned(),
            instead: Some("getfelix/other".to_owned()),
        },
        "2026-12-25T00:00:00Z",
    );
    for (field, value) in [
        ("format", "1"),
        ("id", "\"getfelix/threshold-alert\""),
        ("version", "\"1.1.0\""),
        ("kind", "\"stream\""),
        ("state", "\"blocked\""),
        ("why", "\"It loses records.\""),
        ("replaced-by", "\"getfelix/other\""),
        ("since", "\"2026-12-25T00:00:00Z\""),
        ("needs-client", "2"),
    ] {
        assert_eq!(shown[field].to_string(), value, "{field}");
    }
    let program = &shown["programs"][0];
    assert_eq!(program["names"][0]["read"], "?");
    assert_eq!(program["one-of"][0][1], "below");
    assert_eq!(program["ordered"][0][1], "above");
    assert_eq!(program["settings"][5]["max"], 10_000.0);
    assert_eq!(shown["watch"]["figures"][0]["bad"]["op"], ">");
    assert_eq!(
        shown["watch"]["healthy"]["last-input-seconds"]["limit"],
        300.0
    );
}

/// A text can have a least length, or a list of all it can be.
#[test]
fn a_text_can_be_narrowed() {
    // Its example gives the setting a field, which a narrowed text may refuse.
    let (before, rest) = GOOD.split_once("[example]").unwrap();
    let plain = before.to_owned() + &rest[rest.find("[watch]").unwrap()..];
    let text = |more: &str| {
        let text = format!("type = \"text\"\n{more}\nlabel = \"Number");
        plain.replacen("type = \"field\"\nlabel = \"Number", &text, 1)
    };
    for (more, why) in [
        ("min = 0", "min: is not a whole number from 1 to 1024"),
        ("min = \"3\"", "min: is not a whole number from 1 to 1024"),
        ("choices = \"a\"", "choices: is not 2 to 32"),
        ("choices = [\"a\"]", "choices: is not 2 to 32"),
        ("choices = [\"a\", \"a\"]", "choices: is not 2 to 32"),
        ("choices = [\"a\", 1]", "choices: is not 2 to 32"),
        ("choices = [\"a\", \" b\"]", "choices: is not 2 to 32"),
        ("min = 1\nchoices = [\"a\", \"b\"]", "min: is of no use"),
    ] {
        let found = problems(&text(more));
        let ours = found.iter().filter(|p| p.contains("setting.value"));
        assert!(
            ours.count() == 1 && found[0].contains(why),
            "{more}: {found:?}"
        );
    }
    let problem = |more: &str, value: &str| {
        let entry = nl_library::read(text(more).as_bytes()).unwrap();
        let setting = entry.programs[0].settings.iter().find(|s| s.id == "value");
        let mut program = entry.programs[0].clone();
        program.settings = vec![setting.unwrap().clone()];
        program.one_of.clear();
        program.ordered.clear();
        let given = [("value".to_owned(), value.to_owned())].into();
        let found = nl_library::settings::problems(&program, &given);
        found.into_iter().map(|p| p.what).collect::<Vec<_>>()
    };
    let choices = "choices = [\"pass\", \"drop\"]";
    assert_eq!(problem(choices, "Pass"), ["is none of pass, drop"]);
    assert!(problem(choices, "drop").is_empty() && problem(choices, "").is_empty());
    assert_eq!(problem("min = 3", "éé"), ["is at least 3 characters"]);
    assert!(problem("min = 3", "ééé").is_empty());
    // One that is not a text has neither.
    let field = with("type = \"field\"", "type = \"field\"\nmin = 3");
    assert!(
        problems(&field)[0].contains("min: is not a field"),
        "{field}"
    );
}

/// Anyone may offer a manifest, so no bytes may stop the program that reads
/// it. Every byte of a good one is changed in a few ways, and it is cut at
/// every place.
#[test]
fn no_change_of_a_byte_stops_the_reader() {
    let good = GOOD.as_bytes();
    for at in 0..good.len() {
        let _ = read(&good[..at]);
        for byte in [0, b'"', b'[', b'.', b'9', b'-', 0xFF] {
            let mut changed = good.to_vec();
            changed[at] = byte;
            let _ = read(&changed);
        }
    }
}

/// What an example, a chart and a sample may be. One that says it can be read
/// by an older client that doesn't know them is refused too.
#[test]
fn an_example_is_checked_with_the_entry() {
    for (from, to, why) in [
        (
            "value = \"/temp\"",
            "value = \"temp\"",
            "example.set: value: ",
        ),
        (
            "[example.set]",
            "[example.set]\nnothing = \"1\"",
            "example.set: ",
        ),
        ("needs-client = 2", "needs-client = 1", "needs-client: "),
        ("in = '{", "in = '", "example.step"),
        ("out = ['{", "out = ['", "example.step"),
    ] {
        let found = problems(&with(from, to));
        assert!(found.iter().any(|p| p.starts_with(why)), "{to}: {found:?}");
    }
    const SHOP: &str = include_str!("../entries/getfelix/order-check.toml");
    let shop = read(SHOP.as_bytes()).unwrap();
    assert_eq!(shop.sample.as_deref(), Some("orders"));
    assert_eq!(shop.watch.charts.len(), 1);
    for (from, to, why) in [
        ("sample = \"orders\"", "sample = \"Orders <b>\"", "sample: "),
        (
            "by = \"minute\"",
            "by = \"minute\"\nprogram = \"none\"",
            "watch.chart",
        ),
    ] {
        assert!(SHOP.contains(from), "{from}");
        let found = problems(&SHOP.replacen(from, to, 1));
        assert!(found.iter().any(|p| p.starts_with(why)), "{to}: {found:?}");
    }
}
