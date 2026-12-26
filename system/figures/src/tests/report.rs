use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::Figure::*;
use crate::report::*;

const INC: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const OWN: &str = "ec5ce35fa79bde60a97604fe9190a0cfa3c1f34de25e722a93426a48e9c8b3de";
const ISSUER: &str = "https://issuer.example";

/// The example of the design.
fn example() -> Value {
    json!({"format": 1, "machine": "core-2", "incarnation": INC, "boot": "2c91a4d8", "up_ms": 86_410_250, "span_ms": 10003, "ago_ms": 0,
        "node": {"cpu": 312, "mem": 640, "mem_kib": 65_536_000, "data": 410,
                 "rd": 1_200_000, "wr": 5_200_000, "rx": 900_000, "tx": 450_000},
        "vms": {"shop": {"cpu": 87, "mem_kib": 8_388_608, "rd": 0, "wr": 40960, "rx": 1200, "tx": 900}},
        "services": {"felix": {"up": 1, "behind": 0}, "felixd": {"up": 1, "held": 14}}})
}

fn read(value: &Value) -> Result<Report, Refused> {
    Report::read(value.to_string().as_bytes())
}

#[test]
fn it_reads_what_it_writes() {
    let report = read(&example()).unwrap();
    assert_eq!(report.node.get(Cpu), Some(312));
    assert_eq!(report.vms["shop"].get(Mem), None, "left out, not 0");
    assert_eq!(report.vms["shop"].get(Rd), Some(0));
    assert_eq!(report.services["felixd"]["held"], 14);
    let raw = report.write().unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(), example());
    assert_eq!(Report::read(&raw), Ok(report));
}

#[test]
fn what_is_no_report() {
    let with = |key: &str, value: Value| {
        let mut v = example();
        v[key] = value;
        read(&v)
    };
    assert_eq!(with("format", json!(2)), Err(Refused::Format));
    for (key, value) in [
        ("span_ms", json!(0)),
        ("span_ms", json!(120_001)),
        ("ago_ms", json!(60_001)),
    ] {
        assert_eq!(with(key, value), Err(Refused::Span), "{key}");
    }
    for (key, value) in [
        ("up_ms", json!(null)),
        ("span_ms", json!(-1)),
        ("span_ms", json!(1.5)),
        ("machine", json!(1)),
        ("boot", json!(null)),
        ("incarnation", json!(null)),
        ("vms", json!([])),
        ("services", json!({"felix": 1})),
    ] {
        assert_eq!(with(key, value), Err(Refused::Unreadable), "{key}");
    }
    let many: BTreeMap<String, Value> = (0..513).map(|n| (format!("v{n}"), json!({}))).collect();
    assert_eq!(with("vms", json!(many)), Err(Refused::Entries));
    assert_eq!(with("boot", json!("x".repeat(MAX))), Err(Refused::Long));
    for raw in [&b""[..], b"[]", b"{\"format\":1", b"\xff"] {
        assert!(Report::read(raw).is_err());
    }
    let deep = "[".repeat(60_000);
    assert_eq!(Report::read(deep.as_bytes()), Err(Refused::Unreadable));
}

/// A machine with a newer build says more. What is known still counts.
#[test]
fn what_it_does_not_know_is_passed_over() {
    let mut v = example();
    v["zone"] = json!("b");
    v["node"]["fans"] = json!(3);
    v["node"]["cpu"] = json!("a lot");
    v["node"]["mem"] = json!(5000);
    v["services"]["felix"]["name"] = json!("x");
    let report = read(&v).unwrap();
    assert_eq!(report.node.get(Cpu), None);
    assert_eq!(report.node.get(Mem), Some(1000), "a share ends at 1000");
    assert_eq!(report.services["felix"].len(), 2);
}

/// F1.
#[test]
fn a_machine_speaks_for_itself_and_its_vms() {
    let mut v = example();
    v["vms"]["other"] = json!({"cpu": 1000});
    let raw = v.to_string().into_bytes();
    let on = |machine: &str, vm: &str| machine == "core-2" && vm == "shop";
    let own = principal(ISSUER, "core-2", INC).unwrap();
    let report = Report::take(&raw, ISSUER, &own, on).unwrap();
    assert_eq!(report.vms.keys().collect::<Vec<_>>(), ["shop"]);
    let other = |issuer, machine, incarnation| principal(issuer, machine, incarnation).unwrap();
    for publisher in [
        String::new(),
        "core-2".to_owned(),
        own.to_uppercase(),
        other(ISSUER, "core-3", INC),
        other("https://issuer.other", "core-2", INC),
        other(ISSUER, "core-2", &INC.replace('0', "1")),
    ] {
        let took = Report::take(&raw, ISSUER, &publisher, |_, _| true);
        assert_eq!(took, Err(Refused::Machine), "{publisher}");
    }
}

/// The SHA-256 of `https://issuer.example|nl/core-2/0f1e…/figures`, as Felix
/// makes a principal of an issuer and a subject.
#[test]
fn a_machine_has_one_principal_for_each_time_it_joined() {
    let own = principal(ISSUER, "core-2", INC).unwrap();
    assert_eq!(own, OWN);
    for (machine, incarnation) in [
        ("core-2/x", INC),
        ("", INC),
        ("core-2", ""),
        ("core-2", &INC[1..]),
        ("core-2", &INC.to_uppercase()),
        ("core-2", "0f1e2d3c4b5a6978/796a5b4c3d2e1f0"),
    ] {
        assert_eq!(
            principal(ISSUER, machine, incarnation),
            None,
            "{machine} {incarnation}"
        );
    }
}

#[test]
fn a_report_that_waited_counts_when_it_was() {
    let mut v = example();
    v["ago_ms"] = json!(42_000);
    assert_eq!(read(&v).unwrap().ended(1_000_000), 958_000);
    assert_eq!(read(&v).unwrap().ended(5), 0);
}

#[test]
fn a_flood_ends_with_the_minute() {
    let mut flood = Flood::default();
    let admitted = (0..100).filter(|n| flood.admits(60_000 + n)).count();
    assert_eq!(admitted, 14);
    assert!(flood.admits(120_000));
}

/// The answer to the second report was lost, so it was sent again.
#[test]
fn what_is_sent_again_counts_once() {
    let mut repeats = Repeats::default();
    let mut admits = |boot: &str, up_ms: u64| {
        repeats.admits(&Report {
            boot: boot.to_owned(),
            up_ms,
            ..Report::default()
        })
    };
    let sent = [
        ("a", 0),
        ("a", 10),
        ("a", 20),
        ("a", 10),
        ("a", 20),
        ("a", 30),
    ];
    let counts = sent.map(|(boot, up)| admits(boot, up));
    assert_eq!(counts, [true, true, true, false, false, true]);
    assert!(admits("b", 5), "it started again");
}
