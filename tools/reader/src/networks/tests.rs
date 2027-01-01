#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{Addressed, OutputHeader};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

const STREAM: &str = "wl.ipam.out";

/// The controller's records, as `network_value` and the lease outputs of
/// `nl_ipam::controller` write them (plugins/ipam/src/controller.rs on
/// `drivers/controller-view`).
fn office() -> Value {
    json!({"format": 1, "kind": "lan", "vlan": 0, "subnet": "192.168.1.0/24",
        "gateway": "192.168.1.1", "dns": ["192.168.1.1"],
        "pool": ["192.168.1.200", "192.168.1.239"], "responder": "192.168.1.240",
        "cause": {"stream": "wl.admission.out", "offset": 4}})
}

fn out(key: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: 1,
        index: 0,
    };
    let addressed = Addressed {
        name: "out",
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

fn records() -> MemLog {
    let mut log = MemLog::default();
    let mut at = 0;
    let mut put = |log: &mut MemLog, payload: Vec<u8>| {
        log.put(STREAM, at, payload);
        at += 1;
    };
    put(&mut log, claim(1, None, "node-a"));
    put(
        &mut log,
        out("network/office", office().to_string().as_bytes()),
    );
    let lab = json!({"format": 1, "kind": "private", "vlan": 3000, "subnet": "10.20.0.0/24",
        "gateway": null, "dns": [], "pool": ["10.20.0.10", "10.20.0.99"], "responder": null,
        "cause": {"stream": "wl.admission.out", "offset": 5}, "copy": "shop-test"});
    put(&mut log, out("network/lab", lab.to_string().as_bytes()));
    put(&mut log, out("network/gone", lab.to_string().as_bytes()));
    put(&mut log, out("network/gone", b""));
    let leased = json!({"format": 1, "network": "office", "mac": "02:4e:00:00:00:01",
        "address": "192.168.1.201", "cause": {"stream": "wl.vm-placement.out", "offset": 9}});
    put(&mut log, out("lease/db/0", leased.to_string().as_bytes()));
    let refused = json!({"format": 1, "network": "office",
        "refused": {"word": "pool_full", "reason": "no address of the pool is free"},
        "cause": {"stream": "wl.vm-placement.out", "offset": 10}});
    put(&mut log, out("lease/web/1", refused.to_string().as_bytes()));
    put(&mut log, out("lease/old/0", leased.to_string().as_bytes()));
    put(&mut log, out("lease/old/0", b""));
    // Not this build's, and keys that are no name.
    put(&mut log, out("network/bad", br#"{"format":2}"#));
    put(&mut log, out("network/-x", office().to_string().as_bytes()));
    put(&mut log, out("lease/db/01", leased.to_string().as_bytes()));
    put(&mut log, out("nics/db", b"{}"));
    log
}

#[test]
fn networks_and_leases_are_folded_by_key() {
    let log = records();
    let read = run(Networks::read(&log)).unwrap();
    assert!(read.whole);
    assert_eq!((read.from, read.next), (0, 13));
    let names: Vec<&str> = read.networks.keys().map(String::as_str).collect();
    assert_eq!(names, ["bad", "lab", "office"]);
    let office = read.networks["office"].value.clone().unwrap();
    assert_eq!(read.networks["office"].at, 1);
    assert_eq!((office.kind.as_str(), office.vlan), ("lan", 0));
    assert_eq!(office.gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
    assert_eq!(office.pool.1, Ipv4Addr::new(192, 168, 1, 239));
    assert_eq!(office.cause.offset, 4);
    let lab = read.networks["lab"].value.clone().unwrap();
    assert_eq!(
        (lab.gateway, lab.copy.as_deref()),
        (None, Some("shop-test"))
    );
    assert!(
        read.networks["bad"]
            .value
            .as_ref()
            .unwrap_err()
            .contains("format 2")
    );
    let on: Vec<_> = read.leases_on("office").map(|(k, _)| k.clone()).collect();
    assert_eq!(on, [("db".to_owned(), 0), ("web".to_owned(), 1)]);
    let db = read.leases[&("db".to_owned(), 0)].value.clone().unwrap();
    assert_eq!(
        db.leased,
        Some((
            "02:4e:00:00:00:01".to_owned(),
            Ipv4Addr::new(192, 168, 1, 201)
        ))
    );
    let web = read.leases[&("web".to_owned(), 1)].value.clone().unwrap();
    assert_eq!(web.refused.unwrap().0, "pool_full");
    assert_eq!(read.leases_on("lab").count(), 0);
}

#[test]
fn a_controller_with_no_stream_has_no_networks_and_trimmed_records_are_said() {
    let read = run(Networks::read(&MemLog::default())).unwrap();
    assert!(read.whole && read.networks.is_empty());
    let mut log = records();
    log.floors.insert(STREAM.to_owned(), 2);
    let read = run(Networks::read(&log)).unwrap();
    assert!(!read.whole);
    assert_eq!(read.from, 2);
    assert!(!read.networks.contains_key("office"));
}

#[test]
fn a_later_look_folds_only_what_is_new() {
    let mut log = records();
    let mut read = Networks::default();
    run(read.more(&log)).unwrap();
    assert_eq!(read, run(Networks::read(&log)).unwrap());
    // What was folded is not read again, so it may be gone.
    log.floors.insert(STREAM.to_owned(), 13);
    log.put(STREAM, 13, out("network/lab", b""));
    run(read.more(&log)).unwrap();
    assert!(read.whole && read.networks.contains_key("office"));
    assert!(!read.networks.contains_key("lab"));
    assert_eq!(read.next, 14);
    // No broker has the stream for a moment: what was read stays.
    run(read.more(&MemLog::default())).unwrap();
    assert!(read.networks.contains_key("office"));
    // A shorter stream was made again.
    let mut again = MemLog::default();
    again.put(
        STREAM,
        0,
        out("network/new", office().to_string().as_bytes()),
    );
    run(read.more(&again)).unwrap();
    assert_eq!(read.networks.keys().collect::<Vec<_>>(), ["new"]);
    assert!(read.leases.is_empty());
}

#[test]
fn names_are_the_controllers() {
    for good in ["office", "a", "lab-2", &"a".repeat(32)] {
        assert!(valid_name(good), "{good}");
    }
    for bad in ["", "-a", "a-", "Lab", "a_b", &"a".repeat(33)] {
        assert!(!valid_name(bad), "{bad}");
    }
}

#[test]
fn heard_records_are_folded_and_problems_worded() {
    let mut log = records();
    let broken = json!({
        "format": 1,
        "vlan": 3000,
        "machines": {
            "node-1": { "heard": ["node-2"], "unheard": ["node-3"] },
            "node-2": { "heard": ["node-1"], "unheard": ["node-3"] },
            "node-3": { "heard": [], "unheard": ["node-1", "node-2"] }
        }
    });
    log.put(STREAM, 13, out("heard/lab", broken.to_string().as_bytes()));
    log.put(STREAM, 14, out("heard/gone", broken.to_string().as_bytes()));
    log.put(STREAM, 15, out("heard/gone", b""));
    log.put(STREAM, 16, out("heard/bad", br#"{"format": 2}"#));

    let read = run(Networks::read(&log)).unwrap();
    assert!(!read.heard.contains_key("gone"));
    assert!(
        read.heard["bad"]
            .value
            .as_ref()
            .unwrap_err()
            .contains("format 2")
    );

    let lab = read.heard["lab"].value.as_ref().unwrap();
    assert_eq!(lab.vlan, 3000);
    assert!(!lab.is_healthy());
    assert_eq!(
        lab.problems(),
        vec![
            "node-1 does not hear node-3 on VLAN 3000: allow it on their switch ports",
            "node-2 does not hear node-3 on VLAN 3000: allow it on their switch ports",
            "node-3 does not hear node-1 and node-2 on VLAN 3000: allow it on their switch ports",
        ]
    );

    let three = Heard {
        vlan: 3000,
        machines: BTreeMap::from([(
            "node-4".to_owned(),
            PeerReach {
                heard: vec![],
                unheard: vec![
                    "node-1".to_owned(),
                    "node-2".to_owned(),
                    "node-3".to_owned(),
                ],
            },
        )]),
    };
    assert_eq!(
        three.problems(),
        vec![
            "node-4 does not hear node-1, node-2 and node-3 on VLAN 3000: allow it on their switch ports"
        ]
    );

    let healthy = Heard {
        vlan: 3000,
        machines: BTreeMap::from([
            (
                "node-1".to_owned(),
                PeerReach {
                    heard: vec!["node-2".to_owned()],
                    unheard: vec![],
                },
            ),
            (
                "node-2".to_owned(),
                PeerReach {
                    heard: vec!["node-1".to_owned()],
                    unheard: vec![],
                },
            ),
        ]),
    };
    assert!(healthy.is_healthy());
    assert!(healthy.problems().is_empty());
}
