//! `/net` against `system` in memory, where the address controller writes a
//! record of each network and each card's lease.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, claim, run};

use super::super::{json as listed_json, text};
use super::*;

const IPAM: &str = "wl.ipam.out";

fn out(key: &str, value: &Value) -> Vec<u8> {
    let payload = value.to_string().into_bytes();
    let header = OutputHeader {
        input_offset: 3,
        index: 0,
    };
    let addressed = Addressed {
        name: "out",
        key: Some(key.as_bytes()),
        payload: &payload,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// office, a LAN, made by the decision at 4, with db's card 0 leased and
/// web's card 1 refused; lab, private on VLAN 3000, with no cards.
fn control() -> MemLog {
    let mut log = MemLog::default();
    log.put(IPAM, 0, claim(1, None, "node-a"));
    let office = json!({"format": 1, "kind": "lan", "vlan": 0, "subnet": "192.168.1.0/24",
        "gateway": "192.168.1.1", "dns": [], "pool": ["192.168.1.200", "192.168.1.239"],
        "responder": "192.168.1.240", "cause": {"stream": "wl.admission.out", "offset": 4}});
    log.put(IPAM, 1, out("network/office", &office));
    let lab = json!({"format": 1, "kind": "private", "vlan": 3000, "subnet": "10.20.0.0/24",
        "gateway": null, "dns": [], "pool": ["10.20.0.10", "10.20.0.99"],
        "responder": "10.20.0.2", "cause": {"stream": "wl.admission.out", "offset": 5}});
    log.put(IPAM, 2, out("network/lab", &lab));
    let leased = json!({"format": 1, "network": "office", "mac": "02:4e:00:00:00:01",
        "address": "192.168.1.201", "cause": {"stream": "wl.vm-placement.out", "offset": 9}});
    log.put(IPAM, 3, out("lease/db/0", &leased));
    let refused = json!({"format": 1, "network": "office",
        "refused": {"word": "pool_full", "reason": "no address\u{1b} is free"},
        "cause": {"stream": "wl.vm-placement.out", "offset": 10}});
    log.put(IPAM, 4, out("lease/web/1", &refused));
    log
}

fn path(text: &str) -> Path {
    parse(text).unwrap().unwrap()
}

#[test]
fn paths_under_net_are_parsed() {
    assert_eq!(path("/net").name, None);
    assert_eq!(path("/net/").name, None);
    let office = path("/net/office/");
    assert_eq!(
        (office.name.as_deref(), office.leases),
        (Some("office"), false)
    );
    assert!(path("/net/office/leases").leases);
    assert!(parse("/network").is_none() && parse("/vol/x").is_none());
    for bad in [
        "/net/Office",
        "/net/-a",
        "/net/office/cards",
        &format!("/net/{}", "a".repeat(33)),
    ] {
        assert!(parse(bad).unwrap().is_err(), "{bad}");
    }
}

#[test]
fn every_network_is_listed_with_what_it_is() {
    let listing = run(ls(&control(), &path("/net/"))).unwrap();
    let shown = text(&listing);
    assert!(
        shown.contains(
            "lab/  private, VLAN 3000, 10.20.0.0/24, pool 10.20.0.10 to 10.20.0.99, 0 cards, \
             made by wl.admission.out@5"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(
            "office/  LAN, on the machines' own network, 192.168.1.0/24, pool 192.168.1.200 to \
             192.168.1.239, gateway 192.168.1.1, 2 cards, made by wl.admission.out@4"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("2 networks from the address controller's out outputs"),
        "{shown}"
    );
    let json: Value = serde_json::from_str(&listed_json(&listing)).unwrap();
    assert_eq!(json["entries"][1]["record"]["offset"], 1);
}

#[test]
fn a_networks_leases_say_which_card_has_which_address() {
    let listing = run(ls(&control(), &path("/net/office/leases"))).unwrap();
    let shown = text(&listing);
    assert!(
        shown.contains(
            "192.168.1.201  card 0 of VM db, MAC 02:4e:00:00:00:01, asked by \
             wl.vm-placement.out@9 (wl.ipam.out@3)"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("web:1  no address: pool_full: no address\\x1b is free"),
        "{shown}"
    );
    let dir = text(&run(ls(&control(), &path("/net/office"))).unwrap());
    assert!(dir.contains("leases  2 cards, 1 with an address"), "{dir}");
    let none = run(ls(&control(), &path("/net/nope"))).unwrap_err();
    assert!(none.contains("no network nope"), "{none}");
}

#[test]
fn cat_shows_the_record_and_why_starts_there() {
    let catted = run(cat(&control(), &path("/net/office"))).unwrap();
    let cat::Shown::Records { from, tail, .. } = &catted.shown else {
        panic!()
    };
    assert_eq!((*from, *tail), (1, 2));
    assert!(run(cat(&control(), &path("/net/"))).is_err());
    assert!(run(cat(&control(), &path("/net/office/leases"))).is_err());
    let (lead, at) = run(why_from(&control(), &path("/net/office"))).unwrap();
    assert_eq!((at.stream.name.as_str(), at.offset), (IPAM, 1));
    assert!(lead.contains("network/office"), "{lead}");
    assert!(run(why_from(&control(), &path("/net/office/leases"))).is_err());
    assert!(at_not_built());
}

fn at_not_built() -> bool {
    at(&path("/net/office")).is_err()
}

#[test]
fn a_controller_with_nothing_written_has_no_networks() {
    let listing = run(ls(&MemLog::default(), &path("/net"))).unwrap();
    assert!(listing.items.is_empty());
}

#[test]
fn lease_path_supports_cat_and_why() {
    let p_ip = path("/net/office/leases/192.168.1.201");
    assert_eq!(p_ip.lease.as_deref(), Some("192.168.1.201"));
    let p_card = path("/net/office/leases/web:1");
    assert_eq!(p_card.lease.as_deref(), Some("web:1"));
    assert!(parse("/net/office/leases/not-an-ip").unwrap().is_err());
    assert!(parse("/net/office/leases/a/b").unwrap().is_err());

    let log = control();
    let catted = run(cat(&log, &p_ip)).unwrap();
    let cat::Shown::Records { from, tail, .. } = &catted.shown else {
        panic!()
    };
    assert_eq!((*from, *tail), (3, 4));

    let (lead, at) = run(why_from(&log, &p_ip)).unwrap();
    assert_eq!((at.stream.name.as_str(), at.offset), (IPAM, 3));
    assert!(lead.contains("lease/db/0"), "{lead}");

    let (lead_refused, at_refused) = run(why_from(&log, &p_card)).unwrap();
    assert_eq!(
        (at_refused.stream.name.as_str(), at_refused.offset),
        (IPAM, 4)
    );
    assert!(lead_refused.contains("lease/web/1"), "{lead_refused}");

    assert!(run(ls(&log, &p_ip)).is_err());
    assert!(run(why_from(&log, &path("/net/office/leases/192.168.1.250"))).is_err());
}

#[test]
fn vlan_reachability_is_surfaced_on_net_and_reachability_paths() {
    let p_reach = path("/net/lab/reachability");
    assert!(p_reach.reachability && !p_reach.leases);

    let mut log = control();
    // Before any probe report arrives, /net/lab/ notes no probe reports yet.
    let dir_before = text(&run(ls(&log, &path("/net/lab"))).unwrap());
    assert!(
        dir_before.contains("reachability  no probe reports yet on VLAN 3000"),
        "{dir_before}"
    );
    assert!(run(cat(&log, &p_reach)).is_err());

    // Add a broken 3-node reachability record for VLAN 3000.
    let broken = json!({
        "format": 1,
        "vlan": 3000,
        "machines": {
            "node-1": { "heard": ["node-2"], "unheard": ["node-3"] },
            "node-2": { "heard": ["node-1"], "unheard": ["node-3"] },
            "node-3": { "heard": [], "unheard": ["node-1", "node-2"] }
        }
    });
    log.put(IPAM, 5, out("heard/lab", &broken));

    let listing = run(ls(&log, &path("/net/"))).unwrap();
    let shown = text(&listing);
    assert!(
        shown.contains(
            "WARNING: node-1 does not hear node-3 on VLAN 3000: allow it on their switch ports"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(
            "node-3 does not hear node-1 and node-2 on VLAN 3000: allow it on their switch ports"
        ),
        "{shown}"
    );
    let as_json: Value = serde_json::from_str(&listed_json(&listing)).unwrap();
    assert_eq!(
        as_json["entries"][0]["record"]["reachability"]["healthy"],
        false
    );
    assert_eq!(
        as_json["entries"][0]["record"]["reachability"]["vlan"],
        3000
    );

    let reach_list = text(&run(ls(&log, &p_reach)).unwrap());
    assert!(
        reach_list.contains("node-3  does not hear node-1, node-2 on VLAN 3000"),
        "{reach_list}"
    );

    let catted = run(cat(&log, &p_reach)).unwrap();
    let cat::Shown::Records { from, tail, .. } = &catted.shown else {
        panic!()
    };
    assert_eq!((*from, *tail), (5, 6));
    assert!(run(why_from(&log, &p_reach)).is_err());

    // Once healed, /net/ and /net/lab report healthy reachability.
    let healthy = json!({
        "format": 1,
        "vlan": 3000,
        "machines": {
            "node-1": { "heard": ["node-2"], "unheard": [] },
            "node-2": { "heard": ["node-1"], "unheard": [] }
        }
    });
    log.put(IPAM, 6, out("heard/lab", &healthy));
    let shown_ok = text(&run(ls(&log, &path("/net/"))).unwrap());
    assert!(
        shown_ok.contains("VLAN 3000 reachable across 2 machines"),
        "{shown_ok}"
    );
    assert!(!shown_ok.contains("WARNING"), "{shown_ok}");
    let dir_ok = text(&run(ls(&log, &path("/net/lab"))).unwrap());
    assert!(
        dir_ok.contains("reachability  all 2 machines hear each other on VLAN 3000"),
        "{dir_ok}"
    );
}
