#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use super::*;

/// The controller with its settings, its view and its answers, as felixd keeps
/// them.
struct Log {
    controller: Controller,
    settings: Settings,
    offset: u64,
    view: BTreeMap<String, Value>,
    answers: BTreeMap<String, Value>,
}

impl Log {
    fn new() -> Self {
        Self {
            controller: Controller::default(),
            settings: Settings::read([("lease-seconds", "600")]).unwrap(),
            offset: 0,
            view: BTreeMap::new(),
            answers: BTreeMap::new(),
        }
    }

    fn read(
        &mut self,
        stream: &str,
        at_ms: u64,
        key: &str,
        payload: &[u8],
    ) -> Result<Vec<String>, NotTaken> {
        self.offset += 1;
        let written = self.controller.step(
            &self.settings,
            Read {
                stream,
                offset: self.offset,
                at_ms,
                key: key.as_bytes(),
                payload,
            },
        )?;
        let mut keys = Vec::new();
        for w in written {
            keys.push(w.key.clone());
            match (w.to, w.value) {
                (To::Answers, value) => {
                    self.answers.insert(w.key, value.unwrap());
                }
                (To::Out, Some(value)) => {
                    self.view.insert(w.key, value);
                }
                (To::Out, None) => {
                    assert!(self.view.remove(&w.key).is_some(), "{} wasn't there", w.key);
                }
            }
        }
        Ok(keys)
    }

    /// An accepted request, and its answer.
    fn ask(&mut self, at: u64, kind: &str, name: &str, body: Value) -> Value {
        let decision = json!({"format": 1, "request": 40 + self.offset, "id": format!("network/{name}"),
            "requester": "p:ann", "reads": 14, "outcome": "granted",
            "type": format!("ninelives:network/{kind}@1"), "key": name, "body": body});
        self.read(DECISIONS, at, "", decision.to_string().as_bytes())
            .unwrap();
        self.answers[&self.offset.to_string()].clone()
    }

    fn vm(&mut self, at: u64, vm: &str, nics: Option<Value>) -> Vec<String> {
        let payload = nics.map(|n| json!({"format": 1, "nics": n}).to_string());
        let payload = payload.unwrap_or_default();
        self.read(PLACEMENT, at, &format!("nics/{vm}"), payload.as_bytes())
            .unwrap()
    }
}

fn office() -> Value {
    json!({"kind": "private", "subnet": "10.20.0.0/24", "gateway": "10.20.0.1",
        "dns": ["10.20.0.2"], "pool": ["10.20.0.10", "10.20.0.12"]})
}

fn card(nic: u8, last: u8) -> Value {
    json!({"nic": nic, "mac": format!("02:4e:00:00:00:{last:02x}"), "network": "office"})
}

#[test]
fn a_network_by_request_and_a_vm_on_it() {
    let mut l = Log::new();
    // The VM may be there first: neither stream waits for the other.
    assert_eq!(l.vm(1, "db", Some(json!([card(0, 1)]))), ["lease/db/0"]);
    assert_eq!(
        l.view["lease/db/0"],
        json!({"format": 1, "network": "office",
            "refused": {"word": "no_network", "reason": "there is no such network"},
            "cause": {"stream": PLACEMENT, "offset": 1}})
    );
    let answer = l.ask(2, "create", "office", office());
    assert_eq!(
        answer,
        json!({"format": 1, "request": 41, "network": "office", "outcome": "written"})
    );
    // As guest-leases.md has the two.
    assert_eq!(
        l.view["network/office"],
        json!({"format": 1, "kind": "private", "vlan": 4096, "subnet": "10.20.0.0/24",
            "gateway": "10.20.0.1", "dns": ["10.20.0.2"], "pool": ["10.20.0.10", "10.20.0.11"],
            "responder": "10.20.0.12", "cause": {"stream": DECISIONS, "offset": 2}})
    );
    assert_eq!(
        l.view["lease/db/0"],
        json!({"format": 1, "network": "office", "mac": "02:4e:00:00:00:01",
            "address": "10.20.0.10",
            "cause": {"stream": DECISIONS, "offset": 2}})
    );
    // In use, so it stays.
    let answer = l.ask(3, "delete", "office", json!({}));
    assert_eq!(answer["outcome"], "refused");
    assert_eq!(answer["word"], "in_use");
    assert_eq!(answer["reason"], "card 0 of db is on it");
    // Its DNS servers are the network's to say, so no lease is written again.
    let mut body = office();
    body["dns"] = json!([]);
    body.as_object_mut().unwrap().remove("kind");
    assert_eq!(l.ask(4, "change", "office", body)["outcome"], "written");
    assert_eq!(l.view["network/office"]["dns"], json!([]));

    assert_eq!(l.vm(5, "db", None), ["lease/db/0"]);
    let answer = l.ask(6, "delete", "office", json!({}));
    assert_eq!(answer["outcome"], "deleted");
    assert!(l.view.is_empty());
}

#[test]
fn a_view_never_keeps_what_is_gone() {
    let mut l = Log::new();
    l.ask(1, "create", "office", office());
    let mut fixed = card(1, 2);
    fixed["address"] = json!("10.20.0.99");
    l.vm(2, "db", Some(json!([card(0, 1), fixed])));
    assert_eq!(l.view["lease/db/1"]["address"], "10.20.0.99");
    // Another MAC is another lease, in one record and not two.
    assert_eq!(
        l.vm(3, "db", Some(json!([card(0, 3), card(1, 2)]))),
        ["lease/db/0", "lease/db/1"]
    );
    assert_eq!(l.view["lease/db/0"]["address"], "10.20.0.11");
    assert_eq!(l.view["lease/db/1"]["refused"]["word"], "pool_full");
    // A card that waited has no lease to give back, and its refusal goes too.
    assert_eq!(l.vm(4, "db", Some(json!([card(0, 3)]))), ["lease/db/1"]);
    assert_eq!(l.vm(5, "db", None), ["lease/db/0"]);
    let left: Vec<&String> = l.view.keys().collect();
    assert_eq!(left, ["network/office", "used/p:ann"]);
    // Twice the lease time later the addresses are free, and not before.
    l.vm(1_199_999, "a", Some(json!([card(0, 4)])));
    assert_eq!(l.view["lease/a/0"]["refused"]["word"], "pool_full");
    l.vm(1_200_003, "z", None);
    assert_eq!(l.view["lease/a/0"]["address"], "10.20.0.10");
}

#[test]
fn what_is_not_for_it_is_passed_over_and_what_is_not_readable_rejected() {
    let mut l = Log::new();
    let decision = |kind: &str, outcome: &str| {
        json!({"format": 1, "request": 1, "outcome": outcome, "type": kind, "key": "office",
            "body": office()})
        .to_string()
    };
    for (stream, key, payload) in [
        (DECISIONS, "", decision("ninelives:vm/create@1", "granted")),
        (
            DECISIONS,
            "",
            decision("ninelives:network/create@1", "refused"),
        ),
        // Of a workload, whose decisions have no type.
        (
            DECISIONS,
            "",
            json!({"format": 1, "request": 1, "outcome": "accepted", "id": "x"}).to_string(),
        ),
        (
            PLACEMENT,
            "vm/db",
            json!({"format": 1, "host": "a"}).to_string(),
        ),
    ] {
        assert_eq!(l.read(stream, 1, key, payload.as_bytes()), Ok(vec![]));
    }
    let nics = |v: Value| v.to_string();
    for (stream, key, payload) in [
        (DECISIONS, "", "{".to_owned()),
        (DECISIONS, "", json!({"format": 2}).to_string()),
        (PLACEMENT, "nics/db", "[]".to_owned()),
        (PLACEMENT, "nics/db", nics(json!({"format": 2, "nics": []}))),
        // A field that may mean that the card is to have no address.
        (
            PLACEMENT,
            "nics/db",
            nics(json!({"format": 1, "nics": [], "new": 1})),
        ),
        (PLACEMENT, "nics/", nics(json!({"format": 1, "nics": []}))),
        (
            PLACEMENT,
            "nics/a/b",
            nics(json!({"format": 1, "nics": []})),
        ),
        (
            PLACEMENT,
            "nics/db",
            nics(
                json!({"format": 1, "nics": [{"nic": 0, "mac": "02:4E:00:00:00:01", "network": "office"}]}),
            ),
        ),
        (PLACEMENT, "nics/db", " ".repeat(MAX_RECORD + 1)),
    ] {
        let got = l.read(stream, 1, key, payload.as_bytes());
        assert!(
            matches!(got, Err(NotTaken::Unreadable(_))),
            "{key} {payload}"
        );
    }
    assert_eq!(
        l.read("other", 1, "", b""),
        Err(NotTaken::Input("other".to_owned()))
    );
    assert!(l.view.is_empty() && l.answers.is_empty());
    // Accepted all the same with a body that doesn't read: answered, so that
    // nobody waits.
    let answer = l.ask(2, "create", "office", json!({"kind": "wan"}));
    assert_eq!(answer["word"], "body");
    assert_eq!(l.ask(3, "change", "office", office())["word"], "body");
}

#[test]
fn a_copys_vm_stays_among_its_own() {
    let mut l = Log::new();
    l.ask(1, "create", "office", office());
    let nics = json!({"format": 1, "nics": [card(0, 1)], "copy": "try"}).to_string();
    l.read(PLACEMENT, 2, "nics/try-db", nics.as_bytes())
        .unwrap();
    assert_eq!(l.view["lease/try-db/0"]["refused"]["word"], "other_copy");
}

/// An app's copy brings its own networks, by an item of admission's.
#[test]
fn a_copys_network_is_asked_for_by_name() {
    let mut l = Log::new();
    l.ask(1, "create", "office", office());
    let body = json!({"of": "office", "copy": "try"});
    assert_eq!(l.ask(2, "copy", "try-office", body)["outcome"], "written");
    let made = &l.view["network/try-office"];
    assert_eq!(
        (&made["copy"], &made["vlan"]),
        (&json!("try"), &json!(4097))
    );
    assert_eq!(made["subnet"], l.view["network/office"]["subnet"]);
    for (body, word) in [
        (json!({"of": "none", "copy": "try"}), "no_network"),
        (json!({"of": "office"}), "body"),
        (json!({"of": "office", "copy": "a/b"}), "body"),
        (json!({"of": "office", "copy": "try", "vlan": 7}), "body"),
    ] {
        assert_eq!(l.ask(3, "copy", "two-office", body)["word"], word);
    }
}

/// The networks of an app's copy go with it, also where its end is read before
/// the requests for them. Another copy of the name keeps its own.
#[test]
fn a_copys_networks_go_with_it() {
    let mut l = Log::new();
    l.ask(1, "create", "office", office());
    let body = json!({"of": "office", "copy": "try"});
    let state = |l: &mut Log, request: u64, state: &str| {
        let said = json!({"format": 1, "request": request, "state": state}).to_string();
        l.read(PLACEMENT, 2, "copy/try", said.as_bytes()).unwrap();
    };
    let there = |l: &Log| l.view.contains_key("network/try-office");
    let request = 40 + l.offset;
    l.ask(2, "copy", "try-office", body.clone());
    let card = json!({"nic": 0, "mac": "02:4e:00:00:00:01", "network": "try-office"});
    let nics = json!({"format": 1, "nics": [card], "copy": "try"}).to_string();
    l.read(PLACEMENT, 2, "nics/try-db", nics.as_bytes())
        .unwrap();
    assert!(l.view["lease/try-db/0"].get("address").is_some());
    for now in ["making", "made", "ending"] {
        state(&mut l, request, now);
        assert!(there(&l), "{now}");
    }
    // One that was refused before this one was asked for says nothing of it.
    state(&mut l, request - 1, "over");
    assert!(there(&l));
    l.vm(3, "try-db", None);
    let used = |n: u8| json!({"format": 1, "networks": n});
    assert_eq!(l.view["used/p:ann"], used(2));
    state(&mut l, request, "over");
    assert!(!there(&l));
    // It counts no more for whoever asked for it.
    assert_eq!(l.view["used/p:ann"], used(1));
    assert!(l.view.contains_key("network/office"));

    // Refused by vm-placement before the request for the network was read here.
    let request = 41 + l.offset;
    state(&mut l, request, "over");
    let refused = l.ask(4, "copy", "try-office", body.clone());
    assert_eq!(
        (&refused["request"], &refused["word"]),
        (&json!(request), &json!("over"))
    );
    assert!(!there(&l));
    let again = l.ask(5, "copy", "try-office", body);
    assert_eq!(again["outcome"], "written");
    assert!(there(&l));
    assert_eq!(l.controller.copies.over.len(), 0);
}

/// The range is a setting, as every machine's image has it. A network that is
/// there stays when it goes.
#[test]
fn a_lan_needs_a_range_set_aside() {
    let mut l = Log::new();
    let home = json!({"kind": "lan", "subnet": "192.168.1.0/24", "gateway": "192.168.1.1",
        "pool": ["192.168.1.192", "192.168.1.254"]});
    let answer = l.ask(1, "create", "home", home.clone());
    assert_eq!(answer["word"], "no_lan");
    let set = |l: &mut Log, lan: &str| {
        l.settings = Settings::read([("lease-seconds", "600"), ("lan-guests", lan)]).unwrap();
    };
    set(&mut l, "192.168.1.128/26,192.168.1.96/27");
    let answer = l.ask(2, "create", "home", home.clone());
    assert_eq!(
        (&answer["word"], &answer["reason"]),
        (
            &json!("lan_range"),
            &json!(
                "pool isn't in the range set aside for guests, 192.168.1.128/26 or 192.168.1.96/27"
            )
        )
    );
    set(&mut l, "192.168.1.192/26");
    assert_eq!(l.ask(3, "create", "home", home)["outcome"], "written");
    assert_eq!(l.view["network/home"]["vlan"], 0);
    let on_it = |address: &str| json!([{"nic": 0, "mac": "02:4e:00:00:00:01", "network": "home", "address": address}]);
    l.vm(4, "a", Some(on_it("192.168.1.9")));
    assert_eq!(l.view["lease/a/0"]["refused"]["word"], "not_in_pool");
    l.vm(5, "a", Some(on_it("192.168.1.200")));
    assert_eq!(l.view["lease/a/0"]["address"], "192.168.1.200");
}

#[test]
fn settings() {
    let read = |set: &[(&'static str, &'static str)]| Settings::read(set.iter().copied());
    assert_eq!(read(&[("lease-seconds", "600")]).unwrap().lease_ms, 600_000);
    for bad in [
        &[][..],
        &[("lease-seconds", "59")],
        &[("lease-seconds", "ten")],
        &[("lease-seconds", "600"), ("vlans", "3000-3999")],
        &[("lease-seconds", "600"), ("lan-guests", "")],
        &[("lease-seconds", "600"), ("lan-guests", "10.0.0.0/24,")],
        &[("lease-seconds", "600"), ("lan-guests", "10.0.0.1/24")],
    ] {
        assert!(read(bad).is_err(), "{bad:?}");
    }
    // New ones hold from the next record on: an address that is released then is
    // free after twice the new lease time.
    let mut l = Log::new();
    l.ask(1, "create", "office", office());
    l.vm(2, "a", Some(json!([card(0, 1)])));
    l.vm(3, "b", Some(json!([card(0, 2)])));
    l.vm(4, "a", None);
    l.settings.lease_ms = 60_000;
    l.vm(5, "b", None);
    l.vm(120_005, "c", Some(json!([card(0, 3)])));
    assert_eq!(l.view["lease/c/0"]["address"], "10.20.0.11");
}

/// volumes-and-networks.md, "Quotas".
#[test]
fn a_person_has_no_more_networks_than_their_quota() {
    let mut l = Log::new();
    let quota = |l: &mut Log, kind: &str, key: &str, body: Value| {
        let decision = json!({"format": 1, "request": 9, "requester": "p:op", "outcome": "granted",
            "type": format!("ninelives:quota/{kind}@1"), "key": key, "body": body});
        let read = l.read(DECISIONS, 1, "", decision.to_string().as_bytes());
        assert_eq!(read, Ok(Vec::new()));
    };
    let net = |n: u8| {
        json!({"kind": "private", "subnet": format!("10.20.{n}.0/24"), "dns": [],
            "pool": [format!("10.20.{n}.10"), format!("10.20.{n}.12")]})
    };
    let ask = |l: &mut Log, n: u8| {
        let said = l.ask(1, "create", &format!("n{n}"), net(n));
        said.get("word").unwrap_or(&said["outcome"]).clone()
    };
    let used = |n: u8| json!({"format": 1, "networks": n});
    assert_eq!(ask(&mut l, 1), "written");
    assert_eq!(l.view["used/p:ann"], used(1));
    quota(&mut l, "set", "everyone", json!({"networks": 2, "vms": 0}));
    assert_eq!(ask(&mut l, 2), "written");
    assert_eq!(ask(&mut l, 2), "exists");
    let said = l.ask(1, "create", "n3", net(3));
    assert_eq!(
        (&said["word"], &said["reason"]),
        (
            &json!("over_quota"),
            &json!("that would be 3 networks in all, over the quota of 2")
        )
    );
    assert_eq!(l.view["used/p:ann"], used(2));
    // Changing one makes no more of them, and one that goes makes room.
    let mut change = net(1);
    change.as_object_mut().unwrap().remove("kind");
    assert_eq!(l.ask(1, "change", "n1", change)["outcome"], "written");
    assert_eq!(l.ask(1, "delete", "n1", json!({}))["outcome"], "deleted");
    assert_eq!(ask(&mut l, 3), "written");
    // Her own stands in place of everyone's.
    quota(&mut l, "set", "p:ann", json!({"vms": 1}));
    assert_eq!(ask(&mut l, 4), "written");
    quota(&mut l, "delete", "p:ann", json!({}));
    assert_eq!(ask(&mut l, 5), "over_quota");
    quota(&mut l, "delete", "everyone", json!({}));
    assert_eq!(ask(&mut l, 5), "written");
    for n in 2..6 {
        l.ask(1, "delete", &format!("n{n}"), json!({}));
    }
    assert!(!l.view.contains_key("used/p:ann"));
}

/// vm-ha's move of a VM's port is said to be done, on the machine it names,
/// and taken out with vm-ha's own; the VM's leases stay as they are.
#[test]
fn a_port_moved_for_vm_ha() {
    let mut log = Log::new();
    log.ask(1, "create", "office", office());
    log.vm(2, "web", Some(json!([card(0, 1)])));
    let leases = log.view.clone();
    let moved = json!({"format": 1, "from": "pve-1", "to": "pve-2"}).to_string();
    let keys = log.read(HA, 3, "port/web", moved.as_bytes()).unwrap();
    assert_eq!(keys, ["port/web"]);
    assert_eq!(
        log.view["port/web"],
        json!({"format": 1, "machine": "pve-2"})
    );
    let mut without = log.view.clone();
    without.remove("port/web");
    assert_eq!(without, leases);
    // Its other keys, and what doesn't read, aren't moves.
    assert_eq!(
        log.read(HA, 4, "report/web", b"{}").unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        log.read(HA, 4, "start/v1", moved.as_bytes()).unwrap(),
        Vec::<String>::new()
    );
    for bad in [
        &b"{\"format\": 1}"[..],
        b"{\"format\": 2, \"to\": \"x\"}",
        b"{\"format\": 1, \"to\": \"\"}",
    ] {
        assert!(matches!(
            log.read(HA, 5, "port/web", bad),
            Err(NotTaken::Unreadable(_))
        ));
    }
    assert!(matches!(
        log.read(HA, 5, "port/a/b", moved.as_bytes()),
        Err(NotTaken::Unreadable(_))
    ));
    assert_eq!(log.read(HA, 6, "port/web", b"").unwrap(), ["port/web"]);
    assert!(!log.view.contains_key("port/web"));
}

/// Piece 7 (#582): `inputs.guest-dhcp` probe reports are correlated into
/// `heard/<network>` records per tagged VLAN, unchanged heartbeats emit
/// nothing, stale hosts drop after STALE_MS, deleting a network removes its
/// `heard/` record, and snapshots preserve state.
#[test]
fn vlan_probes_correlate_into_heard_records() {
    let mut log = Log::new();
    let mut body = office();
    body["vlan"] = json!(3000);
    assert_eq!(log.ask(1, "create", "corp", body)["outcome"], "written");

    let tok1 = "11".repeat(16);
    let tok2 = "22".repeat(16);
    let tok3 = "33".repeat(16);

    let report = |host: &str, token: &str, seen: &[&str]| {
        json!({
            "format": 1,
            "host": host,
            "token": token,
            "vlans": { "3000": seen }
        })
        .to_string()
    };

    // node-1 and node-2 hear each other; node-3's switch port drops VLAN 3000.
    let k1 = log
        .read(
            PROBES,
            1_000,
            "",
            report("node-1", &tok1, &[&tok2]).as_bytes(),
        )
        .unwrap();
    assert_eq!(k1, ["heard/corp"]);
    let k2 = log
        .read(
            PROBES,
            2_000,
            "",
            report("node-2", &tok2, &[&tok1]).as_bytes(),
        )
        .unwrap();
    assert_eq!(k2, ["heard/corp"]);
    let k3 = log
        .read(PROBES, 3_000, "", report("node-3", &tok3, &[]).as_bytes())
        .unwrap();
    assert_eq!(k3, ["heard/corp"]);

    assert_eq!(
        log.view["heard/corp"],
        json!({
            "format": 1,
            "vlan": 3000,
            "machines": {
                "node-1": { "heard": ["node-2"], "unheard": ["node-3"] },
                "node-2": { "heard": ["node-1"], "unheard": ["node-3"] },
                "node-3": { "heard": [], "unheard": ["node-1", "node-2"] },
            }
        })
    );

    // Repeating an identical heartbeat emits nothing.
    assert!(
        log.read(
            PROBES,
            30_000,
            "",
            report("node-1", &tok1, &[&tok2]).as_bytes()
        )
        .unwrap()
        .is_empty()
    );

    // Snapshot round-trip keeps the correlated state intact.
    let snap = serde_json::to_vec(&log.controller).unwrap();
    log.controller = serde_json::from_slice(&snap).unwrap();

    // Once the switch port allows VLAN 3000, all three hear one another.
    log.read(
        PROBES,
        40_000,
        "",
        report("node-1", &tok1, &[&tok2, &tok3]).as_bytes(),
    )
    .unwrap();
    log.read(
        PROBES,
        41_000,
        "",
        report("node-2", &tok2, &[&tok1, &tok3]).as_bytes(),
    )
    .unwrap();
    log.read(
        PROBES,
        42_000,
        "",
        report("node-3", &tok3, &[&tok1, &tok2]).as_bytes(),
    )
    .unwrap();
    assert_eq!(
        log.view["heard/corp"]["machines"]["node-3"],
        json!({ "heard": ["node-1", "node-2"], "unheard": [] })
    );

    // After STALE_MS without a report from node-3, node-3 is dropped.
    let later = 42_000 + crate::probe::STALE_MS + 1;
    log.read(
        PROBES,
        later,
        "",
        report("node-1", &tok1, &[&tok2]).as_bytes(),
    )
    .unwrap();
    log.read(
        PROBES,
        later + 1,
        "",
        report("node-2", &tok2, &[&tok1]).as_bytes(),
    )
    .unwrap();
    assert!(log.view["heard/corp"]["machines"].get("node-3").is_none());
    assert_eq!(
        log.view["heard/corp"]["machines"]["node-1"],
        json!({ "heard": ["node-2"], "unheard": [] })
    );

    // Deleting the network removes `heard/corp` from the view.
    assert_eq!(
        log.ask(later + 2, "delete", "corp", json!({}))["outcome"],
        "deleted"
    );
    assert!(!log.view.contains_key("heard/corp"));
    assert!(log.view.is_empty());

    // Malformed reports are rejected as unreadable.
    for bad in [
        &b"{\"format\": 2}"[..],
        b"{\"format\": 1, \"host\": \"\", \"token\": \"00000000000000000000000000000000\", \"vlans\": {}}",
        b"{\"format\": 1, \"host\": \"node-1\", \"token\": \"short\", \"vlans\": {}}",
        b"{\"format\": 1, \"host\": \"node-1\", \"token\": \"00000000000000000000000000000000\", \"vlans\": {\"0\": []}}",
        b"{\"format\": 1, \"host\": \"node-1\", \"token\": \"00000000000000000000000000000000\", \"vlans\": {\"4096\": []}}",
    ] {
        assert!(matches!(
            log.read(PROBES, later + 3, "", bad),
            Err(NotTaken::Unreadable(_))
        ));
    }
}

#[test]
fn undo_requests_with_metadata_are_accepted_and_leave_snapshot_clean() {
    let mut log = Log::new();
    let initial = json!({
        "kind": "private",
        "subnet": "10.20.0.0/24",
        "pool": ["10.20.0.10", "10.20.0.99"],
        "gateway": "10.20.0.1",
        "dns": ["10.20.0.2"]
    });
    assert_eq!(log.ask(1, "create", "lab", initial)["outcome"], "written");
    let then = log.controller.ipam().clone();
    let changed = json!({
        "subnet": "10.20.0.0/24",
        "pool": ["10.20.0.10", "10.20.0.99"],
        "dns": ["10.20.0.5"]
    });
    assert_eq!(log.ask(2, "change", "lab", changed)["outcome"], "written");
    let crate::alloc::undo::Undo::Ask {
        request: NetworkRequest::Change(ask),
        refused: None,
        ..
    } = crate::alloc::undo::undo(&then, log.controller.ipam(), "lab")
    else {
        panic!("expected reversible network change");
    };
    let undo_body = json!({
        "subnet": format!("{}/{}", ask.subnet, ask.prefix),
        "pool": [ask.pool.0.to_string(), ask.pool.1.to_string()],
        "gateway": ask.gateway.unwrap().to_string(),
        "dns": ask.dns.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "undo": {"to": 1}
    });
    assert_eq!(log.ask(3, "change", "lab", undo_body)["outcome"], "written");
    assert_eq!(
        crate::alloc::undo::undo(&then, log.controller.ipam(), "lab"),
        crate::alloc::undo::Undo::Same
    );
    // Delete and recreate with undo metadata.
    assert_eq!(log.ask(4, "delete", "lab", json!({}))["outcome"], "deleted");
    let recreate = json!({
        "kind": "private",
        "subnet": "10.20.0.0/24",
        "pool": ["10.20.0.10", "10.20.0.99"],
        "gateway": "10.20.0.1",
        "dns": ["10.20.0.2"],
        "undo": {"to": 1}
    });
    assert_eq!(log.ask(5, "create", "lab", recreate)["outcome"], "written");
    assert_eq!(
        crate::alloc::undo::undo(&then, log.controller.ipam(), "lab"),
        crate::alloc::undo::Undo::Same
    );
}

#[test]
fn hundred_copy_network_cycles_keep_isolation_and_leave_nothing_behind() {
    let mut log = Log::new();
    let office = json!({
        "kind": "private",
        "subnet": "10.30.0.0/24",
        "pool": ["10.30.0.10", "10.30.0.99"],
        "gateway": "10.30.0.1",
        "dns": ["10.30.0.2"]
    });
    assert_eq!(log.ask(1, "create", "office", office)["outcome"], "written");
    let orig_nics = json!({
        "format": 1,
        "nics": [{"nic": 0, "mac": "02:4e:00:00:00:01", "network": "office"}]
    });
    log.read(PLACEMENT, 2, "nics/db", orig_nics.to_string().as_bytes())
        .unwrap();
    let orig_addr = log.view["lease/db/0"]["address"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut at = 10u64;
    for round in 0..100u64 {
        let copy_name = format!("try-{round}");
        let net_name = format!("{copy_name}-office");
        let vm_name = format!("{copy_name}-db");
        let copy_ans = log.ask(
            at,
            "copy",
            &net_name,
            json!({"of": "office", "copy": copy_name}),
        );
        assert_eq!(copy_ans["outcome"], "written");
        let req = copy_ans["request"].as_u64().unwrap();
        at += 1;
        let net = log.controller.ipam().network(&net_name).unwrap();
        assert_eq!(net.gateway, None, "copy network must have no gateway");
        assert!(net.vlan >= 4096, "copy network must use an isolated tunnel");
        assert_eq!(net.copy.as_deref(), Some(copy_name.as_str()));

        // Copy VM gets original's address on copy network, and is refused on original network.
        let copy_nics = json!({
            "format": 1,
            "copy": copy_name,
            "nics": [
                {"nic": 0, "mac": "02:4e:00:00:00:01", "network": net_name},
                {"nic": 1, "mac": "02:4e:00:00:00:02", "network": "office"}
            ]
        });
        log.read(
            PLACEMENT,
            at,
            &format!("nics/{vm_name}"),
            copy_nics.to_string().as_bytes(),
        )
        .unwrap();
        at += 1;
        assert_eq!(
            log.view[&format!("lease/{vm_name}/0")]["address"],
            orig_addr
        );
        assert_eq!(
            log.view[&format!("lease/{vm_name}/1")]["refused"]["word"],
            "other_copy"
        );

        // Teardown: VM goes, copy reports over -> network and leases vanish (K6).
        log.read(PLACEMENT, at, &format!("nics/{vm_name}"), b"")
            .unwrap();
        at += 1;
        let over = json!({"format": 1, "request": req, "state": "over"});
        log.read(
            PLACEMENT,
            at,
            &format!("copy/{copy_name}"),
            over.to_string().as_bytes(),
        )
        .unwrap();
        at += 1;
        assert!(log.controller.ipam().network(&net_name).is_none());
        assert!(!log.view.contains_key(&format!("network/{net_name}")));
        assert!(!log.view.contains_key(&format!("lease/{vm_name}/0")));
        assert!(!log.view.contains_key(&format!("lease/{vm_name}/1")));
    }
    // Original network and lease are completely untouched.
    assert!(log.controller.ipam().network("office").is_some());
    assert_eq!(log.view["lease/db/0"]["address"], orig_addr);
    assert_eq!(log.controller.ipam().counts()[0], 1);
    assert_eq!(log.controller.ipam().counts()[1], 1);
}
