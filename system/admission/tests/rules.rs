//! What each rule accepts, asks for and refuses, through felixd's own
//! `admission::step`, as the module runs it.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use felixd_core::admission::{Decision, Outcome, Owners, Reason, Request, TypedRequest};
use felixd_core::admission::{overlapping_grants, step};
use felixd_core::revocations::Grant;
use felixd_core::rules::Rules;
use nl_admission::{TYPES, policy};
use nl_vm_placement::placement;
use serde_json::{Value, json};

const ANA: &str = "p:ana";
const BEN: &str = "p:ben";
const COPIER: &str = "p:copier";
/// 2026-12-26 00:00 UTC, in seconds.
const NOW: u64 = 1_798_243_200;

/// Admission with a copy of the rules in which `who` holds each of `grants`,
/// `grant=pattern`.
struct Admission {
    owners: Owners,
    offset: u64,
    now: u64,
}

impl Admission {
    fn new(grants: &[(&str, &[&str])]) -> Admission {
        let grants: Vec<Grant> = grants
            .iter()
            .flat_map(|(who, grants)| {
                grants.iter().map(|grant| Grant {
                    subject: (*who).to_owned(),
                    object: format!("stream:t/ns.sys/ask.{grant}"),
                    action: "stream.publish".to_owned(),
                })
            })
            .collect();
        let mut admission = Admission {
            owners: Owners::default(),
            offset: 0,
            now: NOW,
        };
        let copy = Rules::of("t", "ns", &grants, &[]);
        assert_eq!(admission.step(COPIER, &copy.encode()), []);
        admission
    }

    /// One where Ana holds every grant on everything.
    fn anas() -> Admission {
        let all = TYPES
            .iter()
            .flat_map(|t| std::iter::once(&t.grant).chain(t.also));
        let all: Vec<String> = all.map(|grant| format!("{grant}=.*")).collect();
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        Admission::new(&[(ANA, &all)])
    }

    fn step(&mut self, who: &str, payload: &[u8]) -> Vec<Decision> {
        self.offset += 1;
        step(
            &policy(),
            &mut self.owners,
            self.offset,
            self.now * 1_000_000,
            Some(who),
            payload,
            &[COPIER.to_owned()],
        )
    }

    fn all(&mut self, who: &str, kind: &str, key: &str, body: Value) -> Vec<Decision> {
        let kind = format!("ninelives:{kind}@1");
        self.step(who, &TypedRequest::new(&kind, key, body).encode())
    }

    /// The word of the refusal, or `ok`.
    fn ask(&mut self, who: &str, kind: &str, key: &str, body: Value) -> String {
        word(&self.all(who, kind, key, body)[0])
    }
}

fn word(decision: &Decision) -> String {
    match &decision.outcome {
        Outcome::Granted { .. } | Outcome::Accepted { .. } => "ok".to_owned(),
        Outcome::Rejected {
            reason: Reason::Refused,
            word,
            ..
        } => word.clone().unwrap(),
        Outcome::Rejected { reason, .. } => reason.to_string(),
        other => panic!("{other:?}"),
    }
}

fn detail(decision: &Decision) -> &str {
    match &decision.outcome {
        Outcome::Rejected { detail, .. } => detail,
        other => panic!("{other:?}"),
    }
}

fn vm() -> Value {
    json!({
        "vcpus": 2,
        "memory_mib": 2048,
        "disks": [
            {"size_gib": 20, "image": "public/debian-13", "boot": true},
            {"volume": "pgdata"},
        ],
        "nics": [{"network": "office"}],
    })
}

fn network() -> Value {
    json!({"kind": "private", "subnet": "10.20.0.0/24", "pool": ["10.20.0.10", "10.20.0.250"]})
}

#[test]
fn no_grant_reaches_another() {
    assert_eq!(overlapping_grants(TYPES), Ok(()));
    for (i, rule) in TYPES.iter().enumerate() {
        assert!(
            TYPES[..i].iter().all(|r| r.kind != rule.kind),
            "{}",
            rule.kind
        );
    }
}

/// Each type with a body it takes. Its own grant is enough or not, and nobody
/// has anything without one.
#[test]
fn every_type_needs_its_own_grant() {
    let bodies = [
        ("vm/create", "db", vm()),
        ("vm/reconfigure", "db", vm()),
        ("vm/start", "db", json!({})),
        ("vm/stop", "db", json!({"how": "clean"})),
        ("vm/delete", "db", json!({"volumes": "keep"})),
        ("volume/create", "pgdata", json!({"size_gib": 20})),
        ("volume/grow", "pgdata", json!({"size_gib": 40})),
        ("volume/delete", "pgdata", json!({})),
        ("network/create", "office", network()),
        ("network/change", "office", {
            let mut whole = network();
            whole.as_object_mut().unwrap().remove("kind");
            whole
        }),
        ("network/delete", "office", json!({})),
        ("node/reboot", "core-2", stop(120)),
        ("node/poweroff", "core-2", stop(120)),
        ("library/offer", "acme.importer", offer("1.0.0", 'a')),
        ("library/withdraw", "acme.importer", offer("1.0.0", 'a')),
        (
            "app/start",
            "shop",
            app(&[workload("shop-desk", "running")]),
        ),
        ("app/stop", "shop", json!({})),
        ("alert/set", "busy", alert("node/*")),
        ("alert/delete", "busy", json!({})),
        ("web/open", "shop.example", address()),
        ("web/close", "shop.example", json!({})),
    ];
    assert_eq!(bodies.len(), TYPES.len());
    let mut admission = Admission::anas();
    let mut nobody = Admission::new(&[(ANA, &["vm.create=.*"])]);
    for (kind, key, body) in bodies {
        assert_eq!(
            nobody.ask(BEN, kind, key, body.clone()),
            "no_grant",
            "{kind}"
        );
        assert_eq!(admission.ask(ANA, kind, key, body), "ok", "{kind}");
        // A body with a field that nothing here knows means more than was
        // understood. (A closed address isn't open to be closed again.)
        if kind != "app/start" && kind != "web/close" {
            let body = json!({"surprise": 1});
            let refused = admission.ask(ANA, kind, key, body);
            assert!(refused == "invalid_body", "{kind}: {refused}");
        }
    }
}

#[test]
fn a_vm_needs_a_grant_on_each_thing_it_names() {
    let mut admission = Admission::new(&[
        (
            ANA,
            &[
                "vm.create=web-.*",
                "vm.reconfigure=web-.*",
                "network.attach=office",
                "volume.attach=pgdata",
                "image.read=public.debian-13",
            ],
        ),
        (
            BEN,
            &[
                "vm.create=.*",
                "network.attach=office",
                "volume.attach=pgdata",
            ],
        ),
    ]);
    assert_eq!(admission.ask(ANA, "vm/create", "web-1", vm()), "ok");
    assert_eq!(admission.ask(ANA, "vm/create", "db", vm()), "no_grant");
    let without = |admission: &mut Admission, who, at: &str, other: &str, grant: &str| {
        let mut body = vm();
        *body.pointer_mut(at).unwrap() = json!(other);
        for kind in ["vm/create", "vm/reconfigure"] {
            let decided = admission.all(who, kind, "web-1", body.clone()).remove(0);
            assert_eq!(word(&decided), "no_grant", "{at}");
            assert!(detail(&decided).contains(grant), "{decided:?}");
        }
    };
    without(
        &mut admission,
        ANA,
        "/nics/0/network",
        "lab",
        "network.attach on lab",
    );
    without(
        &mut admission,
        ANA,
        "/disks/1/volume",
        "other",
        "volume.attach on other",
    );
    without(
        &mut admission,
        ANA,
        "/disks/0/image",
        "ben/secret",
        "image.read on ben.secret",
    );
    // A name for a new disk is a volume of that name, as made by itself.
    let mut body = vm();
    body["disks"][0]["name"] = json!("db-data");
    let decided = admission.all(ANA, "vm/create", "web-1", body.clone());
    assert_eq!(word(&decided[0]), "no_grant");
    assert!(detail(&decided[0]).contains("volume.create on db-data"));
    let mut all = Admission::anas();
    assert_eq!(all.ask(ANA, "vm/create", "web-1", body), "ok");
    // Ben may make VMs, but not from that image.
    assert_eq!(admission.ask(BEN, "vm/create", "web-1", vm()), "no_grant");
}

/// What admission accepts, `vm-placement` reads, and what it would ignore is
/// refused.
#[test]
fn a_vm_request_that_could_not_be_carried_out_is_refused() {
    let mut admission = Admission::anas();
    let mut small = vm();
    small["memory_mib"] = json!(64);
    assert_eq!(admission.ask(ANA, "vm/create", "db", small), "invalid_body");
    assert_eq!(admission.ask(ANA, "vm/create", "d.b", vm()), "invalid_key");
    let forced = json!({"how": "forced"});
    assert_eq!(admission.ask(ANA, "vm/stop", "db", forced), "not_supported");
    let within = json!({"how": "clean", "within_s": 30});
    assert_eq!(admission.ask(ANA, "vm/stop", "db", within), "not_supported");
    let from = json!({"size_gib": 20, "from": "pgdata@monday"});
    assert_eq!(
        admission.ask(ANA, "volume/create", "v", from),
        "not_supported"
    );
    let copies = json!({"size_gib": 20, "copies": 2});
    assert_eq!(
        admission.ask(ANA, "volume/create", "v", copies),
        "not_supported"
    );
    for rule in TYPES {
        let its =
            rule.kind.starts_with("ninelives:vm/") || rule.kind.starts_with("ninelives:volume/");
        assert_eq!(its, placement::TYPES.contains(&rule.kind), "{}", rule.kind);
    }
}

/// Whether a VM is there is `vm-placement`'s to say: the one accepted before
/// may have found no room. Two people who edit one are told apart.
#[test]
fn a_vm_is_edited_by_one_person_at_a_time() {
    let mut admission = Admission::anas();
    let made = admission.all(ANA, "vm/create", "db", vm()).remove(0);
    assert_eq!(admission.ask(ANA, "vm/create", "db", vm()), "ok");
    let edit = TypedRequest::new("ninelives:vm/reconfigure@1", "db", vm());
    let seen = edit.clone().unless_changed_since(made.request).encode();
    assert_eq!(word(&admission.step(ANA, &seen)[0]), "changed_since");
    let newest = admission.offset - 1;
    let seen = edit.unless_changed_since(newest).encode();
    assert_eq!(word(&admission.step(ANA, &seen)[0]), "ok");
    // Admission keeps no description, so its state stays small.
    let kept = &admission.owners.resources["vm"]["db"];
    assert_eq!((kept.at, &kept.body), (admission.offset, &Value::Null));
    admission.ask(ANA, "vm/delete", "db", json!({"volumes": "keep"}));
    assert!(admission.owners.resources.is_empty());
}

#[test]
fn a_network_on_the_wire_or_on_a_named_vlan_needs_more() {
    let mut admission = Admission::new(&[
        (ANA, &["network.create=.*", "network.change=.*"]),
        (
            BEN,
            &[
                "network.create=.*",
                "network.lan=home",
                "network.vlan=cam-.*",
            ],
        ),
    ]);
    assert_eq!(
        admission.ask(ANA, "network/create", "office", network()),
        "ok"
    );
    let mut lan = network();
    lan["kind"] = json!("lan");
    assert_eq!(
        admission.ask(ANA, "network/create", "home", lan.clone()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(BEN, "network/create", "home", lan.clone()),
        "ok"
    );
    assert_eq!(
        admission.ask(BEN, "network/create", "other", lan),
        "no_grant"
    );
    let mut vlan = network();
    vlan["vlan"] = json!(30);
    assert_eq!(
        admission.ask(ANA, "network/create", "cam-1", vlan.clone()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(BEN, "network/create", "cam-1", vlan.clone()),
        "ok"
    );
    vlan.as_object_mut().unwrap().remove("kind");
    assert_eq!(
        admission.ask(ANA, "network/change", "cam-1", vlan),
        "no_grant"
    );
    assert_eq!(
        admission.ask(ANA, "network/create", "cam-", network()),
        "invalid_key"
    );
}

fn stop(in_s: u64) -> Value {
    json!({"boot": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "deadline": NOW + in_s})
}

#[test]
fn one_machine_goes_at_a_time() {
    let mut admission = Admission::anas();
    assert_eq!(admission.ask(ANA, "node/reboot", "core-1", stop(300)), "ok");
    // Again, or off for good: it is away already.
    assert_eq!(
        admission.ask(ANA, "node/poweroff", "core-1", stop(300)),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-2", stop(300)),
        "one_at_a_time"
    );
    admission.now = NOW + 300 + 599;
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-2", stop(1000)),
        "one_at_a_time"
    );
    admission.now += 1;
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-2", stop(1000)),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-1", stop(1000)),
        "one_at_a_time"
    );

    // A second request with an earlier deadline doesn't end the first's wait.
    let mut admission = Admission::anas();
    assert_eq!(admission.ask(ANA, "node/reboot", "core-1", stop(900)), "ok");
    assert_eq!(admission.ask(ANA, "node/reboot", "core-1", stop(1)), "ok");
    admission.now = NOW + 900 + 599;
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-2", stop(1600)),
        "one_at_a_time"
    );
    admission.now += 1;
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-2", stop(1600)),
        "ok"
    );

    let mut admission = Admission::anas();
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-1", stop(901)),
        "invalid_body"
    );
    let mut boot = stop(300);
    boot["boot"] = json!("0F1E");
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-1", boot),
        "invalid_body"
    );
    let mut why = stop(300);
    why["why"] = json!("updates");
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-1", why),
        "invalid_body"
    );
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core.1", stop(300)),
        "invalid_key"
    );
    admission.now = NOW + 301;
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-1", stop(300)),
        "past"
    );
    // None of those holds up another.
    assert!(admission.owners.resources.is_empty());
}

fn offer(version: &str, hash: char) -> Value {
    json!({"version": version, "manifest": format!("sha256:{}", hash.to_string().repeat(64))})
}

#[test]
fn a_version_of_an_entry_is_one_manifest_for_good() {
    let mut admission = Admission::anas();
    let mut ask = |kind: &str, key: &str, version: &str, hash: char| {
        admission.ask(ANA, kind, key, offer(version, hash))
    };
    assert_eq!(
        ask("library/withdraw", "acme.importer", "1.0.0", 'a'),
        "no_such"
    );
    assert_eq!(ask("library/offer", "acme.importer", "1.0.0", 'a'), "ok");
    assert_eq!(
        ask("library/offer", "acme.importer", "1.0.0", 'b'),
        "another_manifest"
    );
    assert_eq!(ask("library/offer", "acme.importer", "1.1.0", 'b'), "ok");
    assert_eq!(ask("library/withdraw", "acme.importer", "1.0.0", 'a'), "ok");
    assert_eq!(
        ask("library/offer", "acme.importer", "1.0.0", 'b'),
        "another_manifest"
    );
    assert_eq!(ask("library/offer", "acme.importer", "1.0.0", 'a'), "ok");
    assert_eq!(
        ask("library/offer", "getfelix.map", "1.0.0", 'a'),
        "signed_publisher"
    );
}

fn alert(of: &str) -> Value {
    json!({"of": of, "figure": "cpu", "above": 900, "for_s": 300, "tell": "oncall"})
}

#[test]
fn a_rule_about_machines_needs_a_view_of_them() {
    let mut admission = Admission::new(&[
        (ANA, &["alert.set=.*", "alert.delete=.*"]),
        (BEN, &["alert.set=.*", "node.view=rack-.*"]),
        ("p:op", &["alert.set=.*", "node.view=.*"]),
    ]);
    let mut set = |who: &str, of: &str| admission.ask(who, "alert/set", "busy", alert(of));
    assert_eq!(set(ANA, "vm/*"), "ok");
    assert_eq!(set(ANA, "node/rack-1"), "no_grant");
    assert_eq!(set(BEN, "node/rack-1"), "ok");
    assert_eq!(set(BEN, "node/core-1"), "no_grant");
    assert_eq!(set(BEN, "node/*"), "no_grant");
    assert_eq!(set("p:op", "node/*"), "ok");
    assert_eq!(set(ANA, "disk/*"), "invalid_body");
    let mut delete = |name: &str| admission.ask(ANA, "alert/delete", name, json!({}));
    assert_eq!(delete("none"), "no_such");
    assert_eq!(delete("busy"), "ok");
    assert_eq!(delete("busy"), "no_such");
}

fn workload(id: &str, state: &str) -> Value {
    let spec = json!({
        "module": "ab".repeat(32),
        "input": "orders",
        "output": format!("wl.{id}.out"),
        "snapshot_every": 100,
        "limits": {"fuel_per_call": 50_000_000, "max_memory_bytes": 1 << 26, "snapshot_fuel": 500_000_000},
        "state": state,
    });
    json!({"workload": {
        "format": 1, "id": id, "spec": spec, "module_bytes": 1000, "replication_factor": 1,
    }})
}

fn app(items: &[Value]) -> Value {
    json!({
        "entry": "getfelix/shop",
        "version": "1.0.0",
        "manifest": format!("sha256:{}", "a".repeat(64)),
        "items": items,
    })
}

fn shop() -> Value {
    let db = json!({"type": "ninelives:vm/create@1", "key": "shop-db", "body": vm()});
    app(&[workload("shop-desk", "running"), db])
}

fn ids(decided: &[Decision]) -> Vec<(&str, String)> {
    decided
        .iter()
        .map(|decision| {
            let what = match &decision.outcome {
                Outcome::Granted { kind, .. } => kind.clone(),
                Outcome::Accepted { spec, .. } => format!("{:?}", spec.state).to_lowercase(),
                other => panic!("{other:?}"),
            };
            (decision.id.as_str(), what)
        })
        .collect()
}

#[test]
fn an_app_starts_and_stops_whole_and_starts_again() {
    let mut admission = Admission::anas();
    let own = |s: &str| s.to_owned();
    let started = admission.all(ANA, "app/start", "shop", shop());
    assert_eq!(
        ids(&started),
        [
            ("app/shop", own("ninelives:app/start@1")),
            ("shop-desk", own("running")),
            ("vm/shop-db", own("ninelives:vm/create@1")),
        ]
    );
    assert_eq!(admission.ask(ANA, "app/start", "shop", shop()), "exists");
    let stopped = admission.all(ANA, "app/stop", "shop", json!({}));
    assert_eq!(
        ids(&stopped),
        [
            ("app/shop", own("ninelives:app/stop@1")),
            ("shop-desk", own("stopped")),
            ("vm/shop-db", own("ninelives:vm/stop@1")),
        ]
    );
    assert_eq!(
        admission.ask(ANA, "app/stop", "shop", json!({})),
        "not_running"
    );
    // Made if there was no room for it before, and started either way.
    let again = admission.all(ANA, "app/start", "shop", shop());
    assert_eq!(
        ids(&again)[1..],
        [
            ("shop-desk", own("running")),
            ("vm/shop-db", own("ninelives:vm/create@1")),
            ("vm/shop-db", own("ninelives:vm/start@1")),
        ]
    );
    admission.all(ANA, "app/stop", "shop", json!({}));
    let mut bigger = shop();
    bigger["items"][1]["body"]["vcpus"] = json!(4);
    assert_eq!(
        admission.ask(ANA, "app/start", "shop", bigger),
        "not_supported"
    );
}

#[test]
fn an_app_needs_the_grants_of_all_that_is_in_it() {
    let mut admission = Admission::new(&[
        (ANA, &["app.start=.*", "app.stop=.*", "vm.create=shop-.*"]),
        (BEN, &["app.start=.*"]),
    ]);
    let before = admission.owners.clone();
    for (who, missing) in [
        (ANA, "volume.attach on pgdata"),
        (BEN, "vm.create on shop-db"),
    ] {
        let refused = admission.all(who, "app/start", "shop", shop());
        assert_eq!(refused.len(), 1);
        assert_eq!(word(&refused[0]), "no_grant");
        let detail = detail(&refused[0]);
        assert!(detail.contains("vm/create@1 shop-db: "), "{detail}");
        // The image comes first in the VM, so it is what Ana lacks first.
        assert!(
            detail.contains(missing) || detail.contains("image.read on public.debian-13"),
            "{detail}"
        );
        assert_eq!(admission.owners, before);
    }
}

/// An app doesn't take what somebody started by itself, and gives up nothing
/// that is its own.
#[test]
fn an_app_does_not_take_what_is_there() {
    let mut admission = Admission::anas();
    let desk = workload("shop-desk", "running");
    let desk: Request = serde_json::from_value(desk["workload"].clone()).unwrap();
    assert_eq!(word(&admission.step(ANA, &desk.encode())[0]), "ok");
    assert_eq!(admission.ask(ANA, "app/start", "shop", shop()), "exists");
    assert_eq!(admission.ask(ANA, "vm/create", "web-db", vm()), "ok");
    let db = json!({"type": "ninelives:vm/create@1", "key": "web-db", "body": vm()});
    assert_eq!(admission.ask(ANA, "app/start", "web", app(&[db])), "exists");

    let one = |name: &str| app(&[workload(name, "running")]);
    assert_eq!(admission.ask(ANA, "app/start", "a", one("a-b-c")), "ok");
    assert_eq!(admission.ask(ANA, "app/stop", "a", json!({})), "ok");
    assert_eq!(
        admission.ask(ANA, "app/start", "a-b", one("a-b-c")),
        "exists"
    );
    assert_eq!(
        admission.ask(ANA, "app/start", "a", one("b-c")),
        "not_its_own"
    );
}

#[test]
fn an_update_is_not_decided_yet() {
    let mut admission = Admission::anas();
    assert_eq!(
        admission.ask(ANA, "app/update", "shop", shop()),
        "unknown_type"
    );
}

/// An entry of the library as a client starts it: felixd's own checks of the
/// spec pass, with the stream made for it and the settings filled in.
#[test]
fn an_entry_that_ships_is_started() {
    use nl_library::start::{Given, Stream, body};
    let entry = include_bytes!("../../../library/entries/getfelix/threshold-alert.toml");
    let entry = nl_library::read(entry).unwrap();
    let given = Given {
        settings: [("above", "80"), ("for", "3m")]
            .map(|(id, value)| (id.to_owned(), value.to_owned()))
            .into(),
        streams: [("in".to_owned(), Stream::New)].into(),
        module_bytes: 90_112,
    };
    let given = [("alert".to_owned(), given)].into();
    let body = body(&entry, &"a".repeat(64), "boiler", &given, 3).unwrap();
    let mut admission = Admission::anas();
    let started = admission.all(ANA, "app/start", "boiler", body);
    assert_eq!(ids(&started)[1], ("boiler-alert", "running".to_owned()));
    let spec = started[1].accepted().unwrap();
    assert_eq!(spec.owner.as_deref(), Some(ANA));
}

/// The address of the shop that [`every_type_needs_its_own_grant`] starts.
fn address() -> Value {
    json!({
        "app": "shop",
        "site": format!("sha256:{}", "b".repeat(64)),
        "calls": [{"path": "/api/", "to": "shop-desk", "what": "getfelix:shop/web@1"}],
        "live": [{"path": "/live/totals/", "program": "shop-desk", "view": "totals"}],
        "who": "anyone",
        "headers": ["x-shop-cart"],
        "limits": {"per_person_s": 20, "by_s": 10, "body_kib": 1024},
    })
}

/// An address sends strangers' requests to programs of one app: only that
/// app's, only to `anyone` until there is sign-in, and one app's host name
/// isn't another's.
#[test]
fn an_address_reaches_only_its_own_apps_programs() {
    let mut admission = Admission::anas();
    admission.all(ANA, "app/start", "shop", shop());
    let other = app(&[workload("blog-desk", "running")]);
    admission.all(ANA, "app/start", "blog", other);
    assert_eq!(
        admission.ask(ANA, "web/open", "shop.example", address()),
        "ok"
    );

    let with = |change: &dyn Fn(&mut Value)| {
        let mut body = address();
        change(&mut body);
        body
    };
    let cases: [(&str, Value, &str); 14] = [
        (
            "shop.example",
            with(&|b| b["calls"][0]["to"] = json!("blog-desk")),
            "invalid_body",
        ),
        (
            "shop.example",
            with(&|b| b["live"][0]["program"] = json!("blog-desk")),
            "invalid_body",
        ),
        (
            "shop.example",
            with(&|b| b["app"] = json!("blog")),
            "exists",
        ),
        (
            "blog.example",
            with(&|b| b["app"] = json!("nothing")),
            "no_app",
        ),
        (
            "blog.example",
            with(&|b| b["who"] = json!({"groups": ["staff"]})),
            "not_supported",
        ),
        (
            "blog.example",
            with(&|b| {
                b.as_object_mut().unwrap().remove("who");
            }),
            "invalid_body",
        ),
        (
            "blog.example",
            with(&|b| b["pages"] = json!({"to": "cloud", "port": 80})),
            "not_supported",
        ),
        (
            "blog.example",
            with(&|b| b["calls"][0]["path"] = json!("/api/../admin/")),
            "invalid_body",
        ),
        (
            "blog.example",
            with(&|b| b["limits"]["body_kib"] = json!(8192)),
            "invalid_body",
        ),
        (
            "blog.example",
            with(&|b| b["site"] = json!("md5:00")),
            "invalid_body",
        ),
        (
            "blog.example",
            with(&|b| b["headers"] = json!(["cookie"])),
            "invalid_body",
        ),
        (
            "blog.example",
            with(&|b| b["limits"]["by_s"] = json!(31)),
            "invalid_body",
        ),
        ("10.0.0.1", address(), "invalid_key"),
        // felixd refuses a key in upper case before the rule sees it.
        ("Shop.Example", address(), "invalid_id"),
    ];
    for (host, body, word) in cases {
        assert_eq!(
            admission.ask(ANA, "web/open", host, body.clone()),
            word,
            "{host} {body}"
        );
    }
    // Changed by its own app, closed once.
    let fewer = with(&|b| b["live"] = json!([]));
    assert_eq!(admission.ask(ANA, "web/open", "shop.example", fewer), "ok");
    assert_eq!(
        admission.ask(ANA, "web/close", "shop.example", json!({})),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "web/close", "shop.example", json!({})),
        "not_open"
    );
}

/// Opening a host name needs it, and the app's grant too.
#[test]
fn an_address_needs_its_name_and_its_app() {
    let mut admission = Admission::new(&[(
        ANA,
        &[
            "app.start=.*",
            "vm.create=.*",
            "volume.attach=.*",
            "image.read=.*",
            "network.attach=.*",
            "web.open=.*\\.example",
            "app.update=blog",
        ],
    )]);
    admission.all(ANA, "app/start", "shop", shop());
    assert_eq!(
        admission.ask(ANA, "web/open", "shop.example", address()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(ANA, "web/open", "shop.other", address()),
        "no_grant"
    );
}
