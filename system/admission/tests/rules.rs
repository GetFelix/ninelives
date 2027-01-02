//! What each rule accepts, asks for and refuses, through felixd's own
//! `admission::step`, as the module runs it.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use felixd_core::admission::overlapping_grants;
use felixd_core::admission::{Decision, Outcome, Owners, Reason, Request, TypeRule, TypedRequest};
use felixd_core::revocations::{Grant, Revocation};
use felixd_core::rules::Rules;
use nl_admission::{PROGRAMS, TYPES, step};
use nl_vm_images::library::body as images;
use nl_vm_images::present::Present;
use nl_vm_images::{Entry, ImageId, Kind};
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

fn nas() -> Value {
    json!({"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms"})
}

fn network() -> Value {
    json!({"kind": "private", "subnet": "10.20.0.0/24", "pool": ["10.20.0.10", "10.20.0.250"]})
}

/// An image of a MiB, with a block at its start.
fn image() -> Value {
    let length = 1 << 20;
    let present = Present::from_bits(vec![1], length).unwrap();
    let entry = Entry {
        id: ImageId::from_digest([0xab; 32]),
        name: "debian-13".to_owned(),
        kind: Kind::Disk,
        length,
        present,
        key: vec![0; 60],
        parts: vec![[0; 32]],
        source: None,
    };
    images::write_create(&entry, "an-upload")
}

/// A request for links to that image, sealed to a key of its own.
fn links(mut body: Value) -> Value {
    body["id"] = json!("ab".repeat(32));
    body["request"] = json!("AAAAAAAAAAAAAAAAAAAAAA==");
    body["key"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    body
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
        ("vm/restart", "db", json!({"how": "clean"})),
        ("vm/migrate", "db", json!({"to": "core-2"})),
        ("vm/snapshot", "db", json!({"name": "monday"})),
        ("vm/delete", "db", json!({"volumes": "keep"})),
        ("volume/create", "pgdata", json!({"size_gib": 20})),
        ("storage/add", "nas", nas()),
        ("storage/remove", "nas", json!({})),
        ("volume/grow", "pgdata", json!({"size_gib": 40})),
        ("volume/snapshot", "pgdata", json!({"name": "monday"})),
        ("volume/rollback", "pgdata", json!({"name": "monday"})),
        (
            "volume/delete-snapshot",
            "pgdata",
            json!({"name": "monday"}),
        ),
        ("volume/delete", "pgdata", json!({})),
        (
            "volume/use-copy",
            "pgdata",
            json!({"machine": "core-2", "confirmed_off": true}),
        ),
        ("image/create", "public_debian-13", image()),
        (
            "image/finish",
            "public_debian-13",
            json!({"id": "ab".repeat(32)}),
        ),
        (
            "image/upload-links",
            "public_debian-13",
            links(json!({"what": "create"})),
        ),
        ("image/delete", "public_debian-13", json!({})),
        ("image/delete-link", "public_debian-13", links(json!({}))),
        ("network/create", "office", network()),
        ("network/change", "office", {
            let mut whole = network();
            whole.as_object_mut().unwrap().remove("kind");
            whole
        }),
        ("network/delete", "office", json!({})),
        ("node/reboot", "core-2", stop(120)),
        ("node/poweroff", "core-2", stop(120)),
        ("node/forget", "core-2", json!({})),
        (
            "node/replace",
            "core-2",
            json!({
                "role": "core",
                "reason": "compromised alert",
                "quorum": {"total_cores": 3, "healthy_cores": 2}
            }),
        ),
        ("machine/labels", "core-2", json!({"labels": {"gpu": true}})),
        ("library/offer", "acme_importer", offer("1.0.0", 'a')),
        ("library/withdraw", "acme_importer", offer("1.0.0", 'a')),
        (
            "app/start",
            "shop",
            app(&[workload("shop-desk", "running")]),
        ),
        (
            "app/update",
            "shop",
            app(&[workload("shop-search", "running")]),
        ),
        (
            "app/step",
            "shop",
            json!({"update": 0, "do": "change", "program": "shop-search"}),
        ),
        ("app/stop", "shop", json!({})),
        (
            "backup/schedule",
            "db",
            json!({"every_s": 86400, "keep": {"last": 7}}),
        ),
        ("backup/now", "db", json!({})),
        ("alert/set", "busy", alert("node/*")),
        ("alert/delete", "busy", json!({})),
        ("alert/rule-set", "vm-hot", alert_rule("vm/*")),
        ("alert/rule-delete", "vm-hot", json!({})),
        ("alert/target-set", "ops-hook", alert_webhook()),
        ("alert/target-delete", "ops-hook", json!({})),
        ("quota/set", "everyone", json!({"vms": 5})),
        ("quota/delete", "everyone", json!({})),
        ("trust/set", "everyone", json!({"class": "untrusted"})),
        ("trust/delete", "everyone", json!({})),
        ("credential/set", "nas-login", set_credential()),
        (
            "credential/make",
            "nas-login",
            make("web", "https://a.example/"),
        ),
        ("credential/end", "nas-login", signed()),
        ("credential/delete", "nas-login", signed()),
        (
            "web/open",
            "shop.example.org",
            json!({
                "app": "shop",
                "calls": [{"path": "/api/", "to": "desk", "what": "shop:desk/web@1"}],
                "who": "anyone"
            }),
        ),
        ("web/close", "shop.example.org", json!({})),
    ];
    // Those about an app's copy are in tests of their own.
    let copies = |t: &&TypeRule| t.grant == "app.copy";
    let copies = TYPES.iter().filter(copies).count();
    assert_eq!((bodies.len() + copies, copies), (TYPES.len(), 7));
    let mut admission = Admission::anas();
    let mut nobody = Admission::new(&[(ANA, &["vm.create=.*"])]);
    let mut updated = 0;
    for (kind, key, mut body) in bodies {
        if kind == "app/step" {
            body["update"] = json!(updated);
        }
        assert_eq!(
            nobody.ask(BEN, kind, key, body.clone()),
            "no_grant",
            "{kind}"
        );
        assert_eq!(admission.ask(ANA, kind, key, body), "ok", "{kind}");
        if kind == "app/update" {
            updated = admission.offset;
        }
        // A body with a field that nothing here knows means more than was
        // understood.
        if !["app/start", "app/update"].contains(&kind) {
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
                "image.read=public_debian-13",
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
        "image.read on ben_secret",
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

/// What a volume held is as much a person's as the volume: another one made
/// from it needs a grant there too.
#[test]
fn a_volume_from_a_snapshot_needs_a_grant_on_the_volume_it_is_of() {
    let grants: &[&str] = &["volume.create=.*", "volume.snapshot=pgdata"];
    let mut admission = Admission::new(&[(ANA, grants)]);
    let from = |from: &str| json!({"size_gib": 20, "from": from});
    let asked = admission.ask(ANA, "volume/create", "copy", from("pgdata/monday"));
    assert_eq!(asked, "ok");
    let asked = admission.all(ANA, "volume/create", "copy", from("mail/monday"));
    assert_eq!(word(&asked[0]), "no_grant");
    assert!(detail(&asked[0]).contains("volume.snapshot on mail"));
    let name = json!({"name": "monday"});
    let asked = admission.ask(ANA, "volume/rollback", "pgdata", name);
    assert_eq!(asked, "no_grant");
}

/// A backup's disks are as much a person's as the VM: a volume made from one
/// needs a grant to back that VM up.
#[test]
fn a_volume_from_a_backup_needs_a_grant_on_the_vm_it_is_of() {
    let grants: &[&str] = &["volume.create=.*", "vm.backup=db"];
    let mut admission = Admission::new(&[(ANA, grants)]);
    let from = |vm: &str| json!({"size_gib": 20, "backup": {"vm": vm, "id": "b1", "disk": 0}});
    assert_eq!(
        admission.ask(ANA, "volume/create", "back", from("db")),
        "ok"
    );
    let asked = admission.all(ANA, "volume/create", "back", from("mail"));
    assert_eq!(word(&asked[0]), "no_grant");
    assert!(detail(&asked[0]).contains("vm.backup on mail"));
    let mut both = from("db");
    both["image"] = json!("library/debian");
    assert_eq!(
        admission.ask(ANA, "volume/create", "back", both),
        "invalid_body"
    );
}

/// Who may upload to one namespace may not to another, and what `images` or
/// `nl-links` would not read is refused here.
#[test]
fn an_image_is_uploaded_to_a_namespace_that_is_ones_own() {
    let grants: &[&str] = &["image.upload=team_.*", "image.read=.*"];
    let mut admission = Admission::new(&[(ANA, grants)]);
    let create = json!({"what": "create"});
    for (key, word) in [
        ("team_debian-13", "ok"),
        ("team_debian-13.1", "ok"),
        ("public_debian-13", "no_grant"),
        ("teams_debian-13", "no_grant"),
        ("team-_debian-13", "no_grant"),
        ("team.debian-13", "no_grant"),
        ("team_debian_13", "invalid_key"),
        // Not a name: a grant to read the image with this id would reach it.
        (&format!("team_{}", "ab".repeat(32)), "invalid_key"),
    ] {
        assert_eq!(admission.ask(ANA, "image/create", key, image()), word);
        let links = links(create.clone());
        let asked = admission.ask(ANA, "image/upload-links", key, links);
        assert_eq!(asked, word, "{key}");
    }
    let mut other = image();
    other["parts"] = json!([]);
    let asked = admission.ask(ANA, "image/create", "team_a", other);
    assert_eq!(asked, "invalid_body");
    let read = links(json!({"what": "read"}));
    let asked = admission.ask(ANA, "image/upload-links", "team_a", read);
    assert_eq!(asked, "invalid_body");
    assert_eq!(
        admission.ask(ANA, "image/delete", "team_debian-13", json!({})),
        "no_grant"
    );
    // Links leave nothing behind, and an image only that there is one.
    let kept = &admission.owners.resources["image"];
    assert_eq!(kept.len(), 2);
    assert!(kept.values().all(|held| held.body == Value::Null));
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
    let mut off = vm();
    off["start"] = json!(false);
    off["firmware"] = json!("bios");
    off["disks"][0]["bus"] = json!("scsi");
    assert_eq!(admission.ask(ANA, "vm/create", "old", off.clone()), "ok");
    // A reconfigure starts nothing, so it can't say that it would.
    assert_eq!(
        admission.ask(ANA, "vm/reconfigure", "old", off),
        "invalid_body"
    );
    // A stop's own way and time are the driver's to carry out, up to an hour.
    for how in ["clean", "forced"] {
        let own = json!({"how": how, "within_s": 3600});
        assert_eq!(admission.ask(ANA, "vm/stop", "db", own), "ok");
    }
    let long = json!({"how": "clean", "within_s": 3601});
    assert_eq!(admission.ask(ANA, "vm/stop", "db", long), "invalid_body");
    let from = json!({"size_gib": 20, "from": "pgdata@monday"});
    let asked = admission.ask(ANA, "volume/create", "v", from);
    assert_eq!(asked, "invalid_body");
    let named = json!({"name": "Monday"});
    let asked = admission.ask(ANA, "volume/snapshot", "pgdata", named);
    assert_eq!(asked, "invalid_body");
    let two = json!({"size_gib": 20, "copies": 2});
    assert_eq!(admission.ask(ANA, "volume/create", "v", two), "ok");
    let three = json!({"size_gib": 20, "copies": 3});
    assert_eq!(
        admission.ask(ANA, "volume/create", "w", three),
        "invalid_body"
    );
    for rule in TYPES {
        // An order to use a copy is volume-copies' to carry out.
        let its = (rule.kind.starts_with("ninelives:vm/")
            || rule.kind.starts_with("ninelives:storage/")
            || rule.kind.starts_with("ninelives:volume/")
            || rule.kind.starts_with("ninelives:machine/"))
            && rule.kind != "ninelives:volume/use-copy@1";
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

#[test]
fn a_machine_is_forgotten_by_its_name_alone() {
    let mut admission = Admission::anas();
    assert_eq!(
        admission.ask(ANA, "node/forget", "worker-1", json!({})),
        "ok"
    );
    for (key, body, word) in [
        ("worker.1", json!({}), "invalid_key"),
        ("worker-1", json!({"deadline": NOW}), "invalid_body"),
        ("worker-1", json!(null), "invalid_body"),
    ] {
        assert_eq!(admission.ask(ANA, "node/forget", key, body), word);
    }
    // It leaves nothing that holds up another machine's reboot.
    assert_eq!(
        admission.ask(ANA, "node/reboot", "worker-2", stop(300)),
        "ok"
    );
    // One that was asked to reboot has its time all the same: this may be
    // refused yet, and the machine on its way back.
    let mut admission = Admission::anas();
    assert_eq!(admission.ask(ANA, "node/reboot", "core-1", stop(300)), "ok");
    assert_eq!(admission.ask(ANA, "node/forget", "core-1", json!({})), "ok");
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-2", stop(300)),
        "one_at_a_time"
    );
    admission.now = NOW + 300 + 600;
    assert_eq!(admission.ask(ANA, "node/forget", "core-1", json!({})), "ok");
    assert!(admission.owners.resources.is_empty());
}

#[test]
fn node_replace_enforces_core_quorum_storage_replicas_and_force_compromised() {
    // (a) Healthy 3-core replacement (2 of 3 remain healthy >= majority 2) and
    //     healthy worker replacement succeed.
    let mut admission = Admission::anas();
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "core-1",
            json!({
                "role": "core",
                "reason": "compromised ssh key",
                "quorum": {"total_cores": 3, "healthy_cores": 2}
            }),
        ),
        "ok"
    );
    // Idempotent retry on the same node succeeds.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "core-1",
            json!({
                "role": "core",
                "reason": "compromised ssh key",
                "quorum": {"total_cores": 3, "healthy_cores": 2}
            }),
        ),
        "ok"
    );
    // A second machine cannot start replacement during the hold without force_compromised.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "worker-2",
            json!({"role": "worker", "reason": "compromised worker"}),
        ),
        "one_at_a_time"
    );
    // With force_compromised, a worker replacement proceeds immediately.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "worker-2",
            json!({
                "role": "worker",
                "reason": "compromised worker",
                "force_compromised": true
            }),
        ),
        "ok"
    );

    // (b) Quorum-loss refusal on a 3-core cluster when another core is down:
    //     only 1 of 3 cores would remain healthy (< majority 2). Refused even
    //     with force_compromised=true.
    let mut admission = Admission::anas();
    for force in [false, true] {
        assert_eq!(
            admission.ask(
                ANA,
                "node/replace",
                "core-1",
                json!({
                    "role": "core",
                    "reason": "compromised core",
                    "force_compromised": force,
                    "quorum": {"total_cores": 3, "healthy_cores": 1}
                }),
            ),
            "quorum_loss",
            "force={force}"
        );
    }
    // Single-core cluster (0 of 1 remaining) is also refused.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "core-1",
            json!({
                "role": "core",
                "reason": "compromised single core",
                "force_compromised": true,
                "quorum": {"total_cores": 1, "healthy_cores": 0}
            }),
        ),
        "quorum_loss"
    );
    // 5-core cluster with 1 other core down: 3 of 5 remain (>= majority 3).
    // Requires explicit force_compromised because another core is already down.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "core-1",
            json!({
                "role": "core",
                "reason": "compromised core on 5-node cluster",
                "quorum": {"total_cores": 5, "healthy_cores": 3}
            }),
        ),
        "degraded_quorum"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "core-1",
            json!({
                "role": "core",
                "reason": "compromised core on 5-node cluster",
                "force_compromised": true,
                "quorum": {"total_cores": 5, "healthy_cores": 3}
            }),
        ),
        "ok"
    );

    // (c) Storage-replica safety refusal when replacing the sole remaining
    //     replica holder — refused even with force_compromised=true.
    let mut admission = Admission::anas();
    for force in [false, true] {
        assert_eq!(
            admission.ask(
                ANA,
                "node/replace",
                "storage-1",
                json!({
                    "role": "storage",
                    "reason": "compromised storage node",
                    "force_compromised": force,
                    "storage": {
                        "sole_replica_volumes": ["pgdata", "ledger"],
                        "healthy_storage_peers": 2
                    }
                }),
            ),
            "sole_replica_holder",
            "force={force}"
        );
    }
    // Storage node with 0 healthy peers is refused without force_compromised.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "storage-1",
            json!({
                "role": "storage",
                "reason": "disk failure",
                "mode": "failed",
                "storage": {
                    "sole_replica_volumes": [],
                    "healthy_storage_peers": 0
                }
            }),
        ),
        "no_storage_peers"
    );
    // Healthy storage replacement (no sole replicas, healthy peers remain) succeeds.
    assert_eq!(
        admission.ask(
            ANA,
            "node/replace",
            "storage-1",
            json!({
                "role": "storage",
                "reason": "compromised storage node",
                "keep_evidence": true,
                "storage": {
                    "sole_replica_volumes": [],
                    "healthy_storage_peers": 2
                }
            }),
        ),
        "ok"
    );

    // Schema and input validation checks.
    let mut admission = Admission::anas();
    for (key, body, word) in [
        (
            "bad.id",
            json!({"role": "worker", "reason": "x"}),
            "invalid_key",
        ),
        ("worker-1", json!({"role": "worker"}), "invalid_body"),
        (
            "worker-1",
            json!({"role": "worker", "reason": "   "}),
            "invalid_body",
        ),
        (
            "core-1",
            json!({"role": "core", "reason": "missing quorum"}),
            "invalid_body",
        ),
        (
            "storage-1",
            json!({"role": "storage", "reason": "missing storage"}),
            "invalid_body",
        ),
        (
            "worker-1",
            json!({
                "role": "worker",
                "reason": "disk failed",
                "mode": "failed",
                "force_compromised": true
            }),
            "invalid_body",
        ),
        (
            "worker-1",
            json!({"role": "worker", "reason": "x", "extra": 1}),
            "invalid_body",
        ),
    ] {
        assert_eq!(
            admission.ask(ANA, "node/replace", key, body),
            word,
            "key={key}"
        );
    }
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
        ask("library/withdraw", "acme_importer", "1.0.0", 'a'),
        "no_such"
    );
    assert_eq!(ask("library/offer", "acme_importer", "1.0.0", 'a'), "ok");
    assert_eq!(
        ask("library/offer", "acme_importer", "1.0.0", 'b'),
        "another_manifest"
    );
    assert_eq!(ask("library/offer", "acme_importer", "1.1.0", 'b'), "ok");
    assert_eq!(ask("library/withdraw", "acme_importer", "1.0.0", 'a'), "ok");
    assert_eq!(
        ask("library/offer", "acme_importer", "1.0.0", 'b'),
        "another_manifest"
    );
    assert_eq!(ask("library/offer", "acme_importer", "1.0.0", 'a'), "ok");
    assert_eq!(
        ask("library/offer", "getfelix_map", "1.0.0", 'a'),
        "signed_publisher"
    );
}

/// What every request about a credential has. Admission can't tell who signed,
/// so any bytes of the right form do.
fn signed() -> Value {
    let field = |bytes: &[u8]| {
        let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        out.extend(bytes);
        out
    };
    let raw = [
        field(b"person"),
        vec![1],
        NOW.to_be_bytes().to_vec(),
        1u32.to_be_bytes().to_vec(),
        field(b"a certificate"),
        field(b"a signature"),
    ];
    let hex: String = raw.concat().iter().map(|b| format!("{b:02x}")).collect();
    json!({"version": 1, "signature": hex})
}

fn with(mut body: Value, more: &Value) -> Value {
    let more = more.as_object().unwrap().clone();
    body.as_object_mut().unwrap().extend(more);
    body
}

fn set_credential() -> Value {
    let on = json!([{"storage": "iscsi", "address": "10.0.0.5:3260"}]);
    let more = json!({"for": on, "sealed": "07".repeat(32), "note": "from the box's page"});
    with(signed(), &more)
}

fn make(kind: &str, target: &str) -> Value {
    with(signed(), &json!({"for": [{kind: target}], "bytes": 32}))
}

#[test]
fn a_key_of_the_cluster_s_own_is_for_operators() {
    let mut admission = Admission::new(&[
        (ANA, &["credential.set=.*", "credential.cluster=images-.*"]),
        (BEN, &["credential.set=.*", "credential.delete=nas-login"]),
    ]);
    let mut ask =
        |who, kind, key, body| admission.ask(who, &format!("credential/{kind}"), key, body);
    let images = || make("cluster", "images-key");
    assert_eq!(ask(ANA, "make", "images-key", images()), "ok");
    assert_eq!(ask(ANA, "make", "other-key", images()), "no_grant");
    assert_eq!(ask(BEN, "make", "images-key", images()), "no_grant");
    assert_eq!(
        ask(
            BEN,
            "make",
            "nas-login",
            make("bucket", "https://s3.example/b")
        ),
        "ok"
    );
    // Whoever could set one would know it.
    let set = with(
        set_credential(),
        &json!({"for": [{"cluster": "images-key"}]}),
    );
    assert_eq!(ask(ANA, "set", "images-key", set), "invalid_body");
    // Who may set one may end a version of it, and not delete it.
    assert_eq!(ask(ANA, "end", "nas-login", signed()), "ok");
    assert_eq!(ask(ANA, "delete", "nas-login", signed()), "no_grant");
    assert_eq!(ask(BEN, "delete", "nas-login", signed()), "ok");
}

#[test]
fn a_credential_s_request_that_the_core_machines_would_not_read() {
    let mut admission = Admission::anas();
    let mut ask =
        |kind: &str, key: &str, body| admission.ask(ANA, &format!("credential/{kind}"), key, body);
    for (key, value) in [
        ("version", json!(0)),
        ("version", json!("1")),
        ("sealed", json!("07".repeat(31))),
        ("sealed", json!("0A".repeat(32))),
        ("for", json!([])),
        ("for", json!([{"web": "http://a.example/"}])),
        ("note", json!("x".repeat(201))),
        ("signature", json!("00")),
        ("value", json!("hunter2")),
    ] {
        let body = with(set_credential(), &json!({key: value}));
        assert_eq!(ask("set", "nas-login", body), "invalid_body", "{key}");
    }
    assert_eq!(ask("end", "nas-login", set_credential()), "invalid_body");
    assert_eq!(ask("set", "nas_login", set_credential()), "invalid_key");
    assert_eq!(ask("set", &"n".repeat(65), set_credential()), "invalid_key");
    assert_eq!(ask("set", &"n".repeat(64), set_credential()), "ok");
}

fn alert(of: &str) -> Value {
    json!({"of": of, "figure": "cpu", "above": 900, "for_s": 300, "tell": "oncall"})
}

fn alert_rule(scope: &str) -> Value {
    json!({
        "metric": "cpu",
        "threshold": 850,
        "comparison": "above",
        "duration_s": 60,
        "scope": scope,
        "target_id": "ops-hook",
    })
}

fn alert_webhook() -> Value {
    json!({
        "kind": "webhook",
        "url": "https://hooks.pager.example/v1/alerts",
        "secret_ref": "pager-hmac",
        "headers": {"X-Env": "prod"},
    })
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

#[test]
fn typed_alert_rules_and_targets_validate_grants_ssrf_and_independent_lifecycle() {
    let mut admission = Admission::new(&[
        (
            ANA,
            &[
                "alert.set=.*",
                "alert.delete=.*",
                "alert.target.set=.*",
                "alert.target.delete=.*",
            ],
        ),
        (BEN, &["alert.set=.*", "node.view=worker-.*"]),
        ("p:op", &["alert.set=.*", "node.view=.*"]),
    ]);

    // Typed rule grant checks match machine vs VM scopes.
    assert_eq!(
        admission.ask(ANA, "alert/rule-set", "ops", alert_rule("vm/shop")),
        "ok"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "alert/rule-set",
            "node-hot",
            alert_rule("node/worker-1")
        ),
        "no_grant"
    );
    assert_eq!(
        admission.ask(
            BEN,
            "alert/rule-set",
            "node-hot",
            alert_rule("node/worker-1")
        ),
        "ok"
    );
    assert_eq!(
        admission.ask(BEN, "alert/rule-set", "node-all", alert_rule("node/*")),
        "no_grant"
    );
    assert_eq!(
        admission.ask("p:op", "alert/rule-set", "node-all", alert_rule("node/*")),
        "ok"
    );

    // Invalid thresholds / unknown metrics refused.
    assert_eq!(
        admission.ask(
            ANA,
            "alert/rule-set",
            "bad-thresh",
            json!({
                "metric": "cpu",
                "threshold": 1001,
                "comparison": "above",
                "scope": "vm/shop",
                "target_id": "ops",
            })
        ),
        "invalid_body"
    );

    // Target set with same key "ops" does not collide with rule "ops".
    assert_eq!(
        admission.ask(BEN, "alert/target-set", "ops", alert_webhook()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(ANA, "alert/target-set", "ops", alert_webhook()),
        "ok"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "alert/target-set",
            "oncall-mail",
            json!({
                "kind": "mail",
                "smtp_host": "smtp.mail.example",
                "port": 587,
                "from": "alerts@ninelives.example",
                "to": ["oncall@ninelives.example"],
            })
        ),
        "ok"
    );

    // SSRF & malformed targets rejected by admission.
    for ssrf_url in [
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/v1",
        "https://10.0.0.1/hook",
        "http://hooks.pager.example/insecure",
    ] {
        assert_eq!(
            admission.ask(
                ANA,
                "alert/target-set",
                "ssrf",
                json!({"kind": "webhook", "url": ssrf_url})
            ),
            "invalid_body",
            "expected SSRF rejection for {ssrf_url}"
        );
    }
    assert_eq!(
        admission.ask(
            ANA,
            "alert/target-set",
            "bad-mail",
            json!({
                "kind": "mail",
                "smtp_host": "smtp.mail.example",
                "port": 587,
                "from": "bad-email",
                "to": ["oncall@ninelives.example"],
            })
        ),
        "invalid_body"
    );

    // Deleting rule "ops" leaves target "ops" intact, and vice versa.
    assert_eq!(
        admission.ask(ANA, "alert/rule-delete", "ops", json!({})),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "alert/rule-delete", "ops", json!({})),
        "no_such"
    );
    assert_eq!(
        admission.ask(ANA, "alert/target-delete", "ops", json!({})),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "alert/target-delete", "ops", json!({})),
        "no_such"
    );
}

#[test]
fn a_quota_is_an_operator_s_to_set_for_a_person_or_everyone() {
    let mut admission = Admission::new(&[
        ("p:op", &["quota.set=.*"]),
        (ANA, &["vm.create=.*", "volume.create=.*"]),
    ]);
    let ana = "6d".repeat(32);
    let mut set = |who: &str, of: &str, body: Value| admission.ask(who, "quota/set", of, body);
    assert_eq!(set(ANA, &ana, json!({"vms": 100})), "no_grant");
    assert_eq!(set("p:op", &ana, json!({"vms": 3})), "ok");
    assert_eq!(set("p:op", "ana", json!({"vms": 3})), "invalid_key");
    assert_eq!(set("p:op", "everyone", json!({})), "invalid_body");
    assert_eq!(set("p:op", "everyone", json!({"cpus": 3})), "invalid_body");
    let mut delete = |of: &str| admission.ask("p:op", "quota/delete", of, json!({}));
    assert_eq!(delete("everyone"), "no_such");
    assert_eq!(delete(&ana), "ok");
    assert_eq!(delete(&ana), "no_such");
}

fn workload(id: &str, state: &str) -> Value {
    let spec = json!({
        "module": "ab".repeat(32),
        "input": format!("wl.{id}.in"),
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
        (
            ANA,
            &[
                "app.start=.*",
                "vm.create=shop-.*",
                "workload.run=system_.*",
            ],
        ),
        (BEN, &["app.start=.*", "workload.run=system_.*"]),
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
            detail.contains(missing) || detail.contains("image.read on public_debian-13"),
            "{detail}"
        );
        assert_eq!(admission.owners, before);
    }
}

/// A program of an app would run on core machines, beside the controllers, so
/// it takes a grant that only operators hold. An app of VMs takes none.
#[test]
fn a_program_in_an_app_needs_a_grant_to_run_there() {
    let all: Vec<String> = TYPES
        .iter()
        .flat_map(|t| std::iter::once(&t.grant).chain(t.also))
        .filter(|grant| **grant != "workload.run")
        .map(|grant| format!("{grant}=.*"))
        .collect();
    let bens: Vec<&str> = all.iter().map(String::as_str).collect();
    let mut anas = bens.clone();
    anas.push("workload.run=system_shop-desk");
    let mut admission = Admission::new(&[(ANA, &anas), (BEN, &bens)]);
    let lacks = |decided: &[Decision], id: &str| {
        assert_eq!(decided.len(), 1);
        assert_eq!(word(&decided[0]), "no_grant");
        let detail = detail(&decided[0]);
        assert!(
            detail.contains(&format!("workload.run on system_{id}")),
            "{detail}"
        );
    };
    lacks(
        &admission.all(BEN, "app/start", "shop", shop()),
        "shop-desk",
    );
    let vms = app(&shop()["items"].as_array().unwrap()[1..]);
    let mut bens = Admission::new(&[(BEN, &bens)]);
    assert_eq!(bens.ask(BEN, "app/start", "shop", vms), "ok");
    assert_eq!(admission.ask(ANA, "app/start", "shop", shop()), "ok");
    // An update brings a program that Ana may not run.
    lacks(
        &admission.all(ANA, "app/update", "shop", next()),
        "shop-search",
    );
}

/// In `system` those are what the machines say of everybody's VMs, volumes and
/// networks.
#[test]
fn a_program_reads_no_stream_but_its_own() {
    let mut admission = Admission::anas();
    for stream in ["obs.vm-qemu", "obs.storage-local", "wl.ipam.out"] {
        let mut asked = workload("nosy", "running")["workload"].take();
        asked["spec"]["input"] = json!(stream);
        let decided = admission.step(ANA, &serde_json::to_vec(&asked).unwrap());
        let outcome = &decided[0].outcome;
        assert!(
            matches!(outcome, Outcome::Rejected { reason, .. } if *reason == Reason::NotReader),
            "{stream}: {outcome:?}"
        );
    }
}

/// What `who` hears that asks for a system workload `id` on `role=core` that
/// reads `inputs`.
fn reads(admission: &mut Admission, who: &str, id: &str, inputs: &[&str]) -> Outcome {
    let asked = workload(id, "running")["workload"].take();
    let mut asked: Request = serde_json::from_value(asked).unwrap();
    asked.spec.inputs = inputs.iter().map(|i| (*i).to_owned()).collect();
    asked.spec.on.insert("role".to_owned(), "core".to_owned());
    admission.step(who, &asked.encode())[0].outcome.clone()
}

fn refused(outcome: &Outcome, why: Reason) -> bool {
    matches!(outcome, Outcome::Rejected { reason, .. } if *reason == why)
}

/// They read each other's streams, so neither could be first if a stream had
/// to be its owner's already.
#[test]
fn an_operator_starts_the_clusters_own_programs_in_any_order() {
    for programs in [
        PROGRAMS.iter().collect::<Vec<_>>(),
        PROGRAMS.iter().rev().collect(),
    ] {
        let mut admission =
            Admission::new(&[(ANA, &["system.lease=.*"]), (BEN, &["system.lease=.*"])]);
        for program in &programs {
            let outcome = reads(&mut admission, ANA, program.id, program.reads);
            assert!(
                matches!(outcome, Outcome::Accepted { .. }),
                "{}: {outcome:?}",
                program.id
            );
        }
        for program in &programs {
            let taken = reads(&mut admission, BEN, program.id, program.reads);
            assert!(refused(&taken, Reason::NotOwner), "{taken:?}");
        }
    }
}

#[test]
fn a_program_of_the_clusters_reads_its_own_list_and_no_more() {
    for program in PROGRAMS {
        let own = format!("wl.{}.", program.id);
        for other in PROGRAMS {
            let more = other.reads.iter().filter(|s| !program.reads.contains(s));
            for stream in more.filter(|s| !s.starts_with(&own)) {
                let mut admission = Admission::new(&[(ANA, &["system.lease=.*"])]);
                let outcome = reads(&mut admission, ANA, program.id, &[stream]);
                assert!(
                    refused(&outcome, Reason::NotReader),
                    "{} reads {stream}: {outcome:?}",
                    program.id
                );
            }
        }
    }
}

#[test]
fn an_effect_is_for_the_program_that_lists_it() {
    const ALARM: &str = "felixd:time/alarm@0.1.0";
    const ASK: &str = "ninelives:app/ask@0.1.0";
    for (id, kind, may) in [
        ("alerts", ALARM, true),
        ("ipam", ALARM, false),
        ("nosy", ALARM, false),
        ("apps", ALARM, true),
        ("apps", ASK, true),
        ("alerts", ASK, false),
    ] {
        let mut admission = Admission::new(&[(ANA, &["system.lease=.*"])]);
        let asked = workload(id, "running")["workload"].take();
        let mut asked: Request = serde_json::from_value(asked).unwrap();
        if nl_admission::system_tenant::is_system_program(id) {
            asked.spec.on.insert("role".to_owned(), "core".to_owned());
        }
        asked.spec.effects.kinds.insert(kind.to_owned());
        let outcome = admission.step(ANA, &asked.encode())[0].outcome.clone();
        let accepted = matches!(outcome, Outcome::Accepted { .. });
        assert_eq!(accepted, may, "{id}: {outcome:?}");
        if !may {
            assert!(refused(&outcome, Reason::EffectNotAllowed), "{outcome:?}");
        }
    }
}

/// The cluster keeps its own programs when the operator who set it up goes;
/// what else that operator ran and may read no more stops.
#[test]
fn an_operator_who_goes_leaves_the_clusters_programs_running() {
    let mut admission = Admission::new(&[(ANA, &["system.lease=.*"])]);
    for program in PROGRAMS {
        let outcome = reads(&mut admission, ANA, program.id, program.reads);
        assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
    }
    let now = i64::try_from(admission.now).unwrap();
    let gone = Revocation::of(1, ANA, now, &[], &[]);
    assert_eq!(admission.step(COPIER, &gone.encode()), []);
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

/// The service that asks for `apps`.
const ASKER: &str = "p:asks";

/// Admission with a shop that Ana runs, and whose steps only the service asks
/// for. Ben may do all that Ana may.
fn with_a_shop() -> Admission {
    let all = TYPES
        .iter()
        .flat_map(|t| std::iter::once(&t.grant).chain(t.also));
    let all: Vec<String> = all
        .filter(|grant| **grant != "app.step")
        .map(|grant| format!("{grant}=.*"))
        .collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let mut admission = Admission::new(&[(ANA, &all), (BEN, &all), (ASKER, &["app.step=.*"])]);
    assert_eq!(admission.ask(ANA, "app/start", "shop", shop()), "ok");
    admission
}

/// The desk goes, a search and a VM for it come.
fn next() -> Value {
    let vm = |key: &str| json!({"type": "ninelives:vm/create@1", "key": key, "body": vm()});
    let mut next = app(&[
        vm("shop-db"),
        workload("shop-search", "running"),
        vm("shop-index"),
    ]);
    next["version"] = json!("2.0.0");
    next
}

fn body(step: &str, program: &str) -> Value {
    json!({"update": 3, "do": step, "program": program})
}

#[test]
fn an_update_is_accepted_whole_and_done_step_by_step() {
    let mut admission = with_a_shop();
    let updated = admission.all(ANA, "app/update", "shop", next());
    let only = [("app/shop", "ninelives:app/update@1".to_owned())];
    assert_eq!(ids(&updated), only);
    assert_eq!(updated[0].request, 3);

    // Nobody but the service, and nothing but the next step.
    let mut ask = |who: &str, body: Value| admission.all(who, "app/step", "shop", body);
    let search = body("change", "shop-search");
    assert_eq!(word(&ask(ANA, search.clone())[0]), "no_grant");
    assert_eq!(word(&ask(ASKER, body("stop", "shop-desk"))[0]), "not_next");
    let mut other = search.clone();
    other["update"] = json!(2);
    assert_eq!(word(&ask(ASKER, other)[0]), "no_such_update");

    // Each is done as Ana, who asked for the update.
    let done = ask(ASKER, search.clone());
    assert_eq!(done[0].requester.as_deref(), Some(ASKER));
    assert_eq!(ids(&done)[1..], [("shop-search", "running".to_owned())]);
    assert_eq!(done[1].requester.as_deref(), Some(ANA));
    assert_eq!(done[1].accepted().unwrap().owner.as_deref(), Some(ANA));
    assert_eq!(word(&ask(ASKER, search)[0]), "not_next");
    let done = ask(ASKER, body("change", "shop-index"));
    let made = ("vm/shop-index", "ninelives:vm/create@1".to_owned());
    assert_eq!(ids(&done)[1..], [made]);
    assert_eq!(done[1].requester.as_deref(), Some(ANA));
    let done = ask(ASKER, body("stop", "shop-desk"));
    assert_eq!(ids(&done)[1..], [("shop-desk", "stopped".to_owned())]);
    let done = ask(ASKER, json!({"update": 3, "do": "end"}));
    assert_eq!(done.len(), 1);
    assert_eq!(word(&done[0]), "ok");

    // Back to what it was: the VM that is gone is started again, not made.
    let mut back = shop();
    back["version"] = json!("1.0.0");
    let at = admission.all(BEN, "app/update", "shop", back.clone());
    assert_eq!(word(&at[0]), "not_owner", "{at:?}");
    let at = admission.all(ANA, "app/update", "shop", back)[0].request;
    let mut step = |mut asks: Value| {
        asks["update"] = json!(at);
        admission.all(ASKER, "app/step", "shop", asks)
    };
    let again = step(body("change", "shop-desk"));
    assert_eq!(ids(&again)[1..], [("shop-desk", "running".to_owned())]);
    step(body("stop", "shop-search"));
    step(body("stop", "shop-index"));
    let back = step(body("back", "shop-index"));
    assert_eq!(
        ids(&back)[1..],
        [
            ("vm/shop-index", "ninelives:vm/create@1".to_owned()),
            ("vm/shop-index", "ninelives:vm/start@1".to_owned()),
        ]
    );
}

#[test]
fn an_update_is_refused_before_anything_is_done() {
    let mut admission = with_a_shop();
    let before = admission.owners.clone();
    let mut ask = |who: &str, body: Value| {
        let refused = admission.all(who, "app/update", "shop", body);
        assert_eq!(refused.len(), 1);
        assert_eq!(admission.owners, before);
        (word(&refused[0]), detail(&refused[0]).to_owned())
    };
    // What nothing carries out yet: a program that changes while it runs.
    let mut desk = shop();
    desk["items"][0]["workload"]["spec"]["module"] = json!("cd".repeat(32));
    let (word, detail) = ask(ANA, desk);
    assert_eq!(word, "not_supported");
    assert!(detail.contains("module of shop-desk"), "{detail}");
    let mut db = shop();
    db["items"][1]["body"]["vcpus"] = json!(4);
    assert_eq!(ask(ANA, db).0, "not_supported");
    // What its person may not do, and what a step would be refused for.
    assert_eq!(ask("p:eve", next()).0, "no_grant");
    assert_eq!(ask(BEN, next()).0, "not_owner");
    let mut wrong = next();
    wrong["items"][1]["workload"]["spec"]["output"] = json!("wl.other.out");
    assert_eq!(ask(ANA, wrong).0, "invalid_spec");
    let mut none = next();
    none["entry"] = json!("getfelix/other");
    assert_eq!(ask(ANA, none).0, "another_entry");

    // A name that somebody took by themselves, also after the update was.
    let mut admission = with_a_shop();
    assert_eq!(admission.ask(BEN, "vm/create", "shop-index", vm()), "ok");
    assert_eq!(admission.ask(ANA, "app/update", "shop", next()), "exists");
    let mut admission = with_a_shop();
    assert_eq!(admission.ask(ANA, "app/update", "shop", next()), "ok");
    assert_eq!(
        admission.ask(ANA, "app/update", "shop", next()),
        "update_running"
    );
    assert_eq!(admission.ask(BEN, "vm/create", "shop-index", vm()), "ok");
    let mut step = |step, name| admission.ask(ASKER, "app/step", "shop", body(step, name));
    assert_eq!(step("change", "shop-search"), "ok");
    assert_eq!(step("change", "shop-index"), "exists");
    assert_eq!(step("back", "shop-search"), "ok");
    assert_eq!(step("end", ""), "invalid_body");
}

/// `apps` and admission over each other's records: the program asks, admission
/// decides, and both have the same apps.
#[test]
fn apps_carries_an_update_out() {
    use nl_library::app::State;
    use nl_library::carry::{Carry, Out, Watched, write_asked, write_found};
    use nl_library::drive::Ask;

    // The last is refused a step: Ben has a VM of that name by then.
    for (ill, taken, version, last) in [
        ("", false, 2, "done"),
        ("shop-index", false, 1, "went-back"),
        ("", true, 1, "went-back"),
    ] {
        let mut admission = with_a_shop();
        let mut apps = Carry::default();
        let mut waiting: Vec<Out> = Vec::new();
        let mut states = Vec::new();
        let mut refusals = 0;
        let hear = |apps: &mut Carry, decided: &[Decision], now: u64| {
            let mut out = Vec::new();
            for decision in decided {
                out.extend(apps.decided(now, &decision.encode()).unwrap());
            }
            out
        };
        let mut now = NOW * 1000;
        let start = Admission::anas().all(ANA, "app/start", "shop", shop());
        waiting.extend(hear(&mut apps, &start, now));
        let update = admission.all(ANA, "app/update", "shop", next());
        waiting.extend(hear(&mut apps, &update, now));
        if taken {
            assert_eq!(admission.ask(BEN, "vm/create", "shop-index", vm()), "ok");
        }
        while !waiting.is_empty() {
            let alarm = |out: &Out| matches!(out, Out::Alarm(_));
            // The alarm goes off when nothing else is left.
            let next = waiting.iter().position(|w| !alarm(w));
            let out = waiting.remove(next.unwrap_or(0));
            now += 1;
            let say = |apps: &mut Carry, body: &[u8], now| apps.answered(now, Some(body)).unwrap();
            match out {
                Out::Ask(ask) => {
                    let Ask { n, key, body } = Ask::read(&ask).unwrap();
                    let decided = admission.all(ASKER, "app/step", &key, body);
                    refusals += usize::from(word(&decided[0]) == "exists");
                    let asked = write_asked(n, decided[0].request);
                    waiting.extend(say(&mut apps, &asked, now));
                    waiting.extend(hear(&mut apps, &decided, now));
                }
                Out::Look(look) => {
                    let look = Watched::read(&look).unwrap();
                    let found = look
                        .programs
                        .keys()
                        .map(|name| (name.clone(), (name == ill).then(|| "it is off".to_owned())));
                    let found = write_found(look.n, &found.collect());
                    waiting.extend(say(&mut apps, &found, now));
                }
                Out::Alarm(due) => {
                    // Each new one takes the place of the last.
                    if waiting.iter().any(alarm) {
                        continue;
                    }
                    now = now.max(due);
                    waiting.extend(say(&mut apps, &(due * 1000).to_be_bytes(), now));
                }
                Out::Told { app, value } => {
                    assert_eq!(app, "shop");
                    let value: Value = serde_json::from_slice(&value).unwrap();
                    states.push(value["state"].as_str().unwrap().to_owned());
                }
            }
        }
        assert_eq!(states.last().unwrap(), last);
        assert_eq!(refusals, usize::from(taken));
        let held = &admission.owners.resources["app"]["shop"].body;
        let decided = nl_library::app::Apps::from_kept([("shop", held)]).unwrap();
        assert_eq!(apps.drive().apps(), &decided);
        let shop = decided.get("shop").unwrap();
        assert_eq!(shop.state, State::Running);
        assert_eq!(shop.app.entry.version.0, version);
    }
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

/// An ISO in a CD drive takes `image.read` on it, as a disk's image does.
#[test]
fn a_cd_needs_the_right_to_read_its_iso() {
    let mut admission = Admission::new(&[(
        ANA,
        &[
            "vm.create=web-.*",
            "network.attach=office",
            "volume.attach=pgdata",
            "image.read=public_debian-13",
        ],
    )]);
    let mut body = vm();
    body["cds"] = json!([{"image": "public/debian-13"}]);
    assert_eq!(admission.ask(ANA, "vm/create", "web-1", body.clone()), "ok");
    body["cds"] = json!([{"image": "acme/windows"}]);
    let decided = admission.all(ANA, "vm/create", "web-2", body).remove(0);
    assert_eq!(word(&decided), "no_grant");
    assert!(
        detail(&decided).contains("image.read on acme_windows"),
        "{decided:?}"
    );
}
#[test]
fn a_backup_needs_its_vms_grant_and_a_schedule_that_can_run() {
    let mut admission = Admission::new(&[(ANA, &["vm.backup=web-.*"])]);
    let daily = json!({"every_s": 86400, "keep": {"last": 7, "monthly": 6}});
    assert_eq!(
        admission.ask(ANA, "backup/schedule", "web-1", daily.clone()),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "backup/schedule", "db", daily.clone()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(BEN, "backup/now", "web-1", json!({})),
        "no_grant"
    );
    assert_eq!(admission.ask(ANA, "backup/now", "web-1", json!({})), "ok");
    assert_eq!(
        admission.ask(ANA, "backup/schedule", "web-1", json!({"off": true})),
        "ok"
    );
    for body in [
        json!({"every_s": 600, "keep": {"last": 7}}),
        json!({"every_s": 86400, "keep": {}}),
        json!({"every_s": 86400}),
        json!({"off": true, "every_s": 86400}),
    ] {
        assert_eq!(
            admission.ask(ANA, "backup/schedule", "web-1", body.clone()),
            "invalid_body",
            "{body}"
        );
    }
    // felixd takes the key; a VM's name is shorter than that.
    let long = format!("web-{}", "a".repeat(61));
    let mut admission = Admission::new(&[(ANA, &["vm.backup=.*"])]);
    assert_eq!(
        admission.ask(ANA, "backup/now", &long, json!({})),
        "invalid_key"
    );
}

/// Only an operator with `volume.force` may tell volume-copies to use a copy
/// that may lack writes, and only saying the holder's machine is off.
/// Who adds a box says where its password goes, so that takes a grant on the
/// password; and each volume on a box one on the box.
#[test]
fn a_storage_box_needs_a_grant_for_its_password_and_for_each_volume() {
    let san = json!({"kind": "iscsi", "address": "10.0.0.6", "target": "iqn.2026-12.org.example:vms",
        "user": "nl", "credential": "san-login"});
    let mut admission = Admission::new(&[
        (
            ANA,
            &[
                "storage.add=.*",
                "credential.use=san-.*",
                "storage.use=nas",
                "vm.create=.*",
                "volume.create=.*",
            ],
        ),
        (BEN, &["storage.add=.*", "vm.create=.*", "volume.create=.*"]),
    ]);
    assert_eq!(admission.ask(BEN, "storage/add", "nas", nas()), "ok");
    let bens = admission.all(BEN, "storage/add", "san", san.clone());
    assert_eq!(word(&bens[0]), "no_grant");
    assert!(detail(&bens[0]).contains("credential.use on san-login"));
    assert_eq!(admission.ask(ANA, "storage/add", "san", san), "ok");
    let on = |name: &str| json!({"size_gib": 10, "storage": {"name": name}});
    let boot = |name: &str| {
        json!({"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 10, "boot": true,
            "storage": {"name": name}}]})
    };
    for (who, name, word) in [
        (ANA, "nas", "ok"),
        (ANA, "san", "no_grant"),
        (BEN, "nas", "no_grant"),
    ] {
        let key = format!("{name}-{}", &who[2..]);
        assert_eq!(admission.ask(who, "volume/create", &key, on(name)), word);
        assert_eq!(admission.ask(who, "vm/create", &key, boot(name)), word);
    }
    let both = json!({"size_gib": 10, "storage": {"name": "nas"}, "on": {"machine": "a"}});
    assert_eq!(
        admission.ask(ANA, "volume/create", "x", both),
        "invalid_body"
    );
    let by_name = json!({"kind": "nfs", "address": "nas.lan", "path": "/vms"});
    assert_eq!(
        admission.ask(ANA, "storage/add", "x", by_name),
        "invalid_body"
    );
}

#[test]
fn iscsi_and_nfs_storage_add_remove_and_volume_validation() {
    let mut admission = Admission::new(&[
        (
            ANA,
            &[
                "storage.add=.*",
                "storage.remove=.*",
                "storage.use=.*",
                "credential.use=san-.*",
                "volume.create=.*",
            ],
        ),
        (BEN, &["storage.add=.*", "volume.create=.*"]),
    ]);

    // Valid NFS and iSCSI (with custom initiator + CHAP credential ref).
    let nfs_ok = json!({
        "kind": "nfs",
        "address": "10.20.0.5",
        "path": "/export/vms",
        "user": 1000,
        "group": 1000
    });
    assert_eq!(admission.ask(ANA, "storage/add", "nas-prod", nfs_ok), "ok");

    let iscsi_ok = json!({
        "kind": "iscsi",
        "address": "10.20.0.6",
        "port": 3261,
        "target": "iqn.2026-12.com.storage:prod-luns",
        "initiator": "iqn.2026-12.io.github.getfelix:cluster-prod",
        "user": "nl-san",
        "credential": "san-chap"
    });
    assert_eq!(
        admission.ask(ANA, "storage/add", "san-prod", iscsi_ok),
        "ok"
    );

    // Volume create with LUN on iSCSI box succeeds; LUN > 16383 fails.
    assert_eq!(
        admission.ask(
            ANA,
            "volume/create",
            "db-lun",
            json!({"size_gib": 50, "storage": {"name": "san-prod", "lun": 3}})
        ),
        "ok"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "volume/create",
            "bad-lun",
            json!({"size_gib": 50, "storage": {"name": "san-prod", "lun": 16384}})
        ),
        "invalid_body"
    );

    // Storage removal requires storage.remove grant and empty body.
    assert_eq!(
        admission.ask(BEN, "storage/remove", "nas-prod", json!({})),
        "no_grant"
    );
    assert_eq!(
        admission.ask(ANA, "storage/remove", "nas-prod", json!({"force": true})),
        "invalid_body"
    );
    assert_eq!(
        admission.ask(ANA, "storage/remove", "nas-prod", json!({})),
        "ok"
    );

    // Invalid NFS and iSCSI bodies (traversal, whitespace, bad IQNs, port 0, link-local, plaintext secrets).
    for bad in [
        json!({"kind": "nfs", "address": "10.20.0.5", "path": "/export/../etc"}),
        json!({"kind": "nfs", "address": "10.20.0.5", "path": "/export/my vms"}),
        json!({"kind": "nfs", "address": "10.20.0.5", "path": "/export//vms"}),
        json!({"kind": "nfs", "address": "169.254.169.254", "path": "/export/vms"}),
        json!({"kind": "nfs", "address": "10.20.0.5", "path": "/export/vms", "password": "plain"}),
        json!({"kind": "iscsi", "address": "10.20.0.6", "target": "not-an-iqn"}),
        json!({"kind": "iscsi", "address": "10.20.0.6", "port": 0, "target": "iqn.2026-12.com.storage:luns"}),
        json!({"kind": "iscsi", "address": "10.20.0.6", "target": "iqn.2026-12.com.storage:luns", "initiator": "bad"}),
        json!({"kind": "iscsi", "address": "169.254.1.1", "target": "iqn.2026-12.com.storage:luns"}),
        json!({"kind": "iscsi", "address": "10.20.0.6", "target": "iqn.2026-12.com.storage:luns", "password": "plain"}),
        json!({"kind": "iscsi", "address": "10.20.0.6", "target": "iqn.2026-12.com.storage:luns", "chap_password": "plain"}),
    ] {
        assert_eq!(
            admission.ask(ANA, "storage/add", "bad-box", bad.clone()),
            "invalid_body",
            "{bad}"
        );
    }
}

#[test]
fn ceph_storage_add_enforces_credential_grant_and_adr_0040_validation() {
    let ceph = json!({
        "kind": "ceph",
        "monitors": ["10.10.0.11:3300", "10.10.0.12:3300"],
        "osd_cidrs": ["10.10.0.0/24"],
        "pool": "vms",
        "rados_namespace": "prod",
        "user": "nl-vms",
        "credential": "ceph-vms",
        "encryption": "secure"
    });
    let mut admission = Admission::new(&[
        (
            ANA,
            &[
                "storage.add=.*",
                "credential.use=ceph-.*",
                "storage.use=ceph-prod",
                "vm.create=.*",
                "volume.create=.*",
            ],
        ),
        (BEN, &["storage.add=.*", "vm.create=.*", "volume.create=.*"]),
    ]);

    // BEN lacks `credential.use` on `ceph-vms` -> refused so secrets cannot be
    // redirected to an attacker's Ceph monitors.
    let bens = admission.all(BEN, "storage/add", "ceph-prod", ceph.clone());
    assert_eq!(word(&bens[0]), "no_grant");
    assert!(detail(&bens[0]).contains("credential.use on ceph-vms"));

    // ANA holds both `storage.add` and `credential.use` -> accepted.
    assert_eq!(
        admission.ask(ANA, "storage/add", "ceph-prod", ceph.clone()),
        "ok"
    );

    // Creating a volume or VM on `ceph-prod` requires `storage.use`.
    let vol = json!({"size_gib": 20, "storage": {"name": "ceph-prod"}});
    assert_eq!(admission.ask(ANA, "volume/create", "db", vol.clone()), "ok");
    assert_eq!(admission.ask(BEN, "volume/create", "db-b", vol), "no_grant");

    // Plaintext keys/secrets in the request body and invalid Ceph fields are
    // refused by admission.
    let with_field = |k: &str, v: Value| {
        let mut body = ceph.clone();
        body[k] = v;
        body
    };
    for bad in [
        with_field("key", json!("AQAB...==")),
        with_field("secret", json!("supersecret")),
        with_field("keyring", json!("[client.nl-vms]\nkey = AQAB==")),
        with_field("monitors", json!(["10.10.0.11:6789"])),
        with_field("monitors", json!(["mon1.lan:3300"])),
        with_field("monitors", json!(["127.0.0.1:3300"])),
        with_field("osd_cidrs", json!(["0.0.0.0/0"])),
        with_field("osd_cidrs", json!(["127.0.0.0/8"])),
        with_field("osd_ports", json!({"min": 80, "max": 7300})),
        with_field("user", json!("client.nl-vms")),
        with_field("pool", json!("-bad")),
    ] {
        assert_eq!(
            admission.ask(ANA, "storage/add", "bad-ceph", bad.clone()),
            "invalid_body",
            "{bad}"
        );
    }
}

#[test]
fn using_a_copy_needs_the_force_grant_and_the_operators_word() {
    let mut admission = Admission::new(&[(ANA, &["volume.force=pg.*"])]);
    let off = json!({"machine": "core-2", "confirmed_off": true});
    assert_eq!(
        admission.ask(ANA, "volume/use-copy", "pgdata", off.clone()),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "volume/use-copy", "web", off.clone()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(BEN, "volume/use-copy", "pgdata", off.clone()),
        "no_grant"
    );
    for body in [
        json!({"machine": "core-2", "confirmed_off": false}),
        json!({"machine": "core-2"}),
        json!({"machine": "Core 2", "confirmed_off": true}),
        json!({"machine": "core-2", "confirmed_off": true, "why": "x"}),
    ] {
        assert_eq!(
            admission.ask(ANA, "volume/use-copy", "pgdata", body.clone()),
            "invalid_body",
            "{body}"
        );
    }
}

/// A restart is a stop and then a start: it takes both rights on the VM, and
/// a stop's body.
#[test]
fn a_restart_takes_the_right_to_stop_and_to_start() {
    let clean = || json!({"how": "clean"});
    let mut stops = Admission::new(&[(ANA, &["vm.stop=web-.*"])]);
    assert_eq!(stops.ask(ANA, "vm/restart", "web-1", clean()), "no_grant");
    let mut starts = Admission::new(&[(ANA, &["vm.start=web-.*"])]);
    assert_eq!(starts.ask(ANA, "vm/restart", "web-1", clean()), "no_grant");
    let mut both = Admission::new(&[(ANA, &["vm.stop=web-.*", "vm.start=web-1"])]);
    assert_eq!(both.ask(ANA, "vm/restart", "web-1", clean()), "ok");
    assert_eq!(both.ask(ANA, "vm/restart", "web-2", clean()), "no_grant");
    let forced = json!({"how": "forced", "within_s": 30});
    assert_eq!(both.ask(ANA, "vm/restart", "web-1", forced), "ok");
    let long = json!({"how": "clean", "within_s": 3601});
    assert_eq!(both.ask(ANA, "vm/restart", "web-1", long), "invalid_body");
}

/// A machine's labels are set by whoever holds `machine.labels` on it, with a
/// body that `vm-placement` reads. Whether the machine is there is its to say.
#[test]
fn labels_on_a_machine_need_the_grant_on_it() {
    let mut admission = Admission::new(&[(ANA, &["machine.labels=core-.*"])]);
    let gpu = json!({"labels": {"gpu": true, "ssd": false, "rack-a": null}});
    assert_eq!(
        admission.ask(ANA, "machine/labels", "core-1", gpu.clone()),
        "ok"
    );
    // Never heard of here: vm-placement answers no_machine.
    assert_eq!(
        admission.ask(ANA, "machine/labels", "core-9", gpu.clone()),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "machine/labels", "edge-1", gpu.clone()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(BEN, "machine/labels", "core-1", gpu.clone()),
        "no_grant"
    );
    assert_eq!(
        admission.ask(ANA, "machine/labels", "core-1_a", gpu),
        "invalid_key"
    );
    let many: serde_json::Map<String, Value> =
        (0..65).map(|n| (format!("l{n}"), json!(true))).collect();
    for bad in [
        json!({"labels": {}}),
        json!({"labels": {"GPU": true}}),
        json!({"labels": {"gpu": "yes"}}),
        json!({"labels": ["gpu"]}),
        json!({"gpu": true}),
        json!({"labels": Value::Object(many)}),
    ] {
        assert_eq!(
            admission.ask(ANA, "machine/labels", "core-1", bad.clone()),
            "invalid_body",
            "{bad}"
        );
    }
    // Nor is it a right on a machine's reboot, or the other way round.
    assert_eq!(
        admission.ask(ANA, "node/reboot", "core-1", stop(120)),
        "no_grant"
    );
}

/// Admission where Ana runs an app of two VMs, one of them on the LAN too. Ben may
/// copy it, and hold what the grants say.
fn two_vms(bens: &[&str]) -> Admission {
    let all = TYPES
        .iter()
        .flat_map(|t| std::iter::once(&t.grant).chain(t.also));
    let all: Vec<String> = all.map(|grant| format!("{grant}=.*")).collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let mut admission = Admission::new(&[(ANA, &all), (BEN, bens)]);
    let home = json!({"kind": "lan", "subnet": "10.0.0.0/24", "gateway": "10.0.0.1",
        "pool": ["10.0.0.200", "10.0.0.250"]});
    let mut changed = home.clone();
    changed.as_object_mut().unwrap().remove("kind");
    let on = |name: &str, networks: &[&str]| {
        let mut body = vm();
        let nics = networks.iter().map(|n| json!({"network": n}));
        body["nics"] = nics.collect();
        json!({"type": "ninelives:vm/create@1", "key": name, "body": body})
    };
    let app = app(&[
        on("shop-db", &["shop-net"]),
        on("shop-web", &["shop-net", "home"]),
    ]);
    for (kind, key, body) in [
        ("network/create", "shop-net", network()),
        ("network/create", "home", home),
        // It is still the one the machines are on.
        ("network/change", "home", changed),
        ("app/start", "shop", app),
    ] {
        assert_eq!(admission.ask(ANA, kind, key, body), "ok", "{kind} {key}");
    }
    admission
}

/// One request makes all of a copy: the private networks a second time, and every
/// VM at one moment. Nobody but the service says that it is gone.
#[test]
fn an_app_is_copied_whole() {
    let mut admission = two_vms(&["app.copy=shop.*"]);
    let ask = json!({"of": "shop", "hours": 2, "less": {"shop-web": {"memory_mib": 1024}}});
    let copied = admission.all(BEN, "app/copy", "shop-try", ask.clone());
    let own = |s: &str| format!("ninelives:{s}@1");
    assert_eq!(
        ids(&copied),
        [
            ("app/shop-try", own("app/copy")),
            ("network/shop-try-shop-net", own("network/copy")),
            ("vm/shop-try", own("vm/copy")),
        ]
    );
    let bodies: Vec<&Value> = copied
        .iter()
        .map(|decision| match &decision.outcome {
            Outcome::Granted { body, .. } => body,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(*bodies[1], json!({"of": "shop-net", "copy": "shop-try"}));
    assert_eq!(
        *bodies[2],
        json!({"ends": NOW + 7200, "networks": {"shop-net": "shop-try-shop-net"}, "vms": {
            "shop-try-db": {"of": "shop-db"},
            "shop-try-web": {"of": "shop-web", "memory_mib": 1024}}})
    );
    let at = admission.offset;
    assert_eq!(
        admission.ask(ANA, "app/copy", "shop-try", ask.clone()),
        "exists"
    );

    // It stops and starts as any app, and none of its VMs is ever made anew.
    admission.all(ANA, "app/stop", "shop-try", json!({}));
    let mut same = admission.owners.resources["app"]["shop-try"].body["app"].clone();
    let started = admission.all(ANA, "app/start", "shop-try", same.clone());
    let started: Vec<String> = ids(&started).into_iter().map(|(_, kind)| kind).collect();
    assert_eq!(
        started,
        [own("app/start"), own("vm/start"), own("vm/start")]
    );
    let more = json!({"type": "ninelives:vm/create@1", "key": "shop-try-x", "body": vm()});
    same["items"].as_array_mut().unwrap().push(more);
    assert_eq!(
        admission.ask(ANA, "app/update", "shop-try", same),
        "not_supported"
    );

    for (kind, item) in [("app/keep", "vm/keep"), ("app/end", "vm/end")] {
        assert_eq!(admission.ask(ANA, kind, "shop", json!({})), "not_a_copy");
        let decided = admission.all(BEN, kind, "shop-try", json!({}));
        let only = [("app/shop-try", own(kind)), ("vm/shop-try", own(item))];
        assert_eq!(ids(&decided), only);
    }
    // Nothing that was made for it is left here, and so its name is free.
    let gone = |update: u64| json!({"update": update, "do": "gone"});
    assert_eq!(
        admission.ask(BEN, "app/step", "shop-try", gone(at)),
        "no_grant"
    );
    assert_eq!(
        admission.ask(ANA, "app/step", "shop-try", gone(at + 1)),
        "no_such"
    );
    assert_eq!(admission.ask(ANA, "app/step", "shop-try", gone(at)), "ok");
    let mut never = two_vms(&["app.copy=shop.*"]);
    (never.offset, never.now) = (admission.offset, admission.now);
    assert_eq!(admission.owners.resources, never.owners.resources);
    assert_eq!(admission.ask(BEN, "app/copy", "shop-try", ask), "ok");
}

#[test]
fn a_copy_needs_the_grant_on_the_app() {
    let of = |of: &str| json!({"of": of});
    for (grants, key, word) in [
        (&["app.copy=shop.*"][..], "shop-try", "ok"),
        // A copy holds what the app does, whatever it is called.
        (&["app.copy=mine.*"], "mine", "no_grant"),
        (
            &["app.copy=shop", "app.start=.*", "vm.create=.*"],
            "shop-try",
            "no_grant",
        ),
        (&["app.copy=mine.*", "app.copy=shop"], "mine", "ok"),
    ] {
        let mut admission = two_vms(grants);
        let asked = admission.ask(BEN, "app/copy", key, of("shop"));
        assert_eq!(asked, word, "{grants:?}");
    }
    let mut admission = two_vms(&[]);
    // The network's name would be too long.
    assert_eq!(
        admission.ask(ANA, "app/copy", "shop-before-the-update-of", of("shop")),
        "invalid_body"
    );
}

/// What a copy is made of can't be asked for by itself, whoever asks: a VM copied
/// without its app would be of no app, and nothing would say that it ended.
#[test]
fn a_part_of_a_copy_is_not_asked_for() {
    let mut admission = two_vms(&[]);
    let asked = admission.ask(ANA, "app/copy", "shop-try", json!({"of": "shop"}));
    assert_eq!(asked, "ok");
    let vms = json!({"ends": NOW, "vms": {"x-db": {"of": "shop-db"}}});
    let network = json!({"of": "shop-net", "copy": "shop-try"});
    for (kind, body) in [
        ("vm/copy", vms),
        ("vm/keep", json!({})),
        ("vm/end", json!({})),
        ("network/copy", network),
    ] {
        for key in ["shop-try", "shop", "x"] {
            let asked = admission.ask(ANA, kind, key, body.clone());
            assert_eq!(asked, "not_by_itself", "{kind} {key}");
        }
        let asked = admission.ask(ANA, kind, "shop-try", json!({"surprise": 1}));
        assert_eq!(asked, "invalid_body", "{kind}");
    }
}

/// Every shipped `kind = "container"` Library entry must expand to a `vm/create@1`
/// request that admission (and `nl-vm-placement`) accepts without error.
#[test]
fn every_shipped_container_library_entry_passes_admission() {
    use std::collections::BTreeMap;
    use std::path::Path;

    let entries_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../library/entries/getfelix");
    let mut tested = 0usize;
    let mut admission = Admission::anas();
    for entry_file in std::fs::read_dir(&entries_dir).unwrap() {
        let path = entry_file.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let raw = std::fs::read(&path).unwrap();
        let entry = nl_library::manifest::read(&raw)
            .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        if !entry.has_containers() {
            continue;
        }
        tested += 1;
        let mut given_map: BTreeMap<String, nl_library::start::Given> = BTreeMap::new();
        for prog in &entry.programs {
            let mut settings = BTreeMap::new();
            for s in &prog.settings {
                if s.required && s.default.is_none() {
                    let val = match s.id.as_str() {
                        "upstream" => "10.42.0.10:3000",
                        _ => "app.internal",
                    };
                    settings.insert(s.id.clone(), val.to_owned());
                }
            }
            given_map.insert(
                prog.name.clone(),
                nl_library::start::Given {
                    settings,
                    ..Default::default()
                },
            );
        }
        let app_name = path.file_stem().unwrap().to_str().unwrap();
        let manifest_hex = "a".repeat(64);
        let body = nl_library::start::body(&entry, &manifest_hex, app_name, &given_map, 1)
            .unwrap_or_else(|e| panic!("{app_name}: {e:?}"));
        let decided = admission.all(ANA, "app/start", app_name, body);
        assert_eq!(
            word(&decided[0]),
            "ok",
            "{app_name} refused by admission: {:?}",
            decided[0].outcome
        );
    }
    assert!(
        tested >= 4,
        "expected at least 4 shipped container apps (openbao, postgres, forgejo, caddy), got {tested}"
    );
}

#[test]
fn imported_vm_mac_needs_vm_import_grant_and_validates_from() {
    let base_grants = [
        "vm.create=.*",
        "vm.reconfigure=.*",
        "network.attach=.*",
        "image.read=.*",
    ];
    let mut without_import = Admission::new(&[(ANA, &base_grants)]);
    let mut with_import = Admission::new(&[(
        ANA,
        &[
            "vm.create=.*",
            "vm.reconfigure=.*",
            "vm.import=.*",
            "network.attach=.*",
            "image.read=.*",
        ],
    )]);

    // `from` provenance without custom MAC needs only normal vm.create grants.
    let mut body = vm();
    body["start"] = json!(false);
    body["firmware"] = json!("bios");
    body["disks"] =
        json!([{"size_gib": 20, "image": "public/debian-13", "bus": "scsi", "boot": true}]);
    body["from"] = json!({
        "kind": "proxmox",
        "id": "104",
        "name": "shop",
        "taken": 1_798_146_240u64,
        "file": "vzdump-qemu-104.vma.zst",
        "sha256": format!("sha256:{}", "a".repeat(64)),
    });
    assert_eq!(
        without_import.ask(ANA, "vm/create", "shop", body.clone()),
        "ok"
    );

    // Adding a custom MAC requires the `vm.import` grant (invariant N5).
    body["nics"] = json!([{"network": "office", "mac": "bc:24:11:0a:33:01"}]);
    assert_eq!(
        without_import.ask(ANA, "vm/create", "shop", body.clone()),
        "no_grant"
    );
    assert_eq!(
        with_import.ask(ANA, "vm/create", "shop", body.clone()),
        "ok"
    );

    // Reconfigure with a custom MAC also requires `vm.import`.
    let mut reconf = body.clone();
    reconf.as_object_mut().unwrap().remove("start");
    assert_eq!(
        without_import.ask(ANA, "vm/reconfigure", "shop", reconf.clone()),
        "no_grant"
    );
    assert_eq!(with_import.ask(ANA, "vm/reconfigure", "shop", reconf), "ok");

    // Invalid `from` provenance is rejected as invalid_body.
    let mut bad = body;
    bad["from"]["file"] = json!("../secret");
    assert_eq!(
        with_import.ask(ANA, "vm/create", "shop", bad),
        "invalid_body"
    );
}

#[test]
fn vm_snapshot_requires_grant_and_checks_body() {
    let mut without =
        Admission::new(&[(ANA, &["vm.create=.*", "network.attach=.*", "image.read=.*"])]);
    assert_eq!(
        without.ask(ANA, "vm/snapshot", "db", json!({"name": "noon"})),
        "no_grant"
    );
    let mut with = Admission::new(&[(ANA, &["vm.snapshot=db"])]);
    assert_eq!(
        with.ask(ANA, "vm/snapshot", "db", json!({"name": "noon"})),
        "ok"
    );
    assert_eq!(
        with.ask(ANA, "vm/snapshot", "other", json!({"name": "noon"})),
        "no_grant"
    );
    assert_eq!(
        with.ask(ANA, "vm/snapshot", "db", json!({})),
        "invalid_body"
    );
    assert_eq!(
        with.ask(ANA, "vm/snapshot", "db", json!({"name": "bad/name"})),
        "invalid_body"
    );
}

#[test]
fn undo_metadata_passes_admission_for_vms_and_networks() {
    let mut admission = Admission::anas();
    let mut net = json!({
        "kind": "private",
        "subnet": "10.30.0.0/24",
        "pool": ["10.30.0.10", "10.30.0.250"],
        "undo": {"to": 12}
    });
    assert_eq!(
        admission.ask(ANA, "network/create", "office", net.clone()),
        "ok"
    );
    net.as_object_mut().unwrap().remove("kind");
    net["undo"] = json!({"time": "2026-04-12T10:00:00Z"});
    assert_eq!(
        admission.ask(ANA, "network/change", "office", net.clone()),
        "ok"
    );
    net["undo"] = json!({});
    assert_eq!(
        admission.ask(ANA, "network/change", "office", net),
        "invalid_body"
    );

    let mut v = vm();
    v["disks"] = json!([{"size_gib": 10, "image": "public/debian-13", "boot": true}]);
    v["undo"] = json!({"to": 99});
    assert_eq!(admission.ask(ANA, "vm/create", "web", v.clone()), "ok");
    v["undo"] = json!({"to": 99, "time": "2026-04-12T10:00:00Z"});
    assert_eq!(admission.ask(ANA, "vm/reconfigure", "web", v.clone()), "ok");
    v["undo"] = json!({"unknown": 1});
    assert_eq!(
        admission.ask(ANA, "vm/reconfigure", "web", v),
        "invalid_body"
    );
}

#[test]
fn programs_in_a_copy_use_start_from_and_stay_isolated() {
    let mod_desk = "1".repeat(64);
    let mod_read = "2".repeat(64);
    let chunk_hash = "a".repeat(64);
    let limits = json!({"fuel_per_call": 50_000_000, "max_memory_bytes": 1 << 26, "snapshot_fuel": 500_000_000});
    let app_body = |desk_id: &str, read_id: &str, with_vm: bool| {
        let mut items = vec![
            json!({"workload": {
                "format": 1,
                "id": desk_id,
                "module_bytes": 100,
                "replication_factor": 1,
                "spec": {
                    "module": mod_desk,
                    "input": format!("wl.{desk_id}.in"),
                    "output": format!("wl.{desk_id}.out"),
                    "limits": limits,
                    "state": "running",
                    "reads": 12
                }
            }}),
            json!({"workload": {
                "format": 1,
                "id": read_id,
                "module_bytes": 100,
                "replication_factor": 1,
                "spec": {
                    "module": mod_read,
                    "input": format!("wl.{desk_id}.out"),
                    "output": format!("wl.{read_id}.out"),
                    "limits": limits,
                    "state": "running",
                    "reads": 12
                }
            }}),
        ];
        if with_vm {
            items.push(json!({
                "type": "ninelives:vm/create@1",
                "key": "mix-db",
                "body": {
                    "vcpus": 1,
                    "memory_mib": 512,
                    "disks": [{"size_gib": 10, "boot": true}],
                    "nics": [{"network": "office"}]
                }
            }));
        }
        json!({
            "entry": "getfelix/receipts",
            "version": "1.0.0",
            "manifest": format!("sha256:{}", "b".repeat(64)),
            "items": items
        })
    };
    let good_seed = |wl: &str, module: &str| {
        json!({
            "workload": wl,
            "at": 7,
            "module": module,
            "chunks": [{"sha256": chunk_hash, "address": "c".repeat(64)}]
        })
    };

    let mut admission = Admission::anas();
    assert_eq!(
        admission.ask(
            ANA,
            "network/create",
            "office",
            json!({
                "kind": "private",
                "subnet": "10.40.0.0/24",
                "pool": ["10.40.0.10", "10.40.0.250"]
            })
        ),
        "ok"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "app/start",
            "rec",
            app_body("rec-desk", "rec-read", false)
        ),
        "ok"
    );

    // Direct workload request with `start_from` is still rejected (policy.seeders is empty).
    let direct_wl = json!({
        "format": 1,
        "id": "rogue-clone",
        "module_bytes": 100,
        "replication_factor": 1,
        "spec": {
            "module": mod_desk,
            "input": "wl.rogue-clone.in",
            "output": "wl.rogue-clone.out",
            "limits": limits,
            "state": "running",
            "reads": 18,
            "start_from": good_seed("rec-desk", &mod_desk)
        }
    });
    let direct_res = admission.step(ANA, &serde_json::to_vec(&direct_wl).unwrap());
    assert_eq!(word(&direct_res[0]), "not_permitted");

    // Wrong seed.workload is rejected.
    assert_eq!(
        admission.ask(
            ANA,
            "app/copy",
            "rec-bad",
            json!({
                "of": "rec",
                "seeds": {
                    "rec-desk": good_seed("other-wl", &mod_desk),
                    "rec-read": null
                }
            })
        ),
        "invalid_body"
    );

    // Wrong seed.module is rejected.
    assert_eq!(
        admission.ask(
            ANA,
            "app/copy",
            "rec-badmod",
            json!({
                "of": "rec",
                "seeds": {
                    "rec-desk": good_seed("rec-desk", &mod_read),
                    "rec-read": null
                }
            })
        ),
        "invalid_body"
    );

    // Valid Wasm-only copy: accepted, emits 2 seeded/fresh workloads owned by `nl/app-copy`,
    // and emits NO vm/copy or network/copy items.
    let decisions = admission.all(
        ANA,
        "app/copy",
        "rec-try",
        json!({
            "of": "rec",
            "hours": 6,
            "seeds": {
                "rec-desk": good_seed("rec-desk", &mod_desk),
                "rec-read": null
            }
        }),
    );
    assert_eq!(word(&decisions[0]), "ok");
    // 1 for app/copy@1 itself + 2 copied workloads.
    assert_eq!(decisions.len(), 3);
    assert_eq!(decisions[1].id, "rec-try-desk");
    assert_eq!(decisions[1].requester.as_deref(), Some("nl/app-copy"));
    assert_eq!(decisions[2].id, "rec-try-read");
    assert_eq!(decisions[2].requester.as_deref(), Some("nl/app-copy"));

    // Stopping, starting, and ending the Wasm-only copy all work with COPY_SEEDER ownership.
    assert_eq!(admission.ask(ANA, "app/stop", "rec-try", json!({})), "ok");
    let mut start_again = app_body("rec-try-desk", "rec-try-read", false);
    start_again["items"][0]["workload"]["spec"]["start_from"] = good_seed("rec-desk", &mod_desk);
    start_again["items"][0]["workload"]["spec"]["reads"] = json!(18);
    start_again["items"][0]["workload"]["spec"]["state"] = json!("running");
    start_again["items"][1]["workload"]["spec"]["state"] = json!("running");
    assert_eq!(
        admission.ask(ANA, "app/start", "rec-try", start_again),
        "ok"
    );
    let end_dec = admission.all(ANA, "app/end", "rec-try", json!({}));
    assert_eq!(word(&end_dec[0]), "ok");
    assert_eq!(end_dec.len(), 3);
    // Workload ids stay owned in felixd so a copy cannot reuse old stream names,
    // while a fresh copy name succeeds immediately.
    assert_eq!(
        admission.ask(
            ANA,
            "app/copy",
            "rec-try",
            json!({
                "of": "rec",
                "seeds": {"rec-desk": null, "rec-read": null}
            })
        ),
        "exists"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "app/copy",
            "rec-try-2",
            json!({
                "of": "rec",
                "seeds": {"rec-desk": null, "rec-read": null}
            })
        ),
        "ok"
    );

    // Mixed VM + Wasm copy emits network/copy@1, vm/copy@1, and both Wasm workloads.
    assert_eq!(
        admission.ask(
            ANA,
            "app/start",
            "mix",
            app_body("mix-desk", "mix-read", true)
        ),
        "ok"
    );
    let mix_dec = admission.all(
        ANA,
        "app/copy",
        "mix-try",
        json!({
            "of": "mix",
            "seeds": {
                "mix-desk": good_seed("mix-desk", &mod_desk),
                "mix-read": null
            }
        }),
    );
    assert_eq!(word(&mix_dec[0]), "ok");
    // app/copy + network/copy + vm/copy + 2 workloads = 5 decisions.
    assert_eq!(mix_dec.len(), 5);

    // Missing `workload.run` grant refuses a copy that contains Wasm programs.
    let mut no_run = Admission::new(&[
        (ANA, &["app.start=.*", "workload.run=.*", "app.copy=.*"]),
        (BEN, &["app.copy=.*"]),
    ]);
    assert_eq!(
        no_run.ask(
            ANA,
            "app/start",
            "rec",
            app_body("rec-desk", "rec-read", false)
        ),
        "ok"
    );
    assert_eq!(
        no_run.ask(
            BEN,
            "app/copy",
            "rec-ben",
            json!({"of": "rec", "seeds": {"rec-desk": null, "rec-read": null}})
        ),
        "no_grant"
    );
}

#[test]
fn vm_firewall_rules_and_security_groups_flow_through_admission() {
    let mut admission = Admission::new(&[
        (
            ANA,
            &[
                "vm.create=.*",
                "vm.reconfigure=.*",
                "network.attach=office",
                "volume.attach=.*",
                "image.read=.*",
            ],
        ),
        (
            BEN,
            &[
                "vm.create=.*",
                "network.attach=office",
                "volume.attach=.*",
                "image.read=.*",
            ],
        ),
    ]);

    // Create with valid security groups and per-NIC firewall rules succeeds.
    let mut body = vm();
    body["nics"] = json!([{
        "network": "office",
        "security_groups": ["web", "ssh"],
        "firewall": [
            {
                "direction": "ingress",
                "action": "allow",
                "protocol": "tcp",
                "ports": "443",
                "cidr": "0.0.0.0/0",
                "comment": "https"
            },
            {
                "direction": "ingress",
                "action": "drop",
                "protocol": "tcp",
                "ports": "8000-8080",
                "cidr": "10.20.0.0/16"
            }
        ]
    }]);
    assert_eq!(
        admission.ask(ANA, "vm/create", "web-fw", body.clone()),
        "ok"
    );

    // Reconfiguring firewall rules requires `vm.reconfigure` + `network.attach`.
    let mut reconf = body.clone();
    reconf["nics"][0]["firewall"] = json!([{
        "direction": "ingress",
        "action": "drop",
        "protocol": "tcp",
        "ports": "22",
        "cidr": "0.0.0.0/0",
        "comment": "block ssh"
    }]);
    // BEN lacks `vm.reconfigure`.
    assert_eq!(
        admission.ask(BEN, "vm/reconfigure", "web-fw", reconf.clone()),
        "no_grant"
    );
    // ANA holds `vm.reconfigure` and `network.attach=office`.
    assert_eq!(
        admission.ask(ANA, "vm/reconfigure", "web-fw", reconf.clone()),
        "ok"
    );
    // Attaching a NIC on an unauthorized network is refused even when changing firewall rules.
    let mut wrong_net = reconf.clone();
    wrong_net["nics"][0]["network"] = json!("prod");
    assert_eq!(
        admission.ask(ANA, "vm/reconfigure", "web-fw", wrong_net),
        "no_grant"
    );

    // Invalid CIDRs, port ranges, protocol/port combos, security group names, and excessive counts are refused.
    for bad_nics in [
        json!([{"network": "office", "firewall": [{"direction": "ingress", "action": "drop", "cidr": "10.0.0.5/24"}]}]),
        json!([{"network": "office", "firewall": [{"direction": "ingress", "action": "drop", "cidr": "10.0.0.0/33"}]}]),
        json!([{"network": "office", "firewall": [{"direction": "ingress", "action": "allow", "protocol": "tcp", "ports": "0"}]}]),
        json!([{"network": "office", "firewall": [{"direction": "ingress", "action": "allow", "protocol": "tcp", "ports": "443-80"}]}]),
        json!([{"network": "office", "firewall": [{"direction": "ingress", "action": "allow", "protocol": "icmp", "ports": "80"}]}]),
        json!([{"network": "office", "security_groups": ["Bad_Group"]}]),
        json!([{"network": "office", "security_groups": ["web", "web"]}]),
        json!([{"network": "office", "firewall": (0..65).map(|_| json!({"direction": "ingress", "action": "drop"})).collect::<Vec<_>>()}]),
    ] {
        let mut bad = reconf.clone();
        bad["nics"] = bad_nics.clone();
        assert_eq!(
            admission.ask(ANA, "vm/reconfigure", "web-fw", bad),
            "invalid_body",
            "expected invalid_body for {bad_nics}"
        );
    }
}

#[test]
fn web_open_and_close_enforce_grants_host_collision_and_adr_0030() {
    let site_hash = format!("sha256:{}", "a".repeat(64));
    let valid_app = json!({
        "app": "receipts",
        "site": site_hash,
        "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
        "live": [{"path": "/live/totals", "program": "desk", "view": "totals"}],
        "who": {"groups": ["accounting"]},
        "auth": "oidc",
        "tls": "acme-http01",
        "limits": {"per_person_s": 20, "body_kib": 1024}
    });

    // Grants: both web.open on host and app.update on app are required.
    let mut grants_only = Admission::new(&[
        (ANA, &["web.open=receipts.example.org"]),
        (BEN, &["web.open=.*example.org", "app.update=receipts"]),
    ]);
    assert_eq!(
        grants_only.ask(ANA, "web/open", "receipts.example.org", valid_app.clone()),
        "no_grant"
    );
    assert_eq!(
        grants_only.ask(BEN, "web/open", "receipts.example.org", valid_app.clone()),
        "ok"
    );
    // BEN lacks web.close on the host -> refused.
    assert_eq!(
        grants_only.ask(BEN, "web/close", "receipts.example.org", json!({})),
        "no_grant"
    );

    let mut admission = Admission::anas();

    // Invalid RFC 1123 host names are rejected (charset/case errors by felixd as invalid_id,
    // malformed FQDNs by our rule as invalid_body).
    for bad_host in ["localhost", "10.0.0.1", "-bad.example.org"] {
        assert_eq!(
            admission.ask(ANA, "web/open", bad_host, valid_app.clone()),
            "invalid_body",
            "host {bad_host}"
        );
    }
    for bad_key in ["Upper.Example.Org", "*.example.org", "a/b.org"] {
        assert_eq!(
            admission.ask(ANA, "web/open", bad_key, valid_app.clone()),
            "invalid_id",
            "host {bad_key}"
        );
    }

    // W7: missing `who` is refused.
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "receipts.example.org",
            json!({"app": "receipts", "site": site_hash})
        ),
        "invalid_body"
    );

    // Open receipts.example.org for app `receipts`.
    assert_eq!(
        admission.ask(ANA, "web/open", "receipts.example.org", valid_app.clone()),
        "ok"
    );

    // Another app trying to claim the same host is refused as `exists`.
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "receipts.example.org",
            json!({
                "app": "other",
                "site": site_hash,
                "who": "anyone",
                "auth": "public",
                "tls": "acme-dns01"
            })
        ),
        "exists"
    );

    // Same app updating its own open address with cert-file TLS succeeds.
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "receipts.example.org",
            json!({
                "app": "receipts",
                "site": site_hash,
                "who": "anyone",
                "auth": "public",
                "tls": "cert-file",
                "cert_file": "/etc/nl-web/receipts.example.org.pem"
            })
        ),
        "ok"
    );

    // Closing releases the host so another app may open it; closing again returns no_such.
    assert_eq!(
        admission.ask(ANA, "web/close", "receipts.example.org", json!({})),
        "ok"
    );
    assert_eq!(
        admission.ask(ANA, "web/close", "receipts.example.org", json!({})),
        "no_such"
    );
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "receipts.example.org",
            json!({
                "app": "other",
                "site": site_hash,
                "who": "anyone"
            })
        ),
        "ok"
    );

    // ADR 0030: VM pass-through requires explicit `recorded: false` and refuses workloads with `not_a_vm`.
    let wl_payload = workload("cloud-worker", "running")["workload"]
        .to_string()
        .into_bytes();
    assert_eq!(word(&admission.step(ANA, &wl_payload)[0]), "ok");

    // Missing recorded: false -> invalid_body.
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "cloud.example.org",
            json!({
                "app": "cloud",
                "pages": {"to": "nextcloud", "port": 80},
                "who": {"people": true}
            })
        ),
        "invalid_body"
    );

    // Targeting a Wasm workload via `pages` -> not_a_vm.
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "cloud.example.org",
            json!({
                "app": "cloud",
                "pages": {"to": "worker", "port": 80},
                "who": {"people": true},
                "recorded": false
            })
        ),
        "not_a_vm"
    );

    // Valid VM pass-through with `recorded: false` -> ok.
    assert_eq!(
        admission.ask(
            ANA,
            "web/open",
            "cloud.example.org",
            json!({
                "app": "cloud",
                "pages": {"to": "nextcloud", "port": 80},
                "who": {"people": true},
                "recorded": false
            })
        ),
        "ok"
    );
}

#[test]
fn system_tenant_rejects_tenant_impersonation_of_system_programs() {
    use nl_admission::system_tenant::{REFUSED, SYSTEM_PROGRAM_IDS};

    // Even a tenant holding every user grant (without `system.lease`) cannot
    // create, update, or stop any system program or `sys-*`/`sys.*` workload.
    let mut admission = Admission::anas();
    for id in SYSTEM_PROGRAM_IDS
        .iter()
        .copied()
        .chain(["sys-controller", "sys.rogue"])
    {
        for state in ["running", "stopped"] {
            let mut asked = workload(id, state)["workload"].take();
            asked["spec"]["on"] = json!({"role": "core"});
            let decided = admission.step(ANA, &serde_json::to_vec(&asked).unwrap());
            assert_eq!(word(&decided[0]), REFUSED, "{id} ({state}): {decided:?}");
        }
    }

    // Even an IdP group grant for `system.lease` is ignored (fail-closed).
    let mut group_only = Admission::new(&[("group:https://idp.example#ops", &["system.lease=.*"])]);
    let mut asked = workload("vm-placement", "running")["workload"].take();
    asked["spec"]["on"] = json!({"role": "core"});
    let decided = group_only.step(ANA, &serde_json::to_vec(&asked).unwrap());
    assert_eq!(word(&decided[0]), REFUSED, "{decided:?}");
}

#[test]
fn system_tenant_rejects_sys_streams_system_grants_and_system_namespace() {
    use nl_admission::system_tenant::{REFUSED, SYSTEM_ONLY_GRANTS};

    let mut admission = Admission::anas();

    // Tenant workload attaching to any `sys.*` input stream -> rejected.
    for stream in [
        "sys.intake",
        "sys.specs",
        "sys.facts",
        "sys.grants",
        "sys.revocations",
        "sys.names.in",
        "sys.custom",
    ] {
        let mut asked = workload("tenant-nosy", "running")["workload"].take();
        asked["spec"]["input"] = json!(stream);
        let decided = admission.step(ANA, &serde_json::to_vec(&asked).unwrap());
        assert_eq!(word(&decided[0]), REFUSED, "input {stream}: {decided:?}");
    }

    // Tenant workload writing to a `sys.*` output stream -> rejected.
    let mut bad_out = workload("tenant-out", "running")["workload"].take();
    bad_out["spec"]["output"] = json!("sys.specs");
    let decided = admission.step(ANA, &serde_json::to_vec(&bad_out).unwrap());
    assert_eq!(word(&decided[0]), REFUSED, "{decided:?}");

    // Tenant workload claiming any system-only grant as an effect kind or credential -> rejected.
    for grant in SYSTEM_ONLY_GRANTS {
        let mut bad_kind = workload("tenant-grant-k", "running")["workload"].take();
        bad_kind["spec"]["effects"] = json!({"kinds": [grant]});
        let decided = admission.step(ANA, &serde_json::to_vec(&bad_kind).unwrap());
        assert_eq!(word(&decided[0]), REFUSED, "kind {grant}: {decided:?}");

        let mut bad_cred = workload("tenant-grant-c", "running")["workload"].take();
        bad_cred["spec"]["effects"] = json!({"credentials": [grant]});
        let decided = admission.step(ANA, &serde_json::to_vec(&bad_cred).unwrap());
        assert_eq!(word(&decided[0]), REFUSED, "cred {grant}: {decided:?}");
    }

    // Tenant workload targeting system or *.sys namespace -> rejected.
    for ns in ["system", "system.sys", "default.sys"] {
        let mut bad_ns = workload("tenant-ns", "running")["workload"].take();
        bad_ns["namespace"] = json!(ns);
        let decided = admission.step(ANA, &serde_json::to_vec(&bad_ns).unwrap());
        assert_eq!(word(&decided[0]), REFUSED, "ns {ns}: {decided:?}");
    }

    // Tenant workload claiming control-machine placement -> rejected.
    for on in [json!({"role": "core"}), json!({"control-plane": "true"})] {
        let mut bad_on = workload("tenant-core", "running")["workload"].take();
        bad_on["spec"]["on"] = on.clone();
        let decided = admission.step(ANA, &serde_json::to_vec(&bad_on).unwrap());
        assert_eq!(word(&decided[0]), REFUSED, "on {on}: {decided:?}");
    }

    // Tenant app (`app/start`) smuggling a system program ID (`sys-evil`), `sys.*` input, or `role=core` -> rejected.
    assert_eq!(
        admission.ask(
            ANA,
            "app/start",
            "sys",
            app(&[workload("sys-evil", "running")])
        ),
        REFUSED
    );
    let mut sneaky_sys_in = workload("shop-sneak", "running");
    sneaky_sys_in["workload"]["spec"]["input"] = json!("sys.specs");
    assert_eq!(
        admission.ask(ANA, "app/start", "shop", app(&[sneaky_sys_in])),
        REFUSED
    );
    let mut sneaky_core = workload("shop-core", "running");
    sneaky_core["workload"]["spec"]["on"] = json!({"role": "core"});
    assert_eq!(
        admission.ask(ANA, "app/start", "shop", app(&[sneaky_core])),
        REFUSED
    );
}

#[test]
fn system_tenant_enforces_control_machine_only_placement_and_accepts_authorized_core() {
    use felixd_core::revocations::Assignment;
    use nl_admission::system_tenant::REFUSED;
    use nl_admission::{TrustPolicy, step_with};

    // Authorized control-plane principal via role assignment holding `system.lease`.
    let role = "role:ninelives.system-scheduler";
    let mut owners = Owners::default();
    let rules = Rules::of(
        "cluster",
        "system",
        &[Grant {
            subject: role.to_owned(),
            object: "stream:cluster/system.sys/ask.system.lease=.*".to_owned(),
            action: "stream.publish".to_owned(),
        }],
        &[Assignment {
            user: ANA.to_owned(),
            role: role.to_owned(),
        }],
    );
    let copiers = [COPIER.to_owned()];
    assert!(
        step_with(
            &mut owners,
            1,
            NOW * 1_000_000,
            Some(COPIER),
            &rules.encode(),
            &copiers,
            Some("system"),
            &TrustPolicy::default(),
        )
        .is_empty()
    );

    let mut offset = 1u64;
    let mut submit =
        |who: &str, mut asked: Value, inputs: &[&str], trust: &TrustPolicy| -> Decision {
            offset += 1;
            if inputs.len() == 1 {
                asked["spec"]["input"] = json!(inputs[0]);
                asked["spec"].as_object_mut().unwrap().remove("inputs");
            } else {
                asked["spec"]["inputs"] = json!(inputs);
                asked["spec"].as_object_mut().unwrap().remove("input");
            }
            step_with(
                &mut owners,
                offset,
                (NOW + offset) * 1_000_000,
                Some(who),
                &serde_json::to_vec(&asked).unwrap(),
                &copiers,
                Some("system"),
                trust,
            )[0]
            .clone()
        };

    let empty_trust = TrustPolicy::default();
    let placement_in = ["wl.admission.out", "wl.ipam.out", "obs.vm-qemu"];

    // Missing control-machine placement -> REJECTED.
    let no_on = workload("vm-placement", "running")["workload"].take();
    assert_eq!(
        word(&submit(ANA, no_on, &placement_in, &empty_trust)),
        REFUSED
    );

    // Worker, compute, storage, edge, control-plane=false, or untrusted labels -> REJECTED.
    for bad_on in [
        json!({"role": "worker"}),
        json!({"role": "compute"}),
        json!({"role": "storage"}),
        json!({"role": "edge"}),
        json!({"control-plane": "false"}),
        json!({"role": "core", "control-plane": "false"}),
        json!({"role": "worker", "control-plane": "true"}),
        json!({"role": "core", "trust": "untrusted"}),
        json!({"role": "core", "tenant": "acme"}),
        json!({"role": "core", "dedicated": "gpu"}),
    ] {
        let mut asked = workload("vm-placement", "running")["workload"].take();
        asked["spec"]["on"] = bad_on.clone();
        assert_eq!(
            word(&submit(ANA, asked, &placement_in, &empty_trust)),
            REFUSED,
            "bad on {bad_on}"
        );
    }

    // System program placed into non-system namespace -> REJECTED.
    let mut wrong_ns = workload("vm-placement", "running")["workload"].take();
    wrong_ns["namespace"] = json!("default");
    wrong_ns["spec"]["on"] = json!({"role": "core"});
    assert_eq!(
        word(&submit(ANA, wrong_ns, &placement_in, &empty_trust)),
        REFUSED
    );

    // Authorized control-plane principal with `role=core` -> ACCEPTED, even when
    // an `everyone` tenant trust-class policy is active.
    let strict_tenant_trust = TrustPolicy::new()
        .with_class("everyone", "untrusted")
        .unwrap();
    let mut good_core = workload("vm-placement", "running")["workload"].take();
    good_core["namespace"] = json!("system");
    good_core["spec"]["on"] = json!({"role": "core"});
    let accepted = submit(ANA, good_core, &placement_in, &strict_tenant_trust);
    assert_eq!(word(&accepted), "ok", "{accepted:?}");

    // Authorized control-plane principal with `control-plane=true` -> ACCEPTED.
    let mut good_cp = workload("ipam", "running")["workload"].take();
    good_cp["spec"]["on"] = json!({"control-plane": "true"});
    let accepted_cp = submit(ANA, good_cp, &["wl.admission.out"], &strict_tenant_trust);
    assert_eq!(word(&accepted_cp), "ok", "{accepted_cp:?}");

    // Unauthorized tenant principal attempting to update/stop running system program -> REJECTED.
    let mut hijacked = workload("vm-placement", "stopped")["workload"].take();
    hijacked["spec"]["on"] = json!({"role": "core"});
    assert_eq!(
        word(&submit(BEN, hijacked, &placement_in, &empty_trust)),
        REFUSED
    );
}
