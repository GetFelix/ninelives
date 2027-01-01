#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

const DECIDED: &str = "wl.admission.out";
const PLACEMENT: &str = "wl.vm-placement.out";

fn out(name: &str, key: &str, value: &Value) -> Vec<u8> {
    let payload = value.to_string().into_bytes();
    let header = OutputHeader {
        input_offset: 1,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: &payload,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

fn granted(request: u64, kind: &str, key: &str, body: Value) -> Vec<u8> {
    let resource = kind
        .trim_start_matches("ninelives:")
        .split('/')
        .next()
        .unwrap();
    let decision = json!({"format": 1, "request": request, "id": format!("{resource}/{key}"),
        "outcome": "granted", "type": kind, "key": key, "body": body});
    out("out", &format!("{resource}/{key}"), &decision)
}

#[test]
fn what_is_wanted_is_the_entry_vm_placement_writes() {
    use crate::testing::drivers::vm_entry;
    let web = wanted(&vm_entry("on")).unwrap();
    assert!(web.on);
    assert_eq!((web.vcpus, web.memory_mib), (2, 256));
    let disk = WantedDisk {
        id: "web-1-boot".to_owned(),
        serial: Some("boot".to_owned()),
        boot: true,
        read_only: false,
        image: false,
    };
    assert_eq!(web.disks, [disk]);
    assert!(web.cards.is_empty());
    assert!(!wanted(&vm_entry("off")).unwrap().on);
    let cards = br#"{"format":1,"power":"on","spec":{"vcpus":1,"memory_mib":128,
        "disks":[{"volume":"v1","read_only":true}],"nics":[{"mac":"02:4e:00:00:00:01","vlan":3}]}}"#;
    let cards = wanted(cards).unwrap();
    assert_eq!(cards.cards, ["02:4e:00:00:00:01"]);
    assert!(cards.disks[0].read_only && cards.disks[0].serial.is_none() && !cards.disks[0].image);
    // Container app VM entries attach shared read-only image disks alongside data volumes.
    let app_vm = br#"{"format":1,"power":"on","spec":{"vcpus":2,"memory_mib":2048,
        "disks":[
            {"image":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","namespace":"system","serial":"runner","read_only":true,"boot":true},
            {"image":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","namespace":"system","serial":"c0","read_only":true,"boot":false},
            {"volume":"v3b-d2","serial":"v-data","read_only":false,"boot":false}
        ],"nics":[]}}"#;
    let app_vm = wanted(app_vm).unwrap();
    assert_eq!(app_vm.disks.len(), 3);
    assert!(app_vm.disks[0].image && app_vm.disks[0].boot && app_vm.disks[0].read_only);
    assert_eq!(app_vm.disks[0].serial.as_deref(), Some("runner"));
    assert!(app_vm.disks[1].image && !app_vm.disks[1].boot);
    assert!(!app_vm.disks[2].image && app_vm.disks[2].id == "v3b-d2");
    for (bytes, why) in [
        (&b"x"[..], "not JSON"),
        (br#"{"format":2}"#, "not format 1"),
        (br#"{"format":1,"power":"half"}"#, "power is neither"),
        (br#"{"format":1,"power":"on"}"#, "no spec"),
        (
            br#"{"format":1,"power":"on","spec":{}}"#,
            "no list of disks",
        ),
        (
            br#"{"format":1,"power":"on","spec":{"vcpus":1,"memory_mib":128,"disks":[{}]}}"#,
            "a disk has neither volume nor image",
        ),
    ] {
        let error = wanted(bytes).unwrap_err();
        assert!(error.starts_with(why), "{error}");
    }
}

fn description() -> Value {
    json!({"vcpus": 2, "memory_mib": 2048, "disks": [
        {"size_gib": 20, "image": "lib/debian-13", "boot": true},
        {"volume": "pgdata", "serial": "pg"},
        {"size_gib": 5, "name": "scratch", "read_only": true},
    ], "nics": [{"network": "office"}]})
}

/// Admission's decisions: db made at 1, another VM's in between, db started,
/// a refusal, and db stopped.
fn decisions() -> MemLog {
    let mut log = MemLog::default();
    log.put(DECIDED, 0, claim(1, None, "node-a"));
    log.put(DECIDED, 1, granted(10, CREATE, "db", description()));
    log.put(DECIDED, 2, granted(11, CREATE, "web", json!({"vcpus": 1})));
    log.put(
        DECIDED,
        3,
        granted(12, "ninelives:vm/start@1", "db", json!({})),
    );
    let refused = json!({"format": 1, "request": 13, "id": "vm/db", "outcome": "rejected",
        "reason": "no_grant", "detail": ""});
    log.put(DECIDED, 4, out("out", "vm/db", &refused));
    // A volume's decision of the same name is not the VM's.
    log.put(
        DECIDED,
        5,
        granted(14, "ninelives:volume/grow@1", "db", json!({})),
    );
    log.put(
        DECIDED,
        6,
        granted(15, "ninelives:vm/stop@1", "db", json!({"how": "clean"})),
    );
    log
}

#[test]
fn the_description_is_the_latest_create_and_seen_the_latest_grant() {
    let log = decisions();
    let Found::There(made) = run(described(&log, "db")).unwrap() else {
        panic!()
    };
    assert_eq!(made.body, description());
    assert_eq!((made.decision, made.seen), (1, 15));
    // A reconfigure after it takes its place.
    let mut log = decisions();
    let changed = json!({"vcpus": 4});
    log.put(DECIDED, 7, granted(16, RECONFIGURE, "db", changed.clone()));
    let Found::There(now) = run(described(&log, "db")).unwrap() else {
        panic!()
    };
    assert_eq!((now.body, now.decision, now.seen), (changed, 7, 16));
}

#[test]
fn a_deleted_vm_and_one_never_made_say_so() {
    let mut log = decisions();
    log.put(
        DECIDED,
        7,
        granted(16, DELETE, "db", json!({"volumes": "keep"})),
    );
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Deleted { decision: 7 }
    );
    assert_eq!(run(described(&log, "nope")).unwrap(), Found::Never);
    assert_eq!(
        run(described(&MemLog::default(), "db")).unwrap(),
        Found::Never
    );
}

#[test]
fn what_vm_placement_refused_is_passed_over() {
    let refusal = json!({"format": 1, "request": 16, "vm": "db", "outcome": "refused",
        "word": "unplaced", "reason": "no such volume"});
    let done = json!({"format": 1, "request": 10, "vm": "db", "outcome": "placed"});
    let get = |log: &MemLog| run(described(log, "db")).unwrap();
    let mut log = decisions();
    log.put(PLACEMENT, 0, out("answers", "1", &done));
    let changed = json!({"vcpus": 4});
    log.put(DECIDED, 7, granted(16, RECONFIGURE, "db", changed.clone()));
    // Not answered yet, it is what was asked last.
    let Found::There(asked) = get(&log) else {
        panic!()
    };
    assert_eq!((asked.decision, asked.seen), (7, 16));
    // Refused, the one before it stands, and a change still names the latest
    // grant, as admission compares.
    log.put(PLACEMENT, 1, out("answers", "7", &refusal));
    let Found::There(stands) = get(&log) else {
        panic!()
    };
    assert_eq!(stands.body, description());
    assert_eq!((stands.decision, stands.seen), (1, 16));
    // So does a delete that was refused, also further back than a page.
    log.put(DECIDED, 8, granted(17, DELETE, "db", json!({})));
    log.put(PLACEMENT, 2, out("answers", "8", &refusal));
    let last = PAGE * 3;
    log.put(PLACEMENT, last, out("answers", "9", &done));
    let Found::There(stands) = get(&log) else {
        panic!()
    };
    assert_eq!((stands.decision, stands.seen), (1, 17));
    // With the answer trimmed, the delete stands.
    log.floors.insert(PLACEMENT.to_owned(), last);
    assert_eq!(get(&log), Found::Deleted { decision: 8 });
    // A create that was refused made nothing.
    let mut log = MemLog::default();
    log.put(DECIDED, 0, granted(10, CREATE, "db", description()));
    log.put(PLACEMENT, 0, out("answers", "0", &refusal));
    assert_eq!(get(&log), Found::Never);
}

#[test]
fn what_is_trimmed_or_too_far_back_is_unread() {
    let mut log = decisions();
    log.floors.insert(DECIDED.to_owned(), 2);
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unread { from: 2 }
    );
    let mut log = decisions();
    let at = SCAN + 10;
    log.put(
        DECIDED,
        at,
        granted(99, "ninelives:vm/start@1", "other", json!({})),
    );
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unread {
            from: at + 1 - SCAN
        }
    );
}

#[test]
fn seen_is_the_latest_grant_about_the_key_of_that_resource() {
    let mut log = decisions();
    log.put(
        DECIDED,
        7,
        granted(16, "ninelives:network/create@1", "office", json!({})),
    );
    log.put(
        DECIDED,
        8,
        granted(17, "ninelives:network/change@1", "office", json!({})),
    );
    // A VM of the same name is another resource.
    log.put(DECIDED, 9, granted(18, CREATE, "office", description()));
    assert_eq!(run(seen(&log, "network", "office")).unwrap(), Some(17));
    assert_eq!(run(seen(&log, "volume", "db")).unwrap(), Some(14));
    assert_eq!(run(seen(&log, "vm", "db")).unwrap(), Some(15));
    assert_eq!(run(seen(&log, "network", "lab")).unwrap(), None);
    // A resource whose name only starts the same is not it.
    assert_eq!(run(seen(&log, "net", "office")).unwrap(), None);
}

fn placement(volumes: &[(&str, &str)]) -> Volumes {
    let mut log = MemLog::default();
    for (at, (name, id)) in volumes.iter().enumerate() {
        let record = json!({"format": 1, "id": id, "length": 1, "owner": "ann", "made": 1});
        log.put(
            PLACEMENT,
            at as u64,
            out("out", &format!("volume/{name}"), &record),
        );
    }
    run(Volumes::read(&log)).unwrap()
}

#[test]
fn each_disk_is_named_by_its_volume() {
    let described = Described {
        body: description(),
        decision: 26,
        seen: 30,
    };
    let volumes = placement(&[
        ("db-disk0", "v1a-d0"),
        ("scratch", "v1a-d2"),
        ("x", "v1a-d1"),
    ]);
    let disks = disks(&described, &volumes).unwrap();
    let names: Vec<&str> = disks.iter().map(|d| d.volume.as_str()).collect();
    assert_eq!(names, ["db-disk0", "pgdata", "scratch"]);
    assert_eq!(disks[0].json(), json!({"volume": "db-disk0", "boot": true}));
    assert_eq!(disks[1].json(), json!({"volume": "pgdata", "serial": "pg"}));
    assert_eq!(
        disks[2].json(),
        json!({"volume": "scratch", "read_only": true})
    );
}

/// An imported guest may have no driver for another bus.
#[test]
fn a_disk_keeps_the_bus_it_was_asked_for_on() {
    let described = Described {
        body: json!({"disks": [{"volume": "old-pc", "boot": true, "bus": "sata"}]}),
        decision: 26,
        seen: 30,
    };
    let disks = disks(&described, &placement(&[])).unwrap();
    assert_eq!(
        disks[0].json(),
        json!({"volume": "old-pc", "boot": true, "bus": "sata"})
    );
}

#[test]
fn a_disk_with_no_volume_is_said() {
    let described = Described {
        body: description(),
        decision: 26,
        seen: 30,
    };
    // Another decision's disk 0, and not this one's.
    let volumes = placement(&[("db-disk0", "v1b-d0"), ("scratch", "v1a-d2")]);
    let why = disks(&described, &volumes).unwrap_err();
    assert!(why.contains("disk 0") && why.contains("v1a-d0"), "{why}");
    let described = Described {
        body: json!({"vcpus": 1}),
        decision: 1,
        seen: 1,
    };
    assert!(disks(&described, &volumes).is_err());
}

#[test]
fn container_app_image_disks_are_kept_as_images() {
    let described = Described {
        body: json!({"disks": [
            {"image": "system/nl-runner", "serial": "runner", "read_only": true, "boot": true},
            {"image": "system/app-forgejo", "serial": "c0", "read_only": true},
            {"size_gib": 20, "name": "repo-forgejo-data", "serial": "v-data"},
        ]}),
        decision: 0x45,
        seen: 0x45,
    };
    let volumes = placement(&[("repo-forgejo-data", "v45-d2")]);
    let found = disks(&described, &volumes).unwrap();
    assert_eq!(found.len(), 3);
    assert!(found[0].image);
    assert!(found[1].image);
    assert!(!found[2].image);
    assert_eq!(
        found[0].json(),
        json!({"image": "system/nl-runner", "serial": "runner", "boot": true, "read_only": true})
    );
    assert_eq!(
        found[1].json(),
        json!({"image": "system/app-forgejo", "serial": "c0", "read_only": true})
    );
    assert_eq!(
        found[2].json(),
        json!({"volume": "repo-forgejo-data", "serial": "v-data"})
    );
}

#[test]
fn provenance_reads_from_field_and_formats_summary() {
    assert_eq!(provenance(&description()), None);

    let mut body = description();
    body["from"] = json!({
        "kind": "proxmox",
        "id": "104",
        "name": "shop",
        "taken": 1_798_146_240u64,
        "sha256": format!("sha256:{}", "ab".repeat(32)),
        "file": "vzdump-qemu-104.vma.zst",
        "differs": ["processor", "nic names"],
        "stays": ["cloud-init"]
    });
    let desc = Described {
        body,
        decision: 42,
        seen: 42,
    };
    let from = desc.provenance().unwrap();
    assert_eq!(from.kind, "proxmox");
    assert_eq!(from.id.as_deref(), Some("104"));
    assert_eq!(from.name.as_deref(), Some("shop"));
    assert_eq!(from.taken, Some(1_798_146_240));
    assert_eq!(from.file.as_deref(), Some("vzdump-qemu-104.vma.zst"));
    assert_eq!(from.differs.len(), 2);
    assert_eq!(from.stays.len(), 1);
    let summary = from.summary();
    assert!(summary.contains("Proxmox VM 104 \"shop\""), "{summary}");
    assert!(summary.contains("vzdump-qemu-104.vma.zst"), "{summary}");
    assert!(summary.contains("sha256:abababababab"), "{summary}");

    let ovf = provenance(&json!({
        "from": {"kind": "ovf", "name": "erp", "file": "erp.ova"}
    }))
    .unwrap();
    assert!(
        ovf.summary().contains("OVF export \"erp\""),
        "{}",
        ovf.summary()
    );
}

#[test]
fn spec_extracts_openbao_containers_and_health_check() {
    let d = Described {
        body: json!({
            "app": {
                "containers": [
                    {
                        "args": ["bao", "server", "-config=/bao/config"],
                        "check": {
                            "every_s": 10,
                            "http": 8200,
                            "path": "/v1/sys/seal-status"
                        },
                        "dir": "/bao/data",
                        "disk": "c0",
                        "env": { "BAO_UI": "true" },
                        "name": "openbao",
                        "user": "100:1000",
                        "volumes": { "data": "/bao/data" }
                    }
                ],
                "format": 1
            },
            "disks": [
                { "boot": true, "image": "system/nl-runner", "read_only": true, "serial": "runner" },
                { "image": "system/app-openbao", "read_only": true, "serial": "c0" },
                { "serial": "v-data", "volume": "openbao-vault-data" }
            ],
            "memory_mib": 1024,
            "nics": [{ "network": "app-net" }],
            "vcpus": 2
        }),
        decision: 37,
        seen: 40,
    };
    let s = spec(&d);
    assert_eq!(s.decision, 37);
    assert_eq!(s.seen, 40);
    assert_eq!(s.vcpus, Some(2));
    assert_eq!(s.memory_mib, Some(1024));
    assert_eq!(s.nics, vec!["app-net"]);
    assert_eq!(s.disks.len(), 3);
    assert_eq!(s.containers.len(), 1);
    let c = &s.containers[0];
    assert_eq!(c.name, "openbao");
    assert_eq!(c.check_kind.as_deref(), Some("http"));
    assert_eq!(c.check_port, Some(8200));
    assert_eq!(c.check_path.as_deref(), Some("/v1/sys/seal-status"));
    assert_eq!(c.check_every_s, Some(10));
    assert_eq!(
        c.volumes,
        vec![("data".to_string(), "/bao/data".to_string())]
    );
    assert!(s.pretty_json.contains("\"openbao\""));
}
