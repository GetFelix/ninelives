#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::json;

use super::*;
use crate::pick::PLUGINS;

pub(super) fn cause(offset: u64) -> Cause {
    Cause {
        stream: "wl.admission.out".to_owned(),
        offset,
        request: offset,
    }
}

pub(super) fn machine(memory_mib: u64) -> Machine {
    Machine {
        vcpus: 16,
        memory_mib,
        pool_bytes: 500 << 30,
        labels: BTreeSet::new(),
        plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
        heard: BTreeMap::new(),
        arm: false,
        stops_ms: 0,
        migrate_addr: None,
    }
}

pub(super) fn decision(offset: u64, name: &str, kind: &str, body: serde_json::Value) -> Input {
    Input::Decision {
        cause: cause(offset),
        by: "ann".to_owned(),
        of: Of::kind(kind),
        name: name.to_owned(),
        action: action(kind, &body).unwrap(),
    }
}

fn wheres(out: &[Output]) -> Vec<(String, Option<Whereabouts>)> {
    let at = out.iter().filter_map(|o| match o {
        Output::Where { vm, at } => Some((vm.clone(), at.clone())),
        _ => None,
    });
    at.collect()
}

fn create(offset: u64, name: &str, memory_mib: u32, size_gib: u32) -> Input {
    decision(
        offset,
        name,
        "ninelives:vm/create@1",
        json!({"vcpus": 2, "memory_mib": memory_mib,
               "disks": [{"size_gib": size_gib, "boot": true}],
               "nics": [{"network": "prod"}]}),
    )
}

/// Two machines and the network `prod` on VLAN 120.
fn cluster() -> Placement {
    let mut p = Placement::new();
    for (host, mem) in [("pve-1", 8192), ("pve-2", 16_384)] {
        // Nothing but its labels, the first time it is heard.
        let out = p.step(Input::Machine {
            host: host.to_owned(),
            facts: Some(machine(mem)),
        });
        assert!(
            matches!(
                &out[..],
                [Output::Labels {
                    labels: Some(_),
                    ..
                }]
            ),
            "{out:?}"
        );
    }
    p.step(Input::Network {
        name: "prod".to_owned(),
        vlan: Some(120),
        copy: None,
        addr: None,
    });
    p
}

/// An uploaded image of `length` bytes, whose id is `n` in hex.
pub(super) fn image(name: &str, n: u8, length: u64) -> Input {
    let image = Image {
        id: format!("{n:064x}"),
        length,
        ready: true,
        disk: true,
    };
    Input::Image {
        name: name.to_owned(),
        image: Some(image),
    }
}

pub(super) fn answers(out: &[Output]) -> Vec<&Answer> {
    out.iter()
        .filter_map(|o| match o {
            Output::Answer(a) => Some(a),
            _ => None,
        })
        .collect()
}

pub(super) fn desired(out: &[Output]) -> Vec<(&str, Option<serde_json::Value>)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Desired { key, value } => Some((
                key.as_str(),
                value.as_ref().map(|v| serde_json::from_slice(v).unwrap()),
            )),
            _ => None,
        })
        .collect()
}

/// storage-local on `host` reports the volume at `length`, handed to
/// `owner`.
fn volume(host: &str, id: &str, length: Option<u64>, owner: &str) -> Input {
    Input::Volume {
        host: host.to_owned(),
        id: id.to_owned(),
        length,
        owner: length.map(|_| owner.to_owned()),
        has: Has::default(),
        why: None,
    }
}

pub(super) fn outcome(p: &mut Placement, input: Input) -> Outcome {
    answers(&p.step(input))[0].outcome.clone()
}

fn vm(offset: u64, name: &str, kind: &str, memory_mib: u32, disks: serde_json::Value) -> Input {
    decision(
        offset,
        name,
        kind,
        json!({"vcpus": 2, "memory_mib": memory_mib, "disks": disks, "nics": [{"network": "prod"}]}),
    )
}

fn power(out: &[Output]) -> Vec<(&str, serde_json::Value)> {
    desired(out)
        .into_iter()
        .filter(|(k, _)| k.starts_with("vm-qemu.vm."))
        .map(|(k, v)| (k, v.unwrap()["power"].clone()))
        .collect()
}

#[test]
fn a_vm_is_created_started_stopped_and_deleted() {
    let mut p = cluster();
    // Placed on the machine with the most memory left; its volumes asked
    // for, named by the decision, and its NIC handed to IPAM.
    let out = p.step(create(0x1a, "web-1", 2048, 20));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Placed {
            host: "pve-2".to_owned()
        }
    );
    assert_eq!(
        desired(&out),
        [
            (
                "storage-local.volume.v1a-d0",
                Some(
                    json!({"format": 1, "host": "pve-2", "owner": "web-1", "length": 20u64 << 30})
                )
            ),
            (
                "storage-local.volume.v1a-vars",
                Some(
                    json!({"format": 1, "host": "pve-2", "owner": "web-1", "length": crate::VARS_BYTES})
                )
            ),
            (
                "storage-local.host.pve-2",
                Some(json!({"format": 1, "volumes": ["v1a-d0", "v1a-vars"]}))
            ),
        ]
    );
    assert!(out.contains(&Output::Nics {
        vm: "web-1".to_owned(),
        nics: Some(vec![NicOut {
            nic: 0,
            mac: [2, 0x4e, 0, 0, 0, 0],
            network: "prod".to_owned(),
            address: None,
        }]),
        copy: None,
    }));
    let at = wheres(&out);
    assert_eq!(at[0].0, "web-1");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&at[0].1.clone().unwrap().write()).unwrap(),
        json!({"format": 1, "host": "pve-2", "owner": "ann", "made": 0x1a})
    );
    assert_eq!((at.len(), where_key("web-1").as_str()), (1, "vm/web-1"));
    let v = p.volume("web-1-disk0").unwrap();
    assert_eq!(
        (v.id, v.host, v.attached, v.made_for),
        ("v1a-d0", Some("pve-2"), Some("web-1"), Some("web-1"))
    );
    // The VM's entry waits for its volumes, handed to it.
    assert!(
        p.step(volume(
            "pve-2",
            "v1a-vars",
            Some(crate::VARS_BYTES),
            "web-1"
        ))
        .is_empty()
    );
    // A volume reported on another machine is not its, nor one handed to
    // another VM.
    assert!(
        p.step(volume("pve-1", "v1a-d0", Some(20 << 30), "web-1"))
            .is_empty()
    );
    assert!(
        p.step(volume("pve-2", "v1a-d0", Some(20 << 30), "db"))
            .is_empty()
    );
    let out = p.step(volume("pve-2", "v1a-d0", Some(20 << 30), "web-1"));
    assert_eq!(
        desired(&out),
        [
            (
                "vm-qemu.vm.web-1",
                Some(json!({"format": 1, "power": "on", "spec": {
                    "vcpus": 2, "memory_mib": 2048, "vars": "v1a-vars",
                    "disks": [{"volume": "v1a-d0", "serial": "web-1-disk0", "read_only": false, "boot": true}],
                    "nics": [{"mac": "02:4e:00:00:00:00", "vlan": 120}]}}))
            ),
            (
                "vm-qemu.host.pve-2",
                Some(json!({"format": 1, "vms": ["web-1"]}))
            ),
        ]
    );
    // Stopped: power off, and nothing else changes.
    let out = p.step(decision(
        0x20,
        "web-1",
        "ninelives:vm/stop@1",
        json!({"how": "clean"}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    assert_eq!(desired(&out).len(), 1);
    assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!("off"))]);
    let out = p.step(decision(0x21, "web-1", "ninelives:vm/start@1", json!({})));
    assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!("on"))]);

    // Deleted: off its machine at once, its volumes only once vm-qemu
    // says nothing of it is left there, and done once they are gone.
    let out = p.step(decision(
        0x30,
        "web-1",
        "ninelives:vm/delete@1",
        json!({"volumes": "delete"}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleting);
    assert_eq!(wheres(&out), [("web-1".to_owned(), None)]);
    assert_eq!(
        desired(&out),
        [
            ("vm-qemu.vm.web-1", None),
            ("vm-qemu.host.pve-2", Some(json!({"format": 1, "vms": []}))),
        ]
    );
    let here = |here| Input::Vm {
        host: "pve-2".to_owned(),
        name: "web-1".to_owned(),
        here,
        why: None,
        guest_off: false,
    };
    assert!(p.step(here(true)).is_empty());
    let out = p.step(here(false));
    assert_eq!(
        desired(&out),
        [
            ("storage-local.volume.v1a-vars", None),
            ("storage-local.volume.v1a-d0", None)
        ]
    );
    // Each volume leaves storage-local's list once it reports it gone.
    assert_eq!(
        desired(&p.step(volume("pve-2", "v1a-vars", None, ""))),
        [(
            "storage-local.host.pve-2",
            Some(json!({"format": 1, "volumes": ["v1a-d0"]}))
        )]
    );
    let out = p.step(volume("pve-2", "v1a-d0", None, ""));
    assert_eq!(
        desired(&out),
        [(
            "storage-local.host.pve-2",
            Some(json!({"format": 1, "volumes": []}))
        )]
    );
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleted);
    assert_eq!(answers(&out)[0].cause, cause(0x30));
    assert_eq!(p.host_of("web-1"), None);
    assert_eq!(p.volume("web-1-disk0"), None);
}

#[test]
fn no_room_is_an_answer_with_each_machines_reason() {
    let mut p = cluster();
    let out = p.step(create(1, "big", 32_768, 20));
    let a = answers(&out)[0];
    assert_eq!(a.outcome, Outcome::Refused(Refusal::NoRoom));
    assert_eq!(a.passed.len(), 2);
    assert!(
        matches!(a.passed[1], (ref h, Reason::Memory { left: 16_384, asked: 32_768 }) if h == "pve-2")
    );
    assert_eq!(desired(&out), []);
    // What is promised counts, not what a machine reports using: the
    // first 8 GiB VM goes where most is left, the second to the machine
    // with fewer VMs when both would be full, the third where room is left.
    for (i, (name, to)) in [("a", "pve-2"), ("b", "pve-1"), ("c", "pve-2")]
        .iter()
        .enumerate()
    {
        let out = p.step(create(10 + i as u64, name, 8192, 1));
        assert!(
            matches!(&answers(&out)[0].outcome, Outcome::Placed { host } if host == to),
            "{name}"
        );
    }
    let out = p.step(create(13, "d", 8192, 1));
    assert_eq!(answers(&out)[0].outcome, Outcome::Refused(Refusal::NoRoom));
}

#[test]
fn requests_that_cannot_be_acted_on_are_refused() {
    let mut p = cluster();
    p.step(create(1, "web-1", 2048, 20));
    assert_eq!(
        outcome(&mut p, create(2, "web-1", 2048, 20)),
        Outcome::Refused(Refusal::Exists)
    );
    assert_eq!(
        outcome(
            &mut p,
            decision(3, "nope", "ninelives:vm/start@1", json!({}))
        ),
        Outcome::Refused(Refusal::NoSuchVm)
    );
    let unknown_network = decision(
        4,
        "db",
        "ninelives:vm/create@1",
        json!({"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 1, "boot": true}], "nics": [{"network": "dev"}]}),
    );
    assert_eq!(
        outcome(&mut p, unknown_network),
        Outcome::Refused(Refusal::NoNetwork("dev".to_owned()))
    );
    let bad = Input::Decision {
        by: "ann".to_owned(),
        of: Of::Vm,
        cause: cause(5),
        name: "db".to_owned(),
        action: action("ninelives:vm/create@1", &json!({"vcpus": 0})).unwrap(),
    };
    assert!(matches!(
        outcome(&mut p, bad),
        Outcome::Refused(Refusal::Body(_))
    ));
    // Another type is not this controller's.
    assert!(action("ninelives:node/reboot@1", &json!({})).is_none());
    // A disk that names no volume, or a new one under a name taken.
    let reconf = |offset, disks| vm(offset, "web-1", "ninelives:vm/reconfigure@1", 2048, disks);
    assert_eq!(
        outcome(
            &mut p,
            reconf(
                6,
                json!([{"volume": "web-1-disk0", "boot": true}, {"volume": "pg"}])
            )
        ),
        Outcome::Refused(Refusal::NoVolume("pg".to_owned()))
    );
    assert_eq!(
        outcome(
            &mut p,
            reconf(
                6,
                json!([{"size_gib": 1, "name": "web-1-disk0", "boot": true}])
            )
        ),
        Outcome::Refused(Refusal::VolumeExists("web-1-disk0".to_owned()))
    );
    p.step(decision(
        7,
        "web-1",
        "ninelives:vm/delete@1",
        json!({"volumes": "delete"}),
    ));
    assert_eq!(
        outcome(
            &mut p,
            decision(8, "web-1", "ninelives:vm/start@1", json!({}))
        ),
        Outcome::Refused(Refusal::Deleting)
    );
    assert_eq!(
        outcome(&mut p, create(9, "web-1", 2048, 20)),
        Outcome::Refused(Refusal::Exists)
    );
    // A volume request's key is a volume name.
    assert_eq!(
        outcome(
            &mut p,
            decision(
                10,
                "PG",
                "ninelives:volume/create@1",
                json!({"size_gib": 1})
            )
        ),
        Outcome::Refused(Refusal::Name)
    );
}

#[test]
fn a_reconfigure_waits_for_its_new_disks_and_stays_on_its_machine() {
    let mut p = cluster();
    p.step(create(1, "web-1", 2048, 20));
    p.step(volume("pve-2", "v1-vars", Some(crate::VARS_BYTES), "web-1"));
    p.step(volume("pve-2", "v1-d0", Some(20 << 30), "web-1"));
    let out = p.step(decision(
        2,
        "web-1",
        "ninelives:vm/reconfigure@1",
        json!({"vcpus": 4, "memory_mib": 4096,
               "disks": [{"volume": "web-1-disk0", "boot": true}, {"size_gib": 5}],
               "nics": [{"network": "prod"}, {"network": "prod"}]}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    assert_eq!(
        desired(&out),
        [
            (
                "storage-local.volume.v2-d1",
                Some(json!({"format": 1, "host": "pve-2", "owner": "web-1", "length": 5u64 << 30}))
            ),
            (
                "storage-local.host.pve-2",
                Some(json!({"format": 1, "volumes": ["v1-d0", "v1-vars", "v2-d1"]}))
            ),
        ]
    );
    assert_eq!(p.volume("web-1-disk1").unwrap().made_for, Some("web-1"));
    // The second NIC gets the next MAC; the first keeps its own.
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Nics { nics: Some(n), .. }
        if n.len() == 2 && n[0].mac == [2, 0x4e, 0, 0, 0, 0] && n[1].mac == [2, 0x4e, 0, 0, 0, 1]))
    );
    // A grow of a disk it has is the volume's own request.
    let out = p.step(decision(
        3,
        "web-1-disk0",
        "ninelives:volume/grow@1",
        json!({"size_gib": 40}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    assert_eq!(desired(&out)[0].1.as_ref().unwrap()["length"], 40u64 << 30);
    // Not before both are there at their sizes, but for its power: a stop
    // does not wait for a disk, and a start after it neither.
    assert!(
        p.step(volume("pve-2", "v1-d0", Some(40 << 30), "web-1"))
            .is_empty()
    );
    for (offset, kind, body, on) in [
        (4, "ninelives:vm/stop@1", json!({"how": "clean"}), "off"),
        (5, "ninelives:vm/start@1", json!({}), "on"),
    ] {
        let out = p.step(decision(offset, "web-1", kind, body));
        assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!(on))]);
        let entry = desired(&out)[0].1.clone().unwrap();
        assert_eq!(entry["spec"]["memory_mib"], 2048);
        assert_eq!(entry["spec"]["disks"].as_array().unwrap().len(), 1);
    }
    let out = p.step(volume("pve-2", "v2-d1", Some(5 << 30), "web-1"));
    let d = desired(&out);
    assert_eq!(d[0].0, "vm-qemu.vm.web-1");
    let spec = &d[0].1.as_ref().unwrap()["spec"];
    assert_eq!(spec["memory_mib"], 4096);
    assert_eq!(spec["disks"][1]["serial"], "web-1-disk1");
    // More than its machine has left: refused, never moved.
    let out = p.step(vm(
        6,
        "web-1",
        "ninelives:vm/reconfigure@1",
        32_768,
        json!([{"volume": "web-1-disk0", "boot": true}, {"volume": "web-1-disk1"}]),
    ));
    assert!(matches!(
        answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NoRoomHere(Reason::Memory { .. }))
    ));
    assert_eq!(p.host_of("web-1"), Some("pve-2"));
}

#[test]
fn a_volume_made_alone_goes_from_one_vm_to_another() {
    let mut p = cluster();
    // Made by itself: on no machine, no file, nothing written.
    let out = p.step(decision(
        1,
        "pgdata",
        "ninelives:volume/create@1",
        json!({"size_gib": 100}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Made { host: None });
    assert_eq!(desired(&out), []);
    // The first VM that uses it decides its machine; it is handed to it.
    let disks = json!([{"size_gib": 10, "boot": true}, {"volume": "pgdata"}]);
    let out = p.step(vm(2, "db", "ninelives:vm/create@1", 2048, disks.clone()));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Placed {
            host: "pve-2".to_owned()
        }
    );
    let d = desired(&out);
    let pg = d
        .iter()
        .find(|(k, _)| *k == "storage-local.volume.v1")
        .unwrap();
    assert_eq!(pg.1.as_ref().unwrap()["owner"], "db");
    let pg = p.volume("pgdata").unwrap();
    assert_eq!(
        (pg.host, pg.attached, pg.made_for),
        (Some("pve-2"), Some("db"), None)
    );
    for (id, len) in [("v2-vars", crate::VARS_BYTES), ("v2-d0", 10 << 30)] {
        p.step(volume("pve-2", id, Some(len), "db"));
    }
    let out = p.step(volume("pve-2", "v1", Some(100 << 30), "db"));
    let spec = desired(&out)[0].1.clone().unwrap()["spec"].clone();
    assert_eq!(
        spec["disks"][1],
        json!({"volume": "v1", "serial": "pgdata", "read_only": false, "boot": false})
    );
    // One VM at a time, and not deleted while attached.
    let attached = Outcome::Refused(Refusal::Attached {
        volume: "pgdata".to_owned(),
        vm: "db".to_owned(),
    });
    assert_eq!(
        outcome(&mut p, vm(3, "db2", "ninelives:vm/create@1", 1024, disks)),
        attached
    );
    assert_eq!(
        outcome(
            &mut p,
            decision(4, "pgdata", "ninelives:volume/delete@1", json!({}))
        ),
        attached
    );
    // Detached: the VM's entry without it, the volume kept with its owner.
    let out = p.step(vm(
        5,
        "db",
        "ninelives:vm/reconfigure@1",
        2048,
        json!([{"volume": "db-disk0", "boot": true}]),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    let d = desired(&out);
    assert_eq!(d.len(), 1);
    assert_eq!(
        d[0].1.as_ref().unwrap()["spec"]["disks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(p.volume("pgdata").unwrap().attached, None);
    // A second VM takes it on its machine. Its entry waits until
    // storage-local has handed it over, which it does once db's QEMU lets go.
    let out = p.step(vm(
        6,
        "db2",
        "ninelives:vm/create@1",
        1024,
        json!([{"size_gib": 10, "boot": true}, {"volume": "pgdata", "read_only": true}]),
    ));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Placed {
            host: "pve-2".to_owned()
        }
    );
    assert!(
        desired(&out)
            .iter()
            .any(|(k, v)| *k == "storage-local.volume.v1" && v.as_ref().unwrap()["owner"] == "db2")
    );
    for (id, len) in [("v6-vars", crate::VARS_BYTES), ("v6-d0", 10 << 30)] {
        p.step(volume("pve-2", id, Some(len), "db2"));
    }
    assert!(
        p.step(volume("pve-2", "v1", Some(100 << 30), "db"))
            .is_empty()
    );
    let out = p.step(volume("pve-2", "v1", Some(100 << 30), "db2"));
    assert_eq!(desired(&out)[0].0, "vm-qemu.vm.db2");
    // Deleting db deletes what was made for it, never pgdata.
    p.step(decision(
        7,
        "db",
        "ninelives:vm/delete@1",
        json!({"volumes": "delete"}),
    ));
    let out = p.step(Input::Vm {
        host: "pve-2".to_owned(),
        name: "db".to_owned(),
        here: false,
        why: None,
        guest_off: false,
    });
    assert_eq!(
        desired(&out),
        [
            ("storage-local.volume.v2-vars", None),
            ("storage-local.volume.v2-d0", None)
        ]
    );
    assert!(p.volume("pgdata").is_some());
    // Detached from db2 and deleted: written as deleted, answered once gone.
    p.step(vm(
        8,
        "db2",
        "ninelives:vm/reconfigure@1",
        1024,
        json!([{"volume": "db2-disk0", "boot": true}]),
    ));
    let out = p.step(decision(
        9,
        "pgdata",
        "ninelives:volume/delete@1",
        json!({}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleting);
    assert_eq!(desired(&out), [("storage-local.volume.v1", None)]);
    let out = p.step(volume("pve-2", "v1", None, ""));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleted);
    assert_eq!(answers(&out)[0].name, "pgdata");
    assert_eq!(p.volume("pgdata"), None);
}

#[test]
fn where_a_volume_is_decides_where_its_vm_goes() {
    let mut p = cluster();
    let made = |p: &mut Placement, offset, name: &str, body| {
        outcome(p, decision(offset, name, "ninelives:volume/create@1", body))
    };
    // A person may decide early: placed, its room promised, no file yet.
    assert_eq!(
        made(
            &mut p,
            1,
            "a",
            json!({"size_gib": 10, "on": {"machine": "pve-1"}})
        ),
        Outcome::Made {
            host: Some("pve-1".to_owned())
        }
    );
    assert_eq!(
        made(
            &mut p,
            2,
            "b",
            json!({"size_gib": 10, "on": {"machine": "pve-2"}})
        ),
        Outcome::Made {
            host: Some("pve-2".to_owned())
        }
    );
    assert_eq!(
        made(&mut p, 3, "a", json!({"size_gib": 1})),
        Outcome::Refused(Refusal::VolumeExists("a".to_owned()))
    );
    // On machines that volume-copies chooses.
    assert_eq!(
        made(&mut p, 3, "two", json!({"size_gib": 1, "copies": 2})),
        Outcome::Made { host: None }
    );
    assert_eq!(
        made(&mut p, 3, "c", json!({"size_gib": 1, "from": "a/before"})),
        Outcome::Refused(Refusal::NoSnapshot("a/before".to_owned()))
    );
    assert_eq!(
        made(
            &mut p,
            3,
            "c",
            json!({"size_gib": 1000, "on": {"machine": "pve-1"}})
        ),
        Outcome::Refused(Refusal::NoRoom)
    );
    // Two volumes on two machines can't be one VM's.
    let two = json!([{"size_gib": 1, "boot": true}, {"volume": "a"}, {"volume": "b"}]);
    assert_eq!(
        outcome(&mut p, vm(4, "x", "ninelives:vm/create@1", 1024, two)),
        Outcome::Refused(Refusal::Apart("pve-1".to_owned(), "pve-2".to_owned()))
    );
    // Its machine's reason, never another machine.
    let on_a = json!([{"size_gib": 1, "boot": true}, {"volume": "a"}]);
    assert!(matches!(
        outcome(&mut p, vm(5, "x", "ninelives:vm/create@1", 16_384, on_a.clone())),
        Outcome::Refused(Refusal::NoRoomOn(h, Reason::Memory { .. })) if h == "pve-1"
    ));
    assert_eq!(
        outcome(
            &mut p,
            vm(6, "x", "ninelives:vm/create@1", 1024, on_a.clone())
        ),
        Outcome::Placed {
            host: "pve-1".to_owned()
        }
    );
    // A grow takes room on its machine, and only grows.
    let grow = |offset, gib| {
        decision(
            offset,
            "b",
            "ninelives:volume/grow@1",
            json!({"size_gib": gib}),
        )
    };
    assert_eq!(
        outcome(&mut p, grow(7, 10)),
        Outcome::Refused(Refusal::NotLarger)
    );
    assert!(matches!(
        outcome(&mut p, grow(8, 1000)),
        Outcome::Refused(Refusal::NoRoomOn(_, Reason::Pool { .. }))
    ));
    assert_eq!(outcome(&mut p, grow(9, 20)), Outcome::Changed);
    assert_eq!(p.volume("b").unwrap().bytes, 20 << 30);
    // A volume with no file goes at once.
    assert_eq!(
        outcome(
            &mut p,
            decision(10, "b", "ninelives:volume/delete@1", json!({}))
        ),
        Outcome::Deleted
    );
    // Its machine gone: a VM that names its volume is refused so.
    assert_eq!(
        outcome(
            &mut p,
            vm(
                11,
                "x",
                "ninelives:vm/reconfigure@1",
                1024,
                json!([{"volume": "x-disk0", "boot": true}]),
            )
        ),
        Outcome::Changed
    );
    p.step(Input::Machine {
        host: "pve-1".to_owned(),
        facts: None,
    });
    let again = json!([{"size_gib": 1, "boot": true}, {"volume": "a"}]);
    assert_eq!(
        outcome(&mut p, vm(12, "y", "ninelives:vm/create@1", 1024, again)),
        Outcome::Refused(Refusal::MachineDown("pve-1".to_owned()))
    );
}

#[test]
fn a_machine_that_leaves_keeps_its_vms_and_kept_volumes_keep_their_room() {
    let mut p = cluster();
    p.step(create(1, "web-1", 2048, 20));
    let out = p.step(Input::Machine {
        host: "pve-2".to_owned(),
        facts: None,
    });
    assert!(out.is_empty(), "nothing moves");
    assert_eq!(p.host_of("web-1"), Some("pve-2"));
    // A new VM goes elsewhere.
    let out = p.step(create(2, "db", 1024, 1));
    assert!(matches!(&answers(&out)[0].outcome, Outcome::Placed { host } if host == "pve-1"));

    // Kept volumes: the VM is done once its variable store is gone, and
    // its volumes still take their room.
    let mut p = cluster();
    let mut small = machine(8192);
    small.pool_bytes = 30 << 30;
    p.step(Input::Machine {
        host: "pve-2".to_owned(),
        facts: Some(small),
    });
    p.step(Input::Machine {
        host: "pve-1".to_owned(),
        facts: None,
    });
    p.step(create(1, "web-1", 2048, 20));
    let out = p.step(decision(
        2,
        "web-1",
        "ninelives:vm/delete@1",
        json!({"volumes": "keep"}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleting);
    assert_eq!(
        desired(&out)
            .into_iter()
            .filter(|(k, _)| k.starts_with("storage-local.volume"))
            .collect::<Vec<_>>(),
        [("storage-local.volume.v1-vars", None)],
        "never written, never here: its variable store goes at once"
    );
    let out = p.step(volume("pve-2", "v1-vars", None, ""));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleted);
    let kept = p.volume("web-1-disk0").unwrap();
    assert_eq!((kept.attached, kept.made_for), (None, None));
    let out = p.step(create(3, "web-2", 2048, 20));
    assert!(matches!(answers(&out)[0].passed[0].1, Reason::Pool { .. }));
}

#[test]
fn the_same_inputs_write_the_same_desired_state() {
    let inputs = || {
        vec![
            create(1, "a", 1024, 1),
            create(2, "b", 4096, 2),
            volume("pve-2", "v1-vars", Some(crate::VARS_BYTES), "a"),
            volume("pve-2", "v1-d0", Some(1 << 30), "a"),
            decision(3, "a", "ninelives:vm/stop@1", json!({"how": "forced"})),
            create(4, "c", 2048, 3),
            decision(5, "pg", "ninelives:volume/create@1", json!({"size_gib": 3})),
        ]
    };
    let run = || {
        let mut p = cluster();
        inputs()
            .into_iter()
            .flat_map(|i| p.step(i))
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
}

/// A guest mounts by the serial, so it stays with the volume when a disk
/// before it goes.
#[test]
fn a_disks_serial_is_its_volumes_and_not_its_places() {
    let mut p = cluster();
    let name = "production-database-1";
    let long = "the-orders-of-last-year";
    p.step(vm(
        1,
        name,
        "ninelives:vm/create@1",
        2048,
        json!([{"size_gib": 1, "boot": true}, {"size_gib": 1}, {"size_gib": 1},
               {"size_gib": 1, "name": long}]),
    ));
    let ids = ["v1-vars", "v1-d0", "v1-d1", "v1-d2", "v1-d3"];
    let serials = |out: &[Output]| -> Vec<serde_json::Value> {
        let entry = desired(out)
            .into_iter()
            .find(|(k, _)| k.starts_with("vm-qemu.vm."))
            .and_then(|(_, v)| v)
            .unwrap();
        let disks = entry["spec"]["disks"].as_array().unwrap().clone();
        disks.iter().map(|d| d["serial"].clone()).collect()
    };
    let host = p.host_of(name).unwrap().to_owned();
    let mut out = Vec::new();
    for id in ids {
        out = p.step(volume(&host, id, Some(1 << 30), name));
    }
    assert_eq!(serials(&out), ["disk0", "disk1", "disk2", "v1-d3"]);
    let disk = |n: u8| format!("{name}-disk{n}");
    let out = p.step(vm(
        2,
        name,
        "ninelives:vm/reconfigure@1",
        2048,
        json!([{"volume": disk(0), "boot": true}, {"volume": disk(2)}, {"volume": long}]),
    ));
    assert_eq!(serials(&out), ["disk0", "disk2", "v1-d3"]);
}

/// What is kept beside the VMs and volumes is what they say, and looking at
/// all of them finds nothing that the steps left out.
pub(super) fn whole(p: &Placement) {
    let mut promised: BTreeMap<String, Promised> = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut lists: BTreeMap<String, Lists> = BTreeMap::new();
    for (name, vm) in &p.vms {
        let e = promised.entry(vm.host.clone()).or_default();
        e.need = e.need.plus(vm.need());
        e.vms += 1;
        files.insert(vm.vars.clone(), Whose::Vars(name.clone()));
        let l = lists.entry(vm.host.clone()).or_default();
        if !vm.vars_file.gone && vm.phase != Phase::Cloning {
            l.volumes.insert(vm.vars.clone());
        }
        if vm.phase == Phase::Live && vm.written.is_some() {
            l.vms.insert(name.clone());
        }
        if let Some(m) = &vm.rare.migration
            && vm.phase == Phase::Live
        {
            lists
                .entry(m.from.clone())
                .or_default()
                .migrations
                .insert(format!("{name}.{}", m.from));
            lists
                .entry(m.to.clone())
                .or_default()
                .migrations
                .insert(format!("{name}.{}", m.to));
        }
    }
    for (name, v) in &p.vols {
        files.insert(v.id.clone(), Whose::Volume(name.clone()));
        let Some(host) = &v.host else {
            continue;
        };
        let e = promised.entry(host.clone()).or_default();
        e.need = e.need.plus(v.need());
        if v.filed() && !v.file.gone {
            let l = lists.entry(host.clone()).or_default();
            l.volumes.insert(v.id.clone());
        }
    }
    copies::tests::whole(p, &mut lists);
    snapshots::tests::whole(p, &mut lists);
    assert_eq!(p.promised, promised);
    let mut used: BTreeMap<String, Used> = BTreeMap::new();
    let vms = p.vms.values().map(|vm| (&vm.owner, vm.used()));
    let vols = p.vols.values().map(|v| (&v.by, v.used()));
    for (person, one) in vms.chain(vols).filter(|(_, one)| !one.is_none()) {
        let all = used.entry(person.clone()).or_default();
        *all = all.plus(&one);
    }
    assert_eq!(p.used, used);
    let unplaced = p
        .vols
        .values()
        .filter(|v| v.host.is_none() && v.rare.two.is_none());
    let unplaced = unplaced.count();
    assert_eq!(p.unplaced as usize, unplaced);
    assert_eq!(p.files, files);
    let some = |l: &BTreeMap<String, Lists>| -> Vec<(String, Lists)> {
        let l = l.iter().filter(|(_, l)| **l != Lists::default());
        l.map(|(h, l)| (h.clone(), l.clone())).collect()
    };
    assert_eq!(some(&p.lists), some(&lists));
    let mut again = p.clone();
    let mut step = Step::default();
    p.vms.keys().for_each(|name| p.touch_vm(&mut step, name));
    p.vols.keys().for_each(|name| p.touch_vol(&mut step, name));
    again.settle(&mut step);
    assert_eq!(step.out, []);
}

/// Requests of two people, and drivers that do what they are told when they
/// come to it. No step leaves out what a look at everything would find.
#[test]
fn no_step_leaves_anything_out() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut roll = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let mut p = cluster();
    // What each machine was told last and hasn't done: a VM's or volume's key.
    let mut told: Vec<(String, Option<serde_json::Value>)> = Vec::new();
    let mut hosts: BTreeMap<String, String> = BTreeMap::new();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for offset in 0..24_000 {
        let mut some = || match roll(6) {
            0 => format!("try{}-a", roll(2)),
            n => format!("vm{n}"),
        };
        let (name, one, two) = (some(), some(), some());
        let volume = format!("d{}", roll(5));
        let vm = |boot: &str| {
            let mut disks = match boot {
                "" => json!([{"size_gib": 1, "boot": true}]),
                b => json!([{"volume": b, "boot": true}]),
            };
            let all = disks.as_array_mut().unwrap();
            all.push(json!({"volume": volume}));
            json!({"vcpus": 1, "memory_mib": 512, "disks": disks, "nics": [{"network": "prod"}]})
        };
        let plain =
            json!({"vcpus": 1, "memory_mib": 256, "disks": [{"size_gib": 2, "boot": true}]});
        if roll(40) == 0 {
            // One that some of what is there may be over already.
            let quota = json!({"vms": roll(4), "volumes_gib": roll(12)});
            let gone = roll(8) != 0;
            let kind = if gone {
                nl_quota::DELETE
            } else {
                nl_quota::SET
            };
            assert_eq!(
                p.quota(cause(offset), kind, "everyone", &quota)
                    .unwrap()
                    .len(),
                2
            );
        }
        let had = p.used.clone();
        let out = match roll(32) {
            0 | 1 => p.step(decision(offset, &name, "ninelives:vm/create@1", vm(""))),
            2 => p.step(decision(offset, &name, "ninelives:vm/create@1", plain)),
            3 => {
                let body = vm(&format!("{name}-disk0"));
                p.step(decision(offset, &name, "ninelives:vm/reconfigure@1", body))
            }
            4 => {
                let volumes = if roll(2) == 0 { "keep" } else { "delete" };
                let body = json!({"volumes": volumes});
                p.step(decision(offset, &name, "ninelives:vm/delete@1", body))
            }
            5 => p.step(decision(offset, &name, "ninelives:vm/start@1", json!({}))),
            6 => {
                let body = json!({"how": "clean"});
                p.step(decision(offset, &name, "ninelives:vm/stop@1", body))
            }
            7 | 8 => {
                let on = ["pve-1", "pve-2"][usize::try_from(roll(2)).unwrap()];
                let body = match roll(2) {
                    0 => json!({"size_gib": 1}),
                    _ => json!({"size_gib": 1, "on": {"machine": on}}),
                };
                let mut input = decision(offset, &volume, "ninelives:volume/create@1", body);
                if let Input::Decision { by, .. } = &mut input
                    && roll(4) == 0
                {
                    *by = "ben".to_owned();
                }
                p.step(input)
            }
            9 => {
                let body = json!({"size_gib": 2 + roll(3)});
                p.step(decision(offset, &volume, "ninelives:volume/grow@1", body))
            }
            10 => {
                let of = [volume, format!("{name}-disk0")];
                let of = &of[usize::try_from(roll(2)).unwrap()];
                p.step(decision(offset, of, "ninelives:volume/delete@1", json!({})))
            }
            11 => {
                let copy = format!("try{}", roll(2));
                let mut vms = json!({ format!("{copy}-a"): {"of": one} });
                if one != two {
                    vms[format!("{copy}-b")] = json!({"of": two});
                }
                let body = json!({"ends": 1, "vms": vms});
                p.step(decision(offset, &copy, "ninelives:vm/copy@1", body))
            }
            12 if roll(8) == 0 => {
                let copy = format!("try{}", roll(2));
                p.step(decision(offset, &copy, "ninelives:vm/keep@1", json!({})))
            }
            13 if roll(4) == 0 => {
                let name = format!("try{}-{}", roll(2), ["a", "b"][offset as usize % 2]);
                let body = json!({"volumes": "keep"});
                p.step(decision(offset, &name, "ninelives:vm/delete@1", body))
            }
            14..=18 => {
                let of = [volume, format!("{name}-disk0")];
                let of = &of[usize::try_from(roll(2)).unwrap()];
                let snap = format!("s{}", roll(3));
                let named = json!({"name": snap});
                let (kind, key, body) = match roll(8) {
                    0..=2 => ("snapshot", of.clone(), named),
                    3 | 4 => ("rollback", of.clone(), named),
                    5 => ("delete-snapshot", of.clone(), named),
                    _ => {
                        let from = format!("{of}/{snap}");
                        let body = json!({"size_gib": 1 + roll(3), "from": from});
                        ("create", format!("d{}", roll(5)), body)
                    }
                };
                let kind = format!("ninelives:volume/{kind}@1");
                p.step(decision(offset, &key, &kind, body))
            }
            // A driver does one thing it was told, not always the oldest.
            _ if told.is_empty() => continue,
            _ => {
                let at = usize::try_from(roll(told.len().min(4) as u64)).unwrap();
                let (key, value) = told.remove(at);
                let host = hosts[&key].clone();
                let status = match (&value, key.starts_with(VM)) {
                    (Some(v), _) if key.starts_with(COPY) => match (v["do"].as_str(), roll(5)) {
                        (_, 0) => json!({"state": "gave-up", "why": "no room"}),
                        (Some("ready"), _) => json!({"state": "ready"}),
                        (Some("clone"), _) => json!({"state": "cloned"}),
                        _ => json!({"state": "done", "still_ms": 7}),
                    },
                    (None, _) if key.starts_with(COPY) => continue,
                    (v, true) => json!({"here": v.is_some()}),
                    (Some(v), false) if v.get("try").is_some() && roll(30) == 0 => {
                        json!({"state": "ended"})
                    }
                    (Some(v), false) => {
                        json!({"state": "present", "length": v["length"], "owner": v["owner"],
                               "attached": (roll(8) == 0).then_some(1),
                               "snapshots": v.get("snapshots").unwrap_or(&json!([])),
                               "rolled": v.get("roll_back").map_or(&json!(0), |b| &b["number"])})
                    }
                    (None, false) => json!({"state": "deleted"}),
                };
                p.observed(&crate::read::Event {
                    resource: key,
                    epoch: 1,
                    host,
                    status,
                })
            }
        };
        whole(&p);
        for (person, has) in &p.used {
            let had = had.get(person).copied().unwrap_or_default();
            assert_eq!(p.quotas.of(person).allows(&had, &had, has), Ok(()));
        }
        for o in out {
            match o {
                Output::Desired { key, value } if !key.contains(".host.") => {
                    let value = value.map(|v| serde_json::from_slice(&v).unwrap());
                    let part = key.strip_prefix(COPY).and_then(|k| k.split_once('.'));
                    let host = match (&value, key.strip_prefix(VM)) {
                        _ if part.is_some() => part.map(|(_, host)| host.to_owned()),
                        // Of a copy that was given up: it never had an entry.
                        (None, None) => match p.files.get(&key[VOLUME.len()..]) {
                            Some(Whose::Volume(name)) => p.vols[name].host.clone(),
                            Some(Whose::Vars(vm)) => p.host_of(vm).map(str::to_owned),
                            None => None,
                        },
                        (Some(serde_json::Value::Object(v)), None) => {
                            Some(v["host"].as_str().unwrap().to_owned())
                        }
                        (Some(_), Some(vm)) => p.host_of(vm).map(str::to_owned),
                        _ => None,
                    };
                    if let Some(host) = host {
                        hosts.insert(key.clone(), host);
                    }
                    told.retain(|(k, _)| *k != key);
                    told.push((key, value));
                }
                Output::Answer(a) => {
                    let what = match a.outcome {
                        Outcome::Refused(r) => r.word().to_owned(),
                        Outcome::Placed { .. } => "placed".to_owned(),
                        Outcome::Copying { .. } => "copying".to_owned(),
                        Outcome::Copied { .. } => "copied".to_owned(),
                        other => format!("{other:?}"),
                    };
                    *counts.entry(what).or_default() += 1;
                }
                _ => {}
            }
        }
    }
    for what in [
        "placed",
        "Changed",
        "Deleting",
        "Deleted",
        "attached",
        "not_theirs",
        "apart",
        "copying",
        "copied",
        "given_up",
        "over_quota",
        "Taking",
        "Taken",
        "Restoring",
        "Restored",
        "running",
        "not_ready",
        "no_snapshot",
        "snapshot_exists",
    ] {
        assert!(
            counts.get(what).is_some_and(|n| *n >= 10),
            "{what}: {counts:?}"
        );
    }
}

/// 0032: a VM and its volumes are one person's.
#[test]
fn another_persons_volume_is_refused() {
    let mut p = cluster();
    let made = json!({"size_gib": 1});
    let mut theirs = decision(1, "salaries", "ninelives:volume/create@1", made);
    if let Input::Decision { by, .. } = &mut theirs {
        *by = "ben".to_owned();
    }
    p.step(theirs);
    let with = json!([{"size_gib": 1, "boot": true}, {"volume": "salaries"}]);
    let refused = Outcome::Refused(Refusal::NotTheirs("salaries".to_owned()));
    let ask = vm(2, "web", "ninelives:vm/create@1", 512, with);
    assert_eq!(outcome(&mut p, ask), refused);
    p.step(create(3, "web", 512, 1));
    let with = json!([{"volume": "web-disk0", "boot": true}, {"volume": "salaries"}]);
    let mut ask = vm(4, "web", "ninelives:vm/reconfigure@1", 512, with);
    assert_eq!(outcome(&mut p, ask.clone()), refused);
    // The VM's owner counts and not who changes it: ben can't hand ann's VM a
    // disk of ben's.
    if let Input::Decision { by, .. } = &mut ask {
        *by = "ben".to_owned();
    }
    assert_eq!(outcome(&mut p, ask), refused);
}

#[test]
fn a_volume_says_whose_it_is_and_where() {
    let volumes = |out: Vec<Output>| -> Vec<(String, Option<serde_json::Value>)> {
        let all = out.into_iter().filter_map(|o| match o {
            Output::Volume { name, volume } => {
                let value = volume.map(|v| serde_json::from_slice(&v.write()).unwrap());
                Some((name, value))
            }
            _ => None,
        });
        all.collect()
    };
    let mut p = cluster();
    let ask = json!({"size_gib": 1});
    let out = volumes(p.step(decision(7, "pg", "ninelives:volume/create@1", ask)));
    let mut pg = json!({"format": 1, "id": "v7", "length": 1u64 << 30, "owner": "ann", "made": 7});
    assert_eq!(out, [("pg".to_owned(), Some(pg.clone()))]);
    p.step(image("lib/debian", 1, 1 << 30));
    let with = json!([{"size_gib": 1, "boot": true, "image": "lib/debian"}, {"volume": "pg"}]);
    let out = volumes(p.step(vm(8, "db", "ninelives:vm/create@1", 512, with)));
    pg["host"] = json!("pve-2");
    pg["vm"] = json!("db");
    let disk = json!({"format": 1, "id": "v8-d0", "length": 1u64 << 30, "owner": "ann",
        "made": 8, "host": "pve-2", "vm": "db", "image": "lib/debian"});
    let want = [
        ("db-disk0".to_owned(), Some(disk)),
        ("pg".to_owned(), Some(pg.clone())),
    ];
    assert_eq!(out, want);
    // A start says nothing new of a volume, and a report of it neither.
    let out = p.step(decision(9, "db", "ninelives:vm/start@1", json!({})));
    assert_eq!(volumes(out), []);
    assert_eq!(
        volumes(p.step(volume("pve-2", "v7", Some(1 << 30), "db"))),
        []
    );
    let without = json!([{"volume": "db-disk0", "boot": true}]);
    let out = volumes(p.step(vm(10, "db", "ninelives:vm/reconfigure@1", 512, without)));
    pg.as_object_mut().unwrap().remove("vm");
    assert_eq!(out, [("pg".to_owned(), Some(pg.clone()))]);
    let out = volumes(p.step(decision(11, "pg", "ninelives:volume/delete@1", json!({}))));
    pg["deleting"] = json!(true);
    assert_eq!(out, [("pg".to_owned(), Some(pg))]);
    let out = volumes(p.step(volume("pve-2", "v7", None, "")));
    assert_eq!(out, [("pg".to_owned(), None)]);
}

/// A volume on no machine is held back by no machine's room.
#[test]
fn there_are_only_so_many_volumes_on_no_machine() {
    let mut p = cluster();
    let make = |n: u32| {
        let name = format!("v{n}");
        let body = json!({"size_gib": 1});
        decision(n.into(), &name, "ninelives:volume/create@1", body)
    };
    for n in 0..MAX_UNPLACED {
        assert_eq!(outcome(&mut p, make(n)), Outcome::Made { host: None });
    }
    let more = || make(MAX_UNPLACED);
    assert_eq!(outcome(&mut p, more()), Outcome::Refused(Refusal::Unplaced));
    // One that a VM uses is on its machine, and makes room.
    let disks = json!([{"volume": "v0", "boot": true}]);
    let use_it = vm(9_000, "web", "ninelives:vm/create@1", 1024, disks);
    assert!(matches!(outcome(&mut p, use_it), Outcome::Placed { .. }));
    assert_eq!(outcome(&mut p, more()), Outcome::Made { host: None });
    whole(&p);
}

/// Two VMs whose names differ only at the end, where a disk's default name has
/// no room for it.
#[test]
fn long_names_that_begin_alike_get_volumes_of_their_own() {
    let mut p = cluster();
    let begins = "a".repeat(63);
    for (at, end) in [(1, 'x'), (2, 'y')] {
        let name = format!("{begins}{end}");
        let disks = json!([{"size_gib": 1, "boot": true}, {"size_gib": 1}]);
        let out = p.step(vm(at, &name, "ninelives:vm/create@1", 1024, disks));
        assert!(matches!(answers(&out)[0].outcome, Outcome::Placed { .. }));
    }
    let names: Vec<&str> = p.vols.keys().map(String::as_str).collect();
    let short = &begins[..58];
    let expected = [0, 1, 2, 3].map(|n| format!("{short}-disk{n}"));
    assert_eq!(names, expected);
    whole(&p);
}

/// The cards of `web-1` as the machine is told them: `(mac's last byte, vlan)`.
fn told(out: &[Output]) -> Vec<(u8, Option<u16>)> {
    let entry = desired(out)
        .into_iter()
        .find(|(k, _)| *k == "vm-qemu.vm.web-1")
        .and_then(|(_, v)| v)
        .expect("the VM's entry");
    let nics = entry["spec"]["nics"].as_array().unwrap();
    nics.iter()
        .map(|n| {
            let mac = n["mac"].as_str().unwrap();
            let vlan = n["vlan"].as_u64().map(|v| u16::try_from(v).unwrap());
            (u8::from_str_radix(&mac[15..], 16).unwrap(), vlan)
        })
        .collect()
}

fn network(name: &str, vlan: Option<u16>) -> Input {
    Input::Network {
        name: name.to_owned(),
        vlan,
        copy: None,
        addr: None,
    }
}

fn cards(offset: u64, networks: &[&str]) -> Input {
    let nics: Vec<_> = networks.iter().map(|n| json!({"network": n})).collect();
    decision(
        offset,
        "web-1",
        "ninelives:vm/reconfigure@1",
        json!({"vcpus": 2, "memory_mib": 2048,
               "disks": [{"volume": "web-1-disk0", "boot": true}], "nics": nics}),
    )
}

fn a_running_vm() -> Placement {
    let mut p = cluster();
    p.step(create(1, "web-1", 2048, 20));
    p.step(volume("pve-2", "v1-vars", Some(crate::VARS_BYTES), "web-1"));
    p.step(volume("pve-2", "v1-d0", Some(20 << 30), "web-1"));
    p
}

/// A card is on the network it names, not on the number that the network had:
/// the next network may get that one.
#[test]
fn a_card_has_the_number_that_its_network_has_now() {
    let mut p = a_running_vm();
    assert_eq!(told(&p.step(network("prod", None))), [(0, None)]);
    // The number is another network's now, and no concern of the VM's.
    assert!(p.step(network("other", Some(120))).is_empty());
    assert_eq!(told(&p.step(network("prod", Some(121)))), [(0, Some(121))]);
    assert!(p.step(network("prod", Some(121))).is_empty());
    assert_eq!(told(&p.step(network("prod", Some(122)))), [(0, Some(122))]);
}

/// A card keeps its MAC, and with it its address, when one before it goes.
#[test]
fn a_card_is_known_by_its_network_and_not_by_its_place() {
    let mut p = a_running_vm();
    for (name, vlan) in [("lab", 130), ("office", 140)] {
        p.step(network(name, Some(vlan)));
    }
    let out = p.step(cards(2, &["prod", "lab", "office"]));
    let (prod, lab, office) = ((0, Some(120)), (1, Some(130)), (2, Some(140)));
    assert_eq!(told(&out), [prod, lab, office]);
    assert_eq!(told(&p.step(cards(3, &["lab", "office"]))), [lab, office]);
    assert_eq!(told(&p.step(cards(4, &["office", "lab"]))), [office, lab]);
    // Moved to another network, it is the same card there.
    let there = [(2, Some(120)), lab];
    assert_eq!(told(&p.step(cards(5, &["prod", "lab"]))), there);
    // One more is a new one, wherever it stands.
    let out = p.step(cards(6, &["office", "prod", "lab"]));
    assert_eq!(told(&out), [(3, Some(140)), there[0], there[1]]);
}

/// F6: a guest that powered itself off is a stop. Its entry says off, so the
/// driver doesn't start it again, and a start is a change that turns it on.
/// Another machine's word, or one about a VM being deleted, changes nothing.
#[test]
fn a_guest_off_by_itself_is_a_stop_and_a_start_turns_it_on() {
    let mut p = a_running_vm();
    let said = |host: &str, guest_off| Input::Vm {
        host: host.to_owned(),
        name: "web-1".to_owned(),
        here: true,
        why: None,
        guest_off,
    };
    assert!(power(&p.step(said("pve-2", false))).is_empty());
    assert!(power(&p.step(said("pve-1", true))).is_empty());
    let out = p.step(said("pve-2", true));
    assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!("off"))]);
    // Said again: nothing new.
    assert!(power(&p.step(said("pve-2", true))).is_empty());
    let out = p.step(decision(0x40, "web-1", "ninelives:vm/start@1", json!({})));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!("on"))]);
    // The driver says it once more before it has read the start, and it isn't
    // taken for another power-off.
    assert!(power(&p.step(said("pve-2", true))).is_empty());
    // Once it ran since, it is.
    assert!(power(&p.step(said("pve-2", false))).is_empty());
    let out = p.step(said("pve-2", true));
    assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!("off"))]);
}

/// vm/stop@1's `how` and `within_s` reach the driver beside the off power,
/// only when asked for: an ordinary stop's entry is as every driver reads
/// it, and a start takes the stop away.
#[test]
fn a_stops_way_and_time_reach_the_driver() {
    let mut p = a_running_vm();
    let entry = |out: &[Output]| desired(out)[0].1.clone().unwrap();
    let stop = |p: &mut Placement, offset, body| {
        let out = p.step(decision(offset, "web-1", "ninelives:vm/stop@1", body));
        assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
        entry(&out)
    };
    let e = stop(&mut p, 0x40, json!({"how": "forced"}));
    assert_eq!(e["power"], "off");
    assert_eq!(e["stop"], json!({"how": "forced"}));
    let e = stop(&mut p, 0x41, json!({"how": "clean", "within_s": 30}));
    assert_eq!(e["stop"], json!({"how": "clean", "within_s": 30}));
    let e = stop(&mut p, 0x42, json!({"how": "clean"}));
    assert!(e.get("stop").is_none(), "{e}");
    stop(&mut p, 0x43, json!({"how": "forced"}));
    let out = p.step(decision(0x44, "web-1", "ninelives:vm/start@1", json!({})));
    let e = entry(&out);
    assert_eq!(e["power"], "on");
    assert!(e.get("stop").is_none(), "{e}");
    // An hour at most.
    let out = p.step(decision(
        0x45,
        "web-1",
        "ninelives:vm/stop@1",
        json!({"how": "clean", "within_s": 3601}),
    ));
    assert!(matches!(answers(&out)[0].outcome, Outcome::Refused(_)));
}

/// A person names an image, and the machine is told the bytes that the name had
/// then.
#[test]
fn an_image_is_known_by_its_name_and_filled_from_by_its_id() {
    let mut p = cluster();
    let create = |offset: u64, name: &str, image: &str, gib: u32| {
        let disks = json!([{"size_gib": gib, "boot": true, "image": image}]);
        vm(offset, name, "ninelives:vm/create@1", 512, disks)
    };
    let refused = |p: &mut Placement, input| match outcome(p, input) {
        Outcome::Refused(why) => (why.word(), why.to_string()),
        other => panic!("{other:?}"),
    };
    let debian = "public/debian-13.1";
    let (word, _) = refused(&mut p, create(1, "a", debian, 4));
    assert_eq!(word, "no_image");
    let state = |ready, disk| Input::Image {
        name: debian.to_owned(),
        image: Some(Image {
            id: format!("{:064x}", 1),
            length: 3 << 30,
            ready,
            disk,
        }),
    };
    p.step(state(false, true));
    assert_eq!(
        refused(&mut p, create(2, "a", debian, 4)).0,
        "image_not_ready"
    );
    p.step(state(true, false));
    assert_eq!(
        refused(&mut p, create(3, "a", debian, 4)).0,
        "image_not_a_disk"
    );
    p.step(image(debian, 1, (3 << 30) - 512));
    let why = "the image public/debian-13.1 needs a disk of 3 GiB";
    let small = refused(&mut p, create(4, "a", debian, 2));
    assert_eq!(small, ("image_larger", why.to_owned()));

    let id = |n: u8| format!("public/{n:064x}");
    let fills = |out: Vec<Output>| {
        let entries = desired(&out);
        let volume = entries.iter().find(|(k, _)| k.ends_with("-d0"));
        volume.unwrap().1.as_ref().unwrap()["image"].clone()
    };
    assert_eq!(fills(p.step(create(5, "a", debian, 3))), json!(id(1)));
    // The name is another image's now. The VM before it keeps its own.
    p.step(image(debian, 2, 1 << 30));
    assert_eq!(fills(p.step(create(6, "b", debian, 3))), json!(id(2)));
    assert!(p.step(volume("pve-2", "v5-d0", None, "a")).is_empty());
    // By its id, in its own namespace alone.
    assert_eq!(fills(p.step(create(7, "c", &id(2), 3))), json!(id(2)));
    let elsewhere = format!("team/{:064x}", 2);
    assert_eq!(refused(&mut p, create(8, "d", &elsewhere, 3)).0, "no_image");
    // A volume by itself, and one of an image that is gone.
    let alone = |offset, name: &str| {
        let body = json!({"size_gib": 1, "image": debian});
        decision(offset, name, "ninelives:volume/create@1", body)
    };
    assert_eq!(outcome(&mut p, alone(9, "x")), Outcome::Made { host: None });
    p.step(Input::Image {
        name: debian.to_owned(),
        image: None,
    });
    assert_eq!(refused(&mut p, alone(10, "y")).0, "no_image");
}

/// guest-leases.md, "cloud-init": a card with ipam's lease for its MAC, on a
/// network whose prefix is known, gets the address as a static one in its
/// seed; DHCP before that, for a lease of another MAC, and once it goes.
#[test]
fn a_cards_lease_is_its_static_address_in_cloud_init() {
    let mut p = cluster();
    let body = json!({"vcpus": 2, "memory_mib": 2048,
        "disks": [{"size_gib": 20, "boot": true}], "nics": [{"network": "prod"}],
        "cloud_init": {"user": "ops", "ssh_keys": []}});
    p.step(decision(1, "web-1", "ninelives:vm/create@1", body));
    p.step(volume("pve-2", "v1-vars", Some(crate::VARS_BYTES), "web-1"));
    p.step(volume("pve-2", "v1-d0", Some(20 << 30), "web-1"));
    let networks = |p: &Placement| -> serde_json::Value {
        let e: serde_json::Value = serde_json::from_str(&p.vm_entry_of("web-1").unwrap()).unwrap();
        e["spec"]["cloud_init"]["networks"].clone()
    };
    assert_eq!(networks(&p), json!([{"dhcp": true}]));
    let mac = [2, 0x4e, 0, 0, 0, 0];
    let lease = |lease| Input::Lease {
        vm: "web-1".to_owned(),
        nic: 0,
        lease,
    };
    let address = Ipv4Addr::new(10, 20, 0, 7);
    // Leased, but the network's prefix isn't known yet: still DHCP.
    p.step(lease(Some((mac, address))));
    assert_eq!(networks(&p), json!([{"dhcp": true}]));
    let addr = NetAddr {
        prefix: 24,
        gateway: Some(Ipv4Addr::new(10, 20, 0, 1)),
        dns: vec![Ipv4Addr::new(10, 20, 0, 2)],
    };
    let out = p.step(Input::Network {
        name: "prod".to_owned(),
        vlan: Some(120),
        copy: None,
        addr: Some(addr),
    });
    assert_eq!(power(&out), [("vm-qemu.vm.web-1", json!("on"))]);
    assert_eq!(
        networks(&p),
        json!([{"address": "10.20.0.7/24", "gateway": "10.20.0.1", "dns": ["10.20.0.2"]}])
    );
    // A lease for another card's MAC is no address of this one's.
    p.step(lease(Some(([2, 0x4e, 0, 0, 0, 9], address))));
    assert_eq!(networks(&p), json!([{"dhcp": true}]));
    p.step(lease(Some((mac, address))));
    p.step(lease(None));
    assert_eq!(networks(&p), json!([{"dhcp": true}]));
    // A lease of a VM nobody knows changes nothing.
    assert!(
        p.step(Input::Lease {
            vm: "nobody".to_owned(),
            nic: 0,
            lease: Some((mac, address)),
        })
        .is_empty()
    );
}

/// #341 piece 3: an imported VM's firmware and buses, and a create that
/// leaves it off, reach the driver's entry. BIOS keeps no variables, so the
/// entry names none, though the volume is made so a reconfigure can turn
/// it to UEFI; a VM with neither field has the entry it always had.
#[test]
fn firmware_buses_and_a_create_left_off() {
    let mut p = cluster();
    let body = json!({"vcpus": 2, "memory_mib": 2048, "firmware": "bios", "start": false,
        "disks": [{"size_gib": 20, "boot": true, "bus": "scsi"}, {"size_gib": 5, "bus": "sata"}],
        "nics": [{"network": "prod"}]});
    let out = p.step(decision(0x1a, "shop", "ninelives:vm/create@1", body));
    assert!(matches!(answers(&out)[0].outcome, Outcome::Placed { .. }));
    for (vol, len) in [
        ("v1a-d0", 20u64 << 30),
        ("v1a-d1", 5 << 30),
        ("v1a-vars", crate::VARS_BYTES),
    ] {
        p.step(volume("pve-2", vol, Some(len), "shop"));
    }
    let entry = p
        .vm_entry_of("shop")
        .map(|e| serde_json::from_str::<serde_json::Value>(&e).unwrap())
        .unwrap();
    assert_eq!(entry["power"], "off");
    assert_eq!(entry["spec"]["firmware"], "bios");
    assert!(entry["spec"].get("vars").is_none(), "{entry}");
    assert_eq!(entry["spec"]["disks"][0]["bus"], "scsi");
    assert_eq!(entry["spec"]["disks"][1]["bus"], "sata");
    // A reconfigure to UEFI and virtio names the variables again.
    let body = json!({"vcpus": 2, "memory_mib": 2048,
        "disks": [{"volume": "shop-disk0", "boot": true}, {"volume": "shop-disk1"}],
        "nics": [{"network": "prod"}]});
    let then = p.clone();
    let out = p.step(decision(
        0x1b,
        "shop",
        "ninelives:vm/reconfigure@1",
        body.clone(),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    let entry: serde_json::Value = serde_json::from_str(&p.vm_entry_of("shop").unwrap()).unwrap();
    assert_eq!(entry["spec"]["vars"], "v1a-vars");
    assert!(entry["spec"].get("firmware").is_none(), "{entry}");
    assert!(entry["spec"]["disks"][0].get("bus").is_none(), "{entry}");
    // Back to BIOS and SCSI is a reconfigure that says so and starts nothing.
    let back = crate::undo(&then, &p, "shop");
    assert!(
        back.changes
            .contains(&crate::Change::Firmware(body::FirmwareAsk::Bios))
    );
    assert_eq!(back.refused, None);
    let back = back.request.unwrap();
    assert_eq!(back.kind, "ninelives:vm/reconfigure@1");
    let written = back.body.write();
    assert_eq!(
        (&written["firmware"], &written["disks"][0]["bus"]),
        (&json!("bios"), &json!("scsi"))
    );
    assert!(body::reconfigure(&written).is_ok(), "{written}");
    // Still off: a reconfigure starts nothing, and has no `start` of its own.
    assert_eq!(entry["power"], "off");
    let mut with_start = body;
    with_start["start"] = json!(true);
    assert!(
        action("ninelives:vm/reconfigure@1", &with_start)
            .unwrap()
            .is_err()
    );
}

fn used(vms: u64, memory_mib: u64, volumes: u64, volumes_gib: u64) -> Used {
    Used {
        vms,
        vcpus: 2 * vms,
        memory_mib,
        volumes,
        volumes_gib,
        networks: 0,
    }
}

fn set(p: &mut Placement, of: &str, quota: serde_json::Value) {
    assert!(p.quota(cause(0), nl_quota::SET, of, &quota).is_some());
}

/// volumes-and-networks.md, "Quotas".
#[test]
fn what_would_take_a_person_over_their_quota_is_refused() {
    let mut p = cluster();
    let first = p.step(create(1, "web", 2048, 10));
    let has = Output::Used {
        person: "ann".to_owned(),
        used: Some(used(1, 2048, 1, 10)),
    };
    assert!(first.contains(&has));
    // It is less than she has, and that stays as it is.
    set(&mut p, "everyone", json!({"memory_mib": 1024}));
    let web = |offset, memory_mib| {
        let disks = json!([{"volume": "web-disk0", "boot": true}]);
        let kind = "ninelives:vm/reconfigure@1";
        vm(offset, "web", kind, memory_mib, disks)
    };
    let over =
        |what, would, limit| Outcome::Refused(Refusal::OverQuota(Over { what, would, limit }));
    let memory = |would| over(nl_quota::What::MemoryMib, would, 1024);
    assert_eq!(outcome(&mut p, web(2, 2050)), memory(2050));
    assert_eq!(outcome(&mut p, web(3, 1536)), Outcome::Changed);
    assert_eq!(outcome(&mut p, web(4, 2048)), memory(2048));

    // Every way to have more of a volume, and another person is not her.
    set(&mut p, "ann", json!({"volumes": 2, "volumes_gib": 30}));
    let volume = |offset, name, kind: &str, gib: u32| {
        let kind = format!("ninelives:volume/{kind}@1");
        decision(offset, name, &kind, json!({"size_gib": gib}))
    };
    let gib = |would| over(nl_quota::What::VolumesGib, would, 30);
    assert_eq!(outcome(&mut p, volume(5, "d", "create", 21)), gib(31));
    let made = Outcome::Made { host: None };
    assert_eq!(outcome(&mut p, volume(6, "d", "create", 19)), made);
    assert_eq!(outcome(&mut p, volume(7, "d", "grow", 21)), gib(31));
    assert_eq!(
        outcome(&mut p, volume(8, "d", "grow", 20)),
        Outcome::Changed
    );
    let third = over(nl_quota::What::Volumes, 3, 2);
    assert_eq!(outcome(&mut p, create(9, "db", 512, 1)), third);
    let mut disks = json!([{"volume": "web-disk0", "boot": true}, {"size_gib": 1}]);
    let kind = "ninelives:vm/reconfigure@1";
    assert_eq!(
        outcome(&mut p, vm(10, "web", kind, 512, disks.clone())),
        third
    );
    // One that she has is no more than she has.
    disks[1] = json!({"volume": "d"});
    assert_eq!(
        outcome(&mut p, vm(11, "web", kind, 512, disks)),
        Outcome::Changed
    );
    let mut bens = create(12, "bens", 1024, 40);
    if let Input::Decision { by, .. } = &mut bens {
        *by = "ben".to_owned();
    }
    assert!(matches!(outcome(&mut p, bens), Outcome::Placed { .. }));

    // A volume is counted until it is gone.
    p.step(vm(
        13,
        "web",
        kind,
        512,
        json!([{"volume": "web-disk0", "boot": true}]),
    ));
    let gone = decision(14, "d", "ninelives:volume/delete@1", json!({}));
    assert_eq!(outcome(&mut p, gone), Outcome::Deleting);
    assert_eq!(p.used["ann"], used(1, 512, 2, 30));
}

/// An ISO in a CD drive (vm-images.md, "A VM names an image"): found by name
/// or id when asked for, kept by id, written as a read-only CD after the
/// disks; an installer boots from it, and a reconfigure takes it out.
#[test]
fn an_iso_in_a_cd_drive() {
    let mut p = cluster();
    let iso = |name: &str, n: u8, ready: bool, disk: bool| Input::Image {
        name: name.to_owned(),
        image: Some(Image {
            id: format!("{n:064x}"),
            length: 600 << 20,
            ready,
            disk,
        }),
    };
    p.step(iso("acme/netinst", 7, true, false));
    p.step(iso("acme/half", 8, false, false));
    p.step(image("acme/root", 9, 1 << 30));
    let body = |cds: serde_json::Value| {
        json!({"vcpus": 2, "memory_mib": 2048, "disks": [{"size_gib": 20}],
            "nics": [{"network": "prod"}], "cds": cds})
    };
    let word = |o: Outcome| match o {
        Outcome::Refused(r) => r.word(),
        o => panic!("{o:?}"),
    };
    let ask = |p: &mut Placement, offset, cds| {
        outcome(
            p,
            decision(offset, "web-1", "ninelives:vm/create@1", body(cds)),
        )
    };
    assert_eq!(
        word(ask(
            &mut p,
            1,
            json!([{"image": "acme/none", "boot": true}])
        )),
        "no_image"
    );
    assert_eq!(
        word(ask(
            &mut p,
            2,
            json!([{"image": "acme/half", "boot": true}])
        )),
        "image_not_ready"
    );
    assert_eq!(
        word(ask(
            &mut p,
            3,
            json!([{"image": "acme/root", "boot": true}])
        )),
        "image_not_an_iso"
    );
    // By its id too, and as the one it boots from.
    let by_id = format!("acme/{:064x}", 7);
    let made = ask(&mut p, 4, json!([{"image": by_id, "boot": true}]));
    assert!(matches!(made, Outcome::Placed { .. }), "{made:?}");
    p.step(volume("pve-2", "v4-vars", Some(crate::VARS_BYTES), "web-1"));
    let out = p.step(volume("pve-2", "v4-d0", Some(20 << 30), "web-1"));
    let (_, entry) = desired(&out)
        .into_iter()
        .find(|(k, _)| *k == "vm-qemu.vm.web-1")
        .unwrap();
    let disks = entry.unwrap()["spec"]["disks"].clone();
    assert_eq!(disks[0]["boot"], json!(false));
    assert_eq!(
        disks[1],
        json!({"image": format!("{:064x}", 7), "namespace": "acme", "serial": "cd0",
            "read_only": true, "boot": true, "bus": "cd"})
    );
    // Installed: the CD out, and the disk is the boot disk at the next start.
    let done = json!({"vcpus": 2, "memory_mib": 2048,
        "disks": [{"volume": "web-1-disk0", "boot": true}], "nics": [{"network": "prod"}]});
    let out = p.step(decision(5, "web-1", "ninelives:vm/reconfigure@1", done));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    let (_, entry) = desired(&out)
        .into_iter()
        .find(|(k, _)| *k == "vm-qemu.vm.web-1")
        .unwrap();
    let disks = entry.unwrap()["spec"]["disks"].clone();
    assert_eq!(disks.as_array().unwrap().len(), 1);
    // The body's own limits: one boot disk or CD, two CDs at most.
    for cds in [
        json!([{"image": "acme/netinst", "boot": true}, {"image": "acme/netinst", "boot": true}]),
        json!([{"image": "acme/netinst"}, {"image": "acme/netinst"}, {"image": "acme/netinst", "boot": true}]),
        json!([{"image": "netinst", "boot": true}]),
        json!([{"image": "acme/netinst", "boot": true, "eject": true}]),
    ] {
        assert!(
            action("ninelives:vm/create@1", &body(cds.clone()))
                .unwrap()
                .is_err(),
            "{cds}"
        );
    }
}

fn copies_of(id: &str, placed: &[&str], hosts: &[&str]) -> Input {
    Input::Copies {
        id: id.to_owned(),
        copies: Some(Copied {
            placed: placed.iter().map(|m| (*m).to_owned()).collect(),
            hosts: hosts.iter().map(|m| (*m).to_owned()).collect(),
        }),
    }
}

fn of_two(out: &[Output]) -> Vec<String> {
    out.iter()
        .filter_map(|o| match o {
            Output::Copies { id, make } => Some(format!("copies {id} {make:?}")),
            Output::Start {
                id,
                number,
                machine,
            } => Some(format!("start {id} {number} {machine}")),
            Output::Ha { vm, ha } => Some(format!(
                "ha {vm} {}",
                ha.as_ref().map_or("gone".to_owned(), |h| format!(
                    "{} {} {:?}",
                    h.machine, h.start, h.disks
                ))
            )),
            _ => None,
        })
        .collect()
}

/// A VM with a disk of two copies that names its machine: it goes there only
/// where a copy is, and vm-ha never starts it on the other.
#[test]
fn a_named_machine_and_a_disk_of_two_copies() {
    let mut p = cluster();
    let data = json!({"size_gib": 1, "copies": 2});
    p.step(decision(1, "data", "ninelives:volume/create@1", data));
    p.step(copies_of("v1", &["pve-1", "pve-9"], &["pve-1", "pve-9"]));
    let ask = |offset, machine: Option<&str>| {
        let mut body = json!({"vcpus": 1, "memory_mib": 1024,
            "disks": [{"volume": "data", "boot": true}]});
        if let Some(m) = machine {
            body["machine"] = json!(m);
        }
        decision(offset, "db", "ninelives:vm/create@1", body)
    };
    assert_eq!(
        outcome(&mut p, ask(2, Some("pve-2"))),
        Outcome::Refused(Refusal::NotWithCopies("data".to_owned()))
    );
    let ha = |out: &[Output]| {
        out.iter().find_map(|o| match o {
            Output::Ha { ha, .. } => ha.clone(),
            _ => None,
        })
    };
    let told = ha(&p.step(ask(3, Some("pve-1")))).unwrap();
    assert_eq!((told.machine.as_str(), told.stays), ("pve-1", true));
    let grace = |h: &HaOut| -> serde_json::Value {
        serde_json::from_slice::<serde_json::Value>(&h.write()).unwrap()["grace_s"].clone()
    };
    assert_eq!(grace(&told), json!(3_153_600_000_u64));
    // Named no more, it may be started on the other again.
    let free = json!({"vcpus": 1, "memory_mib": 1024,
        "disks": [{"volume": "data", "boot": true}]});
    let told = ha(&p.step(decision(4, "db", "ninelives:vm/reconfigure@1", free))).unwrap();
    assert!(!told.stays && grace(&told).is_null());
    // A spread group, by its owner, so that vm-ha keeps it apart too.
    let spread = json!({"vcpus": 1, "memory_mib": 1024, "spread": "web",
        "disks": [{"volume": "data", "boot": true}]});
    let told = ha(&p.step(decision(5, "db", "ninelives:vm/reconfigure@1", spread))).unwrap();
    assert_eq!(told.spread.as_deref(), Some("ann/web"));
    let written = serde_json::from_slice::<serde_json::Value>(&told.write()).unwrap();
    assert_eq!(written["spread"], "ann/web");
}

/// A volume of two copies (0022): volume-copies places it; a VM goes only
/// where a copy is, starts once its machine's copy is current, is opened
/// for its start alone, and is told to vm-ha; vm-ha's move takes it to the
/// other copy under a newer start.
#[test]
fn a_volume_of_two_copies_and_its_vm() {
    let mut p = cluster();
    let made = |p: &mut Placement, offset, name: &str, body| {
        p.step(decision(offset, name, "ninelives:volume/create@1", body))
    };
    let out = made(
        &mut p,
        1,
        "data",
        json!({"size_gib": 1, "copies": 2, "on": {"labels": ["ssd"]}}),
    );
    assert_eq!(answers(&out)[0].outcome, Outcome::Made { host: None });
    assert_eq!(desired(&out), []);
    assert_eq!(
        of_two(&out),
        [r#"copies v1 Some((1073741824, {"ssd"}, "data"))"#]
    );
    for (body, what) in [
        (
            json!({"size_gib": 1, "copies": 2, "image": "ann/debian"}),
            "from an image",
        ),
        (
            json!({"size_gib": 1, "copies": 2, "on": {"machine": "pve-1"}}),
            "on a machine",
        ),
    ] {
        let o = answers(&made(&mut p, 2, "other", body))[0].outcome.clone();
        assert!(
            matches!(&o, Outcome::Refused(Refusal::NotOffered(w)) if w.contains(what)),
            "{o:?}"
        );
    }
    let disks = json!([{"volume": "data", "boot": true}]);
    // Not before volume-copies has placed it.
    assert_eq!(
        outcome(
            &mut p,
            vm(3, "db", "ninelives:vm/create@1", 1024, disks.clone())
        ),
        Outcome::Refused(Refusal::NotReady("data".to_owned()))
    );
    p.step(copies_of("v1", &["pve-1", "pve-9"], &[]));
    // pve-2 has more room, but no copy.
    let out = p.step(vm(4, "db", "ninelives:vm/create@1", 1024, disks.clone()));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Placed {
            host: "pve-1".to_owned()
        }
    );
    assert_eq!(
        of_two(&out),
        [r#"ha db pve-1 1 ["v1"]"#, "start v1 1 pve-1"]
    );
    // Nothing of storage-local's for it, and no room promised: only the
    // firmware settings' file.
    assert_eq!(
        desired(&out).iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        ["storage-local.volume.v4-vars", "storage-local.host.pve-1"]
    );
    assert!(
        p.step(volume("pve-1", "v4-vars", Some(crate::VARS_BYTES), "db"))
            .is_empty()
    );
    // Its entry once pve-1's copy is current.
    let out = p.step(copies_of("v1", &["pve-1", "pve-9"], &["pve-1", "pve-9"]));
    let entry = desired(&out)[0].1.clone().unwrap();
    assert_eq!(
        entry["spec"]["disks"][0],
        json!({"volume": "v1", "provider": "storage-replicated", "start": 1,
            "serial": "data", "read_only": false, "boot": true})
    );
    // Not grown, not deleted while attached, and not another VM's too.
    assert!(matches!(
        outcome(
            &mut p,
            decision(5, "data", "ninelives:volume/grow@1", json!({"size_gib": 2}))
        ),
        Outcome::Refused(Refusal::NotOffered(_))
    ));
    assert!(matches!(
        outcome(
            &mut p,
            vm(6, "db2", "ninelives:vm/create@1", 1024, disks.clone())
        ),
        Outcome::Refused(Refusal::Attached { .. })
    ));
    // vm-ha moves it to pve-9: a newer start there, a new firmware file,
    // and its entry once that is there.
    let moved = |number, machine: &str| Input::Moved {
        vm: "db".to_owned(),
        number,
        machine: machine.to_owned(),
    };
    p.step(Input::Machine {
        host: "pve-9".to_owned(),
        facts: Some(machine(8192)),
    });
    let out = p.step(moved(7, "pve-9"));
    assert_eq!(
        wheres(&out),
        [(
            "db".to_owned(),
            Some(Whereabouts {
                host: "pve-9".to_owned(),
                owner: "ann".to_owned(),
                made: 4,
                refused: None,
                migrating_from: None,
            })
        )]
    );
    assert_eq!(
        of_two(&out),
        [r#"ha db pve-9 7 ["v1"]"#, "start v1 7 pve-9"]
    );
    let keys: Vec<&str> = desired(&out).iter().map(|(k, _)| *k).collect();
    assert!(keys.contains(&"storage-local.volume.v4-vars"), "{keys:?}");
    // Which was made before, on pve-1: said to be one to make anew, or
    // pve-9's driver would take it for a lost disk.
    let vars = |out: &[Output]| {
        let all = desired(out).into_iter();
        let mut vars = all.filter(|(k, _)| k.ends_with("-vars"));
        vars.next().unwrap().1.clone().unwrap()
    };
    assert_eq!(
        vars(&out),
        json!({"format": 1, "host": "pve-9", "owner": "db", "length": crate::VARS_BYTES,
            "anew": true})
    );
    assert_eq!(p.host_of("db"), Some("pve-9"));
    let out = p.step(volume("pve-9", "v4-vars", Some(crate::VARS_BYTES), "db"));
    let entry = desired(&out)[0].1.clone().unwrap();
    assert_eq!(entry["spec"]["disks"][0]["start"], 7);
    // An older start is passed over.
    assert!(of_two(&p.step(moved(6, "pve-1"))).is_empty());
    assert_eq!(p.host_of("db"), Some("pve-9"));
    // A later VM's start is higher than vm-ha's.
    p.step(copies_of("v1", &["pve-1", "pve-9"], &["pve-1", "pve-9"]));
    let out = p.step(decision(
        8,
        "data2",
        "ninelives:volume/create@1",
        json!({"size_gib": 1, "copies": 2}),
    ));
    assert_eq!(
        of_two(&out),
        [r#"copies v8 Some((1073741824, {}, "data2"))"#]
    );
    p.step(copies_of("v8", &["pve-1", "pve-2"], &["pve-1", "pve-2"]));
    // Attached to db, whose machine has no copy of it.
    let both = json!([{"volume": "data", "boot": true}, {"volume": "data2"}]);
    assert_eq!(
        outcome(
            &mut p,
            vm(9, "db", "ninelives:vm/reconfigure@1", 1024, both)
        ),
        Outcome::Refused(Refusal::NotWithCopies("data2".to_owned()))
    );
    let out = p.step(vm(
        10,
        "web",
        "ninelives:vm/create@1",
        1024,
        json!([{"volume": "data2", "boot": true}]),
    ));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Placed {
            host: "pve-2".to_owned()
        },
        "{out:?}"
    );
    assert_eq!(of_two(&out)[1], "start v8 8 pve-2");
    // A VM with a disk of storage-local's isn't moved.
    let out = p.step(vm(
        11,
        "local",
        "ninelives:vm/create@1",
        1024,
        json!([{"size_gib": 1, "boot": true}]),
    ));
    let host = p.host_of("local").unwrap().to_owned();
    let other = if host == "pve-1" { "pve-2" } else { "pve-1" };
    assert!(of_two(&out)[0].starts_with("ha local"));
    p.step(Input::Moved {
        vm: "local".to_owned(),
        number: 99,
        machine: other.to_owned(),
    });
    assert_eq!(p.host_of("local"), Some(host.as_str()));
    // Its VM deleted, keeping its volumes; then the volume deleted at once.
    // A volume of two copies is never one made for its VM, so it stays.
    let out = p.step(decision(
        12,
        "db",
        "ninelives:vm/delete@1",
        json!({"volumes": "delete"}),
    ));
    assert_eq!(of_two(&out), ["ha db gone"]);
    p.step(Input::Vm {
        host: "pve-9".to_owned(),
        name: "db".to_owned(),
        here: false,
        guest_off: false,
        why: None,
    });
    p.step(volume("pve-9", "v4-vars", None, ""));
    assert_eq!(p.volume("data").unwrap().attached, None);
    let out = p.step(decision(13, "data", "ninelives:volume/delete@1", json!({})));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleted);
    assert_eq!(of_two(&out), ["copies v1 None"]);
    assert!(p.volume("data").is_none());
}

/// `vm/restart@1`: the entry counts the restarts, with the restart's own way
/// beside it. One asked while a new disk is on its way is written once the disk
/// is there, so the restart takes it. A VM that is off is started.
#[test]
fn a_restart_is_counted_in_the_entry() {
    let mut p = a_running_vm();
    let entry = |out: &[Output]| -> Option<serde_json::Value> {
        desired(out)
            .into_iter()
            .find(|(k, _)| *k == "vm-qemu.vm.web-1")
            .and_then(|(_, v)| v)
    };
    let restart =
        |offset, how: serde_json::Value| decision(offset, "web-1", "ninelives:vm/restart@1", how);
    let out = p.step(restart(0x20, json!({"how": "clean"})));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    let e = entry(&out).unwrap();
    assert_eq!(
        (&e["power"], &e["restarts"], e.get("stop")),
        (&json!("on"), &json!(1), None)
    );
    let e = entry(&p.step(restart(0x21, json!({"how": "forced"})))).unwrap();
    assert_eq!(
        (&e["restarts"], &e["stop"]),
        (&json!(2), &json!({"how": "forced"}))
    );
    // A start clears the way, and keeps the count.
    let e = entry(&p.step(decision(0x22, "web-1", "ninelives:vm/start@1", json!({})))).unwrap();
    assert_eq!((&e["restarts"], e.get("stop")), (&json!(2), None));
    // A new disk, then a restart: nothing that says restart until it is there.
    let disks = json!([{"volume": "web-1-disk0", "boot": true}, {"size_gib": 5}]);
    p.step(vm(0x23, "web-1", "ninelives:vm/reconfigure@1", 2048, disks));
    let out = p.step(restart(0x24, json!({"how": "clean", "within_s": 60})));
    if let Some(e) = entry(&out) {
        assert_eq!(e["restarts"], json!(2), "{e}");
    }
    let e = entry(&p.step(volume("pve-2", "v23-d1", Some(5 << 30), "web-1"))).unwrap();
    assert_eq!(e["restarts"], json!(3));
    assert_eq!(e["stop"], json!({"how": "clean", "within_s": 60}));
    assert_eq!(e["spec"]["disks"].as_array().unwrap().len(), 2);
    // Off, then restarted: on again.
    let off = p.step(decision(
        0x25,
        "web-1",
        "ninelives:vm/stop@1",
        json!({"how": "clean"}),
    ));
    assert_eq!(power(&off), [("vm-qemu.vm.web-1", json!("off"))]);
    let e = entry(&p.step(restart(0x26, json!({"how": "clean"})))).unwrap();
    assert_eq!((&e["power"], &e["restarts"]), (&json!("on"), &json!(4)));
    // Its body is a stop's.
    let bad = action("ninelives:vm/restart@1", &json!({"how": "gently"})).unwrap();
    assert!(bad.is_err());
}

/// vm-placement.md, "A machine gone for good": only a quiet machine can be
/// forgotten. Then its VMs and volumes go at once, a delete that waited for its
/// drivers ends, nothing is written to them again, and the names are free.
#[test]
fn a_machine_gone_for_good_takes_what_it_had_with_it() {
    let mut p = a_running_vm();
    // web-2 on pve-2 too, whose delete keeps its disk and waits for the driver.
    p.step(create(2, "web-2", 2048, 10));
    p.step(volume("pve-2", "v2-vars", Some(crate::VARS_BYTES), "web-2"));
    p.step(volume("pve-2", "v2-d0", Some(10 << 30), "web-2"));
    let keep = json!({"volumes": "keep"});
    let out = p.step(decision(3, "web-2", "ninelives:vm/delete@1", keep));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleting);
    // And a volume of its own there, attached to nothing.
    let spare = json!({"size_gib": 5, "on": {"machine": "pve-2"}});
    let out = p.step(decision(0x30, "spare", "ninelives:volume/create@1", spare));
    assert!(
        matches!(answers(&out)[0].outcome, Outcome::Made { .. }),
        "{out:?}"
    );
    let forget = |offset| decision(offset, "pve-2", FORGET, json!({}));
    let refused = |o: Outcome| match o {
        Outcome::Refused(r) => r.word(),
        o => panic!("{o:?}"),
    };
    // Heard from lately, or never said when: it may still run them.
    assert_eq!(refused(outcome(&mut p, forget(4))), "not_quiet");
    let quiet = |p: &mut Placement, ms: u64| {
        let mut m = machine(16_384);
        m.heard = PLUGINS.iter().map(|p| ((*p).to_owned(), 0)).collect();
        p.step(Input::Machine {
            host: "pve-2".to_owned(),
            facts: Some(m),
        });
        for at in (1..=ms / 150_000).map(|n| n * 150_000) {
            for plugin in PLUGINS {
                p.spoke(plugin, at);
            }
        }
    };
    quiet(&mut p, 300_000);
    assert_eq!(refused(outcome(&mut p, forget(5))), "not_quiet");
    quiet(&mut p, 450_000);
    let gpu = json!({"labels": {"gpu": true}});
    p.step(decision(0x31, "pve-2", LABELS, gpu));
    let out = p.step(forget(6));
    // Its labels go with it: another machine of its name starts from its image's.
    let labels = out.iter().find_map(|o| match o {
        Output::Labels { host, labels } => Some((host.as_str(), labels.is_some())),
        _ => None,
    });
    assert_eq!(labels, Some(("pve-2", false)));
    assert!(p.labels.is_empty());
    let all = answers(&out);
    // The forget says what went, and web-2's own delete ends.
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].of, Of::Machine);
    assert_eq!(
        all[0].outcome,
        Outcome::Forgotten {
            vms: vec!["web-1".to_owned(), "web-2".to_owned()],
            volumes: ["spare", "web-1-disk0", "web-2-disk0"]
                .map(str::to_owned)
                .to_vec(),
        }
    );
    assert_eq!(
        (all[1].name.as_str(), &all[1].outcome),
        ("web-2", &Outcome::Deleted)
    );
    // Nothing of them is left to write: web-1's entry and both disks' go.
    let gone: Vec<_> = desired(&out)
        .into_iter()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k)
        .collect();
    for key in ["vm-qemu.vm.web-1", "storage-local.volume.v2-d0"] {
        assert!(gone.contains(&key), "{key}: {gone:?}");
    }
    assert_eq!(p.counts()[0], 1, "pve-1 alone is left");
    assert_eq!(p.counts()[2..], [0, 0]);
    // The names are free, and the next web-1 goes where there is a machine.
    match outcome(&mut p, create(7, "web-1", 2048, 20)) {
        Outcome::Placed { host } => assert_eq!(host, "pve-1"),
        o => panic!("{o:?}"),
    }
    // Forgotten once is no machine now.
    assert_eq!(refused(outcome(&mut p, forget(8))), "no_machine");
    assert_eq!(
        refused(outcome(&mut p, decision(9, "nope", FORGET, json!({})))),
        "no_machine"
    );
}

/// vm-placement.md, "Where a VM goes": a VM that names its machine goes there
/// or is refused with that machine's reason; VMs of one owner with one `spread`
/// go on different machines, and each machine one runs on is passed over.
#[test]
fn a_vm_goes_where_it_names_and_a_spread_goes_apart() {
    let mut p = cluster();
    let with = |offset, name: &str, by: &str, extra: serde_json::Value| {
        let mut body = json!({"vcpus": 2, "memory_mib": 1024,
                              "disks": [{"size_gib": 1, "boot": true}]});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Input::Decision {
            cause: cause(offset),
            by: by.to_owned(),
            of: Of::kind("ninelives:vm/create@1"),
            name: name.to_owned(),
            action: action("ninelives:vm/create@1", &body).unwrap(),
        }
    };
    let placed = |o: Outcome| match o {
        Outcome::Placed { host } => host,
        other => panic!("{other:?}"),
    };
    // pve-2 has more room, but it names pve-1.
    let o = outcome(&mut p, with(1, "a", "ann", json!({"machine": "pve-1"})));
    assert_eq!(placed(o), "pve-1");
    assert_eq!(
        outcome(&mut p, with(2, "b", "ann", json!({"machine": "pve-9"}))),
        Outcome::Refused(Refusal::NamedDown("pve-9".to_owned()))
    );
    let big = with(
        3,
        "c",
        "ann",
        json!({"machine": "pve-1", "memory_mib": 16_384}),
    );
    assert!(matches!(
        outcome(&mut p, big),
        Outcome::Refused(Refusal::NoRoomOnNamed(h, Reason::Memory { .. })) if h == "pve-1"
    ));

    // A spread: one on each machine, then none is left.
    let web = json!({"spread": "web"});
    assert_eq!(
        placed(outcome(&mut p, with(4, "w1", "ann", web.clone()))),
        "pve-2"
    );
    let out = p.step(with(5, "w2", "ann", web.clone()));
    let a = answers(&out)[0];
    assert_eq!(
        a.outcome,
        Outcome::Placed {
            host: "pve-1".to_owned()
        }
    );
    assert_eq!(
        a.passed,
        [("pve-2".to_owned(), Reason::Spread("web".to_owned()))]
    );
    let out = p.step(with(6, "w3", "ann", web.clone()));
    let a = answers(&out)[0];
    assert_eq!(a.outcome, Outcome::Refused(Refusal::NoRoom));
    assert_eq!(a.passed.len(), 2);
    assert!(
        a.passed
            .iter()
            .all(|(_, r)| *r == Reason::Spread("web".to_owned()))
    );
    // Another owner's spread of the same name is its own.
    assert_eq!(
        placed(outcome(&mut p, with(7, "x1", "bob", web.clone()))),
        "pve-2"
    );
    // Named and spread: refused when the named machine runs one.
    let both = json!({"spread": "web", "machine": "pve-2"});
    assert_eq!(
        outcome(&mut p, with(8, "w4", "ann", both)),
        Outcome::Refused(Refusal::NoRoomOnNamed(
            "pve-2".to_owned(),
            Reason::Spread("web".to_owned())
        ))
    );
    // Its volumes on one machine, and it names the other.
    let vol = json!({"size_gib": 1, "on": {"machine": "pve-2"}});
    let made = outcome(
        &mut p,
        decision(9, "data", "ninelives:volume/create@1", vol),
    );
    assert!(matches!(made, Outcome::Made { .. }), "{made:?}");
    let named = with(
        10,
        "d",
        "ann",
        json!({"machine": "pve-1", "disks": [{"volume": "data", "boot": true}]}),
    );
    assert_eq!(
        outcome(&mut p, named),
        Outcome::Refused(Refusal::NotNamed("pve-2".to_owned(), "pve-1".to_owned()))
    );

    // A reconfigure moves nothing, and keeps a spread apart.
    let again = |offset, extra: serde_json::Value| {
        let mut body = json!({"vcpus": 2, "memory_mib": 1024,
                              "disks": [{"volume": "w1-disk0", "boot": true}]});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        decision(offset, "w1", "ninelives:vm/reconfigure@1", body)
    };
    assert_eq!(
        outcome(&mut p, again(11, json!({"machine": "pve-1"}))),
        Outcome::Refused(Refusal::Moves("pve-2".to_owned()))
    );
    assert_eq!(
        outcome(
            &mut p,
            again(12, json!({"machine": "pve-2", "spread": "web"}))
        ),
        Outcome::Changed
    );
    // A VM joining a spread that its owner has on its machine already.
    let a_again = decision(
        14,
        "a",
        "ninelives:vm/reconfigure@1",
        json!({
        "vcpus": 2, "memory_mib": 1024, "disks": [{"volume": "a-disk0", "boot": true}],
        "spread": "web"}),
    );
    assert_eq!(
        outcome(&mut p, a_again),
        Outcome::Refused(Refusal::NoRoomHere(Reason::Spread("web".to_owned())))
    );
}

/// A volume of two copies outlives a machine that is gone for good: its other
/// copy is the volume. The VM there had a disk on that machine too, or vm-ha
/// would have moved it.
#[test]
fn a_volume_of_two_copies_outlives_a_forgotten_machine() {
    let mut p = cluster();
    let two = json!({"size_gib": 1, "copies": 2});
    p.step(decision(1, "data", "ninelives:volume/create@1", two));
    p.step(copies_of("v1", &["pve-1", "pve-9"], &["pve-1", "pve-9"]));
    let disks = json!([{"size_gib": 1, "boot": true}, {"volume": "data"}]);
    p.step(vm(2, "db", "ninelives:vm/create@1", 1024, disks));
    assert_eq!(p.volume("data").unwrap().attached, Some("db"));
    let mut m = machine(8_192);
    m.heard = PLUGINS.iter().map(|p| ((*p).to_owned(), 0)).collect();
    p.step(Input::Machine {
        host: "pve-1".to_owned(),
        facts: Some(m),
    });
    for at in [150_000, 300_000, 450_000] {
        for plugin in PLUGINS {
            p.spoke(plugin, at);
        }
    }
    let out = p.step(decision(3, "pve-1", FORGET, json!({})));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Forgotten {
            vms: vec!["db".to_owned()],
            volumes: vec!["db-disk0".to_owned()],
        }
    );
    assert_eq!(of_two(&out), ["ha db gone"]);
    assert_eq!(p.volume("data").unwrap().attached, None);
}

/// vm-placement.md, "Labels an operator sets": a label set on a machine wins
/// over its image's, `false` takes an image's away, `null` gives the image's
/// word back, and a VM that asks for a label goes only where it is now.
#[test]
fn labels_an_operator_sets_win_over_the_images() {
    let mut p = cluster();
    let image = |p: &mut Placement, labels: &[&str]| {
        let mut m = machine(8192);
        m.labels = labels.iter().map(|l| (*l).to_owned()).collect();
        p.step(Input::Machine {
            host: "pve-1".to_owned(),
            facts: Some(m),
        })
    };
    let said = |out: &[Output]| -> Vec<(String, Option<serde_json::Value>)> {
        out.iter()
            .filter_map(|o| match o {
                Output::Labels { host, labels } => Some((
                    host.clone(),
                    labels
                        .as_ref()
                        .map(|l| serde_json::from_slice(&l.write()).unwrap()),
                )),
                _ => None,
            })
            .collect()
    };
    // The image's labels are written when they change, and not again.
    let out = image(&mut p, &["ssd"]);
    let ssd = json!({"format": 1, "image": ["ssd"], "set": {}, "labels": ["ssd"]});
    assert_eq!(said(&out), [("pve-1".to_owned(), Some(ssd))]);
    assert_eq!(said(&image(&mut p, &["ssd"])), []);

    let set = |offset, host: &str, labels: serde_json::Value| {
        decision(offset, host, LABELS, json!({ "labels": labels }))
    };
    let on = |offset, name: &str, labels: &[&str]| {
        decision(
            offset,
            name,
            "ninelives:vm/create@1",
            json!({"vcpus": 1, "memory_mib": 1024,
                   "disks": [{"size_gib": 1, "boot": true}], "on": labels}),
        )
    };
    let placed = |o: Outcome| match o {
        Outcome::Placed { host } => host,
        o => panic!("{o:?}"),
    };
    // No machine has a gpu yet.
    let out = p.step(on(1, "a", &["gpu"]));
    let a = answers(&out)[0];
    assert_eq!(a.outcome, Outcome::Refused(Refusal::NoRoom));
    assert!(
        (a.passed.iter()).all(|(_, r)| *r == Reason::NoLabel("gpu".to_owned())),
        "{a:?}"
    );
    // Set on pve-1, it goes there, though pve-2 has more room.
    let out = p.step(set(2, "pve-1", json!({"gpu": true})));
    let both = ["gpu", "ssd"].map(str::to_owned).into();
    assert_eq!(answers(&out)[0].outcome, Outcome::Labelled { labels: both });
    let gpu = json!({"format": 1, "image": ["ssd"], "set": {"gpu": true},
                     "labels": ["gpu", "ssd"]});
    assert_eq!(said(&out), [("pve-1".to_owned(), Some(gpu.clone()))]);
    assert_eq!(placed(outcome(&mut p, on(3, "b", &["gpu"]))), "pve-1");
    // A label set wins over a new word of the image's.
    let out = image(&mut p, &["ssd", "nvme"]);
    let nvme = json!({"format": 1, "image": ["nvme", "ssd"], "set": {"gpu": true},
                      "labels": ["gpu", "nvme", "ssd"]});
    assert_eq!(said(&out), [("pve-1".to_owned(), Some(nvme))]);
    image(&mut p, &["ssd"]);

    // false takes the image's ssd away; null gives it back.
    p.step(set(4, "pve-1", json!({"ssd": false})));
    let out = p.step(on(5, "c", &["ssd"]));
    assert_eq!(answers(&out)[0].outcome, Outcome::Refused(Refusal::NoRoom));
    let out = p.step(set(6, "pve-1", json!({"ssd": null})));
    assert_eq!(said(&out), [("pve-1".to_owned(), Some(gpu))]);
    assert_eq!(placed(outcome(&mut p, on(7, "c", &["ssd"]))), "pve-1");

    // b stays where it is without its gpu, but can't grow there.
    p.step(set(8, "pve-1", json!({"gpu": null})));
    let grown = json!({"vcpus": 2, "memory_mib": 1024,
        "disks": [{"volume": "b-disk0", "boot": true}], "on": ["gpu"]});
    let out = p.step(decision(
        9,
        "b",
        "ninelives:vm/reconfigure@1",
        grown.clone(),
    ));
    assert!(
        matches!(&answers(&out)[0].outcome,
            Outcome::Refused(Refusal::NoRoomHere(Reason::NoLabel(l))) if l == "gpu"),
        "{out:?}"
    );
    p.step(set(10, "pve-1", json!({"gpu": true})));
    let out = p.step(decision(11, "b", "ninelives:vm/reconfigure@1", grown));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed, "{out:?}");
    // With every one taken back, nothing is kept.
    p.step(set(12, "pve-1", json!({"gpu": null})));
    assert!(p.labels.is_empty());

    // A machine that was never heard from, and too many.
    let refused = |o: Outcome| match o {
        Outcome::Refused(r) => r.word(),
        o => panic!("{o:?}"),
    };
    let out = p.step(set(13, "pve-9", json!({"gpu": true})));
    assert_eq!(refused(answers(&out)[0].outcome.clone()), "no_machine");
    assert_eq!(said(&out), []);
    let many: serde_json::Map<String, serde_json::Value> =
        (0..64).map(|n| (format!("l{n}"), json!(true))).collect();
    let out = p.step(set(14, "pve-2", serde_json::Value::Object(many)));
    assert!(matches!(answers(&out)[0].outcome, Outcome::Labelled { .. }));
    let out = p.step(set(15, "pve-2", json!({"one-more": true})));
    assert_eq!(refused(answers(&out)[0].outcome.clone()), "too_many_labels");
    assert_eq!(said(&out), []);
    // Taking one back and setting another is fine.
    let out = p.step(set(16, "pve-2", json!({"l0": null, "one-more": false})));
    assert!(matches!(answers(&out)[0].outcome, Outcome::Labelled { .. }));
}

/// What a `machine/labels@1` body may hold.
#[test]
fn a_labels_body_names_one_to_64_labels() {
    let read = |body| action(LABELS, &body).unwrap();
    assert!(read(json!({"labels": {"gpu": true, "ssd": false, "rack-a": null}})).is_ok());
    let many: serde_json::Map<String, serde_json::Value> =
        (0..65).map(|n| (format!("l{n}"), json!(true))).collect();
    for bad in [
        json!({"labels": {}}),
        json!({"labels": {"GPU": true}}),
        json!({"labels": {"a b": true}}),
        json!({"labels": {"gpu": "yes"}}),
        json!({"labels": ["gpu"]}),
        json!({"labels": {"gpu": true}, "why": "new card"}),
        json!({"gpu": true}),
        json!({"labels": serde_json::Value::Object(many)}),
    ] {
        assert!(read(bad.clone()).is_err(), "{bad}");
    }
    assert_eq!(Of::kind(LABELS), Of::Machine);
}

/// An Arm machine's VMs have AAVMF's variable store, which is longer than a
/// PC's, and counts for what it is; and a VM that asks for BIOS or a SATA
/// disk goes to a PC or nowhere.
#[test]
fn an_arm_machine_has_a_longer_variable_store_and_no_sata() {
    let long = nl_vm_qemu::Board::Virt.vars_bytes();
    let mut p = Placement::default();
    let arm = |pool: u64| Machine {
        arm: true,
        pool_bytes: pool,
        ..machine(32768)
    };
    let is = |host: &str, facts: Machine| Input::Machine {
        host: host.to_owned(),
        facts: Some(facts),
    };
    let ask = |offset, name: &str, more: serde_json::Value| {
        let mut body =
            json!({"vcpus": 1, "memory_mib": 1024, "disks": [{"size_gib": 1, "boot": true}]});
        for (k, v) in more.as_object().unwrap() {
            body[k] = v.clone();
        }
        decision(offset, name, "ninelives:vm/create@1", body)
    };
    // A pool with room for the disk and a PC's store is too small here.
    let gib = 1u64 << 30;
    p.step(is("mac", arm(gib + crate::VARS_BYTES)));
    let out = p.step(ask(1, "a", json!({})));
    assert!(matches!(
        &answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NoRoom)
    ));
    p.step(is("mac", arm(gib + long)));
    let out = p.step(ask(2, "a", json!({})));
    let entry = desired(&out)
        .into_iter()
        .find(|(k, _)| *k == "storage-local.volume.v2-vars");
    assert_eq!(entry.unwrap().1.unwrap()["length"], long);
    assert_eq!(p.promised["mac"].need.pool_bytes, gib + long);
    // The store counts as there at that length and no other.
    p.step(volume("mac", "v2-d0", Some(gib), "a"));
    assert!(
        p.step(volume("mac", "v2-vars", Some(crate::VARS_BYTES), "a"))
            .is_empty()
    );
    assert!(!p.step(volume("mac", "v2-vars", Some(long), "a")).is_empty());

    let sata = json!({"disks": [{"size_gib": 1, "boot": true, "bus": "sata"}]});
    let bios = json!({"firmware": "bios"});
    p.step(is("mac", arm(500 << 30)));
    for (offset, more) in [(3, &sata), (4, &bios)] {
        let out = p.step(ask(offset, "b", more.clone()));
        let answer = &answers(&out)[0];
        assert!(matches!(answer.outcome, Outcome::Refused(Refusal::NoRoom)));
        assert_eq!(answer.passed, [("mac".to_owned(), Reason::NoPc)]);
    }
    p.step(is("pc", machine(8192)));
    let out = p.step(ask(5, "b", sata));
    assert!(matches!(&answers(&out)[0].outcome, Outcome::Placed { host } if host == "pc"));
}

#[test]
fn vm_migrate_moves_shared_vm_and_refuses_local_or_pinned() {
    let mut p = Placement::new();
    for (host, mem) in [("a", 16_384), ("b", 8192), ("c", 4096)] {
        p.step(Input::Machine {
            host: host.to_owned(),
            facts: Some(machine(mem)),
        });
    }
    // 1. Local-disk VM cannot migrate.
    let local_vm =
        json!({"vcpus": 1, "memory_mib": 1024, "disks": [{"size_gib": 1, "boot": true}]});
    let out = p.step(decision(1, "local-vm", "ninelives:vm/create@1", local_vm));
    assert!(matches!(&answers(&out)[0].outcome, Outcome::Placed { host } if host == "a"));
    let out = p.step(decision(2, "local-vm", MIGRATE, json!({})));
    assert!(matches!(
        &answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NotOffered(why)) if why.contains("local disk")
    ));

    // 2. Replicated (2-copy) volume with current copies on `a` and `b`, attached to `ha-vm`.
    let out = p.step(decision(
        3,
        "ha-disk",
        "ninelives:volume/create@1",
        json!({"size_gib": 1, "copies": 2}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Made { host: None });
    p.step(Input::Copies {
        id: "v3".to_owned(),
        copies: Some(Copied {
            placed: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            hosts: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        }),
    });
    let repl_vm = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "disks": [{"volume": "ha-disk", "boot": true}]
    });
    let out = p.step(decision(4, "ha-vm", "ninelives:vm/create@1", repl_vm));
    assert!(matches!(&answers(&out)[0].outcome, Outcome::Placed { host } if host == "a"));

    // Drain plan on `a` classifies `ha-vm` as migratable and `local-vm` as blocked.
    let plan = p.drain_plan("a");
    assert_eq!(plan.migratable, vec!["ha-vm".to_owned()]);
    assert_eq!(plan.blocked.len(), 1);
    assert_eq!(plan.blocked[0].0, "local-vm");

    // Migrating to `c` (no current copy of v3) is refused with NoRoom.
    let out = p.step(decision(5, "ha-vm", MIGRATE, json!({"to": "c"})));
    assert!(matches!(
        &answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NoRoom)
    ));

    // Migrating to `a` (same host) is refused cleanly.
    let out = p.step(decision(6, "ha-vm", MIGRATE, json!({"to": "a"})));
    assert!(matches!(
        &answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NotOffered(_))
    ));

    // Automatic target selection picks `b` (the only peer with a current copy),
    // bumps `vm.start`, emits `Output::Start` for `v3` on `b`, and updates `ha/ha-vm`.
    let old_start = p.vms["ha-vm"].start;
    let out = p.step(decision(7, "ha-vm", MIGRATE, json!({})));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Migrating {
            from: "a".to_owned(),
            to: "b".to_owned(),
        }
    );
    assert_eq!(p.vms["ha-vm"].host, "b");
    assert!(p.vms["ha-vm"].start > old_start);
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Start { id, number, machine }
            if id == "v3" && *number == p.vms["ha-vm"].start && machine == "b"
    )));

    // Pinned VM cannot migrate.
    p.step(decision(
        8,
        "pin-disk",
        "ninelives:volume/create@1",
        json!({"size_gib": 1, "copies": 2}),
    ));
    p.step(Input::Copies {
        id: "v8".to_owned(),
        copies: Some(Copied {
            placed: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            hosts: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        }),
    });
    let pinned = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "machine": "b",
        "disks": [{"volume": "pin-disk", "boot": true}]
    });
    p.step(decision(9, "pinned-vm", "ninelives:vm/create@1", pinned));
    let out = p.step(decision(10, "pinned-vm", MIGRATE, json!({})));
    assert!(matches!(
        &answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NotOffered(why)) if why.contains("pinned")
    ));
}

#[test]
fn container_app_vm_places_shared_image_disks_and_app_description() {
    let mut p = cluster();
    let runner_id = "1111111111111111111111111111111111111111111111111111111111111111";
    let bao_id = "2222222222222222222222222222222222222222222222222222222222222222";
    p.step(Input::Image {
        name: "system/nl-runner".to_owned(),
        image: Some(Image {
            id: runner_id.to_owned(),
            length: 64 << 20,
            ready: true,
            disk: true,
        }),
    });
    p.step(Input::Image {
        name: "system/app-openbao".to_owned(),
        image: Some(Image {
            id: bao_id.to_owned(),
            length: 128 << 20,
            ready: true,
            disk: true,
        }),
    });

    let body = json!({
        "vcpus": 2,
        "memory_mib": 1024,
        "disks": [
            {"image": "system/nl-runner", "serial": "runner", "boot": true, "read_only": true},
            {"image": "system/app-openbao", "serial": "c0", "read_only": true},
            {"size_gib": 10, "name": "bao-data", "serial": "v-data"}
        ],
        "app": {
            "format": 1,
            "containers": [{
                "name": "openbao",
                "disk": "c0",
                "args": ["bao", "server", "-config=/bao/config"],
                "env": {"BAO_UI": "true"},
                "user": "100:1000",
                "dir": "/bao/data",
                "volumes": {"data": "/bao/data"},
                "check": {"http": 8200, "path": "/v1/sys/health", "every_s": 10}
            }],
            "volumes": ["data"],
            "generate": [],
            "answers": []
        }
    });

    let out = p.step(decision(1, "openbao-vault", "ninelives:vm/create@1", body));
    assert!(
        matches!(answers(&out)[0].outcome, Outcome::Placed { .. }),
        "{:?}",
        answers(&out)
    );
    // Only the persistent volume is tracked in vm.disks; shared read-only images create no volumes.
    assert_eq!(p.vms["openbao-vault"].disks, ["bao-data"]);
    assert_eq!(p.vms["openbao-vault"].rare.image_disks.len(), 2);

    // Mark vars & bao-data ready so vm_entry is emitted, and check Source::Image + spec.app.
    let host = p.vms["openbao-vault"].host.clone();
    let vars_id = p.vms["openbao-vault"].vars.clone();
    let data_id = p.vols["bao-data"].id.clone();
    p.step(volume(
        &host,
        &vars_id,
        Some(crate::VARS_BYTES),
        "openbao-vault",
    ));
    p.step(volume(
        &host,
        &data_id,
        Some(body::gib(10)),
        "openbao-vault",
    ));
    let entry_json: serde_json::Value =
        serde_json::from_str(&p.vm_entry_of("openbao-vault").unwrap()).unwrap();
    assert_eq!(entry_json["spec"]["disks"][0]["image"], runner_id);
    assert_eq!(entry_json["spec"]["disks"][0]["namespace"], "system");
    assert_eq!(entry_json["spec"]["disks"][0]["serial"], "runner");
    assert_eq!(entry_json["spec"]["disks"][0]["read_only"], true);
    assert_eq!(entry_json["spec"]["disks"][1]["image"], bao_id);
    assert_eq!(entry_json["spec"]["disks"][1]["serial"], "c0");
    assert_eq!(entry_json["spec"]["disks"][2]["serial"], "v-data");
    assert_eq!(entry_json["spec"]["app"]["format"], 1);
    assert_eq!(
        entry_json["spec"]["app"]["containers"][0]["name"],
        "openbao"
    );
}

#[test]
fn imported_vm_keeps_mac_provenance_and_refuses_duplicate_mac() {
    let mut p = cluster();
    p.step(image("default/import-shop-0", 1, 64 << 20));
    let body = json!({
        "vcpus": 2,
        "memory_mib": 2048,
        "firmware": "bios",
        "start": false,
        "disks": [{"size_gib": 1, "image": "default/import-shop-0", "bus": "scsi", "boot": true}],
        "nics": [{"network": "prod", "mac": "02:4e:00:00:00:01"}],
        "from": {
            "kind": "proxmox",
            "id": "104",
            "name": "shop",
            "taken": 1_798_146_240u64,
            "file": "vzdump-qemu-104.vma.zst"
        }
    });
    let out = p.step(decision(1, "shop", "ninelives:vm/create@1", body));
    assert!(
        matches!(answers(&out)[0].outcome, Outcome::Placed { .. }),
        "{:?}",
        answers(&out)
    );
    let host = p.vms["shop"].host.clone();
    let disk_id = p.vols["shop-disk0"].id.clone();
    let vars_id = p.vms["shop"].vars.clone();
    p.step(volume(&host, &disk_id, Some(body::gib(1)), "shop"));
    p.step(volume(&host, &vars_id, Some(crate::VARS_BYTES), "shop"));
    let entry: serde_json::Value = serde_json::from_str(&p.vm_entry_of("shop").unwrap()).unwrap();
    assert_eq!(entry["power"], "off");
    assert_eq!(entry["spec"]["firmware"], "bios");
    assert_eq!(entry["spec"]["disks"][0]["bus"], "scsi");
    assert_eq!(entry["spec"]["nics"][0]["mac"], "02:4e:00:00:00:01");

    // A second VM requesting the same MAC is refused with mac_used.
    let dup = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "disks": [{"size_gib": 1, "boot": true}],
        "nics": [{"network": "prod", "mac": "02:4e:00:00:00:01"}]
    });
    let out = p.step(decision(2, "shop-dup", "ninelives:vm/create@1", dup));
    assert!(
        matches!(
            &answers(&out)[0].outcome,
            Outcome::Refused(Refusal::MacUsed(mac)) if mac == "02:4e:00:00:00:01"
        ),
        "{:?}",
        answers(&out)
    );
    assert_eq!(Refusal::MacUsed("x".to_owned()).word(), "mac_used");

    // Auto-allocated MACs start at 02:4e:00:00:00:00 and skip the custom 02:4e:00:00:00:01.
    let out = p.step(create(3, "auto-vm", 1024, 1));
    assert!(matches!(answers(&out)[0].outcome, Outcome::Placed { .. }));
    assert_eq!(p.vms["auto-vm"].nics[0].0, [0x02, 0x4e, 0, 0, 0, 0]);
    let out = p.step(create(6, "auto-vm-2", 1024, 1));
    assert!(matches!(answers(&out)[0].outcome, Outcome::Placed { .. }));
    assert_eq!(p.vms["auto-vm-2"].nics[0].0, [0x02, 0x4e, 0, 0, 0, 2]);

    // Reconfiguring the imported VM keeps its custom MAC and provenance.
    let reconf = json!({
        "vcpus": 4,
        "memory_mib": 2048,
        "firmware": "bios",
        "disks": [{"volume": "shop-disk0", "bus": "scsi", "boot": true}],
        "nics": [{"network": "prod", "mac": "02:4e:00:00:00:01"}],
        "from": {
            "kind": "proxmox",
            "id": "104",
            "name": "shop",
            "taken": 1_798_146_240u64,
            "file": "vzdump-qemu-104.vma.zst"
        }
    });
    let out = p.step(decision(4, "shop", "ninelives:vm/reconfigure@1", reconf));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    assert_eq!(p.vms["shop"].nics[0].0, [0x02, 0x4e, 0, 0, 0, 1]);
    assert_eq!(p.vms["shop"].need().vcpus, 4);

    // An isolated trying copy keeps the source MAC on its copy VLAN and does not
    // block reconfiguring the original VM.
    let copy_body = json!({
        "ends": 2_000_000_000u64,
        "vms": {"shop-stage": {"of": "shop"}}
    });
    let out = p.step(decision(5, "stage-1", "ninelives:vm/copy@1", copy_body));
    assert!(
        matches!(answers(&out)[0].outcome, Outcome::Copying { .. }),
        "{:?}",
        answers(&out)
    );
    assert_eq!(p.vms["shop-stage"].nics[0].0, [0x02, 0x4e, 0, 0, 0, 1]);
    let reconf2 = json!({
        "vcpus": 2,
        "memory_mib": 2048,
        "firmware": "bios",
        "disks": [{"volume": "shop-disk0", "bus": "scsi", "boot": true}],
        "nics": [{"network": "prod", "mac": "02:4e:00:00:00:01"}],
        "from": {
            "kind": "proxmox",
            "id": "104",
            "name": "shop",
            "taken": 1_798_146_240u64,
            "file": "vzdump-qemu-104.vma.zst"
        }
    });
    let out = p.step(decision(7, "shop", "ninelives:vm/reconfigure@1", reconf2));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
}

#[test]
fn live_migration_coordination_handover_and_rollback() {
    let mut p = Placement::new();
    for (host, mem, addr) in [("a", 16_384, "10.0.0.1:7440"), ("b", 8192, "10.0.0.2:7440")] {
        let mut facts = machine(mem);
        facts.migrate_addr = Some(addr.to_owned());
        p.step(Input::Machine {
            host: host.to_owned(),
            facts: Some(facts),
        });
    }

    // Create a replicated 2-copy volume and a running VM on `a`.
    p.step(decision(
        1,
        "ha-disk",
        "ninelives:volume/create@1",
        json!({"size_gib": 1, "copies": 2}),
    ));
    p.step(Input::Copies {
        id: "v1".to_owned(),
        copies: Some(Copied {
            placed: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            hosts: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        }),
    });
    let repl_vm = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "disks": [{"volume": "ha-disk", "boot": true}]
    });
    let out = p.step(decision(2, "ha-vm", "ninelives:vm/create@1", repl_vm));
    assert!(matches!(&answers(&out)[0].outcome, Outcome::Placed { host } if host == "a"));

    // Mark vars volume ready so the VM is written and live on `a`.
    let vars_id = p.vms["ha-vm"].vars.clone();
    p.step(volume("a", &vars_id, Some(crate::VARS_BYTES), "ha-vm"));
    assert!(p.vms["ha-vm"].written.is_some());

    // Migrate `ha-vm` from `a` to `b`.
    let out = p.step(decision(3, "ha-vm", MIGRATE, json!({"to": "b"})));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Migrating {
            from: "a".to_owned(),
            to: "b".to_owned(),
        }
    );
    let mig_start = p.vms["ha-vm"].start;

    // Coordination desired entries are emitted for both source (`a`) and target (`b`).
    let desired_map: BTreeMap<String, Option<serde_json::Value>> = out
        .iter()
        .filter_map(|o| match o {
            Output::Desired { key, value } => Some((
                key.clone(),
                value.as_ref().map(|v| serde_json::from_slice(v).unwrap()),
            )),
            _ => None,
        })
        .collect();
    let src_entry = desired_map[&crate::migrate_key("ha-vm", "a")]
        .as_ref()
        .unwrap();
    assert_eq!(src_entry["role"], "source");
    assert_eq!(src_entry["from"], "a");
    assert_eq!(src_entry["to"], "b");
    assert_eq!(src_entry["start"], mig_start);
    assert_eq!(src_entry["target_addr"], "10.0.0.2:7440");

    let dst_entry = desired_map[&crate::migrate_key("ha-vm", "b")]
        .as_ref()
        .unwrap();
    assert_eq!(dst_entry["role"], "target");
    assert_eq!(dst_entry["from"], "a");
    assert_eq!(dst_entry["to"], "b");
    assert_eq!(dst_entry["start"], mig_start);
    assert_eq!(dst_entry["target_addr"], "10.0.0.2:7440");

    // Both host lists advertise the migration resource.
    assert_eq!(
        desired_map["vm-qemu.host.a"].as_ref().unwrap()["migrations"],
        json!(["ha-vm.a"])
    );
    assert_eq!(
        desired_map["vm-qemu.host.b"].as_ref().unwrap()["migrations"],
        json!(["ha-vm.b"])
    );

    // Whereabouts reports `migrating_from: Some("a")`.
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Where { vm, at: Some(w) }
            if vm == "ha-vm" && w.host == "b" && w.migrating_from.as_deref() == Some("a")
    )));
    whole(&p);

    // Once target's UEFI vars volume is ready, the VM desired entry carries the
    // `migration` block so target spawns QEMU with `-incoming defer`.
    p.step(volume("b", &vars_id, Some(crate::VARS_BYTES), "ha-vm"));
    let vm_entry: serde_json::Value =
        serde_json::from_str(&p.vm_entry_of("ha-vm").unwrap()).unwrap();
    assert_eq!(vm_entry["migration"]["from"], "a");
    assert_eq!(vm_entry["migration"]["to"], "b");
    assert_eq!(vm_entry["migration"]["start"], mig_start);
    assert_eq!(vm_entry["migration"]["target_addr"], "10.0.0.2:7440");
    whole(&p);

    // A second concurrent migrate request is refused while the first is in flight.
    let out = p.step(decision(4, "ha-vm", MIGRATE, json!({"to": "a"})));
    assert!(matches!(
        &answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NotOffered(why)) if why.contains("already migrating")
    ));

    // Source reporting Completed (or target reporting a stale start) does NOT clear migration.
    let out = p.step(Input::Migrated {
        vm: "ha-vm".to_owned(),
        host: "a".to_owned(),
        start: mig_start,
        said: crate::MigrationSaid::Completed,
    });
    assert!(out.is_empty());
    assert!(p.vms["ha-vm"].rare.migration.is_some());

    let out = p.step(Input::Migrated {
        vm: "ha-vm".to_owned(),
        host: "b".to_owned(),
        start: mig_start - 1,
        said: crate::MigrationSaid::Completed,
    });
    assert!(out.is_empty());
    assert!(p.vms["ha-vm"].rare.migration.is_some());

    // Target reporting Completed for the current start clears migration state cleanly.
    let out = p.step(Input::Migrated {
        vm: "ha-vm".to_owned(),
        host: "b".to_owned(),
        start: mig_start,
        said: crate::MigrationSaid::Completed,
    });
    assert!(p.vms["ha-vm"].rare.migration.is_none());
    assert_eq!(p.vms["ha-vm"].host, "b");
    let retracted: BTreeMap<String, bool> = out
        .iter()
        .filter_map(|o| match o {
            Output::Desired { key, value } => Some((key.clone(), value.is_none())),
            _ => None,
        })
        .collect();
    assert_eq!(
        retracted.get(&crate::migrate_key("ha-vm", "a")),
        Some(&true)
    );
    assert_eq!(
        retracted.get(&crate::migrate_key("ha-vm", "b")),
        Some(&true)
    );
    let vm_entry: serde_json::Value =
        serde_json::from_str(&p.vm_entry_of("ha-vm").unwrap()).unwrap();
    assert!(vm_entry.get("migration").is_none());
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Where { vm, at: Some(w) }
            if vm == "ha-vm" && w.host == "b" && w.migrating_from.is_none()
    )));
    whole(&p);

    // Now migrate back from `b` to `a`, and fail mid-flight -> rolls back to `b` with bumped start.
    let out = p.step(decision(5, "ha-vm", MIGRATE, json!({"to": "a"})));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Migrating {
            from: "b".to_owned(),
            to: "a".to_owned(),
        }
    );
    let second_start = p.vms["ha-vm"].start;
    assert_eq!(p.vms["ha-vm"].host, "a");
    let out = p.step(Input::Migrated {
        vm: "ha-vm".to_owned(),
        host: "b".to_owned(),
        start: second_start,
        said: crate::MigrationSaid::Failed("transport reset".to_owned()),
    });
    assert!(p.vms["ha-vm"].rare.migration.is_none());
    assert_eq!(p.vms["ha-vm"].host, "b");
    assert!(p.vms["ha-vm"].start > second_start);
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Start { id, number, machine }
            if id == "v1" && *number == p.vms["ha-vm"].start && machine == "b"
    )));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Where { vm, at: Some(w) }
            if vm == "ha-vm" && w.host == "b" && w.migrating_from.is_none()
    )));
    whole(&p);
}
