#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::json;

use super::*;
use crate::pick::PLUGINS;

fn cause(offset: u64) -> Cause {
    Cause {
        stream: "wl.admission.out".to_owned(),
        offset,
    }
}

fn machine(memory_mib: u64) -> Machine {
    Machine {
        vcpus: 16,
        memory_mib,
        pool_bytes: 500 << 30,
        labels: BTreeSet::new(),
        plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
    }
}

fn decision(offset: u64, name: &str, kind: &str, body: serde_json::Value) -> Input {
    Input::Decision {
        cause: cause(offset),
        by: "ann".to_owned(),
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
        assert!(
            p.step(Input::Machine {
                host: host.to_owned(),
                facts: Some(machine(mem)),
            })
            .is_empty()
        );
    }
    p.step(Input::Network {
        name: "prod".to_owned(),
        vlan: Some(120),
    });
    p
}

fn answers(out: &[Output]) -> Vec<&Answer> {
    out.iter()
        .filter_map(|o| match o {
            Output::Answer(a) => Some(a),
            _ => None,
        })
        .collect()
}

fn desired(out: &[Output]) -> Vec<(&str, Option<serde_json::Value>)> {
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
    }
}

fn outcome(p: &mut Placement, input: Input) -> Outcome {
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
            network: "prod".to_owned()
        }])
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
    assert_eq!(
        made(&mut p, 3, "c", json!({"size_gib": 1, "copies": 2})),
        Outcome::Refused(Refusal::NotOffered("two copies"))
    );
    assert!(matches!(
        made(&mut p, 3, "c", json!({"size_gib": 1, "from": "a@before"})),
        Outcome::Refused(Refusal::NotOffered(_))
    ));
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
