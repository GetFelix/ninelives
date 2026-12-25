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
        name: name.to_owned(),
        action: action(kind, &body).unwrap(),
    }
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

/// storage-local on `host` reports the volume at `length`.
fn volume(host: &str, id: &str, length: Option<u64>) -> Input {
    Input::Volume {
        host: host.to_owned(),
        id: id.to_owned(),
        length,
    }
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
                "storage-local.volume.v1a-vars",
                Some(
                    json!({"format": 1, "host": "pve-2", "owner": "web-1", "length": crate::VARS_BYTES})
                )
            ),
            (
                "storage-local.volume.v1a-d0",
                Some(
                    json!({"format": 1, "host": "pve-2", "owner": "web-1", "length": 20u64 << 30})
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
    // The VM's entry waits for its volumes.
    assert!(
        p.step(volume("pve-2", "v1a-vars", Some(crate::VARS_BYTES)))
            .is_empty()
    );
    // A volume reported on another machine is not its.
    assert!(p.step(volume("pve-1", "v1a-d0", Some(20 << 30))).is_empty());
    let out = p.step(volume("pve-2", "v1a-d0", Some(20 << 30)));
    assert_eq!(
        desired(&out),
        [
            (
                "vm-qemu.vm.web-1",
                Some(json!({"format": 1, "power": "on", "spec": {
                    "vcpus": 2, "memory_mib": 2048, "vars": "v1a-vars",
                    "disks": [{"volume": "v1a-d0", "serial": "d0", "read_only": false, "boot": true}],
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
    let d = desired(&out);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].1.as_ref().unwrap()["power"], "off");
    let out = p.step(decision(0x21, "web-1", "ninelives:vm/start@1", json!({})));
    assert_eq!(desired(&out)[0].1.as_ref().unwrap()["power"], "on");

    // Deleted: off its machine at once, its volumes only once vm-qemu
    // says nothing of it is left there, and done once they are gone.
    let out = p.step(decision(
        0x30,
        "web-1",
        "ninelives:vm/delete@1",
        json!({"volumes": "delete"}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleting);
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
        desired(&p.step(volume("pve-2", "v1a-vars", None))),
        [(
            "storage-local.host.pve-2",
            Some(json!({"format": 1, "volumes": ["v1a-d0"]}))
        )]
    );
    let out = p.step(volume("pve-2", "v1a-d0", None));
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
    let refused = |p: &mut Placement, input| answers(&p.step(input))[0].outcome.clone();
    assert_eq!(
        refused(&mut p, create(2, "web-1", 2048, 20)),
        Outcome::Refused(Refusal::Exists)
    );
    assert_eq!(
        refused(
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
        refused(&mut p, unknown_network),
        Outcome::Refused(Refusal::NoNetwork("dev".to_owned()))
    );
    let bad = Input::Decision {
        cause: cause(5),
        name: "db".to_owned(),
        action: action("ninelives:vm/create@1", &json!({"vcpus": 0})).unwrap(),
    };
    assert!(matches!(
        refused(&mut p, bad),
        Outcome::Refused(Refusal::Body(_))
    ));
    // Another type is not this controller's.
    assert!(action("ninelives:node/reboot@1", &json!({})).is_none());
    // A reconfigure may grow and add, never shrink or remove.
    let reconf = |offset, disks| {
        decision(
            offset,
            "web-1",
            "ninelives:vm/reconfigure@1",
            json!({"vcpus": 2, "memory_mib": 2048, "disks": disks, "nics": [{"network": "prod"}]}),
        )
    };
    assert_eq!(
        refused(&mut p, reconf(6, json!([{"size_gib": 10, "boot": true}]))),
        Outcome::Refused(Refusal::Shrink(0))
    );
    // Nor fill a disk again from another image.
    let filled = json!([{"size_gib": 20, "boot": true, "image": "library/debian"}]);
    assert_eq!(
        refused(&mut p, reconf(6, filled)),
        Outcome::Refused(Refusal::Image(0))
    );
    p.step(decision(
        7,
        "web-1",
        "ninelives:vm/delete@1",
        json!({"volumes": "delete"}),
    ));
    assert_eq!(
        refused(
            &mut p,
            decision(8, "web-1", "ninelives:vm/start@1", json!({}))
        ),
        Outcome::Refused(Refusal::Deleting)
    );
    assert_eq!(
        refused(&mut p, create(9, "web-1", 2048, 20)),
        Outcome::Refused(Refusal::Exists)
    );
}

#[test]
fn a_reconfigure_waits_for_its_grown_disks_and_stays_on_its_machine() {
    let mut p = cluster();
    p.step(create(1, "web-1", 2048, 20));
    p.step(volume("pve-2", "v1-vars", Some(crate::VARS_BYTES)));
    p.step(volume("pve-2", "v1-d0", Some(20 << 30)));
    let out = p.step(decision(
        2,
        "web-1",
        "ninelives:vm/reconfigure@1",
        json!({"vcpus": 4, "memory_mib": 4096,
               "disks": [{"size_gib": 40, "boot": true}, {"size_gib": 5}],
               "nics": [{"network": "prod"}, {"network": "prod"}]}),
    ));
    assert_eq!(answers(&out)[0].outcome, Outcome::Changed);
    let d = desired(&out);
    assert_eq!(d.len(), 3, "the grown disk, the new one and the list");
    assert_eq!(d[0].0, "storage-local.volume.v1-d0");
    assert_eq!(d[1].0, "storage-local.volume.v1-d1");
    assert_eq!(
        d[2],
        (
            "storage-local.host.pve-2",
            Some(json!({"format": 1, "volumes": ["v1-d0", "v1-d1", "v1-vars"]}))
        )
    );
    // The second NIC gets the next MAC; the first keeps its own.
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Nics { nics: Some(n), .. }
        if n.len() == 2 && n[0].mac == [2, 0x4e, 0, 0, 0, 0] && n[1].mac == [2, 0x4e, 0, 0, 0, 1]))
    );
    // Not before both are there at their sizes, but for its power: a stop
    // does not wait for a disk, and a start after it neither.
    assert!(p.step(volume("pve-2", "v1-d0", Some(40 << 30))).is_empty());
    for (offset, kind, body, power) in [
        (3, "ninelives:vm/stop@1", json!({"how": "clean"}), "off"),
        (4, "ninelives:vm/start@1", json!({}), "on"),
    ] {
        let out = p.step(decision(offset, "web-1", kind, body));
        let d = desired(&out);
        assert_eq!(d.len(), 1);
        let entry = d[0].1.as_ref().unwrap();
        assert_eq!(
            (d[0].0, &entry["power"]),
            ("vm-qemu.vm.web-1", &json!(power))
        );
        assert_eq!(entry["spec"]["memory_mib"], 2048);
        assert_eq!(entry["spec"]["disks"].as_array().unwrap().len(), 1);
    }
    let out = p.step(volume("pve-2", "v1-d1", Some(5 << 30)));
    let d = desired(&out);
    assert_eq!(d[0].0, "vm-qemu.vm.web-1");
    assert_eq!(d[0].1.as_ref().unwrap()["spec"]["memory_mib"], 4096);
    // More than its machine has left: refused, never moved.
    let out = p.step(decision(
        5,
        "web-1",
        "ninelives:vm/reconfigure@1",
        json!({"vcpus": 4, "memory_mib": 32_768, "disks": [{"size_gib": 40, "boot": true}, {"size_gib": 5}]}),
    ));
    assert!(matches!(
        answers(&out)[0].outcome,
        Outcome::Refused(Refusal::NoRoomHere(Reason::Memory { .. }))
    ));
    assert_eq!(p.host_of("web-1"), Some("pve-2"));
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

    // Kept volumes: the VM is done once vm-qemu lets go of it, and its
    // volumes still take their room.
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
    assert_eq!(
        answers(&out).len(),
        2,
        "deleting, then deleted: never written, never here"
    );
    assert_eq!(answers(&out)[1].outcome, Outcome::Deleted);
    assert!(
        desired(&out)
            .iter()
            .all(|(k, _)| !k.starts_with("storage-local"))
    );
    let out = p.step(create(3, "web-2", 2048, 20));
    assert!(matches!(answers(&out)[0].passed[0].1, Reason::Pool { .. }));
}

#[test]
fn the_same_inputs_write_the_same_desired_state() {
    let inputs = || {
        vec![
            create(1, "a", 1024, 1),
            create(2, "b", 4096, 2),
            volume("pve-2", "v1-vars", Some(crate::VARS_BYTES)),
            volume("pve-2", "v1-d0", Some(1 << 30)),
            decision(3, "a", "ninelives:vm/stop@1", json!({"how": "forced"})),
            create(4, "c", 2048, 3),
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
