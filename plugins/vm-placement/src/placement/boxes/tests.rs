#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeMap, VecDeque};

use serde_json::{Value, json};

use super::super::tests::{answers, decision, desired, image, machine, outcome};
use super::*;
use crate::placement::{Has, Input, Whose};

const CREATE: &str = "ninelives:vm/create@1";
const RECONFIGURE: &str = "ninelives:vm/reconfigure@1";
const VOLUME: &str = "ninelives:volume/create@1";

fn boxed_machine(memory_mib: u64) -> crate::pick::Machine {
    let mut m = machine(memory_mib);
    m.plugins.insert(PLUGIN.to_owned());
    m
}

fn add(offset: u64, name: &str, body: Value) -> Input {
    let mut add = decision(offset, name, "ninelives:storage/add@1", body);
    if let Input::Decision {
        action: Ok(super::super::Action::StorageAdd(_, files)),
        ..
    } = &mut add
    {
        *files = "0a1b2c3d".to_owned();
    }
    add
}

fn nas(offset: u64) -> Input {
    add(
        offset,
        "nas",
        json!({"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms"}),
    )
}

fn san(offset: u64, name: &str) -> Input {
    add(
        offset,
        name,
        json!({"kind": "iscsi", "address": "10.0.0.6", "target": "iqn.2026-12.org.example:vms",
            "user": "nl", "credential": "san-login"}),
    )
}

/// `a` and `b` with the service for storage boxes, and `c`, the largest,
/// without it.
fn cluster() -> Placement {
    let mut p = Placement::new();
    let mut c = machine(1 << 16);
    c.labels.insert("big".to_owned());
    for (host, facts) in [
        ("a", boxed_machine(16_384)),
        ("b", boxed_machine(8192)),
        ("c", c),
    ] {
        p.step(Input::Machine {
            host: host.to_owned(),
            facts: Some(facts),
        });
    }
    p
}

fn vm(offset: u64, name: &str, kind: &str, disks: Value) -> Input {
    let body = json!({"vcpus": 1, "memory_mib": 1024, "disks": disks});
    decision(offset, name, kind, body)
}

fn volume(offset: u64, name: &str, storage: Value) -> Input {
    decision(
        offset,
        name,
        VOLUME,
        json!({"size_gib": 10, "storage": storage}),
    )
}

fn said(host: &str, id: &str, start: u64, open: bool, length: Option<u64>) -> Input {
    Input::Boxed {
        host: host.to_owned(),
        id: id.to_owned(),
        said: BoxSaid {
            length,
            start,
            open,
            why: None,
        },
    }
}

fn why(p: &mut Placement, input: Input) -> String {
    match outcome(p, input) {
        Outcome::Refused(r) => r.word().to_owned(),
        other => panic!("{other:?}"),
    }
}

/// The variable store and any volume of storage-local's that `out` asks for is
/// there.
fn local(p: &mut Placement, out: &[Output]) -> Vec<Output> {
    let mut more = Vec::new();
    for (key, value) in desired(out) {
        if let (Some(id), Some(v)) = (key.strip_prefix("storage-local.volume."), value) {
            more.extend(p.step(Input::Volume {
                has: Has::default(),
                host: v["host"].as_str().unwrap().to_owned(),
                id: id.to_owned(),
                length: v["length"].as_u64(),
                owner: Some(v["owner"].as_str().unwrap().to_owned()),
                why: None,
            }));
        }
    }
    more
}

fn entry(out: &[Output], key: &str) -> Option<Value> {
    let all = desired(out);
    all.into_iter().rev().find(|(k, _)| *k == key)?.1
}

const GIB: u64 = 1 << 30;

#[test]
fn a_vm_with_its_disk_on_a_share() {
    let mut p = cluster();
    let out = p.step(nas(1));
    assert_eq!(answers(&out)[0].outcome, Outcome::Made { host: None });
    let shown = out.iter().find_map(|o| match o {
        Output::Storage { shown, .. } => shown.clone(),
        _ => None,
    });
    assert_eq!(shown.unwrap()["path"], "/volume1/vms");
    assert_eq!(why(&mut p, nas(2)), "storage_exists");
    let disks = json!([{"size_gib": 10, "boot": true, "storage": {"name": "nas"}}]);
    let out = p.step(vm(3, "web", CREATE, disks));
    // The largest machine doesn't run the service.
    let answer = answers(&out)[0];
    assert_eq!(
        answer.outcome,
        Outcome::Placed {
            host: "a".to_owned()
        }
    );
    assert_eq!(answer.passed, [("c".to_owned(), Reason::NoPlugin(PLUGIN))]);
    let e = entry(&out, "storage-box.volume.v3-d0").unwrap();
    let start = e["start"].as_u64().unwrap();
    assert_eq!(
        e,
        json!({"format": 1, "host": "a", "length": 10 * GIB, "start": start, "vm": "web",
            "at": {"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms", "user": 0,
                "group": 0, "file": "nl-0a1b2c3d-v3-d0.raw"}})
    );
    let list = json!({"format": 1, "volumes": ["v3-d0"]});
    assert_eq!(entry(&out, "storage-box.host.a"), Some(list));
    // storage-local has the variable store alone, and only its room is taken.
    let list = json!({"format": 1, "volumes": ["v3-vars"]});
    assert_eq!(entry(&out, "storage-local.host.a"), Some(list));
    assert_eq!(p.promised["a"].need.pool_bytes, crate::VARS_BYTES);
    let out = local(&mut p, &out);
    assert_eq!(entry(&out, "vm-qemu.vm.web"), None);
    // A report of no entry, or of another, isn't enough.
    for old in [0, start - 1] {
        let out = p.step(said("a", "v3-d0", old, false, Some(10 * GIB)));
        assert_eq!(entry(&out, "vm-qemu.vm.web"), None);
    }
    let out = p.step(said("a", "v3-d0", start, false, Some(10 * GIB)));
    let vm_entry = entry(&out, "vm-qemu.vm.web").unwrap();
    let disk = &vm_entry["spec"]["disks"][0];
    assert_eq!(
        (&disk["provider"], &disk["start"]),
        (&json!("storage-box"), &json!(start))
    );
    assert_eq!(
        why(
            &mut p,
            decision(4, "nas", "ninelives:storage/remove@1", json!({}))
        ),
        "storage_in_use"
    );
    // It goes with its VM, once the machine says so.
    let gone = json!({"volumes": "delete"});
    let out = p.step(decision(5, "web", "ninelives:vm/delete@1", gone));
    assert_eq!(entry(&out, "storage-box.volume.v3-d0"), None);
    let out = p.step(Input::Vm {
        host: "a".to_owned(),
        name: "web".to_owned(),
        here: false,
        why: None,
        guest_off: false,
    });
    let e = entry(&out, "storage-box.volume.v3-d0").unwrap();
    assert_eq!((&e["deleting"], e.get("vm")), (&json!(true), None));
    p.step(Input::Volume {
        has: Has::default(),
        host: "a".to_owned(),
        id: "v3-vars".to_owned(),
        length: None,
        owner: None,
        why: None,
    });
    let start = e["start"].as_u64().unwrap();
    // That it is gone, of an entry before, would be another volume's word.
    assert!(answers(&p.step(said("a", "v3-d0", start - 1, false, None))).is_empty());
    let out = p.step(said("a", "v3-d0", start, false, None));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleted);
    let all = desired(&out);
    assert!(all.contains(&("storage-box.volume.v3-d0", None)), "{all:?}");
    let list = json!({"format": 1, "volumes": []});
    assert_eq!(entry(&out, "storage-box.host.a"), Some(list));
    let removed = decision(6, "nas", "ninelives:storage/remove@1", json!({}));
    assert_eq!(outcome(&mut p, removed), Outcome::Deleted);
    assert_eq!(p.counts(), [3, 0, 0, 0]);
    assert!(p.promised.is_empty() && p.files.is_empty() && p.unplaced == 0);
}

#[test]
fn what_a_box_doesnt_take() {
    let mut p = cluster();
    p.step(nas(1));
    p.step(san(2, "san"));
    p.step(san(3, "same-san"));
    p.step(image("lib/debian", 1, GIB));
    assert_eq!(
        why(&mut p, volume(4, "x", json!({"name": "nope"}))),
        "no_storage"
    );
    assert_eq!(
        why(&mut p, volume(5, "x", json!({"name": "nas", "lun": 1}))),
        "lun"
    );
    assert_eq!(why(&mut p, volume(6, "x", json!({"name": "san"}))), "lun");
    let from = json!({"size_gib": 10, "image": "lib/debian", "storage": {"name": "nas"}});
    assert_eq!(why(&mut p, decision(7, "x", VOLUME, from)), "not_supported");
    let made = outcome(&mut p, volume(8, "db", json!({"name": "san", "lun": 3})));
    assert_eq!(made, Outcome::Made { host: None });
    // The same disk under the box's other name, and twice in one request.
    let taken = volume(9, "x", json!({"name": "same-san", "lun": 3}));
    assert_eq!(why(&mut p, taken), "lun_taken");
    let twice = json!([
        {"size_gib": 10, "boot": true, "storage": {"name": "san", "lun": 4}},
        {"size_gib": 10, "storage": {"name": "same-san", "lun": 4}}]);
    assert_eq!(why(&mut p, vm(10, "web", CREATE, twice)), "lun_taken");
    let big = json!({"vcpus": 1, "memory_mib": 1024, "on": ["big"],
        "disks": [{"volume": "db", "boot": true}]});
    assert_eq!(why(&mut p, decision(11, "web", CREATE, big)), "no_room");
    let on = json!([{"volume": "db", "boot": true}]);
    let out = p.step(vm(12, "web", CREATE, on));
    let e = entry(&out, "storage-box.volume.v8").unwrap();
    assert_eq!(
        e["at"],
        json!({"kind": "iscsi", "address": "10.0.0.6:3260", "target": "iqn.2026-12.org.example:vms",
            "lun": 3, "sign_in": {"user": "nl", "credential": "san-login"}})
    );
    // One that no machine ever saw to is gone at once.
    p.step(volume(13, "y", json!({"name": "nas"})));
    let delete = decision(14, "y", "ninelives:volume/delete@1", json!({}));
    assert_eq!(outcome(&mut p, delete), Outcome::Deleted);
}

/// The volume goes to its new VM's machine only once the one before says that
/// nothing there has it open or can open it.
#[test]
fn a_volume_that_moves() {
    let mut p = cluster();
    p.step(nas(1));
    p.step(volume(2, "data", json!({"name": "nas"})));
    let two = json!([{"size_gib": 1, "boot": true}, {"volume": "data"}]);
    let one = json!([{"volume": "web-disk0", "boot": true}]);
    let out = p.step(vm(3, "web", CREATE, two));
    let first = entry(&out, "storage-box.volume.v2").unwrap();
    assert_eq!(first["host"], "a");
    let start = first["start"].as_u64().unwrap();
    local(&mut p, &out);
    p.step(said("a", "v2", start, true, Some(10 * GIB)));
    // Taken from the running VM: nobody may open it, and it may be open yet.
    let out = p.step(vm(4, "web", RECONFIGURE, one));
    let e = entry(&out, "storage-box.volume.v2").unwrap();
    assert_eq!((&e["host"], e.get("vm")), (&json!("a"), None));
    let free = e["start"].as_u64().unwrap();
    assert!(free > start);
    // Its next VM goes to `b`, since `a` has a label less.
    p.machines
        .get_mut("b")
        .unwrap()
        .labels
        .insert("b".to_owned());
    let body = json!({"vcpus": 1, "memory_mib": 1024, "on": ["b"],
        "disks": [{"size_gib": 1, "boot": true}, {"volume": "data"}]});
    let out = p.step(decision(5, "db", CREATE, body));
    assert_eq!(entry(&out, "storage-box.volume.v2"), None);
    let says = "its disk data: a has yet to close it";
    assert_eq!(p.vms["db"].rare.says.as_deref(), Some(says));
    local(&mut p, &out);
    // What `a` said of the entry before doesn't count, nor what `b` says.
    for early in [
        said("a", "v2", start, false, Some(10 * GIB)),
        said("a", "v2", free, true, Some(10 * GIB)),
        said("b", "v2", free, false, Some(10 * GIB)),
    ] {
        assert_eq!(desired(&p.step(early)), []);
    }
    let out = p.step(said("a", "v2", free, false, Some(10 * GIB)));
    let e = entry(&out, "storage-box.volume.v2").unwrap();
    assert_eq!((&e["host"], &e["vm"]), (&json!("b"), &json!("db")));
    let list = |v: &[&str]| Some(json!({"format": 1, "volumes": v}));
    assert_eq!(entry(&out, "storage-box.host.a"), list(&[]));
    assert_eq!(entry(&out, "storage-box.host.b"), list(&["v2"]));
    assert_eq!(entry(&out, "vm-qemu.vm.db"), None);
    let start = e["start"].as_u64().unwrap();
    let out = p.step(said("b", "v2", start, false, Some(10 * GIB)));
    assert!(entry(&out, "vm-qemu.vm.db").is_some());
    // `b` is gone for good. Its VM is too, and the volume isn't.
    p.clocks.spoke("vm-qemu", 0);
    p.machines.remove("b");
    let out = p.step(decision(6, "b", super::super::FORGET, json!({})));
    let Outcome::Forgotten { vms, volumes } = &answers(&out)[0].outcome else {
        panic!("{out:?}");
    };
    assert_eq!(
        (vms.len(), volumes.contains(&"data".to_owned())),
        (1, false)
    );
    assert_eq!(p.volume("data").unwrap().host, None);
    // It is deleted by a machine that is up.
    let out = p.step(decision(7, "data", "ninelives:volume/delete@1", json!({})));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleting);
    let e = entry(&out, "storage-box.volume.v2").unwrap();
    assert_eq!((&e["host"], &e["deleting"]), (&json!("a"), &json!(true)));
    let start = e["start"].as_u64().unwrap();
    let out = p.step(said("a", "v2", start, false, None));
    assert_eq!(answers(&out)[0].outcome, Outcome::Deleted);
}

/// A machine's service, as nl-storage-box is: it reads what is written to it
/// late, and what it says is read late.
#[derive(Default)]
struct Service {
    /// What it is told and hasn't read yet, in order.
    told: VecDeque<(String, Option<Value>)>,
    entries: BTreeMap<String, Value>,
    list: Vec<String>,
    /// The disks open here, by volume, with their start.
    open: BTreeMap<String, u64>,
    says: VecDeque<Input>,
}

struct Lab {
    p: Placement,
    services: BTreeMap<String, Service>,
    seed: u64,
    offset: u64,
    moves: u32,
}

impl Lab {
    fn below(&mut self, n: u64) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed % n
    }

    fn some(&mut self, of: &[&str]) -> String {
        let i = self.below(of.len() as u64) as usize;
        of[i].to_owned()
    }

    fn step(&mut self, input: Input) {
        let mut out = self.p.step(input);
        // storage-local and the VM's own drivers are quick.
        loop {
            for (key, value) in desired(&out) {
                if let Some(host) = key.strip_prefix("storage-box.host.") {
                    self.services
                        .get_mut(host)
                        .unwrap()
                        .told
                        .push_back((key.to_owned(), value));
                } else if key.starts_with(BOXED) {
                    for s in self.services.values_mut() {
                        s.told.push_back((key.to_owned(), value.clone()));
                    }
                }
            }
            let mut more = local(&mut self.p, &out);
            for (key, value) in desired(&out) {
                if let (Some(id), None) = (key.strip_prefix("storage-local.volume."), &value) {
                    let on = self.p.files.get(id).cloned();
                    let on = on.and_then(|w| match w {
                        Whose::Volume(v) => self.p.vols.get(&v)?.host.clone(),
                        Whose::Vars(vm) => Some(self.p.vms.get(&vm)?.host.clone()),
                    });
                    more.extend(self.p.step(Input::Volume {
                        has: Has::default(),
                        host: on.unwrap_or_default(),
                        id: id.to_owned(),
                        length: None,
                        owner: None,
                        why: None,
                    }));
                }
            }
            if more.is_empty() {
                return;
            }
            out = more;
        }
    }

    /// One thing of the service on `host`.
    fn serve(&mut self, host: &str) {
        let what = self.below(6);
        let n = self.seed as usize;
        let s = self.services.get_mut(host).unwrap();
        match what {
            0 | 1 => {
                if let Some((key, value)) = s.told.pop_front() {
                    match (key.strip_prefix(BOXED), value) {
                        (Some(id), Some(v)) => drop(s.entries.insert(id.to_owned(), v)),
                        (Some(id), None) => drop(s.entries.remove(id)),
                        (None, v) => {
                            let v = v.unwrap();
                            let ids = v["volumes"].as_array().unwrap().iter();
                            s.list = ids.map(|i| i.as_str().unwrap().to_owned()).collect();
                        }
                    }
                }
            }
            // The VM driver asks for a disk, with the start that its entry has.
            2 => {
                let mine = s.entries.iter().filter(|(id, e)| {
                    e["host"] == host
                        && e.get("vm").is_some()
                        && e.get("deleting").is_none()
                        && s.list.contains(id)
                        && !s.open.contains_key(*id)
                });
                let mine: Vec<(String, u64)> = mine
                    .map(|(id, e)| (id.clone(), e["start"].as_u64().unwrap()))
                    .collect();
                if let Some((id, start)) = mine.get(n % mine.len().max(1)) {
                    s.open.insert(id.clone(), *start);
                }
            }
            // A guest goes on with its disk for long.
            3 if n.is_multiple_of(7) => {
                let id = s.open.keys().nth(n % s.open.len().max(1)).cloned();
                if let Some(id) = id {
                    s.open.remove(&id);
                }
            }
            // It says how each volume on its list is.
            _ => {
                for id in &s.list {
                    let Some(e) = s.entries.get(id).filter(|e| e["host"] == host) else {
                        continue;
                    };
                    let open = s.open.contains_key(id);
                    let gone = e.get("deleting").is_some() && !open;
                    let length = (!gone).then(|| e["length"].as_u64().unwrap());
                    let start = e["start"].as_u64().unwrap();
                    s.says.push_back(said(host, id, start, open, length));
                }
            }
        }
        // Whoever has it open is the only one, and nobody else can open it.
        let mut has: BTreeMap<&String, &String> = BTreeMap::new();
        for (host, s) in &self.services {
            for id in s.open.keys() {
                assert_eq!(has.insert(id, host), None, "{id} is open twice");
            }
        }
    }

    fn ask(&mut self) {
        self.offset += 1;
        let at = self.offset;
        let name = self.some(&["web", "db", "app"]);
        let volume = self.some(&["d1", "d2"]);
        let boot = json!({"volume": format!("{name}-boot"), "boot": true});
        let disks = match self.below(3) {
            0 => json!([boot]),
            1 => json!([boot, {"volume": volume}]),
            _ => json!([boot, {"volume": "d1"}, {"volume": "d2"}]),
        };
        let label = self.some(&["a", "b"]);
        let body = json!({"vcpus": 1, "memory_mib": 256, "disks": disks, "on": [label]});
        let input = match self.below(10) {
            0 => decision(at, &format!("{name}-boot"), VOLUME, json!({"size_gib": 1})),
            1 | 2 => super::super::tests::decision(
                at,
                &volume,
                VOLUME,
                json!({"size_gib": 10, "storage": {"name": "nas"}}),
            ),
            3 | 4 => decision(at, &name, CREATE, body),
            5 | 6 => decision(at, &name, RECONFIGURE, body),
            7 => {
                let volumes = self.some(&["keep", "delete"]);
                decision(
                    at,
                    &name,
                    "ninelives:vm/delete@1",
                    json!({"volumes": volumes}),
                )
            }
            8 if self.below(3) == 0 => {
                decision(at, &volume, "ninelives:volume/delete@1", json!({}))
            }
            _ => decision(
                at,
                &volume,
                "ninelives:volume/grow@1",
                json!({"size_gib": 11}),
            ),
        };
        self.step(input);
    }
}

/// Random requests, with every word read late: no volume is ever open on two
/// machines, and when all is quiet each is where its VM is.
#[test]
fn never_two_machines_at_once() {
    let (mut moved, mut ran) = (0, 0);
    for seed in 1..=60 {
        let mut p = Placement::new();
        for host in ["a", "b"] {
            let mut m = boxed_machine(1 << 20);
            m.labels.insert(host.to_owned());
            p.step(Input::Machine {
                host: host.to_owned(),
                facts: Some(m),
            });
        }
        let mut lab = Lab {
            p,
            services: ["a", "b"]
                .map(|h| (h.to_owned(), Service::default()))
                .into(),
            seed: seed * 0x9e37_79b9,
            offset: 1,
            moves: 0,
        };
        lab.step(nas(1));
        let mut last: BTreeMap<String, String> = BTreeMap::new();
        for round in 0..3000 {
            let quiet = round > 2400;
            match lab.below(8) {
                0 if !quiet => lab.ask(),
                0 | 1 => {
                    // vm-qemu says of a VM that is going that it is gone, once
                    // none of its disks is open.
                    let going = lab
                        .p
                        .vms
                        .iter()
                        .filter(|(_, v)| v.phase != super::super::Phase::Live);
                    let going: Vec<(String, String)> =
                        going.map(|(n, v)| (n.clone(), v.host.clone())).collect();
                    for (name, host) in going {
                        let ids: Vec<String> = lab.p.vms[&name]
                            .disks
                            .iter()
                            .filter_map(|d| Some(lab.p.vols.get(d)?.id.clone()))
                            .collect();
                        let s = lab.services.get_mut(&host).unwrap();
                        for id in ids {
                            s.open.remove(&id);
                        }
                        lab.step(Input::Vm {
                            host,
                            name,
                            here: false,
                            why: None,
                            guest_off: false,
                        });
                    }
                }
                2..=5 => {
                    let host = lab.some(&["a", "b"]);
                    lab.serve(&host);
                }
                _ => {
                    let host = lab.some(&["a", "b"]);
                    if let Some(says) = lab.services.get_mut(&host).unwrap().says.pop_front() {
                        lab.step(says);
                    }
                }
            }
            for (name, v) in &lab.p.vols {
                if let (Some(h), true) = (&v.host, v.rare.boxed.is_some())
                    && last
                        .insert(name.clone(), h.clone())
                        .is_some_and(|was| was != *h)
                {
                    lab.moves += 1;
                }
            }
        }
        for _ in 0..200 {
            for host in ["a", "b"] {
                let s = lab.services.get_mut(host).unwrap();
                // Nobody asks for a disk any more, and those open for nothing
                // are closed.
                s.open.clear();
                while !lab.services[host].told.is_empty() {
                    lab.serve(host);
                }
                lab.serve(host);
                while let Some(says) = lab.services.get_mut(host).unwrap().says.pop_front() {
                    lab.step(says);
                }
            }
        }
        for (name, v) in lab.p.vols.iter().filter(|(_, v)| v.rare.boxed.is_some()) {
            let Some(vm) = v.attached.as_ref().map(|vm| (vm, &lab.p.vms[vm])) else {
                continue;
            };
            assert_eq!(v.host.as_ref(), Some(&vm.1.host), "seed {seed}: {name}");
            assert!(v.rare.boxed.as_ref().unwrap().ready_for(vm.0).is_some());
            ran += 1;
        }
        moved += lab.moves;
    }
    assert!(moved > 50 && ran > 20, "{moved} moves, {ran} at the end");
}

/// A VM whose disk lives on a storage box emits `box-volume/<id>` listing all
/// machines running `nl-storage-box`, and fails over immediately when `vm-ha`
/// sends `Input::Moved` — bumping the volume's fencing epoch strictly above
/// any previous start without waiting for the lost machine to close it.
#[test]
fn a_boxed_vm_fails_over_on_ha_move_with_bumped_epoch() {
    let mut p = cluster();
    p.step(nas(1));
    let disks = json!([{"size_gib": 10, "boot": true, "storage": {"name": "nas"}}]);
    let out = p.step(vm(2, "web", CREATE, disks));
    assert_eq!(
        answers(&out)[0].outcome,
        Outcome::Placed {
            host: "a".to_owned()
        }
    );
    // `box-volume/v2-d0` lists the two storage-box machines (`a` and `b`), not `c`.
    let box_vol = out.iter().find_map(|o| match o {
        Output::BoxVolume { id, hosts } if id == "v2-d0" => Some(hosts.clone()),
        _ => None,
    });
    assert_eq!(
        box_vol,
        Some(Some(["a", "b"].into_iter().map(str::to_owned).collect()))
    );
    let e = entry(&out, "storage-box.volume.v2-d0").unwrap();
    let old_box_start = e["start"].as_u64().unwrap();
    local(&mut p, &out);
    let out = p.step(said("a", "v2-d0", old_box_start, true, Some(10 * GIB)));
    assert!(entry(&out, "vm-qemu.vm.web").is_some());

    // Machine `a` crashes while the disk is still open there. `vm-ha` moves
    // `web` to `b` at a higher VM start.
    let vm_start = p.vms["web"].start;
    let out = p.step(Input::Moved {
        vm: "web".to_owned(),
        number: vm_start + 1,
        machine: "b".to_owned(),
    });
    // Storage-box volume is immediately reassigned to `b` with a strictly
    // higher fencing epoch (> old_box_start), without waiting for `a` to close.
    let e = entry(&out, "storage-box.volume.v2-d0").unwrap();
    let new_box_start = e["start"].as_u64().unwrap();
    assert_eq!((&e["host"], &e["vm"]), (&json!("b"), &json!("web")));
    assert!(
        new_box_start > old_box_start,
        "new fencing epoch {new_box_start} must exceed old {old_box_start}"
    );
    assert_eq!(
        entry(&out, "storage-box.host.a"),
        Some(json!({"format": 1, "volumes": []}))
    );
    assert_eq!(
        entry(&out, "storage-box.host.b"),
        Some(json!({"format": 1, "volumes": ["v2-d0"]}))
    );

    // Once `b`'s storage-local creates vars and `b`'s storage-box confirms the
    // volume under `new_box_start`, `web` starts on `b` with that epoch!
    local(&mut p, &out);
    let out = p.step(said("b", "v2-d0", new_box_start, false, Some(10 * GIB)));
    let vm_entry = entry(&out, "vm-qemu.vm.web").unwrap();
    assert_eq!(p.vms["web"].host, "b");
    assert_eq!(
        entry(&out, "vm-qemu.host.b"),
        Some(json!({"format": 1, "vms": ["web"]}))
    );
    assert_eq!(vm_entry["spec"]["disks"][0]["start"], new_box_start);

    // Moving to `c` (which does NOT run `storage-box`) is refused/ignored.
    let bad = p.step(Input::Moved {
        vm: "web".to_owned(),
        number: vm_start + 10,
        machine: "c".to_owned(),
    });
    assert!(bad.is_empty());
    assert_eq!(p.vms["web"].host, "b");
}

#[test]
fn ceph_rbd_backend_placement_and_failover_epoch_bump() {
    let mut p = cluster();
    let ceph_box = add(
        1,
        "ceph-prod",
        json!({
            "kind": "ceph",
            "monitors": ["10.10.0.12:3300", "10.10.0.11:3300"],
            "osd_cidrs": ["10.10.0.0/24"],
            "pool": "vms",
            "rados_namespace": "prod",
            "user": "nl-vms",
            "credential": "ceph-vms",
            "encryption": "secure"
        }),
    );
    assert_eq!(outcome(&mut p, ceph_box), Outcome::Made { host: None });

    // A Ceph pool refuses --lun.
    assert_eq!(
        why(
            &mut p,
            volume(2, "bad-lun", json!({"name": "ceph-prod", "lun": 1}))
        ),
        "lun"
    );

    // Creating a VM with a Ceph disk places it on a storage-box host and emits
    // the expected `at` payload with canonical sorted monitors and sign_in.
    let out = p.step(vm(
        3,
        "pg",
        CREATE,
        json!([{"size_gib": 10, "boot": true, "storage": {"name": "ceph-prod"}}]),
    ));
    let e = entry(&out, "storage-box.volume.v3-d0").unwrap();
    let start_a = e["start"].as_u64().unwrap();
    assert_eq!(
        e["at"],
        json!({
            "kind": "ceph",
            "monitors": ["10.10.0.11:3300", "10.10.0.12:3300"],
            "osd_cidrs": ["10.10.0.0/24"],
            "osd_ports": {"min": 6800, "max": 7300},
            "pool": "vms",
            "rados_namespace": "prod",
            "image": "nl-0a1b2c3d-v3-d0",
            "sign_in": {"user": "nl-vms", "credential": "ceph-vms"},
            "encryption": "secure"
        })
    );
    assert_eq!(e["host"], "a");

    // Removing the backend while a volume uses it is refused.
    assert_eq!(
        why(
            &mut p,
            decision(4, "ceph-prod", "ninelives:storage/remove@1", json!({}))
        ),
        "storage_in_use"
    );

    // Bring VM online on `a`, then simulate HA failover to `b`.
    local(&mut p, &out);
    let out = p.step(said("a", "v3-d0", start_a, true, Some(10 * GIB)));
    assert!(entry(&out, "vm-qemu.vm.pg").is_some());

    let vm_start = p.vms["pg"].start;
    let out = p.step(Input::Moved {
        vm: "pg".to_owned(),
        number: vm_start + 1,
        machine: "b".to_owned(),
    });
    let e = entry(&out, "storage-box.volume.v3-d0").unwrap();
    let start_b = e["start"].as_u64().unwrap();
    assert_eq!(e["host"], "b");
    assert!(start_b > start_a);
}

#[test]
fn iscsi_backend_custom_initiator_removal_guard_and_failover_epoch_bump() {
    let mut p = cluster();
    let iscsi_box = add(
        1,
        "san-prod",
        json!({
            "kind": "iscsi",
            "address": "10.20.0.6",
            "port": 3261,
            "target": "iqn.2026-12.com.storage:prod-luns",
            "initiator": "iqn.2026-12.io.github.getfelix:cluster-prod",
            "user": "nl-san",
            "credential": "san-chap"
        }),
    );
    assert_eq!(outcome(&mut p, iscsi_box), Outcome::Made { host: None });

    let out = p.step(vm(
        2,
        "db",
        CREATE,
        json!([{"size_gib": 20, "boot": true, "storage": {"name": "san-prod", "lun": 7}}]),
    ));
    let e = entry(&out, "storage-box.volume.v2-d0").unwrap();
    let start_a = e["start"].as_u64().unwrap();
    assert_eq!(
        e["at"],
        json!({
            "kind": "iscsi",
            "address": "10.20.0.6:3261",
            "target": "iqn.2026-12.com.storage:prod-luns",
            "lun": 7,
            "initiator": "iqn.2026-12.io.github.getfelix:cluster-prod",
            "sign_in": {"user": "nl-san", "credential": "san-chap"}
        })
    );

    // Removing the iSCSI box while a volume exists on it is refused.
    assert_eq!(
        why(
            &mut p,
            decision(3, "san-prod", "ninelives:storage/remove@1", json!({}))
        ),
        "storage_in_use"
    );

    // Bring VM online on `a`, then fail over to `b` via vm-ha with strictly bumped epoch.
    local(&mut p, &out);
    let out = p.step(said("a", "v2-d0", start_a, true, Some(20 * GIB)));
    assert!(entry(&out, "vm-qemu.vm.db").is_some());

    let vm_start = p.vms["db"].start;
    let out = p.step(Input::Moved {
        vm: "db".to_owned(),
        number: vm_start + 1,
        machine: "b".to_owned(),
    });
    let e = entry(&out, "storage-box.volume.v2-d0").unwrap();
    let start_b = e["start"].as_u64().unwrap();
    assert_eq!(e["host"], "b");
    assert!(start_b > start_a);
}
