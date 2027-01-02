//! `vm-placement`'s module writes what its controller gives, does so again from
//! any snapshot, stays within felixd's limits in a large cluster, and makes a VM
//! with an address together with `ipam`'s.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../runtime.rs"]
mod runtime;

use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

use nl_vm_placement::controller::{
    Controller, DECISIONS, IMAGES, NETWORKS, NotTaken, Read, Settings, To, principal,
};
use runtime::{Limits, Module, Record, T, Taken, Workload, chance, run, step};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ann@laptop";
const SET: &[(&str, &str)] = &[("issuer", ISSUER)];

const COPY: &str = "vm-qemu.copy.";

fn module() -> &'static Module {
    static BUILT: OnceLock<Module> = OnceLock::new();
    BUILT.get_or_init(|| Module::build("nl-vm-placement-workload"))
}

fn asked(at: u64, by: &str, kind: &str, name: &str, body: Value) -> Record {
    let decision = json!({"format": 1, "request": at, "id": name, "requester": by,
        "reads": 14, "outcome": "granted", "type": format!("ninelives:{kind}@1"),
        "key": name, "body": body});
    Record {
        stream: DECISIONS,
        at: T + at,
        key: name.to_owned(),
        payload: decision.to_string(),
        publisher: None,
    }
}

fn network(name: &str, vlan: u16) -> Record {
    Record {
        stream: NETWORKS,
        at: T,
        key: format!("network/{name}"),
        payload: json!({"format": 1, "vlan": vlan, "subnet": "10.7.0.0/24",
            "gateway": "10.7.0.1", "dns": ["10.7.0.2"]})
        .to_string(),
        publisher: None,
    }
}

/// What `host`'s driver of the resource's plugin says of it.
fn said(host: &str, resource: &str, status: &Value) -> Record {
    let (stream, plugin) = if resource.starts_with("vm-qemu.") {
        ("obs.vm-qemu", "vm-qemu")
    } else if resource.starts_with("storage-box.") {
        ("obs.storage-box", "storage-box")
    } else {
        ("obs.storage-local", "storage-local")
    };
    Record {
        stream,
        at: T,
        key: resource.to_owned(),
        payload: json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": status, "acted_on": 1, "epoch": 1, "host": host}}})
        .to_string(),
        publisher: principal(ISSUER, host, INC, plugin),
    }
}

/// `host` says what it has.
fn machine(host: &str, vcpus: u32, mib: u64) -> [Record; 2] {
    let vms = json!({"incarnation": INC, "vcpus": vcpus, "memory_mib": mib, "labels": ["ssd"]});
    let volumes = json!({"incarnation": INC, "pool_bytes": 8u64 << 40});
    [
        said(host, &format!("vm-qemu.host.{host}"), &vms),
        said(host, &format!("storage-local.host.{host}"), &volumes),
    ]
}

/// The drivers of every machine, which report what they are told to have.
#[derive(Default)]
struct Drivers {
    /// Where each resource is.
    on: BTreeMap<String, String>,
    say: VecDeque<Record>,
    /// The card that ipam last leased an address to, by its VM.
    leased: BTreeMap<String, String>,
}

/// ipam's lease of an address to the VM's first card.
fn lease(vm: &str, mac: &str) -> Record {
    let last = mac.bytes().fold(0, u8::wrapping_add).max(10);
    Record {
        stream: NETWORKS,
        at: T,
        key: format!("lease/{vm}/0"),
        payload: json!({"format": 1, "mac": mac, "address": format!("10.7.0.{last}")}).to_string(),
        publisher: None,
    }
}

/// `host` runs the service for storage boxes.
fn reaches_boxes(host: &str) -> Record {
    let boxes = json!({"incarnation": INC, "kinds": ["nfs", "iscsi"]});
    said(host, &format!("storage-box.host.{host}"), &boxes)
}

impl Drivers {
    /// ipam's leases, for a run without it: one for each new first card.
    fn lease(&mut self, out: &[(String, String, String)]) {
        for (_, key, value) in out {
            let entry: Value = serde_json::from_str(value).unwrap_or_default();
            if let Some(vm) = key.strip_prefix("vm-qemu.vm.")
                && let Some(mac) = entry["spec"]["nics"][0]["mac"].as_str()
                && self.leased.insert(vm.to_owned(), mac.to_owned()).as_deref() != Some(mac)
            {
                self.say.push_back(lease(vm, mac));
            }
        }
    }

    fn told(&mut self, out: &[(String, String, String)]) {
        for (_, vm, at) in out.iter().filter(|(_, k, _)| k.starts_with("vm/")) {
            if let Ok(at) = serde_json::from_str::<Value>(at) {
                let vm = vm.replacen("vm/", "vm-qemu.vm.", 1);
                self.on.insert(vm, at["host"].as_str().unwrap().to_owned());
            }
        }
        for (name, key, value) in out {
            if name != "desired" || key.contains(".host.") {
                continue;
            }
            let value: Option<Value> = serde_json::from_str(value).ok();
            if let Some(host) = value.as_ref().and_then(|v| v["host"].as_str()) {
                self.on.insert(key.clone(), host.to_owned());
            }
            if let Some((_, host)) = key.strip_prefix(COPY).and_then(|k| k.split_once('.')) {
                self.on.insert(key.clone(), host.to_owned());
            }
            // Of a copy that was given up: nothing was ever written of it.
            let Some(on) = self.on.get(key) else {
                continue;
            };
            let status = match (value, key.starts_with("vm-qemu.")) {
                (Some(v), _) if key.starts_with(COPY) => match v["do"].as_str().unwrap() {
                    "ready" => json!({"state": "ready", "here": true}),
                    "clone" => json!({"state": "cloned", "here": true}),
                    _ => json!({"state": "done", "still_ms": 8, "here": true}),
                },
                (None, _) if key.starts_with(COPY) => json!({"state": "new", "here": false}),
                (v, true) => json!({"state": "running", "here": v.is_some()}),
                (v, false) if key.starts_with("storage-box.") => {
                    // Its entry stays until it is gone.
                    let Some(v) = v else { continue };
                    let state = ["present", "deleted"][usize::from(v.get("deleting").is_some())];
                    json!({"state": state, "length": v["length"], "start": v["start"],
                        "open": false})
                }
                (Some(v), false) => {
                    json!({"state": "present", "length": v["length"], "owner": v["owner"],
                        "snapshots": v["snapshots"], "rolled": v["roll_back"]["number"]})
                }
                (None, false) => json!({"state": "deleted"}),
            };
            self.say.push_back(said(on, key, &status));
        }
    }
}

fn native(controller: &mut Controller, settings: &Settings, offset: u64, r: &Record) -> Taken {
    let read = Read {
        stream: r.stream,
        offset,
        key: r.key.as_bytes(),
        payload: r.payload.as_bytes(),
        publisher: r.publisher.as_deref(),
        at_ms: r.at,
    };
    match controller.step(settings, read) {
        Ok(out) => Ok(out
            .into_iter()
            .map(|w| {
                let name = match w.to {
                    To::Desired => "desired",
                    To::Out => "out",
                    To::Answers => "answers",
                };
                let value = String::from_utf8(w.value.unwrap_or_default()).unwrap();
                (name.to_owned(), w.key, value)
            })
            .collect()),
        Err(NotTaken::Unreadable(why)) => Err(why.to_owned()),
        Err(NotTaken::Input(stream)) => panic!("{stream}"),
    }
}

fn nas() -> Value {
    json!({"kind": "nfs", "address": "10.0.0.5", "path": "/vms", "user": 1000})
}

/// A request of ann's or ben's about one of a few VMs and volumes.
fn request(at: u64, roll: &mut impl FnMut(u64) -> u64) -> Record {
    let by = ["p:ann", "p:ann", "p:ben"][usize::try_from(roll(3)).unwrap()];
    let (vm, volume) = (format!("vm{}", roll(8)), format!("d{}", roll(6)));
    if roll(40) == 0 {
        let body = json!({"boot": "x", "deadline": T / 1000 + at * 10 + 60});
        return asked(at, by, "node/reboot", "b", body);
    }
    if roll(20) == 0 {
        let what = ["vms", "volumes_gib"][usize::try_from(roll(2)).unwrap()];
        return match roll(3) {
            0 => asked(
                at,
                by,
                "quota/set",
                "everyone",
                json!({ what: 2 + roll(6) }),
            ),
            _ => asked(at, by, "quota/delete", "everyone", json!({})),
        };
    }
    // Late, since a machine that is gone for good isn't heard again.
    if at > 900 && at.is_multiple_of(20) {
        let host = ["a", "b", "c"][at as usize / 20 % 3];
        return asked(at, by, "node/forget", host, json!({}));
    }
    // An operator's labels over a machine's image's: set, taken away, or back
    // to the image's word, which decides where a VM that asks for ssd goes.
    if at % 23 == 7 {
        let n = at as usize / 23;
        let host = ["a", "b", "c", "z"][n % 4];
        let say = [json!(true), json!(false), Value::Null][n / 4 % 3].clone();
        let label = ["ssd", "gpu"][n / 12 % 2];
        return asked(
            at,
            by,
            "machine/labels",
            host,
            json!({"labels": {label: say}}),
        );
    }
    let mut nics = json!([{"network": "prod"}, {"network": "lab"}]);
    if roll(3) == 0 {
        nics[0]["address"] = json!(format!("10.0.0.{}", 5 + roll(3)));
    }
    let bus = ["virtio", "scsi", "sata"][at as usize % 3];
    match roll(17) {
        0..=2 => {
            let mut body = json!({"vcpus": 1 + roll(4), "memory_mib": 1024, "nics": nics,
                "disks": [{"size_gib": 1, "boot": true}, {"size_gib": 2}],
                "cloud_init": {"user": "ann", "ssh_keys": [KEY]}});
            // Now and then an imported system's: BIOS, SCSI and SATA, left off.
            if roll(3) == 0 {
                body["firmware"] = json!("bios");
                body["start"] = json!(false);
                body["disks"][0]["bus"] = json!("scsi");
                body["disks"][1]["bus"] = json!("sata");
            }
            // And a second disk on a storage box.
            if at.is_multiple_of(6) {
                body["disks"][1]["storage"] = json!({"name": "nas"});
            }
            asked(at, by, "vm/create", &vm, body)
        }
        3 | 4 => {
            let disks = json!([{"volume": format!("{vm}-disk0"), "boot": true, "bus": bus}, {"volume": volume}]);
            let body = json!({"vcpus": 2, "memory_mib": 2048, "nics": nics, "disks": disks,
                "on": ["ssd"]});
            asked(at, by, "vm/reconfigure", &vm, body)
        }
        5 => {
            let volumes = ["keep", "delete"][usize::try_from(roll(2)).unwrap()];
            asked(at, by, "vm/delete", &vm, json!({"volumes": volumes}))
        }
        6 => asked(at, by, "vm/start", &vm, json!({})),
        7 => {
            let how = [
                json!({"how": "clean"}),
                json!({"how": "forced"}),
                json!({"how": "clean", "within_s": 30}),
            ];
            // A stop, or a restart with the same ways.
            let kind = ["vm/stop", "vm/restart"][(at / 3) as usize % 2];
            asked(at, by, kind, &vm, how[at as usize % how.len()].clone())
        }
        8 if at.is_multiple_of(7) => {
            let (kind, body) = match roll(3) {
                0 => ("storage/remove", json!({})),
                _ => ("storage/add", nas()),
            };
            asked(at, by, kind, "nas", body)
        }
        8 | 9 if roll(2) == 0 => {
            let body = json!({"size_gib": 3, "storage": {"name": "nas"}});
            asked(at, by, "volume/create", &volume, body)
        }
        8 | 9 => asked(at, by, "volume/create", &volume, json!({"size_gib": 3})),
        10 => asked(
            at,
            by,
            "volume/grow",
            &volume,
            json!({"size_gib": 4 + roll(4)}),
        ),
        11 => asked(at, by, "volume/delete", &volume, json!({})),
        12 => {
            let vms = json!({"try-1": {"of": vm}, "try-2": {"of": format!("vm{}", roll(8))}});
            let body = json!({"ends": 9, "vms": vms, "networks": {}});
            asked(at, by, "vm/copy", "try", body)
        }
        13..=15 => {
            let of = [volume, format!("{vm}-disk1")][at as usize % 2].clone();
            let name = json!({"name": format!("s{}", roll(2))});
            let from = json!({"size_gib": 4, "from": format!("{of}/s{}", roll(2))});
            match roll(7) {
                0..=2 => asked(at, by, "volume/snapshot", &of, name),
                3 | 4 => asked(at, by, "volume/rollback", &of, name),
                5 => asked(at, by, "volume/delete-snapshot", &of, name),
                _ => asked(at, by, "volume/create", &format!("d{}", roll(6)), from),
            }
        }
        _ if roll(3) == 0 => asked(at, by, "vm/keep", "try", json!({})),
        _ => {
            let vm = format!("try-{}", 1 + roll(2));
            asked(at, by, "vm/delete", &vm, json!({"volumes": "delete"}))
        }
    }
}

#[test]
fn the_module_writes_what_the_controller_gives_and_goes_on_from_any_snapshot() {
    let settings = Settings::read(SET.iter().copied()).unwrap();
    let mut controller = Controller::default();
    let mut workload = module().load(SET).unwrap();
    let mut other = module().load(SET).unwrap();
    let mut drivers = Drivers::default();
    let mut roll = chance();
    let mut first: VecDeque<Record> = [network("prod", 3000), network("lab", 3001)].into();
    for host in ["a", "b", "c"] {
        first.extend(machine(host, 16, 16_384));
        first.push_back(reaches_boxes(host));
    }
    first.push_back(asked(9, "p:ann", "storage/add", "nas", nas()));
    first.push_back(asked(
        9,
        "p:ann",
        "storage/add",
        "san",
        json!({"kind": "iscsi",
        "address": "fd00::6", "target": "iqn.2026-12.org.example:vms", "user": "nl", "credential": "san"}),
    ));
    let mut boxed = 0;
    let (mut answers, mut running, mut rejected) = (0, 0, 0);
    let (mut quiet, mut stops, mut copied, mut taken) = (0, 0, 0, 0);
    let (mut over, mut fixed, mut gone) = (0, 0, 0);
    let mut labelled = 0;
    for n in 0..1_200 {
        let mut record = match first.pop_front() {
            Some(first) => first,
            // A machine says what it has, or has been quiet for a while.
            None if roll(12) == 0 => {
                let host = ["a", "b", "c"][usize::try_from(roll(3)).unwrap()];
                first.extend(machine(host, 16, 16_384));
                first.push_back(reaches_boxes(host));
                first.pop_front().unwrap()
            }
            None if roll(3) > 0 && !drivers.say.is_empty() => drivers.say.pop_front().unwrap(),
            None => request(n, &mut roll),
        };
        record.at = T + n * 10_000;
        match roll(30) {
            0 if n > 20 => record.publisher = principal(ISSUER, "a", INC, "vm-qemu"),
            1 if n > 20 => record.payload.truncate(9),
            _ => {}
        }
        let want = native(&mut controller, &settings, n, &record);
        assert_eq!(run(&mut workload, n, &record), want, "record {n}");
        // One that starts again from a snapshot after every record.
        assert_eq!(run(&mut other, n, &record), want, "record {n}");
        other = module().restarted(&mut other, SET);
        match want {
            Ok(out) => {
                answers += out.iter().filter(|(name, ..)| name == "answers").count();
                running += out.iter().filter(|(.., v)| v.contains("\"spec\":")).count();
                quiet += out.iter().filter(|(.., v)| v.contains("not heard")).count();
                copied += out.iter().filter(|(.., v)| v.contains("copied")).count();
                over += out.iter().filter(|(.., v)| v.contains("quota of")).count();
                taken += out.iter().filter(|(.., v)| v.contains("\"taken\"")).count();
                stops += out.iter().filter(|(.., v)| v.contains("about to")).count();
                gone += out
                    .iter()
                    .filter(|(.., v)| v.contains("\"forgotten\""))
                    .count();
                boxed += out
                    .iter()
                    .filter(|(.., v)| v.contains(r#""provider":"storage-box""#))
                    .count();
                fixed += out.iter().filter(|(.., v)| v.contains("/24\"")).count();
                labelled += out
                    .iter()
                    .filter(|(.., v)| v.contains("\"set\":{\""))
                    .count();
                drivers.told(&out);
                drivers.lease(&out);
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(
        answers > 300
            && running > 30
            && rejected > 20
            && quiet > 5
            && stops > 3
            && copied > 2
            && taken > 3
            && over > 9,
        "{answers} {running} {rejected} {quiet} {stops} {copied} {taken} {over}"
    );
    assert!(
        fixed > 10 && gone > 0 && boxed > 5 && labelled > 3,
        "{fixed} {gone} {boxed} {labelled}"
    );
    assert_eq!(workload.snapshot().unwrap(), other.snapshot().unwrap());
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(seen, controller.inspect());
}

#[test]
fn it_starts_only_with_an_issuer_and_stops_at_a_stream_it_doesnt_know() {
    assert!(module().load(&[]).is_err());
    let mut workload = module().load(SET).unwrap();
    let record = Record {
        stream: "readings",
        ..network("n", 1)
    };
    let stopped = step(&mut workload, 0, &record).unwrap_err();
    assert!(
        stopped.contains("vm-placement doesn't read readings"),
        "{stopped}"
    );
}

/// The two controllers and the drivers, each reading what the others write.
struct System {
    vms: Workload,
    addresses: Workload,
    images: Workload,
    drivers: Drivers,
    offset: u64,
    /// The latest record of each key that ipam wrote, and vm-placement.
    seen: BTreeMap<(String, String), String>,
}

impl System {
    fn put(&mut self, record: Record) {
        let mut all = VecDeque::from([record]);
        while let Some(record) = all.pop_front().or_else(|| self.drivers.say.pop_front()) {
            self.offset += 1;
            let own = record.stream == "wl.vm-placement.out";
            if !own {
                let out = run(&mut self.vms, self.offset, &record).unwrap();
                self.drivers.told(&out);
                self.keep("vm-placement", "wl.vm-placement.out", out, &mut all);
            }
            if [DECISIONS, "wl.vm-placement.out"].contains(&record.stream) {
                let out = run(&mut self.addresses, self.offset, &record).unwrap();
                self.keep("ipam", NETWORKS, out, &mut all);
            }
            if record.stream == DECISIONS {
                let out = run(&mut self.images, self.offset, &record).unwrap();
                self.keep("images", IMAGES, out, &mut all);
            }
        }
    }

    fn keep(
        &mut self,
        who: &str,
        stream: &'static str,
        out: Vec<(String, String, String)>,
        all: &mut VecDeque<Record>,
    ) {
        for (name, key, payload) in out {
            if name == "out" {
                all.push_back(Record {
                    stream,
                    at: T + self.offset,
                    key: key.clone(),
                    payload: payload.clone(),
                    publisher: None,
                });
            }
            let at = (format!("{who} {name}"), key);
            if payload.is_empty() {
                self.seen.remove(&at);
            } else {
                self.seen.insert(at, payload);
            }
        }
    }

    fn get(&self, output: &str, key: &str) -> Option<Value> {
        let value = self.seen.get(&(output.to_owned(), key.to_owned()))?;
        Some(serde_json::from_str(value).unwrap())
    }
}

/// From two requests to a VM that its machine is told to start, with an address
/// for its card, and back to nothing.
#[test]
fn a_network_and_a_vm_by_request() {
    let addresses = Module::build("nl-ipam-workload");
    let images = Module::build("nl-images-workload");
    let mut system = System {
        vms: module().load(SET).unwrap(),
        addresses: addresses.load(&[("lease-seconds", "600")]).unwrap(),
        images: images.load(&[]).unwrap(),
        drivers: Drivers::default(),
        offset: 0,
        seen: BTreeMap::new(),
    };
    machine("a", 16, 16_384)
        .into_iter()
        .for_each(|r| system.put(r));
    let prod = json!({"kind": "private", "subnet": "10.7.0.0/24",
        "pool": ["10.7.0.10", "10.7.0.250"]});
    system.put(asked(1, "p:ann", "network/create", "prod", prod));
    let id = "ab".repeat(32);
    let debian = json!({"id": id, "kind": "disk", "length": 8 << 20, "present": "Dw==",
        "key": "BwcH".repeat(20), "part": 256 << 20, "parts": [id], "upload": "up-1"});
    system.put(asked(
        1,
        "p:ann",
        "image/create",
        "public_debian-13",
        debian,
    ));
    let finish = json!({"id": id});
    system.put(asked(
        1,
        "p:ann",
        "image/finish",
        "public_debian-13",
        finish,
    ));
    let disk = json!({"size_gib": 5});
    system.put(asked(2, "p:ann", "volume/create", "data", disk));
    let web = json!({"vcpus": 1, "memory_mib": 1024, "nics": [{"network": "prod"}],
        "disks": [{"size_gib": 1, "boot": true, "image": "public/debian-13"},
            {"volume": "data"}],
        "cloud_init": {"user": "ann", "ssh_keys": [KEY]}});
    system.put(asked(3, "p:ann", "vm/create", "web", web));

    let entry = system
        .get("vm-placement desired", "vm-qemu.vm.web")
        .unwrap();
    let lease = system.get("ipam out", "lease/web/0").unwrap();
    let made = system.get("ipam out", "network/prod").unwrap();
    let card = &entry["spec"]["nics"][0];
    assert_eq!(
        (&card["mac"], &card["vlan"]),
        (&lease["mac"], &made["vlan"])
    );
    assert_eq!(lease["address"], "10.7.0.10");
    // The guest is told its lease as a static address.
    assert_eq!(
        entry["spec"]["cloud_init"]["networks"][0]["address"],
        "10.7.0.10/24"
    );
    assert_eq!(entry["spec"]["disks"].as_array().unwrap().len(), 2);
    assert_eq!(
        system
            .get("vm-placement desired", "vm-qemu.host.a")
            .unwrap()["vms"],
        json!(["web"])
    );
    let filled = system.seen.iter().filter(|((output, key), value)| {
        output == "vm-placement desired"
            && key.starts_with("storage-local.volume.")
            && value.contains(&format!("\"image\":\"public/{id}\""))
    });
    assert_eq!(filled.count(), 1);
    let data = system.get("vm-placement out", "volume/data").unwrap();
    assert_eq!((&data["vm"], &data["host"]), (&json!("web"), &json!("a")));

    // The same VM with an address of its own, outside the pool.
    let web = json!({"vcpus": 1, "memory_mib": 1024,
        "nics": [{"network": "prod", "address": "10.7.0.5"}],
        "disks": [{"volume": "web-disk0", "boot": true}, {"volume": "data"}]});
    system.put(asked(4, "p:ann", "vm/reconfigure", "web", web));
    let now = system.get("ipam out", "lease/web/0").unwrap();
    assert_eq!(
        (&now["address"], &now["mac"]),
        (&json!("10.7.0.5"), &lease["mac"])
    );

    // A copy of it, on a copy of its network: the same card and address, on
    // another number.
    let copy = json!({"ends": 9, "vms": {"try-web": {"of": "web"}},
        "networks": {"prod": "try-prod"}});
    system.put(asked(8, "p:ann", "vm/copy", "try", copy));
    assert_eq!(
        system.get("vm-placement desired", "vm-qemu.vm.try-web"),
        None
    );
    let of = json!({"of": "prod", "copy": "try"});
    system.put(asked(8, "p:ann", "network/copy", "try-prod", of));
    let entry = system
        .get("vm-placement desired", "vm-qemu.vm.try-web")
        .unwrap();
    let vlan =
        |name: &str| system.get("ipam out", &format!("network/{name}")).unwrap()["vlan"].clone();
    assert_ne!(vlan("try-prod"), vlan("prod"));
    let theirs = system.get("ipam out", "lease/try-web/0").unwrap();
    assert_eq!(entry["spec"]["nics"][0]["vlan"], vlan("try-prod"));
    for field in ["mac", "address"] {
        assert_eq!(theirs[field], now[field]);
    }
    // It is ended whole, and its network goes with it.
    system.put(asked(9, "p:ann", "vm/end", "try", json!({})));
    assert_eq!(system.get("ipam out", "network/try-prod"), None);

    // Its volume at a moment, back to it, and another volume from it.
    system.put(asked(
        10,
        "p:ann",
        "vm/stop",
        "web",
        json!({"how": "clean"}),
    ));
    let before = json!({"name": "before"});
    let ask = |kind, body: &Value| asked(11, "p:ann", kind, "data", body.clone());
    system.put(ask("volume/snapshot", &before));
    system.put(ask("volume/rollback", &before));
    let from = json!({"size_gib": 6, "from": "data/before"});
    system.put(asked(12, "p:ann", "volume/create", "more", from));
    system.put(ask("volume/delete-snapshot", &before));
    let done = |outcome: &str| {
        let is = format!("\"outcome\":\"{outcome}\"");
        let mut answers = system
            .seen
            .iter()
            .filter(|((o, _), _)| o.ends_with("answers"));
        answers.any(|(_, v)| v.contains(&is) && v.contains("\"volume\":\"data\""))
    };
    assert!(done("taken") && done("restored") && done("deleted"));
    let more = system.get("vm-placement out", "volume/more").unwrap();
    assert_eq!(
        (&more["from"], &more["host"]),
        (&json!("data/before"), &json!("a"))
    );
    system.put(asked(13, "p:ann", "volume/delete", "more", json!({})));

    let body = json!({"volumes": "delete"});
    system.put(asked(5, "p:ann", "vm/delete", "web", body));
    system.put(asked(6, "p:ann", "volume/delete", "data", json!({})));
    system.put(asked(7, "p:ann", "network/delete", "prod", json!({})));
    system.put(asked(
        7,
        "p:ann",
        "image/delete",
        "public_debian-13",
        json!({}),
    ));
    let left: Vec<_> = system
        .seen
        .iter()
        .filter(|((output, _), _)| !output.ends_with("answers"))
        .map(|((_, key), value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        left,
        [
            ("storage-local.host.a", r#"{"format":1,"volumes":[]}"#),
            ("vm-qemu.host.a", r#"{"format":1,"vms":[]}"#),
            ("copy/try", r#"{"format":1,"request":8,"state":"over"}"#),
            (
                "labels/a",
                r#"{"format":1,"image":["ssd"],"labels":["ssd"],"set":{}}"#
            ),
        ]
    );
    for ((output, key), value) in &system.seen {
        assert!(!value.contains("refused"), "{output} {key} {value}");
    }
}

/// 5,000 VMs with three disks each on 200 machines. A step that runs out of fuel
/// would stop the controller for everybody.
#[test]
fn a_large_cluster_stays_far_below_the_limits() {
    // Two thirds of felixd's default for a snapshot and for a restore, which
    // costs the most.
    let mut limits = Limits::default();
    limits.snapshot_fuel = limits.snapshot_fuel / 3 * 2;
    let mut workload = module().load_within(limits, SET).unwrap();
    let mut drivers = Drivers::default();
    let mut offset = 0;
    let mut most = (0, String::new());
    let mut step = |workload: &mut Workload, record: Record| {
        offset += 1;
        let out = run(workload, offset, &record).unwrap();
        if workload.step_fuel() > most.0 {
            let what = format!("record {offset} on {}, {}", record.stream, record.key);
            most = (workload.step_fuel(), what);
        }
        drivers.told(&out);
        let mut all = vec![out];
        while let Some(next) = drivers.say.pop_front() {
            offset += 1;
            let out = run(workload, offset, &next).unwrap();
            if workload.step_fuel() > most.0 {
                let what = format!("record {offset} on {}, {}", next.stream, next.key);
                most = (workload.step_fuel(), what);
            }
            drivers.told(&out);
            all.push(out);
        }
        all.concat()
    };
    step(&mut workload, network("prod", 3000));
    // As many images as the library has at most.
    for n in 0..4_096u64 {
        let image = json!({"format": 1, "id": format!("{n:064x}"), "kind": "disk",
            "length": 3u64 << 30, "state": "uploaded"});
        let record = Record {
            stream: IMAGES,
            at: T,
            key: format!("image/public/debian-{n}"),
            payload: image.to_string(),
            publisher: None,
        };
        step(&mut workload, record);
    }
    for host in 0..200 {
        for record in machine(&format!("m{host:03}"), 64, 65_536) {
            step(&mut workload, record);
        }
    }
    let body = |mib: u64| {
        json!({"vcpus": 2, "memory_mib": mib, "nics": [{"network": "prod"}],
            "disks": [{"size_gib": 10, "boot": true, "image": "public/debian-4095"},
                {"size_gib": 20}, {"size_gib": 30}],
            "cloud_init": {"user": "ann", "ssh_keys": [KEY, KEY, KEY]}})
    };
    for vm in 0..5_000u64 {
        let name = format!("vm{vm:04}");
        let ask = asked(vm, "p:ann", "vm/create", &name, body(2048));
        let out = step(&mut workload, ask);
        assert!(
            out.iter().any(|(.., v)| v.contains("\"spec\":")),
            "{out:#?}"
        );
    }
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(
        (&seen["vms"], &seen["volumes"]),
        (&json!(5_000), &json!(15_000))
    );
    // One that fits nowhere has every machine's reason in its answer.
    let ask = asked(6_000, "p:ann", "vm/create", "big", body(1 << 20));
    let out = step(&mut workload, ask);
    let said: Value = serde_json::from_str(&out[0].2).unwrap();
    assert_eq!(said["passed"].as_array().unwrap().len(), 200);
    let mut workload = module().restarted_within(limits, &mut workload, SET);
    for vm in 0..200u64 {
        let name = format!("vm{vm:04}");
        let ask = |kind, body| asked(7_000 + vm, "p:ann", kind, &name, body);
        step(&mut workload, ask("vm/stop", json!({"how": "clean"})));
        step(
            &mut workload,
            ask("vm/delete", json!({"volumes": "delete"})),
        );
    }
    let seen: Value = serde_json::from_str(&workload.inspect().unwrap()).unwrap();
    assert_eq!(
        (&seen["vms"], &seen["volumes"]),
        (&json!(4_800), &json!(14_400))
    );
    let limit = Limits::default().fuel_per_call;
    assert!(most.0 < limit / 10, "{most:?} of {limit}");
}

/// Everything full: a machine with as many volumes as it may have, most of them
/// kept from VMs that are gone, and a thousand machines where nothing fits.
#[test]
fn a_full_machine_and_a_full_cluster_stay_below_the_limits() {
    let mut workload = module().load(SET).unwrap();
    let mut drivers = Drivers::default();
    let (mut offset, mut most) = (0, 0);
    let mut step = |workload: &mut Workload, record: Record| {
        let mut all = Vec::new();
        let mut next = Some(record);
        while let Some(record) = next {
            offset += 1;
            let out = run(workload, offset, &record).unwrap();
            most = most.max(workload.step_fuel());
            drivers.told(&out);
            all.extend(out);
            next = drivers.say.pop_front();
        }
        all
    };
    let answer = |out: &[(String, String, String)]| -> String {
        let answer = out.iter().find(|(name, ..)| name == "answers");
        answer.unwrap().2.clone()
    };
    step(&mut workload, network("prod", 3000));
    for record in machine("full", 64, 65_536) {
        step(&mut workload, record);
    }
    let disks = |new: u64| -> Value {
        let disk = |n| json!({"size_gib": 1, "boot": n == 0});
        (0..new).map(disk).collect()
    };
    let vm = |mib: u64, new| json!({"vcpus": 1, "memory_mib": mib, "disks": disks(new)});
    let keep = || json!({"volumes": "keep"});
    for n in 0..511u64 {
        let name = format!("vm{n}");
        step(
            &mut workload,
            asked(n, "p:ann", "vm/create", &name, vm(1024, 8)),
        );
        step(&mut workload, asked(n, "p:ann", "vm/delete", &name, keep()));
    }
    let out = step(
        &mut workload,
        asked(600, "p:ann", "vm/create", "last", vm(1024, 7)),
    );
    assert!(answer(&out).contains("\"placed\""), "{}", answer(&out));
    let out = step(
        &mut workload,
        asked(601, "p:ann", "vm/create", "more", vm(1024, 1)),
    );
    assert!(answer(&out).contains("has 4096 volumes"));
    // Its list is the largest record of all, and still a small one for Felix.
    let grow = json!({"size_gib": 2});
    step(
        &mut workload,
        asked(602, "p:ann", "volume/grow", "last-disk0", grow),
    );
    let out = step(
        &mut workload,
        asked(603, "p:ann", "vm/delete", "last", keep()),
    );
    let list = out.iter().rfind(|(_, k, _)| k == "storage-local.host.full");
    assert!(list.unwrap().2.len() < 64 * 1024);

    for n in 0..999 {
        for record in machine(&format!("m{n:03}"), 1, 512) {
            step(&mut workload, record);
        }
    }
    let out = step(
        &mut workload,
        asked(700, "p:ann", "vm/create", "big", vm(1024, 8)),
    );
    let said: Value = serde_json::from_str(&answer(&out)).unwrap();
    assert_eq!(said["passed"].as_array().unwrap().len(), 1_000);
    let on = json!({"size_gib": 65_536, "on": {"labels": ["ssd"]}});
    let out = step(
        &mut workload,
        asked(701, "p:ann", "volume/create", "big", on),
    );
    assert!(answer(&out).contains("\"no_room\""));
    let limit = Limits::default().fuel_per_call;
    assert!(most < limit / 3, "{most} of {limit}");
}
