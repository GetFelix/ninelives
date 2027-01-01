#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::placement::{Input, Phase, action};

/// Each snapshot that a volume is being made from is there, and knows of it;
/// each that a running VM's machine is asked for is on that machine's list.
pub(in crate::placement) fn whole(
    p: &Placement,
    lists: &mut std::collections::BTreeMap<String, crate::placement::Lists>,
) {
    let mut waits: BTreeSet<(String, String)> = BTreeSet::new();
    let mut has: BTreeSet<(String, String)> = BTreeSet::new();
    for v in p.vols.values() {
        if let Some(from) = v.rare.past.from.as_ref().filter(|from| from.waits) {
            waits.insert((from.snapshot.clone(), v.id.clone()));
        }
        for snap in &v.rare.past.snaps {
            assert!(snap.copies.is_empty() || snap.stage == Stage::Kept);
            if let Stage::Live { host, .. } | Stage::VmLive { host, .. } = &snap.stage {
                let l = lists.entry(host.clone()).or_default();
                l.copies.insert(format!("{}.{host}", snap.id));
            }
            has.extend(snap.copies.iter().map(|id| (snap.id.clone(), id.clone())));
        }
    }
    assert_eq!(waits, has);
}

/// The controller with one VM, `db`, off, on the machine `node-1`, and a driver
/// of each kind there that does what it is told when [`Run::drive`] is called.
struct Run {
    p: Placement,
    offset: u64,
    told: Vec<(String, Option<Value>)>,
    /// What the VM's entry said last.
    power: Option<String>,
    volumes: Vec<Value>,
}

fn run() -> Run {
    let mut run = Run {
        p: Placement::new(),
        offset: 0x10,
        told: Vec::new(),
        power: None,
        volumes: Vec::new(),
    };
    run.p.step(Input::Machine {
        host: "node-1".to_owned(),
        facts: Some(crate::pick::Machine {
            vcpus: 16,
            memory_mib: 16_384,
            pool_bytes: 100 << 30,
            labels: BTreeSet::new(),
            plugins: crate::pick::PLUGINS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            heard: std::collections::BTreeMap::new(),
            arm: false,
            stops_ms: 0,
            migrate_addr: None,
        }),
    });
    let said = run.ask(
        "vm/create",
        "db",
        vm(json!([{"size_gib": 10, "boot": true, "name": "data"}])),
    );
    assert_eq!(said.len(), 1);
    run.drive();
    run
}

fn vm(disks: Value) -> Value {
    json!({"vcpus": 1, "memory_mib": 512, "disks": disks, "start": false})
}

fn named(name: &str) -> Value {
    json!({"name": name})
}

impl Run {
    /// The outcomes that the step answers with.
    fn step(&mut self, input: Input) -> Vec<Outcome> {
        let mut said = Vec::new();
        for out in self.p.step(input) {
            match out {
                Output::Answer(a) => said.push(a.outcome),
                Output::Desired { key, value } => {
                    let value = value.map(|v| serde_json::from_slice::<Value>(&v).unwrap());
                    if key == "vm-qemu.vm.db" {
                        let power = value.as_ref().map(|v| v["power"].as_str().unwrap());
                        self.power = power.map(str::to_owned);
                    }
                    self.told.push((key, value));
                }
                Output::Volume { name, volume } if name == "data" => {
                    let v = volume.map(|v| serde_json::from_slice(&v.write()).unwrap());
                    self.volumes.push(v.unwrap_or(Value::Null));
                }
                _ => {}
            }
        }
        crate::placement::tests::whole(&self.p);
        said
    }

    fn ask(&mut self, kind: &str, key: &str, body: Value) -> Vec<Outcome> {
        self.offset += 1;
        let kind = format!("ninelives:{kind}@1");
        self.step(Input::Decision {
            cause: Cause {
                stream: "wl.admission.out".to_owned(),
                offset: self.offset,
                request: self.offset,
            },
            by: "ann".to_owned(),
            of: Of::kind(&kind),
            name: key.to_owned(),
            action: action(&kind, &body).unwrap(),
        })
    }

    fn refused(&mut self, kind: &str, key: &str, body: Value) -> &'static str {
        match &self.ask(kind, key, body)[..] {
            [Outcome::Refused(why)] => why.word(),
            other => panic!("{other:?}"),
        }
    }

    /// Both drivers do all they were told.
    fn drive(&mut self) -> Vec<Outcome> {
        self.driven(false)
    }

    fn driven(&mut self, open: bool) -> Vec<Outcome> {
        let mut said = Vec::new();
        while !self.told.is_empty() {
            for (key, v) in mem::take(&mut self.told) {
                let host = "node-1".to_owned();
                let id = key.strip_prefix("storage-local.volume.");
                let input = match (id, key.strip_prefix("vm-qemu.vm."), &v) {
                    (Some(id), _, _) => Input::Volume {
                        host,
                        id: id.to_owned(),
                        length: v.as_ref().and_then(|v| v["length"].as_u64()),
                        owner: v
                            .as_ref()
                            .and_then(|v| v["owner"].as_str().map(str::to_owned)),
                        has: v.as_ref().map_or_else(Has::default, |v| Has {
                            open,
                            snapshots: serde_json::from_value(v["snapshots"].clone())
                                .unwrap_or_default(),
                            rolled: v["roll_back"]["number"].as_u64().unwrap_or(0),
                        }),
                        why: None,
                    },
                    (_, Some(name), v) => Input::Vm {
                        host,
                        name: name.to_owned(),
                        here: v.is_some(),
                        why: None,
                        guest_off: false,
                    },
                    _ => continue,
                };
                said.extend(self.step(input));
            }
        }
        said
    }

    /// The last entry of the volume `id` that nobody has acted on.
    fn entry(&self, id: &str) -> &Value {
        let key = format!("storage-local.volume.{id}");
        let mut told = self.told.iter().rev();
        told.find(|(k, _)| *k == key).unwrap().1.as_ref().unwrap()
    }

    fn room(&self) -> (u64, u32) {
        let need = self.p.promised["node-1"].need;
        (need.pool_bytes >> 30, need.files)
    }
}

#[test]
fn a_snapshot_is_taken_put_back_and_deleted() {
    let mut run = run();
    assert_eq!(run.room(), (10, 2));
    assert_eq!(
        run.ask("volume/snapshot", "data", named("a")),
        [Outcome::Taking]
    );
    // Its room is taken from now on, all of it.
    assert_eq!(run.room(), (20, 3));
    assert_eq!(run.entry("v11-d0")["snapshots"], json!(["snap-12"]));
    let last = run.volumes.last().unwrap();
    assert_eq!(
        last["snapshots"],
        json!([{"name": "a", "length": 10u64 << 30, "made": 0x12, "state": "taking"}])
    );
    // One thing at a time.
    assert_eq!(
        run.refused("volume/snapshot", "data", named("b")),
        "not_ready"
    );
    assert_eq!(
        run.refused("volume/rollback", "data", named("a")),
        "not_ready"
    );
    assert_eq!(
        run.refused("volume/grow", "data", json!({"size_gib": 20})),
        "not_ready"
    );
    assert_eq!(run.drive(), [Outcome::Taken]);
    assert!(
        run.volumes.last().unwrap()["snapshots"][0]
            .get("state")
            .is_none()
    );

    assert_eq!(
        run.refused("volume/snapshot", "data", named("a")),
        "snapshot_exists"
    );
    run.ask("volume/grow", "data", json!({"size_gib": 12}));
    run.drive();
    assert_eq!(run.room(), (22, 3));
    // It is as long as it was then.
    assert_eq!(
        run.refused("volume/rollback", "data", named("b")),
        "no_snapshot"
    );
    assert_eq!(
        run.ask("volume/rollback", "data", named("a")),
        [Outcome::Restoring]
    );
    let entry = run.entry("v11-d0");
    assert_eq!(entry["roll_back"]["to"], "snap-12");
    let number = entry["roll_back"]["number"].as_u64().unwrap();
    assert_eq!(number, run.offset);
    assert_eq!(entry["length"], 10u64 << 30);
    assert_eq!(run.volumes.last().unwrap()["restoring"], "a");
    assert_eq!(
        run.refused("volume/delete-snapshot", "data", named("a")),
        "not_ready"
    );
    assert_eq!(run.drive(), [Outcome::Restored]);
    assert_eq!(run.room(), (20, 3));

    // Deleted, its name is free at once, and the next one is another.
    assert_eq!(
        run.ask("volume/delete-snapshot", "data", named("a")),
        [Outcome::Deleting]
    );
    assert_eq!(run.entry("v11-d0")["snapshots"], json!([]));
    assert_eq!(run.room(), (20, 3));
    assert_eq!(
        run.refused("volume/rollback", "data", named("a")),
        "no_snapshot"
    );
    assert_eq!(run.drive(), [Outcome::Deleted]);
    assert_eq!(run.room(), (10, 2));
    run.ask("volume/snapshot", "data", named("a"));
    let entry = run.entry("v11-d0");
    assert_ne!(entry["snapshots"], json!(["snap-12"]));
    // The roll back stays in the entry, and its number says that it is done.
    assert_eq!(entry["roll_back"]["number"], number);
    assert_eq!(run.drive(), [Outcome::Taken]);
}

#[test]
fn a_volume_that_a_vm_has_open_is_left_alone() {
    let mut run = run();
    run.ask("vm/start", "db", json!({}));
    assert_eq!(run.power.as_deref(), Some("on"));
    assert_eq!(
        run.refused("volume/snapshot", "data", named("a")),
        "running"
    );
    // Told to stop, and still at it.
    run.ask("vm/stop", "db", json!({"how": "clean"}));
    run.told.push((
        "storage-local.volume.v11-d0".to_owned(),
        Some(json!({"length": 10u64 << 30, "owner": "db"})),
    ));
    run.driven(true);
    assert_eq!(
        run.refused("volume/rollback", "data", named("a")),
        "running"
    );
    run.told.push((
        "storage-local.volume.v11-d0".to_owned(),
        Some(json!({"length": 10u64 << 30, "owner": "db"})),
    ));
    run.drive();
    assert_eq!(
        run.ask("volume/snapshot", "data", named("a")),
        [Outcome::Taking]
    );
    // The VM waits with its start until it is taken.
    assert_eq!(run.ask("vm/start", "db", json!({})), [Outcome::Changed]);
    assert_eq!(run.power.as_deref(), Some("off"));
    assert_eq!(run.drive(), [Outcome::Taken]);
    assert_eq!(run.power.as_deref(), Some("on"));
}

#[test]
fn a_running_vm_that_is_given_such_a_volume_stays_on() {
    let mut run = run();
    // Another VM's, detached from it.
    run.ask(
        "vm/create",
        "web",
        vm(json!([{"size_gib": 1, "boot": true, "name": "root"}, {"size_gib": 1, "name": "more"}])),
    );
    run.drive();
    run.ask("vm/reconfigure", "web", {
        let mut body = vm(json!([{"volume": "root", "boot": true}]));
        body.as_object_mut().unwrap().remove("start");
        body
    });
    run.ask("vm/start", "db", json!({}));
    run.drive();
    assert_eq!(
        run.ask("volume/snapshot", "more", named("a")),
        [Outcome::Taking]
    );
    let mut body = vm(json!([{"volume": "data", "boot": true}, {"volume": "more"}]));
    body.as_object_mut().unwrap().remove("start");
    assert_eq!(run.ask("vm/reconfigure", "db", body), [Outcome::Changed]);
    assert_eq!(run.power.as_deref(), Some("on"));
    assert_eq!(run.drive(), [Outcome::Taken]);
    assert_eq!(run.power.as_deref(), Some("on"));
}

#[test]
fn what_cant_be_snapshotted_is_refused_with_its_reason() {
    let mut run = run();
    assert_eq!(
        run.refused("volume/snapshot", "nothing", named("a")),
        "no_volume"
    );
    run.ask("volume/create", "new", json!({"size_gib": 1}));
    assert_eq!(run.refused("volume/snapshot", "new", named("a")), "no_disk");
    assert_eq!(run.refused("volume/snapshot", "data", named("A")), "body");
    assert_eq!(run.refused("volume/snapshot", "data", json!({})), "body");
    for n in 0..8 {
        assert_eq!(
            run.ask("volume/snapshot", "data", named(&format!("s{n}"))),
            [Outcome::Taking]
        );
        run.drive();
    }
    // 100 GiB for the volume, eight snapshots of it and one more, and the variable store.
    assert_eq!(
        run.refused("volume/snapshot", "data", named("s8")),
        "no_room_on"
    );

    let mut run = self::run();
    run.ask(
        "vm/create",
        "web",
        vm(json!([{"size_gib": 1, "boot": true, "name": "root"}])),
    );
    run.drive();
    for n in 0..MAX_SNAPSHOTS {
        run.ask("volume/snapshot", "root", named(&format!("s{n}")));
        run.drive();
    }
    assert_eq!(
        run.refused("volume/snapshot", "root", named("more")),
        "too_many_snapshots"
    );
}

#[test]
fn one_that_cant_be_taken_is_given_up() {
    let mut run = run();
    run.ask("volume/snapshot", "data", named("a"));
    run.told.clear();
    // Both who asked for it and who gave it up are told.
    assert_eq!(
        run.ask("volume/delete-snapshot", "data", named("a")),
        [Outcome::Deleted, Outcome::Deleting, Outcome::Deleted]
    );
    assert_eq!(run.room(), (10, 2));
    // With the VM and its volumes too.
    run.ask("volume/snapshot", "data", named("b"));
    run.told.clear();
    run.ask("vm/delete", "db", json!({"volumes": "delete"}));
    let said = run.drive();
    assert_eq!(said, [Outcome::Deleted, Outcome::Deleted]);
    assert!(run.p.vols.is_empty() && run.p.promised.is_empty());
}

#[test]
fn a_volume_is_made_from_a_snapshot_on_its_machine() {
    let mut run = run();
    let from = |gib: u32| json!({"size_gib": gib, "from": "data/a"});
    assert_eq!(
        run.refused("volume/create", "copy", from(10)),
        "no_snapshot"
    );
    run.ask("volume/snapshot", "data", named("a"));
    assert_eq!(run.refused("volume/create", "copy", from(10)), "not_ready");
    run.drive();
    assert_eq!(
        run.refused("volume/create", "copy", from(9)),
        "snapshot_larger"
    );
    let mut elsewhere = from(10);
    elsewhere["on"] = json!({"machine": "node-2"});
    assert_eq!(
        run.refused("volume/create", "copy", elsewhere),
        "snapshot_elsewhere"
    );
    let mut both = from(10);
    both["image"] = json!("library/debian");
    assert_eq!(run.refused("volume/create", "copy", both), "body");

    let made = Outcome::Made {
        host: Some("node-1".to_owned()),
    };
    assert_eq!(run.ask("volume/create", "copy", from(12)), [made]);
    let id = format!("v{:x}", run.offset);
    let entry = run.entry(&id).clone();
    assert_eq!(
        entry["from"],
        json!({"volume": "v11-d0", "snapshot": "snap-13"})
    );
    assert!(entry.get("owner").is_none());
    assert_eq!(run.room(), (32, 4));
    // The snapshot stays until the volume is there.
    assert_eq!(
        run.refused("volume/delete-snapshot", "data", named("a")),
        "not_ready"
    );
    assert_eq!(
        run.refused("vm/delete", "db", json!({"volumes": "delete"})),
        "not_ready"
    );
    run.drive();
    run.ask("volume/delete-snapshot", "data", named("a"));
    run.drive();
    assert_eq!(run.room(), (22, 3));
    // It is a volume like any other now, one that no VM has had.
    assert_eq!(
        run.ask("volume/snapshot", "copy", named("own")),
        [Outcome::Taking]
    );
    assert_eq!(run.drive(), [Outcome::Taken]);
    run.ask(
        "vm/create",
        "web",
        vm(json!([{"volume": "copy", "boot": true}])),
    );
    let entry = run.entry(&id);
    assert_eq!(entry["owner"], "web");
    assert_eq!(entry["snapshots"].as_array().unwrap().len(), 1);
    run.drive();
    assert_eq!(run.p.vms["web"].phase, Phase::Live);
    assert!(run.p.vms["web"].written.is_some());
}

/// A machine that is gone for good takes them with it, and whoever waited for
/// one is told.
#[test]
fn a_machine_gone_for_good_leaves_none_behind() {
    let mut run = run();
    run.ask("volume/snapshot", "data", named("a"));
    run.drive();
    run.ask(
        "volume/create",
        "copy",
        json!({"size_gib": 10, "from": "data/a"}),
    );
    run.ask("volume/snapshot", "data", named("b"));
    run.told.clear();
    run.step(Input::Machine {
        host: "node-1".to_owned(),
        facts: None,
    });
    run.offset += 1;
    let said = run.step(Input::Decision {
        cause: Cause {
            stream: "wl.admission.out".to_owned(),
            offset: run.offset,
            request: run.offset,
        },
        by: "ann".to_owned(),
        of: Of::Machine,
        name: "node-1".to_owned(),
        action: Ok(crate::placement::Action::Forget),
    });
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said.contains(&Outcome::Deleted));
    assert!(run.p.vols.is_empty() && run.p.promised.is_empty());
}

/// volumes-and-networks.md, "Quotas": what is promised for a snapshot counts, and
/// for each copy of a volume of two.
#[test]
fn a_snapshot_counts_toward_its_owners_quota() {
    let mut run = run();
    let quota = json!({"volumes_gib": 25});
    let cause = Cause {
        stream: "wl.admission.out".to_owned(),
        offset: 0,
        request: 0,
    };
    let set = run.p.quota(cause, nl_quota::SET, "everyone", &quota);
    assert_eq!(set.map(|out| out.len()), Some(2));
    let has = |run: &Run| run.p.used["ann"].volumes_gib;
    run.ask("volume/snapshot", "data", named("a"));
    run.drive();
    assert_eq!(has(&run), 20);
    for (kind, name, body) in [
        ("volume/snapshot", "data", named("b")),
        ("volume/grow", "data", json!({"size_gib": 16})),
        (
            "volume/create",
            "more",
            json!({"size_gib": 10, "from": "data/a"}),
        ),
        ("volume/create", "two", json!({"size_gib": 3, "copies": 2})),
    ] {
        assert_eq!(run.refused(kind, name, body), "over_quota", "{kind}");
    }
    run.ask("volume/grow", "data", json!({"size_gib": 12}));
    run.drive();
    assert_eq!(has(&run), 22);
    run.ask("volume/delete-snapshot", "data", named("a"));
    run.drive();
    assert_eq!(has(&run), 12);
    run.ask("volume/create", "two", json!({"size_gib": 3, "copies": 2}));
    assert_eq!(has(&run), 18);
    assert_eq!(run.p.used["ann"].volumes, 2);
}

/// A volume from one disk of a backup is placed at once, and its machine is
/// told which disk to write into it before it is the volume.
#[test]
fn a_volume_is_made_from_a_backup_where_there_is_room() {
    let mut run = run();
    let backup = json!({"vm": "db", "id": "b-20261226", "disk": 0});
    let from = |gib: u32| json!({"size_gib": gib, "backup": backup.clone()});
    let mut both = from(10);
    both["image"] = json!("library/debian");
    assert_eq!(run.refused("volume/create", "back", both), "body");
    let mut both = from(10);
    both["from"] = json!("data/a");
    assert_eq!(run.refused("volume/create", "back", both), "body");
    let mut far = from(10);
    far["backup"]["disk"] = json!(8);
    assert_eq!(run.refused("volume/create", "back", far), "body");
    let mut two = from(10);
    two["copies"] = json!(2);
    assert_eq!(run.refused("volume/create", "back", two), "not_supported");
    assert_eq!(run.refused("volume/create", "back", from(1000)), "no_room");

    let made = Outcome::Made {
        host: Some("node-1".to_owned()),
    };
    assert_eq!(run.ask("volume/create", "back", from(10)), [made]);
    let id = format!("v{:x}", run.offset);
    let entry = run.entry(&id).clone();
    assert_eq!(entry["backup"], backup);
    assert_eq!(entry["length"], 10u64 << 30);
    assert!(entry.get("owner").is_none());
    assert!(entry.get("image").is_none());
    assert_eq!(run.room(), (20, 3));
    let out = run.p.vols["back"].out();
    assert_eq!(
        serde_json::from_slice::<Value>(&out.write()).unwrap()["backup"],
        backup
    );
    run.drive();

    // It is a volume like any other once it is there.
    run.ask(
        "vm/create",
        "web",
        vm(json!([{"volume": "back", "boot": true}])),
    );
    let entry = run.entry(&id);
    assert_eq!(entry["owner"], "web");
    assert_eq!(entry["backup"], backup);
    run.drive();
    assert_eq!(run.p.vms["web"].phase, Phase::Live);
}

impl Run {
    /// A snapshot asked for with `live_snapshots` on.
    fn ask_live(&mut self, key: &str, name: &str) -> Vec<Outcome> {
        self.offset += 1;
        let kind = "ninelives:volume/snapshot@1";
        self.step(Input::Decision {
            cause: Cause {
                stream: "wl.admission.out".to_owned(),
                offset: self.offset,
                request: self.offset,
            },
            by: "ann".to_owned(),
            of: Of::kind(kind),
            name: key.to_owned(),
            action: Ok(crate::placement::Action::Snapshot(name.to_owned(), true)),
        })
    }

    /// The last copy's entry written, and its key.
    fn copy_entry(&self) -> (String, Option<Value>) {
        let mut told = self.told.iter().rev();
        told.find(|(k, _)| k.starts_with("vm-qemu.copy."))
            .cloned()
            .unwrap()
    }

    fn machine_said(&mut self, id: &str, said: Said) -> Vec<Outcome> {
        self.step(Input::Copied {
            host: "node-1".to_owned(),
            id: id.to_owned(),
            said,
        })
    }
}

#[test]
fn with_live_snapshots_a_running_vms_machine_takes_one_and_it_stays_on() {
    let mut run = run();
    run.ask("vm/start", "db", json!({}));
    run.drive();
    assert_eq!(run.power.as_deref(), Some("on"));
    assert_eq!(run.ask_live("data", "a"), [Outcome::Taking]);
    let (key, entry) = run.copy_entry();
    let id = format!("snap-{:x}", run.offset);
    assert_eq!(key, format!("vm-qemu.copy.{id}.node-1"));
    let file = run.p.vols["data"].id.clone();
    assert_eq!(
        entry.unwrap(),
        json!({"format": 1, "copy": id, "ends": 0, "do": "snapshot",
            "vms": [{"vm": "db", "as": "db", "volumes": [[file, id]]}]})
    );
    assert!(
        run.p.lists["node-1"]
            .copies
            .contains(&format!("{id}.node-1"))
    );
    // One at a time, and nothing else is done to the volume meanwhile.
    assert_eq!(
        run.refused("volume/snapshot", "data", named("b")),
        "running"
    );
    assert_eq!(run.ask_live("data", "b").len(), 1);
    assert_eq!(
        run.refused("volume/grow", "data", json!({"size_gib": 20})),
        "not_ready"
    );
    run.told.clear();
    // The machine did it; storage-local has it.
    assert_eq!(run.machine_said(&id, Said::Done(12)), []);
    run.told.push((
        format!("storage-local.volume.{file}"),
        Some(json!({"length": 10u64 << 30, "owner": "db", "snapshots": [id]})),
    ));
    assert_eq!(run.driven(true), [Outcome::Taken]);
    assert!(run.told.is_empty());
    assert!(
        !run.p.lists["node-1"]
            .copies
            .contains(&format!("{id}.node-1"))
    );
    assert_eq!(run.power.as_deref(), Some("on"));
    assert_eq!(run.ask_live("data", "c"), [Outcome::Taking]);
}

#[test]
fn a_running_vms_snapshot_its_machine_gave_up_is_gone_and_told() {
    let mut run = run();
    run.ask("vm/start", "db", json!({}));
    run.drive();
    assert_eq!(run.ask_live("data", "a"), [Outcome::Taking]);
    let id = format!("snap-{:x}", run.offset);
    let said = run.machine_said(&id, Said::GaveUp("db-root: too many pieces".to_owned()));
    match &said[..] {
        [Outcome::Refused(why)] => assert_eq!(why.word(), "snapshot_given_up"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        run.copy_entry(),
        (format!("vm-qemu.copy.{id}.node-1"), None)
    );
    assert!(run.p.vols["data"].rare.past.snaps.is_empty());
    // Another machine's word, or a second one, changes nothing.
    assert_eq!(run.machine_said(&id, Said::Done(1)), []);
    assert_eq!(run.ask_live("data", "a"), [Outcome::Taking]);
}

#[test]
fn deleting_one_that_is_being_taken_takes_its_machines_entry_back() {
    let mut run = run();
    run.ask("vm/start", "db", json!({}));
    run.drive();
    assert_eq!(run.ask_live("data", "a"), [Outcome::Taking]);
    let id = format!("snap-{:x}", run.offset);
    // The one who asked for it, then the one who deletes it, twice: the
    // machine never had it.
    let said = run.ask("volume/delete-snapshot", "data", named("a"));
    assert_eq!(
        said,
        [Outcome::Deleted, Outcome::Deleting, Outcome::Deleted]
    );
    assert_eq!(
        run.copy_entry(),
        (format!("vm-qemu.copy.{id}.node-1"), None)
    );
}

impl Run {
    /// A VM-wide snapshot asked for with `live_snapshots` on or off.
    fn ask_vm_snap(&mut self, vm: &str, name: &str, live: bool) -> Vec<Outcome> {
        self.offset += 1;
        let kind = "ninelives:vm/snapshot@1";
        self.step(Input::Decision {
            cause: Cause {
                stream: "wl.admission.out".to_owned(),
                offset: self.offset,
                request: self.offset,
            },
            by: "ann".to_owned(),
            of: Of::kind(kind),
            name: vm.to_owned(),
            action: Ok(crate::placement::Action::VmSnapshot(name.to_owned(), live)),
        })
    }
}

fn multi_disk_run() -> Run {
    let mut run = Run {
        p: Placement::new(),
        offset: 0x10,
        told: Vec::new(),
        power: None,
        volumes: Vec::new(),
    };
    run.p.step(Input::Machine {
        host: "node-1".to_owned(),
        facts: Some(crate::pick::Machine {
            vcpus: 16,
            memory_mib: 16_384,
            pool_bytes: 100 << 30,
            labels: BTreeSet::new(),
            plugins: crate::pick::PLUGINS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            heard: std::collections::BTreeMap::new(),
            arm: false,
            stops_ms: 0,
            migrate_addr: None,
        }),
    });
    let said = run.ask(
        "vm/create",
        "db",
        vm(json!([
            {"size_gib": 10, "boot": true, "name": "root"},
            {"size_gib": 15, "name": "wal"},
            {"size_gib": 20, "name": "data"}
        ])),
    );
    assert_eq!(said.len(), 1);
    run.drive();
    run
}

#[test]
fn vm_snapshot_offline_snapshots_all_disks_and_answers_once() {
    let mut run = multi_disk_run();
    // 10 + 15 + 20 = 45 GiB, 3 data disks + 1 vars = 4 files.
    assert_eq!(run.room(), (45, 4));
    assert_eq!(
        run.ask("vm/snapshot", "db", named("before-upgrade")),
        [Outcome::Taking]
    );
    let id = format!("snap-{:x}", run.offset);
    // Room is reserved for all 3 disks at once (45 -> 90 GiB, 4 -> 7 files).
    assert_eq!(run.room(), (90, 7));
    for vol in ["root", "wal", "data"] {
        let vid = run.p.vols[vol].id.clone();
        assert_eq!(run.entry(&vid)["snapshots"], json!([id]));
    }
    // Partial progress: first two disks settling emit no Taken yet; third emits one Taken.
    let pending = mem::take(&mut run.told);
    let vol_entries: Vec<_> = pending
        .into_iter()
        .filter(|(k, _)| k.starts_with("storage-local.volume."))
        .collect();
    assert_eq!(vol_entries.len(), 3);
    for (idx, (key, val)) in vol_entries.into_iter().enumerate() {
        let v = val.unwrap();
        let vid = key.strip_prefix("storage-local.volume.").unwrap();
        let said = run.step(Input::Volume {
            host: "node-1".to_owned(),
            id: vid.to_owned(),
            length: v["length"].as_u64(),
            owner: v["owner"].as_str().map(str::to_owned),
            has: Has {
                open: false,
                snapshots: serde_json::from_value(v["snapshots"].clone()).unwrap_or_default(),
                rolled: 0,
            },
            why: None,
        });
        if idx < 2 {
            assert_eq!(said, []);
        } else {
            assert_eq!(said, [Outcome::Taken]);
        }
    }
    for vol in ["root", "wal", "data"] {
        let snaps = &run.p.vols[vol].rare.past.snaps;
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].name, "before-upgrade");
        assert_eq!(snaps[0].id, id);
        assert_eq!(snaps[0].stage, Stage::Kept);
    }
}

#[test]
fn vm_snapshot_is_all_or_nothing_on_refusal() {
    let mut run = multi_disk_run();
    // Pre-existing snapshot on the 3rd disk alone blocks the entire VM snapshot.
    assert_eq!(
        run.ask("volume/snapshot", "data", named("dup")),
        [Outcome::Taking]
    );
    assert_eq!(run.drive(), [Outcome::Taken]);
    let before_room = run.room();
    assert_eq!(
        run.refused("vm/snapshot", "db", named("dup")),
        "snapshot_exists"
    );
    assert_eq!(run.room(), before_room);
    assert!(run.p.vols["root"].rare.past.snaps.is_empty());
    assert!(run.p.vols["wal"].rare.past.snaps.is_empty());
    assert_eq!(run.p.vols["data"].rare.past.snaps.len(), 1);

    // Room check sums all disks: 45 + 20 = 65 GiB already used on a 100 GiB pool,
    // so another 45 GiB (110 GiB total) must be refused without touching any disk.
    assert_eq!(
        run.refused("vm/snapshot", "db", named("too-big")),
        "no_room_on"
    );
    assert_eq!(run.room(), before_room);
    assert!(run.p.vols["root"].rare.past.snaps.is_empty());
    assert!(run.p.vols["wal"].rare.past.snaps.is_empty());

    // Running VM without live_snapshots is refused cleanly.
    run.ask("vm/start", "db", json!({}));
    run.drive();
    assert_eq!(
        run.refused("vm/snapshot", "db", named("while-on")),
        "running"
    );
}

#[test]
fn vm_snapshot_live_writes_one_copy_entry_for_all_disks_and_handles_give_up() {
    let mut run = multi_disk_run();
    run.ask("vm/start", "db", json!({}));
    run.drive();
    assert_eq!(run.power.as_deref(), Some("on"));

    assert_eq!(run.ask_vm_snap("db", "noon", true), [Outcome::Taking]);
    let id = format!("snap-{:x}", run.offset);
    let (key, entry) = run.copy_entry();
    assert_eq!(key, format!("vm-qemu.copy.{id}.node-1"));
    let root_id = run.p.vols["root"].id.clone();
    let wal_id = run.p.vols["wal"].id.clone();
    let data_id = run.p.vols["data"].id.clone();
    assert_eq!(
        entry.unwrap(),
        json!({
            "format": 1,
            "copy": id,
            "ends": 0,
            "do": "snapshot",
            "vms": [{
                "vm": "db",
                "as": "db",
                "volumes": [
                    [root_id, id],
                    [wal_id, id],
                    [data_id, id],
                ]
            }]
        })
    );
    assert!(
        run.p.lists["node-1"]
            .copies
            .contains(&format!("{id}.node-1"))
    );

    // Driver finishes: storage-local reports all 3 volumes one by one.
    run.told.clear();
    assert_eq!(run.machine_said(&id, Said::Done(8)), []);
    for (idx, (vol, gib)) in [("root", 10u64), ("wal", 15), ("data", 20)]
        .into_iter()
        .enumerate()
    {
        let vid = run.p.vols[vol].id.clone();
        let said = run.step(Input::Volume {
            host: "node-1".to_owned(),
            id: vid,
            length: Some(gib << 30),
            owner: Some("db".to_owned()),
            has: Has {
                open: true,
                snapshots: vec![id.clone()],
                rolled: 0,
            },
            why: None,
        });
        if idx < 2 {
            assert_eq!(said, []);
            // Copy entry stays until every disk has settled.
            assert!(
                run.p.lists["node-1"]
                    .copies
                    .contains(&format!("{id}.node-1"))
            );
        } else {
            assert_eq!(said, [Outcome::Taken]);
        }
    }
    assert!(
        !run.p.lists["node-1"]
            .copies
            .contains(&format!("{id}.node-1"))
    );

    // Now test Said::GaveUp during a live multi-disk snapshot: all disks clean up,
    // one SnapshotGivenUp answer is emitted, and the copy entry is retracted.
    // First delete the previous snapshots so there is room again.
    for vol in ["root", "wal", "data"] {
        run.ask("volume/delete-snapshot", vol, named("noon"));
    }
    run.driven(true);
    assert_eq!(run.room(), (45, 4));

    assert_eq!(run.ask_vm_snap("db", "retry", true), [Outcome::Taking]);
    let id2 = format!("snap-{:x}", run.offset);
    let said = run.machine_said(&id2, Said::GaveUp("wal: too many pieces".to_owned()));
    match &said[..] {
        [Outcome::Refused(why)] => assert_eq!(why.word(), "snapshot_given_up"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        run.copy_entry(),
        (format!("vm-qemu.copy.{id2}.node-1"), None)
    );
    for vol in ["root", "wal", "data"] {
        assert!(run.p.vols[vol].rare.past.snaps.is_empty());
    }
    assert_eq!(run.room(), (45, 4));
}

#[test]
fn vm_snapshot_under_load_hundred_cycles_keeps_room_and_state_exact() {
    let mut run = multi_disk_run();
    run.ask("vm/start", "db", json!({}));
    run.drive();
    for i in 0..100u32 {
        let name = format!("snap-{i}");
        assert_eq!(run.ask_vm_snap("db", &name, true), [Outcome::Taking]);
        let id = format!("snap-{:x}", run.offset);
        assert_eq!(run.room(), (90, 7));
        if i % 5 == 0 {
            let said = run.machine_said(&id, Said::GaveUp("simulated refusal".to_owned()));
            assert_eq!(said.len(), 1);
            assert_eq!(run.room(), (45, 4));
            continue;
        }
        assert_eq!(run.machine_said(&id, Said::Done(5)), []);
        for (vol, gib) in [("root", 10u64), ("wal", 15), ("data", 20)] {
            let vid = run.p.vols[vol].id.clone();
            run.told.push((
                format!("storage-local.volume.{vid}"),
                Some(json!({"length": gib << 30, "owner": "db", "snapshots": [id]})),
            ));
        }
        assert_eq!(run.driven(true), [Outcome::Taken]);
        assert_eq!(run.room(), (90, 7));
        for vol in ["root", "wal", "data"] {
            run.ask("volume/delete-snapshot", vol, named(&name));
        }
        run.driven(true);
        assert_eq!(run.room(), (45, 4));
    }
    assert!(run.p.lists["node-1"].copies.is_empty());
    for vol in ["root", "wal", "data"] {
        assert!(run.p.vols[vol].rare.past.snaps.is_empty());
    }
}
