#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::*;
use crate::pick::{Machine, PLUGINS};
use crate::placement::action;

const CREATE: &str = "ninelives:vm/create@1";
const CHANGE: &str = "ninelives:vm/reconfigure@1";
const DELETE: &str = "ninelives:vm/delete@1";

/// The controller and the drivers behind it, which do at once what they are
/// told.
struct Cluster {
    p: Placement,
    offset: u64,
}

impl Cluster {
    fn new(hosts: &[&str]) -> Self {
        let mut p = Placement::new();
        for host in hosts {
            p.step(Input::Machine {
                host: (*host).to_owned(),
                facts: Some(Machine {
                    vcpus: 64,
                    memory_mib: 1 << 17,
                    pool_bytes: 4 << 40,
                    labels: BTreeSet::new(),
                    plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
                    heard: std::collections::BTreeMap::new(),
                    arm: false,
                    stops_ms: 0,
                    migrate_addr: None,
                }),
            });
        }
        let mut c = Self { p, offset: 0 };
        c.network("office", Some(120));
        c.network("lab", Some(130));
        c
    }

    fn network(&mut self, name: &str, vlan: Option<u16>) {
        self.p.step(Input::Network {
            name: name.to_owned(),
            vlan,
            copy: None,
            addr: None,
        });
    }

    fn ask(&mut self, name: &str, kind: &str, body: Value) -> Outcome {
        self.offset += 1;
        let out = self.p.step(Input::Decision {
            cause: Cause {
                stream: "wl.admission.out".to_owned(),
                offset: self.offset,
                request: self.offset,
            },
            by: "ann".to_owned(),
            of: Of::kind(kind),
            name: name.to_owned(),
            action: action(kind, &body).unwrap(),
        });
        let outcome = out.iter().find_map(|o| match o {
            Output::Answer(a) => Some(a.outcome.clone()),
            _ => None,
        });
        crate::placement::tests::whole(&self.p);
        self.drivers(out);
        outcome.unwrap()
    }

    /// Every driver reports what it was just told, until nothing is new.
    fn drivers(&mut self, mut out: Vec<Output>) {
        while !out.is_empty() {
            let mut next = Vec::new();
            for o in out {
                let Output::Desired { key, value } = o else {
                    continue;
                };
                let hosts: Vec<String> = self.p.machines.keys().cloned().collect();
                if let Some(id) = key.strip_prefix("storage-local.volume.") {
                    let v: Option<Value> = value.map(|v| serde_json::from_slice(&v).unwrap());
                    for host in hosts {
                        if v.as_ref().is_some_and(|v| v["host"] != json!(host)) {
                            continue;
                        }
                        next.extend(self.p.step(Input::Volume {
                            host,
                            id: id.to_owned(),
                            length: v.as_ref().map(|v| v["length"].as_u64().unwrap()),
                            owner: v.as_ref().map(|v| v["owner"].as_str().unwrap().to_owned()),
                            has: crate::placement::Has::default(),
                            why: None,
                        }));
                    }
                } else if let (Some(name), None) = (key.strip_prefix("vm-qemu.vm."), &value) {
                    for host in hosts {
                        next.extend(self.p.step(Input::Vm {
                            host,
                            name: name.to_owned(),
                            here: false,
                            why: None,
                            guest_off: false,
                        }));
                    }
                }
            }
            out = next;
        }
    }

    /// Sends an undo's request as the person would.
    fn send(&mut self, u: &Undo) -> Outcome {
        let r = u.request.clone().unwrap();
        self.ask(&r.key, r.kind, r.body.write())
    }
}

fn vm(memory_mib: u32, disks: Value, networks: &[&str]) -> Value {
    let nics: Vec<Value> = networks.iter().map(|n| json!({"network": n})).collect();
    json!({"vcpus": 2, "memory_mib": memory_mib, "disks": disks, "nics": nics})
}

fn db() -> Cluster {
    let mut c = Cluster::new(&["n1"]);
    c.ask(
        "db",
        CREATE,
        vm(
            4096,
            json!([{"size_gib": 20, "boot": true}, {"size_gib": 100, "name": "pgdata"}]),
            &["office"],
        ),
    );
    c
}

fn volumes(p: &Placement, name: &str) -> Vec<String> {
    p.vms[name].disks.clone()
}

#[test]
fn a_changed_vm_goes_back() {
    let mut c = db();
    let then = c.p.clone();
    c.ask(
        "scratch",
        "ninelives:volume/create@1",
        json!({"size_gib": 5}),
    );
    c.ask(
        "db",
        CHANGE,
        vm(
            8192,
            json!([{"volume": "db-disk0", "boot": true}, {"volume": "scratch"}]),
            &["office"],
        ),
    );
    let u = undo(&then, &c.p, "db");
    assert_eq!(
        u.changes,
        [
            Change::MemoryMib {
                now: 8192,
                then: 4096
            },
            Change::Detach("scratch".to_owned()),
            Change::Attach("pgdata".to_owned()),
        ]
    );
    assert_eq!((u.left.as_slice(), &u.refused), ([].as_slice(), &None));
    // The disk that was made with the VM is named now, or the request would
    // make an empty one in its place.
    let body = u.request.as_ref().unwrap().body.write();
    assert_eq!(
        body["disks"],
        json!([{"volume": "db-disk0", "boot": true, "read_only": false},
               {"volume": "pgdata", "boot": false, "read_only": false}])
    );
    assert_eq!(c.send(&u), Outcome::Changed);
    assert_eq!(described(&c.p.vms["db"]), described(&then.vms["db"]));
    assert_eq!(c.p.volume("scratch").unwrap().attached, None);
    // And the undo can be undone.
    assert_eq!(undo(&then, &c.p, "db").request, None);
}

#[test]
fn nothing_changed_is_no_request() {
    let c = db();
    let u = undo(&c.p, &c.p, "db");
    assert_eq!((u.request, u.changes, u.left), (None, vec![], vec![]));
}

#[test]
fn a_deleted_vm_comes_back_on_its_volumes() {
    let mut c = db();
    let then = c.p.clone();
    c.ask("db", DELETE, json!({"volumes": "keep"}));
    assert!(!c.p.vms.contains_key("db"));
    let u = undo(&then, &c.p, "db");
    assert_eq!(u.changes, [Change::Made]);
    assert_eq!(
        u.left,
        [
            Left::FirmwareSettings,
            Left::NewMac {
                card: 1,
                network: "office".to_owned()
            }
        ]
    );
    assert_eq!(
        c.send(&u),
        Outcome::Placed {
            host: "n1".to_owned()
        }
    );
    assert_eq!(volumes(&c.p, "db"), ["db-disk0", "pgdata"]);
}

#[test]
fn a_volume_of_the_same_name_is_not_the_one_it_was() {
    let mut c = db();
    let then = c.p.clone();
    c.ask(
        "db",
        CHANGE,
        vm(
            4096,
            json!([{"volume": "db-disk0", "boot": true}]),
            &["office"],
        ),
    );
    c.ask("pgdata", "ninelives:volume/delete@1", json!({}));
    let u = undo(&then, &c.p, "db");
    assert_eq!(u.left, [Left::VolumeGone("pgdata".to_owned())]);
    assert_eq!(u.request, None);

    c.ask(
        "pgdata",
        "ninelives:volume/create@1",
        json!({"size_gib": 100}),
    );
    let u = undo(&then, &c.p, "db");
    assert_eq!(u.left, [Left::VolumeReplaced("pgdata".to_owned())]);
    assert_eq!(u.request, None);
}

#[test]
fn a_volume_that_is_in_use_or_grown_is_said() {
    let mut c = db();
    let then = c.p.clone();
    c.ask(
        "db",
        CHANGE,
        vm(
            2048,
            json!([{"volume": "db-disk0", "boot": true}]),
            &["office"],
        ),
    );
    c.ask(
        "db2",
        CREATE,
        vm(
            1024,
            json!([{"size_gib": 10, "boot": true}, {"volume": "pgdata"}]),
            &[],
        ),
    );
    c.ask(
        "db-disk0",
        "ninelives:volume/grow@1",
        json!({"size_gib": 40}),
    );
    let u = undo(&then, &c.p, "db");
    assert_eq!(
        u.left,
        [
            Left::VolumeGrown {
                volume: "db-disk0".to_owned(),
                then: 20 << 30,
                now: 40 << 30
            },
            Left::VolumeTaken {
                volume: "pgdata".to_owned(),
                vm: "db2".to_owned()
            },
        ]
    );
    // The rest goes back, and the other VM keeps the volume.
    assert_eq!(c.send(&u), Outcome::Changed);
    assert_eq!(volumes(&c.p, "db2"), ["db2-disk0", "pgdata"]);
}

#[test]
fn a_lost_boot_disk_or_vm_is_no_request() {
    let mut c = db();
    let then = c.p.clone();
    c.ask("db", DELETE, json!({"volumes": "delete"}));
    let u = undo(&then, &c.p, "db");
    assert_eq!(
        u.left,
        [
            Left::VolumeGone("db-disk0".to_owned()),
            Left::VolumeGone("pgdata".to_owned()),
            Left::FirmwareSettings,
            Left::NoBootDisk
        ]
    );
    assert_eq!(u.request, None);
    // Made after the moment asked about.
    let u = undo(&Placement::new(), &then, "db");
    assert_eq!((u.left, u.request), (vec![Left::NotThere], None));
}

#[test]
fn networks_that_went_or_changed_are_said() {
    let mut c = db();
    c.ask(
        "db",
        CHANGE,
        vm(
            4096,
            json!([{"volume": "db-disk0", "boot": true}, {"volume": "pgdata"}]),
            &["office", "lab"],
        ),
    );
    let then = c.p.clone();
    c.ask(
        "db",
        CHANGE,
        vm(
            4096,
            json!([{"volume": "db-disk0", "boot": true}, {"volume": "pgdata"}]),
            &[],
        ),
    );
    c.network("lab", None);
    c.network("office", Some(121));
    let u = undo(&then, &c.p, "db");
    assert_eq!(
        u.changes,
        [Change::Networks {
            now: vec![],
            then: vec!["office".to_owned()]
        }]
    );
    assert_eq!(
        u.left,
        [
            Left::NetworkChanged("office".to_owned()),
            Left::NetworkGone("lab".to_owned()),
            Left::NewMac {
                card: 1,
                network: "office".to_owned()
            },
        ]
    );
}

#[test]
fn a_request_that_would_be_refused_says_so() {
    let mut c = db();
    let then = c.p.clone();
    c.ask(
        "db",
        CHANGE,
        vm(
            1024,
            json!([{"volume": "db-disk0", "boot": true}, {"volume": "pgdata"}]),
            &["office"],
        ),
    );
    c.p.step(Input::Machine {
        host: "n1".to_owned(),
        facts: None,
    });
    let u = undo(&then, &c.p, "db");
    assert!(u.request.is_some());
    assert_eq!(u.refused, Some(Refusal::MachineDown("n1".to_owned())));
}

#[test]
fn a_volume_on_another_machine_is_said() {
    let mut c = Cluster::new(&["n1"]);
    let disks =
        json!([{"size_gib": 20, "boot": true, "name": "root"}, {"size_gib": 9, "name": "x"}]);
    c.ask("db", CREATE, vm(1024, disks, &[]));
    let then = c.p.clone();
    c.ask("db", DELETE, json!({"volumes": "keep"}));
    // Made anew, on the machine with more memory.
    c.p.step(Input::Machine {
        host: "n2".to_owned(),
        facts: Some(Machine {
            memory_mib: 1 << 19,
            ..c.p.machines["n1"].clone()
        }),
    });
    let disks = json!([{"size_gib": 20, "boot": true}]);
    c.ask("db", CREATE, vm(1024, disks, &[]));
    assert_eq!(c.p.host_of("db"), Some("n2"));
    let u = undo(&then, &c.p, "db");
    let elsewhere = |v: &str| Left::VolumeElsewhere {
        volume: v.to_owned(),
        host: "n1".to_owned(),
    };
    assert_eq!(
        u.left,
        [
            elsewhere("root"),
            elsewhere("x"),
            Left::FirmwareSettings,
            Left::NoBootDisk
        ]
    );
    assert_eq!(u.request, None);
}

/// A small generator, so that the histories are the same on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }

    fn one<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[usize::try_from(self.roll(of.len() as u64)).unwrap()]
    }
}

/// A description that is mostly possible: its own volumes and free ones, on
/// one machine, and now and then one that is another's.
fn random_vm(d: &mut Dice, p: &Placement, name: &str, fresh: &mut u32) -> Value {
    let mut disks = Vec::new();
    let mut host = p.vms.get(name).map(|v| v.host.clone());
    for (v, vol) in &p.vols {
        let free = vol.attached.as_deref().is_none_or(|vm| vm == name)
            && (host.is_none() || vol.host.is_none() || vol.host == host);
        if d.roll(2) == 0 && (free || d.roll(20) == 0) {
            host = host.or_else(|| vol.host.clone());
            disks.push(json!({"volume": v, "read_only": d.roll(4) == 0}));
        }
    }
    if disks.is_empty() || d.roll(3) == 0 {
        disks.push(json!({"size_gib": 1 + d.roll(9)}));
    }
    if d.roll(6) == 0 {
        *fresh += 1;
        disks.push(json!({"size_gib": 3, "name": format!("n{fresh}")}));
    }
    let boot = usize::try_from(d.roll(disks.len() as u64)).unwrap();
    disks[boot]["boot"] = json!(true);
    let networks: Vec<&str> = (0..d.roll(3)).map(|_| *d.one(&["office", "lab"])).collect();
    let mut body = vm(*d.one(&[512, 1024, 2048]), json!(disks), &networks);
    if d.roll(3) == 0 && !networks.is_empty() {
        body["nics"][0]["address"] = json!(*d.one(&["10.0.0.8", "10.0.0.9"]));
    }
    if d.roll(3) == 0 {
        body["cloud_init"] = json!({"user": *d.one(&["ann", "ben"])});
    }
    body
}

/// An address that a card asked for comes back with the card.
#[test]
fn a_cards_own_address_comes_back() {
    let mut c = Cluster::new(&["a"]);
    let disks = json!([{"size_gib": 10, "boot": true}]);
    let mut asked = vm(1024, disks, &["office"]);
    asked["nics"][0]["address"] = json!("10.0.0.9");
    c.ask("db", CREATE, asked);
    let then = c.p.clone();
    let disks = json!([{"volume": "db-disk0", "boot": true}]);
    c.ask("db", CHANGE, vm(1024, disks, &["office"]));
    let u = undo(&then, &c.p, "db");
    let [change] = &u.changes[..] else {
        panic!("{:?}", u.changes);
    };
    assert_eq!(change.to_string(), "networks office -> office at 10.0.0.9");
    assert!(u.left.is_empty() && u.refused.is_none(), "{u:?}");
    let body = serde_json::to_value(u.request.unwrap().body).unwrap();
    assert_eq!(body["nics"][0]["address"], "10.0.0.9");
}

/// Any history, any moment in it: what an accepted undo leaves different is
/// what it listed, no volume is made or lost, and no other VM is touched
/// (K5).
#[test]
fn what_differs_is_what_was_listed() {
    let (mut sent, mut partial, mut refused) = (0, 0, 0);
    for seed in 1..=600_u64 {
        let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut c = Cluster::new(&["n1", "n2"]);
        let mut history = vec![c.p.clone()];
        let mut fresh = 0;
        for _ in 0..25 {
            let name = *d.one(&["a", "b"]);
            let volume = *d.one(&["x", "y", "z"]);
            match d.roll(12) {
                0..=2 => {
                    c.ask(volume, "ninelives:volume/create@1", json!({"size_gib": 4}));
                }
                3 => {
                    let gib = 4 + d.roll(30);
                    c.ask(volume, "ninelives:volume/grow@1", json!({"size_gib": gib}));
                }
                4 => {
                    c.ask(volume, "ninelives:volume/delete@1", json!({}));
                }
                5 | 6 => {
                    let body = random_vm(&mut d, &c.p, name, &mut fresh);
                    c.ask(name, CREATE, body);
                }
                7..=9 => {
                    let body = random_vm(&mut d, &c.p, name, &mut fresh);
                    c.ask(name, CHANGE, body);
                }
                10 => {
                    let how = *d.one(&["keep", "delete"]);
                    c.ask(name, DELETE, json!({"volumes": how}));
                }
                _ if d.roll(6) == 0 => {
                    c.p.step(Input::Machine {
                        host: "n2".to_owned(),
                        facts: None,
                    });
                }
                _ => {
                    let vlan = *d.one(&[None, Some(130), Some(131)]);
                    c.network("lab", vlan);
                }
            }
            history.push(c.p.clone());
        }
        let then = d.one(&history).clone();
        for name in ["a", "b"] {
            let u = undo(&then, &c.p, name);
            let Some(was) = then.vms.get(name) else {
                assert_eq!(u.left, [Left::NotThere]);
                continue;
            };
            if u.left == [Left::Deleting] {
                assert!(c.p.vms[name].phase != Phase::Live && u.request.is_none());
                continue;
            }
            let mut want = described(was);
            want.disks.retain(|d| {
                let v = d.volume.clone().unwrap();
                !u.left.iter().any(|l| match l {
                    Left::VolumeGone(x) | Left::VolumeReplaced(x) => *x == v,
                    Left::VolumeTaken { volume, .. } | Left::VolumeElsewhere { volume, .. } => {
                        *volume == v
                    }
                    _ => false,
                })
            });
            want.nics
                .retain(|n| !u.left.contains(&Left::NetworkGone(n.network.clone())));
            if u.request.is_none() {
                assert!(u.changes.is_empty());
                assert!(
                    u.left.contains(&Left::NoBootDisk) || described(&c.p.vms[name]) == want,
                    "seed {seed}: no request, and it isn't as it was"
                );
                continue;
            }
            let mut after = Cluster {
                p: c.p.clone(),
                offset: c.offset,
            };
            let outcome = after.send(&u);
            if let Some(r) = &u.refused {
                assert_eq!(outcome, Outcome::Refused(r.clone()), "seed {seed}");
                // What is known beforehand is listed, not left to a refusal.
                assert!(
                    !matches!(
                        r,
                        Refusal::Apart(..)
                            | Refusal::Attached { .. }
                            | Refusal::NoVolume(_)
                            | Refusal::NoNetwork(_)
                    ),
                    "seed {seed}: {r}"
                );
                refused += 1;
                continue;
            }
            assert!(
                !matches!(outcome, Outcome::Refused(_)),
                "seed {seed}: {outcome:?}"
            );
            let is = &after.p.vms[name];
            assert_eq!(described(is), want, "seed {seed}");
            assert_eq!(
                is.vars != was.vars,
                u.left.contains(&Left::FirmwareSettings)
            );
            for v in &is.disks {
                assert_eq!(after.p.vols[v].id, then.vols[v].id, "seed {seed}");
                let grown = after.p.vols[v].bytes != then.vols[v].bytes;
                assert_eq!(
                    grown,
                    u.left
                        .iter()
                        .any(|l| matches!(l, Left::VolumeGrown { volume, .. } if volume == v))
                );
            }
            for (i, (mac, vlan)) in is.nics.iter().enumerate() {
                let old = was
                    .ask
                    .nics
                    .iter()
                    .zip(&was.nics)
                    .filter(|(n, _)| want.nics.contains(n))
                    .nth(i)
                    .unwrap();
                let network = want.nics[i].network.clone();
                assert_eq!(
                    *mac != old.1.0,
                    u.left.contains(&Left::NewMac {
                        card: i + 1,
                        network: network.clone()
                    })
                );
                // A card whose network was gone for a while is on it again.
                assert!(
                    *vlan == old.1.1
                        || old.1.1.is_none()
                        || u.left.contains(&Left::NetworkChanged(network))
                );
            }
            let ids = |p: &Placement| -> BTreeSet<String> {
                p.vols.values().map(|v| v.id.clone()).collect()
            };
            assert_eq!(ids(&after.p), ids(&c.p), "seed {seed}");
            let other = if name == "a" { "b" } else { "a" };
            assert_eq!(after.p.vms.get(other), c.p.vms.get(other), "seed {seed}");
            sent += 1;
            partial += u32::from(!u.left.is_empty());
        }
    }
    assert!(
        sent > 200 && partial > 50,
        "{sent} sent, {partial} in part, {refused} refused"
    );
}

#[test]
fn placement_and_ha_field_changes_are_listed_and_undone() {
    let mut c = Cluster::new(&["n1", "n2"]);
    let made = c.ask(
        "app",
        CREATE,
        json!({
            "vcpus": 2,
            "memory_mib": 2048,
            "disks": [{"size_gib": 10, "boot": true, "name": "app-root"}],
            "nics": [{"network": "office"}],
            "spread": "web",
            "priority": "high",
            "grace_s": 45
        }),
    );
    assert!(matches!(made, Outcome::Placed { .. }), "{made:?}");
    let then = c.p.clone();
    let changed = c.ask(
        "app",
        CHANGE,
        json!({
            "vcpus": 2,
            "memory_mib": 2048,
            "disks": [{"volume": "app-root", "boot": true}],
            "nics": [{"network": "office"}],
            "priority": "low",
            "grace_s": 90
        }),
    );
    assert_eq!(changed, Outcome::Changed);
    let u = undo(&then, &c.p, "app");
    assert_eq!(
        u.changes,
        [
            Change::Spread {
                now: None,
                then: Some("web".to_owned())
            },
            Change::Priority {
                now: crate::body::Priority::Low,
                then: crate::body::Priority::High,
            },
            Change::GraceS {
                now: Some(90),
                then: Some(45),
            },
        ]
    );
    assert_eq!(c.send(&u), Outcome::Changed);
    assert_eq!(described(&c.p.vms["app"]), described(&then.vms["app"]));
    assert_eq!(undo(&then, &c.p, "app").request, None);

    // Pinned machine change is also detected and undone.
    let made_pin = c.ask(
        "pinned",
        CREATE,
        json!({
            "vcpus": 2,
            "memory_mib": 2048,
            "disks": [{"size_gib": 10, "boot": true, "name": "pin-root"}],
            "nics": [{"network": "office"}],
            "machine": "n1"
        }),
    );
    assert_eq!(
        made_pin,
        Outcome::Placed {
            host: "n1".to_owned()
        }
    );
    let then_pin = c.p.clone();
    let unpinned = c.ask(
        "pinned",
        CHANGE,
        json!({
            "vcpus": 2,
            "memory_mib": 2048,
            "disks": [{"volume": "pin-root", "boot": true}],
            "nics": [{"network": "office"}]
        }),
    );
    assert_eq!(unpinned, Outcome::Changed);
    let u_pin = undo(&then_pin, &c.p, "pinned");
    assert_eq!(
        u_pin.changes,
        [Change::Machine {
            now: None,
            then: Some("n1".to_owned())
        }]
    );
    assert_eq!(c.send(&u_pin), Outcome::Changed);
    assert_eq!(
        described(&c.p.vms["pinned"]),
        described(&then_pin.vms["pinned"])
    );
}
