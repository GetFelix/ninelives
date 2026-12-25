//! The updates `apps` carries out, against an admission and a cluster that
//! fail in every way they can.

#![deny(unsafe_code)]
// Helpers outside a #[test] are not covered by clippy.toml's allowances.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};

use nl_library::app::{Act, Apps, State};
use nl_library::drive::{Ask, Drive, Event, WAIT};
use nl_library::request::Item;
use serde_json::{Value, json};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn workload(name: &str, v: u32) -> Value {
    json!({"workload": {"id": name, "spec": {"module": v, "input": format!("wl.{name}.in")}}})
}

fn vm(name: &str, vcpus: u32) -> Value {
    json!({"type": "ninelives:vm/create@1", "key": name, "body": {"vcpus": vcpus}})
}

fn body(version: u32, items: &[Value]) -> Value {
    json!({
        "entry": "getfelix/receipts",
        "version": format!("{version}.0.0"),
        "manifest": format!("sha256:{HASH}"),
        "items": items,
    })
}

/// Admission, the machines, and `apps` between them.
struct World {
    admission: Apps,
    drive: Drive,
    now: u64,
    at: u64,
    /// What `apps` asked for and admission has not seen.
    asks: Vec<Ask>,
    /// What was done, in order.
    did: Vec<String>,
    /// The programs that change to something that is never healthy, the VMs
    /// that turn ill after they were well, and the VMs whose backup fails.
    ill: BTreeSet<&'static str>,
    turns: BTreeSet<&'static str>,
    no_backup: BTreeSet<&'static str>,
    /// The steps admission refuses for a reason of its own.
    refuses: BTreeSet<&'static str>,
    disk: Disk,
}

/// The VM's disk, which somebody writes to whenever it runs and works: on its
/// old version, and on the new one once it was healthy.
#[derive(Default)]
struct Disk {
    runs: bool,
    works: bool,
    writes: u32,
    backup: Option<u32>,
}

fn world() -> World {
    let mut world = World {
        admission: Apps::default(),
        drive: Drive::default(),
        now: 1_000,
        at: 0,
        asks: Vec::new(),
        did: Vec::new(),
        ill: BTreeSet::new(),
        turns: BTreeSet::new(),
        no_backup: BTreeSet::new(),
        refuses: BTreeSet::new(),
        disk: Disk::default(),
    };
    let first = [workload("r-desk", 1), workload("r-read", 1), vm("r-db", 1)];
    world.request("ana", "start", &body(1, &first));
    world.did.clear();
    world
}

/// The reader and the VM change, the desk goes, the mailer is new.
fn next() -> Value {
    body(
        2,
        &[workload("r-read", 2), vm("r-db", 2), workload("r-mail", 1)],
    )
}

impl Disk {
    /// What `act` does to the disk. A6: nothing that somebody wrote is lost.
    fn act(&mut self, act: &Act, changes: bool) {
        match act {
            Act::Run(Item::Resource { .. }) => (self.runs, self.works) = (true, !changes),
            Act::BackUp(_) => (self.runs, self.backup) = (false, Some(self.writes)),
            Act::Restore(_) => {
                assert_eq!(self.backup, Some(self.writes), "a write was lost");
                (self.runs, self.works) = (true, true);
            }
            Act::Stop(Item::Resource { .. }) => self.runs = false,
            Act::Run(_) | Act::Stop(_) => {}
        }
    }
}

impl World {
    fn tell(&mut self, event: &Event) {
        self.now += 1_000;
        if self.disk.runs && self.disk.works {
            self.disk.writes += 1;
        }
        let asks = self.drive.step(self.now, event);
        self.asks.extend(asks);
    }

    /// One request: admission decides it, the machines act, `apps` hears.
    fn request(&mut self, by: &str, kind: &str, body: &Value) {
        self.at += 1;
        let at = self.at;
        let kind = format!("ninelives:app/{kind}@1");
        let acts = self.admission.take(at, by, &kind, "r", body);
        let shown = |name: &str| {
            let does = body["do"].as_str().unwrap_or("start");
            format!("{does} {name}")
        };
        let acts = acts.unwrap_or_else(|refused| panic!("{body}: {refused:?}"));
        let accepted = Event::Accepted {
            at,
            by: by.to_owned(),
            kind,
            key: "r".to_owned(),
            body: body.clone(),
        };
        self.tell(&accepted);
        for act in acts {
            self.disk.act(&act, body["do"] == "change");
            match act {
                Act::Run(item) | Act::Restore(item) | Act::Stop(item) => {
                    self.did.push(shown(item.name()));
                    let ill = self.ill.contains(item.name());
                    if body["do"] == "change" && !ill {
                        self.health(item.name(), at, true);
                        if self.turns.contains(item.name()) {
                            self.health(item.name(), at, false);
                        }
                    }
                }
                Act::BackUp(name) => {
                    self.did.push(shown(&name));
                    let ok = !self.no_backup.contains(name.as_str());
                    self.tell(&Event::BackedUp { step: at, ok });
                }
            }
        }
    }

    fn health(&mut self, program: &str, under: u64, healthy: bool) {
        self.disk.works |= healthy && program == "r-db";
        self.tell(&Event::Health {
            program: program.to_owned(),
            under,
            healthy,
        });
    }

    /// Runs until `apps` has nothing left to ask, letting time go by.
    fn run(&mut self) {
        for _ in 0..50 {
            while !self.asks.is_empty() {
                let ask = self.asks.remove(0);
                let step = format!(
                    "{} {}",
                    ask.body["do"].as_str().unwrap(),
                    ask.body["program"].as_str().unwrap_or_default()
                );
                if self.refuses.contains(step.trim()) {
                    let why = "over_limit".to_owned();
                    self.tell(&Event::Refused { ask, why });
                } else {
                    self.request("apps", "step", &ask.body);
                }
            }
            self.now += WAIT / 4;
            self.tell(&Event::Time);
        }
        assert_eq!(self.drive.apps(), &self.admission);
    }

    fn update(&mut self) -> &State {
        self.request("ben", "update", &next());
        self.run();
        let open = matches!(self.admission.get("r").unwrap().state, State::Updating(_));
        assert!(self.disk.runs || open, "the VM was left stopped");
        &self.admission.get("r").unwrap().state
    }

    fn versions(&self) -> BTreeMap<String, u64> {
        let version = |item: &Item| match item {
            Item::Workload { request, .. } => request["spec"]["module"].as_u64().unwrap(),
            Item::Resource { body, .. } => body["vcpus"].as_u64().unwrap(),
        };
        let runs = self.admission.running("r");
        runs.iter()
            .map(|item| (item.name().to_owned(), version(item)))
            .collect()
    }
}

fn are(expected: &[(&str, u64)]) -> BTreeMap<String, u64> {
    let own = |(name, version): &(&str, u64)| ((*name).to_owned(), *version);
    expected.iter().map(own).collect()
}

const OLD: [(&str, u64); 3] = [("r-desk", 1), ("r-read", 1), ("r-db", 1)];

#[test]
fn an_update_that_goes_well() {
    let mut world = world();
    assert_eq!(*world.update(), State::Running);
    assert_eq!(
        world.did,
        [
            "change r-read",
            "back-up r-db",
            "change r-db",
            "change r-mail",
            "stop r-desk"
        ]
    );
    assert_eq!(
        world.versions(),
        are(&[("r-read", 2), ("r-db", 2), ("r-mail", 1)])
    );
}

#[test]
fn a_failed_backup_starts_the_vm_again_and_goes_back() {
    let mut world = world();
    world.no_backup.insert("r-db");
    assert_eq!(*world.update(), State::Running);
    assert_eq!(
        world.did,
        ["change r-read", "back-up r-db", "back r-db", "back r-read"]
    );
    assert!(world.disk.writes > 0);
    assert_eq!(world.versions(), are(&OLD));
}

/// The VM never worked, so its backup is as good as it is. What is gone was
/// never stopped.
#[test]
fn a_program_that_never_turns_healthy_takes_all_of_it_back() {
    for ill in ["r-read", "r-mail", "r-db"] {
        let mut world = world();
        world.ill.extend([ill, "r-db"]);
        assert_eq!(*world.update(), State::Running);
        assert_eq!(
            world.did[4..],
            ["back r-mail", "back r-db", "back r-read"],
            "{ill}"
        );
        assert_eq!(world.versions(), are(&OLD));
        assert_eq!(world.admission.get("r").unwrap().app.entry.version.0, 1);
    }
}

/// Somebody may have written to the VM while it worked.
#[test]
fn a_vm_that_worked_is_left_for_a_person() {
    let mut world = world();
    world.ill.insert("r-mail");
    assert_eq!(*world.update(), State::Halfway);
    assert_eq!(world.did[4..], ["back r-mail", "back r-read"]);
    assert_eq!(
        world.versions(),
        are(&[("r-desk", 1), ("r-read", 1), ("r-db", 2)])
    );

    let mut turned = self::world();
    turned.turns.insert("r-db");
    assert_eq!(*turned.update(), State::Halfway);
    assert_eq!(turned.versions()["r-db"], 2);
}

/// Whatever admission refuses, `apps` asks for it once.
#[test]
fn a_refused_step_goes_back_and_is_not_asked_again() {
    for (step, does) in [
        ("change r-db", 2),
        ("back-up r-db", 1),
        ("change r-read", 0),
    ] {
        let mut world = world();
        world.refuses.insert(step);
        assert_eq!(*world.update(), State::Running);
        assert_eq!(world.versions(), are(&OLD));
        assert_eq!(
            world
                .did
                .iter()
                .filter(|did| !did.starts_with("back "))
                .count(),
            does
        );
    }
    let mut world = world();
    world.ill.insert("r-read");
    world.ill.insert("r-db");
    world.refuses.insert("back r-read");
    assert_eq!(*world.update(), State::Halfway);
    assert_eq!(world.versions()["r-read"], 2);

    // A VM that was only backed up starts again with the end, if not before.
    let mut world = self::world();
    world.no_backup.insert("r-db");
    world.refuses.insert("back r-db");
    assert_eq!(*world.update(), State::Running);
    assert_eq!(world.did.last().unwrap(), "end r-db");

    let mut open = self::world();
    open.refuses.insert("end");
    assert!(matches!(open.update(), State::Updating(_)));
    open.request("ana", "stop", &json!({}));
    open.run();
    assert_eq!(open.admission.get("r").unwrap().state, State::Stopped);
}

/// A person who stops the app ends the update wherever it is.
#[test]
fn a_stop_ends_an_update_at_any_step() {
    for steps in 0..5 {
        let mut world = world();
        world.request("ben", "update", &next());
        for _ in 0..steps {
            let ask = world.asks.remove(0);
            world.request("apps", "step", &ask.body);
        }
        // A step that was asked for before the stop is refused after it.
        let late = world.asks.clone();
        world.request("ana", "stop", &json!({}));
        for ask in late {
            assert!(world.admission.step("r", &ask.body).is_err());
        }
        world.asks.clear();
        world.run();
        assert_eq!(world.versions(), BTreeMap::new());
    }
}

/// What a program did before the change does not make the change good.
#[test]
fn an_old_report_of_health_does_not_count() {
    let mut world = world();
    world.ill.extend(["r-read", "r-db", "r-mail"]);
    world.request("ben", "update", &next());
    for _ in 0..4 {
        let ask = world.asks.remove(0);
        world.request("apps", "step", &ask.body);
    }
    let before = world.at - 3;
    for program in ["r-read", "r-db", "r-mail"] {
        // Not `World::health`: nobody can write to the VM for it.
        world.tell(&Event::Health {
            program: program.to_owned(),
            under: before,
            healthy: true,
        });
    }
    assert_eq!(world.asks, []);
    assert!(world.drive.failed("r").is_none());
    world.run();
    assert_eq!(world.versions(), are(&OLD));
}
