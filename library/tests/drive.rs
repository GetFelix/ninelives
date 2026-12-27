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
use nl_library::drive::{Ask, Drive, Event, LOOK, Look, PATIENCE, RETRY, WAIT, Wish};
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
    /// What `apps` asked for and admission has not seen, and the looks that
    /// nobody has taken.
    asks: Vec<Ask>,
    looks: Vec<Look>,
    /// The state each update was told to be in, one after the other.
    told: Vec<String>,
    /// How asks go wrong, one after the other. None is as [`Lost::Not`].
    lost: Vec<Lost>,
    /// The programs that were seen to be healthy.
    seen: BTreeSet<String>,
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

/// What becomes of one ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    /// Nothing: the answer comes before the decision.
    Not,
    /// Nothing, but the decision comes first.
    Late,
    /// It never got to the log.
    Ask,
    /// It did, and nobody knows. The decision comes.
    Answer,
    /// It did, and nobody knows. The decision comes after the next ask.
    Both,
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
        looks: Vec::new(),
        told: Vec::new(),
        lost: Vec::new(),
        seen: BTreeSet::new(),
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
            // No update has one of a copy's.
            Act::Run(_) | Act::Stop(_) | Act::Copy(_) | Act::Keep | Act::End => {}
        }
    }
}

impl World {
    fn tell(&mut self, event: &Event) {
        self.now += 100;
        if self.disk.runs && self.disk.works {
            self.disk.writes += 1;
        }
        // Nothing is lost by a snapshot at any point.
        let kept = serde_json::from_str(&self.drive.write()).unwrap();
        assert_eq!(Drive::read(kept).as_ref(), Ok(&self.drive));
        let moved = self.drive.step(self.now, event);
        for wish in moved.wishes {
            match wish {
                Wish::Ask(ask) => self.asks.push(ask),
                Wish::Look(look) => self.looks.push(look),
            }
        }
        for (key, told) in moved.told {
            assert!(key == "r" || key == "t", "{key}");
            self.told.push(told["state"].as_str().unwrap().to_owned());
        }
        // The alarm is never for a time that has been, or it would never stop.
        assert!(self.drive.wake().is_none_or(|wake| wake > self.now));
    }

    /// One request: admission decides it, the machines act, `apps` hears.
    fn request(&mut self, by: &str, kind: &str, body: &Value) {
        self.at += 1;
        self.decide(self.at, by, kind, "r", body);
    }

    fn decide(&mut self, at: u64, by: &str, kind: &str, key: &str, body: &Value) {
        let kind = format!("ninelives:app/{kind}@1");
        let shown = |name: &str| {
            let does = body["do"].as_str().unwrap_or("start");
            format!("{does} {name}")
        };
        let step = shown(body["program"].as_str().unwrap_or_default());
        let acts = match self.refuses.contains(step.trim()) {
            true => Err("over_limit".to_owned()),
            false => {
                let taken = self.admission.take(at, by, &kind, key, body);
                taken.map_err(|refused| refused.reason.to_owned())
            }
        };
        let acts = match acts {
            Ok(acts) => acts,
            Err(why) => {
                let key = key.to_owned();
                self.tell(&Event::Refused { at, key, why });
                return;
            }
        };
        let accepted = Event::Accepted {
            at,
            by: by.to_owned(),
            kind,
            key: key.to_owned(),
            body: body.clone(),
        };
        self.tell(&accepted);
        for act in acts {
            self.disk.act(&act, body["do"] == "change");
            match act {
                Act::Run(item) | Act::Restore(item) | Act::Stop(item) => {
                    self.did.push(shown(item.name()));
                }
                Act::BackUp(name) => {
                    self.did.push(shown(&name));
                    let ok = !self.no_backup.contains(name.as_str());
                    self.tell(&Event::BackedUp { step: at, ok });
                }
                Act::Copy(_) | Act::Keep | Act::End => {}
            }
        }
    }

    /// The service takes the look `look`.
    fn look(&mut self, look: &Look) {
        let found = look.programs.keys().map(|name| {
            let ill = self.ill.contains(name.as_str())
                || self.turns.contains(name.as_str()) && !self.seen.insert(name.clone());
            (name.clone(), ill.then(|| "it is ill".to_owned()))
        });
        let found: BTreeMap<_, _> = found.collect();
        // The VM's ports open once it is healthy.
        self.disk.works |= found.get("r-db") == Some(&None);
        let found = Some(found);
        self.tell(&Event::Looked { n: look.n, found });
    }

    /// Runs until `apps` has nothing left to do, letting time go by as its alarm
    /// says.
    fn run(&mut self) {
        let mut later: Vec<(u64, String, Value)> = Vec::new();
        for _ in 0..300 {
            while !self.asks.is_empty() {
                let ask = self.asks.remove(0);
                let lost = self.lost.pop().unwrap_or(Lost::Not);
                self.at += u64::from(lost != Lost::Ask);
                let at = self.at;
                let known = matches!(lost, Lost::Not | Lost::Late).then_some(at);
                let asked = Event::Asked {
                    n: ask.n,
                    at: known,
                };
                let before = std::mem::take(&mut later);
                if lost != Lost::Late {
                    self.tell(&asked);
                }
                for (at, key, body) in before {
                    self.decide(at, "apps", "step", &key, &body);
                }
                match lost {
                    Lost::Ask => {}
                    Lost::Both => later.push((at, ask.key, ask.body)),
                    _ => self.decide(at, "apps", "step", &ask.key, &ask.body),
                }
                if lost == Lost::Late {
                    self.tell(&asked);
                }
            }
            while !self.looks.is_empty() {
                let look = self.looks.remove(0);
                self.look(&look);
            }
            let Some(wake) = self.drive.wake() else {
                break;
            };
            self.now = wake;
            self.tell(&Event::Time);
        }
        assert_eq!(self.drive.wake(), None);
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

/// The looks go on for as long as somebody may still get well, and what they
/// find is told once.
#[test]
fn a_program_has_ten_minutes_to_get_well() {
    let mut world = world();
    world.ill.insert("r-mail");
    world.request("ben", "update", &next());
    while let Some(ask) = world.asks.first().cloned() {
        world.asks.clear();
        world.request("apps", "step", &ask.body);
    }
    let since = world.now;
    let mut looks = 0;
    while world.now < since + WAIT - LOOK {
        world.now = world.drive.wake().unwrap();
        world.tell(&Event::Time);
        let look = world.looks.remove(0);
        assert_eq!(look.key, "r");
        assert_eq!(look.entry.version.0, 2);
        let all: Vec<&str> = look.programs.keys().map(String::as_str).collect();
        assert_eq!(all, ["r-db", "r-mail", "r-read"]);
        assert_eq!(
            [true, false, false],
            [0, 1, 2].map(|i| look.programs[all[i]].vm)
        );
        world.look(&look);
        looks += 1;
    }
    assert!((58..=60).contains(&looks), "{looks}");
    assert_eq!(world.drive.failed("r"), None);
    // The last thing told is who is ill.
    assert_eq!(world.told.last().unwrap(), "waiting");
    let told = world.told.len();
    world.ill.clear();
    world.run();
    assert_eq!(world.admission.get("r").unwrap().state, State::Running);
    assert_eq!(world.versions()["r-mail"], 1);
    assert_eq!(world.told[told..], ["waiting", "ending", "done"]);
}

/// `apps` was off for an hour, or nobody could look. That says nothing about the
/// programs.
#[test]
fn nothing_goes_back_before_somebody_looked() {
    let mut world = world();
    world.request("ben", "update", &next());
    while let Some(ask) = world.asks.first().cloned() {
        world.asks.clear();
        world.request("apps", "step", &ask.body);
    }
    world.now += 6 * WAIT;
    world.tell(&Event::Time);
    for n in 0..5 {
        let look = world.looks.remove(0);
        assert!(world.looks.is_empty());
        let found = None;
        world.tell(&Event::Looked { n: look.n, found });
        assert_eq!(world.drive.failed("r"), None, "{n}");
        assert!(world.looks.is_empty());
        assert_eq!(world.drive.wake(), Some(world.now + RETRY));
        world.now += RETRY;
        world.tell(&Event::Time);
    }
    // One that is never answered is made again, and its answer is late.
    let lost = world.looks.remove(0);
    world.now += PATIENCE;
    world.tell(&Event::Time);
    let ill = |look: &Look| {
        let all = look.programs.keys();
        Some(all.map(|n| (n.clone(), Some("off".to_owned()))).collect())
    };
    let found = ill(&lost);
    world.tell(&Event::Looked { n: lost.n, found });
    assert_eq!(world.drive.failed("r"), None);
    world.run();
    assert_eq!(world.admission.get("r").unwrap().state, State::Running);
}

/// Each ask, one or two in a row, may be lost, or its answer. The same steps are
/// done, each once.
#[test]
fn an_ask_that_is_lost_is_made_again_and_done_once() {
    let all = [Lost::Not, Lost::Late, Lost::Ask, Lost::Answer, Lost::Both];
    let mut well = world();
    well.update();
    let mut back = world();
    back.ill.insert("r-read");
    back.update();
    assert!(back.did.contains(&"back r-read".to_owned()));
    let mut runs = 0;
    for first in all {
        for second in all {
            for after in 0..10 {
                for ill in [false, true] {
                    let mut world = world();
                    world.ill.extend(ill.then_some("r-read"));
                    world.lost = vec![second, first];
                    world.lost.extend([Lost::Late; 10][..after].iter());
                    let state = world.update().clone();
                    let expected = if ill { &back } else { &well };
                    let of = |w: &World| (w.did.clone(), w.versions());
                    assert_eq!(of(&world), of(expected), "{first:?} {second:?} {after}");
                    assert_eq!(state, expected.admission.get("r").unwrap().state);
                    runs += 1;
                }
            }
        }
    }
    assert_eq!(runs, 500);
}

/// Refusals about the app that are anybody's change nothing, however many there
/// are, and the one of the ask's own is found among them.
#[test]
fn another_persons_refusal_is_not_the_asks() {
    let refused = |at: u64, why: &str| Event::Refused {
        at,
        key: "r".to_owned(),
        why: why.to_owned(),
    };
    for own in [false, true] {
        let mut world = world();
        world.request("ben", "update", &next());
        let ask = world.asks.remove(0);
        for at in 100..160 {
            world.tell(&refused(at, "exists"));
        }
        let at = if own { 130 } else { 160 };
        let event = Event::Asked {
            n: ask.n,
            at: Some(at),
        };
        world.tell(&event);
        assert_eq!(world.drive.failed("r"), own.then_some("exists"));
        if !own {
            world.tell(&refused(161, "exists"));
            assert_eq!(world.drive.failed("r"), None);
            world.tell(&refused(160, "over_limit"));
            assert_eq!(world.drive.failed("r"), Some("over_limit"));
        }
    }
}

/// An app of a VM alone, and its copy `t`.
fn copied() -> World {
    let mut world = world();
    let only = body(1, &[vm("s-db", 1)]);
    world.at += 1;
    world.decide(world.at, "ana", "start", "s", &only);
    world.at += 1;
    world.decide(world.at, "ben", "copy", "t", &json!({"of": "s"}));
    assert!(world.admission.get("t").is_some());
    world
}

fn over(at: u64) -> Event {
    let key = "t".to_owned();
    Event::Over { key, at }
}

/// Admission is told that a copy is gone, once, whatever becomes of the asks, and
/// then keeps nothing of it.
#[test]
fn a_copy_that_is_over_is_let_go() {
    let all = [Lost::Not, Lost::Late, Lost::Ask, Lost::Answer, Lost::Both];
    for first in all {
        for second in all {
            let mut world = copied();
            let began = world.now;
            world.lost = vec![second, first];
            world.tell(&over(world.at));
            world.run();
            assert!(world.admission.get("t").is_none(), "{first:?} {second:?}");
            assert!(world.now < began + 3 * PATIENCE);
            assert!(world.admission.get("s").is_some());
        }
    }
    // Also in the middle of an update of it.
    let mut world = copied();
    let copy = world.at;
    world.at += 1;
    let other = json!({"entry": "getfelix/receipts", "version": "2.0.0",
        "manifest": format!("sha256:{HASH}"), "items": [vm("t-db", 1), vm("t-x", 1)]});
    world.asks.clear();
    world.decide(world.at, "ben", "update", "t", &other);
    world.told.clear();
    world.asks.clear();
    world.tell(&over(copy));
    world.run();
    assert!(world.admission.get("t").is_none());
    assert_eq!(world.drive.under_way(), 0);
}

/// vm-placement's word can be read before the request that it is about, and is of
/// that one alone.
#[test]
fn the_end_of_a_copy_is_of_one_request() {
    let mut world = copied();
    let copy = world.at;
    // The one before, which was refused.
    world.tell(&over(copy - 1));
    assert_eq!((world.asks.len(), world.drive.wake()), (0, None));
    // The next one, which isn't decided yet.
    world.tell(&over(copy + 3));
    assert_eq!((world.asks.len(), world.drive.wake()), (0, None));
    world.at += 1;
    world.decide(world.at, "ana", "stop", "s", &json!({}));
    world.at += 1;
    let gone = json!({"update": copy, "do": "gone"});
    world.decide(world.at, "apps", "step", "t", &gone);
    assert!(world.admission.get("t").is_none());
    world.tell(&over(copy + 3));
    world.at += 1;
    world.decide(world.at, "ben", "copy", "t", &json!({"of": "s"}));
    assert_eq!(world.at, copy + 3);
    assert_eq!(world.asks.len(), 1);
    world.run();
    assert!(world.admission.get("t").is_none());
    // One that admission refused is forgotten with the next that it decides.
    world.tell(&over(world.at + 1));
    world.at += 2;
    world.decide(world.at, "ben", "start", "s", &body(1, &[vm("s-db", 1)]));
    let mut only = copied();
    only.run();
    let over = |world: &World| {
        let kept: Value = serde_json::from_str(&world.drive.write()).unwrap();
        kept["rest"]["over"].clone()
    };
    assert_eq!((over(&world), over(&only)), (json!({}), json!({})));
}
