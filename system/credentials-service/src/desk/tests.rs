#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{OutputHeader, encode};
use felixd_core::revocations::{Assignment, Grant};
use nl_credentials::ask::{Asker, NoValue, Waiting, Work};
use nl_credentials::request::{Does, Request as Asks};
use nl_credentials::target::{Target, Targets};

use super::*;
use crate::rules::MACHINES;

#[allow(dead_code)]
#[path = "../../../credentials/src/tests/certs.rs"]
mod certs;

/// 2026-12-25, in seconds.
const NOW: u64 = 1_798_156_800;
const HOUR: u64 = 3600;
const ISSUER: &str = "issuer.home.example";
const BUCKET: &str = "https://s3.example/backups";
const CORES: [&str; 3] = ["core-1", "core-2", "core-3"];

fn grant(subject: &str, grant: &str, key: &str) -> Grant {
    Grant {
        subject: subject.to_owned(),
        object: format!("stream:home/system.sys/ask.{grant}={key}"),
        action: "stream.publish".to_owned(),
    }
}

/// Alice may set and delete every credential, and an operator the cluster's
/// own. Bob has a grant for one.
fn rules(cores: &[&str], left: &[&str]) -> Rules {
    let cores = cores
        .iter()
        .map(|node| grant(MACHINES, "machine.core", node));
    let left = left
        .iter()
        .map(|node| grant(MACHINES, "machine.left", node));
    let people = [
        grant("role:people", "credential.set", ".*"),
        grant("role:people", "credential.delete", ".*"),
        grant("09e4a704", "credential.set", ".*"),
        grant("09e4a704", "credential.cluster", ".*"),
        grant("b0b", "credential.set", "bucket"),
    ];
    let grants: Vec<_> = cores.chain(left).chain(people).collect();
    let alice = Assignment {
        user: "a11ce".to_owned(),
        role: "role:people".to_owned(),
    };
    Rules::new("home", "system", &grants, &[alice])
}

/// Core machines, and what they share: a decisions' stream, their own, and the
/// cache.
struct World {
    people: certs::Ca,
    credentials: certs::Ca,
    machines: certs::Ca,
    rules: Rules,
    desks: BTreeMap<&'static str, Desk>,
    decisions: Vec<Vec<u8>>,
    says: Vec<Vec<u8>>,
    told: Vec<Value>,
    cache: BTreeMap<String, Vec<u8>>,
    /// What the records say of the work that is asked for.
    work: Option<Use>,
    now: u64,
}

impl World {
    fn new() -> World {
        let mut world = World {
            people: certs::Ca::new("People"),
            credentials: certs::Ca::new("Credentials"),
            machines: certs::Ca::new("Machines"),
            rules: rules(&CORES, &[]),
            desks: BTreeMap::new(),
            decisions: Vec::new(),
            says: Vec::new(),
            told: Vec::new(),
            cache: BTreeMap::new(),
            work: None,
            now: NOW,
        };
        for node in CORES {
            world.start(node, None);
        }
        world.settle();
        assert!(world.desks.values().all(Desk::is_ready));
        world
    }

    /// Starts `node`, with its files or without.
    fn start(&mut self, node: &'static str, files: Option<(Vec<u8>, SealingKey)>) {
        let place = Place {
            node: node.to_owned(),
            incarnation: [7; 16],
            issuer: ISSUER.to_owned(),
            tenant: "home".to_owned(),
            namespace: "system".to_owned(),
        };
        let roots = Roots {
            people: self.people.root(),
            credentials: self.credentials.root(),
            machines: self.machines.root(),
        };
        let leaf = certs::Leaf::dns(node, self.now - HOUR, self.now + 23 * HOUR);
        let signer = self.credentials.signer(&leaf);
        let (begin, key) = match files {
            Some((state, key)) => (Begin::With(state), key),
            None => {
                let mut book = [0; 16];
                rustix::rand::getrandom(&mut book, rustix::rand::GetRandomFlags::empty()).unwrap();
                let now_s = self.now;
                let begin = Begin::Anew { book, now_s };
                (begin, SealingKey::generate().unwrap())
            }
        };
        let desk = Desk::new(place, roots, signer, key, begin, &self.rules).unwrap();
        let all = desk.all(self.now);
        self.desks.insert(node, desk);
        self.perform(all);
    }

    /// What is on its disk.
    fn stop(&mut self, node: &str) -> (Vec<u8>, SealingKey) {
        let desk = self.desks.remove(node).unwrap();
        let key = SealingKey::from_bytes(&desk.sealing.to_bytes()).unwrap();
        (desk.state(), key)
    }

    fn perform(&mut self, all: Vec<Do>) {
        for one in all {
            match one {
                Do::Say(raw) => self.says.push(raw),
                Do::Tell(record) => self.told.push(record),
                Do::Keep { key, value } => {
                    self.cache.insert(key, value);
                }
                Do::Forget(key) => {
                    self.cache.remove(&key);
                }
            }
        }
    }

    /// Everything that is there reaches everybody, until nobody has more to say.
    fn settle(&mut self) {
        loop {
            let mut out = Vec::new();
            for (node, desk) in &mut self.desks {
                for other in CORES.into_iter().filter(|other| other != node) {
                    if let Some(raw) = self.cache.get(&sealing_key(other)) {
                        desk.sealing_key(other, raw, self.now);
                    }
                }
                let Read { decisions, says } = desk.read();
                for (at, raw) in self.says.iter().enumerate().skip(says as usize) {
                    out.extend(desk.statement(at as u64, raw, self.now));
                }
                for (at, raw) in self.decisions.iter().enumerate().skip(decisions as usize) {
                    let Some(done) = desk.decision(at as u64, raw, &self.rules, self.now) else {
                        break;
                    };
                    out.extend(done);
                }
                out.extend(desk.draw(self.now));
            }
            let read = |desk: &Desk| desk.read().says as usize == self.says.len();
            if out.is_empty() && self.desks.values().all(read) {
                return;
            }
            self.perform(out);
        }
    }

    fn person(&self, principal: &str) -> Signer {
        let uri = format!("felix:principal:{principal}");
        let leaf = certs::Leaf::uri(&uri, self.now - HOUR, self.now + 11 * HOUR);
        self.people.signer(&leaf)
    }

    /// `by` asks, and admission grants it.
    fn granted(&mut self, by: &str, name: &str, version: u32, does: Does) {
        let asks = Asks {
            name: name_of(name),
            version,
            does,
        };
        let kind = asks.kind();
        let body = asks.sign(&self.person(by), self.now).unwrap().to_body();
        self.decided(json!({
            "format": 1, "request": self.decisions.len(), "outcome": "granted",
            "type": kind, "key": name, "body": body, "by": "whoever",
        }));
    }

    fn decided(&mut self, decision: Value) {
        let header = OutputHeader {
            input_offset: self.decisions.len() as u64,
            index: 0,
        };
        let raw = encode(header, 1, decision.to_string().as_bytes());
        self.decisions.push(raw);
        self.settle();
    }

    /// As a person's device does it: the sealed value goes into the cache, then
    /// the request. `value` is for a bucket.
    fn set(&mut self, by: &str, name: &str, version: u32, value: &[u8]) {
        self.set_for(by, name, version, value, for_bucket());
    }

    fn set_for(&mut self, by: &str, name: &str, version: u32, value: &[u8], targets: Targets) {
        let value = Secret::new(value.to_vec()).unwrap();
        let sealed = Sealed::new(name_of(name), version, targets.clone(), &value);
        let (sealed, key) = sealed.unwrap();
        for node in CORES {
            let raw = &self.cache[&sealing_key(node)];
            let stated = Statement::decode(raw).unwrap();
            let stated = stated.check(&self.credentials.root(), self.now).unwrap();
            let Says::Key { key: to, .. } = stated.says else {
                panic!("not a key");
            };
            let entry = key.seal_to(&to, &sealed).unwrap();
            self.perform(vec![keep_entry(&entry)]);
        }
        let hash = sealed.hash();
        self.cache.insert(value_key(&hash), sealed.encode());
        let does = Does::Set {
            targets,
            sealed: hash,
            note: String::new(),
        };
        self.granted(by, name, version, does);
    }

    /// `nl-links` on a storage machine asks `core` for the newest version.
    fn links(&self, node: &str, name: &str, target: Target) -> Waiting {
        self.asks(node, Service::Links, name, target, None)
    }

    fn asks(
        &self,
        node: &str,
        service: Service,
        name: &str,
        target: Target,
        work: Option<Work>,
    ) -> Waiting {
        let asker = Asker::new(node, &"ab".repeat(16), service).unwrap();
        let uri = format!("felix:principal:{}", asker.principal(ISSUER));
        let leaf = certs::Leaf::uri(&uri, self.now - HOUR, self.now + HOUR);
        let by = self.machines.signer(&leaf);
        Waiting::new(asker, name_of(name), None, target, work, &by, self.now).unwrap()
    }

    /// The answer of `core`, with the record that goes before it.
    fn answer(&self, core: &str, waiting: &Waiting) -> Result<(u32, Secret, Value), NoValue> {
        let desk = &self.desks[core];
        let raw = waiting.ask().encode();
        let ask = desk.who_asks(&raw, self.now).expect("no answer");
        let raw = match desk.ask(ask, self.work.clone(), &self.rules) {
            Asked::Refused(ask, why) => (Value::Null, desk.refuse(&ask, why).unwrap()),
            Asked::Give(both) => {
                let (ask, given) = *both;
                let value = &self.cache[&value_key(&given.hash)];
                let entry = &self.cache[&desk.my_entry(&given.hash)];
                let (told, raw) = desk.give(&ask, &given, value, entry, self.now).unwrap();
                let Do::Tell(told) = told else {
                    panic!("something else than a record");
                };
                (told, raw)
            }
        };
        let (told, raw) = raw;
        let answer = Answer::decode(&raw).unwrap();
        let root = self.credentials.root();
        let opened = waiting.open(&answer, &root, |node| CORES.contains(&node), self.now);
        opened.map(|(version, value)| (version, value, told))
    }

    fn state(&self, name: &str, version: u32, core: &str) -> Value {
        let key = format!("state/home/system/{name}/{version}/{core}");
        serde_json::from_slice(&self.cache[&key]).unwrap()
    }

    fn refusals(&self) -> Vec<&str> {
        let refused = self
            .told
            .iter()
            .filter(|r| r["type"] == "credential.refused");
        refused.map(|r| r["word"].as_str().unwrap()).collect()
    }
}

fn name_of(name: &str) -> Name {
    Name::new("home", "system", name).unwrap()
}

fn bucket() -> Target {
    Target::bucket(BUCKET).unwrap()
}

fn for_bucket() -> Targets {
    Targets::new(vec![bucket()]).unwrap()
}

#[test]
fn a_bucket_s_key_reaches_the_service_that_needs_it() {
    let mut world = World::new();
    world.set("a11ce", "bucket", 1, b"first");
    for core in CORES {
        let state = world.state("bucket", 1, core);
        assert_eq!(state["state"], "in_use");
        assert_eq!(state["in"], json!(CORES));
        let waiting = world.links("store-1", "bucket", bucket());
        let (version, value, told) = world.answer(core, &waiting).unwrap();
        assert_eq!((version, value.as_bytes()), (1, &b"first"[..]));
        assert_eq!(
            told,
            json!({"format": 1, "type": "credential.given", "machine": "store-1",
                "credential": "home/system/bucket", "version": 1, "work": null,
                "by": core, "time_s": NOW})
        );
    }
    // The next one, and then the first is ended.
    world.set("a11ce", "bucket", 2, b"second");
    world.granted("a11ce", "bucket", 1, Does::End);
    assert_eq!(world.state("bucket", 1, "core-3")["state"], "ended");
    assert_eq!(world.state("bucket", 1, "core-3")["missing"], json!([]));
    let waiting = world.links("store-1", "bucket", bucket());
    let (version, value, _) = world.answer("core-2", &waiting).unwrap();
    assert_eq!((version, value.as_bytes()), (2, &b"second"[..]));
    let (live, dead) = world.desks["core-1"].values();
    assert_eq!((live.len(), dead.len()), (1, 1));
    assert_eq!(world.refusals(), [""; 0]);
    // Each says once that it waits, that it is in use and that it is ended,
    // first by some and then by all.
    let first = |told: &&Value| told["version"] == 1 && told["machine"] == "core-1";
    let states = world.told.iter().filter(first).map(|told| &told["state"]);
    let states: Vec<_> = states.collect();
    assert_eq!(states, ["waits", "in_use", "ended", "ended"]);
    // C2: no stream has a value on it, and nor does the cache.
    let says = world.says.iter().chain(&world.decisions);
    let told = world.told.iter().map(|told| told.to_string().into_bytes());
    let all: Vec<Vec<u8>> = says.cloned().chain(told).collect();
    for raw in all.iter().chain(world.cache.values()) {
        let has = |value: &[u8]| raw.windows(value.len()).any(|w| w == value);
        assert!(!has(b"first") && !has(b"second"));
    }
}

#[test]
fn who_may_not() {
    let mut world = World::new();
    // Bob has a grant for the bucket alone, and nobody gave Eve one.
    world.set("b0b", "nas-login", 1, b"x");
    world.set("e4e", "bucket", 1, b"x");
    world.set("b0b", "bucket", 1, b"bobs");
    world.granted("b0b", "bucket", 1, Does::Delete);
    // Signed by somebody that a storage machine invented.
    let real = std::mem::replace(&mut world.people, certs::Ca::new("People"));
    world.set("a11ce", "bucket", 2, b"x");
    world.people = real;
    // Another person's request under a name that it wasn't signed for.
    let body = |world: &World| {
        let raw = &world.decisions[2];
        let (_, output) = output::decode(raw).unwrap().output().unwrap();
        serde_json::from_slice::<Value>(output.payload).unwrap()
    };
    let mut other = body(&world);
    other["key"] = "other".into();
    world.decided(other);
    let mut broken = body(&world);
    broken["body"]["version"] = "one".into();
    world.decided(broken);
    let words = [
        "no_grant",
        "no_grant",
        "no_grant",
        "signature",
        "signature",
        "body",
    ];
    let all: Vec<_> = words.iter().flat_map(|word| [*word; 3]).collect();
    assert_eq!(world.refusals(), all);
    assert_eq!(world.desks["core-1"].values().0.len(), 1);

    // Nothing that admission refused, and nothing for others.
    let mut refused = body(&world);
    refused["key"] = "third".into();
    refused["outcome"] = "refused".into();
    world.decided(refused.clone());
    refused["outcome"] = "granted".into();
    refused["type"] = "ninelives:vm/create@1".into();
    world.decided(refused);
    assert_eq!(world.refusals(), all);

    // An old one that was signed by somebody whose certificate has run out.
    // Whoever was there for it has it in the book.
    world.now += 13 * HOUR;
    let old = body(&world);
    world.decided(old);
    assert_eq!(world.refusals(), all);
}

#[test]
fn a_key_of_the_cluster_s_own() {
    let mut world = World::new();
    let targets = Targets::new(vec![Target::cluster("images-key").unwrap()]).unwrap();
    let make = |targets: &Targets| Does::Make {
        targets: targets.clone(),
        bytes: 32,
    };
    world.granted("a11ce", "images", 1, make(&targets));
    assert_eq!(world.refusals(), ["not_operator"; 3]);
    world.told.clear();
    world.granted("09e4a704", "images", 1, make(&targets));
    assert_eq!(world.refusals(), [""; 0]);
    let of = || Target::cluster("images-key").unwrap();
    let values: Vec<_> = CORES
        .iter()
        .map(|core| {
            let waiting = world.links("store-1", "images", of());
            world.answer(core, &waiting).unwrap().1
        })
        .collect();
    assert_eq!(values[0].as_bytes().len(), 32);
    assert!(values.iter().all(|value| *value == values[0]));

    // Images are still encrypted with it.
    world.granted("09e4a704", "images", 1, Does::End);
    assert_eq!(world.refusals().len(), 3);

    // It is made by the first one alone, while that is there.
    let offers = |world: &World| {
        let said = world.says.iter().map(|raw| Statement::decode(raw).unwrap());
        let stated = said.map(|s| s.check(&world.credentials.root(), world.now).unwrap());
        let drew = stated.filter(|s| matches!(s.says, Says::Drew { .. }));
        drew.map(|s| s.node).collect::<Vec<_>>()
    };
    assert_eq!(offers(&world), ["core-1"]);
    world.stop("core-1");
    world.granted("09e4a704", "backups", 1, make(&targets));
    assert_eq!(offers(&world).len(), 1);
    world.now += TURN_S;
    world.settle();
    assert_eq!(offers(&world), ["core-1", "core-2"]);
    assert_eq!(world.state("backups", 1, "core-3")["state"], "in_use");
}

#[test]
fn an_ask_that_gets_nothing() {
    let mut world = World::new();
    world.set("a11ce", "bucket", 1, b"first");
    let refused = |world: &World, waiting: &Waiting| match world.answer("core-1", waiting) {
        Err(NoValue::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    let links = |name: &str, target| world.links("store-1", name, target);
    let none = links("nothing", bucket());
    assert_eq!(refused(&world, &none), Why::Version);
    let elsewhere = Target::bucket("https://s3.example/other").unwrap();
    let elsewhere = links("bucket", elsewhere);
    assert_eq!(refused(&world, &elsewhere), Why::Target);
    // Only what is for `nl-links` is given without work.
    let nas = || Target::Iscsi("10.0.0.5:3260".parse().unwrap());
    for work in [None, Some(Work::Volume(name_of("pgdata")))] {
        let storage = world.asks("work-1", Service::Storage, "bucket", nas(), work);
        assert_eq!(refused(&world, &storage), Why::Work);
    }
    let wrong = world.asks("work-1", Service::Storage, "bucket", bucket(), None);
    assert_eq!(refused(&world, &wrong), Why::Service);

    // Somebody shows an old one again, or one that isn't signed by a machine.
    let old = links("bucket", bucket()).ask().encode();
    let later = world.now + 301;
    let desk = &world.desks["core-1"];
    assert_eq!(desk.who_asks(&old, later), None);
    assert_eq!(desk.who_asks(b"what?", NOW), None);
    let real = std::mem::replace(&mut world.machines, certs::Ca::new("Machines"));
    let forged = world.links("store-1", "bucket", bucket()).ask().encode();
    world.machines = real;
    let desk = &world.desks["core-1"];
    assert_eq!(desk.who_asks(&forged, NOW), None);

    // The storage machine was taken out of the cluster. Its certificate has
    // some hours left.
    world.rules = rules(&CORES, &["store-1"]);
    let gone = world.links("store-1", "bucket", bucket());
    assert_eq!(refused(&world, &gone), Why::Machine);
}

/// The password of a storage box goes to the machine that sees to a volume on
/// that box, for as long as it does, and to no other.
#[test]
fn a_box_s_password_reaches_the_machine_of_its_volume() {
    let mut world = World::new();
    let nas = || Target::Iscsi("10.0.0.5:3260".parse().unwrap());
    let targets = Targets::new(vec![nas()]).unwrap();
    world.set_for("a11ce", "nas-login", 1, b"once-upon-a", targets);
    world.set("a11ce", "bucket", 1, b"first");
    let volume = name_of("v12");
    let entry = |host: &str, address: &str, credential: &str| {
        let at = json!({"kind": "iscsi", "address": address, "target": "iqn.x:vms", "lun": 3,
            "sign_in": {"user": "nl", "credential": credential}});
        json!({"format": 1, "host": host, "length": 512, "at": at, "start": 4, "vm": "web"})
    };
    let read = |entry: &Value| crate::work::volume_uses(&volume, entry.to_string().as_bytes());
    let asks = |world: &World, node: &str| {
        let work = Some(Work::Volume(volume.clone()));
        let waiting = world.asks(node, Service::Storage, "nas-login", nas(), work);
        world.answer("core-2", &waiting)
    };
    world.work = read(&entry("work-1", "10.0.0.5:3260", "nas-login"));
    let (version, value, told) = asks(&world, "work-1").unwrap();
    assert_eq!((version, value.as_bytes()), (1, &b"once-upon-a"[..]));
    assert_eq!(told["work"], "volume:home/system/v12");
    let refused = |world: &World, node: &str| match asks(world, node) {
        Err(NoValue::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    // Another machine, and this one once the volume went to another.
    assert_eq!(refused(&world, "work-2"), Why::Work);
    world.work = read(&entry("work-2", "10.0.0.5:3260", "nas-login"));
    assert_eq!(refused(&world, "work-1"), Why::Work);
    // The volume is on another box, or its box has another password.
    world.work = read(&entry("work-1", "10.0.0.9:3260", "nas-login"));
    assert_eq!(refused(&world, "work-1"), Why::Use);
    world.work = read(&entry("work-1", "10.0.0.5:3260", "bucket"));
    assert_eq!(refused(&world, "work-1"), Why::Use);
    // What uses no password at all, or can't be read.
    let mut open = entry("work-1", "10.0.0.5:3260", "nas-login");
    open["at"].as_object_mut().unwrap().remove("sign_in");
    let nfs = json!({"format": 1, "host": "work-1", "length": 512, "start": 4,
        "at": {"kind": "nfs", "address": "10.0.0.5", "path": "/v", "file": "x"}});
    let mut later = entry("work-1", "10.0.0.5:3260", "nas-login");
    later["format"] = json!(2);
    for none in [open, nfs, later, json!({})] {
        assert_eq!(read(&none), None);
    }
}

/// A core machine is off while things change, and another one loses its disk.
#[test]
fn a_core_machine_that_was_away() {
    let mut world = World::new();
    world.set("a11ce", "bucket", 1, b"first");
    let files = world.stop("core-3");
    world.set("a11ce", "bucket", 2, b"second");
    world.granted("a11ce", "bucket", 1, Does::End);
    assert_eq!(
        world.state("bucket", 1, "core-1")["missing"],
        json!(["core-3"])
    );
    // It is back a day later, when the requests' certificates have run out.
    for node in ["core-1", "core-2"] {
        let files = world.stop(node);
        world.start(node, Some(files));
    }
    world.now += 20 * HOUR;
    world.start("core-3", Some(files));
    world.settle();
    assert_eq!(world.refusals(), [""; 0]);
    assert_eq!(world.state("bucket", 1, "core-1")["missing"], json!([]));
    let waiting = world.links("store-1", "bucket", bucket());
    let (version, value, _) = world.answer("core-3", &waiting).unwrap();
    assert_eq!((version, value.as_bytes()), (2, &b"second"[..]));

    // Its disk is lost: a new key, for which there are no entries.
    world.stop("core-3");
    world.now += 60;
    world.start("core-3", None);
    world.settle();
    let (live, _) = world.desks["core-1"].values();
    let entries = world.desks["core-1"].entries(&live[0]);
    let missing = entries
        .iter()
        .filter(|(_, at)| !world.cache.contains_key(at));
    let missing: Vec<_> = missing.map(|(key, _)| *key).collect();
    assert_eq!(missing, [world.desks["core-3"].sealing.public()]);
    let value = &world.cache[&value_key(&live[0])];
    let mine = &world.cache[&world.desks["core-1"].my_entry(&live[0])];
    let again = world.desks["core-1"].reseal(&live[0], value, mine, &missing);
    world.perform(again.unwrap());
    let waiting = world.links("store-1", "bucket", bucket());
    let (_, value, _) = world.answer("core-3", &waiting).unwrap();
    assert_eq!(value.as_bytes(), b"second");
}

/// What it told before isn't told again after a start. The newest states go
/// into the cache once more.
#[test]
fn a_restart() {
    let mut world = World::new();
    world.set("a11ce", "bucket", 1, b"first");
    let (told, before) = (world.told.len(), world.desks["core-2"].state());
    let files = world.stop("core-2");
    world.cache.retain(|key, _| !key.starts_with("state/"));
    world.start("core-2", Some(files));
    world.settle();
    assert_eq!(world.told.len(), told);
    assert_eq!(world.state("bucket", 1, "core-2")["state"], "in_use");
    let after = world.desks["core-2"].state();
    assert_eq!(before.len(), after.len());
}

/// It is believed only from the machine that it is of, and not an older one.
#[test]
fn another_core_machine_s_key() {
    let mut world = World::new();
    let of_3 = world.cache[&sealing_key("core-3")].clone();
    let desk = world.desks.get_mut("core-1").unwrap();
    assert!(!desk.sealing_key("core-2", &of_3, NOW));
    assert!(!desk.sealing_key("core-3", &of_3, NOW), "known already");
    world.stop("core-3");
    world.now += 60;
    world.start("core-3", None);
    let new = world.cache[&sealing_key("core-3")].clone();
    let desk = world.desks.get_mut("core-1").unwrap();
    assert!(desk.sealing_key("core-3", &new, world.now));
    assert!(!desk.sealing_key("core-3", &of_3, world.now));
}
