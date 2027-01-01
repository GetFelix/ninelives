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

/// `#613` done criterion #1 (C1, C2): a marked value is set, used for a volume,
/// and replaced; no stream payload, cache entry, wire envelope, persisted core
/// state, or Debug representation ever contains the plaintext.
#[test]
fn marked_secret_never_leaks_across_streams_cache_envelopes_state_or_debug() {
    const MARKED_V1: &[u8] = b"NL-MARKED-SECRET-V1-9e4a7c12b8f0";
    const MARKED_V2: &[u8] = b"NL-MARKED-SECRET-V2-3d6f01a8e5c2";

    let mut world = World::new();
    let nas = || Target::Iscsi("10.0.0.5:3260".parse().unwrap());
    let targets = Targets::new(vec![nas()]).unwrap();
    let volume = name_of("pgdata");
    let entry = json!({
        "format": 1, "host": "work-1", "length": 512, "start": 4, "vm": "db",
        "at": {"kind": "iscsi", "address": "10.0.0.5:3260", "target": "iqn.x:vms", "lun": 1,
               "sign_in": {"user": "nl", "credential": "nas-login"}}
    });
    world.work = crate::work::volume_uses(&volume, entry.to_string().as_bytes());

    // Set v1, use it, replace with v2, use v2, end v1.
    world.set_for("a11ce", "nas-login", 1, MARKED_V1, targets.clone());
    let ask_v1 = world.asks(
        "work-1",
        Service::Storage,
        "nas-login",
        nas(),
        Some(Work::Volume(volume.clone())),
    );
    let (v1_ver, v1_val, v1_given) = world.answer("core-1", &ask_v1).unwrap();
    assert_eq!((v1_ver, v1_val.as_bytes()), (1, MARKED_V1));

    world.set_for("a11ce", "nas-login", 2, MARKED_V2, targets);
    world.granted("a11ce", "nas-login", 1, Does::End);
    let ask_v2 = world.asks(
        "work-1",
        Service::Storage,
        "nas-login",
        nas(),
        Some(Work::Volume(volume)),
    );
    let desk = &world.desks["core-2"];
    let parsed_ask = desk.who_asks(&ask_v2.ask().encode(), world.now).unwrap();
    let asked_res = desk.ask(parsed_ask, world.work.clone(), &world.rules);
    let Asked::Give(both) = asked_res.clone() else {
        panic!("expected Give, got {asked_res:?}");
    };
    let (ask_checked, given) = *both;
    let cached_val = &world.cache[&value_key(&given.hash)];
    let cached_entry = &world.cache[&desk.my_entry(&given.hash)];
    let (told_v2, raw_answer_v2) = desk
        .give(&ask_checked, &given, cached_val, cached_entry, world.now)
        .unwrap();
    let decoded_answer = Answer::decode(&raw_answer_v2).unwrap();
    let (v2_ver, v2_val) = ask_v2
        .open(
            &decoded_answer,
            &world.credentials.root(),
            |n| CORES.contains(&n),
            world.now,
        )
        .unwrap();
    assert_eq!((v2_ver, v2_val.as_bytes()), (2, MARKED_V2));

    // Collect every stream record, cache key/value, wire envelope, persisted
    // state file, and Debug formatting.
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    blobs.extend(world.decisions.iter().cloned());
    blobs.extend(world.says.iter().cloned());
    blobs.extend(world.told.iter().map(|v| v.to_string().into_bytes()));
    blobs.push(v1_given.to_string().into_bytes());
    for (k, v) in &world.cache {
        blobs.push(k.as_bytes().to_vec());
        blobs.push(v.clone());
    }
    blobs.push(ask_v1.ask().encode());
    blobs.push(ask_v2.ask().encode());
    blobs.push(raw_answer_v2);
    for core in world.desks.values() {
        blobs.push(core.state());
    }
    let debug_blob = format!(
        "{v1_val:?} {v2_val:?} {ask_checked:?} {given:?} {asked_res:?} {told_v2:?} {decoded_answer:?}"
    );
    blobs.push(debug_blob.into_bytes());

    for blob in &blobs {
        for sentinel in [MARKED_V1, MARKED_V2] {
            assert!(
                !blob.windows(sentinel.len()).any(|w| w == sentinel),
                "plaintext secret leaked into serialized or debug output"
            );
        }
    }
}

/// `#613` done criterion #2 (C7, C8, C9, C10): a malicious storage broker that
/// forges an accepted `set`, replays an old value or stale book after an `end`,
/// tampers with cache entries, or answers an ask itself gets none of them used.
#[test]
fn malicious_broker_forgeries_replays_and_tampering_are_rejected() {
    let mut world = World::new();
    world.set("a11ce", "bucket", 1, b"real-v1");
    let v1_decision = world.decisions.last().unwrap().clone();
    let v1_hash = world.desks["core-1"].values().0[0];
    let v1_cached_value = world.cache[&value_key(&v1_hash)].clone();
    let v1_cached_entries: Vec<_> = CORES
        .iter()
        .map(|c| {
            let k = world.desks[c].my_entry(&v1_hash);
            (k.clone(), world.cache[&k].clone())
        })
        .collect();
    let pre_end_says = world.says.clone();

    // 1. Broker writes a forged accepted `set` for v2 with its own value,
    //    signed by a rogue People CA (and another with a tampered hash).
    let evil_secret = Secret::new(b"broker-owned-key".to_vec()).unwrap();
    let (evil_sealed, evil_dk) =
        Sealed::new(name_of("bucket"), 2, for_bucket(), &evil_secret).unwrap();
    for node in CORES {
        let entry = evil_dk
            .seal_to(&world.desks[node].sealing.public(), &evil_sealed)
            .unwrap();
        world.perform(vec![keep_entry(&entry)]);
    }
    world
        .cache
        .insert(value_key(&evil_sealed.hash()), evil_sealed.encode());
    let real_people = std::mem::replace(&mut world.people, certs::Ca::new("RoguePeople"));
    world.granted(
        "a11ce",
        "bucket",
        2,
        Does::Set {
            targets: for_bucket(),
            sealed: evil_sealed.hash(),
            note: String::new(),
        },
    );
    world.people = real_people;
    assert_eq!(world.refusals(), ["signature"; 3]);
    // Genuine v1 is still the only usable version.
    let waiting = world.links("store-1", "bucket", bucket());
    let (ver, val, _) = world.answer("core-1", &waiting).unwrap();
    assert_eq!((ver, val.as_bytes()), (1, &b"real-v1"[..]));

    // 2. Genuine v2 is set and v1 is ended.
    world.set("a11ce", "bucket", 2, b"real-v2");
    world.granted("a11ce", "bucket", 1, Does::End);
    assert_eq!(world.state("bucket", 1, "core-1")["state"], "ended");

    // 3. Broker puts v1's cache value/entries back, replays the original v1
    //    decision and pre-end statements, and shows a restarted `core-3` a
    //    stale `Says::Book` targeted at an old BookId.
    world.cache.insert(value_key(&v1_hash), v1_cached_value);
    for (k, v) in v1_cached_entries {
        world.cache.insert(k, v);
    }
    world.decisions.push(v1_decision);
    world.says.extend(pre_end_says);
    world.settle();
    // Asking explicitly for ended v1 is still refused with Why::Ended.
    let ask_v1 = {
        let asker = Asker::new("store-1", &"ab".repeat(16), Service::Links).unwrap();
        let uri = format!("felix:principal:{}", asker.principal(ISSUER));
        let leaf = certs::Leaf::uri(&uri, world.now - HOUR, world.now + HOUR);
        let by = world.machines.signer(&leaf);
        Waiting::new(
            asker,
            name_of("bucket"),
            Some(1),
            bucket(),
            None,
            &by,
            world.now,
        )
        .unwrap()
    };
    assert_eq!(
        world.answer("core-2", &ask_v1),
        Err(NoValue::Refused(Why::Ended))
    );

    // Wiped `core-3` starts with a fresh BookId; broker replays stale `Says::Book`
    // for a different BookId -> ignored; live majority delivers the ended state.
    let stale_book_says = Statement::sign(
        &world.credentials.signer(&certs::Leaf::dns(
            "core-1",
            world.now - HOUR,
            world.now + HOUR,
        )),
        "core-1",
        world.now,
        Says::Book {
            speaks: world.desks["core-1"].machine.books().speaks(),
            to: [0xee; 16], // wrong BookId
            part: 0,
            of: 1,
            lines: vec![],
        },
    )
    .unwrap()
    .encode();
    world.stop("core-3");
    world.now += 60;
    world.start("core-3", None);
    world.says.push(stale_book_says);
    world.settle();
    assert_eq!(world.state("bucket", 1, "core-3")["state"], "ended");
    assert_eq!(
        world.answer("core-3", &ask_v1),
        Err(NoValue::Refused(Why::Ended))
    );

    // 4. Broker tampers with cached sealed value for v2 -> `give` and `reseal` reject it.
    let v2_hash = world.desks["core-1"].values().0[0];
    let desk1 = &world.desks["core-1"];
    let valid_entry = world.cache[&desk1.my_entry(&v2_hash)].clone();
    let ask_v2 = world.links("store-1", "bucket", bucket());
    let parsed = desk1.who_asks(&ask_v2.ask().encode(), world.now).unwrap();
    let Asked::Give(both) = desk1.ask(parsed, None, &world.rules) else {
        panic!("expected Give for v2");
    };
    let (ask_v2_inner, given_v2) = *both;
    // Swapping in evil_sealed (wrong hash) or corrupted bytes returns None.
    assert!(
        desk1
            .give(
                &ask_v2_inner,
                &given_v2,
                &evil_sealed.encode(),
                &valid_entry,
                world.now
            )
            .is_none()
    );
    assert!(
        desk1
            .reseal(
                &v2_hash,
                &evil_sealed.encode(),
                &valid_entry,
                &[world.desks["core-3"].sealing.public()]
            )
            .is_none()
    );

    // 5. Broker answers an ask itself (using a machine cert or rogue credentials CA),
    //    or replays a genuine core's answer from a different ask -> Waiting::open refuses.
    let broker_signer = world.machines.signer(&certs::Leaf::dns(
        "core-1",
        world.now - HOUR,
        world.now + HOUR,
    ));
    let forged_with_machine_ca = Answer::give(
        &ask_v2_inner,
        &given_v2,
        &evil_secret,
        "core-1",
        &broker_signer,
    )
    .unwrap();
    assert!(matches!(
        ask_v2.open(
            &forged_with_machine_ca,
            &world.credentials.root(),
            |n| CORES.contains(&n),
            world.now
        ),
        Err(NoValue::Untrusted(_))
    ));
    let rogue_creds = certs::Ca::new("RogueCredentials");
    let rogue_signer = rogue_creds.signer(&certs::Leaf::dns(
        "core-1",
        world.now - HOUR,
        world.now + HOUR,
    ));
    let forged_with_rogue_ca = Answer::give(
        &ask_v2_inner,
        &given_v2,
        &evil_secret,
        "core-1",
        &rogue_signer,
    )
    .unwrap();
    assert!(matches!(
        ask_v2.open(
            &forged_with_rogue_ca,
            &world.credentials.root(),
            |n| CORES.contains(&n),
            world.now
        ),
        Err(NoValue::Untrusted(_))
    ));
    // Replaying a genuine core answer to a different Ask fails (`ask.id` mismatch).
    let genuine_val = &world.cache[&value_key(&v2_hash)];
    let (_, raw_genuine) = desk1
        .give(
            &ask_v2_inner,
            &given_v2,
            genuine_val,
            &valid_entry,
            world.now,
        )
        .unwrap();
    let genuine_answer = Answer::decode(&raw_genuine).unwrap();
    let other_ask = world.links("store-1", "bucket", bucket());
    assert!(matches!(
        other_ask.open(
            &genuine_answer,
            &world.credentials.root(),
            |n| CORES.contains(&n),
            world.now
        ),
        Err(NoValue::Untrusted(_))
    ));
}

/// `#613` done criterion #3: a new core machine joins and an old core machine
/// leaves without operator re-entry; remaining cores keep serving existing
/// volumes and set new versions, while the departed core is excluded.
#[test]
fn zero_touch_core_join_and_remove_rotation() {
    let mut world = World::new();
    let nas = || Target::Iscsi("10.0.0.5:3260".parse().unwrap());
    let targets = Targets::new(vec![nas()]).unwrap();
    let volume = name_of("vol-ha");
    let entry = json!({
        "format": 1, "host": "work-1", "length": 512, "start": 4, "vm": "web",
        "at": {"kind": "iscsi", "address": "10.0.0.5:3260", "target": "iqn.x:vms", "lun": 2,
               "sign_in": {"user": "nl", "credential": "nas-login"}}
    });
    world.work = crate::work::volume_uses(&volume, entry.to_string().as_bytes());
    world.set_for("a11ce", "nas-login", 1, b"box-pass-v1", targets.clone());

    // Step 1: `core-4` joins the cluster with an empty disk and fresh sealing key.
    let four_cores = ["core-1", "core-2", "core-3", "core-4"];
    world.rules = rules(&four_cores, &[]);
    let mut rule_out = Vec::new();
    for desk in world.desks.values_mut() {
        rule_out.extend(desk.set_rules(&world.rules, world.now));
    }
    world.perform(rule_out);
    world.now += 10;
    world.start("core-4", None);
    // Deliver statements + sealing keys across all 4 cores until settled.
    loop {
        let mut out = Vec::new();
        for (node, desk) in &mut world.desks {
            for other in four_cores.into_iter().filter(|other| other != node) {
                if let Some(raw) = world.cache.get(&sealing_key(other)) {
                    desk.sealing_key(other, raw, world.now);
                }
            }
            let Read { says, .. } = desk.read();
            for (at, raw) in world.says.iter().enumerate().skip(says as usize) {
                out.extend(desk.statement(at as u64, raw, world.now));
            }
        }
        let read = |desk: &Desk| desk.read().says as usize == world.says.len();
        if out.is_empty() && world.desks.values().all(read) {
            break;
        }
        world.perform(out);
    }
    assert!(world.desks["core-4"].is_ready());
    // Existing core (`core-1`) detects new core's key and reseals v1 to `core-4`.
    assert!(world.desks.get_mut("core-1").unwrap().wants_keys());
    let (live, _) = world.desks["core-1"].values();
    assert_eq!(live.len(), 1);
    let hash_v1 = live[0];
    let missing: Vec<_> = world.desks["core-1"]
        .entries(&hash_v1)
        .into_iter()
        .filter(|(_, key)| !world.cache.contains_key(key))
        .map(|(pk, _)| pk)
        .collect();
    assert_eq!(missing, [world.desks["core-4"].sealing.public()]);
    let resealed = world.desks["core-1"]
        .reseal(
            &hash_v1,
            &world.cache[&value_key(&hash_v1)],
            &world.cache[&world.desks["core-1"].my_entry(&hash_v1)],
            &missing,
        )
        .unwrap();
    world.perform(resealed);

    // Worker opens the volume using `core-4` without anyone typing a password.
    let ask_vol = |world: &World| {
        world.asks(
            "work-1",
            Service::Storage,
            "nas-login",
            nas(),
            Some(Work::Volume(volume.clone())),
        )
    };
    let waiting = ask_vol(&world);
    let raw_ans = {
        let desk4 = &world.desks["core-4"];
        let ask = desk4.who_asks(&waiting.ask().encode(), world.now).unwrap();
        let Asked::Give(both) = desk4.ask(ask, world.work.clone(), &world.rules) else {
            panic!("core-4 should serve v1 after zero-touch join");
        };
        let (ask, given) = *both;
        let (_, ans) = desk4
            .give(
                &ask,
                &given,
                &world.cache[&value_key(&given.hash)],
                &world.cache[&desk4.my_entry(&given.hash)],
                world.now,
            )
            .unwrap();
        ans
    };
    let (ver, secret) = waiting
        .open(
            &Answer::decode(&raw_ans).unwrap(),
            &world.credentials.root(),
            |n| four_cores.contains(&n),
            world.now,
        )
        .unwrap();
    assert_eq!((ver, secret.as_bytes()), (1, &b"box-pass-v1"[..]));

    // Step 2: `core-1` is removed from the cluster.
    let active_cores = ["core-2", "core-3", "core-4"];
    world.rules = rules(&four_cores, &["core-1"]);
    assert_eq!(
        world.rules.cores(),
        active_cores.iter().map(|s| (*s).to_owned()).collect()
    );
    let mut out = Vec::new();
    for node in active_cores {
        out.extend(
            world
                .desks
                .get_mut(node)
                .unwrap()
                .set_rules(&world.rules, world.now),
        );
    }
    world.perform(out);

    // Remaining cores still serve v1 cleanly, while an answer signed by
    // departed `core-1` is rejected under the active core set.
    let waiting = ask_vol(&world);
    let departed_ans = {
        let desk1 = &world.desks["core-1"];
        let ask = desk1.who_asks(&waiting.ask().encode(), world.now).unwrap();
        let Asked::Give(both) = desk1.ask(ask, world.work.clone(), &rules(&four_cores, &[])) else {
            panic!("stale core-1 still holds old state");
        };
        let (ask, given) = *both;
        let (_, ans) = desk1
            .give(
                &ask,
                &given,
                &world.cache[&value_key(&given.hash)],
                &world.cache[&desk1.my_entry(&given.hash)],
                world.now,
            )
            .unwrap();
        Answer::decode(&ans).unwrap()
    };
    assert!(matches!(
        waiting.open(
            &departed_ans,
            &world.credentials.root(),
            |n| active_cores.contains(&n),
            world.now,
        ),
        Err(NoValue::Untrusted(_))
    ));

    // A new secret v2 is sealed ONLY to active cores (`core-2`, `core-3`, `core-4`);
    // `core-1` has no entry for v2 and cannot open any v2 key entry.
    let v2_secret = Secret::new(b"box-pass-v2-after-core1-left".to_vec()).unwrap();
    let (v2_sealed, v2_dk) =
        Sealed::new(name_of("nas-login"), 2, targets.clone(), &v2_secret).unwrap();
    let v2_entries: Vec<KeyEntry> = active_cores
        .iter()
        .map(|node| {
            v2_dk
                .seal_to(&world.desks[node].sealing.public(), &v2_sealed)
                .unwrap()
        })
        .collect();
    for e in &v2_entries {
        assert!(
            e.open(&world.desks["core-1"].sealing).is_err(),
            "departed core-1 must not be able to open v2"
        );
        world.perform(vec![keep_entry(e)]);
    }
    let v2_hash = v2_sealed.hash();
    world.cache.insert(value_key(&v2_hash), v2_sealed.encode());
    assert!(
        !world
            .cache
            .contains_key(&world.desks["core-1"].my_entry(&v2_hash))
    );
    let asks_v2 = Asks {
        name: name_of("nas-login"),
        version: 2,
        does: Does::Set {
            targets,
            sealed: v2_hash,
            note: String::new(),
        },
    };
    let kind_v2 = asks_v2.kind();
    let body = asks_v2
        .sign(&world.person("a11ce"), world.now)
        .unwrap()
        .to_body();
    let dec = json!({
        "format": 1, "request": world.decisions.len(), "outcome": "granted",
        "type": kind_v2, "key": "nas-login", "body": body, "by": "whoever",
    });
    let header = OutputHeader {
        input_offset: world.decisions.len() as u64,
        index: 0,
    };
    world
        .decisions
        .push(encode(header, 1, dec.to_string().as_bytes()));
    loop {
        let mut out = Vec::new();
        for node in active_cores {
            let desk = world.desks.get_mut(node).unwrap();
            let Read { decisions, says } = desk.read();
            for (at, raw) in world.says.iter().enumerate().skip(says as usize) {
                out.extend(desk.statement(at as u64, raw, world.now));
            }
            for (at, raw) in world.decisions.iter().enumerate().skip(decisions as usize) {
                if let Some(done) = desk.decision(at as u64, raw, &world.rules, world.now) {
                    out.extend(done);
                }
            }
        }
        let read = |node: &&str| world.desks[node].read().says as usize == world.says.len();
        if out.is_empty() && active_cores.iter().all(read) {
            break;
        }
        world.perform(out);
    }
    let waiting = ask_vol(&world);
    let desk4 = &world.desks["core-4"];
    let ask = desk4.who_asks(&waiting.ask().encode(), world.now).unwrap();
    let Asked::Give(both) = desk4.ask(ask, world.work.clone(), &world.rules) else {
        panic!("core-4 should serve v2");
    };
    let (ask, given) = *both;
    let (_, raw_ans) = desk4
        .give(
            &ask,
            &given,
            &world.cache[&value_key(&given.hash)],
            &world.cache[&desk4.my_entry(&given.hash)],
            world.now,
        )
        .unwrap();
    let (ver, secret) = waiting
        .open(
            &Answer::decode(&raw_ans).unwrap(),
            &world.credentials.root(),
            |n| active_cores.contains(&n),
            world.now,
        )
        .unwrap();
    assert_eq!(
        (ver, secret.as_bytes()),
        (2, &b"box-pass-v2-after-core1-left"[..])
    );
}

/// End-to-end single-core replacement in `Desk`: operator signs the replacement
/// core's initial book (`Begin::Signed`) and reseals live entries with the
/// offline recovery key; ended versions remain ended and non-operators fail.
#[test]
fn sole_core_replacement_via_operator_signed_book_and_recovery_key() {
    let people = certs::Ca::new("People");
    let credentials = certs::Ca::new("Credentials");
    let machines = certs::Ca::new("Machines");
    let recovery = SealingKey::generate().unwrap();
    let rec_hex = hex(recovery.public().as_bytes());
    let make_rules = |cores: &[&str], left: &[&str]| {
        let mut g: Vec<Grant> = cores
            .iter()
            .map(|n| grant(MACHINES, "machine.core", n))
            .chain(left.iter().map(|n| grant(MACHINES, "machine.left", n)))
            .collect();
        g.push(grant(MACHINES, "credential.recovery", &rec_hex));
        g.push(grant("a11ce", "credential.set", ".*"));
        g.push(grant("09e4a704", "credential.set", ".*"));
        g.push(grant("09e4a704", "credential.cluster", ".*"));
        Rules::new("home", "system", &g, &[])
    };
    let person = |principal: &str| {
        let uri = format!("felix:principal:{principal}");
        people.signer(&certs::Leaf::uri(&uri, NOW - HOUR, NOW + 11 * HOUR))
    };
    let roots = || Roots {
        people: people.root(),
        credentials: credentials.root(),
        machines: machines.root(),
    };
    let place = |node: &str| Place {
        node: node.to_owned(),
        incarnation: [5; 16],
        issuer: ISSUER.to_owned(),
        tenant: "home".to_owned(),
        namespace: "system".to_owned(),
    };

    // Original sole core `core-1` sets v1, sets v2, ends v1, and seals v2 to recovery key.
    let rules_1 = make_rules(&["core-1"], &[]);
    let key_1 = SealingKey::generate().unwrap();
    let mut desk_1 = Desk::new(
        place("core-1"),
        roots(),
        credentials.signer(&certs::Leaf::dns("core-1", NOW - HOUR, NOW + 23 * HOUR)),
        SealingKey::from_bytes(&key_1.to_bytes()).unwrap(),
        Begin::Anew {
            book: [1; 16],
            now_s: NOW,
        },
        &rules_1,
    )
    .unwrap();
    assert!(desk_1.is_ready());

    let mut cache: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let apply_decision =
        |desk: &mut Desk, offset: u64, by: &str, name: &str, version: u32, does: Does| {
            let req = Asks {
                name: name_of(name),
                version,
                does,
            };
            let kind = req.kind();
            let body = req.sign(&person(by), NOW).unwrap().to_body();
            let dec = json!({
                "format": 1, "request": offset, "outcome": "granted",
                "type": kind, "key": name, "body": body, "by": "whoever",
            });
            let raw = encode(
                OutputHeader {
                    input_offset: offset,
                    index: 0,
                },
                1,
                dec.to_string().as_bytes(),
            );
            desk.decision(offset, &raw, &rules_1, NOW).unwrap()
        };

    let (s1, dk1) = Sealed::new(
        name_of("bucket"),
        1,
        for_bucket(),
        &Secret::new(b"sole-v1".to_vec()).unwrap(),
    )
    .unwrap();
    let (s2, dk2) = Sealed::new(
        name_of("bucket"),
        2,
        for_bucket(),
        &Secret::new(b"sole-v2".to_vec()).unwrap(),
    )
    .unwrap();
    cache.insert(value_key(&s2.hash()), s2.encode());
    let rec_entry_v2 = dk2.seal_to(&recovery.public(), &s2).unwrap();
    let _ = dk1.seal_to(&key_1.public(), &s1).unwrap();
    apply_decision(
        &mut desk_1,
        0,
        "a11ce",
        "bucket",
        1,
        Does::Set {
            targets: for_bucket(),
            sealed: s1.hash(),
            note: String::new(),
        },
    );
    apply_decision(
        &mut desk_1,
        1,
        "a11ce",
        "bucket",
        2,
        Does::Set {
            targets: for_bucket(),
            sealed: s2.hash(),
            note: String::new(),
        },
    );
    apply_decision(&mut desk_1, 2, "a11ce", "bucket", 1, Does::End);

    // Operator signs `core-2`'s initial book from `core-1`'s lines.
    let lines: Vec<_> = desk_1.machine.book().unwrap().lines().collect();
    let op_signed = SignedBook::sign(&person("09e4a704"), "core-2", [2; 16], NOW, lines.clone())
        .unwrap()
        .encode();
    let non_op_signed = SignedBook::sign(&person("a11ce"), "core-2", [2; 16], NOW, lines)
        .unwrap()
        .encode();

    let rules_2 = make_rules(&["core-1", "core-2"], &["core-1"]);
    let key_2 = SealingKey::generate().unwrap();
    let signer_2 = || credentials.signer(&certs::Leaf::dns("core-2", NOW - HOUR, NOW + 23 * HOUR));

    // Non-operator signed book is rejected; multi-core rules are rejected.
    assert!(
        Desk::new(
            place("core-2"),
            roots(),
            signer_2(),
            SealingKey::from_bytes(&key_2.to_bytes()).unwrap(),
            Begin::Signed {
                book: non_op_signed,
                now_s: NOW
            },
            &rules_2,
        )
        .is_none()
    );
    let multi_rules = make_rules(&["core-1", "core-2"], &[]);
    assert!(
        Desk::new(
            place("core-2"),
            roots(),
            signer_2(),
            SealingKey::from_bytes(&key_2.to_bytes()).unwrap(),
            Begin::Signed {
                book: op_signed.clone(),
                now_s: NOW
            },
            &multi_rules,
        )
        .is_none()
    );

    // Operator-signed initial book succeeds on replacement sole core `core-2`.
    let desk_2 = Desk::new(
        place("core-2"),
        roots(),
        signer_2(),
        SealingKey::from_bytes(&key_2.to_bytes()).unwrap(),
        Begin::Signed {
            book: op_signed,
            now_s: NOW,
        },
        &rules_2,
    )
    .unwrap();
    assert!(desk_2.is_ready());

    // Operator reseals v2 to `core-2`'s sealing key using the offline recovery key.
    let new_entry = s2
        .reseal(&rec_entry_v2, &recovery, &key_2.public())
        .unwrap();
    cache.insert(desk_2.my_entry(&s2.hash()), new_entry.encode());

    // `core-2` immediately serves v2 and still refuses ended v1!
    let make_ask = |version: Option<u32>| {
        let asker = Asker::new("store-1", &"ab".repeat(16), Service::Links).unwrap();
        let uri = format!("felix:principal:{}", asker.principal(ISSUER));
        let by = machines.signer(&certs::Leaf::uri(&uri, NOW - HOUR, NOW + HOUR));
        Waiting::new(asker, name_of("bucket"), version, bucket(), None, &by, NOW).unwrap()
    };
    let ask_v1 = make_ask(Some(1));
    let parsed_v1 = desk_2.who_asks(&ask_v1.ask().encode(), NOW).unwrap();
    assert!(matches!(
        desk_2.ask(parsed_v1, None, &rules_2),
        Asked::Refused(_, Why::Ended)
    ));

    let ask_latest = make_ask(None);
    let parsed_latest = desk_2.who_asks(&ask_latest.ask().encode(), NOW).unwrap();
    let Asked::Give(both) = desk_2.ask(parsed_latest, None, &rules_2) else {
        panic!("replacement sole core should serve v2");
    };
    let (ask_inner, given) = *both;
    let (_, raw_ans) = desk_2
        .give(
            &ask_inner,
            &given,
            &cache[&value_key(&given.hash)],
            &cache[&desk_2.my_entry(&given.hash)],
            NOW,
        )
        .unwrap();
    let (ver, val) = ask_latest
        .open(
            &Answer::decode(&raw_ans).unwrap(),
            &credentials.root(),
            |n| n == "core-2",
            NOW,
        )
        .unwrap();
    assert_eq!((ver, val.as_bytes()), (2, &b"sole-v2"[..]));
}
