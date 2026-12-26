//! What a person's device sends, against the service that the core machines
//! run, three of them in memory.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};

use felixd_core::output::{OutputHeader, encode};
use felixd_core::revocations::Grant;
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::{Page, ReadError};
use nl_credentials::sealed::SealingKey;
use nl_credentials::target::Target;
use nl_credentials_service::desk::{Begin, Desk, Do, Place, Read, Roots};
use nl_credentials_service::rules::{MACHINES, Rules};
use serde_json::json;

use super::*;
use crate::writes::Published;

#[allow(dead_code)]
#[path = "../../../../system/credentials/src/tests/certs.rs"]
mod certs;

const NOW: u64 = 1_798_156_800;
const HOUR: u64 = 3600;
const CORES: [&str; 3] = ["core-1", "core-2", "core-3"];
const DECIDED: &str = "wl.admission.out";

/// `system` with three core machines: what is written there reaches all that
/// are up at once.
struct System {
    log: RefCell<MemLog>,
    desks: RefCell<BTreeMap<&'static str, Desk>>,
    says: RefCell<Vec<Vec<u8>>>,
    decisions: RefCell<Vec<Vec<u8>>>,
    rules: Rules,
    people: certs::Ca,
    credentials: certs::Ca,
    /// Admission refuses the next request.
    refuses: Cell<bool>,
    /// Somebody else's request for the same version lands just before.
    before: RefCell<Option<Vec<u8>>>,
}

fn grant(subject: &str, grant: &str, key: &str) -> Grant {
    Grant {
        subject: subject.to_owned(),
        object: format!("stream:home/system.sys/ask.{grant}={key}"),
        action: "stream.publish".to_owned(),
    }
}

/// Alice may set and delete everything but the cluster's own keys. Bob may do
/// nothing.
fn rules() -> Rules {
    let cores = CORES.map(|node| grant(MACHINES, "machine.core", node));
    let alice = [
        grant("a11ce", "credential.set", ".*"),
        grant("a11ce", "credential.delete", ".*"),
    ];
    let grants: Vec<_> = cores.into_iter().chain(alice).collect();
    Rules::new("home", "system", &grants, &[])
}

impl System {
    fn new() -> System {
        let system = System {
            log: RefCell::default(),
            desks: RefCell::default(),
            says: RefCell::default(),
            decisions: RefCell::default(),
            rules: rules(),
            people: certs::Ca::new("People"),
            credentials: certs::Ca::new("Credentials"),
            refuses: Cell::new(false),
            before: RefCell::default(),
        };
        // Admission has decided something else before.
        system.decided(&json!({"format": 1, "request": 0, "outcome": "granted"}));
        for node in CORES {
            system.start(node);
        }
        system.settle();
        system
    }

    fn start(&self, node: &'static str) {
        let place = Place {
            node: node.to_owned(),
            incarnation: [7; 16],
            issuer: "issuer.home.example".to_owned(),
            tenant: "home".to_owned(),
            namespace: "system".to_owned(),
        };
        let machines = certs::Ca::new("Machines");
        let roots = Roots {
            people: self.people.root(),
            credentials: self.credentials.root(),
            machines: machines.root(),
        };
        let leaf = certs::Leaf::dns(node, NOW - HOUR, NOW + 23 * HOUR);
        let signer = self.credentials.signer(&leaf);
        let mut book = [0; 16];
        rustix::rand::getrandom(&mut book, rustix::rand::GetRandomFlags::empty()).unwrap();
        let begin = Begin::Anew { book, now_s: NOW };
        let key = SealingKey::generate().unwrap();
        let desk = Desk::new(place, roots, signer, key, begin, &self.rules).unwrap();
        self.perform(desk.all(NOW));
        self.desks.borrow_mut().insert(node, desk);
    }

    fn put(&self, key: String, value: Vec<u8>) {
        let mut log = self.log.borrow_mut();
        log.caches.insert((CACHE.to_owned(), key), value);
    }

    fn value(&self, key: &str) -> Option<Vec<u8>> {
        let at = (CACHE.to_owned(), key.to_owned());
        self.log.borrow().caches.get(&at).cloned()
    }

    fn append(&self, stream: &str, record: Vec<u8>) {
        let mut log = self.log.borrow_mut();
        let at = log.streams.get(stream).map_or(0, Vec::len) as u64;
        log.put(stream, at, record);
    }

    fn perform(&self, all: Vec<Do>) {
        for one in all {
            match one {
                Do::Say(raw) => self.says.borrow_mut().push(raw),
                Do::Tell(record) => self.append(OUT, record.to_string().into_bytes()),
                Do::Keep { key, value } => self.put(key, value),
                Do::Forget(key) => {
                    let mut log = self.log.borrow_mut();
                    log.caches.remove(&(CACHE.to_owned(), key));
                }
            }
        }
    }

    /// What is there reaches every core machine that is up, until none has
    /// more to say.
    fn settle(&self) {
        loop {
            let mut out = Vec::new();
            for (node, desk) in &mut *self.desks.borrow_mut() {
                for other in CORES.into_iter().filter(|other| other != node) {
                    if let Some(raw) = self.value(&format!("{KEYS}{other}")) {
                        desk.sealing_key(other, &raw, NOW);
                    }
                }
                let Read { decisions, says } = desk.read();
                for (at, raw) in self.says.borrow().iter().enumerate().skip(says as usize) {
                    out.extend(desk.statement(at as u64, raw, NOW));
                }
                let decided = self.decisions.borrow();
                for (at, raw) in decided.iter().enumerate().skip(decisions as usize) {
                    let Some(done) = desk.decision(at as u64, raw, &self.rules, NOW) else {
                        break;
                    };
                    out.extend(done);
                }
                out.extend(desk.draw(NOW));
            }
            if out.is_empty() {
                return;
            }
            self.perform(out);
        }
    }

    fn decided(&self, decision: &serde_json::Value) {
        let header = OutputHeader {
            input_offset: self.decisions.borrow().len() as u64,
            index: 0,
        };
        let raw = encode(header, 1, decision.to_string().as_bytes());
        self.append(DECIDED, raw.clone());
        self.decisions.borrow_mut().push(raw);
    }

    /// The request lands, and admission decides it.
    fn land(&self, payload: &[u8]) -> u64 {
        let request: serde_json::Value = serde_json::from_slice(payload).unwrap();
        let offset = self.decisions.borrow().len() as u64;
        self.decided(&match self.refuses.get() {
            true => json!({
                "format": 1, "request": offset, "outcome": "rejected",
                "reason": "no_grant", "detail": "it takes credential.set",
            }),
            false => json!({
                "format": 1, "request": offset, "outcome": "granted",
                "type": request["type"], "key": request["key"], "body": request["body"],
            }),
        });
        self.settle();
        offset
    }

    fn signer(&self, principal: &str) -> Signer {
        let uri = format!("felix:principal:{principal}");
        let leaf = certs::Leaf::uri(&uri, NOW - HOUR, NOW + 11 * HOUR);
        self.people.signer(&leaf)
    }

    fn send(&self, by: &str, name: &str, ask: Ask) -> Result<Sent, Stopped> {
        let root = self.credentials.root();
        self.send_trusting(Some(&root), by, name, ask)
    }

    fn send_trusting(
        &self,
        root: Option<&Root>,
        by: &str,
        name: &str,
        ask: Ask,
    ) -> Result<Sent, Stopped> {
        let signer = self.signer(by);
        let person = Person {
            tenant: "home",
            principal: by,
            signer: &signer,
            root,
            now_s: NOW,
        };
        let wait = Duration::from_secs(5);
        run(send(self, self, &person, name, ask, wait))
    }
}

impl Log for System {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("a credential asks for no time")
    }
}

impl Caches for System {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        self.log.borrow().entries(cache).await
    }

    async fn version(&self, _: &str, _: &str) -> Result<Option<u64>, ReadError> {
        panic!("a credential asks for no version of a cache's value")
    }
}

impl Requests for System {
    async fn publish_typed(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        if let Some(other) = self.before.take() {
            self.land(&other);
        }
        let tail = self.decisions.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        Ok(Published::Written(self.land(&payload)))
    }
}

impl Values for System {
    async fn put_sealed(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        self.put(key.to_owned(), value);
        Ok(())
    }
}

fn bucket() -> Targets {
    Targets::new(vec![Target::bucket("https://s3.example/backups").unwrap()]).unwrap()
}

fn set(value: &str) -> Ask {
    Ask::Set {
        targets: bucket(),
        value: Secret::new(value.as_bytes().to_vec()).unwrap(),
        note: String::new(),
    }
}

fn why(stopped: Result<Sent, Stopped>) -> String {
    match stopped {
        Err(Stopped::Unasked(why)) => format!("{why:#}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_value_is_set_changed_and_ended() {
    let system = System::new();
    let first = system.send("a11ce", "s3", set("marked-value-1")).unwrap();
    assert_eq!(first.version, 1);
    let Came::Done(version) = first.came else {
        panic!("{:?}", first.came);
    };
    assert_eq!(version.state(), State::InUse);
    assert_eq!(version.told().unwrap().held_by.len(), 3);
    assert_eq!(version.set().unwrap().1, "a11ce");

    // Each core machine can open it, and it is in the clear nowhere.
    for (at, raw) in &system.log.borrow().caches {
        let found = raw.windows(12).any(|w| w == b"marked-value");
        assert!(!found, "{at:?}");
    }
    for desk in system.desks.borrow().values() {
        assert_eq!(desk.values().0.len(), 1);
    }

    let second = system.send("a11ce", "s3", set("marked-value-2")).unwrap();
    assert_eq!(second.version, 2);
    let ended = system.send("a11ce", "s3", Ask::End { version: 1 }).unwrap();
    let Came::Done(version) = ended.came else {
        panic!("{:?}", ended.came);
    };
    assert_eq!(version.state(), State::Ended);
    let gone = system.send("a11ce", "s3", Ask::Delete).unwrap();
    assert_eq!(gone.version, 2);
    // The next one goes on from there.
    let third = system.send("a11ce", "s3", set("again")).unwrap();
    assert_eq!(third.version, 3);
}

#[test]
fn a_core_machine_draws_a_value() {
    let system = System::new();
    let ask = Ask::Make {
        targets: bucket(),
        bytes: 32,
    };
    // It needs no root: nothing is sealed here.
    let made = system.send_trusting(None, "a11ce", "drawn", ask).unwrap();
    assert!(matches!(made.came, Came::Done(_)), "{:?}", made.came);
}

#[test]
fn a_key_that_the_person_s_own_root_did_not_sign_gets_nothing() {
    let system = System::new();
    // A broker shows a key of its own in place of each.
    let theirs = certs::Ca::new("Credentials");
    let error = why(system.send_trusting(Some(&theirs.root()), "a11ce", "s3", set("x")));
    assert!(error.contains("nobody to seal the value to"), "{error}");
    // Of three keys one is false, as one that is copied to another name.
    let two = system.value("key/core-2").unwrap();
    system.put("key/core-3".to_owned(), two.clone());
    system.put("key/evil".to_owned(), two);
    let keys = sealing_keys(
        &run(system.entries(CACHE)).unwrap(),
        &system.credentials.root(),
        NOW,
    );
    assert_eq!(keys.keys().collect::<Vec<_>>(), ["core-1", "core-2"]);
    let day = NOW + 24 * HOUR;
    let entries = run(system.entries(CACHE)).unwrap();
    assert!(sealing_keys(&entries, &system.credentials.root(), day).is_empty());
    assert!(why(system.send_trusting(None, "a11ce", "s3", set("x"))).contains("root"));
    assert_eq!(system.decisions.borrow().len(), 1, "nothing was asked for");
}

#[test]
fn a_refusal_says_whose_it_is() {
    let system = System::new();
    // The core machines ask the rules themselves.
    let sent = system.send("b0b", "s3", set("x")).unwrap();
    let Came::NotTaken(refused) = sent.came else {
        panic!("{:?}", sent.came);
    };
    assert!(refused.len() > 1);
    assert_eq!(refused[0].word, "no_grant");
    system.refuses.set(true);
    let sent = system.send("a11ce", "s3", set("x")).unwrap();
    assert!(matches!(&sent.came, Came::Refused { reason, .. } if reason == "no_grant"));
}

#[test]
fn what_could_not_be_done_is_not_asked_for() {
    let system = System::new();
    let ended = |version| Ask::End { version };
    assert!(why(system.send("a11ce", "s3", ended(1))).contains("no credential s3"));
    assert!(why(system.send("a11ce", "s3", Ask::Delete)).contains("no credential s3"));
    assert!(why(system.send("a11ce", "S3", set("x"))).contains("1 to 64"));
    let cluster = Targets::new(vec![Target::cluster("images-key").unwrap()]).unwrap();
    let ask = Ask::Set {
        targets: cluster,
        value: Secret::new(vec![1]).unwrap(),
        note: String::new(),
    };
    assert!(why(system.send("a11ce", "images", ask)).contains("never set"));
    system.send("a11ce", "s3", set("x")).unwrap();
    assert!(why(system.send("a11ce", "s3", ended(2))).contains("the newest is 1"));
    assert!(why(system.send("a11ce", "s3", ended(0))).contains("no version 0"));
    let short = Ask::Make {
        targets: bucket(),
        bytes: 8,
    };
    assert!(why(system.send("a11ce", "s3", short)).contains("16 to 64"));
}

#[test]
fn somebody_else_who_was_first_has_the_version() {
    let system = System::new();
    // Both read that there is no version yet.
    let value = Secret::new(b"theirs".to_vec()).unwrap();
    let name = Name::new("home", CONTROL, "s3").unwrap();
    let (sealed, _) = Sealed::new(name.clone(), 1, bucket(), &value).unwrap();
    let does = Does::Set {
        targets: bucket(),
        sealed: sealed.hash(),
        note: String::new(),
    };
    let theirs = Request {
        name,
        version: 1,
        does,
    };
    let body = theirs.sign(&system.signer("a11ce"), NOW).unwrap().to_body();
    let theirs = json!({"type": "ninelives:credential/set@1", "key": "s3", "body": body});
    *system.before.borrow_mut() = Some(theirs.to_string().into_bytes());
    let sent = system.send("a11ce", "s3", set("mine")).unwrap();
    // Theirs is in use, and nobody is told that ours is.
    assert!(matches!(&sent.came, Came::Lost(v) if v.state() == State::InUse));
}

#[test]
fn with_one_of_three_down_it_is_set_and_with_two_it_waits() {
    let system = System::new();
    system.desks.borrow_mut().remove("core-3");
    let sent = system.send("a11ce", "s3", set("x")).unwrap();
    assert!(matches!(sent.came, Came::Done(_)), "{:?}", sent.came);
    // It is ended by both, and the third may still give it out when it's back.
    system.send("a11ce", "s3", set("y")).unwrap();
    let ended = system.send("a11ce", "s3", Ask::End { version: 1 }).unwrap();
    let Came::Done(version) = ended.came else {
        panic!("{:?}", ended.came);
    };
    assert_eq!(version.missing(), BTreeSet::from(["core-3"]));
    system.desks.borrow_mut().remove("core-2");
    let sent = system.send("a11ce", "s3", set("z")).unwrap();
    let Came::NotYet { version, refused } = sent.came else {
        panic!("{:?}", sent.came);
    };
    assert_eq!((version.state(), refused.len()), (State::Waits, 0));
}
