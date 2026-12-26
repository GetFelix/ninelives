#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ninelives_join::answer::kinds_for;
use ninelives_join::config::TokenSecret;
use ninelives_join::keys::KeySet;
use ninelives_join::state::Role;
use ninelives_join::wire::{Issued, Kind, ProofEntry, RenewEntry};
use ring::rand::SystemRandom;
use sha2::{Digest, Sha256};

use super::*;
use crate::cert::tests::{NOW as NOW_S, World};
use crate::entry::{Entry, Id, TokenMade};
use crate::join::Why;
use crate::testutil::{form_alone, machine_address};

pub(crate) const NOW: u64 = NOW_S * 1000;
const MINUTE: u64 = 60_000;
const EXPORTER: [u8; 32] = [5; 32];
const RENEW_EXPORTER: [u8; 32] = [6; 32];

/// The registry's file in memory, shareable across threads.
#[derive(Clone, Default)]
pub(crate) struct SharedDisk(Arc<Mutex<Vec<u8>>>);

impl Disk for SharedDisk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.0.lock().unwrap().truncate(len as usize);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    }

    fn keep(&mut self, _tail: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

/// A clock the test sets.
#[derive(Clone)]
pub(crate) struct TestClock {
    now: Arc<AtomicU64>,
    synced: Arc<AtomicBool>,
}

impl TestClock {
    pub(crate) fn new() -> Self {
        Self {
            now: Arc::new(AtomicU64::new(NOW)),
            synced: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(crate) fn set(&self, now: u64) {
        self.now.store(now, Ordering::SeqCst);
    }

    pub(crate) fn sync(&self, synced: bool) {
        self.synced.store(synced, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Option<u64> {
        self.synced
            .load(Ordering::SeqCst)
            .then(|| self.now.load(Ordering::SeqCst))
    }
}

pub(crate) fn secret(n: u8) -> [u8; 32] {
    [n; 32]
}

pub(crate) fn token_id(n: u8) -> Id {
    [n; 16]
}

/// An issuer with its registry, CAs and clock.
pub(crate) struct Lab {
    pub(crate) shared: Arc<Shared<SharedDisk>>,
    pub(crate) clock: TestClock,
    pub(crate) cluster_root: Vec<u8>,
    pub(crate) roots: crate::entry::Roots,
    /// The People root's pin, which Start holds and join configs carry.
    pub(crate) people_root: Option<crate::entry::Hash>,
}

impl Lab {
    pub(crate) fn new() -> Self {
        Self::with_issuer_root(None)
    }

    /// With `issuer` as the issuer root's key hash, so a list it signed
    /// reads.
    pub(crate) fn with_issuer_root(issuer: Option<crate::entry::Hash>) -> Self {
        let World {
            cluster,
            mut start,
            cas,
            ..
        } = World::new();
        if let Some(issuer) = issuer {
            start.roots.issuer = issuer;
        }
        let roots = start.roots;
        let people_root = start.people_root;
        let registry = Registry::create(SharedDisk::default(), start).unwrap();
        let clock = TestClock::new();
        let policy = Policy::new(false, 7000, Vec::new())
            .unwrap()
            .with_lease_keys(crate::testutil::lease_keys());
        let rng = SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let key = assertion::Key::from_pkcs8(pkcs8.as_ref(), &rng).unwrap();
        let names = assertion::Names::new("issuer.lab.example", "cp.lab.example").unwrap();
        let shared = Shared::new(
            registry,
            Assertions::new(names, key, None),
            cas,
            mem_keys(),
            policy,
            Box::new(clock.clone()),
            Box::new(SystemRandom::new()),
            admin::Maker::new(vec!["192.0.2.1:7443".parse().unwrap()]).unwrap(),
        )
        .unwrap();
        Self {
            shared: Arc::new(shared),
            clock,
            cluster_root: cluster.root,
            roots,
            people_root,
        }
    }

    pub(crate) fn token(&self, n: u8, role: Role, node: &str) {
        self.shared
            .registry()
            .unwrap()
            .commit(&Entry::TokenMade(TokenMade {
                token: token_id(n),
                secret_hash: Sha256::digest(secret(n)).into(),
                role,
                node: node.into(),
                expiry: NOW + 15 * MINUTE,
                source: None,
                operator: "ana".into(),
                time: NOW,
                ek: None,
                address: (role != Role::Worker).then(|| machine_address(node)),
            }))
            .unwrap();
        form_alone(&mut self.shared.registry().unwrap(), role, node);
    }

    fn handle(&self, link: &mut Script) -> Done {
        handle(&self.shared, link).unwrap()
    }

    fn in_flight(&self) -> usize {
        self.shared.limits().unwrap().in_flight()
    }

    pub(crate) fn joined(&self, node: &str) -> bool {
        self.shared.registry().unwrap().state().node(node).is_some()
    }
}

type Reply = Box<dyn FnMut(&[Message]) -> io::Result<Got>>;

/// A connection that answers each read from what was sent so far.
struct Script {
    peer: IpAddr,
    certificate: Option<Vec<u8>>,
    replies: VecDeque<Reply>,
    sent: Vec<Message>,
    limits: Vec<Duration>,
}

impl Script {
    fn new(peer: IpAddr, replies: Vec<Reply>) -> Self {
        Self {
            peer,
            certificate: None,
            replies: replies.into(),
            sent: Vec::new(),
            limits: Vec::new(),
        }
    }

    fn certified(mut self, leaf: &[u8]) -> Self {
        self.certificate = Some(leaf.to_vec());
        self
    }
}

impl Link for Script {
    fn peer(&self) -> IpAddr {
        self.peer
    }

    fn client_certificate(&self) -> Option<&[u8]> {
        self.certificate.as_deref()
    }

    fn exporter(&self) -> [u8; 32] {
        EXPORTER
    }

    fn renew_exporter(&self) -> [u8; 32] {
        RENEW_EXPORTER
    }

    fn send(&mut self, message: &Message) -> io::Result<()> {
        self.sent.push(copy(message));
        Ok(())
    }

    fn receive(&mut self, limit: Duration) -> io::Result<Got> {
        self.limits.push(limit);
        match self.replies.pop_front() {
            Some(mut reply) => reply(&self.sent),
            None => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
        }
    }
}

/// Messages hold a secret and are not Clone: a copy through the wire.
fn copy(message: &Message) -> Message {
    Message::decode(&message.encode().unwrap()[4..]).unwrap()
}

fn peer(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
}

fn join_msg(n: u8, s: [u8; 32]) -> Reply {
    Box::new(move |_| {
        Ok(Got::Message(Message::Join {
            token_id: token_id(n),
            secret: TokenSecret::new(s),
            version: 1,
        }))
    })
}

fn proof(n: u8, keys: Arc<KeySet>) -> Reply {
    Box::new(move |sent| {
        let Some(Message::Challenge { nonce, .. }) = sent.last() else {
            panic!("no challenge: {sent:?}");
        };
        let entries = keys
            .keys()
            .iter()
            .map(|k| ProofEntry {
                kind: k.kind(),
                spki: k.spki(),
                signature: keys.sign(k, &EXPORTER, nonce, &token_id(n)).unwrap(),
            })
            .collect();
        Ok(Got::Message(Message::Proof {
            entries,
            attested: None,
        }))
    })
}

fn message(m: &Message) -> Reply {
    let m = copy(m);
    let mut once = Some(m);
    Box::new(move |_| Ok(Got::Message(once.take().unwrap())))
}

fn unreadable() -> Reply {
    Box::new(|_| Ok(Got::Unreadable))
}

fn timeout() -> Reply {
    Box::new(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
}

fn refused(link: &Script) -> Refusal {
    match link.sent.last() {
        Some(Message::Refused(r)) => *r,
        other => panic!("not refused: {other:?}"),
    }
}

fn retry() -> Refusal {
    Refusal::Retry(RETRY)
}

fn storage_keys() -> Arc<KeySet> {
    Arc::new(KeySet::generate(kinds_for(Role::Storage)).unwrap())
}

#[test]
fn a_join_is_hello_challenge_and_issued() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let mut link = Script::new(
        peer(1),
        vec![join_msg(1, secret(1)), proof(1, storage_keys())],
    );
    assert!(matches!(lab.handle(&mut link), Done::Join(Note::Issued)));
    assert!(matches!(link.sent[0], Message::Hello { time } if time == Duration::from_millis(NOW)));
    assert!(matches!(link.sent[1], Message::Challenge { .. }));
    let Message::Issued(issued) = &link.sent[2] else {
        panic!("{:?}", link.sent[2]);
    };
    let issued: &Issued = issued;
    assert_eq!(issued.node_id, "node-1");
    assert_eq!(link.sent.len(), 3);
    // Ten seconds for the Join, sixty for the Proof.
    assert_eq!(link.limits, [FIRST_MESSAGE, IO_TIMEOUT]);
    assert!(lab.joined("node-1"));
    assert_eq!(lab.in_flight(), 0);
}

#[test]
fn an_unsynchronized_clock_answers_retry_before_hello() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    lab.clock.sync(false);
    let mut link = Script::new(peer(1), vec![join_msg(1, secret(1))]);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::Unsynchronized)
    ));
    assert_eq!(link.sent.len(), 1);
    assert_eq!(refused(&link), retry());
}

#[test]
fn a_clock_that_loses_its_sync_before_the_proof_commits_nothing() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let clock = lab.clock.clone();
    let mut prove = proof(1, storage_keys());
    let lose: Reply = Box::new(move |sent| {
        clock.sync(false);
        prove(sent)
    });
    let mut link = Script::new(peer(1), vec![join_msg(1, secret(1)), lose]);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::Unsynchronized)
    ));
    assert_eq!(refused(&link), retry());
    assert!(!lab.joined("node-1"));
}

/// Joins `node-1` as a storage machine: its keys and certificates.
fn joined(lab: &Lab) -> (Arc<KeySet>, Issued) {
    joined_as(lab, 1, Role::Storage, "node-1")
}

/// Joins `node` with token `n`: its keys and certificates.
fn joined_as(lab: &Lab, n: u8, role: Role, node: &str) -> (Arc<KeySet>, Issued) {
    lab.token(n, role, node);
    let keys = Arc::new(KeySet::generate(kinds_for(role)).unwrap());
    let mut link = Script::new(
        peer(1),
        vec![join_msg(n, secret(n)), proof(n, keys.clone())],
    );
    assert!(matches!(lab.handle(&mut link), Done::Join(Note::Issued)));
    let Some(Message::Issued(issued)) = link.sent.pop() else {
        panic!("not issued")
    };
    (keys, *issued)
}

/// felixd's client certificate, and a Renew of it signed over `exporter`.
fn felixd_renewal(keys: &KeySet, issued: &Issued, exporter: &[u8; 32]) -> (Vec<u8>, Message) {
    let kind = Kind::FelixdClient;
    let cert = issued.certs.iter().find(|c| c.kind == kind).unwrap();
    let serial = crate::cert::presented(&cert.leaf).unwrap().serial;
    let current = keys.keys().iter().find(|k| k.kind() == kind).unwrap();
    let new = KeySet::generate(&[kind]).unwrap();
    let key = &new.keys()[0];
    let spki = key.spki();
    let entry = RenewEntry {
        kind,
        serial,
        current_spki: current.spki(),
        spki,
        new_signature: new.sign_renew(key, exporter, &serial, &spki).unwrap(),
        current_signature: keys.sign_renew(current, exporter, &serial, &spki).unwrap(),
    };
    (
        cert.leaf.clone(),
        Message::Renew {
            entries: vec![entry],
            tpm_signature: None,
        },
    )
}

#[test]
fn a_certified_connection_renews() {
    let lab = Lab::new();
    let (keys, issued) = joined(&lab);
    let (leaf, renew) = felixd_renewal(&keys, &issued, &RENEW_EXPORTER);
    let mut link = Script::new(peer(1), vec![message(&renew)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Renew(renew::Note::Renewed)
    ));
    assert_eq!(link.sent.len(), 1);
    let Message::Renewed { certs, time } = &link.sent[0] else {
        panic!("{:?}", link.sent[0]);
    };
    assert_eq!(certs.len(), 1);
    assert_eq!(*time, Duration::from_millis(NOW));
    assert_eq!(link.limits, [FIRST_MESSAGE]);
    // Signed over the join's exporter instead: refused.
    let (leaf, renew) = felixd_renewal(&keys, &issued, &EXPORTER);
    let mut link = Script::new(peer(1), vec![message(&renew)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Renew(renew::Note::Refused(renew::Why::BadSignature))
    ));
    assert_eq!(refused(&link), Refusal::TokenRefused);
}

#[test]
fn a_certified_connection_asserts() {
    let lab = Lab::new();
    let (_, issued) = joined(&lab);
    let leaf = &issued
        .certs
        .iter()
        .find(|c| c.kind == Kind::FelixdClient)
        .unwrap()
        .leaf;
    let mut link = Script::new(peer(1), vec![message(&Message::Assert)]).certified(leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Assert(assertion::Note::Asserted)
    ));
    let Message::Assertion { jwt, time } = &link.sent[0] else {
        panic!("{:?}", link.sent[0]);
    };
    assert_eq!(jwt.split('.').count(), 3);
    assert_eq!(*time, Duration::from_millis(NOW));
    assert_eq!(link.limits, [FIRST_MESSAGE]);
}

#[test]
fn a_machine_asks_for_the_storage_brokers_as_they_are_now() {
    let lab = Lab::new();
    let leaf = |issued: &Issued, kind| {
        let cert = issued.certs.iter().find(|c| c.kind == kind).unwrap();
        cert.leaf.clone()
    };
    let ask = |leaf: &[u8]| {
        let brokers = Message::Fetch(ninelives_join::wire::Fetch::Brokers);
        let mut link = Script::new(peer(1), vec![message(&brokers)]).certified(leaf);
        let done = lab.handle(&mut link);
        assert_eq!(link.sent.len(), 1);
        (done, link.sent.remove(0))
    };
    let list = |leaf: &[u8]| match ask(leaf) {
        (Done::Fetch(fetch::Note::Brokers), Message::Fetched { value }) => {
            String::from_utf8(value).unwrap()
        }
        other => panic!("{other:?}"),
    };
    let at = |node| ninelives_join::answer::socket_address(machine_address(node), 7000);

    let (_, storage) = joined_as(&lab, 1, Role::Storage, "node-1");
    let (_, worker) = joined_as(&lab, 2, Role::Worker, "node-2");
    let felixd = leaf(&worker, Kind::FelixdClient);
    assert_eq!(list(&felixd), at("node-1"));
    // A machine that joined after it, and the storage machine itself too.
    joined_as(&lab, 3, Role::Storage, "node-3");
    assert_eq!(list(&felixd), format!("{},{}", at("node-1"), at("node-3")));
    assert_eq!(list(&leaf(&storage, Kind::FelixdClient)), list(&felixd));

    // A broker's own certificates aren't a client's of the brokers.
    let (done, answer) = ask(&leaf(&storage, Kind::BrokerTls));
    let why = fetch::Why::Certificate(assertion::Why::Kind);
    assert!(matches!(done, Done::Fetch(fetch::Note::Refused(w)) if w == why));
    assert!(done.failed());
    assert!(matches!(answer, Message::Refused(Refusal::TokenRefused)));

    // With every storage machine revoked there is none, which is a wait.
    for node in ["node-1", "node-3"] {
        lab.shared
            .registry()
            .unwrap()
            .commit(&Entry::NodeRevoked {
                node: node.into(),
                operator: "ana".into(),
                time: NOW,
            })
            .unwrap();
    }
    let (done, answer) = ask(&felixd);
    assert!(matches!(
        done,
        Done::Fetch(fetch::Note::Refused(fetch::Why::NoBrokers))
    ));
    assert!(!done.failed());
    assert!(matches!(answer, Message::Refused(Refusal::Retry(_))));
    // And a revoked machine learns nothing.
    let (done, _) = ask(&leaf(&storage, Kind::FelixdClient));
    let why = fetch::Why::Certificate(assertion::Why::Refused);
    assert!(matches!(done, Done::Fetch(fetch::Note::Refused(w)) if w == why));
}

#[test]
fn a_certified_connection_keeps_checks_1_and_3() {
    let lab = Lab::new();
    let (keys, issued) = joined(&lab);
    let (leaf, renew) = felixd_renewal(&keys, &issued, &RENEW_EXPORTER);
    // Check 1: a Join with a certificate is refused, and gets no Hello.
    lab.token(2, Role::Storage, "node-2");
    let mut link = Script::new(peer(1), vec![join_msg(2, secret(2))]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::OutOfTurn)
    ));
    assert_eq!(link.sent.len(), 1);
    assert_eq!(refused(&link), Refusal::BadRequest);
    assert!(!lab.joined("node-2"));
    // The Raft peer token is retired: refused with bad_request, whoever asks.
    let raft_token = Message::Fetch(ninelives_join::wire::Fetch::RaftToken);
    let mut link = Script::new(peer(1), vec![message(&raft_token)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Fetch(fetch::Note::Refused(fetch::Why::Retired))
    ));
    assert_eq!(refused(&link), Refusal::BadRequest);
    // A message no client sends first.
    let hello = Message::Hello {
        time: Duration::from_millis(NOW),
    };
    let mut link = Script::new(peer(1), vec![message(&hello)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::NotServed)
    ));
    assert_eq!(refused(&link), Refusal::BadRequest);
    let mut link = Script::new(peer(1), vec![unreadable()]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::Unreadable)
    ));
    // Check 3 holds for every request.
    lab.clock.sync(false);
    let mut link = Script::new(peer(1), vec![message(&renew)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::Unsynchronized)
    ));
    assert_eq!(refused(&link), retry());
    // Nothing read: nothing sent.
    let mut link = Script::new(peer(1), vec![timeout()]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Dropped(io::ErrorKind::TimedOut)
    ));
    assert!(link.sent.is_empty());
    assert_eq!(lab.in_flight(), 0);
}

#[test]
fn failed_renewals_hold_off_a_source_too() {
    let lab = Lab::new();
    let (keys, issued) = joined(&lab);
    for _ in 0..MAX_FAILURES {
        let (leaf, bad) = felixd_renewal(&keys, &issued, &EXPORTER);
        let mut link = Script::new(peer(9), vec![message(&bad)]).certified(&leaf);
        assert!(matches!(
            lab.handle(&mut link),
            Done::Renew(renew::Note::Refused(_))
        ));
    }
    let (leaf, good) = felixd_renewal(&keys, &issued, &RENEW_EXPORTER);
    let mut link = Script::new(peer(9), vec![message(&good)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::Limited)
    ));
    assert_eq!(refused(&link), retry());
    // Another source is not held off.
    let mut link = Script::new(peer(1), vec![message(&good)]).certified(&leaf);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Renew(renew::Note::Renewed)
    ));
}

#[test]
fn messages_out_of_turn_or_unreadable_are_bad_requests() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let cases: Vec<(Vec<Reply>, Turned)> = vec![
        (vec![unreadable()], Turned::Unreadable),
        (
            vec![message(&Message::Hello {
                time: Duration::from_secs(1),
            })],
            Turned::OutOfTurn,
        ),
        (
            vec![join_msg(1, secret(1)), unreadable()],
            Turned::Unreadable,
        ),
        (
            vec![join_msg(1, secret(1)), join_msg(1, secret(1))],
            Turned::OutOfTurn,
        ),
    ];
    for (replies, why) in cases {
        let mut link = Script::new(peer(1), replies);
        assert!(matches!(lab.handle(&mut link), Done::Turned(t) if t == why));
        assert_eq!(refused(&link), Refusal::BadRequest);
    }
    assert!(!lab.joined("node-1"));
    assert_eq!(lab.in_flight(), 0);
}

#[test]
fn a_connection_that_goes_quiet_gets_no_answer() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let mut link = Script::new(peer(1), vec![timeout()]);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Dropped(io::ErrorKind::TimedOut)
    ));
    // Only the Hello.
    assert_eq!(link.sent.len(), 1);
    let mut link = Script::new(peer(1), vec![join_msg(1, secret(1)), timeout()]);
    assert!(matches!(lab.handle(&mut link), Done::Dropped(_)));
    assert!(matches!(link.sent.last(), Some(Message::Challenge { .. })));
    assert!(!lab.joined("node-1"));
    assert_eq!(lab.in_flight(), 0);
}

#[test]
fn ten_failures_hold_off_a_source_for_a_minute() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    for _ in 0..MAX_FAILURES {
        let mut link = Script::new(peer(9), vec![join_msg(1, secret(2))]);
        assert!(matches!(
            lab.handle(&mut link),
            Done::Join(Note::Refused(Why::WrongSecret))
        ));
        assert_eq!(refused(&link), Refusal::TokenRefused);
    }
    // The eleventh is refused before Hello, even with the right secret.
    let mut link = Script::new(peer(9), vec![join_msg(1, secret(1))]);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Turned(Turned::Limited)
    ));
    assert_eq!(link.sent.len(), 1);
    assert_eq!(refused(&link), retry());
    // Another source is not held off: a token id seen in a log cannot be
    // used to stop the real machine.
    let mut link = Script::new(
        peer(1),
        vec![join_msg(1, secret(1)), proof(1, storage_keys())],
    );
    assert!(matches!(lab.handle(&mut link), Done::Join(Note::Issued)));
}

#[test]
fn retries_are_not_failures() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let keys = storage_keys();
    for _ in 0..=MAX_FAILURES {
        // A Proof after the window is a retry, not the machine's failure.
        let clock = lab.clock.clone();
        let mut prove = proof(1, keys.clone());
        let late: Reply = Box::new(move |sent| {
            clock.set(NOW + MINUTE);
            prove(sent)
        });
        lab.clock.set(NOW);
        let mut link = Script::new(peer(1), vec![join_msg(1, secret(1)), late]);
        assert!(matches!(
            lab.handle(&mut link),
            Done::Join(Note::Refused(Why::Late))
        ));
        assert_eq!(refused(&link), retry());
    }
    lab.clock.set(NOW);
    let mut link = Script::new(peer(1), vec![join_msg(1, secret(1)), proof(1, keys)]);
    assert!(matches!(lab.handle(&mut link), Done::Join(Note::Issued)));
}

#[test]
fn failures_count_and_expire() {
    let mut limits = Limits::default();
    let t0 = Instant::now();
    let a = Source::of(peer(1));
    for _ in 0..MAX_FAILURES {
        assert!(limits.admit(a, t0));
        limits.release();
        limits.failed(a, t0);
    }
    assert!(!limits.admit(a, t0));
    assert!(!limits.admit(a, t0 + FAILURE_WINDOW - Duration::from_millis(1)));
    assert!(limits.admit(a, t0 + FAILURE_WINDOW));
    assert!(limits.failures.is_empty());
}

#[test]
fn joins_in_flight_are_capped() {
    let mut limits = Limits::default();
    let t0 = Instant::now();
    for n in 0..MAX_IN_FLIGHT {
        assert!(limits.admit(Source::of(peer(n as u8)), t0));
    }
    assert!(!limits.admit(Source::of(peer(200)), t0));
    limits.release();
    assert!(limits.admit(Source::of(peer(200)), t0));
}

#[test]
fn an_ipv6_source_is_its_64() {
    let a = Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6);
    let b = Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0xffff, 0, 0, 1);
    let c = Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 3, 4, 5, 6);
    assert_eq!(Source::of(a.into()), Source::of(b.into()));
    assert_ne!(Source::of(a.into()), Source::of(c.into()));
    // A mapped IPv4 address is that address.
    let mapped = Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped();
    assert_eq!(Source::of(mapped.into()), Source::of(peer(1)));
    assert_ne!(Source::of(peer(1)), Source::of(peer(2)));
}

#[test]
fn which_ends_are_failures() {
    assert!(Done::Join(Note::Refused(Why::WrongSecret)).failed());
    assert!(Done::Join(Note::Refused(Why::Kinds)).failed());
    assert!(!Done::Join(Note::Refused(Why::Late)).failed());
    assert!(!Done::Join(Note::Refused(Why::Disk)).failed());
    assert!(!Done::Join(Note::Issued).failed());
    assert!(Done::Turned(Turned::Unreadable).failed());
    assert!(Done::Turned(Turned::OutOfTurn).failed());
    assert!(!Done::Turned(Turned::Unsynchronized).failed());
    assert!(!Done::Turned(Turned::NotServed).failed());
    assert!(Done::Renew(renew::Note::Refused(renew::Why::Superseded)).failed());
    assert!(!Done::Renew(renew::Note::Refused(renew::Why::Disk)).failed());
    assert!(!Done::Renew(renew::Note::Renewed).failed());
    assert!(Done::Assert(assertion::Note::Refused(assertion::Why::Kind)).failed());
    assert!(!Done::Assert(assertion::Note::Refused(assertion::Why::Limit)).failed());
    assert!(!Done::Assert(assertion::Note::Asserted).failed());
    assert!(!Done::Fetch(fetch::Note::Refused(fetch::Why::Retired)).failed());
    assert!(Done::Admin(admin::Note::Refused(admin::Why::Operator)).failed());
    assert!(!Done::Admin(admin::Note::Refused(admin::Why::Disk)).failed());
    assert!(!Done::Dropped(io::ErrorKind::TimedOut).failed());
}

#[test]
fn a_listed_operator_s_admin_is_answered() {
    use ninelives_join::wire::admin::{Command, Outcome};

    use crate::cert::tests::TestCa;
    use crate::entry::OperatorChange;
    use crate::operators::tests::Root;
    use crate::state::key_hash;

    let root = Root::new();
    let lab = Lab::with_issuer_root(Some(root.hash()));
    let ana = TestCa::new("ana").root;
    let bo = TestCa::new("bo").root;
    let hash = |c: &[u8]| key_hash(ninelives_join::der::parse(c).unwrap().spki);
    let list = root.list(
        1,
        NOW + 30 * 24 * 60 * MINUTE,
        &[("ana", hash(&ana)), ("bo", hash(&bo))],
    );
    lab.shared
        .registry()
        .unwrap()
        .commit(&Entry::Operators {
            change: OperatorChange::List(list),
            operator: "ceremony".into(),
            time: NOW,
        })
        .unwrap();
    let remove = Message::Admin(Command::RemoveOperator { name: "bo".into() });
    let mut link = Script::new(peer(1), vec![message(&remove)]).certified(&ana);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Admin(admin::Note::Answered {
            outcome: Outcome::Done,
            ..
        })
    ));
    assert!(matches!(
        &link.sent[..],
        [Message::AdminAnswer(a)] if a.outcome == Outcome::Done && a.config.is_none()
    ));
    assert_eq!(link.limits, [FIRST_MESSAGE]);
    // bo is off the list now, so bo's certificate is no operator's.
    let mut link = Script::new(peer(2), vec![message(&remove)]).certified(&bo);
    assert!(matches!(
        lab.handle(&mut link),
        Done::Admin(admin::Note::Refused(admin::Why::Operator))
    ));
    assert_eq!(refused(&link), Refusal::TokenRefused);
}

#[test]
fn the_issuer_starts_signing_with_the_key_the_registry_made_active() {
    let start = World::new().start;
    let rng = SystemRandom::new();
    let key = || {
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        assertion::Key::from_pkcs8(pkcs8.as_ref(), &rng).unwrap()
    };
    let (first, second) = (key(), key());
    let (first_kid, second_kid) = (first.kid(), second.kid());
    let names = || assertion::Names::new("issuer.lab.example", "cp.lab.example").unwrap();
    let start_with = |active: [u8; 16], assertions: Assertions| {
        let mut registry = Registry::create(SharedDisk::default(), start.clone()).unwrap();
        registry
            .commit(&Entry::KeyActive {
                key: active,
                operator: "ana".into(),
                time: NOW,
            })
            .unwrap();
        Shared::new(
            registry,
            assertions,
            World::new().cas,
            mem_keys(),
            Policy::new(false, 7000, Vec::new())
                .unwrap()
                .with_lease_keys(crate::testutil::lease_keys()),
            Box::new(TestClock::new()),
            Box::new(SystemRandom::new()),
            admin::Maker::new(vec!["192.0.2.1:7443".parse().unwrap()]).unwrap(),
        )
    };
    let shared = start_with(second_kid, Assertions::new(names(), first, Some(second))).unwrap();
    let a = shared.assertions.lock().unwrap();
    assert_eq!(a.active().kid(), second_kid);
    assert_eq!(a.standby().map(assertion::Key::kid), Some(first_kid));
    drop(a);
    // A key the config no longer holds stops the issuer at start.
    assert!(matches!(
        start_with([9; 16], Assertions::new(names(), key(), None)),
        Err(UnknownKey)
    ));
}

fn mem_keys() -> Box<dyn crate::rotation::Keys> {
    Box::new(crate::rotation::DataKeys(
        crate::install::tests::MemData::default(),
    ))
}
