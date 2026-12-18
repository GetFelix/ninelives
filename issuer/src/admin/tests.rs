//! Admin: who may send it, and what each command does to the registry.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;

use ninelives_join::config::{PARTITION_SIZE, Source as Parsed};
use ninelives_join::state::Role;
use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::TestCa;
use crate::operators::tests::Root;
use crate::state::held_fingerprint;
use crate::testutil::{DAY, NOW, held, id, joined, token_made};

/// The registry's file in memory; appends fail while `fail` is set, and
/// cutting back fails too while `poison` is.
#[derive(Clone, Default)]
struct Disk {
    bytes: Rc<RefCell<Vec<u8>>>,
    fail: Rc<Cell<bool>>,
    poison: Rc<Cell<bool>>,
}

impl crate::registry::Disk for Disk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.bytes.borrow().clone())
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        if self.poison.get() {
            return Err(io::Error::other("truncate"));
        }
        self.bytes.borrow_mut().truncate(len as usize);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.fail.get() {
            return Err(io::Error::other("append"));
        }
        self.bytes.borrow_mut().extend_from_slice(bytes);
        Ok(())
    }

    fn keep(&mut self, _tail: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

/// An operator: a self-signed certificate and its key's hash.
struct Operator {
    name: &'static str,
    cert: Vec<u8>,
}

impl Operator {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            cert: TestCa::new(name).root,
        }
    }

    fn hash(&self) -> crate::entry::Hash {
        key_hash(der::parse(&self.cert).unwrap().spki)
    }
}

/// Where the lab's issuer listens.
const ADDRESSES: [&str; 2] = ["192.0.2.1:7443", "[2001:db8::1]:7443"];

struct Lab {
    root: Root,
    maker: Maker,
    registry: Registry<Disk>,
    disk: Disk,
    ana: Operator,
    bo: Operator,
    cy: Operator,
}

impl Lab {
    /// A registry with list 1 of ana, bo and cy, good for 30 days.
    fn new() -> Self {
        let root = Root::new();
        let disk = Disk::default();
        let registry = Registry::create(disk.clone(), root.start()).unwrap();
        let (ana, bo, cy) = (
            Operator::new("ana"),
            Operator::new("bo"),
            Operator::new("cy"),
        );
        let addresses = ADDRESSES.iter().map(|a| a.parse().unwrap()).collect();
        let mut lab = Self {
            root,
            maker: Maker::new(addresses).unwrap(),
            registry,
            disk,
            ana,
            bo,
            cy,
        };
        let list = lab.list(1, NOW + 30 * DAY, &[&lab.ana, &lab.bo, &lab.cy]);
        lab.registry
            .commit(&Entry::Operators {
                change: OperatorChange::List(list),
                operator: "ceremony".into(),
                time: NOW,
            })
            .unwrap();
        lab
    }

    fn list(&self, sequence: u64, expiry: u64, who: &[&Operator]) -> Vec<u8> {
        let mut names: Vec<_> = who.iter().map(|o| (o.name, o.hash())).collect();
        names.sort();
        self.root.list(sequence, expiry, &names)
    }

    /// The answer's bytes on the wire (a Message is not comparable), and
    /// the note.
    fn send(&mut self, from: &str, command: &Command, now: u64) -> (Vec<u8>, Note) {
        let (message, note) = self.run(from, command, now);
        (message.encode().unwrap().to_vec(), note)
    }

    /// The answer itself, for one that carries a config.
    fn run(&mut self, from: &str, command: &Command, now: u64) -> (Message, Note) {
        let cert = [&self.ana, &self.bo, &self.cy]
            .into_iter()
            .find(|o| o.name == from)
            .unwrap()
            .cert
            .clone();
        let rng = SystemRandom::new();
        admin(&mut self.registry, &self.maker, &rng, &cert, command, now).unwrap()
    }

    fn commit(&mut self, entry: &Entry) {
        self.registry.commit(entry).unwrap();
    }

    fn entries(&self) -> usize {
        self.disk.bytes.borrow().len()
    }

    fn sequence(&self) -> u64 {
        self.registry
            .state()
            .operators()
            .unwrap()
            .list
            .contents
            .sequence
    }

    fn listed(&self, who: &Operator) -> bool {
        self.registry
            .state()
            .operators()
            .unwrap()
            .name(&who.hash())
            .is_some()
    }
}

fn answered(outcome: Outcome) -> Vec<u8> {
    Message::AdminAnswer(Answer::bare(outcome))
        .encode()
        .unwrap()
        .to_vec()
}

fn refused(refusal: Refusal) -> Vec<u8> {
    Message::Refused(refusal).encode().unwrap().to_vec()
}

/// The fingerprint an operator reads on the console for a Held.
fn fingerprint_of(entry: &Entry) -> crate::entry::Hash {
    match entry {
        Entry::Held { keys, .. } => held_fingerprint(keys),
        other => panic!("not a Held: {other:?}"),
    }
}

fn remove(name: &str) -> Command {
    Command::RemoveOperator { name: name.into() }
}

#[test]
fn a_listed_operator_sends_the_next_list() {
    let mut lab = Lab::new();
    let list = lab.list(2, NOW + 60 * DAY, &[&lab.ana, &lab.bo]);
    let (message, note) = lab.send("cy", &Command::Operators { list }, NOW + DAY);
    assert_eq!(message, answered(Outcome::Done));
    assert_eq!(
        note,
        Note::Answered {
            command: 13,
            operator: "cy".into(),
            outcome: Outcome::Done,
        }
    );
    assert_eq!(lab.sequence(), 2);
    // cy sent it and is not on it: cy is out from here on.
    assert!(!lab.listed(&lab.cy));
}

#[test]
fn a_list_that_is_not_newer_or_not_signed_is_refused() {
    let mut lab = Lab::new();
    let same = lab.list(1, NOW + 60 * DAY, &[&lab.ana]);
    let (message, _) = lab.send("ana", &Command::Operators { list: same }, NOW);
    assert_eq!(message, answered(Outcome::Refused));
    let other = Root::new().list(2, NOW + DAY, &[("ana", lab.ana.hash())]);
    let (message, _) = lab.send("ana", &Command::Operators { list: other }, NOW);
    assert_eq!(message, answered(Outcome::Refused));
    assert_eq!(lab.sequence(), 1);
}

#[test]
fn an_unlisted_certificate_is_refused_before_its_command() {
    let mut lab = Lab::new();
    let stranger = Operator::new("dee");
    let list = lab.list(2, NOW + DAY, &[&stranger]);
    let rng = SystemRandom::new();
    let (message, note) = admin(
        &mut lab.registry,
        &lab.maker,
        &rng,
        &stranger.cert,
        &Command::Operators { list },
        NOW,
    )
    .unwrap();
    let message = message.encode().unwrap().to_vec();
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(note, Note::Refused(Why::Operator));
    // A certificate that does not read is no operator either.
    let (message, _) = admin(
        &mut lab.registry,
        &lab.maker,
        &rng,
        b"junk",
        &remove("bo"),
        NOW,
    )
    .unwrap();
    let message = message.encode().unwrap().to_vec();
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(lab.sequence(), 1);
}

#[test]
fn no_list_means_no_operators() {
    let root = Root::new();
    let mut registry = Registry::create(Disk::default(), root.start()).unwrap();
    let ana = Operator::new("ana");
    let maker = Maker::new(vec!["192.0.2.1:7443".parse().unwrap()]).unwrap();
    let rng = SystemRandom::new();
    let (message, note) =
        admin(&mut registry, &maker, &rng, &ana.cert, &remove("bo"), NOW).unwrap();
    let message = message.encode().unwrap().to_vec();
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(note, Note::Refused(Why::Operator));
}

#[test]
fn removing_an_operator_shuts_them_out() {
    let mut lab = Lab::new();
    let (message, _) = lab.send("ana", &remove("bo"), NOW);
    assert_eq!(message, answered(Outcome::Done));
    assert!(!lab.listed(&lab.bo));
    let (message, note) = lab.send("bo", &remove("cy"), NOW);
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(note, Note::Refused(Why::Operator));
    // Removed already, and never listed: not found.
    assert_eq!(
        lab.send("ana", &remove("bo"), NOW).0,
        answered(Outcome::NotFound)
    );
    assert_eq!(
        lab.send("ana", &remove("dee"), NOW).0,
        answered(Outcome::NotFound)
    );
    // An operator cannot remove themselves, so the last one stays.
    assert_eq!(
        lab.send("ana", &remove("ana"), NOW).0,
        answered(Outcome::Refused)
    );
}

#[test]
fn a_newer_list_brings_removed_operators_back() {
    let mut lab = Lab::new();
    lab.send("ana", &remove("bo"), NOW);
    let list = lab.list(2, NOW + DAY, &[&lab.ana, &lab.bo]);
    assert_eq!(
        lab.send("ana", &Command::Operators { list }, NOW).0,
        answered(Outcome::Done)
    );
    assert!(lab.listed(&lab.bo));
}

#[test]
fn an_expired_list_takes_only_the_next_list() {
    let mut lab = Lab::new();
    let late = NOW + 31 * DAY;
    assert_eq!(
        lab.send("ana", &remove("bo"), late).0,
        answered(Outcome::Refused)
    );
    assert!(lab.listed(&lab.bo));
    let list = lab.list(2, late + DAY, &[&lab.ana, &lab.bo, &lab.cy]);
    assert_eq!(
        lab.send("ana", &Command::Operators { list }, late).0,
        answered(Outcome::Done)
    );
    assert_eq!(
        lab.send("ana", &remove("bo"), late).0,
        answered(Outcome::Done)
    );
}

#[test]
fn revoke_token_closes_an_open_token_once() {
    let mut lab = Lab::new();
    lab.commit(&token_made(1, Role::Worker, "node-1"));
    let revoke = Command::RevokeToken { token: id(1) };
    assert_eq!(lab.send("ana", &revoke, NOW).0, answered(Outcome::Done));
    assert!(lab.registry.state().token(&id(1)).unwrap().revoked);
    // Again: done, and nothing more written.
    let before = lab.entries();
    assert_eq!(lab.send("ana", &revoke, NOW).0, answered(Outcome::Done));
    assert_eq!(lab.entries(), before);
    let other = Command::RevokeToken { token: id(2) };
    assert_eq!(lab.send("ana", &other, NOW).0, answered(Outcome::NotFound));
    // A token used for its join is not open to revoke.
    lab.commit(&token_made(3, Role::Worker, "node-3"));
    lab.commit(&joined(3, Role::Worker, "node-3", 100, 100));
    let used = Command::RevokeToken { token: id(3) };
    assert_eq!(lab.send("ana", &used, NOW).0, answered(Outcome::Refused));
}

#[test]
fn approve_needs_the_held_keys_fingerprint() {
    let mut lab = Lab::new();
    lab.commit(&token_made(1, Role::Core, "core-1"));
    let approve = |fingerprint| Command::Approve {
        token: id(1),
        fingerprint,
    };
    // Nothing held yet.
    assert_eq!(
        lab.send("ana", &approve([0; 32]), NOW).0,
        answered(Outcome::Refused)
    );
    let held_entry = held(1, Role::Core, 10);
    lab.commit(&held_entry);
    let right = fingerprint_of(&held_entry);
    let mut wrong = right;
    wrong[0] ^= 1;
    assert_eq!(
        lab.send("ana", &approve(wrong), NOW).0,
        answered(Outcome::Refused)
    );
    let (message, note) = lab.send("bo", &approve(right), NOW);
    assert_eq!(message, answered(Outcome::Done));
    assert_eq!(
        note,
        Note::Answered {
            command: 3,
            operator: "bo".into(),
            outcome: Outcome::Done,
        }
    );
    assert_eq!(
        lab.registry.state().token(&id(1)).unwrap().approved,
        Some(right)
    );
    let unknown = Command::Approve {
        token: id(9),
        fingerprint: right,
    };
    assert_eq!(
        lab.send("ana", &unknown, NOW).0,
        answered(Outcome::NotFound)
    );
}

#[test]
fn revoke_node_and_refuse_serial_hold_and_repeat_as_done() {
    let mut lab = Lab::new();
    lab.commit(&token_made(1, Role::Worker, "node-1"));
    lab.commit(&joined(1, Role::Worker, "node-1", 100, 100));
    let serial = Command::RefuseSerial { serial: id(100) };
    assert_eq!(lab.send("ana", &serial, NOW).0, answered(Outcome::Done));
    assert!(lab.registry.state().refused(&id(100)));
    let before = lab.entries();
    assert_eq!(lab.send("ana", &serial, NOW).0, answered(Outcome::Done));
    assert_eq!(lab.entries(), before);
    let unknown = Command::RefuseSerial { serial: id(999) };
    assert_eq!(
        lab.send("ana", &unknown, NOW).0,
        answered(Outcome::NotFound)
    );
    let node = Command::RevokeNode {
        node: "node-1".into(),
    };
    assert_eq!(lab.send("ana", &node, NOW).0, answered(Outcome::Done));
    assert!(lab.registry.state().node("node-1").unwrap().revoked);
    let before = lab.entries();
    assert_eq!(lab.send("ana", &node, NOW).0, answered(Outcome::Done));
    assert_eq!(lab.entries(), before);
    let none = Command::RevokeNode {
        node: "node-2".into(),
    };
    assert_eq!(lab.send("ana", &none, NOW).0, answered(Outcome::NotFound));
}

#[test]
fn a_raft_token_is_stored_for_an_active_core_node_only() {
    let mut lab = Lab::new();
    lab.commit(&token_made(1, Role::Core, "core-1"));
    let held_entry = held(1, Role::Core, 10);
    lab.commit(&held_entry);
    lab.commit(&Entry::Approved {
        token: id(1),
        fingerprint: fingerprint_of(&held_entry),
        operator: "ana".into(),
        time: NOW,
    });
    lab.commit(&joined(1, Role::Core, "core-1", 100, 10));
    lab.commit(&token_made(2, Role::Worker, "node-2"));
    lab.commit(&joined(2, Role::Worker, "node-2", 200, 200));
    let store = |node: &str| Command::StoreRaftToken {
        node: node.into(),
        ciphertext: vec![7; 48],
    };
    assert_eq!(
        lab.send("ana", &store("core-1"), NOW).0,
        answered(Outcome::Done)
    );
    let core = lab.registry.state().node("core-1").unwrap();
    assert_eq!(core.raft_token.as_deref(), Some(&[7u8; 48][..]));
    assert_eq!(
        lab.send("ana", &store("node-2"), NOW).0,
        answered(Outcome::Refused)
    );
    assert_eq!(
        lab.send("ana", &store("core-9"), NOW).0,
        answered(Outcome::NotFound)
    );
}

fn make(
    role: Role,
    node: &str,
    lifetime: Option<u8>,
    source: Option<wire_admin::Source>,
) -> Command {
    Command::MakeToken {
        role,
        node: node.into(),
        lifetime,
        source,
    }
}

/// The config a Make token answered, read back as the join reads it.
fn made(message: Message) -> Box<JoinConfig> {
    let Message::AdminAnswer(Answer {
        outcome: Outcome::Done,
        config: Some(config),
    }) = message
    else {
        panic!("not a config");
    };
    let mut partition = config.expose().to_vec();
    assert!(partition.len() < 4200);
    partition.resize(PARTITION_SIZE, 0);
    match ninelives_join::config::parse(&partition).unwrap() {
        Parsed::Config(config) => config,
        Parsed::Empty => panic!("empty"),
    }
}

#[test]
fn make_token_answers_a_config_the_join_reads() {
    let mut lab = Lab::new();
    let source = wire_admin::Source::V4([10, 1, 0, 0], 16);
    let (message, note) = lab.run("bo", &make(Role::Core, "core-2", None, Some(source)), NOW);
    assert_eq!(
        note,
        Note::Answered {
            command: 1,
            operator: "bo".into(),
            outcome: Outcome::Done,
        }
    );
    let config = made(message);
    let start = lab.root.start();
    assert_eq!(config.issuer_name(), start.issuer);
    let addresses: Vec<SocketAddr> = ADDRESSES.iter().map(|a| a.parse().unwrap()).collect();
    assert_eq!(config.issuer_addresses(), &addresses[..]);
    let roots = config.roots();
    assert_eq!(
        [roots.issuer, roots.cluster, roots.internal, roots.raft],
        [
            start.roots.issuer,
            start.roots.cluster,
            start.roots.internal,
            start.roots.raft
        ]
    );
    // The registry keeps the secret's hash, never the secret.
    let token = lab.registry.state().token(config.token_id()).unwrap();
    let hash: crate::entry::Hash = Sha256::digest(config.token_secret().expose()).into();
    assert_eq!(token.secret_hash, hash);
    assert_ne!(*config.token_secret().expose(), [0u8; 32]);
    assert_eq!(token.role, Role::Core);
    assert_eq!(token.node, "core-2");
    assert_eq!(token.expiry, NOW + 60 * 60_000);
    assert_eq!(token.source, Some(entry::Source::V4([10, 1, 0, 0], 16)));
}

#[test]
fn each_token_is_new_and_lasts_its_role_s_default_or_what_was_asked() {
    let mut lab = Lab::new();
    let first = made(
        lab.run("ana", &make(Role::Worker, "node-1", None, None), NOW)
            .0,
    );
    let second = made(
        lab.run("ana", &make(Role::Storage, "node-2", Some(5), None), NOW)
            .0,
    );
    assert_ne!(first.token_id(), second.token_id());
    assert_ne!(
        first.token_secret().expose(),
        second.token_secret().expose()
    );
    let state = lab.registry.state();
    let first = state.token(first.token_id()).unwrap();
    assert_eq!((first.expiry, first.source), (NOW + 15 * 60_000, None));
    assert_eq!(
        state.token(second.token_id()).unwrap().expiry,
        NOW + 5 * 60_000
    );
}

#[test]
fn a_disk_that_fails_makes_no_token() {
    let mut lab = Lab::new();
    lab.disk.fail.set(true);
    let (message, note) = lab.send("ana", &make(Role::Worker, "node-1", None, None), NOW);
    assert_eq!(message, refused(Refusal::Retry(RETRY)));
    assert_eq!(note, Note::Refused(Why::Disk));
}

#[test]
fn the_maker_takes_the_addresses_a_config_can_carry() {
    let one: SocketAddr = "192.0.2.1:7443".parse().unwrap();
    assert!(Maker::new(vec![one]).is_ok());
    assert!(Maker::new(vec![]).is_err());
    assert!(Maker::new(vec![one, one]).is_err());
    assert!(Maker::new(vec![one; 5]).is_err());
}

#[test]
fn make_token_wants_a_node_id_that_never_joined() {
    let mut lab = Lab::new();
    lab.commit(&token_made(1, Role::Worker, "node-1"));
    lab.commit(&joined(1, Role::Worker, "node-1", 10, 20));
    lab.commit(&token_made(2, Role::Worker, "node-2"));
    lab.commit(&joined(2, Role::Worker, "node-2", 30, 40));
    lab.commit(&Entry::NodeRevoked {
        node: "node-2".into(),
        operator: "ana".into(),
        time: NOW,
    });
    let before = lab.entries();
    for node in ["node-1", "node-2"] {
        assert_eq!(
            lab.send("ana", &make(Role::Worker, node, None, None), NOW)
                .0,
            answered(Outcome::Refused)
        );
    }
    assert_eq!(lab.entries(), before);
    // A node id that only an unused token names is still free: whichever
    // token joins first takes it.
    lab.commit(&token_made(3, Role::Worker, "node-3"));
    made(
        lab.run("ana", &make(Role::Worker, "node-3", None, None), NOW)
            .0,
    );
}

#[test]
fn a_disk_that_fails_answers_retry_and_one_that_cannot_recover_stops() {
    let mut lab = Lab::new();
    lab.disk.fail.set(true);
    let (message, note) = lab.send("ana", &remove("bo"), NOW);
    assert_eq!(message, refused(Refusal::Retry(RETRY)));
    assert_eq!(note, Note::Refused(Why::Disk));
    assert!(lab.listed(&lab.bo));
    lab.disk.poison.set(true);
    assert!(matches!(
        admin(
            &mut lab.registry,
            &lab.maker,
            &SystemRandom::new(),
            &lab.ana.cert,
            &remove("bo"),
            NOW
        ),
        Err(Stop::Registry)
    ));
}
