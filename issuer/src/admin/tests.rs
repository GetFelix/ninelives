//! Admin: who may send it, and what each command does to the registry.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Mutex;

use ninelives_join::config::{PARTITION_SIZE, Source as Parsed};
use ninelives_join::state::Role;
use ring::rand::SystemRandom;

use super::*;
use crate::assertion::Names;
use crate::cert::tests::{TestCa, World};
use crate::entry::AlertKind;
use crate::operators::tests::Root;
use crate::state::{held_fingerprint, shown_fingerprint};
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

/// The lab's assertion keys: one, or an active and a standby.
fn assertions(standby: bool) -> Assertions {
    let key = || {
        let rng = SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        Key::from_pkcs8(pkcs8.as_ref(), &rng).unwrap()
    };
    let names = Names::new("issuer.lab.example", "cp.lab.example").unwrap();
    Assertions::new(names, key(), standby.then(key))
}

/// Where the lab's issuer listens.
const ADDRESSES: [&str; 2] = ["192.0.2.1:7443", "[2001:db8::1]:7443"];

struct Lab {
    root: Root,
    maker: Maker,
    rng: SystemRandom,
    cas: RwLock<Cas>,
    keys: crate::rotation::DataKeys<crate::install::tests::MemData>,
    assertions: Mutex<Assertions>,
    /// The env values every machine gets, as List shows them.
    env: Vec<(String, String)>,
    registry: Registry<Disk>,
    disk: Disk,
    ana: Operator,
    bo: Operator,
    cy: Operator,
}

impl Lab {
    /// A registry with list 1 of ana, bo and cy, good for 30 days.
    fn new() -> Self {
        Self::with_start(|_| {})
    }

    /// [`Lab::new`], with Start changed by `edit` first.
    fn with_start(edit: impl FnOnce(&mut crate::entry::Start)) -> Self {
        let root = Root::new();
        let disk = Disk::default();
        let mut start = root.start();
        edit(&mut start);
        let registry = Registry::create(disk.clone(), start).unwrap();
        let (ana, bo, cy) = (
            Operator::new("ana"),
            Operator::new("bo"),
            Operator::new("cy"),
        );
        let addresses = ADDRESSES.iter().map(|a| a.parse().unwrap()).collect();
        let mut lab = Self {
            root,
            maker: Maker::new(addresses).unwrap(),
            rng: SystemRandom::new(),
            cas: RwLock::new(World::new().cas),
            keys: crate::rotation::DataKeys(crate::install::tests::MemData::default()),
            assertions: Mutex::new(assertions(true)),
            env: vec![
                ("FELIX_AUTH_TENANT".to_owned(), "lab".to_owned()),
                ("NINELIVES_BOOTSTRAP_LISTENER".to_owned(), "off".to_owned()),
            ],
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
        self.admin(&cert, command, now).unwrap()
    }

    /// Admin from any certificate.
    fn admin(&mut self, cert: &[u8], command: &Command, now: u64) -> Result<(Message, Note), Stop> {
        let tools = Tools {
            maker: &self.maker,
            rng: &self.rng,
            cas: &self.cas,
            keys: &self.keys,
            assertions: &self.assertions,
            log: None,
            env: &self.env,
        };
        admin(&mut self.registry, tools, cert, command, now)
    }

    /// Admin with a log key, from operator `from`.
    fn run_logged(&mut self, from: &str, command: &Command, key: &EcdsaKeyPair) -> Message {
        let cert = [&self.ana, &self.bo, &self.cy]
            .into_iter()
            .find(|o| o.name == from)
            .unwrap()
            .cert
            .clone();
        let tools = Tools {
            maker: &self.maker,
            rng: &self.rng,
            cas: &self.cas,
            keys: &self.keys,
            assertions: &self.assertions,
            log: Some(key),
            env: &self.env,
        };
        admin(&mut self.registry, tools, &cert, command, NOW)
            .unwrap()
            .0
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
/// What the console shows for a Held entry's keys, and Approve takes.
fn fingerprint_of(entry: &Entry) -> crate::entry::Id {
    match entry {
        Entry::Held { keys, .. } => shown_fingerprint(&held_fingerprint(keys)),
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
    let (message, note) = lab
        .admin(&stranger.cert, &Command::Operators { list }, NOW)
        .unwrap();
    let message = message.encode().unwrap().to_vec();
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(note, Note::Refused(Why::Operator));
    // A certificate that does not read is no operator either.
    let (message, _) = lab.admin(b"junk", &remove("bo"), NOW).unwrap();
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
    let (rng, cas) = (SystemRandom::new(), RwLock::new(World::new().cas));
    let keys = crate::rotation::DataKeys(crate::install::tests::MemData::default());
    let assertions = Mutex::new(self::assertions(false));
    let tools = Tools {
        maker: &maker,
        rng: &rng,
        cas: &cas,
        keys: &keys,
        assertions: &assertions,
        log: None,
        env: &[],
    };
    let (message, note) = admin(&mut registry, tools, &ana.cert, &remove("bo"), NOW).unwrap();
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
        lab.send("ana", &approve([0; 16]), NOW).0,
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
fn store_raft_token_is_retired_and_writes_nothing() {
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
    let store = |node: &str| Command::StoreRaftToken {
        node: node.into(),
        ciphertext: vec![7; 48],
    };
    let entries = lab.registry.entries().unwrap().len();
    for node in ["core-1", "core-9"] {
        assert_eq!(
            lab.send("ana", &store(node), NOW).0,
            answered(Outcome::Refused)
        );
    }
    let core = lab.registry.state().node("core-1").unwrap();
    assert_eq!(core.raft_token, None);
    assert_eq!(lab.registry.entries().unwrap().len(), entries);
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
        ek: None,
        address: (role != Role::Worker).then(|| crate::testutil::machine_address(node)),
    }
}

/// The config a Make token answered, read back as the join reads it.
fn made(message: Message) -> Box<JoinConfig> {
    let Message::AdminAnswer(Answer {
        outcome: Outcome::Done,
        config: Some(config),
        page: None,
        log: None,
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
fn make_token_pins_the_people_root_start_pins_and_none_without_it() {
    let mut lab = Lab::with_start(|s| s.people_root = Some([0x77; 32]));
    let config = made(
        lab.run("ana", &make(Role::Storage, "node-1", None, None), NOW)
            .0,
    );
    assert_eq!(config.people_root(), Some(&[0x77; 32]));
    // An issuer provisioned before it makes configs without the tag.
    let mut lab = Lab::new();
    let config = made(
        lab.run("ana", &make(Role::Storage, "node-1", None, None), NOW)
            .0,
    );
    assert_eq!(config.people_root(), None);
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
        lab.admin(&lab.ana.cert.clone(), &remove("bo"), NOW),
        Err(Stop::Registry)
    ));
}

fn list(table: Table, after: Option<&[u8]>) -> Command {
    Command::List {
        table,
        after: after.map(<[u8]>::to_vec),
    }
}

/// The page a List answered.
fn page(message: Message) -> Page {
    match message {
        Message::AdminAnswer(Answer {
            outcome: Outcome::Done,
            config: None,
            page: Some(page),
            log: None,
        }) => page,
        other => panic!("not a page: {other:?}"),
    }
}

#[test]
fn list_shows_each_token_where_it_stands() {
    let mut lab = Lab::new();
    lab.commit(&token_made(1, Role::Worker, "node-1"));
    lab.commit(&joined(1, Role::Worker, "node-1", 10, 20));
    lab.commit(&token_made(2, Role::Core, "core-1"));
    lab.commit(&held(2, Role::Core, 30));
    lab.commit(&token_made(3, Role::Storage, "node-3"));
    lab.commit(&Entry::TokenRevoked {
        token: id(3),
        operator: "bo".into(),
        time: NOW,
    });
    lab.commit(&token_made(4, Role::Worker, "node-4"));
    let (message, note) = lab.run("cy", &list(Table::Tokens, None), NOW);
    assert_eq!(
        note,
        Note::Answered {
            command: 7,
            operator: "cy".into(),
            outcome: Outcome::Done,
        }
    );
    let page = page(message);
    let states: Vec<_> = page
        .rows
        .iter()
        .map(|r| match r {
            Row::Token {
                token, node, state, ..
            } => (*token, node.as_str(), *state),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        states,
        [
            (id(1), "node-1", TokenState::Joined),
            (id(2), "core-1", TokenState::Held),
            (id(3), "node-3", TokenState::Revoked),
            (id(4), "node-4", TokenState::Open),
        ]
    );
    assert_eq!(page.next, None);
    let after = lab.run("cy", &list(Table::Tokens, Some(&id(2))), NOW).0;
    assert_eq!(page_keys(after), [id(3).to_vec(), id(4).to_vec()]);
}

fn page_keys(message: Message) -> Vec<Vec<u8>> {
    page(message).rows.iter().map(Row::key).collect()
}

#[test]
fn a_long_table_comes_in_pages_of_a_hundred() {
    let mut lab = Lab::new();
    for n in 0..150 {
        lab.commit(&token_made(n, Role::Worker, &format!("node-{n}")));
    }
    let first = page(lab.run("ana", &list(Table::Tokens, None), NOW).0);
    assert_eq!(first.rows.len(), MAX_LIST_ROWS);
    assert_eq!(first.next, Some(id(99).to_vec()));
    let second = page(
        lab.run("ana", &list(Table::Tokens, first.next.as_deref()), NOW)
            .0,
    );
    assert_eq!(second.rows.len(), 50);
    assert_eq!(second.rows[0].key(), id(100).to_vec());
    assert_eq!(second.next, None);
    // A table that fits exactly has no next page.
    for n in 150..200 {
        lab.commit(&token_made(n, Role::Worker, &format!("node-{n}")));
    }
    let second = page(lab.run("ana", &list(Table::Tokens, Some(&id(99))), NOW).0);
    assert_eq!((second.rows.len(), second.next), (MAX_LIST_ROWS, None));
}

#[test]
fn list_shows_nodes_by_id_with_their_last_certificate_s_end() {
    let mut lab = Lab::new();
    for (n, node) in [(1, "node-b"), (2, "node-a"), (3, "node-c")] {
        lab.commit(&token_made(n, Role::Worker, node));
        lab.commit(&joined(n, Role::Worker, node, n * 10, n * 10));
    }
    lab.commit(&Entry::NodeRevoked {
        node: "node-c".into(),
        operator: "ana".into(),
        time: NOW,
    });
    let rows = page(lab.run("ana", &list(Table::Nodes, None), NOW).0).rows;
    let shown: Vec<_> = rows
        .iter()
        .map(|r| match r {
            Row::Node {
                node,
                role,
                incarnation,
                not_after,
                revoked,
            } => (node.as_str(), *role, *incarnation, *not_after, *revoked),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("node-a", Role::Worker, id(1_000_020), NOW + DAY, false),
            ("node-b", Role::Worker, id(1_000_010), NOW + DAY, false),
            ("node-c", Role::Worker, id(1_000_030), NOW + DAY, true),
        ]
    );
    // A cursor need not name a node that exists.
    let after = lab.run("ana", &list(Table::Nodes, Some(b"node-aa")), NOW).0;
    assert_eq!(page_keys(after), [b"node-b".to_vec(), b"node-c".to_vec()]);
}

#[test]
fn list_shows_the_five_intermediates() {
    let mut lab = Lab::new();
    let rows = page(lab.run("ana", &list(Table::Intermediates, None), NOW).0).rows;
    let expected: Vec<Row> = {
        let cas = lab.cas.read().unwrap();
        [
            Ca::Cluster,
            Ca::Internal,
            Ca::Raft,
            Ca::Storage,
            Ca::Credentials,
        ]
        .into_iter()
        .zip([
            &cas.cluster,
            &cas.internal,
            &cas.raft,
            &cas.storage,
            &cas.credentials,
        ])
        .map(|(ca, key)| Row::Intermediate {
            ca,
            fingerprint: Sha256::digest(key.intermediate()).into(),
            not_after: key.not_after() * 1000,
        })
        .collect()
    };
    assert_eq!(rows, expected);
    let after = lab
        .run("ana", &list(Table::Intermediates, Some(&[2])), NOW)
        .0;
    assert_eq!(page_keys(after), [vec![3], vec![4], vec![5]]);
}

#[test]
fn a_cursor_not_shaped_like_the_table_s_keys_is_refused() {
    let mut lab = Lab::new();
    for command in [
        list(Table::Tokens, Some(&[1; 15])),
        list(Table::Nodes, Some(&[0xff, 0xfe])),
        list(Table::Intermediates, Some(&[1, 2])),
    ] {
        assert_eq!(lab.send("ana", &command, NOW).0, answered(Outcome::Refused));
    }
}

fn alert(n: u32) -> Entry {
    Entry::Alert {
        kind: AlertKind::TokenReuse,
        subject: id(n).to_vec(),
        time: NOW + u64::from(n),
    }
}

#[test]
fn alerts_come_oldest_first_after_a_cursor() {
    let mut lab = Lab::new();
    lab.commit(&alert(1));
    let first = lab.registry.last();
    lab.commit(&token_made(1, Role::Worker, "node-1"));
    lab.commit(&alert(2));
    let (message, note) = lab.run("bo", &Command::Alerts { after: None }, NOW);
    assert_eq!(
        note,
        Note::Answered {
            command: 8,
            operator: "bo".into(),
            outcome: Outcome::Done,
        }
    );
    let all = page(message);
    assert_eq!(all.next, None);
    assert_eq!(all.rows.len(), 2);
    assert_eq!(
        all.rows[0],
        Row::Alert {
            entry: first,
            code: AlertKind::TokenReuse.code(),
            subject: id(1).to_vec(),
            time: NOW + 1,
        }
    );
    let after = lab
        .run("bo", &Command::Alerts { after: Some(first) }, NOW)
        .0;
    assert_eq!(page_keys(after), [lab.registry.last().to_vec()]);
    // Polling from the newest answers an empty page until another comes.
    let newest = Some(lab.registry.last());
    assert!(
        page(lab.run("bo", &Command::Alerts { after: newest }, NOW).0)
            .rows
            .is_empty()
    );
    // A hash that names no alert is not found.
    assert_eq!(
        lab.send(
            "bo",
            &Command::Alerts {
                after: Some([0; 32])
            },
            NOW
        )
        .0,
        answered(Outcome::NotFound)
    );
}

#[test]
fn many_alerts_come_in_pages_of_a_hundred() {
    let mut lab = Lab::new();
    for n in 0..120 {
        lab.commit(&alert(n));
    }
    let first = page(lab.run("ana", &Command::Alerts { after: None }, NOW).0);
    assert_eq!(first.rows.len(), MAX_LIST_ROWS);
    let next: [u8; 32] = first.next.clone().unwrap().try_into().unwrap();
    let second = page(
        lab.run("ana", &Command::Alerts { after: Some(next) }, NOW)
            .0,
    );
    assert_eq!((second.rows.len(), second.next), (20, None));
}

fn kids(message: Message) -> Vec<([u8; 16], bool)> {
    page(message)
        .rows
        .iter()
        .map(|r| match r {
            Row::Key { key, spki, active } => {
                assert_eq!(&key[..], &Sha256::digest(spki)[..16]);
                (*key, *active)
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn export_keys_shows_both_keys_active_first() {
    let mut lab = Lab::new();
    let (active, standby) = {
        let a = lab.assertions.lock().unwrap();
        (a.active().kid(), a.standby().unwrap().kid())
    };
    let (message, note) = lab.run("cy", &Command::ExportKeys, NOW);
    assert_eq!(kids(message), [(active, true), (standby, false)]);
    assert_eq!(
        note,
        Note::Answered {
            command: 9,
            operator: "cy".into(),
            outcome: Outcome::Done,
        }
    );
}

#[test]
fn activate_key_swaps_to_the_standby_and_records_it() {
    let mut lab = Lab::new();
    let (first, second) = {
        let a = lab.assertions.lock().unwrap();
        (a.active().kid(), a.standby().unwrap().kid())
    };
    let before = lab.entries();
    // The key already active needs nothing written.
    assert_eq!(
        lab.send("ana", &Command::ActivateKey { key: first }, NOW).0,
        answered(Outcome::Done)
    );
    assert_eq!(lab.entries(), before);
    // A key the config does not hold is refused.
    assert_eq!(
        lab.send("ana", &Command::ActivateKey { key: [9; 16] }, NOW)
            .0,
        answered(Outcome::Refused)
    );
    assert_eq!(lab.entries(), before);
    assert_eq!(
        lab.send("ana", &Command::ActivateKey { key: second }, NOW)
            .0,
        answered(Outcome::Done)
    );
    assert_eq!(lab.registry.state().active_key(), Some(&second));
    let exported = kids(lab.run("ana", &Command::ExportKeys, NOW).0);
    assert_eq!(exported, [(second, true), (first, false)]);
    // And back.
    assert_eq!(
        lab.send("bo", &Command::ActivateKey { key: first }, NOW).0,
        answered(Outcome::Done)
    );
    assert_eq!(lab.registry.state().active_key(), Some(&first));
}

#[test]
fn a_disk_that_fails_leaves_the_active_key_as_it_was() {
    let mut lab = Lab::new();
    let (first, second) = {
        let a = lab.assertions.lock().unwrap();
        (a.active().kid(), a.standby().unwrap().kid())
    };
    lab.disk.fail.set(true);
    let (message, note) = lab.send("ana", &Command::ActivateKey { key: second }, NOW);
    assert_eq!(message, refused(Refusal::Retry(RETRY)));
    assert_eq!(note, Note::Refused(Why::Disk));
    assert_eq!(lab.assertions.lock().unwrap().active().kid(), first);
    assert_eq!(lab.registry.state().active_key(), None);
}

fn break_glass(root: &Root, opens: u64, closes: u64) -> Command {
    Command::BreakGlass {
        authorization: root
            .break_glass(&crate::break_glass::Unsigned {
                issuer: "issuer.lab.example".into(),
                window: crate::break_glass::Window { opens, closes },
            })
            .unwrap(),
    }
}

#[test]
fn break_glass_opens_its_window_once_it_verifies() {
    let mut lab = Lab::new();
    let before = lab.entries();
    let command = break_glass(&lab.root, NOW, NOW + 2 * DAY);
    let (message, note) = lab.send("ana", &command, NOW + DAY);
    assert_eq!(message, answered(Outcome::Done));
    assert_eq!(
        note,
        Note::Answered {
            command: 12,
            operator: "ana".into(),
            outcome: Outcome::Done,
        }
    );
    assert!(lab.entries() > before);
    let state = lab.registry.state();
    assert!(state.break_glass_open(NOW + DAY));
    assert!(!state.break_glass_open(NOW + 2 * DAY));
}

#[test]
fn break_glass_that_has_closed_or_is_not_this_cluster_s_is_refused() {
    let mut lab = Lab::new();
    let before = lab.entries();
    for command in [
        // Closed by the time it arrives.
        break_glass(&lab.root, NOW, NOW + DAY),
        // Signed by another root.
        break_glass(&Root::new(), NOW, NOW + 2 * DAY),
        Command::BreakGlass {
            authorization: b"not an authorization".to_vec(),
        },
    ] {
        let (message, _) = lab.send("ana", &command, NOW + DAY);
        assert_eq!(message, answered(Outcome::Refused));
    }
    assert_eq!(lab.entries(), before);
    assert!(!lab.registry.state().break_glass_open(NOW + DAY));
}

#[test]
fn a_core_token_takes_an_ek_pin_and_no_other_does() {
    let mut lab = Lab::new();
    let pinned = Command::MakeToken {
        role: Role::Core,
        node: "core-3".into(),
        lifetime: None,
        source: None,
        ek: Some([0xe4; 32]),
        address: Some(crate::testutil::machine_address("core-3")),
    };
    let config = made(lab.run("ana", &pinned, NOW).0);
    let token = lab.registry.state().token(config.token_id()).unwrap();
    assert_eq!(token.ek, Some([0xe4; 32]));
    let storage = Command::MakeToken {
        role: Role::Storage,
        node: "store-3".into(),
        lifetime: None,
        source: None,
        ek: Some([0xe4; 32]),
        address: None,
    };
    assert_eq!(lab.send("ana", &storage, NOW).0, answered(Outcome::Refused));
    assert!(
        lab.registry
            .state()
            .tokens_after(None)
            .all(|(_, t)| t.node != "store-3")
    );
}

fn allow(uki: u8, pcr11: u8, name: &str) -> Command {
    Command::AllowImage {
        uki: [uki; 32],
        kernel: None,
        pcr11: [pcr11; 32],
        name: name.into(),
    }
}

#[test]
fn images_are_allowed_once_listed_and_removed() {
    let mut lab = Lab::new();
    assert_eq!(
        lab.send("ana", &allow(1, 11, "ninelives-0.3.0"), NOW).0,
        answered(Outcome::Done)
    );
    // The same again writes nothing; another PCR 11 for it is refused.
    let before = lab.registry.state().clone();
    assert_eq!(
        lab.send("ana", &allow(1, 11, "ninelives-0.3.0"), NOW).0,
        answered(Outcome::Done)
    );
    assert_eq!(*lab.registry.state(), before);
    assert_eq!(
        lab.send("ana", &allow(1, 12, "ninelives-0.3.0"), NOW).0,
        answered(Outcome::Refused)
    );
    // A new name for the same image and PCR 11 is kept.
    lab.send("ana", &allow(1, 11, "ninelives-0.3.0-x86_64"), NOW);
    lab.send("ana", &allow(2, 22, "ninelives-0.3.1"), NOW);
    let rows = page(lab.run("ana", &list(Table::Images, None), NOW).0).rows;
    assert_eq!(
        rows,
        [
            Row::Image {
                uki: [1; 32],
                kernel: None,
                pcr11: [11; 32],
                name: "ninelives-0.3.0-x86_64".into(),
            },
            Row::Image {
                uki: [2; 32],
                kernel: None,
                pcr11: [22; 32],
                name: "ninelives-0.3.1".into(),
            },
        ]
    );
    let after = page(lab.run("ana", &list(Table::Images, Some(&[1; 32])), NOW).0).rows;
    assert_eq!(after.len(), 1);
    // Removed, removed again, and one never allowed.
    let remove = |uki| Command::RemoveImage { uki: [uki; 32] };
    assert_eq!(lab.send("ana", &remove(1), NOW).0, answered(Outcome::Done));
    assert_eq!(lab.send("ana", &remove(1), NOW).0, answered(Outcome::Done));
    assert_eq!(
        lab.send("ana", &remove(9), NOW).0,
        answered(Outcome::NotFound)
    );
    assert!(lab.registry.state().image(&[1; 32]).is_none());
    // A short cursor is not an image's key.
    assert_eq!(
        lab.send("ana", &list(Table::Images, Some(&[1; 31])), NOW).0,
        answered(Outcome::Refused)
    );
}

/// List's env table: the config's values every machine gets, by name, from
/// the name after the cursor; a cursor that is not text is refused.
#[test]
fn list_shows_the_env_every_machine_gets() {
    let mut lab = Lab::new();
    let env = |name: &str, value: &str| Row::Env {
        name: name.into(),
        value: value.into(),
    };
    let rows = page(lab.run("ana", &list(Table::Env, None), NOW).0);
    assert_eq!(
        rows.rows,
        [
            env("FELIX_AUTH_TENANT", "lab"),
            env("NINELIVES_BOOTSTRAP_LISTENER", "off"),
        ]
    );
    assert_eq!(rows.next, None);
    let after = page(
        lab.run("ana", &list(Table::Env, Some(b"FELIX_AUTH_TENANT")), NOW)
            .0,
    );
    assert_eq!(after.rows, [env("NINELIVES_BOOTSTRAP_LISTENER", "off")]);
    // A cursor need not be a name there.
    let after = page(lab.run("ana", &list(Table::Env, Some(b"G")), NOW).0);
    assert_eq!(after.rows, [env("NINELIVES_BOOTSTRAP_LISTENER", "off")]);
    let after = page(lab.run("ana", &list(Table::Env, Some(b"Z")), NOW).0);
    assert!(after.rows.is_empty());
    assert_eq!(
        lab.send("ana", &list(Table::Env, Some(&[0xff])), NOW).0,
        answered(Outcome::Refused)
    );
    // A config without env values lists none.
    lab.env.clear();
    assert!(
        page(lab.run("ana", &list(Table::Env, None), NOW).0)
            .rows
            .is_empty()
    );
}

#[test]
fn at_most_sixty_four_images_are_allowed() {
    let mut lab = Lab::new();
    for n in 0..64u8 {
        assert_eq!(
            lab.send("ana", &allow(n, n, "image"), NOW).0,
            answered(Outcome::Done)
        );
    }
    assert_eq!(
        lab.send("ana", &allow(64, 64, "image"), NOW).0,
        answered(Outcome::Refused)
    );
    lab.send("ana", &Command::RemoveImage { uki: [0; 32] }, NOW);
    assert_eq!(
        lab.send("ana", &allow(64, 64, "image"), NOW).0,
        answered(Outcome::Done)
    );
}

fn log_key() -> (EcdsaKeyPair, [u8; ninelives_join::keys::SPKI_LEN]) {
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
    let spki = crate::provision::spki(
        pkcs8.as_ref(),
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
    )
    .unwrap();
    let key = EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    (key, spki)
}

fn log_page_of(message: Message) -> LogPage {
    match message {
        Message::AdminAnswer(Answer {
            outcome: Outcome::Done,
            config: None,
            page: None,
            log: Some(log),
        }) => log,
        other => panic!("not a log page: {other:?}"),
    }
}

#[test]
fn log_pages_through_the_registry_in_signed_linked_records() {
    let mut lab = Lab::new();
    lab.commit(&alert(1));
    lab.commit(&token_made(1, Role::Worker, "node-1"));
    lab.commit(&alert(2));
    let (key, spki) = log_key();
    let total = crate::log::read(&lab.disk.bytes.borrow())
        .unwrap()
        .entries
        .len() as u64;
    let last = total - 1;

    let first = log_page_of(lab.run_logged(
        "bo",
        &Command::Log {
            after: None,
            max: 2,
        },
        &key,
    ));
    let mut seen: Vec<crate::mirror::Mirrored> = first
        .records
        .iter()
        .map(|r| crate::mirror::verify(r, &spki).unwrap())
        .collect();
    assert_eq!(seen.iter().map(|m| m.index).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(seen[0].previous, crate::log::GENESIS);
    let rest = log_page_of(lab.run_logged(
        "bo",
        &Command::Log {
            after: Some(1),
            max: 100,
        },
        &key,
    ));
    seen.extend(
        rest.records
            .iter()
            .map(|r| crate::mirror::verify(r, &spki).unwrap()),
    );
    assert_eq!(seen.len() as u64, total);
    // Each record names the one before it, across the two pages.
    for pair in seen.windows(2) {
        assert_eq!(pair[1].previous, pair[0].chain);
        assert_eq!(pair[1].index, pair[0].index + 1);
    }
    // The TokenMade record leaves its secret's hash out.
    assert!(seen.iter().any(|m| !m.removed.is_empty()));
    // The head names the last entry, and the reader has seen it.
    for page in [&first, &rest] {
        let head = crate::mirror::Head::verify(&page.head, &spki).unwrap();
        assert_eq!((head.index, head.chain), (last, lab.registry.last()));
        assert_eq!(head.time, NOW);
    }
    assert_eq!(seen.last().unwrap().chain, lab.registry.last());

    // From the last entry: the head alone, which a relay posts every
    // minute. Past it: not found.
    let current = log_page_of(lab.run_logged(
        "bo",
        &Command::Log {
            after: Some(last),
            max: 100,
        },
        &key,
    ));
    assert!(current.records.is_empty());
    assert!(matches!(
        lab.run_logged(
            "bo",
            &Command::Log {
                after: Some(last + 1),
                max: 100,
            },
            &key,
        ),
        Message::AdminAnswer(Answer {
            outcome: Outcome::NotFound,
            ..
        })
    ));
}

#[test]
fn an_issuer_with_no_log_key_refuses_log() {
    let mut lab = Lab::new();
    assert_eq!(
        lab.send(
            "bo",
            &Command::Log {
                after: None,
                max: 1
            },
            NOW
        )
        .0,
        answered(Outcome::Refused)
    );
}

#[test]
fn log_is_a_read_and_writes_nothing() {
    let mut lab = Lab::new();
    let (key, _) = log_key();
    let before = lab.entries();
    let _ = lab.run_logged(
        "bo",
        &Command::Log {
            after: None,
            max: 100,
        },
        &key,
    );
    assert_eq!(lab.entries(), before);
}

#[test]
fn an_image_s_kernel_is_part_of_it_and_matches_only_the_whole_list() {
    let mut lab = Lab::new();
    let with_kernel = |kernel: u8| Command::AllowImage {
        uki: [1; 32],
        kernel: Some([kernel; 32]),
        pcr11: [11; 32],
        name: "ninelives-0.3.0".into(),
    };
    assert_eq!(
        lab.send("ana", &with_kernel(5), NOW).0,
        answered(Outcome::Done)
    );
    // Another kernel, or none, for the same UKI is another image: refused.
    assert_eq!(
        lab.send("ana", &with_kernel(6), NOW).0,
        answered(Outcome::Refused)
    );
    assert_eq!(
        lab.send("ana", &allow(1, 11, "ninelives-0.3.0"), NOW).0,
        answered(Outcome::Refused)
    );
    lab.send("ana", &allow(2, 22, "ninelives-0.3.1"), NOW);
    let rows = page(lab.run("ana", &list(Table::Images, None), NOW).0).rows;
    assert!(matches!(rows.first(), Some(Row::Image { kernel: Some(k), .. }) if *k == [5; 32]));

    let state = lab.registry.state();
    let started = |apps: &[[u8; 32]]| state.image_started(apps).map(|(uki, _)| *uki);
    assert_eq!(started(&[[1; 32], [5; 32]]), Some([1; 32]));
    assert_eq!(started(&[[2; 32]]), Some([2; 32]));
    // The UKI without its kernel, the wrong kernel, a loader first, or the
    // UKI anywhere but first, matches nothing.
    assert_eq!(started(&[[1; 32]]), None);
    assert_eq!(started(&[[1; 32], [6; 32]]), None);
    assert_eq!(started(&[[9; 32], [2; 32]]), None);
    assert_eq!(started(&[[2; 32], [5; 32]]), None);
    assert_eq!(started(&[]), None);
    assert_eq!(started(&[[1; 32], [5; 32], [5; 32]]), None);
}

fn core_token(node: &str, address: Option<IpAddr>) -> Command {
    Command::MakeToken {
        role: Role::Core,
        node: node.into(),
        lifetime: None,
        source: None,
        ek: None,
        address,
    }
}

#[test]
fn a_core_or_storage_token_needs_a_usable_address_and_a_worker_s_takes_none() {
    let mut lab = Lab::new();
    let address = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 11));
    let config = made(lab.run("ana", &core_token("core-1", Some(address)), NOW).0);
    let token = lab.registry.state().token(config.token_id()).unwrap();
    assert_eq!(token.address, Some(address));
    let v6 = IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
    made(lab.run("ana", &core_token("core-2", Some(v6)), NOW).0);
    // Loopback, for a one-machine cluster under test.
    let lo = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    made(lab.run("ana", &core_token("core-3", Some(lo)), NOW).0);
    let before = lab.entries();
    for bad in [
        None,
        Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        Some(IpAddr::V4(std::net::Ipv4Addr::BROADCAST)),
        Some(IpAddr::V4(std::net::Ipv4Addr::new(224, 0, 0, 1))),
        Some(IpAddr::V6(std::net::Ipv6Addr::new(
            0xff02, 0, 0, 0, 0, 0, 0, 1,
        ))),
        Some(IpAddr::V6(std::net::Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1,
        ))),
        Some(IpAddr::V6(
            std::net::Ipv4Addr::new(10, 0, 0, 11).to_ipv6_mapped(),
        )),
    ] {
        assert_eq!(
            lab.send("ana", &core_token("core-4", bad), NOW).0,
            answered(Outcome::Refused),
            "{bad:?}"
        );
    }
    let token = |role, address| Command::MakeToken {
        role,
        node: "node-5".into(),
        lifetime: None,
        source: None,
        ek: None,
        address,
    };
    // A storage token needs one as a core token does (formation.md, "A
    // broker's own address"); a worker's takes none.
    for bad in [
        token(Role::Storage, None),
        token(
            Role::Storage,
            Some(IpAddr::V4(std::net::Ipv4Addr::BROADCAST)),
        ),
        token(Role::Worker, Some(address)),
    ] {
        assert_eq!(lab.send("ana", &bad, NOW).0, answered(Outcome::Refused));
    }
    assert_eq!(lab.entries(), before);
    let storage = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 21));
    let config = made(lab.run("ana", &token(Role::Storage, Some(storage)), NOW).0);
    let t = lab.registry.state().token(config.token_id()).unwrap();
    assert_eq!((t.role, t.address), (Role::Storage, Some(storage)));
}

#[test]
fn a_token_can_t_give_another_machine_s_address() {
    let mut lab = Lab::new();
    let at = |last| Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last)));
    let storage = |node: &str, address| Command::MakeToken {
        role: Role::Storage,
        node: node.into(),
        lifetime: None,
        source: None,
        ek: None,
        address,
    };
    let refused = answered(Outcome::Refused);
    let done = answered(Outcome::Done);

    // An open token's, of either role, until it is revoked or runs out. The
    // same node may have a second token.
    let first = made(lab.run("ana", &storage("store-1", at(21)), NOW).0);
    assert_eq!(lab.send("ana", &storage("store-2", at(21)), NOW).0, refused);
    assert_eq!(
        lab.send("ana", &core_token("core-1", at(21)), NOW).0,
        refused
    );
    let second = made(lab.run("ana", &storage("store-1", at(21)), NOW).0);
    for token in [first, second] {
        let token = *token.token_id();
        let revoke = Command::RevokeToken { token };
        assert_eq!(lab.send("ana", &revoke, NOW).0, done);
    }
    made(lab.run("ana", &storage("store-2", at(21)), NOW).0);
    made(lab.run("ana", &storage("store-3", at(21)), NOW + DAY).0);

    // A joined node's, for as long as it is not revoked, whether or not its
    // certificates have run out.
    lab.commit(&token_made(1, Role::Storage, "store-4"));
    lab.commit(&joined(1, Role::Storage, "store-4", 100, 100));
    let its = Some(crate::testutil::machine_address("store-4"));
    let later = NOW + 3 * DAY;
    assert_eq!(lab.send("ana", &storage("store-5", its), later).0, refused);
    let revoke = Command::RevokeNode {
        node: "store-4".into(),
    };
    assert_eq!(lab.send("ana", &revoke, later).0, done);
    made(lab.run("ana", &storage("store-5", its), later).0);

    // A founder's, though its token ran out before it joined.
    made(lab.run("ana", &core_token("core-1", at(11)), NOW).0);
    assert_eq!(lab.send("ana", &form(&["core-1"]), NOW).0, done);
    assert_eq!(
        lab.send("ana", &core_token("core-2", at(11)), NOW + DAY).0,
        refused
    );
    made(lab.run("ana", &core_token("core-1", at(11)), NOW + DAY).0);

    // Loopback is anyone's, for a one-machine cluster under test.
    let lo = Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    made(lab.run("ana", &storage("store-6", lo), NOW).0);
    made(lab.run("ana", &storage("store-7", lo), NOW).0);
}

fn form(nodes: &[&str]) -> Command {
    Command::Form {
        nodes: nodes.iter().map(|n| (*n).to_owned()).collect(),
    }
}

#[test]
fn form_writes_the_founding_set_once() {
    let mut lab = Lab::new();
    for node in ["core-1", "core-2", "core-3"] {
        made(
            lab.run(
                "ana",
                &core_token(node, Some(crate::testutil::machine_address(node))),
                NOW,
            )
            .0,
        );
    }
    let (message, note) = lab.send("bo", &form(&["core-3", "core-1", "core-2"]), NOW + 1);
    assert_eq!(message, answered(Outcome::Done));
    assert_eq!(
        note,
        Note::Answered {
            command: 18,
            operator: "bo".into(),
            outcome: Outcome::Done,
        }
    );
    let state = lab.registry.state();
    let formed: Vec<(&str, u64, IpAddr)> = state
        .formed()
        .unwrap()
        .iter()
        .map(|f| (f.node.as_str(), f.member, f.address))
        .collect();
    assert_eq!(
        formed,
        [
            ("core-3", 1, crate::testutil::machine_address("core-3")),
            ("core-1", 2, crate::testutil::machine_address("core-1")),
            ("core-2", 3, crate::testutil::machine_address("core-2")),
        ]
    );
    let entries = lab.registry.entries().unwrap();
    let Entry::Formed { operator, time, .. } = &entries.last().unwrap().0 else {
        panic!("not a Formed")
    };
    assert_eq!((operator.as_str(), *time), ("bo", NOW + 1));
    // A second Form is refused and writes nothing.
    let before = lab.entries();
    assert_eq!(
        lab.send("ana", &form(&["core-1"]), NOW).0,
        answered(Outcome::Refused)
    );
    assert_eq!(lab.entries(), before);
}

#[test]
fn form_names_only_unjoined_core_nodes_with_open_tokens() {
    let mut lab = Lab::new();
    for node in ["core-1", "core-2", "core-3"] {
        made(
            lab.run(
                "ana",
                &core_token(node, Some(crate::testutil::machine_address(node))),
                NOW,
            )
            .0,
        );
    }
    made(
        lab.run("ana", &make(Role::Storage, "store-1", None, None), NOW)
            .0,
    );
    let revoked = made(
        lab.run(
            "ana",
            &core_token("core-4", Some(crate::testutil::machine_address("core-4"))),
            NOW,
        )
        .0,
    );
    assert_eq!(
        lab.send(
            "ana",
            &Command::RevokeToken {
                token: *revoked.token_id()
            },
            NOW
        )
        .0,
        answered(Outcome::Done)
    );
    // At core-1's address, as Make token allowed once, and with a storage
    // token open beside its own.
    let mut shared = token_made(6, Role::Core, "core-6");
    if let Entry::TokenMade(t) = &mut shared {
        t.address = Some(crate::testutil::machine_address("core-1"));
    }
    lab.commit(&shared);
    made(
        lab.run("ana", &make(Role::Storage, "core-7", None, None), NOW)
            .0,
    );
    let own = Some(crate::testutil::machine_address("core-7"));
    made(lab.run("ana", &core_token("core-7", own), NOW).0);
    let before = lab.entries();
    for nodes in [
        &["core-1", "core-2", "core-6"][..],
        &["core-7"],
        &["core-9"],
        &["store-1"],
        &["core-1", "core-2", "store-1"],
        &["core-4"],
        &["core-1", "core-2", "core-4"],
    ] {
        assert_eq!(
            lab.send("ana", &form(nodes), NOW).0,
            answered(Outcome::Refused),
            "{nodes:?}"
        );
    }
    assert_eq!(lab.entries(), before);
    assert!(lab.registry.state().formed().is_none());
    // Once a core node has joined, nothing can be formed.
    lab.commit(&token_made(1, Role::Core, "core-5"));
    lab.commit(&joined(1, Role::Core, "core-5", 100, 100));
    assert_eq!(
        lab.send("ana", &form(&["core-1"]), NOW).0,
        answered(Outcome::Refused)
    );
    assert!(lab.registry.state().formed().is_none());
}

#[test]
fn a_founder_s_new_token_keeps_its_address() {
    let mut lab = Lab::new();
    let address = crate::testutil::machine_address("core-1");
    made(lab.run("ana", &core_token("core-1", Some(address)), NOW).0);
    assert_eq!(
        lab.send("ana", &form(&["core-1"]), NOW).0,
        answered(Outcome::Done)
    );
    let elsewhere = IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 9, 9));
    assert_eq!(
        lab.send("ana", &core_token("core-1", Some(elsewhere)), NOW)
            .0,
        answered(Outcome::Refused)
    );
    made(lab.run("ana", &core_token("core-1", Some(address)), NOW).0);
}
