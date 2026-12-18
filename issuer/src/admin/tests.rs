//! Admin over the operator list: who may send it, and what the list and
//! removal commands do to the registry.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;

use ninelives_join::state::Role;

use super::*;
use crate::cert::tests::TestCa;
use crate::operators::tests::Root;
use crate::testutil::{DAY, NOW};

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

struct Lab {
    root: Root,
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
        let mut lab = Self {
            root,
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
        let cert = [&self.ana, &self.bo, &self.cy]
            .into_iter()
            .find(|o| o.name == from)
            .unwrap()
            .cert
            .clone();
        let (message, note) = admin(&mut self.registry, &cert, command, now).unwrap();
        (message.encode().unwrap().to_vec(), note)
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
    let (message, note) = admin(
        &mut lab.registry,
        &stranger.cert,
        &Command::Operators { list },
        NOW,
    )
    .unwrap();
    let message = message.encode().unwrap().to_vec();
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(note, Note::Refused(Why::Operator));
    // A certificate that does not read is no operator either.
    let (message, _) = admin(&mut lab.registry, b"junk", &remove("bo"), NOW).unwrap();
    let message = message.encode().unwrap().to_vec();
    assert_eq!(message, refused(Refusal::TokenRefused));
    assert_eq!(lab.sequence(), 1);
}

#[test]
fn no_list_means_no_operators() {
    let root = Root::new();
    let mut registry = Registry::create(Disk::default(), root.start()).unwrap();
    let ana = Operator::new("ana");
    let (message, note) = admin(&mut registry, &ana.cert, &remove("bo"), NOW).unwrap();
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
fn the_other_commands_are_not_served_yet() {
    let mut lab = Lab::new();
    let command = Command::MakeToken {
        role: Role::Worker,
        node: "node-1".into(),
        lifetime: None,
        source: None,
    };
    let (message, note) = lab.send("ana", &command, NOW);
    assert_eq!(message, refused(Refusal::BadRequest));
    assert_eq!(note, Note::Refused(Why::NotServed));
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
        admin(&mut lab.registry, &lab.ana.cert, &remove("bo"), NOW),
        Err(Stop::Registry)
    ));
}
