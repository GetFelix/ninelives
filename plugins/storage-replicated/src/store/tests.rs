#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::os::unix::net::UnixStream;
use std::thread;

use super::*;
use crate::frame::{Frame, REGION};
use crate::keeper;
use crate::peer::{PeerError, PeerSession};

fn holder_at(epoch: u64) -> Authorize {
    Box::new(move |volume, ticket, caller| {
        volume == "v1" && ticket.epoch == epoch && caller.is("holder")
    })
}

#[test]
fn copies_are_made_found_again_and_deleted() {
    let root = crate::copy::tests::dir("store");
    let lengths = BTreeMap::from([("v1".to_owned(), 2 * REGION)]);
    let store = Store::open(&root, &lengths, holder_at(1)).unwrap();
    let id = store.make("v1", 2 * REGION).unwrap();
    assert_eq!(id.len(), 32);
    assert!(store.make("v1", 2 * REGION).is_err());
    assert!(store.make("../x", 1).is_err());
    assert_eq!(store.copy_id("v1").unwrap(), Some(id.clone()));
    let first = store.process();
    drop(store);

    // A restart finds the copy and its id, with a new process.
    let store = Store::open(&root, &lengths, holder_at(1)).unwrap();
    assert_eq!(store.volumes(), vec!["v1".to_owned()]);
    assert_eq!(store.copy_id("v1").unwrap(), Some(id));
    assert_ne!(store.process(), first);

    store.delete("v1").unwrap();
    assert!(store.volumes().is_empty());
    assert_eq!(std::fs::read_dir(root.join("volumes")).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(root.join("state")).unwrap().count(), 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn only_the_records_holder_gets_a_session_and_its_epoch_is_kept() {
    let root = crate::copy::tests::dir("store-keeper");
    let lengths = BTreeMap::from([("v1".to_owned(), 2 * REGION)]);
    let store = Arc::new(Store::open(&root, &lengths, holder_at(3)).unwrap());
    let id = store.make("v1", 2 * REGION).unwrap();
    let session = |epoch, copy: &str| {
        let copy = copy.to_owned();
        let (holder, mut keeper_end) = UnixStream::pair().unwrap();
        let store = store.clone();
        let served =
            thread::spawn(move || keeper::serve(&mut keeper_end, &keeper::tests::Anyone, &*store));
        (
            PeerSession::open(holder, "v1", &copy, Ticket { epoch, session: 1 }),
            served,
        )
    };
    // Not the holder: no answer, the connection just ends.
    let (refused, served) = session(2, &id);
    assert!(matches!(refused, Err(PeerError::Io(_))));
    served.join().unwrap();
    // The holder, but for a copy this machine doesn't keep (its file was
    // made again under a new id): no answer either.
    let (refused, served) = session(3, "0123");
    assert!(matches!(refused, Err(PeerError::Io(_))));
    served.join().unwrap();
    let (mut ok, served) = session(3, &id);
    let peer = ok.as_mut().unwrap();
    assert_eq!(peer.process(), store.process());
    peer.send(&Frame::Write {
        offset: 0,
        data: vec![1],
    })
    .unwrap();
    drop(ok);
    served.join().unwrap();
    // The epoch is durable, so a restart's gate starts there.
    assert_eq!(store.states.read("v1").unwrap().unwrap().epoch, 3);
    drop(store);
    let again = Store::open(&root, &lengths, holder_at(3)).unwrap();
    let ticket = Ticket {
        epoch: 3,
        session: 1,
    };
    // Another storage peer's certificate is not the record's holder.
    let other = keeper::tests::Named("other");
    assert!(again.accept("v1", &id, ticket, &other).is_none());
    let holder = keeper::tests::Named("holder");
    let (gate, _) = again.accept("v1", &id, ticket, &holder).unwrap();
    assert_eq!(gate.ticket().epoch, 3);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_store_it_cannot_read_does_not_open() {
    let root = crate::copy::tests::dir("store-bad");
    let lengths = BTreeMap::from([("v1".to_owned(), REGION)]);
    std::fs::create_dir_all(root.join("volumes")).unwrap();
    std::fs::write(root.join("volumes/v1.raw"), vec![0; 10]).unwrap();
    // No state file.
    assert!(Store::open(&root, &lengths, holder_at(1)).is_err());
    // A state file, but the wrong length.
    std::fs::create_dir_all(root.join("state")).unwrap();
    States::new(&root.join("state"))
        .write(
            "v1",
            &State {
                copy: "ab".into(),
                epoch: 1,
                failed: false,
            },
        )
        .unwrap();
    assert!(Store::open(&root, &lengths, holder_at(1)).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_copy_that_failed_stays_refused_after_a_restart() {
    let root = crate::copy::tests::dir("store-failed");
    let lengths = BTreeMap::from([("v1".to_owned(), 2 * REGION)]);
    let store = Store::open(&root, &lengths, holder_at(1)).unwrap();
    let id = store.make("v1", 2 * REGION).unwrap();
    assert!(!store.has_failed("v1"));
    store.failed("v1").unwrap();
    assert!(store.has_failed("v1"));
    drop(store);

    let store = Store::open(&root, &lengths, holder_at(1)).unwrap();
    assert!(store.has_failed("v1"));
    let (holder, mut keeper_end) = UnixStream::pair().unwrap();
    let ticket = Ticket {
        epoch: 1,
        session: 1,
    };
    thread::scope(|s| {
        s.spawn(|| keeper::serve(&mut keeper_end, &keeper::tests::Anyone, &store));
        let refused = PeerSession::open(holder, "v1", &id, ticket);
        assert!(matches!(refused, Err(PeerError::Failed)));
    });
    // Made again it is another copy, and a good one.
    store.delete("v1").unwrap();
    assert_ne!(store.make("v1", 2 * REGION).unwrap(), id);
    assert!(!store.has_failed("v1"));
    std::fs::remove_dir_all(root).unwrap();
}

/// Opened with no lengths, a store keeps nothing it finds; each copy is
/// adopted once its record says how long it is, and only at that length.
#[test]
fn a_copy_found_at_start_is_adopted_at_its_records_length() {
    let root = crate::copy::tests::dir("adopt");
    let store = Store::open(&root, &BTreeMap::new(), holder_at(1)).unwrap();
    let id = store.make("v1", 2 * REGION).unwrap();
    store.make("v2", REGION).unwrap();
    drop(store);
    let store = Store::open(&root, &BTreeMap::new(), holder_at(1)).unwrap();
    assert!(store.volumes().is_empty());
    assert_eq!(store.on_disk().unwrap(), ["v1", "v2"]);
    // Counted before any is kept.
    assert_eq!(store.promised().unwrap(), 3 * REGION);
    assert_eq!(store.copy_id("v1").unwrap(), Some(id));
    assert!(store.adopt("v1", REGION).is_err());
    store.adopt("v1", 2 * REGION).unwrap();
    store.adopt("v1", 2 * REGION).unwrap();
    assert_eq!(store.volumes(), ["v1"]);
    assert!(store.adopt("v3", REGION).is_err());
    assert!(store.adopt("../v1", REGION).is_err());
    store.delete("v2").unwrap();
    assert_eq!(store.on_disk().unwrap(), ["v1"]);
    assert_eq!(store.promised().unwrap(), 2 * REGION);
}

/// The holder's own copy is taken at the record's epoch, kept across a
/// restart, and no older holder's ticket gets in after it.
#[test]
fn the_holder_takes_its_own_copy_at_the_records_epoch() {
    let root = crate::copy::tests::dir("store-hold");
    let lengths = BTreeMap::from([("v1".to_owned(), 2 * REGION)]);
    let store = Store::open(&root, &lengths, holder_at(1)).unwrap();
    assert!(store.hold("v1", 4).is_err());
    store.make("v1", 2 * REGION).unwrap();
    let (gate, copy, ticket) = store.hold("v1", 4).unwrap();
    assert_eq!(
        ticket,
        Ticket {
            epoch: 4,
            session: 1
        }
    );
    assert_eq!(copy.length(), 2 * REGION);
    assert!(gate.enter(ticket).is_ok());
    assert!(
        gate.enter(Ticket {
            epoch: 3,
            session: 9
        })
        .is_err()
    );
    // The same epoch again is the same holder; a lower one is fenced.
    assert!(store.hold("v1", 4).is_ok());
    assert!(store.hold("v1", 2).is_err());
    drop(store);
    let store = Store::open(&root, &lengths, holder_at(1)).unwrap();
    assert!(store.hold("v1", 3).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

/// A crash inside `make` leaves the state and no file. Its id is no copy's,
/// so the service makes the copy again under a new one, never offering the
/// record an id with nothing behind it.
#[test]
fn a_state_without_its_file_is_no_copy() {
    let root = crate::copy::tests::dir("half-made");
    let store = Store::open(&root, &BTreeMap::new(), holder_at(1)).unwrap();
    let first = store.make("v1", REGION).unwrap();
    drop(store);
    std::fs::remove_file(root.join("volumes/v1.raw")).unwrap();
    let store = Store::open(&root, &BTreeMap::new(), holder_at(1)).unwrap();
    assert_eq!(store.copy_id("v1").unwrap(), None);
    let second = store.make("v1", REGION).unwrap();
    assert_ne!(first, second);
    assert_eq!(store.copy_id("v1").unwrap(), Some(second));
}
