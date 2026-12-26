#![allow(clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::rc::Rc;

use ninelives_join::state::Role;

use super::*;
use crate::testutil::{self, NOW};

/// A disk in memory that can fail a chosen append, write only part of it,
/// or fail the cut that follows.
#[derive(Clone, Default)]
struct MemDisk {
    inner: Rc<RefCell<Mem>>,
}

#[derive(Default)]
struct Mem {
    bytes: Vec<u8>,
    kept: Vec<Vec<u8>>,
    appends: usize,
    /// Fail the append with this number (from 1), after writing this many
    /// of its bytes.
    fail_append: Option<(usize, usize)>,
    fail_truncate: bool,
}

impl MemDisk {
    fn bytes(&self) -> Vec<u8> {
        self.inner.borrow().bytes.clone()
    }
}

impl Disk for MemDisk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.bytes())
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        let mut m = self.inner.borrow_mut();
        if m.fail_truncate {
            return Err(io::Error::other("truncate"));
        }
        m.bytes.truncate(len as usize);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut m = self.inner.borrow_mut();
        m.appends += 1;
        if let Some((n, written)) = m.fail_append
            && n == m.appends
        {
            m.bytes
                .extend_from_slice(&bytes[..written.min(bytes.len())]);
            return Err(io::Error::other("append"));
        }
        m.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn keep(&mut self, tail: &[u8]) -> io::Result<()> {
        self.inner.borrow_mut().kept.push(tail.to_vec());
        Ok(())
    }
}

fn start() -> crate::entry::Start {
    let Entry::Start(s) = testutil::start() else {
        panic!()
    };
    *s
}

fn created() -> (Registry<MemDisk>, MemDisk) {
    let disk = MemDisk::default();
    let r = Registry::create(disk.clone(), start()).unwrap();
    (r, disk)
}

fn token(n: u32) -> Entry {
    testutil::token_made(n, Role::Worker, &format!("w{n}"))
}

#[test]
fn a_registry_reopens_to_the_same_state() {
    let (mut r, disk) = created();
    r.commit(&token(1)).unwrap();
    r.commit(&testutil::joined(1, Role::Worker, "w1", 100, 100))
        .unwrap();
    let (again, opened) = Registry::open(disk.clone(), NOW).unwrap();
    assert_eq!(
        opened,
        Opened {
            entries: 3,
            torn: false
        }
    );
    assert_eq!(again.state(), r.state());
    assert_eq!(again.last(), r.last());
}

#[test]
fn create_needs_an_empty_file_and_open_needs_a_start() {
    let (_, disk) = created();
    assert!(matches!(
        Registry::create(disk, start()),
        Err(CommitError::Refused(Refusal::Start))
    ));
    assert!(matches!(
        Registry::open(MemDisk::default(), NOW),
        Err(OpenError::Empty)
    ));
}

#[test]
fn a_refused_entry_writes_nothing() {
    let (mut r, disk) = created();
    let before = disk.bytes();
    assert!(matches!(
        r.commit(&testutil::joined(1, Role::Worker, "w1", 1, 1)),
        Err(CommitError::Refused(Refusal::NoToken))
    ));
    assert_eq!(disk.bytes(), before);
}

#[test]
fn a_failed_append_is_cut_back_and_not_applied() {
    for written in [0, 1, 4, 40] {
        let (mut r, disk) = created();
        let before = disk.bytes();
        let state = r.state().clone();
        disk.inner.borrow_mut().fail_append = Some((2, written));
        assert!(matches!(r.commit(&token(1)), Err(CommitError::Io(_))));
        assert_eq!(disk.bytes(), before, "{written}");
        assert_eq!(*r.state(), state);
        // The next commit works and chains from the last whole entry.
        r.commit(&token(1)).unwrap();
        let (again, _) = Registry::open(disk, NOW).unwrap();
        assert_eq!(again.state(), r.state());
    }
}

#[test]
fn a_failed_append_that_cannot_be_cut_back_poisons_the_registry() {
    let (mut r, disk) = created();
    {
        let mut m = disk.inner.borrow_mut();
        m.fail_append = Some((2, 10));
        m.fail_truncate = true;
    }
    assert!(matches!(r.commit(&token(1)), Err(CommitError::Poisoned)));
    disk.inner.borrow_mut().fail_truncate = false;
    assert!(matches!(r.commit(&token(2)), Err(CommitError::Poisoned)));
}

fn alert(n: u8) -> Entry {
    Entry::Alert {
        kind: AlertKind::WrongSecret,
        subject: vec![n; 16],
        time: NOW + u64::from(n),
    }
}

#[test]
fn alerts_are_kept_with_their_hashes_and_reopen_the_same() {
    let (mut r, disk) = created();
    assert_eq!(r.alerts_after(None), Some(&[][..]));
    r.commit(&alert(1)).unwrap();
    let first = r.last();
    r.commit(&token(1)).unwrap();
    r.commit(&alert(2)).unwrap();
    let second = r.last();
    let all = r.alerts_after(None).unwrap().to_vec();
    assert_eq!(
        all.iter()
            .map(|a| (a.entry, a.subject[0]))
            .collect::<Vec<_>>(),
        [(first, 1), (second, 2)]
    );
    assert_eq!(r.alerts_after(Some(&first)).unwrap(), &all[1..]);
    assert_eq!(r.alerts_after(Some(&second)).unwrap(), &[][..]);
    // A hash that is not an alert's, even another entry's, names none.
    assert_eq!(r.alerts_after(Some(&[0; 32])), None);
    let (again, _) = Registry::open(disk, NOW).unwrap();
    assert_eq!(again.alerts_after(None).unwrap(), all.as_slice());
}

#[test]
fn a_torn_tail_is_kept_cut_and_alerted() {
    // A power cut at every byte of the last write.
    let (mut r, disk) = created();
    r.commit(&token(1)).unwrap();
    let whole = disk.bytes();
    let state = r.state().clone();
    let last = r.last();
    r.commit(&token(2)).unwrap();
    let full = disk.bytes();
    for cut in whole.len() + 1..full.len() {
        let torn = MemDisk::default();
        torn.inner.borrow_mut().bytes = full[..cut].to_vec();
        let (again, opened) = Registry::open(torn.clone(), NOW + 1).unwrap();
        assert_eq!(
            opened,
            Opened {
                entries: 2,
                torn: true
            },
            "{cut}"
        );
        assert_eq!(*again.state(), state);
        let raised = again.alerts_after(None).unwrap();
        assert_eq!(raised.len(), 1);
        assert_eq!(raised[0].kind, AlertKind::RegistryTorn);
        assert_eq!(raised[0].entry, again.last());
        assert_eq!(
            torn.inner.borrow().kept,
            vec![full[whole.len()..cut].to_vec()]
        );
        // The cut file is the whole entries, then the alert.
        let log = log::read(&torn.bytes()).unwrap();
        assert!(!log.torn);
        assert_eq!(log.entries.len(), 3);
        assert_eq!(
            log.entries[2].0,
            Entry::Alert {
                kind: AlertKind::RegistryTorn,
                subject: last.to_vec(),
                time: NOW + 1,
            }
        );
    }
}

#[test]
fn a_corrupt_registry_does_not_open() {
    let (mut r, disk) = created();
    r.commit(&token(1)).unwrap();
    r.commit(&token(2)).unwrap();
    let mut bad = disk.bytes();
    bad[20] ^= 1;
    let corrupt = MemDisk::default();
    corrupt.inner.borrow_mut().bytes = bad.clone();
    assert!(matches!(
        Registry::open(corrupt.clone(), NOW),
        Err(OpenError::Corrupt(_))
    ));
    // Nothing was cut or kept.
    assert_eq!(corrupt.bytes(), bad);
    assert!(corrupt.inner.borrow().kept.is_empty());
}

#[test]
fn a_log_that_chains_but_does_not_fold_does_not_open() {
    // Two Start entries, each well formed and chained.
    let (first, h) = log::bytes(&log::GENESIS, &testutil::start()).unwrap();
    let (second, _) = log::bytes(&h, &testutil::start()).unwrap();
    let disk = MemDisk::default();
    disk.inner.borrow_mut().bytes = [first, second].concat();
    assert!(matches!(
        Registry::open(disk, NOW),
        Err(OpenError::Refused(1, Refusal::Start))
    ));
}

#[test]
fn the_file_disk_round_trips_and_keeps_torn_tails() {
    let dir = std::env::temp_dir().join(format!("nl-issuer-registry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("registry");
    let mut r = Registry::create(FileDisk::create(&path).unwrap(), start()).unwrap();
    assert!(FileDisk::create(&path).is_err());
    r.commit(&token(1)).unwrap();
    let whole = std::fs::read(&path).unwrap();
    r.commit(&token(2)).unwrap();
    let state = r.state().clone();
    drop(r);

    let (again, opened) = Registry::open(FileDisk::open(&path).unwrap(), NOW).unwrap();
    assert!(!opened.torn);
    assert_eq!(*again.state(), state);
    drop(again);

    // Tear the last entry, twice at the same place (a power cut between
    // keeping the tail and cutting it).
    let full = std::fs::read(&path).unwrap();
    let cut = whole.len() + 7;
    for _ in 0..2 {
        std::fs::write(&path, &full[..cut]).unwrap();
        let (_, opened) = Registry::open(FileDisk::open(&path).unwrap(), NOW).unwrap();
        assert!(opened.torn);
    }
    let kept = dir.join(format!("registry.torn-{}", whole.len()));
    assert_eq!(std::fs::read(kept).unwrap(), full[whole.len()..cut]);
    assert!(log::read(&std::fs::read(&path).unwrap()).is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}
