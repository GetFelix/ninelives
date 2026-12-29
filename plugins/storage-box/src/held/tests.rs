#![allow(clippy::arithmetic_side_effects)]

use std::sync::{Arc, Mutex};

use nl_storage_replicated::nbd::{self, Disk as _};

use super::{Connect, Duration, Held, MOST_KEPT};
use crate::{Fail, Remote};

const LENGTH: usize = 1 << 20;

/// A box: what is on its disk, and what it holds in memory only.
#[derive(Default)]
struct Box_ {
    disk: Vec<u8>,
    memory: Vec<u8>,
    dice: u64,
    /// How often in 100 calls something goes wrong.
    trouble: u64,
    lost: u32,
    full: bool,
    refuses: bool,
}

impl Box_ {
    fn next(&mut self, below: u64) -> u64 {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 7;
        self.dice ^= self.dice << 17;
        self.dice % below
    }

    /// It restarts: what was only in memory is lost.
    fn restart(&mut self) {
        self.memory = self.disk.clone();
        self.lost += 1;
    }

    /// Something may go wrong before a call, or after it was done.
    fn trouble(&mut self) -> Result<(), Fail> {
        if self.next(100) >= self.trouble {
            return Ok(());
        }
        match self.next(4) {
            0 => {
                self.restart();
                Err(Fail::Forgot)
            }
            1 => {
                self.restart();
                Err(Fail::Away("restarted".to_owned()))
            }
            _ => Err(Fail::Away("the network".to_owned())),
        }
    }
}

#[derive(Clone)]
struct To(Arc<Mutex<Box_>>);

struct Session(To);

impl Connect for To {
    type Remote = Session;
    fn connect(&mut self) -> Result<Session, Fail> {
        self.0.lock().unwrap().trouble()?;
        Ok(Session(self.clone()))
    }
}

impl Remote for Session {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
        let mut b = self.0.0.lock().unwrap();
        b.trouble()?;
        let at = usize::try_from(offset).unwrap();
        data.copy_from_slice(&b.memory[at..at + data.len()]);
        Ok(())
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
        let mut b = self.0.0.lock().unwrap();
        if b.full {
            return Err(Fail::Full);
        }
        if b.refuses {
            return Err(Fail::Refused("read-only".to_owned()));
        }
        b.trouble()?;
        let at = usize::try_from(offset).unwrap();
        // Torn: a part of it may be there when something goes wrong.
        let half = data.len() / 2;
        b.memory[at..at + half].copy_from_slice(&data[..half]);
        b.trouble()?;
        b.memory[at..at + data.len()].copy_from_slice(data);
        b.trouble()
    }

    fn flush(&mut self) -> Result<(), Fail> {
        let mut b = self.0.0.lock().unwrap();
        b.trouble()?;
        b.disk = b.memory.clone();
        b.trouble()
    }
}

fn a_box(dice: u64, trouble: u64) -> To {
    To(Arc::new(Mutex::new(Box_ {
        disk: vec![0; LENGTH],
        memory: vec![0; LENGTH],
        dice,
        trouble: 0,
        ..Box_::default()
    })))
    .with(trouble)
}

impl To {
    fn with(self, trouble: u64) -> Self {
        self.0.lock().unwrap().trouble = trouble;
        self
    }
}

/// Every read has what was written last, and after a flush the box's disk has
/// it too, though the box restarts under every kind of call and forgets what
/// it hadn't flushed.
#[test]
fn nothing_answered_is_lost() {
    let mut lost = 0;
    for seed in 1..=12u64 {
        let to = a_box(seed * 7919, 0);
        let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
        disk.again = (Duration::ZERO, Duration::ZERO);
        let to = to.with(4);
        let mut copy = vec![0u8; LENGTH];
        let mut dice = Box_ {
            dice: seed * 104_729,
            ..Box_::default()
        };
        for n in 0..400u64 {
            let length = usize::try_from(1 + dice.next(20_000)).unwrap();
            let at = usize::try_from(dice.next((LENGTH - length) as u64)).unwrap();
            match dice.next(8) {
                0..=4 => {
                    let data = vec![u8::try_from(n % 251).unwrap() + 1; length];
                    assert_eq!(disk.write(at as u64, &data), Ok(()));
                    copy[at..at + length].copy_from_slice(&data);
                }
                5 => {
                    assert_eq!(disk.zero(at as u64, length as u64), Ok(()));
                    copy[at..at + length].fill(0);
                }
                6 => {
                    assert_eq!(disk.flush(), Ok(()));
                    assert!(to.0.lock().unwrap().disk == copy, "seed {seed}, step {n}");
                    assert_eq!(disk.bytes, 0);
                }
                _ => {
                    let mut data = vec![0u8; length];
                    assert_eq!(disk.read(at as u64, &mut data), Ok(()));
                    assert!(data == copy[at..at + length], "seed {seed}, step {n}");
                }
            }
        }
        lost += to.0.lock().unwrap().lost;
    }
    assert!(lost > 100, "{lost}");
}

#[test]
fn a_box_that_says_no() {
    let to = a_box(1, 0);
    let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
    assert_eq!(disk.write(0, b"kept"), Ok(()));
    to.0.lock().unwrap().full = true;
    assert_eq!(disk.write(0, b"full"), Err(nbd::ENOSPC));
    {
        let mut b = to.0.lock().unwrap();
        (b.full, b.refuses) = (false, true);
    }
    assert_eq!(disk.write(0, b"no"), Err(nbd::EIO));
    let says = disk.watch().waits().unwrap();
    assert!(says.contains("read-only"), "{says}");
    // Neither is written later, and the one before them still is.
    {
        let mut b = to.0.lock().unwrap();
        b.refuses = false;
        b.restart();
    }
    disk.remote = None;
    assert_eq!(disk.flush(), Ok(()));
    assert_eq!(&to.0.lock().unwrap().disk[..5], b"kept\0");
    assert_eq!(disk.watch().waits(), None);
}

#[test]
fn a_disk_let_go_stops_waiting() {
    let to = a_box(9, 0);
    let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
    let watch = disk.watch();
    let to = to.with(100);
    let waits = std::thread::spawn(move || disk.flush());
    while watch.waits().is_none() {
        std::thread::yield_now();
    }
    watch.stop();
    assert_eq!(waits.join().unwrap(), Err(nbd::ESHUTDOWN));
    assert!(Held::open(to, 1).is_err());
}

/// A disk that is let go of writes nothing more: another machine may have the
/// volume, and what is kept here is older than what that one writes.
#[test]
fn a_disk_let_go_writes_nothing_more() {
    let to = a_box(9, 0);
    let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
    assert_eq!(disk.write(0, b"ours"), Ok(()));
    {
        let mut b = to.0.lock().unwrap();
        b.memory[..6].copy_from_slice(b"theirs");
        b.disk = b.memory.clone();
    }
    disk.remote = None;
    disk.watch().stop();
    assert_eq!(disk.flush(), Err(nbd::ESHUTDOWN));
    assert_eq!(disk.write(0, b"late"), Err(nbd::ESHUTDOWN));
    assert_eq!(&to.0.lock().unwrap().memory[..6], b"theirs");
}

/// A service that ended without a word leaves writes that the next one has to
/// flush, though it wrote nothing itself.
#[test]
fn the_first_flush_always_goes_to_the_box() {
    let to = a_box(5, 0);
    let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
    assert_eq!(disk.write(0, b"before"), Ok(()));
    drop(disk);
    let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
    assert_eq!(disk.flush(), Ok(()));
    assert_eq!(&to.0.lock().unwrap().disk[..6], b"before");
    // With nothing written since, a box that is away is nothing to wait for.
    let _to = to.with(100);
    assert_eq!(disk.flush(), Ok(()));
}

/// What is kept has a limit: a write that would pass it flushes first.
#[test]
fn what_is_kept_is_bounded() {
    let to = a_box(3, 0);
    let mut disk = Held::open(to.clone(), LENGTH as u64).unwrap();
    let data = vec![7u8; LENGTH];
    for _ in 0..(MOST_KEPT / LENGTH) {
        assert_eq!(disk.write(0, &data), Ok(()));
    }
    assert!(to.0.lock().unwrap().disk[0] == 0 && disk.bytes == MOST_KEPT);
    assert_eq!(disk.write(0, &data), Ok(()));
    assert!(to.0.lock().unwrap().disk[0] == 7 && disk.bytes == LENGTH);
}

#[test]
fn a_fenced_disk_stops_permanently_and_never_replays_writes() {
    struct FencedBox(Arc<Mutex<(u64, Vec<u8>)>>, u64);
    struct FencedSession(Arc<Mutex<(u64, Vec<u8>)>>, u64);

    impl Connect for FencedBox {
        type Remote = FencedSession;
        fn connect(&mut self) -> Result<FencedSession, Fail> {
            let cur = self.0.lock().unwrap().0;
            if cur > self.1 {
                return Err(Fail::Fenced(format!("epoch {cur} > {}", self.1)));
            }
            Ok(FencedSession(self.0.clone(), self.1))
        }
    }

    impl Remote for FencedSession {
        fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
            let guard = self.0.lock().unwrap();
            let at = usize::try_from(offset).unwrap();
            data.copy_from_slice(&guard.1[at..at + data.len()]);
            Ok(())
        }
        fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
            let mut guard = self.0.lock().unwrap();
            if guard.0 > self.1 {
                return Err(Fail::Fenced(format!("epoch {} > {}", guard.0, self.1)));
            }
            let at = usize::try_from(offset).unwrap();
            guard.1[at..at + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Fail> {
            let guard = self.0.lock().unwrap();
            if guard.0 > self.1 {
                return Err(Fail::Fenced(format!("epoch {} > {}", guard.0, self.1)));
            }
            Ok(())
        }
    }

    let box_state = Arc::new(Mutex::new((1u64, vec![0u8; 4096])));
    let mut old_disk = Held::open(FencedBox(box_state.clone(), 1), 4096).unwrap();
    let watch = old_disk.watch();
    assert!(!watch.fenced());
    assert_eq!(old_disk.write(0, b"from-old"), Ok(()));

    // Another machine takes over at epoch 2 and writes new data.
    {
        let mut g = box_state.lock().unwrap();
        g.0 = 2;
        g.1[..8].copy_from_slice(b"from-new");
    }

    // Old host's flush observes Fail::Fenced and permanently stops.
    assert_eq!(old_disk.flush(), Err(nbd::ESHUTDOWN));
    assert!(watch.fenced());
    assert!(
        watch
            .waits()
            .unwrap()
            .contains("another machine took the volume")
    );
    // Subsequent writes never reach the box even if epoch were reset.
    assert_eq!(old_disk.write(0, b"stale!!!"), Err(nbd::ESHUTDOWN));
    assert_eq!(&box_state.lock().unwrap().1[..8], b"from-new");
}
