//! The partition read and wipe against an in-memory device that can return
//! short reads and writes, interruptions and lost writes.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::{Cell, RefCell};

use super::*;

struct Fake {
    data: RefCell<Vec<u8>>,
    /// Largest transfer per call, to exercise short reads and writes.
    step: usize,
    /// Every this many calls returns EINTR first.
    interrupt_every: usize,
    calls: Cell<usize>,
    /// Writes are accepted but not kept.
    lose_writes: bool,
    synced: Cell<bool>,
}

impl Fake {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data: RefCell::new(data),
            step: usize::MAX,
            interrupt_every: 0,
            calls: Cell::new(0),
            lose_writes: false,
            synced: Cell::new(false),
        }
    }

    fn interrupted(&self) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.interrupt_every != 0 && self.calls.get().is_multiple_of(self.interrupt_every)
    }
}

impl Device for Fake {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        if self.interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let data = self.data.borrow();
        let start = usize::try_from(offset).unwrap().min(data.len());
        let n = buf.len().min(data.len() - start).min(self.step);
        buf[..n].copy_from_slice(&data[start..start + n]);
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        if self.interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut data = self.data.borrow_mut();
        let start = usize::try_from(offset).unwrap();
        if start >= data.len() {
            return Ok(0);
        }
        let n = buf.len().min(data.len() - start).min(self.step);
        if !self.lose_writes {
            data[start..start + n].copy_from_slice(&buf[..n]);
        }
        Ok(n)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.synced.set(true);
        Ok(())
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[test]
fn reads_exactly_the_partition() {
    let fake = Fake::new(pattern(PARTITION_SIZE));
    assert_eq!(
        read(&fake).unwrap().as_slice(),
        pattern(PARTITION_SIZE).as_slice()
    );
}

#[test]
fn short_reads_and_interruptions_are_carried_on() {
    let mut fake = Fake::new(pattern(PARTITION_SIZE));
    fake.step = 4093;
    fake.interrupt_every = 3;
    assert_eq!(
        read(&fake).unwrap().as_slice(),
        pattern(PARTITION_SIZE).as_slice()
    );
}

#[test]
fn another_size_is_refused() {
    match read(&Fake::new(pattern(PARTITION_SIZE - 1))) {
        Err(PartitionError::TooSmall(n)) => assert_eq!(n, PARTITION_SIZE - 1),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        read(&Fake::new(pattern(PARTITION_SIZE + 1))),
        Err(PartitionError::TooLarge)
    ));
    assert!(matches!(
        read(&Fake::new(Vec::new())),
        Err(PartitionError::TooSmall(0))
    ));
    // A device the size of a whole disk is not the partition.
    assert!(matches!(
        read(&Fake::new(vec![0; 4 * PARTITION_SIZE])),
        Err(PartitionError::TooLarge)
    ));
}

#[test]
fn wipe_zeroes_syncs_and_checks() {
    let mut fake = Fake::new(pattern(PARTITION_SIZE));
    fake.step = 10_000;
    fake.interrupt_every = 5;
    wipe(&fake).unwrap();
    assert!(fake.synced.get());
    assert!(fake.data.borrow().iter().all(|&b| b == 0));
}

#[test]
fn a_lost_write_is_caught() {
    let mut fake = Fake::new(pattern(PARTITION_SIZE));
    fake.lose_writes = true;
    match wipe(&fake) {
        Err(PartitionError::NotZeroed(at)) => assert_eq!(at, 1), // pattern(0) is 0
        other => panic!("{other:?}"),
    }
}

#[test]
fn wipe_never_writes_past_the_partition() {
    // A device too short stalls the write rather than wrapping.
    let fake = Fake::new(pattern(PARTITION_SIZE / 2));
    assert!(matches!(wipe(&fake), Err(PartitionError::WriteStalled(_))));
    assert_eq!(fake.data.borrow().len(), PARTITION_SIZE / 2);
}

#[test]
fn a_real_file_works_too() {
    use std::os::unix::fs::FileExt;

    struct File(std::fs::File);
    impl Device for File {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            self.0.read_at(buf, offset)
        }
        fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
            self.0.write_at(buf, offset)
        }
        fn sync_data(&self) -> io::Result<()> {
            self.0.sync_data()
        }
    }

    let dir = std::env::temp_dir().join(format!("nl-join-partition-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config");
    std::fs::write(&path, pattern(PARTITION_SIZE)).unwrap();
    let file = File(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap(),
    );
    assert_eq!(
        read(&file).unwrap().as_slice(),
        pattern(PARTITION_SIZE).as_slice()
    );
    wipe(&file).unwrap();
    assert_eq!(
        read(&file).unwrap().as_slice(),
        vec![0; PARTITION_SIZE].as_slice()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
