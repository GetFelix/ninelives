#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use super::*;
use crate::copy::CopyFile;
use crate::frame::REGION;
use crate::gate::{Gate, Ticket};
use crate::keeper::{self, Volumes};
use crate::peer::PeerSession;

struct Kept(Arc<Gate>, Arc<CopyFile>);

impl Volumes for Kept {
    fn accept(
        &self,
        _: &str,
        _: &str,
        _: Ticket,
        _: &dyn keeper::Caller,
    ) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
        Some((self.0.clone(), self.1.clone()))
    }
    fn persist(&self, _: &str, _: u64) -> io::Result<()> {
        Ok(())
    }
    fn failed(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
    fn process(&self) -> u64 {
        7
    }
}

struct Scripted {
    answer: Answer,
    drops: usize,
}

impl Record<UnixStream> for Scripted {
    fn drop_peer(&mut self) -> Answer {
        self.drops += 1;
        self.answer
    }
    fn wait(&mut self, volume: &std::sync::Mutex<Volume<UnixStream>>) {
        lock(volume).added();
    }
}

/// Longer than one frame moves.
const LENGTH: u64 = MAX_WRITE as u64 + 4 * REGION;

const T: Ticket = Ticket {
    epoch: 2,
    session: 1,
};

fn disk(name: &str, answer: Answer) -> (VolumeDisk<UnixStream, Scripted>, UnixStream) {
    let dir = crate::copy::tests::dir(name);
    let kept = Arc::new(Kept(
        Arc::new(Gate::new(1)),
        Arc::new(CopyFile::create(&dir.join("p.raw"), LENGTH).unwrap()),
    ));
    let (holder, mut keeper_end) = UnixStream::pair().unwrap();
    let cut = keeper_end.try_clone().unwrap();
    thread::spawn(move || keeper::serve(&mut keeper_end, &keeper::tests::Anyone, &*kept));
    let peer = PeerSession::open(holder, "v", "c0", T).unwrap();
    let gate = Gate::new(2);
    gate.raise(T, |_| Ok(())).unwrap();
    let ours = CopyFile::create(&dir.join("o.raw"), LENGTH).unwrap();
    (
        VolumeDisk::new(
            Volume::both(gate, T, ours, peer),
            Scripted { answer, drops: 0 },
        ),
        cut,
    )
}

#[test]
fn a_lost_peer_costs_the_guest_a_wait_not_an_error() {
    let (mut d, cut) = disk("lost", Answer::Dropped);
    d.write(0, &[1, 2]).unwrap();
    cut.shutdown(Shutdown::Both).unwrap();
    // The write is held, the drop asked and accepted, then the write is
    // answered from this copy alone.
    d.write(REGION, &[3]).unwrap();
    assert_eq!(d.record.drops, 1);
    d.flush().unwrap();
    let mut back = [0u8; 1];
    d.read(REGION, &mut back).unwrap();
    assert_eq!(back, [3]);
}

#[test]
fn a_volume_taken_over_elsewhere_errors_from_then_on() {
    let (mut d, cut) = disk("replaced", Answer::Replaced);
    cut.shutdown(Shutdown::Both).unwrap();
    assert_eq!(d.write(0, &[1]), Err(nbd::ESHUTDOWN));
    assert_eq!(d.flush(), Err(nbd::ESHUTDOWN));
    assert_eq!(d.read(0, &mut [0u8; 1]), Err(nbd::EIO));
}

#[test]
fn a_long_zero_goes_to_the_peer_in_steps() {
    let (mut d, _cut) = disk("zero", Answer::Dropped);
    d.write(LENGTH - 1, &[9]).unwrap();
    d.zero(0, LENGTH).unwrap();
    let mut back = [1u8; 1];
    d.read(LENGTH - 1, &mut back).unwrap();
    assert_eq!((back, d.record.drops), ([0], 0));
}

#[test]
fn standby_disk_reads_local_and_promotes_or_cancels() {
    struct MemDisk(Arc<Mutex<Vec<u8>>>);
    impl Disk for MemDisk {
        fn length(&self) -> u64 {
            self.0.lock().unwrap().len() as u64
        }
        fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
            let at = usize::try_from(offset).unwrap();
            let buf = self.0.lock().unwrap();
            data.copy_from_slice(&buf[at..at + data.len()]);
            Ok(())
        }
        fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
            let at = usize::try_from(offset).unwrap();
            let mut buf = self.0.lock().unwrap();
            buf[at..at + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
            let at = usize::try_from(offset).unwrap();
            let len = usize::try_from(length).unwrap();
            let mut buf = self.0.lock().unwrap();
            buf[at..at + len].fill(0);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), u32> {
            Ok(())
        }
    }

    // 1. Standby serves reads from local copy, parks writes until promoted to active.
    let local_bytes = Arc::new(Mutex::new(b"hello-standby!".to_vec()));
    let active_bytes = Arc::new(Mutex::new(b"hello-active!!".to_vec()));
    let (mut standby, control) = StandbyDisk::new(MemDisk(local_bytes));

    let mut read_buf = [0u8; 14];
    standby.read(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf, b"hello-standby!");

    let active_clone = active_bytes.clone();
    let writer = std::thread::spawn(move || {
        standby.write(0, b"after-promote!").unwrap();
        standby.flush().unwrap();
        standby
    });
    // Briefly let writer park in standby, then promote.
    std::thread::sleep(std::time::Duration::from_millis(20));
    control.promote(MemDisk(active_clone));
    let mut promoted = writer.join().unwrap();
    assert_eq!(&*active_bytes.lock().unwrap(), b"after-promote!");
    promoted.read(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf, b"after-promote!");

    // 2. Rollback cancellation unblocks parked writes with ESHUTDOWN.
    let (mut standby2, control2): (StandbyDisk<MemDisk, MemDisk>, _) =
        StandbyDisk::new(MemDisk(Arc::new(Mutex::new(vec![0u8; 16]))));
    let waiter = std::thread::spawn(move || standby2.write(0, b"aborted"));
    std::thread::sleep(std::time::Duration::from_millis(20));
    control2.cancel();
    assert_eq!(waiter.join().unwrap(), Err(nbd::ESHUTDOWN));
}
