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
