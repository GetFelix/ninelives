#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use super::*;
use crate::keeper::{self, Volumes};

struct Kept {
    gate: Arc<Gate>,
    copy: Arc<CopyFile>,
}

impl Volumes for Kept {
    fn accept(&self, volume: &str, _: Ticket) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
        (volume == "v").then(|| (self.gate.clone(), self.copy.clone()))
    }
    fn persist(&self, _: &str, _: u64) -> io::Result<()> {
        Ok(())
    }
}

const LEN: u64 = 8 * REGION;
const T: Ticket = Ticket {
    epoch: 2,
    session: 1,
};

struct Pair {
    dir: PathBuf,
    kept: Arc<Kept>,
}

impl Pair {
    fn new(name: &str) -> Pair {
        let dir = crate::copy::tests::dir(name);
        let kept = Arc::new(Kept {
            gate: Arc::new(Gate::new(1)),
            copy: Arc::new(CopyFile::create(&dir.join("peer.raw"), LEN).unwrap()),
        });
        Pair { dir, kept }
    }

    /// A session to the keeper, and a handle that cuts it.
    fn session(&self, ticket: Ticket) -> (PeerSession<UnixStream>, UnixStream) {
        let (holder, mut keeper_end) = UnixStream::pair().unwrap();
        let cut = keeper_end.try_clone().unwrap();
        let kept = self.kept.clone();
        thread::spawn(move || keeper::serve(&mut keeper_end, &*kept));
        (PeerSession::open(holder, "v", ticket).unwrap(), cut)
    }

    fn ours(&self) -> CopyFile {
        CopyFile::create(&self.dir.join("ours.raw"), LEN).unwrap()
    }

    fn both(&self) -> (Volume<UnixStream>, UnixStream) {
        let (peer, cut) = self.session(T);
        (Volume::both(gate(), T, self.ours(), peer, true), cut)
    }

    fn equal(&self, v: &Volume<UnixStream>) -> bool {
        v.copy.digests(0, 64).unwrap() == self.kept.copy.digests(0, 64).unwrap()
    }
}

/// This copy's gate, raised to the holder's ticket as the open does.
fn gate() -> Gate {
    let g = Gate::new(2);
    g.raise(T, |_| Ok(())).unwrap();
    g
}

fn write(offset: u64, byte: u8) -> Frame {
    Frame::Write {
        offset,
        data: vec![byte; 100],
    }
}

#[test]
fn in_both_a_write_is_answered_once_both_copies_have_it() {
    let p = Pair::new("both");
    let (mut v, _cut) = p.both();
    assert_eq!(v.write(write(10, 1)), Outcome::Answered);
    assert_eq!(
        v.write(Frame::Zero {
            offset: 50,
            length: 10
        }),
        Outcome::Answered
    );
    assert_eq!(v.flush(), Outcome::Answered);
    assert!(p.equal(&v));
    assert!(v.regions.noted().unwrap().is_empty());
}

#[test]
fn a_lost_peer_holds_writes_until_the_record_drops_it() {
    let p = Pair::new("lost");
    let (mut v, cut) = p.both();
    assert_eq!(v.write(write(0, 1)), Outcome::Answered);
    cut.shutdown(Shutdown::Both).unwrap();
    assert_eq!(v.write(write(REGION, 2)), Outcome::AskDrop);
    assert_eq!(v.state(), State::Hold);
    // Held: asked again, still not answered.
    assert_eq!(v.write(write(REGION, 2)), Outcome::AskDrop);
    assert_eq!(v.flush(), Outcome::AskDrop);
    v.dropped();
    assert_eq!(v.write(write(REGION, 2)), Outcome::Answered);
    assert_eq!(v.flush(), Outcome::Answered);
    // Everything since both last flushed is noted, the write the peer
    // answered before it was cut included.
    assert_eq!(
        v.regions
            .noted()
            .unwrap()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
}

#[test]
fn a_peer_that_comes_back_gets_the_noted_regions_then_is_added() {
    let p = Pair::new("back");
    let (mut v, cut) = p.both();
    v.flush();
    cut.shutdown(Shutdown::Both).unwrap();
    assert_eq!(v.write(write(3 * REGION, 3)), Outcome::AskDrop);
    v.dropped();
    assert_eq!(v.write(write(3 * REGION, 3)), Outcome::Answered);
    assert_eq!(v.write(write(5 * REGION, 5)), Outcome::Answered);
    assert!(!p.equal(&v));

    let (peer, _cut) = p.session(Ticket {
        epoch: 2,
        session: 2,
    });
    v.peer_back(peer);
    assert_eq!(v.state(), State::CatchingUp);
    // A write to a region the peer has goes to it at once; one to a region
    // still to send is noted and sent with the rest.
    assert_eq!(v.write(write(0, 9)), Outcome::Answered);
    assert_eq!(v.write(write(5 * REGION + 1, 6)), Outcome::Answered);
    let mut steps = 0;
    let last = loop {
        steps += 1;
        match v.catch_up() {
            Progress::More => continue,
            other => break other,
        }
    };
    assert_eq!(last, Progress::AskAdd);
    assert!(steps <= 2);
    assert_eq!(v.state(), State::Adding);
    assert_eq!(v.write(write(0, 1)), Outcome::Wait);
    assert!(p.equal(&v));
    v.added();
    assert_eq!(v.state(), State::Both);
    assert_eq!(v.write(write(0, 1)), Outcome::Answered);
    assert!(p.equal(&v));
}

#[test]
fn after_a_restart_the_copies_are_compared_whole() {
    let p = Pair::new("compare");
    // This copy and the peer's differ in two regions, and nothing in
    // memory says where: the service restarted.
    let ours = p.ours();
    ours.write(2 * REGION, &[1; 10]).unwrap();
    p.kept.copy.write(7 * REGION + 5, &[2; 10]).unwrap();
    let mut v: Volume<UnixStream> = Volume::one(gate(), T, ours);
    assert_eq!(v.write(write(4 * REGION, 4)), Outcome::Answered);
    let (peer, _cut) = p.session(T);
    v.peer_back(peer);
    let mut last = Progress::More;
    for _ in 0..10 {
        last = v.catch_up();
        if last != Progress::More {
            break;
        }
    }
    assert_eq!(last, Progress::AskAdd);
    assert!(p.equal(&v));
}

#[test]
fn a_takeover_elsewhere_ends_it_here() {
    let p = Pair::new("takeover");
    let (mut v, _cut) = p.both();
    assert_eq!(v.write(write(0, 1)), Outcome::Answered);
    // vm-ha opened the volume on the peer's machine at a higher epoch.
    p.kept
        .gate
        .raise(
            Ticket {
                epoch: 3,
                session: 1,
            },
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(v.write(write(0, 2)), Outcome::Over);
    assert_eq!(v.state(), State::Over);
    assert_eq!(v.flush(), Outcome::Over);

    // And on its own copy: a later ticket on its own gate.
    let p = Pair::new("takeover-here");
    let (mut v, _cut) = p.both();
    v.gate
        .raise(
            Ticket {
                epoch: 3,
                session: 0,
            },
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(v.write(write(0, 2)), Outcome::Over);
    v.dropped();
    assert_eq!(v.state(), State::Over);
}
