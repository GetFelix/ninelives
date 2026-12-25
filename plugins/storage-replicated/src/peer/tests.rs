#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::*;
use crate::copy::CopyFile;
use crate::frame::REGION;
use crate::gate::Gate;
use crate::keeper::{self, Ended, Volumes};

struct Kept {
    gate: Arc<Gate>,
    copy: Arc<CopyFile>,
}

impl Volumes for Kept {
    fn accept(
        &self,
        volume: &str,
        _: &str,
        _: Ticket,
        _: &dyn keeper::Caller,
    ) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
        (volume == "v").then(|| (self.gate.clone(), self.copy.clone()))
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

fn kept(name: &str) -> Arc<Kept> {
    let dir = crate::copy::tests::dir(name);
    Arc::new(Kept {
        gate: Arc::new(Gate::new(1)),
        copy: Arc::new(CopyFile::create(&dir.join("v.raw"), 4 * REGION).unwrap()),
    })
}

fn keeper(kept: &Arc<Kept>) -> (UnixStream, thread::JoinHandle<Ended>) {
    let (holder, mut keeper_end) = UnixStream::pair().unwrap();
    let kept = kept.clone();
    (
        holder,
        thread::spawn(move || keeper::serve(&mut keeper_end, &keeper::tests::Anyone, &*kept)),
    )
}

const T2: Ticket = Ticket {
    epoch: 2,
    session: 1,
};

#[test]
fn the_holder_and_the_keeper_agree() {
    let k = kept("agree");
    let (stream, served) = keeper(&k);
    let mut peer = PeerSession::open(stream, "v", "c0", T2).unwrap();
    peer.send(&Frame::Write {
        offset: REGION,
        data: vec![5; 10],
    })
    .unwrap();
    peer.send(&Frame::Flush).unwrap();
    assert_eq!(peer.digests(0, 4).unwrap(), k.copy.digests(0, 4).unwrap());
    assert!(peer.send(&Frame::Hash { first: 0, count: 1 }).is_err());
    drop(peer);
    assert!(matches!(served.join().unwrap(), Ended::Closed));
    let mut back = [0u8; 10];
    k.copy.read(REGION, &mut back).unwrap();
    assert_eq!(back, [5; 10]);
}

#[test]
fn a_takeover_fences_the_old_holder() {
    let k = kept("takeover");
    let (stream, served) = keeper(&k);
    let mut old = PeerSession::open(stream, "v", "c0", T2).unwrap();
    // The new holder's session raises the keeper's gate to epoch 3.
    let (stream, served_new) = keeper(&k);
    let mut new = PeerSession::open(
        stream,
        "v",
        "c0",
        Ticket {
            epoch: 3,
            session: 1,
        },
    )
    .unwrap();
    let err = old
        .send(&Frame::Write {
            offset: 0,
            data: vec![1],
        })
        .unwrap_err();
    assert!(matches!(
        err,
        PeerError::Fenced(Ticket {
            epoch: 3,
            session: 1
        })
    ));
    assert!(matches!(served.join().unwrap(), Ended::Fenced(_)));
    new.send(&Frame::Flush).unwrap();
    drop(new);
    served_new.join().unwrap();
    // And a holder that wakes up later can't even open.
    let (stream, served) = keeper(&k);
    assert!(matches!(
        PeerSession::open(stream, "v", "c0", T2),
        Err(PeerError::Fenced(_))
    ));
    served.join().unwrap();
}

#[test]
fn a_silent_keeper_is_an_io_error_after_the_timeout() {
    let (holder, _keeper_end) = UnixStream::pair().unwrap();
    holder
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        PeerSession::open(holder, "v", "c0", T2),
        Err(PeerError::Io(_))
    ));
}

#[test]
fn after_a_timeout_the_session_is_over() {
    // A keeper that answers the hello, then answers the next frame late.
    let (holder, mut keeper_end) = UnixStream::pair().unwrap();
    holder
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let slow = thread::spawn(move || {
        let mut hello = [0u8; 64];
        let n = keeper_end.read(&mut hello).unwrap();
        assert!(n > 0);
        keeper_end
            .write_all(&Answer::Welcome { process: 1 }.encode())
            .unwrap();
        let mut frame = [0u8; 64];
        let n = keeper_end.read(&mut frame).unwrap();
        assert!(n > 0);
        thread::sleep(Duration::from_millis(200));
        // The late answer to the write, then nothing for the flush.
        keeper_end.write_all(&Answer::Done.encode()).unwrap();
        thread::sleep(Duration::from_millis(300));
    });
    let mut peer = PeerSession::open(holder, "v", "c0", T2).unwrap();
    assert!(matches!(
        peer.send(&Frame::Write {
            offset: 0,
            data: vec![1]
        }),
        Err(PeerError::Io(_))
    ));
    thread::sleep(Duration::from_millis(250));
    // Without the rule, the late Done would be read as the flush's answer.
    assert!(matches!(peer.send(&Frame::Flush), Err(PeerError::Io(_))));
    slow.join().unwrap();
}
