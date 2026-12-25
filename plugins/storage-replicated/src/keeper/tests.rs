#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Cursor;
use std::sync::Mutex;

use super::*;
use crate::frame::REGION;

/// The holder's frames in, the keeper's answers out.
struct Duplex {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn frames(list: &[Frame]) -> Duplex {
    Duplex {
        input: Cursor::new(list.iter().flat_map(Frame::encode).collect()),
        output: Vec::new(),
    }
}

fn answers(mut bytes: &[u8]) -> Vec<Answer> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (a, used) = Answer::decode(bytes).unwrap();
        out.push(a);
        bytes = &bytes[used..];
    }
    out
}

struct One {
    gate: Arc<Gate>,
    copy: Arc<CopyFile>,
    holder_epoch: u64,
    persisted: Mutex<Vec<u64>>,
    fail_persist: bool,
}

impl Volumes for One {
    fn accept(&self, volume: &str, ticket: Ticket) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
        (volume == "v" && ticket.epoch == self.holder_epoch)
            .then(|| (self.gate.clone(), self.copy.clone()))
    }
    fn persist(&self, _: &str, epoch: u64) -> io::Result<()> {
        if self.fail_persist {
            return Err(io::Error::other("disk"));
        }
        self.persisted.lock().unwrap().push(epoch);
        Ok(())
    }
    fn process(&self) -> u64 {
        7
    }
}

fn one(name: &str, holder_epoch: u64) -> One {
    let dir = crate::copy::tests::dir(name);
    One {
        gate: Arc::new(Gate::new(1)),
        copy: Arc::new(CopyFile::create(&dir.join("v.raw"), 4 * REGION).unwrap()),
        holder_epoch,
        persisted: Mutex::new(Vec::new()),
        fail_persist: false,
    }
}

fn hello(epoch: u64, session: u64) -> Frame {
    Frame::Hello {
        volume: "v".into(),
        epoch,
        session,
    }
}

#[test]
fn a_session_applies_and_answers_in_order() {
    let v = one("order", 2);
    let mut s = frames(&[
        hello(2, 1),
        Frame::Write {
            offset: 10,
            data: vec![7; 3],
        },
        Frame::Zero {
            offset: 11,
            length: 1,
        },
        Frame::Flush,
        Frame::Hash { first: 0, count: 8 },
    ]);
    assert!(matches!(serve(&mut s, &v), Ended::Closed));
    let got = answers(&s.output);
    assert_eq!(
        got[..4],
        [
            Answer::Welcome { process: 7 },
            Answer::Done,
            Answer::Done,
            Answer::Done
        ]
    );
    let Answer::Digests(d) = &got[4] else {
        panic!("{got:?}")
    };
    assert_eq!(d, &v.copy.digests(0, 4).unwrap());
    let mut back = [0u8; 3];
    v.copy.read(10, &mut back).unwrap();
    assert_eq!(back, [7, 0, 7]);
    // The new epoch was made durable before the hello was answered.
    assert_eq!(*v.persisted.lock().unwrap(), vec![2]);
}

#[test]
fn a_later_session_fences_the_one_before() {
    let v = one("fence", 2);
    // A second session of the same holder raised the gate while the first
    // one's frames were still on their way.
    v.gate
        .raise(
            Ticket {
                epoch: 2,
                session: 5,
            },
            |_| Ok(()),
        )
        .unwrap();
    let mut s = frames(&[
        hello(2, 1),
        Frame::Write {
            offset: 0,
            data: vec![1],
        },
    ]);
    let ended = serve(&mut s, &v);
    assert!(matches!(
        ended,
        Ended::Fenced(Ticket {
            epoch: 2,
            session: 5
        })
    ));
    assert_eq!(
        answers(&s.output),
        vec![Answer::Fenced {
            epoch: 2,
            session: 5
        }]
    );

    // A holder whose epoch was overtaken (vm-ha opened it elsewhere) gets
    // a fenced answer to its hello, and nothing it sends after is applied.
    let v = one("fence-epoch", 2);
    v.gate
        .raise(
            Ticket {
                epoch: 3,
                session: 1,
            },
            |_| Ok(()),
        )
        .unwrap();
    let mut s = frames(&[
        hello(2, 1),
        Frame::Write {
            offset: 0,
            data: vec![1],
        },
    ]);
    assert!(matches!(
        serve(&mut s, &v),
        Ended::Fenced(Ticket {
            epoch: 3,
            session: 1
        })
    ));
    let mut back = [9u8; 1];
    v.copy.read(0, &mut back).unwrap();
    assert_eq!(back, [0]);
}

#[test]
fn bad_input_ends_the_session() {
    let v = one("bad", 2);
    // A frame before the hello, one past the end, a second hello.
    for list in [
        vec![Frame::Flush],
        vec![
            hello(2, 1),
            Frame::Write {
                offset: 4 * REGION,
                data: vec![1],
            },
        ],
        vec![hello(2, 1), hello(2, 2)],
    ] {
        let mut s = frames(&list);
        assert!(matches!(serve(&mut s, &v), Ended::Bad(_)), "{list:?}");
    }
    // A caller the record doesn't name gets no answer at all.
    let mut s = frames(&[hello(9, 1), Frame::Flush]);
    assert!(matches!(serve(&mut s, &v), Ended::NotAccepted));
    assert!(s.output.is_empty());
    // A frame cut short.
    let mut s = frames(&[hello(2, 1)]);
    s.input.get_mut().extend_from_slice(
        &Frame::Write {
            offset: 0,
            data: vec![1; 10],
        }
        .encode()[..8],
    );
    assert!(matches!(serve(&mut s, &v), Ended::Io(_) | Ended::Bad(_)));
}

#[test]
fn a_failed_copy_or_persist_answers_failed() {
    let mut v = one("failed", 2);
    v.fail_persist = true;
    let mut s = frames(&[hello(2, 1), Frame::Flush]);
    assert!(matches!(serve(&mut s, &v), Ended::Failed));
    assert_eq!(answers(&s.output), vec![Answer::Failed]);
    assert!(v.gate.failed());

    let v = one("failed-gate", 2);
    v.gate.fail();
    let mut s = frames(&[hello(2, 1)]);
    assert!(matches!(serve(&mut s, &v), Ended::Failed));
}
