#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Cursor;
use std::sync::Mutex;
use std::thread;

use super::*;
use crate::frame::REGION;

/// A caller every name fits, for sessions whose test is not the caller.
pub(crate) struct Anyone;

impl Caller for Anyone {
    fn is(&self, _: &str) -> bool {
        true
    }
}

/// A caller whose certificate names one machine.
pub(crate) struct Named(pub(crate) &'static str);

impl Caller for Named {
    fn is(&self, node: &str) -> bool {
        node == self.0
    }
}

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
    fn accept(
        &self,
        volume: &str,
        _: &str,
        ticket: Ticket,
        _: &dyn Caller,
    ) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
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
    fn failed(&self, _: &str) -> io::Result<()> {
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
        copy: "c0".into(),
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
    assert!(matches!(serve(&mut s, &Anyone, &v), Ended::Closed));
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
    let ended = serve(&mut s, &Anyone, &v);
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
        serve(&mut s, &Anyone, &v),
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
    // A frame before the hello, one past the end, a second hello.
    for (i, list) in [
        vec![Frame::Flush],
        vec![
            hello(2, 1),
            Frame::Write {
                offset: 4 * REGION,
                data: vec![1],
            },
        ],
        vec![hello(2, 1), hello(2, 2)],
    ]
    .into_iter()
    .enumerate()
    {
        let v = one(&format!("bad-{i}"), 2);
        let mut s = frames(&list);
        assert!(
            matches!(serve(&mut s, &Anyone, &v), Ended::Bad(_)),
            "{list:?}"
        );
    }
    let v = one("bad-rest", 2);
    // A caller the record doesn't name gets no answer at all.
    let mut s = frames(&[hello(9, 1), Frame::Flush]);
    assert!(matches!(serve(&mut s, &Anyone, &v), Ended::NotAccepted));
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
    assert!(matches!(
        serve(&mut s, &Anyone, &v),
        Ended::Io(_) | Ended::Bad(_)
    ));
}

#[test]
fn a_failed_copy_or_persist_answers_failed() {
    let mut v = one("failed", 2);
    v.fail_persist = true;
    let mut s = frames(&[hello(2, 1), Frame::Flush]);
    assert!(matches!(serve(&mut s, &Anyone, &v), Ended::Failed));
    assert_eq!(answers(&s.output), vec![Answer::Failed]);
    assert!(v.gate.failed());

    let v = one("failed-gate", 2);
    v.gate.fail();
    let mut s = frames(&[hello(2, 1)]);
    assert!(matches!(serve(&mut s, &Anyone, &v), Ended::Failed));
}

#[test]
fn a_hello_at_the_gates_own_ticket_is_fenced() {
    // Two sessions at one ticket would both be let in (V4).
    let v = one("same-ticket", 2);
    let mut s = frames(&[hello(2, 1)]);
    assert!(matches!(serve(&mut s, &Anyone, &v), Ended::Closed));
    let mut s = frames(&[hello(2, 1), Frame::Flush]);
    assert!(matches!(
        serve(&mut s, &Anyone, &v),
        Ended::Fenced(Ticket {
            epoch: 2,
            session: 1
        })
    ));
}

/// A holder's end that takes the hello's answer, then stops reading: the
/// keeper's next write blocks until the test lets it go.
struct Stalls {
    input: Cursor<Vec<u8>>,
    writes: usize,
    blocked: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl Read for Stalls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Stalls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.writes == 2 {
            self.blocked.send(()).unwrap();
            self.release.recv().unwrap();
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_holder_that_stops_reading_does_not_hold_up_a_takeover() {
    let v = Arc::new(one("stall", 2));
    let (blocked, on_block) = std::sync::mpsc::channel();
    let (release, on_release) = std::sync::mpsc::channel();
    let mut s = Stalls {
        input: Cursor::new(
            [
                hello(2, 1),
                Frame::Write {
                    offset: 0,
                    data: vec![1],
                },
            ]
            .iter()
            .flat_map(Frame::encode)
            .collect(),
        ),
        writes: 0,
        blocked,
        release: on_release,
    };
    let served = {
        let v = v.clone();
        thread::spawn(move || serve(&mut s, &Anyone, &*v))
    };
    on_block.recv().unwrap();
    // The keeper is stuck writing the write's answer. A takeover's raise
    // still goes through: the write is in the copy, its pass dropped.
    v.gate
        .raise(
            Ticket {
                epoch: 3,
                session: 1,
            },
            |_| Ok(()),
        )
        .unwrap();
    release.send(()).unwrap();
    served.join().unwrap();
}
