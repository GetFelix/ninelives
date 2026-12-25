#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use super::*;
use crate::session::{Ended, In};

/// What the fakes saw, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Watch(String),
    Record(Record),
    Ask(String, Which),
    Publish(String, Out),
}

#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<Seen>>,
    fail_records: Mutex<bool>,
    running: Mutex<Vec<String>>,
    /// A VM whose `out` Felix never takes.
    unpublished: Mutex<Option<String>>,
    /// The guest's ends of the consoles handed out.
    guests: Mutex<Vec<UnixStream>>,
}

impl Fake {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn see(&self, s: Seen) {
        self.seen.lock().unwrap().push(s);
    }
}

impl Bus for Fake {
    fn watch(&self, vm: String, _: mpsc::Sender<Event>) -> JoinHandle<()> {
        self.see(Seen::Watch(vm));
        tokio::spawn(std::future::pending())
    }

    fn record(&self, record: Record) -> impl Future<Output = Result<(), String>> + Send {
        let fail = *self.fail_records.lock().unwrap();
        self.see(Seen::Record(record));
        async move { if fail { Err("refused".into()) } else { Ok(()) } }
    }

    fn publish(&self, vm: String, message: Out) -> impl Future<Output = Result<(), String>> + Send {
        let never = *self.unpublished.lock().unwrap() == Some(vm.clone());
        self.see(Seen::Publish(vm, message));
        async move {
            if never {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }
}

/// The fakes behind an `Arc` each: the bus and the driver are one value.
#[derive(Clone)]
struct Shared(Arc<Fake>);

impl Bus for Shared {
    fn watch(&self, vm: String, events: mpsc::Sender<Event>) -> JoinHandle<()> {
        self.0.watch(vm, events)
    }

    fn record(&self, record: Record) -> impl Future<Output = Result<(), String>> + Send {
        self.0.record(record)
    }

    fn publish(&self, vm: String, message: Out) -> impl Future<Output = Result<(), String>> + Send {
        self.0.publish(vm, message)
    }
}

impl Consoles for Shared {
    fn running(&self) -> Result<Vec<String>, String> {
        Ok(self.0.running.lock().unwrap().clone())
    }

    fn ask(&self, vm: &str, which: Which) -> Result<OwnedFd, String> {
        self.0.see(Seen::Ask(vm.to_owned(), which));
        if vm == "broken" {
            return Err("failed".into());
        }
        let (ours, theirs) = UnixStream::pair().unwrap();
        self.0.guests.lock().unwrap().push(theirs);
        Ok(OwnedFd::from(ours))
    }
}

const S: SessionId = [7; 16];
const ANA: &[u8] = b"user:ana";

fn service() -> (Service<Shared, Shared>, mpsc::Receiver<Event>, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    let shared = Arc::new(Shared(Arc::clone(&fake)));
    let (svc, rx) = Service::new(Arc::clone(&shared), shared, "node-1", Box::new(|| 1_000));
    (svc, rx, fake)
}

fn input(vm: &str, who: &[u8], message: In) -> Event {
    Event::Input {
        vm: vm.to_owned(),
        publisher: Some(who.to_vec()),
        bytes: message.encode(),
    }
}

/// Handles events from the service's own tasks until `done` holds.
async fn pump(
    svc: &mut Service<Shared, Shared>,
    rx: &mut mpsc::Receiver<Event>,
    fake: &Fake,
    done: impl Fn(&[Seen]) -> bool,
) {
    for _ in 0..200 {
        if done(&fake.seen()) {
            return;
        }
        if let Ok(Some(event)) = tokio::time::timeout(Duration::from_millis(20), rx.recv()).await {
            svc.handle(event).await;
        }
    }
    panic!("never: {:#?}", fake.seen());
}

fn has_published(seen: &[Seen], want: &Out) -> bool {
    seen.iter()
        .any(|s| matches!(s, Seen::Publish(_, out) if out == want))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_recorded_then_asked_then_carries_bytes_both_ways() {
    let (mut svc, mut rx, fake) = service();
    svc.handle(Event::Running(vec!["web-1".into()])).await;
    svc.handle(input(
        "web-1",
        ANA,
        In::Open {
            session: S,
            which: Which::Serial,
        },
    ))
    .await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(s, &Out::Opened { session: S })
    })
    .await;
    let seen = fake.seen();
    assert_eq!(seen[0], Seen::Watch("web-1".into()));
    assert!(matches!(&seen[1], Seen::Record(Record::Open { principal, .. }) if principal == ANA));
    assert_eq!(seen[2], Seen::Ask("web-1".into(), Which::Serial));

    // The person's bytes reach the guest.
    svc.handle(input(
        "web-1",
        ANA,
        In::Data {
            session: S,
            bytes: b"root\n".to_vec(),
        },
    ))
    .await;
    let mut guest = fake.guests.lock().unwrap().remove(0);
    let mut buf = [0u8; 5];
    guest.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"root\n");
    // Another principal's bytes do not.
    svc.handle(input(
        "web-1",
        b"user:bo",
        In::Data {
            session: S,
            bytes: b"rm -rf /\n".to_vec(),
        },
    ))
    .await;
    // The guest's bytes reach the person.
    guest.write_all(b"login: ").unwrap();
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Data {
                session: S,
                bytes: b"login: ".to_vec(),
            },
        )
    })
    .await;

    // Closed: what came before it is written, the record goes before
    // `closed`, and the console is let go.
    svc.handle(input(
        "web-1",
        ANA,
        In::Data {
            session: S,
            bytes: b"exit\n".to_vec(),
        },
    ))
    .await;
    svc.handle(input("web-1", ANA, In::Close { session: S }))
        .await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Closed {
                session: S,
                why: Ended::Closed,
            },
        )
    })
    .await;
    let seen = fake.seen();
    let record = seen
        .iter()
        .position(|s| {
            matches!(
                s,
                Seen::Record(Record::Close {
                    why: Ended::Closed,
                    ..
                })
            )
        })
        .unwrap();
    let closed = seen
        .iter()
        .position(|s| {
            matches!(
                s,
                Seen::Publish(
                    _,
                    Out::Closed {
                        why: Ended::Closed,
                        ..
                    }
                )
            )
        })
        .unwrap();
    assert!(record < closed);
    guest
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut rest = Vec::new();
    guest.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"exit\n");
    assert_eq!(svc.sessions(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vm_that_leaves_ends_its_sessions_and_its_stream_is_not_read() {
    let (mut svc, mut rx, fake) = service();
    svc.handle(Event::Running(vec!["web-1".into()])).await;
    svc.handle(input(
        "web-1",
        ANA,
        In::Open {
            session: S,
            which: Which::Screen,
        },
    ))
    .await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(s, &Out::Opened { session: S })
    })
    .await;
    svc.handle(Event::Running(vec![])).await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Closed {
                session: S,
                why: Ended::Moved,
            },
        )
    })
    .await;
    // Its in stream is no longer read: an open there does nothing.
    let before = fake.seen().len();
    svc.handle(input(
        "web-1",
        ANA,
        In::Open {
            session: [8; 16],
            which: Which::Serial,
        },
    ))
    .await;
    assert_eq!(fake.seen().len(), before);
    // Nor is a VM the driver never listed.
    svc.handle(input(
        "web-9",
        ANA,
        In::Open {
            session: [9; 16],
            which: Which::Serial,
        },
    ))
    .await;
    assert_eq!(fake.seen().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_record_no_console_and_a_console_that_closes() {
    let (mut svc, mut rx, fake) = service();
    svc.handle(Event::Running(vec!["web-1".into(), "broken".into()]))
        .await;
    // The open record is refused: the driver is never asked.
    *fake.fail_records.lock().unwrap() = true;
    svc.handle(input(
        "web-1",
        ANA,
        In::Open {
            session: S,
            which: Which::Serial,
        },
    ))
    .await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Closed {
                session: S,
                why: Ended::Failed,
            },
        )
    })
    .await;
    assert!(!fake.seen().iter().any(|s| matches!(s, Seen::Ask(..))));
    *fake.fail_records.lock().unwrap() = false;

    // The driver cannot reach the console.
    svc.handle(input(
        "broken",
        ANA,
        In::Open {
            session: [2; 16],
            which: Which::Serial,
        },
    ))
    .await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Closed {
                session: [2; 16],
                why: Ended::Failed,
            },
        )
    })
    .await;

    // The guest's end closes: the session ends as gone.
    svc.handle(input(
        "web-1",
        ANA,
        In::Open {
            session: [3; 16],
            which: Which::Serial,
        },
    ))
    .await;
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(s, &Out::Opened { session: [3; 16] })
    })
    .await;
    drop(fake.guests.lock().unwrap().remove(0));
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Closed {
                session: [3; 16],
                why: Ended::Gone,
            },
        )
    })
    .await;
    assert_eq!(svc.sessions(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_closes_what_the_last_proxy_left_open() {
    let (mut svc, _rx, fake) = service();
    svc.restart(&[[1; 16], [2; 16]]).await;
    let seen = fake.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|s| matches!(
        s,
        Seen::Record(Record::Close {
            why: Ended::Restart,
            ..
        })
    )));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_loop_asks_the_driver_for_its_vms() {
    let (svc, rx, fake) = service();
    *fake.running.lock().unwrap() = vec!["web-1".into()];
    let task = tokio::spawn(svc.run(rx, Duration::from_millis(10)));
    for _ in 0..200 {
        if fake.seen().contains(&Seen::Watch("web-1".into())) {
            task.abort();
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never watched: {:?}", fake.seen());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_guest_that_does_not_read_and_one_that_never_stops_hold_back_nobody() {
    let (mut svc, mut rx, fake) = service();
    svc.handle(Event::Running(vec![
        "loud".into(),
        "stuck".into(),
        "web-1".into(),
    ]))
    .await;
    // The guests' ends are in the order the sessions opened.
    for (vm, session) in [("loud", [1; 16]), ("stuck", [2; 16]), ("web-1", S)] {
        let which = Which::Serial;
        svc.handle(input(vm, ANA, In::Open { session, which }))
            .await;
        pump(&mut svc, &mut rx, &fake, |s| {
            has_published(s, &Out::Opened { session })
        })
        .await;
    }
    // Felix takes nothing of loud's, whose guest prints without end.
    *fake.unpublished.lock().unwrap() = Some("loud".into());
    let mut loud = fake.guests.lock().unwrap().remove(0);
    std::thread::spawn(move || while loud.write_all(&[b'y'; 4096]).is_ok() {});
    // The person pastes far more than stuck's guest, which reads nothing,
    // has room for: that session ends, and no other.
    let bytes = vec![b'x'; MAX_DATA];
    for _ in 0..UNWRITTEN * 2 {
        let data = In::Data {
            session: [2; 16],
            bytes: bytes.clone(),
        };
        svc.handle(input("stuck", ANA, data)).await;
    }
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Closed {
                session: [2; 16],
                why: Ended::Failed,
            },
        )
    })
    .await;
    // web-1's bytes still go both ways.
    let data = In::Data {
        session: S,
        bytes: b"ls\n".to_vec(),
    };
    svc.handle(input("web-1", ANA, data)).await;
    let mut guest = fake.guests.lock().unwrap().remove(1);
    let mut buf = [0u8; 3];
    guest.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ls\n");
    guest.write_all(b"bin").unwrap();
    pump(&mut svc, &mut rx, &fake, |s| {
        has_published(
            s,
            &Out::Data {
                session: S,
                bytes: b"bin".to_vec(),
            },
        )
    })
    .await;
    // Loud's console is not read further than Felix takes it.
    let read = fake
        .seen()
        .iter()
        .filter(|s| matches!(s, Seen::Publish(vm, Out::Data { .. }) if vm == "loud"))
        .count();
    assert_eq!(read, 1);
    assert_eq!(svc.sessions(), 2);
}
