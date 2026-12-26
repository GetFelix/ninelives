#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};

use nl_storage_replicated::keeper::{self, Caller};
use nl_volume_copies::Record;

use super::*;

const LEN: u64 = 1 << 20;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-disks-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The record, as volume-copies would move it for these requests.
struct FakeRecord {
    book: Arc<Book>,
    asked: Mutex<Vec<Ask>>,
    answers: bool,
    /// An `add` goes unanswered for now.
    adds_wait: AtomicBool,
}

impl Asks for FakeRecord {
    async fn ask(&self, volume: &str, ask: &Ask, _epoch: u64) -> anyhow::Result<()> {
        self.asked.lock().unwrap().push(ask.clone());
        let waits = matches!(ask, Ask::Add { .. }) && self.adds_wait.load(Ordering::SeqCst);
        if !self.answers || waits {
            return Ok(());
        }
        let mut read = self.book.get(volume).unwrap();
        let r = &mut read.record;
        match ask {
            Ask::Open { start, .. } => {
                r.epoch += 1;
                r.holder = Some("node-a".to_owned());
                r.start = Some(Start {
                    number: *start,
                    machine: "node-a".to_owned(),
                });
            }
            Ask::Drop { copy, .. } => {
                r.current.remove(copy);
            }
            Ask::Add { copy, .. } => {
                r.current.insert(copy.clone());
            }
            Ask::Close { .. } => r.clean = true,
            _ => {}
        }
        r.generation += 1;
        self.book.read(volume, Some(read));
        Ok(())
    }
}

struct Anyone;
impl Caller for Anyone {
    fn is(&self, _: &str) -> bool {
        true
    }
}

/// node-b's keeper, over a socket pair instead of TLS.
struct FakeKeepers {
    theirs: Arc<Store>,
    down: AtomicBool,
}

impl Keepers for FakeKeepers {
    type Stream = UnixStream;
    fn session(
        &self,
        machine: &str,
        address: &str,
        volume: &str,
        copy: &str,
        ticket: Ticket,
    ) -> Result<PeerSession<UnixStream>, PeerError> {
        assert_eq!((machine, address), ("node-b", "10.0.0.2:7439"));
        if self.down.load(Ordering::SeqCst) {
            return Err(PeerError::Io(io::Error::other("down")));
        }
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let store = self.theirs.clone();
        std::thread::spawn(move || keeper::serve(&mut theirs, &Anyone, &*store));
        PeerSession::open(ours, volume, copy, ticket)
    }
}

struct Machines {
    disks: Arc<Disks<FakeRecord, FakeKeepers>>,
    record: Arc<FakeRecord>,
    keepers: Arc<FakeKeepers>,
    roots: (PathBuf, PathBuf),
    uid: u32,
    _runtime: tokio::runtime::Runtime,
}

impl Drop for Machines {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.roots.0);
        let _ = fs::remove_dir_all(&self.roots.1);
    }
}

/// node-a, where the VM runs, and node-b with the other copy; both copies
/// current, the newest start 3 on node-a, not yet opened.
fn machines(name: &str, answers: bool) -> Machines {
    let (a, b) = (scratch(&format!("{name}-a")), scratch(&format!("{name}-b")));
    let ours = Arc::new(
        Store::open(
            &a.join("copies"),
            &BTreeMap::new(),
            Box::new(|_, _, _| false),
        )
        .unwrap(),
    );
    let theirs = Arc::new(Store::open(&b, &BTreeMap::new(), Box::new(|_, _, _| true)).unwrap());
    let (ca, cb) = (
        ours.make("v1", LEN).unwrap(),
        theirs.make("v1", LEN).unwrap(),
    );
    let book = Arc::new(Book::default());
    book.read(
        "v1",
        Some(Read {
            record: Record {
                length: LEN,
                newest: Some(Start {
                    number: 3,
                    machine: "node-a".to_owned(),
                }),
                current: BTreeSet::from([ca.clone(), cb.clone()]),
                copies: BTreeMap::from([(ca, "node-a".to_owned()), (cb, "node-b".to_owned())]),
                ..Record::default()
            },
            peers: BTreeMap::from([("node-b".to_owned(), "10.0.0.2:7439".to_owned())]),
        }),
    );
    let record = Arc::new(FakeRecord {
        book: book.clone(),
        asked: Mutex::new(Vec::new()),
        answers,
        adds_wait: AtomicBool::new(false),
    });
    let keepers = Arc::new(FakeKeepers {
        theirs,
        down: AtomicBool::new(false),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut disks = Disks::new(
        "node-a".to_owned(),
        (book, ours),
        (record.clone(), keepers.clone()),
        runtime.handle().clone(),
        a.join("disks"),
    );
    disks.within = Duration::from_millis(300);
    disks.again = Duration::from_millis(20);
    let uid = fs::metadata(&a).unwrap().uid();
    Machines {
        disks: Arc::new(disks),
        record,
        keepers,
        roots: (a, b),
        uid,
        _runtime: runtime,
    }
}

impl Machines {
    fn ask(&self, start: u64) -> Reply {
        self.disks.answer(&Request::Open {
            volume: "v1".to_owned(),
            start,
            uid: self.uid,
        })
    }

    fn close(&self, start: u64) -> Reply {
        self.disks.answer(&Request::Close {
            volume: "v1".to_owned(),
            start,
        })
    }

    fn record(&self) -> Record {
        self.disks.book.get("v1").unwrap().record
    }

    fn asked(&self) -> Vec<&'static str> {
        let asked = self.record.asked.lock().unwrap();
        asked
            .iter()
            .map(|a| match a {
                Ask::Open { .. } => "open",
                Ask::Drop { .. } => "drop",
                Ask::Add { .. } => "add",
                Ask::Close { .. } => "close",
                _ => "other",
            })
            .collect()
    }

    fn bytes(&self, root: &Path, offset: u64) -> u8 {
        fs::read(root.join("volumes/v1.raw")).unwrap()[offset as usize]
    }
}

/// QEMU's side: the export by name, then a write and a flush.
fn write_through(socket: &Path, offset: u64, byte: u8) -> u32 {
    let mut s = UnixStream::connect(socket).unwrap();
    let mut greeting = [0u8; 18];
    s.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting[..8], b"NBDMAGIC");
    // Fixed newstyle, no zeroes; NBD_OPT_EXPORT_NAME "v1".
    s.write_all(&3u32.to_be_bytes()).unwrap();
    let mut option = 0x4948_4156_454f_5054u64.to_be_bytes().to_vec();
    option.extend_from_slice(&1u32.to_be_bytes());
    option.extend_from_slice(&2u32.to_be_bytes());
    option.extend_from_slice(b"v1");
    s.write_all(&option).unwrap();
    let mut export = [0u8; 10];
    s.read_exact(&mut export).unwrap();
    assert_eq!(u64::from_be_bytes(export[..8].try_into().unwrap()), LEN);
    let request = |command: u16, handle: u64, offset: u64, length: u32| {
        let mut r = 0x2560_9513u32.to_be_bytes().to_vec();
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&command.to_be_bytes());
        r.extend_from_slice(&handle.to_be_bytes());
        r.extend_from_slice(&offset.to_be_bytes());
        r.extend_from_slice(&length.to_be_bytes());
        r
    };
    let mut write = request(1, 1, offset, 4096);
    write.extend_from_slice(&[byte; 4096]);
    s.write_all(&write).unwrap();
    s.write_all(&request(3, 2, 0, 0)).unwrap();
    let mut error = 0;
    for handle in [1u64, 2] {
        let mut reply = [0u8; 16];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(u64::from_be_bytes(reply[8..].try_into().unwrap()), handle);
        error |= u32::from_be_bytes(reply[4..8].try_into().unwrap());
    }
    s.write_all(&request(2, 3, 0, 0)).unwrap();
    error
}

#[test]
fn a_disk_of_two_copies_is_offered_once_the_record_opens_it() {
    let m = machines("both", true);
    let Reply::Opened {
        socket,
        export,
        length,
    } = m.ask(3)
    else {
        panic!("not opened: {:?}", m.ask(3));
    };
    assert_eq!((export.as_str(), length), ("v1", LEN));
    assert_eq!(m.asked(), ["open"]);
    let record = m.disks.book.get("v1").unwrap().record;
    assert_eq!(
        (record.epoch, record.holder.as_deref()),
        (1, Some("node-a"))
    );
    // The same start again gets the same disk; another start doesn't.
    assert_eq!(m.ask(3), m.ask(3));
    assert_eq!(m.ask(4), refused(Reason::NotNewestStart));
    assert_eq!(m.ask(2), refused(Reason::Busy));
    assert_eq!(m.asked(), ["open"]);
    // A write reaches both copies before it is answered.
    assert_eq!(write_through(&socket, 8192, 0xab), 0);
    assert_eq!(m.bytes(&m.roots.0.join("copies"), 8192), 0xab);
    assert_eq!(m.bytes(&m.roots.1, 8192), 0xab);
    // QEMU connects again, as after a lost connection.
    assert_eq!(write_through(&socket, 0, 0xcd), 0);
    assert_eq!(m.bytes(&m.roots.1, 0), 0xcd);
}

#[test]
fn another_copy_that_does_not_answer_is_dropped_before_the_disk_is_offered() {
    let m = machines("drop", true);
    m.keepers.down.store(true, Ordering::SeqCst);
    let Reply::Opened { socket, .. } = m.ask(3) else {
        panic!("not opened");
    };
    assert_eq!(m.asked(), ["open", "drop"]);
    assert_eq!(m.disks.book.get("v1").unwrap().record.current.len(), 1);
    assert_eq!(write_through(&socket, 4096, 0x11), 0);
    assert_eq!(m.bytes(&m.roots.0.join("copies"), 4096), 0x11);
    assert_eq!(m.bytes(&m.roots.1, 4096), 0);
}

#[test]
fn a_disk_is_offered_only_for_the_newest_start_here_and_a_current_copy() {
    let m = machines("refused", true);
    assert_eq!(m.ask(2), refused(Reason::NotNewestStart));
    let unknown = Request::Open {
        volume: "v2".to_owned(),
        start: 3,
        uid: m.uid,
    };
    assert_eq!(m.disks.answer(&unknown), refused(Reason::NotCurrent));
    let mut read = m.disks.book.get("v1").unwrap();
    let ours = m.disks.store.copy_id("v1").unwrap().unwrap();
    read.record.current.remove(&ours);
    m.disks.book.read("v1", Some(read));
    assert_eq!(m.ask(3), refused(Reason::NotCurrent));
    assert!(m.asked().is_empty());
    // Nothing was held: the volume can be asked for again.
    assert!(!m.disks.holds("v1"));
}

#[test]
fn an_open_the_record_never_accepts_offers_nothing() {
    let m = machines("silent", false);
    assert_eq!(m.ask(3), refused(Reason::NotOpened));
    assert_eq!(m.asked(), ["open"]);
    assert!(!m.roots.0.join("disks").join("v1.3.nbd").exists());
}

#[test]
fn the_vm_driver_asks_with_a_line_of_json() {
    let m = machines("line", true);
    let (mut driver, service) = UnixStream::pair().unwrap();
    let disks = m.disks.clone();
    let answered = std::thread::spawn(move || answer(service, &disks));
    driver
        .write_all(
            format!(
                "{{\"open\":{{\"volume\":\"v1\",\"start\":2,\"uid\":{}}}}}\n",
                m.uid
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reply = String::new();
    BufReader::new(&driver).read_line(&mut reply).unwrap();
    answered.join().unwrap().unwrap();
    assert_eq!(
        serde_json::from_str::<Reply>(&reply).unwrap(),
        refused(Reason::NotNewestStart)
    );
    assert_eq!(reply.trim(), r#"{"refused":{"reason":"not-newest-start"}}"#);
    let (mut driver, service) = UnixStream::pair().unwrap();
    driver
        .write_all(b"{\"open\":{\"volume\":\"v1\"}}\n")
        .unwrap();
    assert!(answer(service, &m.disks).is_err());
}

/// Waits up to 10 s for `done`.
fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("never happened");
}

#[test]
fn a_dropped_copy_is_caught_up_and_added_once_its_keeper_answers() {
    let m = machines("catch-up", true);
    m.keepers.down.store(true, Ordering::SeqCst);
    let Reply::Opened { socket, .. } = m.ask(3) else {
        panic!("not opened");
    };
    // Written while the other copy is away: noted, here only.
    assert_eq!(write_through(&socket, 65536, 0x5a), 0);
    assert_eq!(m.bytes(&m.roots.1, 65536), 0);
    m.keepers.down.store(false, Ordering::SeqCst);
    until(|| m.record().current.len() == 2);
    assert_eq!(m.asked(), ["open", "drop", "add"]);
    assert_eq!(m.bytes(&m.roots.1, 65536), 0x5a);
    // Both count again: a new write reaches both before it is answered.
    until(|| write_through(&socket, 0, 0x77) == 0 && m.bytes(&m.roots.1, 0) == 0x77);
}

#[test]
fn a_close_flushes_both_copies_and_the_disk_is_no_longer_offered() {
    let m = machines("close", true);
    let Reply::Opened { socket, .. } = m.ask(3) else {
        panic!("not opened");
    };
    assert_eq!(write_through(&socket, 4096, 0x42), 0);
    assert_eq!(m.close(4), refused(Reason::Busy));
    assert_eq!(m.close(3), Reply::Closed);
    assert_eq!(m.asked(), ["open", "close"]);
    assert!(m.record().clean);
    assert!(!m.disks.holds("v1"));
    assert!(!socket.exists());
    // Closed already: the same answer, and nothing asked again.
    assert_eq!(m.close(3), Reply::Closed);
    assert_eq!(m.asked(), ["open", "close"]);
    // The next start opens it again, at a new epoch.
    let mut read = m.disks.book.get("v1").unwrap();
    read.record.newest = Some(Start {
        number: 4,
        machine: "node-a".to_owned(),
    });
    m.disks.book.read("v1", Some(read));
    assert!(matches!(m.ask(4), Reply::Opened { .. }));
    assert_eq!(m.record().epoch, 2);
}

/// An `add` the record hasn't answered may still be accepted, so nothing
/// written meanwhile is answered from this copy alone.
#[test]
fn a_write_waits_for_the_answer_to_an_add_however_long_it_takes() {
    let m = machines("late-add", true);
    m.keepers.down.store(true, Ordering::SeqCst);
    let Reply::Opened { socket, .. } = m.ask(3) else {
        panic!("not opened");
    };
    assert_eq!(write_through(&socket, 65536, 0x5a), 0);
    m.record.adds_wait.store(true, Ordering::SeqCst);
    m.keepers.down.store(false, Ordering::SeqCst);
    // Asked again and again, past the time an open has.
    until(|| m.asked().iter().filter(|a| **a == "add").count() > 20);
    let writing = std::thread::spawn(move || write_through(&socket, 0, 0x66));
    std::thread::sleep(Duration::from_millis(400));
    assert!(!writing.is_finished());
    m.record.adds_wait.store(false, Ordering::SeqCst);
    assert_eq!(writing.join().unwrap(), 0);
    assert_eq!(m.record().current.len(), 2);
    assert_eq!(m.bytes(&m.roots.0.join("copies"), 0), 0x66);
    assert_eq!(m.bytes(&m.roots.1, 0), 0x66);
}

/// The service restarts under a VM: the relay asks for the same start
/// before the volume's loop has read its entry or kept its copy.
#[test]
fn a_restarted_service_waits_for_the_entry_before_it_answers() {
    let m = machines("restart", true);
    assert!(matches!(m.ask(3), Reply::Opened { .. }));
    let read = m.disks.book.get("v1").unwrap();
    let book = Arc::new(Book::default());
    let store = Store::open(
        &m.roots.0.join("copies"),
        &BTreeMap::new(),
        Box::new(|_, _, _| false),
    )
    .unwrap();
    let record = Arc::new(FakeRecord {
        book: book.clone(),
        asked: Mutex::new(Vec::new()),
        answers: true,
        adds_wait: AtomicBool::new(false),
    });
    let mut again = Disks::new(
        "node-a".to_owned(),
        (book.clone(), Arc::new(store)),
        (record, m.keepers.clone()),
        m.disks.runtime.clone(),
        m.roots.0.join("again"),
    );
    again.within = Duration::from_millis(100);
    let again = Arc::new(again);
    let open = Request::Open {
        volume: "v1".to_owned(),
        start: 3,
        uid: m.uid,
    };
    // Not read in time: no word on the volume, so the relay asks again.
    assert_eq!(again.answer(&open), refused(Reason::NotOpened));
    let asking = std::thread::spawn({
        let (again, open) = (again.clone(), open.clone());
        move || again.answer(&open)
    });
    book.read("v1", Some(read));
    assert!(matches!(asking.join().unwrap(), Reply::Opened { .. }));
    assert_eq!(book.get("v1").unwrap().record.epoch, 2);
}

/// A VM driver that restarted has nothing to close; the VM's next start here
/// still gets its disk, and the older one's is over.
#[test]
fn a_newer_start_ends_an_older_one_that_was_never_closed() {
    let m = machines("newer", true);
    let Reply::Opened { socket: older, .. } = m.ask(3) else {
        panic!("not opened");
    };
    assert_eq!(write_through(&older, 4096, 0x42), 0);
    let mut read = m.disks.book.get("v1").unwrap();
    read.record.newest = Some(Start {
        number: 4,
        machine: "node-a".to_owned(),
    });
    m.disks.book.read("v1", Some(read));
    let Reply::Opened { socket, .. } = m.ask(4) else {
        panic!("not opened");
    };
    assert_eq!(m.asked(), ["open", "close", "open"]);
    assert!(!older.exists());
    assert_eq!(write_through(&socket, 8192, 0x43), 0);
    assert_eq!(m.bytes(&m.roots.1, 8192), 0x43);
}
