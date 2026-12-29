#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use std::io::{Read, Write};

use super::*;
use crate::book::Known;
use crate::boxes::tests::Shelf;
use crate::wire::{self, tests::nfs};
use nl_storage_box::Fail;

const LENGTH: u64 = 1 << 20;
const FILE: &str = "nl-0a1b2c3d-v1f.raw";

struct Bench {
    shelf: Arc<Shelf>,
    disks: Arc<Disks<Arc<Shelf>>>,
    uid: u32,
    dir: PathBuf,
}

impl Bench {
    fn new(name: &str, idle: Duration) -> Self {
        let dir = std::env::temp_dir().join(format!("nl-box-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let shelf = Arc::new(Shelf::default());
        shelf
            .files()
            .insert(FILE.to_owned(), vec![0; LENGTH as usize]);
        let mut disks = Disks::new(
            "a".to_owned(),
            Arc::new(Book::default()),
            Arc::new(shelf.clone()),
            dir.join("disks"),
        );
        disks.idle = idle;
        let uid = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata("/proc/self").unwrap().uid()
        };
        let bench = Self {
            shelf,
            disks: Arc::new(disks),
            uid,
            dir,
        };
        bench.know(|_| {});
        bench
    }

    /// The volume as the loop has it once it is settled, but for `change`.
    fn know(&self, change: impl FnOnce(&mut Known)) {
        self.disks.book.change("v1f", |k| {
            *k = Known {
                wanted: wire::wanted("v1", nfs(LENGTH).to_string().as_bytes()).ok(),
                held: true,
                found: Found::There(LENGTH),
            };
            change(k);
        });
    }

    fn open(&self, start: u64) -> Reply {
        self.disks.answer(&Request::Open {
            volume: "v1f".to_owned(),
            start,
            uid: self.uid,
        })
    }

    fn close(&self, start: u64) -> Reply {
        let volume = "v1f".to_owned();
        self.disks.answer(&Request::Close { volume, start })
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// QEMU's end, as much of it as is needed.
struct Client(UnixStream);

impl Client {
    fn connect(reply: &Reply) -> Self {
        let Reply::Opened {
            socket,
            export,
            length,
        } = reply
        else {
            panic!("{reply:?}");
        };
        let mut s = socket::connect(socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut hello = [0u8; 18];
        s.read_exact(&mut hello).unwrap();
        s.write_all(&3u32.to_be_bytes()).unwrap();
        // NBD_OPT_EXPORT_NAME.
        s.write_all(b"IHAVEOPT").unwrap();
        s.write_all(&1u32.to_be_bytes()).unwrap();
        s.write_all(&(export.len() as u32).to_be_bytes()).unwrap();
        s.write_all(export.as_bytes()).unwrap();
        let mut about = [0u8; 10];
        s.read_exact(&mut about).unwrap();
        assert_eq!(about[..8], length.to_be_bytes());
        Self(s)
    }

    fn ask(&mut self, command: u16, offset: u64, length: u32, data: &[u8]) {
        let mut r = 0x2560_9513u32.to_be_bytes().to_vec();
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&command.to_be_bytes());
        r.extend_from_slice(&9u64.to_be_bytes());
        r.extend_from_slice(&offset.to_be_bytes());
        r.extend_from_slice(&length.to_be_bytes());
        r.extend_from_slice(data);
        self.0.write_all(&r).unwrap();
    }

    fn answer(&mut self) -> std::io::Result<u32> {
        let mut head = [0u8; 16];
        self.0.read_exact(&mut head)?;
        Ok(u32::from_be_bytes([head[4], head[5], head[6], head[7]]))
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> u32 {
        self.ask(1, offset, data.len() as u32, data);
        self.answer().unwrap()
    }

    fn read(&mut self, offset: u64, n: u32) -> Vec<u8> {
        self.ask(0, offset, n, &[]);
        assert_eq!(self.answer().unwrap(), 0);
        let mut data = vec![0u8; n as usize];
        self.0.read_exact(&mut data).unwrap();
        data
    }
}

#[test]
fn a_disk_from_its_open_to_its_close() {
    let b = Bench::new("life", IDLE);
    let opened = b.open(7);
    let mut c = Client::connect(&opened);
    assert_eq!(c.write(4096, b"hello"), 0);
    assert_eq!(b.disks.open_here("v1f"), (true, None));
    // The relay connects again, and may ask again first.
    assert_eq!(b.open(7), opened);
    drop(c);
    let mut c = Client::connect(&opened);
    assert_eq!(c.read(4096, 5), b"hello");
    // Another start waits until this one is closed.
    assert_eq!(b.open(8), refused(Reason::Busy));
    assert_eq!(b.close(8), Reply::Closed);
    assert_eq!(b.disks.open_here("v1f"), (true, None));
    assert_eq!(b.close(7), Reply::Closed);
    assert_eq!(b.disks.open_here("v1f"), (false, None));
    assert_eq!(*b.shelf.flushes.lock().unwrap(), 1);
    assert_eq!(&b.shelf.files()[FILE][4096..4101], b"hello");
    assert!(c.answer().is_err());
    assert_eq!(std::fs::read_dir(b.dir.join("disks")).unwrap().count(), 0);
    // Closed twice, as after an answer that got lost, and opened again.
    assert_eq!(b.close(7), Reply::Closed);
    Client::connect(&b.open(7));
}

#[test]
fn who_gets_no_disk() {
    let b = Bench::new("no", IDLE);
    let no = |r| refused(r);
    assert_eq!(b.open(6), no(Reason::NotNewestStart));
    b.know(|k| k.held = false);
    assert_eq!(b.open(7), no(Reason::NotOpened));
    b.know(|k| k.found = Found::Unknown);
    assert_eq!(b.open(7), no(Reason::NotOpened));
    b.know(|k| k.found = Found::There(LENGTH - 512));
    assert_eq!(b.open(7), no(Reason::NotOpened));
    b.know(|k| k.wanted.as_mut().unwrap().host = "b".to_owned());
    assert_eq!(b.open(7), no(Reason::Unknown));
    b.know(|k| k.wanted.as_mut().unwrap().deleting = true);
    assert_eq!(b.open(7), no(Reason::Unknown));
    b.know(|k| k.wanted.as_mut().unwrap().vm = None);
    assert_eq!(b.open(7), no(Reason::NotNewestStart));
    b.disks.book.forget("v1f");
    assert_eq!(b.open(7), no(Reason::Unknown));
    b.know(|_| {});
    *b.shelf.says.lock().unwrap() = Some(Fail::Away("off".to_owned()));
    assert_eq!(b.open(7), no(Reason::Failed));
    assert_eq!(b.disks.open_here("v1f"), (false, None));
    // A connection by another user gets nothing.
    *b.shelf.says.lock().unwrap() = None;
    let Reply::Opened { socket, .. } = b.disks.answer(&Request::Open {
        volume: "v1f".to_owned(),
        start: 7,
        uid: b.uid + 1,
    }) else {
        panic!();
    };
    let mut s = socket::connect(&socket).unwrap();
    assert_eq!(s.read(&mut [0; 8]).unwrap(), 0);
}

/// A box that is away makes the guest wait, and the disk says for what. The
/// guest's write is there once the box is back.
#[test]
fn a_box_that_is_away() {
    let b = Bench::new("away", IDLE);
    let mut c = Client::connect(&b.open(7));
    *b.shelf.says.lock().unwrap() = Some(Fail::Away("pulled the plug".to_owned()));
    c.ask(1, 0, 4, b"late");
    let waits = loop {
        if let (true, Some(waits)) = b.disks.open_here("v1f") {
            break waits;
        }
        std::thread::sleep(LOOK);
    };
    assert!(waits.contains("pulled the plug"), "{waits}");
    *b.shelf.says.lock().unwrap() = None;
    assert_eq!(c.answer().unwrap(), 0);
    assert_eq!(&b.shelf.files()[FILE][..4], b"late");
    assert_eq!(b.disks.open_here("v1f"), (true, None));
}

/// Another machine holds the volume: what this one hasn't written stays so,
/// however long the box is away.
#[test]
fn a_disk_that_is_taken_away() {
    let b = Bench::new("taken", IDLE);
    let mut c = Client::connect(&b.open(7));
    *b.shelf.says.lock().unwrap() = Some(Fail::Away("off".to_owned()));
    c.ask(1, 0, 4, b"late");
    while b.disks.open_here("v1f").1.is_none() {
        std::thread::sleep(LOOK);
    }
    b.disks.drop_now("v1f");
    while b.disks.open_here("v1f").0 {
        std::thread::sleep(LOOK);
    }
    *b.shelf.says.lock().unwrap() = None;
    assert_eq!(&b.shelf.files()[FILE][..4], &[0; 4]);
}

#[test]
fn a_disk_nobody_is_connected_to() {
    let b = Bench::new("idle", Duration::from_millis(100));
    let mut c = Client::connect(&b.open(7));
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(c.write(0, b"x"), 0);
    drop(c);
    while b.disks.open_here("v1f").0 {
        std::thread::sleep(LOOK);
    }
    assert_eq!(*b.shelf.flushes.lock().unwrap(), 1);
}

/// The words are nl-storage-replicated's, which the relay and the VM driver
/// speak, over the socket.
#[test]
fn asked_over_the_socket() {
    let b = Bench::new("socket", IDLE);
    let at = b.dir.join("attach");
    let door = door(&at).unwrap();
    let (disks, uid) = (b.disks.clone(), b.uid);
    std::thread::spawn(move || serve(&door, uid, &disks));
    let ask = |line: &str| {
        let mut s = socket::connect(&at).unwrap();
        s.write_all(line.as_bytes()).unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        said
    };
    let open = format!("{{\"open\": {{\"volume\": \"v1f\", \"start\": 7, \"uid\": {uid}}}}}\n");
    let said: serde_json::Value = serde_json::from_str(&ask(&open)).unwrap();
    let socket = b.dir.join("disks/v1f.7.nbd");
    assert_eq!(
        said,
        serde_json::json!({"opened": {"socket": socket, "export": "v1f", "length": LENGTH}})
    );
    assert_eq!(
        ask("{\"close\": {\"volume\": \"v1f\", \"start\": 7}}\n"),
        "\"closed\"\n"
    );
    assert_eq!(
        ask("{\"open\": {\"volume\": \"v9\", \"start\": 7, \"uid\": 1}}\n"),
        "{\"refused\":{\"reason\":\"unknown\"}}\n"
    );
    assert_eq!(ask("nonsense\n"), "");
}

#[test]
fn a_fenced_disk_stops_offering_without_flushing() {
    let b = Bench::new("fenced", IDLE);
    let opened = b.open(7);
    let mut c = Client::connect(&opened);
    assert_eq!(c.write(0, b"old-host"), 0);

    // Another machine takes over at epoch 8 on the storage box.
    b.shelf.epochs.lock().unwrap().insert(FILE.to_owned(), 8);

    // Stale host's write gets ESHUTDOWN because the box fenced epoch 7.
    assert_eq!(c.write(0, b"stale!!"), nbd::ESHUTDOWN);
    drop(c);

    // The offer exits on its own without flushing stale writes.
    while b.disks.open_here("v1f").0 {
        std::thread::sleep(LOOK);
    }
    assert_eq!(*b.shelf.flushes.lock().unwrap(), 0);
    // Re-opening at stale epoch 7 fails immediately.
    assert_eq!(b.open(7), refused(Reason::Failed));
}
