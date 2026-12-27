#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::os::unix::fs::MetadataExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use nl_storage_replicated::nbd::{self, Disk};
use nl_storage_replicated::relay::negotiate_client;

use super::*;

const LEN: u64 = 1 << 20;

struct Mem(Arc<Mutex<Vec<u8>>>);

impl Disk for Mem {
    fn length(&self) -> u64 {
        LEN
    }
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        let b = self.0.lock().unwrap();
        data.copy_from_slice(&b[offset as usize..offset as usize + data.len()]);
        Ok(())
    }
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
        self.0.lock().unwrap()[offset as usize..offset as usize + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
        self.0.lock().unwrap()[offset as usize..(offset + length) as usize].fill(0);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), u32> {
        Ok(())
    }
}

/// nl-storage-replicated as the relay sees it. Each open binds a new NBD
/// socket (as a restarted service would), and `restart` takes the current
/// one away with its connection, as a crash does.
struct Service {
    dir: PathBuf,
    opens: AtomicUsize,
    asked: Mutex<Vec<Request>>,
    bytes: Arc<Mutex<Vec<u8>>>,
    live: Mutex<Option<(PathBuf, Vec<UnixStream>)>>,
    /// It can't listen, as `nl-storage-box` can't.
    doors: bool,
}

/// The connections that come to `path`, one at each call.
fn coming(path: &Path, doors: bool) -> Box<dyn FnMut() -> io::Result<UnixStream> + Send> {
    if doors {
        let door = socket::door(path).unwrap();
        let me = std::fs::metadata(path).unwrap().uid();
        return Box::new(move || Ok(socket::taken_from(&door, me)?.unwrap()));
    }
    let listener = UnixListener::bind(path).unwrap();
    Box::new(move || Ok(listener.accept()?.0))
}

impl Service {
    fn start(dir: &Path, doors: bool) -> (Arc<Service>, PathBuf) {
        let s = Arc::new(Service {
            dir: dir.to_owned(),
            opens: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
            bytes: Arc::new(Mutex::new(vec![0; LEN as usize])),
            live: Mutex::new(None),
            doors,
        });
        let attach = dir.join("service");
        let mut next = coming(&attach, doors);
        let me = s.clone();
        std::thread::spawn(move || {
            loop {
                let conn = next().unwrap();
                let mut line = String::new();
                BufReader::new(&conn).read_line(&mut line).unwrap();
                let request: Request = serde_json::from_str(&line).unwrap();
                me.asked.lock().unwrap().push(request.clone());
                let reply = match request {
                    Request::Open { .. } => me.open(),
                    Request::Close { .. } => Reply::Closed,
                };
                (&conn)
                    .write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes())
                    .unwrap();
            }
        });
        (s, attach)
    }

    fn open(self: &Arc<Self>) -> Reply {
        let mut live = self.live.lock().unwrap();
        if let Some((path, _)) = live.as_ref() {
            return Reply::Opened {
                socket: path.clone(),
                export: "v1".to_owned(),
                length: LEN,
            };
        }
        let n = self.opens.fetch_add(1, Ordering::SeqCst);
        let path = self.dir.join(format!("nbd-{n}"));
        let mut next = coming(&path, self.doors);
        *live = Some((path.clone(), Vec::new()));
        let (me, this) = (self.clone(), path.clone());
        std::thread::spawn(move || {
            loop {
                let Ok(mut conn) = next() else { return };
                // A connection that got in as the socket went is gone too.
                match me.live.lock().unwrap().as_mut() {
                    Some((p, conns)) if *p == this => conns.push(conn.try_clone().unwrap()),
                    _ => {
                        let _ = conn.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                }
                let mut disk = Mem(me.bytes.clone());
                std::thread::spawn(move || {
                    if nbd::negotiate(&mut conn, "v1", LEN).is_ok() {
                        nbd::transmit(&mut conn, &mut disk);
                    }
                });
            }
        });
        Reply::Opened {
            socket: path,
            export: "v1".to_owned(),
            length: LEN,
        }
    }

    /// A crash: the socket and every connection on it go.
    fn restart(&self) {
        if let Some((path, conns)) = self.live.lock().unwrap().take() {
            for c in conns {
                let _ = c.shutdown(std::net::Shutdown::Both);
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-front-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(qemu: &mut UnixStream, handle: u64, offset: u64, byte: u8) -> u32 {
    let mut r = 0x2560_9513u32.to_be_bytes().to_vec();
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&handle.to_be_bytes());
    r.extend_from_slice(&offset.to_be_bytes());
    r.extend_from_slice(&4096u32.to_be_bytes());
    r.extend_from_slice(&[byte; 4096]);
    qemu.write_all(&r).unwrap();
    let mut reply = [0u8; 16];
    qemu.read_exact(&mut reply).unwrap();
    u32::from_be_bytes([reply[4], reply[5], reply[6], reply[7]])
}

/// The VM driver opens through the relay; the service restarts twice
/// under it; every write is answered and there, and the relay asked the
/// service to open the volume again each time, as its own uid.
#[test]
fn a_vms_disk_goes_on_through_restarts_of_the_service() {
    goes_on("restarts", false);
}

/// The same with a service that has its connections brought to it.
#[test]
fn a_vms_disk_goes_on_through_restarts_of_a_service_that_cant_listen() {
    goes_on("doors", true);
}

fn goes_on(name: &str, doors: bool) {
    let dir = scratch(name);
    let (service, attach) = Service::start(&dir, doors);
    let uid = std::fs::metadata(&dir).unwrap().uid();
    let front = Arc::new(Front::new(attach, dir.join("relay"), uid));
    let open = Request::Open {
        volume: "v1".to_owned(),
        start: 3,
        uid,
    };
    let Reply::Opened {
        socket,
        export,
        length,
    } = front.answer(&open)
    else {
        panic!("not opened");
    };
    assert_eq!((export.as_str(), length), ("v1", LEN));
    assert_eq!(socket, dir.join("relay").join("v1.3.nbd"));
    // The same start again: the same socket, nothing asked again.
    assert!(matches!(front.answer(&open), Reply::Opened { socket: s, .. } if s == socket));
    let mut qemu = UnixStream::connect(&socket).unwrap();
    assert_eq!(negotiate_client(&mut qemu, "v1").unwrap().0, LEN);
    for round in 0..3u64 {
        for i in 0..4u64 {
            let n = round * 4 + i;
            assert_eq!(write(&mut qemu, n, n * 4096, n as u8 + 1), 0);
        }
        service.restart();
    }
    assert_eq!(write(&mut qemu, 99, 0, 0x55), 0);
    let bytes = service.bytes.lock().unwrap().clone();
    for n in 1..12u64 {
        assert_eq!(bytes[(n * 4096) as usize], n as u8 + 1, "block {n}");
    }
    assert_eq!(bytes[0], 0x55);
    assert_eq!(service.opens.load(Ordering::SeqCst), 4);
    for asked in service.asked.lock().unwrap().iter() {
        assert!(matches!(asked, Request::Open { uid: u, .. } if *u == uid));
    }
    // A close goes on to the service, and the disk is offered no more.
    let close = Request::Close {
        volume: "v1".to_owned(),
        start: 3,
    };
    assert_eq!(front.answer(&close), Reply::Closed);
    assert!(!socket.exists());
    assert!(matches!(
        service.asked.lock().unwrap().last(),
        Some(Request::Close { .. })
    ));
    let _ = std::fs::remove_dir_all(dir);
}

/// A refusal from the service comes back as it is, and nothing is offered.
#[test]
fn a_refusal_from_the_service_is_passed_back() {
    let dir = scratch("refused");
    let attach = dir.join("service");
    let l = UnixListener::bind(&attach).unwrap();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let conn = conn.unwrap();
            let mut line = String::new();
            BufReader::new(&conn).read_line(&mut line).unwrap();
            (&conn)
                .write_all(b"{\"refused\":{\"reason\":\"not-newest-start\"}}\n")
                .unwrap();
        }
    });
    let front = Arc::new(Front::new(attach, dir.join("relay"), 1));
    let open = Request::Open {
        volume: "v1".to_owned(),
        start: 2,
        uid: 1,
    };
    assert_eq!(
        front.answer(&open),
        Reply::Refused {
            reason: Reason::NotNewestStart
        }
    );
    assert!(front.held().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}
