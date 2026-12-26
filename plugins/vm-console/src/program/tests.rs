#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::*;
use crate::driver::{self, Host};
use crate::service::{Driver, Event};
use crate::session::{Ended, In, Out, Record, SessionId};
use crate::wire::{Reason, Request, Which};

fn args(a: &[&str]) -> Result<Args, String> {
    Args::parse(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
}

#[test]
fn the_flags_have_defaults_and_each_is_taken_once() {
    assert_eq!(
        args(&[]).unwrap(),
        Args {
            socket: PathBuf::from("/run/ninelives/vm-driver/console"),
            namespace: "system".to_owned(),
        }
    );
    let a = args(&[
        "--socket",
        "/run/ninelives/vm-qemu/console",
        "--namespace",
        "plg-vm",
    ]);
    assert_eq!(
        a.unwrap(),
        Args {
            socket: PathBuf::from("/run/ninelives/vm-qemu/console"),
            namespace: "plg-vm".to_owned(),
        }
    );
    assert!(args(&["--socket"]).unwrap_err().contains("needs a value"));
    assert!(
        args(&["--socket", "/a", "--socket", "/b"])
            .unwrap_err()
            .contains("twice")
    );
    assert!(
        args(&["--listen", "0.0.0.0:5901"])
            .unwrap_err()
            .contains("unknown")
    );
    assert!(
        args(&["--socket", "console"])
            .unwrap_err()
            .contains("absolute")
    );
    for bad in ["", "-x", "a/b", "a*", &"n".repeat(129)] {
        assert!(args(&["--namespace", bad]).is_err(), "{bad:?}");
    }
}

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| map.get(k).cloned()
}

const ENV: [(&str, &str); 6] = [
    ("FELIXD_NODE_ID", "compute-1"),
    ("FELIX_BROKERS", "10.0.0.2:5000, broker.example:5000"),
    ("FELIX_SERVER_NAME", "felix.example"),
    ("FELIX_AUTH_TENANT", "t1"),
    (
        "FELIX_AUTH_TOKEN_FILE",
        "/var/lib/ninelives/credentials/vm-console/token.jwt",
    ),
    ("FELIX_CA_FILE", "/var/lib/ninelives/trust/cluster.pem"),
];

#[test]
fn the_environment_names_the_machine_and_how_to_reach_felix() {
    let s = Settings::from_env(env(&ENV)).unwrap();
    assert_eq!(s.machine, "compute-1");
    assert_eq!(s.brokers, ["10.0.0.2:5000", "broker.example:5000"]);
    assert_eq!(s.tenant, "t1");
    assert!(s.identity.is_none());

    let mut with = ENV.to_vec();
    with.push(("FELIX_CLIENT_CERT_FILE", "/c.pem"));
    with.push(("FELIX_CLIENT_KEY_FILE", "/c.key"));
    let s = Settings::from_env(env(&with)).unwrap();
    assert_eq!(
        s.identity,
        Some((PathBuf::from("/c.pem"), PathBuf::from("/c.key")))
    );

    let mut half = ENV.to_vec();
    half.push(("FELIX_CLIENT_CERT_FILE", "/c.pem"));
    assert!(
        Settings::from_env(env(&half))
            .unwrap_err()
            .contains("need each other")
    );
    for missing in ENV.map(|(k, _)| k) {
        let without: Vec<_> = ENV.iter().copied().filter(|(k, _)| *k != missing).collect();
        assert_eq!(
            Settings::from_env(env(&without)).unwrap_err(),
            format!("{missing} is not set")
        );
        let empty: Vec<_> = ENV
            .iter()
            .map(|(k, v)| if *k == missing { (*k, "") } else { (*k, *v) })
            .collect();
        assert!(Settings::from_env(env(&empty)).is_err());
    }
    let long = "m".repeat(256);
    for bad in [long.as_str(), "a\nb"] {
        let mut e = ENV.to_vec();
        e[0] = ("FELIXD_NODE_ID", bad);
        assert!(Settings::from_env(env(&e)).is_err());
    }
    let mut e = ENV.to_vec();
    e[1] = ("FELIX_BROKERS", "10.0.0.2:5000,");
    assert!(Settings::from_env(env(&e)).is_err());
}

#[test]
fn consoles_are_off_unless_the_cluster_turns_them_on() {
    // Off with nothing set, and Felix's settings are not even read.
    assert_eq!(Start::from_env(env(&[])).unwrap(), Start::Off);
    assert_eq!(Start::from_env(env(&ENV)).unwrap(), Start::Off);
    for off in ["", "off"] {
        let mut e = ENV.to_vec();
        e.push((SWITCH, off));
        assert_eq!(Start::from_env(env(&e)).unwrap(), Start::Off, "{off:?}");
        assert_eq!(Start::from_env(env(&[(SWITCH, off)])).unwrap(), Start::Off);
    }
    // On only as `on`, and then with Felix's settings.
    let mut on = ENV.to_vec();
    on.push((SWITCH, "on"));
    assert_eq!(
        Start::from_env(env(&on)).unwrap(),
        Start::On(Settings::from_env(env(&ENV)).unwrap())
    );
    assert_eq!(
        Start::from_env(env(&[(SWITCH, "on")])).unwrap_err(),
        "FELIXD_NODE_ID is not set"
    );
    // Anything else is refused, never read as on.
    for bad in ["ON", "On", "yes", "true", "1", " on", "on "] {
        let mut e = ENV.to_vec();
        e.push((SWITCH, bad));
        assert_eq!(
            Start::from_env(env(&e)).unwrap_err(),
            "NINELIVES_VM_CONSOLES is on or off",
            "{bad:?}"
        );
    }
}

/// Felix's streams, faked: the test writes a VM's `in` through the sender
/// the proxy's watch left, and sees every record and `out` message in the
/// order the proxy wrote them.
#[derive(Default)]
struct Felix {
    /// What the sessions stream holds at the start; `None` reads fail.
    history: Mutex<Option<Vec<Vec<u8>>>>,
    reads: AtomicUsize,
    inputs: Mutex<BTreeMap<String, mpsc::Sender<Event>>>,
    written: Mutex<Vec<Written>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Written {
    Record(Record),
    Out(String, Out),
}

impl Felix {
    fn written(&self) -> Vec<Written> {
        self.written.lock().unwrap().clone()
    }

    fn input(&self, vm: &str) -> Option<mpsc::Sender<Event>> {
        self.inputs.lock().unwrap().get(vm).cloned()
    }
}

impl History for Felix {
    async fn sessions(&self) -> Result<Vec<Vec<u8>>, String> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let mut history = self.history.lock().unwrap();
        // Fails once, then reads.
        match history.take() {
            Some(records) => Ok(records),
            None => {
                *history = Some(Vec::new());
                Err("not_found".to_owned())
            }
        }
    }
}

impl Bus for Felix {
    fn watch(&self, vm: String, events: mpsc::Sender<Event>) -> JoinHandle<()> {
        self.inputs.lock().unwrap().insert(vm, events);
        tokio::spawn(std::future::pending())
    }

    async fn record(&self, record: Record) -> Result<(), String> {
        self.written.lock().unwrap().push(Written::Record(record));
        Ok(())
    }

    async fn publish(&self, vm: String, message: Out) -> Result<(), String> {
        self.written.lock().unwrap().push(Written::Out(vm, message));
        Ok(())
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-vm-console-program-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The VM driver's side, faked only in which VMs run: `web-1`'s serial
/// console is a connection to a fake QEMU's listening socket, as the real
/// driver's is to QEMU's; `stopping-1` is listed but refused.
struct FakeDriver {
    qemu: PathBuf,
}

impl Host for FakeDriver {
    fn console(&self, request: &Request) -> Result<OwnedFd, Reason> {
        match (request.vm.as_str(), request.which) {
            ("web-1", Which::Serial) => {
                driver::connect_serial(&self.qemu).map_err(|_| Reason::Failed)
            }
            _ => Err(Reason::NotRunning),
        }
    }

    fn running(&self) -> Vec<String> {
        vec!["stopping-1".to_owned(), "web-1".to_owned()]
    }
}

/// This process's uid: the owner of a directory it just made.
fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    let dir = TempDir::new();
    std::fs::metadata(&dir.0).unwrap().uid()
}

/// Serves the driver's console socket at `socket` on a thread, as the VM
/// driver does, for this process's uid.
fn driver(socket: &std::path::Path, qemu: PathBuf) {
    let listener = driver::listen(socket).unwrap();
    let uid = uid();
    std::thread::spawn(move || {
        let host = FakeDriver { qemu };
        while driver::serve_one(&listener, uid, &host).is_ok() {}
    });
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(t) = f() {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

fn open(session: SessionId, machine: &str, principal: &[u8]) -> Vec<u8> {
    Record::Open {
        session,
        machine: machine.to_owned(),
        vm: "web-1".to_owned(),
        which: Which::Serial,
        principal: principal.to_vec(),
        at_ms: 1,
    }
    .encode()
}

fn input(who: &[u8], message: &In) -> Event {
    Event::Input {
        vm: "web-1".to_owned(),
        publisher: Some(who.to_vec()),
        bytes: message.encode(),
    }
}

const OLD: SessionId = [1; 16];
const ELSEWHERE: SessionId = [2; 16];
const S: SessionId = [9; 16];
const REFUSED: SessionId = [5; 16];

#[tokio::test(flavor = "multi_thread")]
async fn the_program_closes_old_sessions_then_carries_a_serial_console_over_felix() {
    let dir = TempDir::new();
    let qemu_path = dir.0.join("web-1.console.sock");
    let qemu = UnixListener::bind(&qemu_path).unwrap();
    let socket = dir.0.join("console");
    driver(&socket, qemu_path);

    let felix = Arc::new(Felix::default());
    *felix.history.lock().unwrap() = Some(vec![
        open(OLD, "compute-1", b"user:old"),
        open(ELSEWHERE, "compute-2", b"user:old"),
    ]);
    let program = tokio::spawn({
        let felix = Arc::clone(&felix);
        async move {
            serve(
                felix,
                Arc::new(Driver(socket)),
                "compute-1",
                Box::new(|| 2_000),
                Duration::from_millis(50),
                |_| {},
            )
            .await;
        }
    });

    // The old session of this machine is closed before anything is served;
    // another machine's is that machine's to close.
    let ana = until("web-1 is watched", || felix.input("web-1")).await;
    assert_eq!(
        felix.written(),
        [Written::Record(Record::Close {
            session: OLD,
            machine: "compute-1".to_owned(),
            why: Ended::Restart,
            at_ms: 2_000,
        })]
    );
    assert!(felix.input("stopping-1").is_some());

    // Open: the record with Felix's stamp, then the console, then `opened`.
    ana.send(input(
        b"user:ana",
        &In::Open {
            session: S,
            which: Which::Serial,
        },
    ))
    .await
    .unwrap();
    let opened = Written::Out("web-1".to_owned(), Out::Opened { session: S });
    until("opened", || felix.written().contains(&opened).then_some(())).await;
    let written = felix.written();
    assert_eq!(written[1], Written::Record(Decode::open(S, b"user:ana")));
    assert_eq!(written[2], opened);
    let (mut guest, _) = tokio::task::spawn_blocking(move || qemu.accept().unwrap())
        .await
        .unwrap();
    guest
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Bytes both ways; another principal's are dropped (C2).
    ana.send(input(
        b"user:eve",
        &In::Data {
            session: S,
            bytes: b"evil\r".to_vec(),
        },
    ))
    .await
    .unwrap();
    ana.send(input(
        b"user:ana",
        &In::Data {
            session: S,
            bytes: b"root\r".to_vec(),
        },
    ))
    .await
    .unwrap();
    let mut typed = [0u8; 5];
    guest.read_exact(&mut typed).unwrap();
    assert_eq!(&typed, b"root\r");
    guest.write_all(b"login: ").unwrap();
    let shown = Written::Out(
        "web-1".to_owned(),
        Out::Data {
            session: S,
            bytes: b"login: ".to_vec(),
        },
    );
    until("the guest's bytes", || {
        felix.written().contains(&shown).then_some(())
    })
    .await;

    // Close: the record before `closed`, and the guest sees the end.
    ana.send(input(b"user:ana", &In::Close { session: S }))
        .await
        .unwrap();
    let closed = Written::Out(
        "web-1".to_owned(),
        Out::Closed {
            session: S,
            why: Ended::Closed,
        },
    );
    until("closed", || felix.written().contains(&closed).then_some(())).await;
    let written = felix.written();
    let at = written.iter().position(|w| *w == closed).unwrap();
    assert_eq!(
        written[at - 1],
        Written::Record(Record::Close {
            session: S,
            machine: "compute-1".to_owned(),
            why: Ended::Closed,
            at_ms: 2_000,
        })
    );
    let rest = tokio::task::spawn_blocking(move || {
        let mut rest = Vec::new();
        let _ = guest.read_to_end(&mut rest);
        rest
    })
    .await
    .unwrap();
    assert_eq!(rest, b"", "eve's bytes never reach the guest");

    // A VM the driver lists but will not hand over: the session fails, with
    // its open and close on the record.
    let other = until("stopping-1 is watched", || felix.input("stopping-1")).await;
    other
        .send(Event::Input {
            vm: "stopping-1".to_owned(),
            publisher: Some(b"user:ana".to_vec()),
            bytes: In::Open {
                session: REFUSED,
                which: Which::Screen,
            }
            .encode(),
        })
        .await
        .unwrap();
    let failed = Written::Out(
        "stopping-1".to_owned(),
        Out::Closed {
            session: REFUSED,
            why: Ended::Failed,
        },
    );
    until("refused", || {
        felix.written().contains(&failed).then_some(())
    })
    .await;
    let records: Vec<Record> = felix
        .written()
        .into_iter()
        .filter_map(|w| match w {
            Written::Record(r) if *r.session() == REFUSED => Some(r),
            _ => None,
        })
        .collect();
    assert!(matches!(
        records.as_slice(),
        [
            Record::Open {
                which: Which::Screen,
                ..
            },
            Record::Close {
                why: Ended::Failed,
                ..
            }
        ]
    ));
    program.abort();
}

/// What a session record reads as, built the way the proxy writes it.
struct Decode;

impl Decode {
    fn open(session: SessionId, principal: &[u8]) -> Record {
        Record::Open {
            session,
            machine: "compute-1".to_owned(),
            vm: "web-1".to_owned(),
            which: Which::Serial,
            principal: principal.to_vec(),
            at_ms: 2_000,
        }
    }
}

/// Nothing runs here; only the start is looked at.
struct NoVms;

impl Consoles for NoVms {
    fn running(&self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn ask(&self, _: &str, _: Which) -> Result<OwnedFd, String> {
        Err("not running".to_owned())
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_that_cannot_read_the_records_serves_nothing_until_it_can() {
    let felix = Arc::new(Felix::default());
    let said = Arc::new(Mutex::new(Vec::<String>::new()));
    let program = tokio::spawn({
        let felix = Arc::clone(&felix);
        let said = Arc::clone(&said);
        async move {
            serve(
                felix,
                Arc::new(NoVms),
                "compute-1",
                Box::new(|| 2_000),
                Duration::from_secs(5),
                move |line| said.lock().unwrap().push(line.to_owned()),
            )
            .await;
        }
    });
    tokio::time::sleep(AGAIN / 2).await;
    assert_eq!(felix.reads.load(Ordering::Relaxed), 1);
    assert!(said.lock().unwrap()[0].contains("trying again"));
    tokio::time::sleep(AGAIN).await;
    assert_eq!(felix.reads.load(Ordering::Relaxed), 2);
    assert!(said.lock().unwrap()[1].contains("closed 0 sessions"));
    program.abort();
}
