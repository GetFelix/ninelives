//! All of it but Felix, in a network namespace with real ports: the program
//! loaded and given its names, net-bridge's helper attaching it to each port it
//! makes, the ports found by their cards' MACs, and frames between two guests.
//! It needs root, and skips without.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use nl_net_bridge::devices::Netlink;
use nl_net_bridge::names::{Mac, Network};
use nl_vm_rules::bpf::{Loaded, PORTS, Ports};
use nl_vm_rules_service::keep::settle;
use nl_vm_rules_service::read::Vm;
use nl_vm_rules_service::{cards, record};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::thread::UnshareFlags;

const WEB: [u8; 6] = [2, 0x4e, 0, 0, 0, 1];
const DB: [u8; 6] = [2, 0x4e, 0, 0, 0, 2];

/// A guest's card, with the header that QEMU has before each frame.
struct Card(File);

const HEADER: usize = 10;

impl Card {
    fn new(tap: OwnedFd) -> Self {
        fcntl_setfl(&tap, fcntl_getfl(&tap).unwrap() | OFlags::NONBLOCK).unwrap();
        Self(tap.into())
    }

    fn send(&mut self, frame: &[u8]) {
        let mut out = vec![0; HEADER];
        out.extend(frame);
        self.0.write_all(&out).unwrap();
    }

    /// Whether `frame` comes, among whatever else does.
    fn gets(&mut self, frame: &[u8]) -> bool {
        let end = Instant::now() + Duration::from_millis(200);
        let mut room = [0; 2048];
        while Instant::now() < end {
            match self.0.read(&mut room) {
                Ok(n) if room[HEADER..n] == *frame => return true,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
        false
    }
}

/// A TCP segment from one card's address, 10.20.0.<n>, to the other's.
fn segment(from: ([u8; 6], u8, u16), to: ([u8; 6], u8, u16), flags: u8) -> Vec<u8> {
    let mut out = [to.0, from.0].concat();
    out.extend([0x08, 0, 0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0]);
    out.extend([10, 20, 0, from.1, 10, 20, 0, to.1]);
    // A host with br_netfilter looks at the header's checksum.
    let words = out[14..].chunks(2);
    let sum: u32 = words.map(|w| u32::from(w[0]) << 8 | u32::from(w[1])).sum();
    let sum = !u16::try_from((sum & 0xffff) + (sum >> 16)).unwrap();
    out[24..26].copy_from_slice(&sum.to_be_bytes());
    out.extend(from.2.to_be_bytes());
    out.extend(to.2.to_be_bytes());
    out.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    out
}

fn vm(at: u64, record: &str) -> Vm {
    let networks = BTreeMap::new();
    let cards = record::cards(record.as_bytes()).unwrap();
    let cards = cards
        .iter()
        .map(|card| (card.mac, record::held(card, &networks).unwrap()));
    Vm {
        at,
        cards: cards.collect(),
    }
}

/// In namespaces of its own, or nothing where it may make none.
fn apart(f: impl FnOnce() + Send + 'static) {
    let run = move || {
        let flags = UnshareFlags::NEWNET | UnshareFlags::NEWNS;
        #[allow(unsafe_code)]
        // SAFETY: the thread is new and ends with the test; nothing else of
        // the process relies on it sharing either namespace.
        let made = unsafe { rustix::thread::unshare_unsafe(flags) };
        if let Err(e) = made {
            eprintln!("skipped, for it needs root: {e}");
            assert!(std::env::var_os("CI").is_none(), "CI runs it as root");
            return;
        }
        let private = ["--make-rprivate", "/"];
        assert!(
            Command::new("mount")
                .args(private)
                .status()
                .unwrap()
                .success()
        );
        f();
    };
    std::thread::spawn(run).join().unwrap();
}

#[test]
fn two_guests_are_held_to_their_rules() {
    apart(|| {
        let dir = std::env::temp_dir().join(format!("nl-vm-rules-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mounted = Command::new("mount")
            .args(["-t", "bpf", "-o", "mode=02750", "bpf"])
            .arg(&dir)
            .status();
        assert!(mounted.unwrap().success());
        held(&dir);
        assert!(Command::new("umount").arg(&dir).status().unwrap().success());
        fs::remove_dir(&dir).unwrap();
    });
}

fn held(dir: &Path) {
    let loaded = Loaded::load().unwrap();
    loaded.pin(dir).unwrap();
    for program in ["from-guest", "to-guest"] {
        fs::set_permissions(dir.join(program), Permissions::from_mode(0o440)).unwrap();
    }
    drop(loaded);
    let map = Ports::open(&dir.join(PORTS)).unwrap();
    let mut bridge = Netlink::standalone(64).unwrap();
    bridge.set_rules(dir).unwrap();

    let watch = cards::Watch::open().unwrap();
    let net = Network::new(120).unwrap();
    let mut port = |mac| {
        let (_, tap) = bridge.guest_port(net, Mac::new(mac).unwrap()).unwrap();
        Card::new(tap)
    };
    let mut web = port(WEB);
    watch.next().unwrap();
    let mut db = port(DB);
    let ports = cards::ports().unwrap();
    assert_eq!(ports.values().copied().collect::<Vec<_>>(), [WEB, DB]);

    let (client, server) = ((WEB, 10, 40000), (DB, 11, 5432));
    let ask = segment(client, server, 0x02);
    let answer = segment(server, client, 0x12);
    let more = segment(client, server, 0x10);
    let other = segment(client, (DB, 11, 22), 0x02);
    // Neither has rules yet, so nothing passes.
    web.send(&ask);
    assert!(!db.gets(&ask));

    let mut vms = BTreeMap::from([
        (
            "web".to_owned(),
            vm(
                1,
                r#"{"format":1,"nics":[{"mac":"02:4e:00:00:00:01","allow":[]}]}"#,
            ),
        ),
        (
            "db".to_owned(),
            vm(
                2,
                r#"{"format":1,"nics":[{"mac":"02:4e:00:00:00:02","allow":["tcp 5432 from 10.20.0.10"]}]}"#,
            ),
        ),
    ]);
    assert_eq!(settle(&map, &ports, &vms).unwrap(), ["db", "web"]);
    // Not one that nobody asked for.
    db.send(&answer);
    assert!(!web.gets(&answer));
    web.send(&ask);
    assert!(db.gets(&ask));
    db.send(&answer);
    assert!(web.gets(&answer));
    web.send(&other);
    assert!(!db.gets(&other));

    // Its rule taken away, the connection that came in by it ends.
    vms.insert(
        "db".to_owned(),
        vm(
            3,
            r#"{"format":1,"nics":[{"mac":"02:4e:00:00:00:02","allow":["icmp from any"]}]}"#,
        ),
    );
    settle(&map, &ports, &vms).unwrap();
    web.send(&more);
    assert!(!db.gets(&more));

    // The port goes with its card, and its entry with it.
    drop(db);
    let gone = Instant::now() + Duration::from_secs(5);
    while cards::ports().unwrap().len() > 1 {
        assert!(Instant::now() < gone);
        std::thread::sleep(Duration::from_millis(10));
    }
    settle(&map, &cards::ports().unwrap(), &vms).unwrap();
    assert_eq!(map.all().unwrap().len(), 1);
}
