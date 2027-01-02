#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recvmsg, sendmsg, socket_with,
};

use super::wire::{LayoutError, MAX_MACHINES, MAX_MACHINES_MESSAGE, Reason, Reply, Request, VmId};
use super::{Epochs, Peer, Service, answer, answer_with_firewall, listen};
use crate::devices::{MAX_LEARNED, Netlink};
use crate::firewall::{
    Action, CidrV4, Direction, FirewallRule, NicFirewall, PortRange, Protocol, RecordingEnforcer,
};
use crate::wg::{Key, Machine};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-net-bridge-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(p.join("epochs")).unwrap();
        Self(p)
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.0).unwrap().uid()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vm(s: &str) -> VmId {
    VmId::new(s).unwrap()
}

fn tap(vm_id: &str, vlan: u16, last: u8, epoch: u64) -> Request {
    Request::Tap {
        vm: vm(vm_id),
        nic: 0,
        vlan,
        mac: [0x52, 0x54, 0, 0, 0, last],
        epoch,
        firewall: NicFirewall::default(),
    }
}

/// Runs `f` in a network namespace of its own; see devices' tests.
fn in_netns(f: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        if let Err(e) = crate::sys::enter_new_netns() {
            assert!(
                std::env::var_os("NL_NETNS_REQUIRED").is_none(),
                "no network namespace: {e}"
            );
            return;
        }
        f();
    })
    .join()
    .unwrap();
}

fn machine(n: u8) -> Machine {
    Machine {
        key: Key([n; 32]),
        address: [10, 9, 0, n].into(),
    }
}

#[test]
fn messages_round_trip_and_hold_their_layout() {
    for r in [
        tap("web-1", 4094, 1, u64::MAX),
        Request::Close {
            vm: vm("web-1"),
            epoch: 3,
        },
        Request::Responder { vlan: 1 },
        Request::Responder { vlan: u16::MAX },
        Request::Key,
        Request::Machines(vec![]),
        Request::Machines(vec![machine(1), machine(2)]),
    ] {
        assert_eq!(Request::decode(&r.encode()), Ok(r));
    }
    for r in [
        Reply::Opened {
            name: "nlt000000000001".into(),
        },
        Reply::Closed,
        Reply::Refused(Reason::Fenced),
        Reply::Refused(Reason::Machines),
        Reply::Public(Key([7; 32])),
        Reply::Reached,
    ] {
        assert_eq!(Reply::decode(&r.encode()), Ok(r));
    }
    let mut want = vec![1, 2, b'v', b'm', 3, 120, 0, 0x52, 0x54, 0, 0, 0, 9];
    want.extend_from_slice(&5u64.to_le_bytes());
    assert_eq!(
        Request::Tap {
            vm: vm("vm"),
            nic: 3,
            vlan: 120,
            mac: [0x52, 0x54, 0, 0, 0, 9],
            epoch: 5,
            firewall: NicFirewall::default(),
        }
        .encode(),
        want
    );
    let fw_tap = Request::Tap {
        vm: vm("web-1"),
        nic: 0,
        vlan: 120,
        mac: [0x02, 0x4e, 0, 0, 0, 1],
        epoch: 9,
        firewall: NicFirewall {
            security_groups: vec!["web".to_owned(), "ssh".to_owned()],
            rules: vec![
                FirewallRule {
                    direction: Direction::Ingress,
                    action: Action::Drop,
                    protocol: Protocol::Tcp,
                    ports: Some(PortRange::new(8000, 8080).unwrap()),
                    cidr: Some(CidrV4::new([10, 20, 0, 0].into(), 16).unwrap()),
                    comment: Some("block range".to_owned()),
                },
                FirewallRule {
                    direction: Direction::Egress,
                    action: Action::Allow,
                    protocol: Protocol::Icmp,
                    ports: None,
                    cidr: None,
                    comment: None,
                },
            ],
        },
    };
    assert_eq!(Request::decode(&fw_tap.encode()), Ok(fw_tap));
    assert_eq!(Reply::Refused(Reason::NotYours).encode(), [4, 6]);
    for bad in [
        &[][..],
        &[7, 0],
        &[9, 1],
        &[11],
        &[6, 1],
        &[6, 1, 0, 0],
        &[2, 1, b'-', 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        assert!(Request::decode(bad).is_err(), "{bad:?}");
    }
    let mut want = vec![9];
    want.extend([1; 32]);
    want.extend([10, 9, 0, 1]);
    assert_eq!(Request::Machines(vec![machine(1)]).encode(), want);
    let most = Request::Machines(vec![machine(1); MAX_MACHINES]).encode();
    assert_eq!(most.len(), MAX_MACHINES_MESSAGE);
    assert!(Request::decode(&most).is_ok());
    let over = Request::Machines(vec![machine(1); MAX_MACHINES + 1]).encode();
    assert_eq!(
        Request::decode(&over),
        Err(LayoutError("too many machines"))
    );
    assert_eq!(Reply::decode(&[4, 10]), Err(LayoutError("unknown refusal")));
    assert!(Reply::decode(&[3, 16, b'x']).is_err());
}

#[test]
fn epochs_only_rise_and_outlast_the_helper() {
    let dir = TempDir::new();
    let mut e = Epochs::open(&dir.0.join("epochs")).unwrap();
    assert_eq!(e.held(&vm("web-1")).unwrap(), 0);
    assert_eq!(e.raise(&vm("web-1"), 5).unwrap(), Ok(()));
    assert_eq!(e.raise(&vm("web-1"), 5).unwrap(), Ok(()));
    assert_eq!(e.raise(&vm("web-1"), 4).unwrap(), Err(5));
    // Another helper on the same directory, as after a restart.
    let e2 = Epochs::open(&dir.0.join("epochs")).unwrap();
    assert_eq!(e2.held(&vm("web-1")).unwrap(), 5);
    assert_eq!(e2.held(&vm("db-1")).unwrap(), 0);
}

struct Client(OwnedFd);

impl Client {
    fn connect(path: &std::path::Path) -> Self {
        let fd = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        connect(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
        Self(fd)
    }

    fn send(&self, bytes: &[u8]) {
        let mut none: [MaybeUninit<u8>; 0] = [];
        sendmsg(
            &self.0,
            &[io::IoSlice::new(bytes)],
            &mut SendAncillaryBuffer::new(&mut none),
            SendFlags::NOSIGNAL,
        )
        .unwrap();
    }

    fn recv(&self) -> Option<(Reply, Option<OwnedFd>)> {
        let mut buf = [0u8; 256];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let msg = match recvmsg(
            &self.0,
            &mut [io::IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(msg) => msg,
            Err(rustix::io::Errno::CONNRESET) => return None,
            Err(e) => panic!("{e}"),
        };
        if msg.bytes == 0 {
            return None;
        }
        let mut fds = Vec::new();
        for m in control.drain() {
            if let RecvAncillaryMessage::ScmRights(f) = m {
                fds.extend(f);
            }
        }
        assert!(fds.len() <= 1);
        Some((Reply::decode(&buf[..msg.bytes]).unwrap(), fds.pop()))
    }
}

#[test]
fn the_driver_gets_taps_and_the_fence_holds() {
    in_netns(|| {
        let dir = TempDir::new();
        let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
        let mut epochs = Epochs::open(&dir.0.join("epochs")).unwrap();
        let uid = dir.uid();
        // The test is both peers' uid, so the first match, the driver, wins.
        let mut service = Service::new(
            listen(&dir.0.join("taps")).unwrap(),
            uid,
            uid.wrapping_add(1),
        );
        let client = Client::connect(&dir.0.join("taps"));
        let mut ask = |r: &Request| {
            client.send(&r.encode());
            service
                .turn(&mut nl, &mut epochs, Some(Duration::from_secs(5)))
                .unwrap();
            service
                .turn(&mut nl, &mut epochs, Some(Duration::from_millis(50)))
                .unwrap();
            client.recv().unwrap()
        };
        let (reply, port) = ask(&tap("web-1", 120, 1, 5));
        let Reply::Opened { name } = reply else {
            panic!("{reply:?}")
        };
        assert!(crate::names::is_guest_port(&name));
        assert!(port.is_some());
        assert_eq!(
            ask(&tap("db-1", 120, 1, 1)).0,
            Reply::Refused(Reason::MacInUse)
        );
        assert_eq!(
            ask(&tap("db-1", 4095, 2, 1)).0,
            Reply::Refused(Reason::Vlan)
        );
        // On this machine's own network: not a guest's MAC, and with one, no
        // bridge that takes guests.
        assert_eq!(ask(&tap("db-1", 0, 2, 1)).0, Reply::Refused(Reason::Mac));
        let on_the_lan = Request::Tap {
            vm: vm("db-1"),
            nic: 0,
            vlan: 0,
            mac: [0x02, 0x4e, 0, 0, 0, 2],
            epoch: 1,
            firewall: NicFirewall::default(),
        };
        assert_eq!(ask(&on_the_lan).0, Reply::Refused(Reason::NoLan));
        let multicast = Request::Tap {
            vm: vm("db-1"),
            nic: 0,
            vlan: 120,
            mac: [1, 0, 0x5e, 0, 0, 1],
            epoch: 1,
            firewall: NicFirewall::default(),
        };
        assert_eq!(ask(&multicast).0, Reply::Refused(Reason::Mac));
        // The VM moved: its new holder closes it here at 7; the old one is
        // fenced, for taps and for a close.
        assert_eq!(
            ask(&Request::Close {
                vm: vm("web-1"),
                epoch: 7
            })
            .0,
            Reply::Closed
        );
        assert_eq!(
            ask(&tap("web-1", 120, 3, 5)).0,
            Reply::Refused(Reason::Fenced)
        );
        assert_eq!(
            ask(&Request::Close {
                vm: vm("web-1"),
                epoch: 6
            })
            .0,
            Reply::Refused(Reason::Fenced)
        );
        // Responder taps are the responder's.
        assert_eq!(
            ask(&Request::Responder { vlan: 120 }).0,
            Reply::Refused(Reason::NotYours)
        );
        assert_eq!(service.connections(), 1);
    });
}

#[test]
fn the_responder_gets_its_tap_and_nothing_else() {
    in_netns(|| {
        let dir = TempDir::new();
        let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
        let mut epochs = Epochs::open(&dir.0.join("epochs")).unwrap();
        let (reply, port) = answer(
            &mut nl,
            &mut epochs,
            Peer::Responder,
            &Request::Responder { vlan: 9 },
        );
        assert_eq!(
            reply,
            Reply::Opened {
                name: "nld9".into()
            }
        );
        assert!(port.is_some());
        let (reply, port) = answer(
            &mut nl,
            &mut epochs,
            Peer::Responder,
            &tap("web-1", 9, 1, 1),
        );
        assert_eq!(
            (reply, port.is_none()),
            (Reply::Refused(Reason::NotYours), true)
        );
        // And nothing it asked for raised a VM's fence.
        assert_eq!(epochs.held(&vm("web-1")).unwrap(), 0);
    });
}

/// The most machines there can be, in one datagram. A tunnel needs WireGuard,
/// so where the kernel has none each request is refused as failed.
#[test]
fn the_tunnel_service_sets_the_machines_and_nothing_else() {
    in_netns(|| {
        let dir = TempDir::new();
        let uid = dir.uid();
        let path = dir.0.join("taps");
        let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
        let mut epochs = Epochs::open(&dir.0).unwrap();
        let mut service = Service::new(listen(&path).unwrap(), uid + 1, uid + 2).with_tunnel(uid);
        let client = Client::connect(&path);
        let mut ask = |request: &Request| {
            client.send(&request.encode());
            for _ in 0..2 {
                let wait = Some(Duration::from_millis(200));
                service.turn(&mut nl, &mut epochs, wait).unwrap();
            }
            client.recv().unwrap().0
        };
        assert_eq!(
            ask(&tap("web-1", 5000, 1, 1)),
            Reply::Refused(Reason::NotYours)
        );
        let responder = Request::Responder { vlan: 5000 };
        assert_eq!(ask(&responder), Reply::Refused(Reason::NotYours));
        match ask(&Request::Key) {
            Reply::Public(key) => assert_ne!(key, Key([0; 32])),
            other => {
                assert!(std::env::var_os("NL_NETNS_REQUIRED").is_none(), "{other:?}");
                assert_eq!(other, Reply::Refused(Reason::Failed));
                return;
            }
        }
        let most: Vec<Machine> = (0..1024u16)
            .map(|n| {
                let [hi, lo] = n.to_be_bytes();
                let mut key = [7; 32];
                key[..2].copy_from_slice(&[hi, lo]);
                Machine {
                    key: Key(key),
                    address: [10, 10, hi, lo].into(),
                }
            })
            .collect();
        assert_eq!(ask(&Request::Machines(most.clone())), Reply::Reached);
        let twice = vec![most[1], most[1]];
        assert_eq!(
            ask(&Request::Machines(twice)),
            Reply::Refused(Reason::Machines)
        );
    });
}

#[test]
fn another_uid_is_dropped() {
    in_netns(|| {
        let dir = TempDir::new();
        let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
        let mut epochs = Epochs::open(&dir.0.join("epochs")).unwrap();
        let uid = dir.uid();
        let mut service = Service::new(
            listen(&dir.0.join("taps")).unwrap(),
            uid.wrapping_add(1),
            uid.wrapping_add(2),
        );
        let client = Client::connect(&dir.0.join("taps"));
        service
            .turn(&mut nl, &mut epochs, Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(service.connections(), 0);
        assert!(client.recv().is_none());
    });
}

#[test]
fn firewall_applied_on_tap_and_cleaned_up_on_close() {
    in_netns(|| {
        let dir = TempDir::new();
        let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
        let mut epochs = Epochs::open(&dir.0.join("epochs")).unwrap();
        let mut enforcer = RecordingEnforcer::default();
        let mut filtered = std::collections::BTreeMap::new();

        let req = Request::Tap {
            vm: vm("web-fw"),
            nic: 0,
            vlan: 120,
            mac: [0x02, 0x4e, 0, 0, 0, 9],
            epoch: 1,
            firewall: NicFirewall {
                security_groups: vec!["web".to_owned()],
                rules: vec![FirewallRule {
                    direction: Direction::Ingress,
                    action: Action::Drop,
                    protocol: Protocol::Tcp,
                    ports: Some(PortRange::new(22, 22).unwrap()),
                    cidr: None,
                    comment: Some("no ssh".to_owned()),
                }],
            },
        };
        let (reply, tap_fd) = answer_with_firewall(
            &mut nl,
            &mut epochs,
            &mut enforcer,
            &mut filtered,
            Peer::Driver,
            &req,
        );
        let Reply::Opened { name } = reply else {
            panic!("expected Opened, got {reply:?}");
        };
        assert!(tap_fd.is_some());
        assert_eq!(enforcer.applied.len(), 1);
        assert_eq!(enforcer.applied[0].0, name);
        assert!(
            enforcer.applied[0]
                .1
                .contains("tcp dport 22 drop comment \"no ssh\"")
        );
        assert!(enforcer.applied[0].1.contains("sg:web https"));

        // Closing the VM cleans up the tap's firewall chains atomically.
        let (reply, _) = answer_with_firewall(
            &mut nl,
            &mut epochs,
            &mut enforcer,
            &mut filtered,
            Peer::Driver,
            &Request::Close {
                vm: vm("web-fw"),
                epoch: 2,
            },
        );
        assert_eq!(reply, Reply::Closed);
        assert_eq!(enforcer.removed.len(), 1);
        assert_eq!(enforcer.removed[0].0, name);
        assert!(
            enforcer.removed[0]
                .1
                .contains(&format!("delete chain bridge nl_vm_fw in_{name}"))
        );
    });
}
