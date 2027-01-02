#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use nl_net_bridge::taps::wire::{Reason, Reply, Request};
use nl_vm_qemu::{Mac, Nic, VmId, VmSpec};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept, bind, listen, recvmsg, sendmsg,
    socket_with,
};

use super::NetBridge;
use crate::qemu::{Fenced, Taps};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-vm-driver-taps-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A stand-in for net-bridge: it answers each request with what `answer`
/// gives, a tap being any open file, and keeps the requests it got.
fn helper(
    dir: &TempDir,
    requests: usize,
    answer: impl Fn(&Request) -> Reply + Send + 'static,
) -> (NetBridge, Arc<Mutex<Vec<Request>>>, JoinHandle<()>) {
    let path = dir.0.join("taps");
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    bind(&fd, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    listen(&fd, 4).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let thread = std::thread::spawn(move || {
        for _ in 0..requests {
            let conn = accept(&fd).unwrap();
            let mut buf = vec![0u8; nl_net_bridge::taps::wire::MAX_TAP_MESSAGE];
            let mut none: [MaybeUninit<u8>; 0] = [];
            let msg = recvmsg(
                &conn,
                &mut [io::IoSliceMut::new(&mut buf)],
                &mut RecvAncillaryBuffer::new(&mut none),
                RecvFlags::empty(),
            )
            .unwrap();
            let request = Request::decode(&buf[..msg.bytes]).unwrap();
            let reply = answer(&request);
            log.lock().unwrap().push(request);
            let file: Option<OwnedFd> = matches!(reply, Reply::Opened { .. })
                .then(|| fs::File::open("/dev/null").unwrap().into());
            let fds: Vec<_> = file.iter().map(|f| f.as_fd()).collect();
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !fds.is_empty() {
                assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
            }
            sendmsg(
                &conn,
                &[io::IoSlice::new(&reply.encode())],
                &mut control,
                SendFlags::NOSIGNAL,
            )
            .unwrap();
        }
    });
    (NetBridge::new(path), seen, thread)
}

fn spec(nics: u8) -> VmSpec {
    VmSpec {
        id: VmId::new("web-1").unwrap(),
        vcpus: 1,
        memory_mib: 256,
        disks: vec![],
        nics: (0..nics)
            .map(|i| Nic {
                mac: Mac::new([0x52, 0x54, 0, 0, 0, i + 1]).unwrap(),
                vlan: Some(120 + u16::from(i)),
                security_groups: Vec::new(),
                firewall: Vec::new(),
            })
            .collect(),
        firmware: nl_vm_qemu::Firmware::Uefi {
            vars: "web-1-vars".into(),
        },
        cloud_init: None,
        app: None,
    }
}

fn opened() -> Reply {
    Reply::Opened {
        name: "nlt000000000001".into(),
    }
}

#[tokio::test]
async fn a_tap_per_nic_in_order_at_the_claims_epoch() {
    let dir = TempDir::new();
    let (nb, seen, t) = helper(&dir, 3, |_| opened());
    let taps = nb.open(&spec(2), 7).await.unwrap();
    assert_eq!(taps.len(), 2);
    nb.close(&spec(0).id, 7).await.unwrap_err(); // the stand-in answers opened
    t.join().unwrap();
    let seen = seen.lock().unwrap();
    let Request::Tap {
        nic,
        vlan,
        mac,
        epoch,
        vm,
        firewall,
    } = &seen[1]
    else {
        panic!("{:?}", seen[1])
    };
    assert_eq!(
        (vm.as_str(), *nic, *vlan, *mac, *epoch),
        ("web-1", 1, 121, [0x52, 0x54, 0, 0, 0, 2], 7)
    );
    assert!(firewall.is_empty());
    assert!(matches!(seen[2], Request::Close { epoch: 7, .. }));
}

#[tokio::test]
async fn nic_firewall_rules_are_forwarded_to_net_bridge() {
    let dir = TempDir::new();
    let (nb, seen, t) = helper(&dir, 1, |_| opened());
    let mut vm_spec = spec(1);
    vm_spec.nics[0].security_groups = vec!["web".to_owned()];
    vm_spec.nics[0].firewall = vec![nl_vm_qemu::FirewallRule {
        direction: nl_vm_qemu::FirewallDirection::Ingress,
        action: nl_vm_qemu::FirewallAction::Drop,
        protocol: nl_vm_qemu::FirewallProtocol::Tcp,
        ports: Some(nl_vm_qemu::PortRange::single(22).unwrap()),
        cidr: Some(nl_vm_qemu::CidrV4::parse("10.0.0.0/8").unwrap()),
        comment: Some("block ssh".to_owned()),
    }];
    let taps = nb.open(&vm_spec, 4).await.unwrap();
    assert_eq!(taps.len(), 1);
    t.join().unwrap();
    let seen = seen.lock().unwrap();
    let Request::Tap { firewall, .. } = &seen[0] else {
        panic!("{:?}", seen[0]);
    };
    assert_eq!(firewall.security_groups, vec!["web"]);
    assert_eq!(firewall.rules.len(), 1);
    assert_eq!(
        firewall.rules[0].action,
        nl_net_bridge::firewall::Action::Drop
    );
    assert_eq!(
        firewall.rules[0].ports,
        Some(nl_net_bridge::firewall::PortRange { start: 22, end: 22 })
    );
}

#[tokio::test]
async fn a_fenced_refusal_is_fenced_and_others_are_errors() {
    let dir = TempDir::new();
    let (nb, _, t) = helper(&dir, 3, |r| match r {
        Request::Tap { nic: 0, .. } => opened(),
        Request::Tap { .. } => Reply::Refused(Reason::Fenced),
        Request::Close { .. } => Reply::Refused(Reason::Fenced),
        _ => Reply::Refused(Reason::NotYours),
    });
    let e = nb.open(&spec(2), 3).await.unwrap_err();
    assert!(
        e.chain().any(|c| c.downcast_ref::<Fenced>().is_some()),
        "{e:#}"
    );
    let e = nb.close(&spec(0).id, 3).await.unwrap_err();
    assert!(
        e.chain().any(|c| c.downcast_ref::<Fenced>().is_some()),
        "{e:#}"
    );
    t.join().unwrap();

    let dir = TempDir::new();
    let (nb, _, t) = helper(&dir, 1, |_| Reply::Refused(Reason::MacInUse));
    let e = nb.open(&spec(1), 3).await.unwrap_err();
    assert!(!e.chain().any(|c| c.downcast_ref::<Fenced>().is_some()));
    assert!(e.to_string().contains("MAC is in use"), "{e:#}");
    t.join().unwrap();
}

#[tokio::test]
async fn no_nics_no_requests_and_no_helper_is_an_error() {
    let dir = TempDir::new();
    let nb = NetBridge::new(dir.0.join("nothing-here"));
    assert!(nb.open(&spec(0), 1).await.unwrap().is_empty());
    assert!(nb.open(&spec(1), 1).await.is_err());
}

/// What the network card tells the guest is what the tunnel takes.
#[test]
fn both_sides_say_the_same_of_a_tunnel() {
    let nic = |vlan| nl_vm_qemu::Nic {
        mac: nl_vm_qemu::Mac::new([2, 0x4e, 0, 0, 0, 1]).unwrap(),
        vlan: Some(vlan),
        security_groups: Vec::new(),
        firewall: Vec::new(),
    };
    for number in [0, 1, 4094, 4096, u16::MAX] {
        let network = nl_net_bridge::names::Network::new(number).unwrap();
        assert_eq!(nic(number).mtu(), network.mtu(), "{number}");
    }
}
