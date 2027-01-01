#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustix::net::socketpair;

use super::*;
use crate::frame::{Kind, OPTIONS_AT, request};

const WEB: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
const DB: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];

fn lease(mac: [u8; 6], last: u8) -> Lease {
    Lease {
        mac,
        address: Ipv4Addr::new(10, 0, 0, last),
        prefix: 24,
        gateway: None,
        dns: vec![],
    }
}

/// A tap stand-in: one frame per read and write, as a tap gives them.
fn tap() -> (OwnedFd, OwnedFd) {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap()
}

/// Every frame waiting on the guest's side, by destination MAC and type.
fn frames(guest: &OwnedFd) -> Vec<([u8; 6], u8)> {
    fcntl_setfl(guest, fcntl_getfl(guest).unwrap() | OFlags::NONBLOCK).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; MAX_FRAME];
    while let Ok(n) = read(guest, &mut buf) {
        if n == 0 {
            break;
        }
        out.push((buf[..6].try_into().unwrap(), buf[OPTIONS_AT + 2]));
    }
    out
}

#[test]
fn leases_are_announced_at_once_then_on_schedule() {
    let (ours, guest) = tap();
    let t0 = Instant::now();
    let mut s = Service::new(1);
    s.add_vlan(120, ours, Ipv4Addr::new(10, 0, 0, 3), 3600, t0)
        .unwrap();
    s.set_leases(120, vec![lease(WEB, 5)]).unwrap();
    let at = |secs: u64| move || t0 + Duration::from_secs(secs);

    let turn = s.turn(Some(Duration::ZERO), at(0)).unwrap();
    assert_eq!(turn.announced, 1);
    assert_eq!(frames(&guest), [(WEB, 5)]);
    // Nothing more until a third of the lease time.
    assert_eq!(s.turn(Some(Duration::ZERO), at(1199)).unwrap().announced, 0);
    assert_eq!(s.turn(Some(Duration::ZERO), at(1200)).unwrap().announced, 1);
    assert_eq!(frames(&guest), [(WEB, 5)]);

    // A new lease is announced at the next turn, and only it.
    s.set_leases(120, vec![lease(WEB, 5), lease(DB, 6)])
        .unwrap();
    assert_eq!(s.turn(Some(Duration::ZERO), at(1201)).unwrap().announced, 1);
    assert_eq!(frames(&guest), [(DB, 5)]);
    // A guest port came up: everyone on the VLAN, at once.
    s.carrier(120, at(1202)());
    assert_eq!(s.turn(Some(Duration::ZERO), at(1202)).unwrap().announced, 2);
    let mut got = frames(&guest);
    got.sort();
    assert_eq!(got, [(WEB, 5), (DB, 5)]);
    // A lease taken away is not announced again.
    s.set_leases(120, vec![lease(DB, 6)]).unwrap();
    s.carrier(120, at(1203)());
    assert_eq!(s.turn(Some(Duration::ZERO), at(1203)).unwrap().announced, 1);
    assert_eq!(frames(&guest), [(DB, 5)]);
}

#[test]
fn frames_are_answered_on_their_own_vlan() {
    let (ours, guest) = tap();
    let (ours2, guest2) = tap();
    let t0 = Instant::now();
    let mut s = Service::new(1);
    s.add_vlan(120, ours, Ipv4Addr::new(10, 0, 0, 3), 3600, t0)
        .unwrap();
    s.add_vlan(121, ours2, Ipv4Addr::new(10, 0, 1, 3), 3600, t0)
        .unwrap();
    s.set_leases(120, vec![lease(WEB, 5)]).unwrap();
    let later = || t0 + Duration::from_secs(10);
    s.turn(Some(Duration::ZERO), || t0).unwrap();
    frames(&guest);

    let discover = request(WEB, WEB, Kind::Discover, 7, Ipv4Addr::UNSPECIFIED, &[]);
    write(&guest, &discover).unwrap();
    write(&guest2, &discover).unwrap();
    write(&guest, &[0u8; 20]).unwrap();
    let turn = s.turn(Some(Duration::from_secs(1)), later).unwrap();
    assert_eq!((turn.read, turn.answered, turn.announced), (3, 1, 0));
    assert_eq!(frames(&guest), [(WEB, 2)]);
    assert!(frames(&guest2).is_empty(), "VLAN 121 has no lease for it");
}

#[test]
fn macs_are_per_vlan_and_unicast() {
    let a = responder_mac(120);
    let b = responder_mac(121);
    assert_ne!(a, b);
    assert_eq!(a[0] & 3, 2, "locally administered and unicast");
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-guest-dhcp-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(p.join("epochs")).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_tap_comes_from_net_bridge() {
    use nl_net_bridge::devices::{MAX_LEARNED, Netlink};
    use nl_net_bridge::taps::{Epochs, Service as Taps, listen};

    let dir = TempDir::new();
    let socket = dir.0.join("taps");
    let uid = fs::metadata(&dir.0).unwrap().uid();
    let stop = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let helper = {
        let (socket, epochs, stop) = (socket.clone(), dir.0.join("epochs"), stop.clone());
        std::thread::spawn(move || {
            // net-bridge in a network namespace of its own; see its tests.
            if nl_net_bridge::enter_new_netns().is_err() {
                assert!(std::env::var_os("NL_NETNS_REQUIRED").is_none());
                ready_tx.send(false).unwrap();
                return;
            }
            let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
            let mut epochs = Epochs::open(&epochs).unwrap();
            // The test is the responder; the driver is someone else.
            let mut taps = Taps::new(listen(&socket).unwrap(), uid.wrapping_add(1), uid);
            ready_tx.send(true).unwrap();
            while !stop.load(Ordering::Relaxed) {
                taps.turn(&mut nl, &mut epochs, Some(Duration::from_millis(20)))
                    .unwrap();
            }
        })
    };
    if ready_rx.recv().unwrap() {
        let tap = responder_tap(&socket, 120).unwrap();
        let mut s = Service::new(1);
        s.add_vlan(120, tap, Ipv4Addr::new(10, 0, 0, 3), 3600, Instant::now())
            .unwrap();
        let e = responder_tap(&socket, 0).unwrap_err();
        assert!(e.to_string().contains("VLAN"), "{e}");
    }
    stop.store(true, Ordering::Relaxed);
    helper.join().unwrap();
}

#[test]
fn a_guest_port_coming_up_is_announced_to() {
    use nl_net_bridge::devices::{MAX_LEARNED, Netlink};
    use nl_net_bridge::names::{Mac, Network};

    std::thread::spawn(|| {
        if nl_net_bridge::enter_new_netns().is_err() {
            assert!(std::env::var_os("NL_NETNS_REQUIRED").is_none());
            return;
        }
        let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
        // The bridge first, then the watch, as the responder starts after
        // net-bridge has made its VLAN.
        nl.network(Network::new(120).unwrap()).unwrap();
        let (ours, guest) = tap();
        let t0 = Instant::now();
        let mut s = Service::new(1);
        s.watch_links(crate::links::LinkWatch::open().unwrap());
        s.add_vlan(120, ours, Ipv4Addr::new(10, 0, 0, 3), 3600, t0)
            .unwrap();
        s.set_leases(120, vec![lease(WEB, 5)]).unwrap();
        s.turn(Some(Duration::ZERO), || t0).unwrap();
        frames(&guest);
        // A guest port gets carrier as its tap is made and held, as QEMU
        // holds it.
        let (_name, _port) = nl
            .guest_port(Network::new(120).unwrap(), Mac::new(WEB).unwrap())
            .unwrap();
        let later = || t0 + Duration::from_secs(5);
        let mut announced = 0;
        for _ in 0..50 {
            announced += s
                .turn(Some(Duration::from_millis(20)), later)
                .unwrap()
                .announced;
            if announced > 0 {
                break;
            }
        }
        assert_eq!(announced, 1);
        assert_eq!(frames(&guest), [(WEB, 5)]);
    })
    .join()
    .unwrap();
}

/// The address each frame on the guest's side offers (`yiaddr`).
fn offered(guest: &OwnedFd) -> Vec<Ipv4Addr> {
    fcntl_setfl(guest, fcntl_getfl(guest).unwrap() | OFlags::NONBLOCK).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; MAX_FRAME];
    // Ethernet, IPv4 and UDP headers, then BOOTP's yiaddr at 16.
    let at = 14 + 20 + 8 + 16;
    while let Ok(n) = read(guest, &mut buf) {
        if n == 0 {
            break;
        }
        out.push(Ipv4Addr::new(
            buf[at],
            buf[at + 1],
            buf[at + 2],
            buf[at + 3],
        ));
    }
    out
}

/// N1: a MAC whose address changed is announced with its new one at the
/// next turn, as a new MAC is; the same lease written again is not.
#[test]
fn a_changed_address_is_announced() {
    let (ours, guest) = tap();
    let t0 = Instant::now();
    let mut s = Service::new(1);
    s.add_vlan(120, ours, Ipv4Addr::new(10, 0, 0, 3), 3600, t0)
        .unwrap();
    s.set_leases(120, vec![lease(WEB, 5), lease(DB, 6)])
        .unwrap();
    let at = |secs: u64| move || t0 + Duration::from_secs(secs);
    assert_eq!(s.turn(Some(Duration::ZERO), at(0)).unwrap().announced, 2);
    offered(&guest);
    s.set_leases(120, vec![lease(WEB, 5), lease(DB, 6)])
        .unwrap();
    assert_eq!(s.turn(Some(Duration::ZERO), at(1)).unwrap().announced, 0);
    s.set_leases(120, vec![lease(WEB, 9), lease(DB, 6)])
        .unwrap();
    assert_eq!(s.turn(Some(Duration::ZERO), at(2)).unwrap().announced, 1);
    assert_eq!(offered(&guest), [Ipv4Addr::new(10, 0, 0, 9)]);
}

/// N1: a guest port that comes up is announced to at once and again a
/// second later, since the bridge may not forward yet when rtnetlink says
/// the port is up.
#[test]
fn carrier_is_announced_to_twice() {
    let (ours, guest) = tap();
    let t0 = Instant::now();
    let mut s = Service::new(1);
    s.add_vlan(120, ours, Ipv4Addr::new(10, 0, 0, 3), 3600, t0)
        .unwrap();
    s.set_leases(120, vec![lease(WEB, 5)]).unwrap();
    let at = |ms: u64| move || t0 + Duration::from_millis(ms);
    s.turn(Some(Duration::ZERO), at(0)).unwrap();
    frames(&guest);
    s.carrier(120, at(10_000)());
    assert_eq!(
        s.turn(Some(Duration::ZERO), at(10_000)).unwrap().announced,
        1
    );
    assert_eq!(
        s.turn(Some(Duration::ZERO), at(10_500)).unwrap().announced,
        0
    );
    assert_eq!(s.next_due(), Some(t0 + Duration::from_millis(11_000)));
    assert_eq!(
        s.turn(Some(Duration::ZERO), at(11_000)).unwrap().announced,
        1
    );
    assert_eq!(
        s.turn(Some(Duration::ZERO), at(12_000)).unwrap().announced,
        0
    );
    assert_eq!(frames(&guest), [(WEB, 5), (WEB, 5)]);
}

/// N1: a flood on one VLAN takes at most FRAMES_PER_TURN frames of a turn,
/// and another VLAN's guest is answered in that same turn; the rest of the
/// flood is read at the next.
#[test]
fn one_vlans_flood_doesnt_starve_another() {
    let (ours, guest) = tap();
    let (ours2, guest2) = tap();
    let t0 = Instant::now();
    let mut s = Service::new(1);
    s.add_vlan(120, ours, Ipv4Addr::new(10, 0, 0, 3), 3600, t0)
        .unwrap();
    s.add_vlan(121, ours2, Ipv4Addr::new(10, 0, 1, 3), 3600, t0)
        .unwrap();
    s.set_leases(121, vec![lease(DB, 6)]).unwrap();
    s.turn(Some(Duration::ZERO), || t0).unwrap();
    frames(&guest2);
    for _ in 0..100 {
        write(&guest, &[0u8; 20]).unwrap();
    }
    let discover = request(DB, DB, Kind::Discover, 7, Ipv4Addr::UNSPECIFIED, &[]);
    write(&guest2, &discover).unwrap();
    let later = || t0 + Duration::from_secs(10);
    let turn = s.turn(Some(Duration::from_secs(1)), later).unwrap();
    assert_eq!((turn.read, turn.answered), (FRAMES_PER_TURN + 1, 1));
    assert_eq!(frames(&guest2), [(DB, 2)]);
    let turn = s.turn(Some(Duration::from_secs(1)), later).unwrap();
    assert_eq!(turn.read, 100 - FRAMES_PER_TURN);
    let _ = guest;
}

/// Piece 7 (#582): two compute hosts wired over a tagged VLAN exchange `0x88b5`
/// probes, record each other's tokens, ignore self-echoes, expire silent peers
/// after EXPIRE_AFTER, and never probe VLAN 0 (LAN) or >= 4096 (tunnel).
#[test]
fn vlan_probes_exchange_and_expire_on_tagged_vlans_only() {
    let (a_tap, b_tap) = tap();
    let (lan_tap, lan_peer) = tap();
    let (tun_tap, tun_peer) = tap();
    let t0 = Instant::now();
    let tok_a = [0x11u8; crate::probe::TOKEN_LEN];
    let tok_b = [0x22u8; crate::probe::TOKEN_LEN];
    let mut a = Service::new(1).with_probe(tok_a);
    let mut b = Service::new(2).with_probe(tok_b);

    a.add_vlan(3000, a_tap, Ipv4Addr::new(10, 0, 0, 1), 3600, t0)
        .unwrap();
    a.add_vlan(0, lan_tap, Ipv4Addr::new(192, 168, 1, 254), 3600, t0)
        .unwrap();
    a.add_vlan(4096, tun_tap, Ipv4Addr::new(10, 1, 0, 1), 3600, t0)
        .unwrap();
    b.add_vlan(3000, b_tap, Ipv4Addr::new(10, 0, 0, 1), 3600, t0)
        .unwrap();

    let at = |secs: u64| move || t0 + Duration::from_secs(secs);

    // At t=0 both send a probe on VLAN 3000; LAN (0) and tunnel (4096) do not.
    // B's turn runs after A wrote to the socketpair, so B already reads A's
    // probe in the same turn.
    let ta0 = a.turn(Some(Duration::ZERO), at(0)).unwrap();
    let tb0 = b.turn(Some(Duration::ZERO), at(0)).unwrap();
    assert_eq!((ta0.read, ta0.probed), (0, 1));
    assert_eq!((tb0.read, tb0.probed), (1, 1));
    assert!(frames(&lan_peer).is_empty());
    assert!(frames(&tun_peer).is_empty());

    // A's next turn reads B's probe frame.
    let ta1 = a.turn(Some(Duration::from_millis(10)), at(1)).unwrap();
    assert_eq!((ta1.read, ta1.probed), (1, 0));

    let rep_a = a.probe_report("node-1").unwrap();
    assert_eq!(rep_a.host, "node-1");
    assert_eq!(rep_a.token, crate::probe::token_hex(tok_a));
    assert_eq!(rep_a.vlans.len(), 1);
    assert_eq!(
        rep_a.vlans.get(&3000).unwrap(),
        &vec![crate::probe::token_hex(tok_b)]
    );

    let rep_b = b.probe_report("node-2").unwrap();
    assert_eq!(
        rep_b.vlans.get(&3000).unwrap(),
        &vec![crate::probe::token_hex(tok_a)]
    );

    // No probe sent again until PROBE_EVERY (30s).
    assert_eq!(a.turn(Some(Duration::ZERO), at(29)).unwrap().probed, 0);
    assert_eq!(a.turn(Some(Duration::ZERO), at(30)).unwrap().probed, 1);

    // If B stops sending, A expires B after EXPIRE_AFTER (90s from t=1 => t=92).
    a.turn(Some(Duration::ZERO), at(90)).unwrap();
    assert_eq!(
        a.probe_report("node-1").unwrap().vlans.get(&3000).unwrap(),
        &vec![crate::probe::token_hex(tok_b)]
    );
    a.turn(Some(Duration::ZERO), at(92)).unwrap();
    assert!(
        a.probe_report("node-1")
            .unwrap()
            .vlans
            .get(&3000)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn vlan_probe_ignores_self_echo() {
    let (ours, peer) = tap();
    let t0 = Instant::now();
    let tok = [0xaau8; crate::probe::TOKEN_LEN];
    let mut s = Service::new(1).with_probe(tok);
    s.add_vlan(3000, ours, Ipv4Addr::new(10, 0, 0, 1), 3600, t0)
        .unwrap();
    let echo = crate::probe::encode(tok);
    write(&peer, &echo).unwrap();
    s.turn(Some(Duration::from_millis(10)), || t0).unwrap();
    assert!(
        s.probe_report("node-1")
            .unwrap()
            .vlans
            .get(&3000)
            .unwrap()
            .is_empty()
    );
}
