#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use crate::apply::Netlink;
use crate::wire::{read_request, server_frame};

/// Runs `f` on a thread of its own in a new network namespace, and its
/// result; None where the test may not make one (no capability), unless
/// `NL_NETNS_REQUIRED` is set, as CI's root run sets it.
fn in_netns<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    std::thread::spawn(move || {
        if let Err(e) = sys::enter_netns() {
            assert!(
                std::env::var_os("NL_NETNS_REQUIRED").is_none(),
                "no network namespace: {e}"
            );
            return None;
        }
        Some(f())
    })
    .join()
    .unwrap()
}

static NEXT: AtomicU32 = AtomicU32::new(0);

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nl-network-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// A pair of veths, `a` and `b`, made with one `RTM_NEWLINK`.
fn veth(nl: &mut Netlink, a: &str, b: &str) {
    fn attr(m: &mut Vec<u8>, t: u16, v: &[u8]) {
        m.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
        m.extend_from_slice(&t.to_ne_bytes());
        m.extend_from_slice(v);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
    }
    let name = |s: &str| [s.as_bytes(), &[0]].concat();
    let mut peer = vec![0u8; 16];
    attr(&mut peer, 3, &name(b)); // IFLA_IFNAME
    let mut data = Vec::new();
    attr(&mut data, 1, &peer); // VETH_INFO_PEER
    let mut info = Vec::new();
    attr(&mut info, 1, b"veth"); // IFLA_INFO_KIND
    attr(&mut info, 2 | 0x8000, &data); // IFLA_INFO_DATA
    let mut m = vec![0u8; 16];
    m[4..6].copy_from_slice(&rtnl::RTM_NEWLINK.to_ne_bytes());
    let flags = rtnl::NLM_F_REQUEST | rtnl::NLM_F_ACK | rtnl::NLM_F_CREATE | 0x200;
    m[6..8].copy_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&[0u8; 16]);
    attr(&mut m, 3, &name(a));
    attr(&mut m, 18 | 0x8000, &info); // IFLA_LINKINFO
    let len = m.len() as u32;
    m[..4].copy_from_slice(&len.to_ne_bytes());
    nl.call(m).unwrap();
}

/// The IPv4 addresses on `index`, with their prefixes.
fn addresses(nl: &mut Netlink, index: u32) -> Vec<(Ipv4Addr, u8)> {
    let mut req = vec![0u8; 16];
    req[0..4].copy_from_slice(&24u32.to_ne_bytes());
    req[4..6].copy_from_slice(&rtnl::RTM_GETADDR.to_ne_bytes());
    req[6..8].copy_from_slice(&(rtnl::NLM_F_REQUEST | rtnl::NLM_F_DUMP).to_ne_bytes());
    req.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0]);
    nl.dump(req)
        .unwrap()
        .into_iter()
        .filter(|(t, b)| *t == rtnl::RTM_NEWADDR && b[0] == 2)
        .filter(|(_, b)| u32::from_ne_bytes(b[4..8].try_into().unwrap()) == index)
        .filter_map(|(_, b)| {
            let mut at = 8;
            while at + 4 <= b.len() {
                let len = u16::from_ne_bytes([b[at], b[at + 1]]) as usize;
                let t = u16::from_ne_bytes([b[at + 2], b[at + 3]]);
                if t == 2 {
                    let v: [u8; 4] = b[at + 4..at + 8].try_into().unwrap();
                    return Some((Ipv4Addr::from(v), b[1]));
                }
                at += len.next_multiple_of(4).max(4);
            }
            None
        })
        .collect()
}

/// The seconds the kernel still gives `index`'s IPv4 address.
fn lifetime(nl: &mut Netlink, index: u32) -> u32 {
    let mut req = vec![0u8; 16];
    req[0..4].copy_from_slice(&24u32.to_ne_bytes());
    req[4..6].copy_from_slice(&rtnl::RTM_GETADDR.to_ne_bytes());
    req[6..8].copy_from_slice(&(rtnl::NLM_F_REQUEST | rtnl::NLM_F_DUMP).to_ne_bytes());
    req.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0]);
    for (t, b) in nl.dump(req).unwrap() {
        if t != rtnl::RTM_NEWADDR || u32::from_ne_bytes(b[4..8].try_into().unwrap()) != index {
            continue;
        }
        let mut at = 8;
        while at + 4 <= b.len() {
            let len = u16::from_ne_bytes([b[at], b[at + 1]]) as usize;
            if u16::from_ne_bytes([b[at + 2], b[at + 3]]) == 6 {
                return u32::from_ne_bytes(b[at + 8..at + 12].try_into().unwrap()); // valid
            }
            at += len.next_multiple_of(4).max(4);
        }
    }
    panic!("no address")
}

/// Takes link `index` down until the applier says its peer lost carrier,
/// then up again. The kernel may drop a change that is undone at once.
fn flap(nl: &mut Netlink, index: u32, applier: &mut Applier<Netlink>, log: &Log) {
    let lost = |log: &Log| log.text().matches("carrier down").count();
    let before = lost(log);
    let up = rtnl::link_up(0, index);
    let mut down = up.clone();
    down[24..28].copy_from_slice(&0u32.to_ne_bytes()); // flags, IFF_UP off
    nl.call(down).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while lost(log) == before {
        assert!(Instant::now() < deadline, "carrier kept: {}", log.text());
        applier.turn(Duration::from_millis(50)).unwrap();
    }
    nl.call(up).unwrap();
}

/// The main table's IPv4 routes through `index`, as (destination, prefix,
/// gateway, metric), DHCP's only.
fn routes(nl: &mut Netlink, index: u32) -> Vec<(Ipv4Addr, u8, Ipv4Addr, u32)> {
    let mut req = vec![0u8; 16];
    req[0..4].copy_from_slice(&28u32.to_ne_bytes());
    req[4..6].copy_from_slice(&26u16.to_ne_bytes()); // RTM_GETROUTE
    req[6..8].copy_from_slice(&(rtnl::NLM_F_REQUEST | rtnl::NLM_F_DUMP).to_ne_bytes());
    req.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    nl.dump(req)
        .unwrap()
        .into_iter()
        .filter(|(t, b)| *t == rtnl::RTM_NEWROUTE && b[4] == 254 && b[5] == 16)
        .filter_map(|(_, b)| {
            let (mut dst, mut gw, mut oif, mut prio) =
                (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, 0, 0);
            let mut at = 12;
            while at + 4 <= b.len() {
                let len = u16::from_ne_bytes([b[at], b[at + 1]]) as usize;
                let t = u16::from_ne_bytes([b[at + 2], b[at + 3]]);
                let v = &b[at + 4..at + len];
                match t {
                    1 => dst = Ipv4Addr::from(<[u8; 4]>::try_from(v).unwrap()),
                    4 => oif = u32::from_ne_bytes(v.try_into().unwrap()),
                    5 => gw = Ipv4Addr::from(<[u8; 4]>::try_from(v).unwrap()),
                    6 => prio = u32::from_ne_bytes(v.try_into().unwrap()),
                    _ => {}
                }
                at += len.next_multiple_of(4).max(4);
            }
            (oif == index).then_some((dst, b[1], gw, prio))
        })
        .collect()
}

/// A Write the test can read back.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

const SERVER_IP: &str = "10.77.9.1";
const LEASED: &str = "10.77.9.20";

/// The tests' server on veth `index`: answers a DISCOVER with an offer and
/// a REQUEST with `on_request`'s choice of an ack or a NAK.
struct Server {
    sock: OwnedFd,
    mac: [u8; 6],
    /// Replies go out through this host's own UDP stack, which leaves
    /// their checksum to the NIC (on a veth, never filled in), rather than
    /// as whole frames on the packet socket.
    via_stack: Option<std::net::UdpSocket>,
}

impl Server {
    fn answer(&self, mut on_request: impl FnMut(Ipv4Addr) -> bool) -> Vec<(u8, Ipv4Addr)> {
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 2048];
        while let Ok((n, _)) = recv(&self.sock, &mut buf, RecvFlags::DONTWAIT) {
            let Some((kind, xid, ciaddr, chaddr, _, _)) = read_request(&buf[..n]) else {
                continue;
            };
            seen.push((kind, ciaddr));
            let server: Ipv4Addr = SERVER_IP.parse().unwrap();
            let leased: Ipv4Addr = LEASED.parse().unwrap();
            let lease = vec![
                (54, server.octets().to_vec()),
                (51, 600u32.to_be_bytes().to_vec()),
                (1, vec![255, 255, 255, 0]),
                (3, server.octets().to_vec()),
                (6, vec![10, 77, 9, 53]),
                (26, 1400u16.to_be_bytes().to_vec()),
            ];
            let mut opts = match kind {
                1 => vec![(53, vec![2])],
                3 if on_request(ciaddr) => vec![(53, vec![5])],
                3 => vec![(53, vec![6]), (54, server.octets().to_vec())],
                _ => continue,
            };
            if opts[0].1 != [6] {
                opts.extend(lease);
            }
            let f = server_frame(
                (self.mac, server),
                (chaddr, leased),
                xid,
                if opts[0].1 == [6] {
                    Ipv4Addr::UNSPECIFIED
                } else {
                    leased
                },
                chaddr,
                &opts,
            );
            match &self.via_stack {
                // The UDP payload, after Ethernet and a 20-byte IPv4 header.
                Some(udp) => {
                    udp.send_to(&f[14 + 20 + 8..], "255.255.255.255:68")
                        .unwrap();
                }
                None => {
                    send(&self.sock, &f, SendFlags::empty()).unwrap();
                }
            }
        }
        seen
    }
}

/// The whole service in a network namespace: a veth whose far end holds a
/// server, the parser on its socket in a thread, the applier on the near
/// end. The lease is applied as the server gave it, and renewed when
/// carrier comes back with a REQUEST to the server from the leased address;
/// an ack of the same lease starts the address's kernel lifetime over, and
/// a NAK takes the lease away whole.
#[test]
fn a_lease_is_applied_renewed_and_taken_away_on_a_nak() {
    let Some(()) = in_netns(|| {
        let mut nl = Netlink::new().unwrap();
        veth(&mut nl, "nlc0", "nls0");
        let links = nl.links().unwrap();
        let client = links.iter().find(|l| l.name == "nlc0").unwrap().clone();
        let server_link = links.iter().find(|l| l.name == "nls0").unwrap().clone();
        nl.call(rtnl::link_up(0, server_link.index)).unwrap();
        let server = Server {
            sock: sys::packet_socket(server_link.index, wire::SERVER_PORT).unwrap(),
            mac: server_link.mac.unwrap(),
            via_stack: None,
        };

        let parser_path = temp("parse");
        let listener = listen_at(&parser_path).unwrap();
        let caller = rustix::process::geteuid().as_raw();
        let parse_log = Log::default();
        let mut plog = parse_log.clone();
        std::thread::spawn(move || serve(&listener, caller, &mut plog));

        let resolv_path = temp("resolv.conf");
        let log = Log::default();
        let mut applier = Applier::start(
            Netlink::new().unwrap(),
            &Selector::new(["name:nlc0"]).unwrap(),
            |n| n.links(),
            |n, index| n.call(rtnl::link_up(0, index)),
            &parser_path,
            &resolv_path,
            Box::new(log.clone()),
        )
        .unwrap();
        // CAP_NET_RAW is gone from this thread.
        assert!(sys::packet_socket(client.index, wire::CLIENT_PORT).is_err());

        let leased: Ipv4Addr = LEASED.parse().unwrap();
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while addresses(&mut nl, client.index).is_empty() {
            assert!(Instant::now() < deadline, "no lease: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            seen.extend(server.answer(|_| true));
        }
        assert_eq!(addresses(&mut nl, client.index), vec![(leased, 24)]);
        assert_eq!(
            routes(&mut nl, client.index),
            vec![(Ipv4Addr::UNSPECIFIED, 0, SERVER_IP.parse().unwrap(), 100)]
        );
        let mtu = nl
            .links()
            .unwrap()
            .into_iter()
            .find(|l| l.index == client.index)
            .unwrap()
            .mtu;
        assert_eq!(mtu, Some(1400));
        assert_eq!(
            std::fs::read_to_string(&resolv_path).unwrap(),
            resolv::render(&["10.77.9.53".parse().unwrap()])
        );
        assert_eq!(seen[0], (1, Ipv4Addr::UNSPECIFIED));
        assert_eq!(seen[1], (3, Ipv4Addr::UNSPECIFIED));
        assert!(
            log.text().contains("network: nlc0 lease 10.77.9.20/24"),
            "{}",
            log.text()
        );

        // The same lease again: the address gets its whole time back, and
        // nothing is recorded.
        let lines = log.text().matches("nlc0 lease").count();
        std::thread::sleep(Duration::from_millis(2_500));
        let before = lifetime(&mut nl, client.index);
        assert!((500..=598).contains(&before), "{before}");
        flap(&mut nl, server_link.index, &mut applier, &log);
        let deadline = Instant::now() + Duration::from_secs(20);
        while lifetime(&mut nl, client.index) <= before {
            assert!(Instant::now() < deadline, "not renewed: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            server.answer(|_| true);
        }
        assert_eq!(log.text().matches("nlc0 lease").count(), lines);
        assert_eq!(routes(&mut nl, client.index).len(), 1);

        // Its own NIC taken down and up again, as a driver's reset does: the
        // kernel drops the route, the packet socket reads ENETDOWN, and the
        // service renews and puts the route back.
        flap(&mut nl, client.index, &mut applier, &log);
        let deadline = Instant::now() + Duration::from_secs(20);
        while routes(&mut nl, client.index).is_empty() {
            assert!(Instant::now() < deadline, "no route: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            server.answer(|_| true);
        }
        assert_eq!(addresses(&mut nl, client.index), vec![(leased, 24)]);

        // And once more, answered with a NAK: the address and its route go.
        flap(&mut nl, server_link.index, &mut applier, &log);
        let mut renewed = false;
        let deadline = Instant::now() + Duration::from_secs(20);
        while !addresses(&mut nl, client.index).is_empty() {
            assert!(Instant::now() < deadline, "not removed: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            for (kind, ciaddr) in server.answer(|_| false) {
                if kind == 3 && ciaddr == leased {
                    renewed = true;
                }
            }
        }
        assert!(renewed);
        assert!(routes(&mut nl, client.index).is_empty());
        assert!(log.text().contains("network: nlc0 nak"), "{}", log.text());
        assert!(log.text().contains("network: nlc0 removed 10.77.9.20"));
        assert!(
            !std::fs::read_to_string(&resolv_path)
                .unwrap()
                .contains("nameserver")
        );
        assert!(applier.leases()[0].1.is_none());
        assert!(parse_log.text().is_empty(), "{}", parse_log.text());
    }) else {
        return;
    };
}

/// A server on this host's own stack, as a test host's bridge or a
/// hypervisor's DHCP server is to its guests, sends replies whose UDP
/// checksum the NIC was to fill in; on a veth nothing does, and the
/// kernel says so (`TP_STATUS_CSUMNOTREADY`). The lease is still taken.
#[test]
fn a_reply_whose_checksum_the_kernel_has_not_filled_in_is_leased() {
    let Some(()) = in_netns(|| {
        let mut nl = Netlink::new().unwrap();
        veth(&mut nl, "nlc0", "nls0");
        let links = nl.links().unwrap();
        let client = links.iter().find(|l| l.name == "nlc0").unwrap().clone();
        let s = links.iter().find(|l| l.name == "nls0").unwrap().clone();
        nl.call(rtnl::link_up(0, s.index)).unwrap();
        let server_ip: Ipv4Addr = SERVER_IP.parse().unwrap();
        let own = crate::lease::Lease {
            address: server_ip,
            prefix: 24,
            server: server_ip,
            routes: vec![],
            mtu: None,
            dns: vec![],
            lease_secs: 3600,
            t1: 1800,
            t2: 3000,
        };
        let nic = crate::apply::Nic {
            index: s.index,
            name: s.name.clone(),
            mac: s.mac.unwrap(),
            metric: 100,
        };
        nl.apply(&nic, None, &own).unwrap();
        let udp = std::net::UdpSocket::bind((server_ip, wire::SERVER_PORT)).unwrap();
        udp.set_broadcast(true).unwrap();
        let server = Server {
            sock: sys::packet_socket(s.index, wire::SERVER_PORT).unwrap(),
            mac: s.mac.unwrap(),
            via_stack: Some(udp),
        };
        let parser_path = temp("parse");
        let listener = listen_at(&parser_path).unwrap();
        let caller = rustix::process::geteuid().as_raw();
        std::thread::spawn(move || serve(&listener, caller, &mut io::sink()));
        let log = Log::default();
        let mut applier = Applier::start(
            Netlink::new().unwrap(),
            &Selector::new(["name:nlc0"]).unwrap(),
            |n| n.links(),
            |n, index| n.call(rtnl::link_up(0, index)),
            &parser_path,
            &temp("resolv.conf"),
            Box::new(log.clone()),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while addresses(&mut nl, client.index).is_empty() {
            assert!(Instant::now() < deadline, "no lease: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            server.answer(|_| true);
        }
        assert_eq!(
            addresses(&mut nl, client.index),
            vec![(LEASED.parse().unwrap(), 24)]
        );
    }) else {
        return;
    };
}

/// What the init does on a machine whose guests are on the machines' own
/// network (init.md, boot step 7): a bridge `nll0` with the NIC's MAC, and
/// the NIC its port, both up. Each request is acknowledged.
fn lan_bridge(nl: &mut Netlink, nic: &Link) {
    fn attr(m: &mut Vec<u8>, t: u16, v: &[u8]) {
        m.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
        m.extend_from_slice(&t.to_ne_bytes());
        m.extend_from_slice(v);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
    }
    fn request(kind: u16, flags: u16, index: u32, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0u8; 16];
        m[4..6].copy_from_slice(&kind.to_ne_bytes());
        m[6..8].copy_from_slice(&(rtnl::NLM_F_REQUEST | rtnl::NLM_F_ACK | flags).to_ne_bytes());
        let mut ifinfo = [0u8; 16];
        ifinfo[4..8].copy_from_slice(&index.to_ne_bytes());
        m.extend_from_slice(&ifinfo);
        for (t, v) in attrs {
            attr(&mut m, *t, v);
        }
        let len = m.len() as u32;
        m[..4].copy_from_slice(&len.to_ne_bytes());
        m
    }
    let mut info = Vec::new();
    attr(&mut info, 1, b"bridge"); // IFLA_INFO_KIND
    nl.call(request(
        rtnl::RTM_NEWLINK,
        rtnl::NLM_F_CREATE | 0x200,
        0,
        &[
            (3, b"nll0\0".to_vec()),        // IFLA_IFNAME
            (1, nic.mac.unwrap().to_vec()), // IFLA_ADDRESS
            (18 | 0x8000, info),            // IFLA_LINKINFO
        ],
    ))
    .unwrap();
    let bridge = nl
        .links()
        .unwrap()
        .into_iter()
        .find(|l| l.name == "nll0")
        .unwrap();
    // RTM_SETLINK, IFLA_MASTER.
    nl.call(request(
        19,
        0,
        nic.index,
        &[(10, bridge.index.to_ne_bytes().to_vec())],
    ))
    .unwrap();
    nl.call(rtnl::link_up(0, nic.index)).unwrap();
}

/// On a machine whose guests are on the machines' own network the lease
/// is the bridge's, as `--nic any` finds it there: the NIC under it, a
/// port, gets nothing, and the server sees the NIC's MAC as before.
#[test]
fn on_the_lan_any_leases_on_nll0_and_not_on_its_nic() {
    let Some(()) = in_netns(|| {
        let mut nl = Netlink::new().unwrap();
        veth(&mut nl, "nlc0", "nls0");
        let links = nl.links().unwrap();
        let nic = links.iter().find(|l| l.name == "nlc0").unwrap().clone();
        let s = links.iter().find(|l| l.name == "nls0").unwrap().clone();
        nl.call(rtnl::link_up(0, s.index)).unwrap();
        lan_bridge(&mut nl, &nic);
        let links = nl.links().unwrap();
        let bridge = links.iter().find(|l| l.name == "nll0").unwrap().clone();
        assert_eq!(bridge.mac, nic.mac);
        let any = Selector::new(["any"]).unwrap();
        // A veth sits on no device, so only the bridge is anyone's port here.
        let chosen: Vec<&str> = links
            .iter()
            .filter(|l| any.chosen(l))
            .map(|l| l.name.as_str())
            .collect();
        assert_eq!(chosen, ["nll0"]);

        let server = Server {
            sock: sys::packet_socket(s.index, wire::SERVER_PORT).unwrap(),
            mac: s.mac.unwrap(),
            via_stack: None,
        };
        let parser_path = temp("parse");
        let listener = listen_at(&parser_path).unwrap();
        let caller = rustix::process::geteuid().as_raw();
        std::thread::spawn(move || serve(&listener, caller, &mut io::sink()));
        let log = Log::default();
        let mut applier = Applier::start(
            Netlink::new().unwrap(),
            &any,
            |n| n.links(),
            |n, index| n.call(rtnl::link_up(0, index)),
            &parser_path,
            &temp("resolv.conf"),
            Box::new(log.clone()),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while addresses(&mut nl, bridge.index).is_empty() {
            assert!(Instant::now() < deadline, "no lease: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            server.answer(|_| true);
        }
        assert_eq!(
            addresses(&mut nl, bridge.index),
            vec![(LEASED.parse().unwrap(), 24)]
        );
        assert!(addresses(&mut nl, nic.index).is_empty());
        assert_eq!(
            routes(&mut nl, bridge.index),
            vec![(Ipv4Addr::UNSPECIFIED, 0, SERVER_IP.parse().unwrap(), 100)]
        );
        assert!(
            log.text().contains("network: nll0 lease 10.77.9.20/24"),
            "{}",
            log.text()
        );
    }) else {
        return;
    };
}

/// A connection from a uid that is not the applier's is closed before
/// anything it sent is answered.
#[test]
fn the_parser_answers_only_its_caller() {
    let path = temp("parse");
    let listener = listen_at(&path).unwrap();
    let me = rustix::process::geteuid().as_raw();
    let log = Log::default();
    let mut l2 = log.clone();
    std::thread::spawn(move || serve(&listener, me.wrapping_add(1), &mut l2));
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    connect(&fd, &SocketAddrUnix::new(path.as_path()).unwrap()).unwrap();
    let _ = send(
        &fd,
        &ipc::encode_frame(&[0; 60], wire::UdpSum::Check).unwrap(),
        SendFlags::NOSIGNAL,
    );
    let mut buf = [0u8; 16];
    let n = recv(&fd, &mut buf, RecvFlags::empty()).map_or(0, |(n, _)| n);
    assert_eq!(n, 0);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o666);
    for _ in 0..100 {
        if log.text().contains("refused uid") {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("{}", log.text());
}

/// The parser answers its caller one frame at a time, and drops a
/// connection that breaks the layout.
#[test]
fn the_parser_answers_each_frame_and_drops_a_bad_message() {
    let path = temp("parse");
    let listener = listen_at(&path).unwrap();
    let me = rustix::process::geteuid().as_raw();
    std::thread::spawn(move || serve(&listener, me, &mut io::sink()));
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    connect(&fd, &SocketAddrUnix::new(path.as_path()).unwrap()).unwrap();
    let mut buf = vec![0u8; MAX_MESSAGE];
    for f in [
        vec![0u8; 60],
        crate::testutil::frame(3, "10.0.2.15", &crate::testutil::lease_options(5)),
    ] {
        send(
            &fd,
            &ipc::encode_frame(&f, wire::UdpSum::Check).unwrap(),
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        let (n, _) = recv(&fd, &mut buf, RecvFlags::empty()).unwrap();
        assert!(ipc::decode_answer(&buf[..n]).is_ok());
    }
    send(&fd, &[9, 9, 9], SendFlags::NOSIGNAL).unwrap();
    let (n, _) = recv(&fd, &mut buf, RecvFlags::empty()).unwrap();
    assert_eq!(n, 0);
}

fn lease(address: &str, router: Option<&str>) -> Lease {
    Lease {
        address: address.parse().unwrap(),
        prefix: 24,
        server: SERVER_IP.parse().unwrap(),
        routes: router
            .map(|g| wire::Route {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix: 0,
                gateway: g.parse().unwrap(),
            })
            .into_iter()
            .collect(),
        mtu: None,
        dns: vec![],
        lease_secs: 600,
        t1: 300,
        t2: 525,
    }
}

/// The calls made: the lease replaced or removed, and the one applied.
type Calls = Arc<Mutex<Vec<(Option<Lease>, Option<Lease>)>>>;

/// An [`Apply`] that records what it was asked and refuses the calls whose
/// numbers `refuse` names, from 0, passing the rest to `inner`.
struct Refusing<A> {
    inner: A,
    refuse: Vec<usize>,
    calls: Calls,
}

impl<A: Apply> Refusing<A> {
    fn call(
        &mut self,
        old: Option<&Lease>,
        new: Option<&Lease>,
        pass: impl FnOnce(&mut A) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut calls = self.calls.lock().unwrap();
        calls.push((old.cloned(), new.cloned()));
        if self.refuse.contains(&(calls.len() - 1)) {
            return Err(io::Error::from_raw_os_error(105)); // ENOBUFS
        }
        pass(&mut self.inner)
    }
}

impl<A: Apply> Apply for Refusing<A> {
    fn apply(&mut self, nic: &Nic, old: Option<&Lease>, new: &Lease) -> io::Result<()> {
        self.call(old, Some(new), |a| a.apply(nic, old, new))
    }
    fn remove(&mut self, nic: &Nic, lease: &Lease) -> io::Result<()> {
        self.call(Some(lease), None, |a| a.remove(nic, lease))
    }
}

struct Nothing;

impl Apply for Nothing {
    fn apply(&mut self, _: &Nic, _: Option<&Lease>, _: &Lease) -> io::Result<()> {
        Ok(())
    }
    fn remove(&mut self, _: &Nic, _: &Lease) -> io::Result<()> {
        Ok(())
    }
}

/// A change refused part way is finished by the next try: everything any
/// earlier lease may have left goes, and every step of the held one is done
/// again, its MTU included.
#[test]
fn after_a_refusal_every_lease_is_accounted_for() {
    let nic = Nic {
        index: 2,
        name: "eth0".into(),
        mac: [2; 6],
        metric: 100,
    };
    let (a, b, c) = (
        lease("10.77.9.20", None),
        lease("10.77.9.21", None),
        lease("10.77.9.22", None),
    );
    let calls = Calls::default();
    let mut apply = Refusing {
        inner: Nothing,
        refuse: vec![1, 2, 4],
        calls: Arc::clone(&calls),
    };
    let mut on_nic = Vec::new();
    place(&mut apply, &nic, &mut on_nic, &a, &a, false).unwrap();
    assert_eq!(on_nic, std::slice::from_ref(&a));
    // a to b is refused, and so is the first removal of a on the retry.
    place(&mut apply, &nic, &mut on_nic, &b, &b, false).unwrap_err();
    assert_eq!(on_nic, [a.clone(), b.clone()]);
    place(&mut apply, &nic, &mut on_nic, &b, &b, true).unwrap_err();
    assert_eq!(on_nic, [a.clone(), b.clone()]);
    // By now the client holds c: a goes, and b's removal is refused.
    place(&mut apply, &nic, &mut on_nic, &c, &c, true).unwrap_err();
    assert_eq!(on_nic, std::slice::from_ref(&b));
    place(&mut apply, &nic, &mut on_nic, &c, &c, true).unwrap();
    assert_eq!(on_nic, std::slice::from_ref(&c));
    let gone = |l: &Lease| (Some(l.clone()), None);
    assert_eq!(
        *calls.lock().unwrap(),
        [
            (None, Some(a.clone())),
            (Some(a.clone()), Some(b.clone())),
            gone(&a),
            gone(&a),
            gone(&b),
            gone(&b),
            (None, Some(c)),
        ]
    );
}

#[test]
fn the_resolver_is_the_default_routes() {
    let storage = lease("10.1.0.5", None);
    let first = lease("10.2.0.5", Some("10.2.0.1"));
    let second = lease("10.3.0.5", Some("10.3.0.1"));
    assert_eq!(winner(&[&storage, &first, &second]), Some(&first));
    assert_eq!(winner(&[&storage]), Some(&storage));
    assert_eq!(winner(&[]), None);
}

/// A NIC in a new namespace whose far end is `Server`'s, and a parser.
struct Rig {
    nl: Netlink,
    client: Link,
    server: Server,
    parser_path: PathBuf,
}

fn rig() -> Rig {
    let mut nl = Netlink::new().unwrap();
    veth(&mut nl, "nlc0", "nls0");
    let links = nl.links().unwrap();
    let client = links.iter().find(|l| l.name == "nlc0").unwrap().clone();
    let s = links.iter().find(|l| l.name == "nls0").unwrap().clone();
    nl.call(rtnl::link_up(0, s.index)).unwrap();
    let server = Server {
        sock: sys::packet_socket(s.index, wire::SERVER_PORT).unwrap(),
        mac: s.mac.unwrap(),
        via_stack: None,
    };
    let parser_path = temp("parse");
    let listener = listen_at(&parser_path).unwrap();
    let caller = rustix::process::geteuid().as_raw();
    std::thread::spawn(move || serve(&listener, caller, &mut io::sink()));
    Rig {
        nl,
        client,
        server,
        parser_path,
    }
}

/// A lease netlink refuses is tried again on a timer, with no word from the
/// server, and then holds.
#[test]
fn a_refused_lease_is_applied_on_the_next_try() {
    let Some(()) = in_netns(|| {
        let mut r = rig();
        let log = Log::default();
        let calls = Calls::default();
        let mut applier = Applier::start(
            Refusing {
                inner: Netlink::new().unwrap(),
                refuse: vec![0],
                calls: Arc::clone(&calls),
            },
            &Selector::new(["name:nlc0"]).unwrap(),
            |n| n.inner.links(),
            |n, index| n.inner.call(rtnl::link_up(0, index)),
            &r.parser_path,
            &temp("resolv.conf"),
            Box::new(log.clone()),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while addresses(&mut r.nl, r.client.index).is_empty() {
            assert!(Instant::now() < deadline, "no lease: {}", log.text());
            applier.turn(Duration::from_millis(50)).unwrap();
            r.server.answer(|_| true);
        }
        let text = log.text();
        assert!(text.contains("nlc0 apply: "), "{text}");
        assert!(text.contains("again in 4 s"), "{text}");
        assert!(text.contains("nlc0 lease 10.77.9.20/24"), "{text}");
        // The lifetime is what the lease had left, not its whole time.
        assert!(lifetime(&mut r.nl, r.client.index) <= 596);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[1].0.is_none());
    }) else {
        return;
    };
}

/// The kernel takes an 802.1Q tag off before a packet socket sees the
/// frame; the filter drops it by its packet type.
#[test]
fn a_tagged_frame_is_never_read() {
    let Some(()) = in_netns(|| {
        let mut r = rig();
        let index = r.client.index;
        r.nl.call(rtnl::link_up(0, index)).unwrap();
        let sock = sys::packet_socket(index, wire::CLIENT_PORT).unwrap();
        let reply = |xid| {
            server_frame(
                (r.server.mac, SERVER_IP.parse().unwrap()),
                (r.client.mac.unwrap(), LEASED.parse().unwrap()),
                xid,
                LEASED.parse().unwrap(),
                r.client.mac.unwrap(),
                &crate::testutil::lease_options(5),
            )
        };
        let (plain, other) = (reply(7), reply(8));
        let mut tagged = other[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0, 0, 5]);
        tagged.extend_from_slice(&other[12..]);
        // A link just brought up loses frames until the kernel starts its
        // queue, so both are sent until enough of the plain ones are read.
        let mut buf = vec![0u8; MAX_FRAME];
        let mut read = 0;
        let deadline = Instant::now() + Duration::from_secs(20);
        while read < 5 {
            assert!(Instant::now() < deadline, "read {read}");
            let _ = send(&r.server.sock, &tagged, SendFlags::empty());
            let _ = send(&r.server.sock, &plain, SendFlags::empty());
            std::thread::sleep(Duration::from_millis(10));
            while let Ok(f) = sys::recv_frame(&sock, &mut buf) {
                assert_eq!(&buf[..f.copied], &plain[..]);
                read += 1;
            }
        }
    }) else {
        return;
    };
}
