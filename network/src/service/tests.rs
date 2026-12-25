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
                (58, 1u32.to_be_bytes().to_vec()),
                (59, 2u32.to_be_bytes().to_vec()),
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
/// end. The lease is applied as the server gave it, renewed at T1 with a
/// REQUEST to the server from the leased address, and taken away whole
/// when the server answers that renewal with a NAK.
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

        // T1 is a second: the renewal comes from the leased address, and
        // the NAK takes the address and its route away.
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
