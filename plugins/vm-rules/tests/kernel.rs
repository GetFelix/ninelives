//! The program in a real kernel, on frames as a guest's port has them. It
//! needs root and a kernel with tcx (6.6), and skips without.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::io;
use std::net::Ipv4Addr;

use nl_vm_rules::bpf::Loaded;
use nl_vm_rules::rule::{self, From, Held, Range, Rule};

/// The loopback interface, which each network namespace has.
const PORT: u32 = 1;
const GUEST: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 10);
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 11);
const FAR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

fn loaded() -> Option<Loaded> {
    match Loaded::load() {
        Ok(l) => Some(l),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("skipped, for it needs root: {e}");
            assert!(std::env::var_os("CI").is_none(), "CI runs it as root");
            None
        }
        Err(e) => panic!("{e}"),
    }
}

fn held(lines: &[&str]) -> Vec<Held> {
    let office = Range::read("10.20.0.0/24").unwrap();
    lines
        .iter()
        .map(|line| {
            let rule = Rule::read(line).unwrap();
            let from = match rule.from {
                From::Any => Range::ALL,
                From::Range(range) => range,
                From::Network(name) if name == "office" => office,
                From::Network(name) => panic!("{name}"),
            };
            Held {
                proto: rule.proto,
                ports: rule.ports,
                from,
            }
        })
        .collect()
}

fn allow(l: &Loaded, lines: &[&str]) {
    let entry = rule::entry(Some(&held(lines))).unwrap();
    l.ports.write(PORT, &entry).unwrap();
}

/// An IPv4 packet.
fn packet(proto: u8, from: Ipv4Addr, to: Ipv4Addr, fragment: u16, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(20 + body.len()).unwrap();
    let mut out = vec![0x45, 0];
    out.extend(length.to_be_bytes());
    out.extend([0, 7]);
    out.extend(fragment.to_be_bytes());
    out.extend([64, proto, 0, 0]);
    out.extend(from.octets());
    out.extend(to.octets());
    out.extend(body);
    out
}

fn frame(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![2, 0x4e, 0, 0, 0, 1, 2, 0x4e, 0, 0, 0, 2];
    out.extend(kind.to_be_bytes());
    out.extend(body);
    out.resize(out.len().max(60), 0);
    out
}

fn tcp(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), flags: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(from.1.to_be_bytes());
    body.extend(to.1.to_be_bytes());
    body.extend([0; 8]);
    body.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    packet(TCP, from.0, to.0, 0, &body)
}

fn udp(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16)) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(from.1.to_be_bytes());
    body.extend(to.1.to_be_bytes());
    body.extend([0, 12, 0, 0, 1, 2, 3, 4]);
    packet(UDP, from.0, to.0, 0, &body)
}

fn icmp(from: Ipv4Addr, to: Ipv4Addr, kind: u8, id: u16, about: &[u8]) -> Vec<u8> {
    let mut body = vec![kind, 0, 0, 0];
    body.extend(id.to_be_bytes());
    body.extend([0, 1]);
    body.extend(about);
    packet(ICMP, from, to, 0, &body)
}

struct Port(Loaded);

impl Port {
    fn to(&self, packet: &[u8]) -> bool {
        self.0
            .to_guest
            .passes(&frame(0x0800, packet), PORT)
            .unwrap()
    }

    fn from(&self, packet: &[u8]) -> bool {
        self.0
            .from_guest
            .passes(&frame(0x0800, packet), PORT)
            .unwrap()
    }
}

#[test]
fn a_port_with_no_entry_passes_nothing() {
    let Some(l) = loaded() else { return };
    let ask = tcp((OTHER, 5000), (GUEST, 80), SYN);
    let arp = frame(0x0806, &[0; 28]);
    for program in [&l.to_guest, &l.from_guest] {
        assert!(!program.passes(&frame(0x0800, &ask), PORT).unwrap());
        assert!(!program.passes(&arp, PORT).unwrap());
    }
    // One for another port changes nothing here.
    l.ports.write(7, &rule::entry(None).unwrap()).unwrap();
    assert!(!l.to_guest.passes(&arp, PORT).unwrap());
    assert_eq!(l.ports.all().unwrap(), [7]);
    assert!(l.ports.remove(7).unwrap());
    assert!(!l.ports.remove(7).unwrap());

    // A card with no list.
    l.ports.write(PORT, &rule::entry(None).unwrap()).unwrap();
    for program in [&l.to_guest, &l.from_guest] {
        assert!(program.passes(&frame(0x0800, &ask), PORT).unwrap());
        assert!(program.passes(&arp, PORT).unwrap());
    }
    // It has no IPv6 in it: the packet filter lets none through either.
    assert!(!l.to_guest.passes(&frame(0x86dd, &[0; 40]), PORT).unwrap());
}

#[test]
fn a_rule_lets_in_what_it_says() {
    let Some(l) = loaded() else { return };
    let p = Port(l);
    allow(
        &p.0,
        &["tcp 5432 from office", "udp 5000-5100 from 192.0.2.1"],
    );
    let to = |port| (GUEST, port);
    assert!(p.to(&tcp((OTHER, 40000), to(5432), SYN)));
    assert!(p.to(&tcp((OTHER, 40000), to(5432), ACK)));
    assert!(!p.to(&tcp((OTHER, 40000), to(5433), SYN)));
    assert!(!p.to(&tcp((OTHER, 40000), to(5431), SYN)));
    assert!(!p.to(&tcp((FAR, 40000), to(5432), SYN)));
    assert!(!p.to(&udp((OTHER, 40000), to(5432))));
    for (port, passes) in [(4999, false), (5000, true), (5100, true), (5101, false)] {
        assert_eq!(p.to(&udp((FAR, 53), to(port))), passes, "{port}");
    }
    assert!(!p.to(&icmp(OTHER, GUEST, 8, 1, &[])));
    // Another protocol, for which no rule is.
    assert!(!p.to(&packet(132, OTHER, GUEST, 0, &[0; 12])));

    allow(&p.0, &["any from 10.20.0.11"]);
    assert!(p.to(&packet(132, OTHER, GUEST, 0, &[0; 12])));
    assert!(p.to(&packet(50, OTHER, GUEST, 0, &[0; 2])));
    assert!(p.to(&icmp(OTHER, GUEST, 8, 1, &[])));
    assert!(!p.to(&packet(132, FAR, GUEST, 0, &[0; 12])));
    allow(&p.0, &["icmp from office"]);
    assert!(p.to(&icmp(OTHER, GUEST, 8, 1, &[])));
    assert!(!p.to(&icmp(FAR, GUEST, 8, 1, &[])));
    // The last of as many as there may be.
    let mut most = vec!["tcp 1 from any"; rule::MOST - 1];
    most.push("tcp 9 from any");
    allow(&p.0, &most);
    assert!(p.to(&tcp((FAR, 1), to(9), SYN)));
    assert!(!p.to(&tcp((FAR, 1), to(8), SYN)));
}

#[test]
fn answers_to_what_the_guest_began_come_in() {
    let Some(l) = loaded() else { return };
    let p = Port(l);
    allow(&p.0, &[]);
    let (near, web) = ((GUEST, 40000), (FAR, 443));
    let answer = tcp(web, near, SYN | ACK);
    assert!(!p.to(&answer));
    assert!(p.from(&tcp(near, web, SYN)));
    assert!(p.to(&answer));
    assert!(p.to(&tcp(web, near, ACK)));
    // Not from another port or address, nor to another port.
    assert!(!p.to(&tcp((FAR, 80), near, ACK)));
    assert!(!p.to(&tcp((OTHER, 443), near, ACK)));
    assert!(!p.to(&tcp(web, (GUEST, 40001), ACK)));

    let (ask, dns) = ((GUEST, 5353), (FAR, 53));
    assert!(!p.to(&udp(dns, ask)));
    assert!(p.from(&udp(ask, dns)));
    assert!(p.to(&udp(dns, ask)));

    assert!(!p.to(&icmp(FAR, GUEST, 0, 9, &[])));
    assert!(p.from(&icmp(GUEST, FAR, 8, 9, &[])));
    assert!(p.to(&icmp(FAR, GUEST, 0, 9, &[])));
    assert!(!p.to(&icmp(FAR, GUEST, 0, 8, &[])));
    // Nor may the other side ask back.
    assert!(!p.to(&icmp(FAR, GUEST, 8, 9, &[])));

    // The responder's, whoever the guest asked.
    assert!(p.to(&udp((OTHER, 67), (GUEST, 68))));
    assert!(!p.to(&udp((OTHER, 67), (GUEST, 69))));
}

#[test]
fn an_error_comes_in_with_what_it_is_about() {
    let Some(l) = loaded() else { return };
    let p = Port(l);
    allow(&p.0, &["tcp 80 from office"]);
    let (near, web) = ((GUEST, 40000), (FAR, 443));
    let sent = tcp(near, web, SYN);
    let router = Ipv4Addr::new(10, 20, 0, 1);
    let too_big = icmp(router, GUEST, 3, 0, &sent);
    assert!(!p.to(&too_big));
    assert!(p.from(&sent));
    assert!(p.to(&too_big));
    assert!(p.to(&icmp(router, GUEST, 11, 0, &sent[..28])));
    assert!(!p.to(&icmp(router, GUEST, 5, 0, &sent)));
    assert!(!p.to(&icmp(router, GUEST, 3, 0, &sent[..20])));
    // About an answer to what a rule let in, and to what none did.
    let gave = |port, to| tcp((GUEST, port), (to, 5000), ACK);
    assert!(p.to(&icmp(router, GUEST, 3, 0, &gave(80, OTHER))));
    assert!(!p.to(&icmp(router, GUEST, 3, 0, &gave(81, OTHER))));
    assert!(!p.to(&icmp(router, GUEST, 3, 0, &gave(80, FAR))));
    // About a ping.
    let ping = icmp(GUEST, FAR, 8, 3, &[]);
    assert!(!p.to(&icmp(router, GUEST, 11, 0, &ping)));
    assert!(p.from(&ping));
    assert!(p.to(&icmp(router, GUEST, 11, 0, &ping)));
}

#[test]
fn a_rule_that_is_taken_away_ends_what_came_in_by_it() {
    let Some(l) = loaded() else { return };
    let p = Port(l);
    allow(&p.0, &["any from office"]);
    let (client, server) = ((OTHER, 40000), (GUEST, 5432));
    assert!(p.to(&tcp(client, server, SYN)));
    assert!(p.from(&tcp(server, client, SYN | ACK)));
    assert!(p.to(&tcp(client, server, ACK)));
    assert!(p.to(&udp(client, server)));
    assert!(p.from(&udp(server, client)));
    allow(&p.0, &[]);
    assert!(p.from(&tcp(server, client, ACK)));
    assert!(!p.to(&tcp(client, server, ACK)));
    assert!(!p.to(&udp(client, server)));

    // What the guest began goes on, also from before it had a list.
    p.0.ports.write(PORT, &rule::entry(None).unwrap()).unwrap();
    let web = (FAR, 443);
    assert!(p.from(&tcp((GUEST, 41000), web, SYN)));
    allow(&p.0, &[]);
    assert!(p.to(&tcp(web, (GUEST, 41000), ACK)));
}

#[test]
fn a_part_of_a_packet_is_no_way_around() {
    let Some(l) = loaded() else { return };
    let p = Port(l);
    allow(&p.0, &["tcp 80 from any"]);
    let whole = tcp((FAR, 5000), (GUEST, 22), SYN);
    let part = |at: u16, body: &[u8]| packet(TCP, FAR, GUEST, at, body);
    // The first part has the ports, and is looked at as a whole one is.
    assert!(!p.to(&part(0x2000, &whole[20..])));
    assert!(p.to(&part(0x2000, &tcp((FAR, 5000), (GUEST, 80), SYN)[20..])));
    // The second eight bytes of the header.
    assert!(!p.to(&part(1, &whole[28..])));
    assert!(p.to(&part(100, &[0; 64])));
    // Cut short, or not IPv4 at all.
    assert!(!p.to(&part(0, &whole[20..24])));
    let mut other = whole.clone();
    other[0] = 0x65;
    assert!(!p.to(&other));
    other[0] = 0x44;
    assert!(!p.to(&other));
    // Options before the ports.
    let mut options = vec![0x46, 0, 0, 44, 0, 7, 0, 0, 64, TCP, 0, 0];
    options.extend(FAR.octets());
    options.extend(GUEST.octets());
    options.extend([1, 1, 1, 0]);
    options.extend(&tcp((FAR, 5000), (GUEST, 80), SYN)[20..]);
    assert!(p.to(&options));
    let at = 24 + 3;
    options[at] = 22;
    assert!(!p.to(&options));
}
