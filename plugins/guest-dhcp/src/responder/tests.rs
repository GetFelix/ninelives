#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::Ipv4Addr;

use super::*;
use crate::frame::{OPTIONS_AT, checksums_hold, request};

const SERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x67];
const WEB: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
const OTHER: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn lease(mac: [u8; 6], addr: &str) -> Lease {
    Lease {
        mac,
        address: ip(addr),
        prefix: 24,
        gateway: Some(ip("10.0.0.1")),
        dns: vec![ip("10.0.0.2")],
    }
}

fn responder() -> Responder {
    let mut r = Responder::new(ip("10.0.0.3"), SERVER_MAC, 3600);
    r.set_leases(vec![lease(WEB, "10.0.0.5")]).unwrap();
    r
}

/// Option `code`'s value in a reply frame.
fn option(f: &[u8], code: u8) -> Option<Vec<u8>> {
    let mut at = OPTIONS_AT;
    while at < f.len() {
        match f[at] {
            255 => return None,
            0 => at += 1,
            c => {
                let len = usize::from(f[at + 1]);
                if c == code {
                    return Some(f[at + 2..at + 2 + len].to_vec());
                }
                at += 2 + len;
            }
        }
    }
    None
}

fn yiaddr(f: &[u8]) -> Ipv4Addr {
    let at = 14 + 20 + 8 + 16;
    Ipv4Addr::new(f[at], f[at + 1], f[at + 2], f[at + 3])
}

fn ip_dst(f: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(f[30], f[31], f[32], f[33])
}

/// For a guest whose network card can't say it.
#[test]
fn a_lease_on_a_tunnel_says_how_much_fits() {
    let d = request(WEB, WEB, Kind::Discover, 7, Ipv4Addr::UNSPECIFIED, &[]);
    let f = responder().answer(&d).unwrap().unwrap();
    assert_eq!(option(&f, 26), None);
    let f = responder()
        .with_mtu(Some(1370))
        .answer(&d)
        .unwrap()
        .unwrap();
    assert_eq!(option(&f, 26).unwrap(), 1370u16.to_be_bytes());
    assert!(checksums_hold(&f));
}

#[test]
fn a_discover_gets_its_lease_offered_to_its_mac() {
    let r = responder();
    let d = request(WEB, WEB, Kind::Discover, 7, Ipv4Addr::UNSPECIFIED, &[]);
    let f = r.answer(&d).unwrap().unwrap();
    // To the MAC, never broadcast, from the responder.
    assert_eq!(&f[0..6], WEB);
    assert_eq!(&f[6..12], SERVER_MAC);
    assert!(checksums_hold(&f));
    // Option 53 first, right after the cookie, at a fixed offset.
    assert_eq!(&f[OPTIONS_AT..OPTIONS_AT + 3], [53, 1, 2]);
    assert_eq!(yiaddr(&f), ip("10.0.0.5"));
    assert_eq!(ip_dst(&f), ip("10.0.0.5"));
    assert_eq!(option(&f, 54).unwrap(), [10, 0, 0, 3]);
    assert_eq!(option(&f, 51).unwrap(), 3600u32.to_be_bytes());
    assert_eq!(option(&f, 58).unwrap(), 1800u32.to_be_bytes());
    assert_eq!(option(&f, 59).unwrap(), 3150u32.to_be_bytes());
    assert_eq!(option(&f, 1).unwrap(), [255, 255, 255, 0]);
    assert_eq!(option(&f, 3).unwrap(), [10, 0, 0, 1]);
    assert_eq!(option(&f, 6).unwrap(), [10, 0, 0, 2]);
}

#[test]
fn a_request_for_the_lease_is_acked_and_another_address_naked() {
    let r = responder();
    let req = |addr: &str, server: Option<&str>| {
        let mut opts = vec![(50, ip(addr).octets().to_vec())];
        if let Some(s) = server {
            opts.push((54, ip(s).octets().to_vec()));
        }
        request(WEB, WEB, Kind::Request, 9, Ipv4Addr::UNSPECIFIED, &opts)
    };
    let ack = r
        .answer(&req("10.0.0.5", Some("10.0.0.3")))
        .unwrap()
        .unwrap();
    assert_eq!(&ack[OPTIONS_AT..OPTIONS_AT + 3], [53, 1, 5]);
    assert_eq!(&ack[0..6], WEB);
    let nak = r.answer(&req("10.0.0.9", None)).unwrap().unwrap();
    assert_eq!(&nak[OPTIONS_AT..OPTIONS_AT + 3], [53, 1, 6]);
    assert_eq!(&nak[0..6], WEB, "even a NAK is unicast to the MAC");
    assert_eq!(yiaddr(&nak), Ipv4Addr::UNSPECIFIED);
    // A REQUEST for another server's offer gets nothing.
    assert_eq!(r.answer(&req("10.0.0.5", Some("10.0.0.99"))).unwrap(), None);
    // A renewal names its address in ciaddr.
    let renew = request(WEB, WEB, Kind::Request, 10, ip("10.0.0.5"), &[]);
    let ack = r.answer(&renew).unwrap().unwrap();
    assert_eq!(&ack[OPTIONS_AT..OPTIONS_AT + 3], [53, 1, 5]);
}

#[test]
fn the_broadcast_flag_changes_the_ip_destination_only() {
    let r = responder();
    let mut d = request(WEB, WEB, Kind::Discover, 7, Ipv4Addr::UNSPECIFIED, &[]);
    // The flags, at BOOTP offset 10; a zero UDP checksum means none.
    d[14 + 20 + 8 + 10] = 0x80;
    d[14 + 20 + 6] = 0;
    d[14 + 20 + 7] = 0;
    let f = r.answer(&d).unwrap().unwrap();
    assert_eq!(ip_dst(&f), Ipv4Addr::BROADCAST);
    assert_eq!(&f[0..6], WEB);
}

#[test]
fn what_gets_no_answer() {
    let r = responder();
    // A MAC with no lease.
    let d = request(OTHER, OTHER, Kind::Discover, 1, Ipv4Addr::UNSPECIFIED, &[]);
    assert_eq!(r.answer(&d).unwrap(), None);
    // Another guest's MAC in chaddr, from this guest's port.
    let d = request(OTHER, WEB, Kind::Discover, 1, Ipv4Addr::UNSPECIFIED, &[]);
    assert!(r.answer(&d).is_err());
    // A RELEASE, a DECLINE, an INFORM.
    for k in [Kind::Release, Kind::Decline, Kind::Inform] {
        let d = request(WEB, WEB, k, 1, Ipv4Addr::UNSPECIFIED, &[]);
        assert_eq!(r.answer(&d).unwrap(), None);
    }
    // A broken checksum, an option running past the frame, a VLAN tag.
    let mut d = request(WEB, WEB, Kind::Discover, 1, Ipv4Addr::UNSPECIFIED, &[]);
    d[100] ^= 1;
    assert!(r.answer(&d).is_err());
    let mut d = request(WEB, WEB, Kind::Discover, 1, Ipv4Addr::UNSPECIFIED, &[]);
    d.truncate(OPTIONS_AT + 2);
    assert!(r.answer(&d).is_err());
    let mut d = request(WEB, WEB, Kind::Discover, 1, Ipv4Addr::UNSPECIFIED, &[]);
    d[12] = 0x81;
    d[13] = 0x00;
    assert!(r.answer(&d).is_err());
}

#[test]
fn arp_for_its_own_address_only() {
    let r = responder();
    let arp = |target: &str| {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&WEB);
        f.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        f.extend_from_slice(&WEB);
        f.extend_from_slice(&[10, 0, 0, 5]);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&ip(target).octets());
        f
    };
    let f = r.answer(&arp("10.0.0.3")).unwrap().unwrap();
    assert_eq!(f.len(), 60);
    assert_eq!(&f[0..6], WEB);
    assert_eq!(&f[20..22], [0, 2]);
    assert_eq!(&f[22..28], SERVER_MAC);
    assert_eq!(&f[28..32], [10, 0, 0, 3]);
    assert_eq!(r.answer(&arp("10.0.0.1")).unwrap(), None);
    // An ARP whose sender is not the frame's source.
    let mut f = arp("10.0.0.3");
    f[22] ^= 2;
    assert!(r.answer(&f).is_err());
}

#[test]
fn an_announcement_is_an_ack_to_the_mac() {
    let r = responder();
    let f = r.announce(WEB, 0xdead_beef).unwrap();
    assert_eq!(&f[0..6], WEB);
    assert_eq!(&f[OPTIONS_AT..OPTIONS_AT + 3], [53, 1, 5]);
    assert_eq!(yiaddr(&f), ip("10.0.0.5"));
    assert_eq!(ip_dst(&f), ip("10.0.0.5"));
    assert!(checksums_hold(&f));
    assert!(r.announce(OTHER, 1).is_none());
    assert_eq!(r.announce_every_secs(), 1200);
}

#[test]
fn leases_are_checked_whole() {
    let mut r = responder();
    let bad = |l: Lease| {
        let mut r = responder();
        r.set_leases(vec![l]).unwrap_err().1
    };
    let mut l = lease(WEB, "10.0.0.5");
    l.mac = [1, 0, 0x5e, 0, 0, 1];
    assert_eq!(bad(l), LeaseError::Mac);
    assert_eq!(
        bad(Lease {
            prefix: 31,
            ..lease(WEB, "10.0.0.5")
        }),
        LeaseError::Prefix
    );
    for addr in ["10.0.0.0", "10.0.0.255", "10.0.0.3"] {
        assert_eq!(bad(lease(WEB, addr)), LeaseError::Address);
    }
    assert_eq!(
        bad(Lease {
            gateway: Some(ip("10.0.1.1")),
            ..lease(WEB, "10.0.0.5")
        }),
        LeaseError::Gateway
    );
    assert_eq!(
        bad(Lease {
            dns: vec![ip("1.1.1.1"); 4],
            ..lease(WEB, "10.0.0.5")
        }),
        LeaseError::Dns
    );
    // Two on one MAC or one address; and a refused set keeps the old one.
    assert_eq!(
        r.set_leases(vec![lease(WEB, "10.0.0.5"), lease(WEB, "10.0.0.6")]),
        Err((1, LeaseError::Twice))
    );
    assert_eq!(
        r.set_leases(vec![lease(WEB, "10.0.0.5"), lease(OTHER, "10.0.0.5")]),
        Err((1, LeaseError::Twice))
    );
    assert!(r.announce(WEB, 1).is_some());
    r.set_leases(vec![lease(OTHER, "10.0.0.6")]).unwrap();
    assert!(r.announce(WEB, 1).is_none());
    assert_eq!(r.macs().count(), 1);
}
