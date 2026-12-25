#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::lease;
use crate::testutil::{CLIENT, Rng, SERVER_MAC, frame, ip, lease_options};

const XID: u32 = 0x1234_5678;

fn ack() -> Vec<u8> {
    frame(XID, "10.0.2.15", &lease_options(5))
}

/// Recomputes a frame's IPv4 header and UDP checksums after a test changed
/// it, so the change itself is what is refused.
fn reseal(f: &mut [u8]) {
    let ihl = usize::from(f[ETH] & 0x0f) * 4;
    if ihl < 20 || f.len() < ETH + ihl + 8 {
        return;
    }
    f[ETH + 10] = 0;
    f[ETH + 11] = 0;
    let sum = checksum(&f[ETH..ETH + ihl], 0);
    f[ETH + 10..ETH + 12].copy_from_slice(&sum.to_be_bytes());
    let total = usize::from(u16::from_be_bytes([f[ETH + 2], f[ETH + 3]]));
    if total < ihl + 8 || ETH + total > f.len() {
        return;
    }
    let src = ip_at(&f[ETH..], 12).unwrap();
    let dst = ip_at(&f[ETH..], 16).unwrap();
    let udp = ETH + ihl;
    f[udp + 6] = 0;
    f[udp + 7] = 0;
    let sum = udp_checksum(src, dst, &f[udp..ETH + total]);
    f[udp + 6..udp + 8].copy_from_slice(&sum.to_be_bytes());
}

/// Sets a cut or grown frame's IPv4 and UDP lengths to what it holds.
fn relength(f: &mut [u8]) {
    let total = (f.len() - ETH) as u16;
    f[ETH + 2..ETH + 4].copy_from_slice(&total.to_be_bytes());
    f[ETH + 24..ETH + 26].copy_from_slice(&(total - 20).to_be_bytes());
    reseal(f);
}

#[test]
fn an_ack_reads_whole() {
    let r = parse(&ack()).unwrap();
    assert_eq!(r.kind, Kind::Ack);
    assert_eq!(r.xid, XID);
    assert_eq!(r.chaddr, CLIENT);
    assert_eq!(r.eth_src, SERVER_MAC);
    assert_eq!(r.yiaddr, ip("10.0.2.15"));
    assert_eq!(r.server, Some(ip("10.0.2.2")));
    assert_eq!(r.lease_secs, Some(3600));
    assert_eq!((r.t1, r.t2), (None, None));
    assert_eq!(r.prefix, Some(24));
    assert_eq!(r.router, Some(ip("10.0.2.1")));
    assert!(r.routes.is_empty());
    assert_eq!(r.mtu, Some(1500));
    assert_eq!(r.dns, vec![ip("10.0.2.3"), ip("10.0.2.4")]);
    assert!(lease::check(&r).is_ok());
}

#[test]
fn offers_and_naks_read_and_every_other_type_is_refused() {
    let offer = frame(1, "10.0.2.15", &lease_options(2));
    assert_eq!(parse(&offer).unwrap().kind, Kind::Offer);
    let nak = frame(
        1,
        "0.0.0.0",
        &[(53, vec![6]), (54, ip("10.0.2.2").octets().to_vec())],
    );
    assert_eq!(parse(&nak).unwrap().kind, Kind::Nak);
    for t in [0u8, 1, 3, 4, 7, 8, 9, 200] {
        let f = frame(1, "10.0.2.15", &lease_options(t));
        assert_eq!(parse(&f), Err(Reason::NotForClient), "type {t}");
    }
    let mut no_type = lease_options(5);
    no_type.remove(0);
    assert_eq!(
        parse(&frame(1, "10.0.2.15", &no_type)),
        Err(Reason::NoMessageType)
    );
    let two = frame(1, "10.0.2.15", &[(53, vec![5, 5])]);
    assert_eq!(parse(&two), Err(Reason::OptionLength));
}

#[test]
fn ethernet_ip_and_udp_are_held_to_what_a_reply_is() {
    let good = ack();
    let mut f = good.clone();
    f[12..14].copy_from_slice(&0x8100u16.to_be_bytes()); // a VLAN tag
    assert_eq!(parse(&f), Err(Reason::NotIpv4));
    let mut f = good.clone();
    f[ETH] = 0x65; // version 6
    assert_eq!(parse(&f), Err(Reason::IpHeader));
    let mut f = good.clone();
    f[ETH] = 0x44; // a header of 16 bytes
    assert_eq!(parse(&f), Err(Reason::IpHeader));
    let mut f = good.clone();
    f[ETH + 6] |= 0x20; // more fragments
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::Fragment));
    let mut f = good.clone();
    f[ETH + 7] = 1; // an offset
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::Fragment));
    let mut f = good.clone();
    f[ETH + 9] = 6;
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::NotUdp));
    let mut f = good.clone();
    f[ETH + 8] ^= 1; // TTL, the checksum left as it was
    assert_eq!(parse(&f), Err(Reason::IpChecksum));
    let mut f = good.clone();
    f[ETH + 2..ETH + 4].copy_from_slice(&5000u16.to_be_bytes());
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::IpLength));
    let mut f = good.clone();
    f[ETH + 20..ETH + 22].copy_from_slice(&68u16.to_be_bytes()); // from a client
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::NotDhcpReply));
    let mut f = good.clone();
    let len = u16::from_be_bytes([f[ETH + 24], f[ETH + 25]]);
    f[ETH + 24..ETH + 26].copy_from_slice(&(len - 1).to_be_bytes());
    assert_eq!(parse(&f), Err(Reason::UdpLength));
    let mut f = good.clone();
    let last = f.len() - 1;
    f[last] ^= 0xff;
    assert_eq!(parse(&f), Err(Reason::UdpChecksum));
    let mut f = good.clone();
    f[ETH + 26] = 0;
    f[ETH + 27] = 0;
    f[last] ^= 0xff; // with no checksum the change goes unseen
    assert!(parse(&f).is_ok());
    assert_eq!(parse(&good[..ETH + 10]), Err(Reason::Short));
    assert_eq!(parse(&[]), Err(Reason::Short));
}

#[test]
fn ipv4_options_are_read_past_and_ethernet_padding_ignored() {
    let good = ack();
    let mut f = good[..ETH].to_vec();
    f.push(0x46);
    f.extend_from_slice(&good[ETH + 1..ETH + 20]);
    f.extend_from_slice(&[1, 1, 1, 0]); // four bytes of IPv4 options
    f.extend_from_slice(&good[ETH + 20..]);
    let total = u16::from_be_bytes([f[ETH + 2], f[ETH + 3]]) + 4;
    f[ETH + 2..ETH + 4].copy_from_slice(&total.to_be_bytes());
    reseal(&mut f);
    assert_eq!(parse(&f).unwrap(), parse(&good).unwrap());
    let mut padded = good.clone();
    padded.extend_from_slice(&[0xee; 30]);
    assert_eq!(parse(&padded).unwrap(), parse(&good).unwrap());
}

#[test]
fn bootp_cookie_and_options_must_hold_together() {
    let good = ack();
    let m = ETH + 20 + 8;
    let mut f = good.clone();
    f[m] = 1; // a BOOTREQUEST
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::NotBootReply));
    let mut f = good.clone();
    f[m + 2] = 8; // hlen
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::NotBootReply));
    let mut f = good.clone();
    f[m + 236] = 0;
    reseal(&mut f);
    assert_eq!(parse(&f), Err(Reason::NoCookie));
    // An option whose length runs past the datagram.
    let f = frame(1, "10.0.2.15", &[(53, vec![5]), (12, vec![7; 200])]);
    let start = f.windows(2).position(|w| w == [12, 200]).unwrap();
    let mut cut = f[..start + 50].to_vec();
    relength(&mut cut);
    assert_eq!(parse(&cut), Err(Reason::OptionPastFrame));
    // A code with no length byte.
    let mut cut = f[..start + 1].to_vec();
    relength(&mut cut);
    assert_eq!(parse(&cut), Err(Reason::OptionPastFrame));
}

#[test]
fn options_with_no_end_are_refused() {
    let f = frame(1, "10.0.2.15", &lease_options(5));
    let end = f.iter().rposition(|b| *b == 255).unwrap();
    let mut cut = f[..end].to_vec();
    relength(&mut cut);
    assert_eq!(parse(&cut), Err(Reason::OptionsNoEnd));
}

#[test]
fn split_options_are_joined_and_overload_is_not_followed() {
    let mut opts = lease_options(5);
    opts.retain(|(c, _)| *c != 6);
    opts.push((6, ip("10.0.2.3").octets().to_vec()));
    opts.push((52, vec![3])); // overload: sname and file hold options
    opts.push((6, ip("10.0.2.4").octets().to_vec()));
    let r = parse(&frame(1, "10.0.2.15", &opts)).unwrap();
    assert_eq!(r.dns, vec![ip("10.0.2.3"), ip("10.0.2.4")]);
}

#[test]
fn fixed_options_of_the_wrong_length_are_refused() {
    for (code, value) in [
        (54u8, vec![10, 0, 2]),
        (51, vec![0, 0, 0x0e, 0x10, 0]),
        (58, vec![1]),
        (59, vec![]),
        (1, vec![255, 255, 255]),
        (3, vec![10, 0, 2, 1, 9]),
        (6, vec![]),
        (26, vec![5, 220, 0]),
    ] {
        let mut opts = lease_options(5);
        opts.retain(|(c, _)| *c != code);
        opts.push((code, value));
        assert_eq!(
            parse(&frame(1, "10.0.2.15", &opts)),
            Err(Reason::OptionLength),
            "option {code}"
        );
    }
}

#[test]
fn masks_must_be_contiguous() {
    assert_eq!(mask_prefix(ip("255.255.255.0")), Some(24));
    assert_eq!(mask_prefix(ip("255.255.255.255")), Some(32));
    assert_eq!(mask_prefix(ip("0.0.0.0")), Some(0));
    assert_eq!(mask_prefix(ip("128.0.0.0")), Some(1));
    assert_eq!(mask_prefix(ip("255.0.255.0")), None);
    assert_eq!(mask_prefix(ip("0.255.255.255")), None);
    let mut opts = lease_options(5);
    opts.retain(|(c, _)| *c != 1);
    opts.push((1, vec![255, 255, 0, 255]));
    assert_eq!(parse(&frame(1, "10.0.2.15", &opts)), Err(Reason::BadMask));
}

#[test]
fn classless_routes_read_as_rfc_3442_writes_them() {
    let v = [
        0, 10, 0, 2, 1, // default via 10.0.2.1
        32, 10, 128, 0, 1, 0, 0, 0, 0, // 10.128.0.1/32 on the link
        24, 192, 168, 7, 10, 0, 2, 9, // 192.168.7.0/24 via 10.0.2.9
        9, 172, 128, 10, 0, 2, 9, // 172.128.0.0/9 via 10.0.2.9
    ];
    let route = |d: &str, p, g: &str| Route {
        dest: ip(d),
        prefix: p,
        gateway: ip(g),
    };
    assert_eq!(
        classless(&v).unwrap(),
        vec![
            route("0.0.0.0", 0, "10.0.2.1"),
            route("10.128.0.1", 32, "0.0.0.0"),
            route("192.168.7.0", 24, "10.0.2.9"),
            route("172.128.0.0", 9, "10.0.2.9"),
        ]
    );
    assert_eq!(
        classless(&[33, 0, 0, 0, 0, 1, 2, 3, 4, 5]),
        Err(Reason::BadRoutes)
    );
    assert_eq!(classless(&[24, 10, 0, 2]), Err(Reason::BadRoutes));
    assert_eq!(classless(&[24, 10, 0, 2, 10, 0, 2]), Err(Reason::BadRoutes));
    // Host bits past the prefix.
    assert_eq!(
        classless(&[9, 172, 129, 10, 0, 2, 9]),
        Err(Reason::BadRoutes)
    );
    let many: Vec<u8> = (0..17u8).flat_map(|i| [8, i + 1, 10, 0, 2, 1]).collect();
    assert_eq!(classless(&many), Err(Reason::TooManyRoutes));
    let sixteen: Vec<u8> = (0..16u8).flat_map(|i| [8, i + 1, 10, 0, 2, 1]).collect();
    assert_eq!(classless(&sixteen).unwrap().len(), MAX_ROUTES);
    assert_eq!(classless(&[]), Ok(Vec::new()));
    let mut opts = lease_options(5);
    opts.push((121, v.to_vec()));
    assert_eq!(
        parse(&frame(1, "10.0.2.15", &opts)).unwrap().routes.len(),
        4
    );
}

#[test]
fn only_three_dns_servers_are_kept() {
    let mut opts = lease_options(5);
    opts.retain(|(c, _)| *c != 6);
    opts.push((6, (1..=5u8).flat_map(|i| [10, 0, 2, i]).collect()));
    let r = parse(&frame(1, "10.0.2.15", &opts)).unwrap();
    assert_eq!(r.dns, vec![ip("10.0.2.1"), ip("10.0.2.2"), ip("10.0.2.3")]);
}

#[test]
fn a_discover_and_requests_are_built_as_a_server_reads_them() {
    let d = build(
        CLIENT,
        &Outgoing {
            kind: Send::Discover,
            xid: XID,
            secs: 3,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: None,
            server: None,
            to: To::Broadcast,
        },
    );
    assert!(checksums_hold(&d));
    assert_eq!(&d[..6], &BROADCAST_MAC);
    assert_eq!(&d[6..12], &CLIENT);
    assert_eq!(&d[ETH + 16..ETH + 20], &[255; 4]);
    assert_eq!(
        read_request(&d),
        Some((1, XID, Ipv4Addr::UNSPECIFIED, CLIENT, None, None))
    );
    assert!(d.len() >= ETH + 20 + 8 + MIN_BOOTP);
    let r = build(
        CLIENT,
        &Outgoing {
            kind: Send::Request,
            xid: XID,
            secs: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: Some(ip("10.0.2.15")),
            server: Some(ip("10.0.2.2")),
            to: To::Broadcast,
        },
    );
    assert!(checksums_hold(&r));
    assert_eq!(
        read_request(&r),
        Some((
            3,
            XID,
            Ipv4Addr::UNSPECIFIED,
            CLIENT,
            Some(ip("10.0.2.15")),
            Some(ip("10.0.2.2"))
        ))
    );
    let renew = build(
        CLIENT,
        &Outgoing {
            kind: Send::Request,
            xid: 7,
            secs: 0,
            ciaddr: ip("10.0.2.15"),
            requested: None,
            server: None,
            to: To::Server {
                mac: SERVER_MAC,
                ip: ip("10.0.2.2"),
            },
        },
    );
    assert!(checksums_hold(&renew));
    assert_eq!(&renew[..6], &SERVER_MAC);
    assert_eq!(&renew[ETH + 12..ETH + 16], &ip("10.0.2.15").octets());
    assert_eq!(&renew[ETH + 16..ETH + 20], &ip("10.0.2.2").octets());
    assert_eq!(
        read_request(&renew),
        Some((3, 7, ip("10.0.2.15"), CLIENT, None, None))
    );
    // A client's own frame is never read as a reply.
    assert_eq!(parse(&renew), Err(Reason::NotDhcpReply));
}

#[test]
fn reasons_round_trip_through_their_codes() {
    let mut seen = 0;
    for code in 0..=255u8 {
        if let Some(r) = Reason::from_code(code) {
            assert_eq!(r.code(), code);
            assert!(!r.as_str().is_empty());
            seen += 1;
        }
    }
    assert_eq!(seen, 27);
    assert_eq!(Reason::from_code(0), None);
}

/// Random bytes, and good frames cut, grown and with bytes changed, never
/// panic, and what parses has no more routes or DNS servers than the
/// parser's message holds.
#[test]
fn property_no_input_panics_and_what_parses_is_bounded() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let seeds = [
        ack(),
        frame(9, "10.0.2.15", &lease_options(2)),
        frame(
            9,
            "10.128.0.5",
            &[
                (53, vec![5]),
                (54, vec![10, 128, 0, 1]),
                (51, vec![0, 1, 0, 0]),
                (1, vec![255; 4]),
                (121, vec![32, 10, 128, 0, 1, 0, 0, 0, 0, 0, 10, 128, 0, 1]),
            ],
        ),
    ];
    let mut parsed = 0;
    for i in 0..60_000 {
        let f = match i % 4 {
            0 => {
                let n = rng.below(MAX_FRAME + 1);
                rng.bytes(n)
            }
            1 => {
                let mut f = seeds[rng.below(seeds.len())].clone();
                for _ in 0..=rng.below(4) {
                    let at = rng.below(f.len());
                    f[at] = rng.u64() as u8;
                }
                f
            }
            2 => {
                let mut f = seeds[rng.below(seeds.len())].clone();
                let at = ETH + 28 + rng.below(f.len() - ETH - 28);
                f[at] ^= 1 << rng.below(8);
                reseal(&mut f);
                f
            }
            _ => {
                let mut f = seeds[rng.below(seeds.len())].clone();
                let n = rng.below(f.len() + 64);
                f.resize(n, rng.u64() as u8);
                f
            }
        };
        if let Ok(r) = parse(&f) {
            parsed += 1;
            assert!(r.routes.len() <= MAX_ROUTES);
            assert!(r.dns.len() <= MAX_DNS);
            assert!(r.prefix.is_none_or(|p| p <= 32));
            // Whatever the bounds make of it, they do not panic either.
            let _ = lease::check(&r);
        }
    }
    // The resealed one-bit changes leave many frames whole.
    assert!(parsed > 1000, "{parsed}");
}
