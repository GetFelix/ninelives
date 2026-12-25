#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::testutil::{Rng, frame, ip, lease_options};
use crate::wire::parse;

fn reply() -> Reply {
    let mut opts = lease_options(5);
    opts.push((58, 100u32.to_be_bytes().to_vec()));
    opts.push((121, vec![0, 10, 0, 2, 1, 32, 10, 0, 2, 1, 0, 0, 0, 0]));
    parse(&frame(77, "10.0.2.15", &opts)).unwrap()
}

#[test]
fn a_reply_round_trips_at_its_fixed_length() {
    let r = reply();
    let m = encode_answer(&Answer::Reply(r.clone())).unwrap();
    assert_eq!(m.len(), REPLY_LEN);
    assert_eq!(decode_answer(&m), Ok(Answer::Reply(r)));
    let bare = Reply {
        kind: Kind::Nak,
        xid: 1,
        chaddr: [1; 6],
        eth_src: [2; 6],
        yiaddr: Ipv4Addr::UNSPECIFIED,
        server: None,
        lease_secs: None,
        t1: None,
        t2: None,
        prefix: None,
        router: None,
        routes: vec![],
        mtu: None,
        dns: vec![],
    };
    let m = encode_answer(&Answer::Reply(bare.clone())).unwrap();
    assert_eq!(m.len(), REPLY_LEN);
    assert_eq!(decode_answer(&m), Ok(Answer::Reply(bare)));
}

#[test]
fn ignored_carries_its_reason() {
    let m = encode_answer(&Answer::Ignored(Reason::UdpChecksum)).unwrap();
    assert_eq!(m, vec![VERSION, IGNORED, Reason::UdpChecksum.code()]);
    assert_eq!(decode_answer(&m), Ok(Answer::Ignored(Reason::UdpChecksum)));
    assert!(decode_answer(&[VERSION, IGNORED, 0]).is_err());
    assert!(decode_answer(&[VERSION, IGNORED, 1, 0]).is_err());
}

#[test]
fn frames_go_unread_and_are_bounded() {
    let f = vec![0xab; MAX_FRAME];
    let m = encode_frame(&f, UdpSum::Check).unwrap();
    assert_eq!(decode_frame(&m), Ok((f.as_slice(), UdpSum::Check)));
    assert!(encode_frame(&[0; MAX_FRAME + 1], UdpSum::Check).is_err());
    let mut long = vec![VERSION, FRAME, 0];
    long.extend_from_slice(&[0; MAX_FRAME + 1]);
    assert!(decode_frame(&long).is_err());
    assert!(decode_frame(&[2, FRAME, 0, 1]).is_err());
    assert!(decode_frame(&[VERSION, REPLY]).is_err());
    assert_eq!(
        decode_frame(&[VERSION, FRAME, 0]),
        Ok((&[][..], UdpSum::Check))
    );
}

/// The kernel's word that a frame's UDP checksum is not filled in yet
/// travels with it as the one flag; any other flag, or none, is refused.
#[test]
fn a_frame_carries_its_checksum_flag_and_nothing_else() {
    let m = encode_frame(&[1, 2, 3], UdpSum::NotReady).unwrap();
    assert_eq!(m, [VERSION, FRAME, 1, 1, 2, 3]);
    assert_eq!(decode_frame(&m), Ok((&[1, 2, 3][..], UdpSum::NotReady)));
    for flags in [2u8, 3, 0x80, 0xff] {
        assert_eq!(
            decode_frame(&[VERSION, FRAME, flags, 1]),
            Err(Malformed("frame flags"))
        );
    }
    assert_eq!(
        decode_frame(&[VERSION, FRAME]),
        Err(Malformed("frame flags"))
    );
}

#[test]
fn every_wrong_length_version_or_type_is_refused() {
    let m = encode_answer(&Answer::Reply(reply())).unwrap();
    for n in 0..m.len() {
        assert!(decode_answer(&m[..n]).is_err(), "{n}");
    }
    let mut long = m.clone();
    long.push(0);
    assert!(decode_answer(&long).is_err());
    let mut v = m.clone();
    v[0] = 2;
    assert!(decode_answer(&v).is_err());
    let mut t = m.clone();
    t[1] = FRAME;
    assert!(decode_answer(&t).is_err());
    let mut k = m.clone();
    k[2] = 1; // a DISCOVER is no answer
    assert!(decode_answer(&k).is_err());
}

#[test]
fn counts_past_their_slots_and_stray_bytes_are_refused() {
    let m = encode_answer(&Answer::Reply(reply())).unwrap();
    let routes_count = REPLY_LEN - (1 + 9 * MAX_ROUTES) - (1 + 4 * MAX_DNS);
    let dns_count = REPLY_LEN - (1 + 4 * MAX_DNS);
    let mut c = m.clone();
    c[routes_count] = (MAX_ROUTES + 1) as u8;
    assert_eq!(decode_answer(&c), Err(Malformed("routes' count")));
    let mut c = m.clone();
    c[dns_count] = (MAX_DNS + 1) as u8;
    assert_eq!(decode_answer(&c), Err(Malformed("DNS servers' count")));
    // An unused route slot and an unused DNS slot that are not zero.
    let mut c = m.clone();
    c[dns_count - 1] = 1;
    assert!(decode_answer(&c).is_err());
    let mut c = m.clone();
    c[REPLY_LEN - 1] = 1;
    assert!(decode_answer(&c).is_err());
    // An absent field that is not zero: no MTU flag, an MTU.
    let mut r = reply();
    r.mtu = None;
    let mut c = encode_answer(&Answer::Reply(r)).unwrap();
    c[routes_count - 2] = 1;
    assert!(decode_answer(&c).is_err());
    // The top flag bit means nothing.
    let mut c = m.clone();
    c[3] |= 0x80;
    assert!(decode_answer(&c).is_err());
}

#[test]
fn too_many_routes_or_dns_servers_cannot_be_encoded() {
    let mut r = reply();
    r.dns = vec![ip("10.0.2.3"); 4];
    assert!(encode_answer(&Answer::Reply(r)).is_err());
    let mut r = reply();
    r.routes = vec![r.routes[0]; MAX_ROUTES + 1];
    assert!(encode_answer(&Answer::Reply(r)).is_err());
}

/// Every message the parser could send decodes to itself, and random or
/// changed bytes either decode to an answer that encodes back to the same
/// bytes or are refused: each answer has one encoding.
#[test]
fn property_one_encoding_per_answer() {
    let mut rng = Rng(42);
    let good = encode_answer(&Answer::Reply(reply())).unwrap();
    for i in 0..50_000 {
        let m = match i % 3 {
            0 => {
                let n = rng.below(REPLY_LEN + 4);
                let mut m = rng.bytes(n);
                if m.len() >= 2 {
                    m[0] = VERSION;
                    m[1] = [REPLY, IGNORED][rng.below(2)];
                }
                m
            }
            1 => {
                let mut m = good.clone();
                let at = rng.below(m.len());
                m[at] = rng.u64() as u8;
                m
            }
            _ => {
                let mut m = vec![0u8; REPLY_LEN];
                m[0] = VERSION;
                m[1] = REPLY;
                m[2] = [2, 5, 6][rng.below(3)];
                m
            }
        };
        if let Ok(a) = decode_answer(&m) {
            assert_eq!(encode_answer(&a).unwrap(), m);
        }
    }
}
