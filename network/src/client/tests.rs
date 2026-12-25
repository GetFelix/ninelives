#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use super::*;
use crate::testutil::{CLIENT, Rng, SERVER_MAC, frame, ip, lease_options};
use crate::wire;

fn sends(actions: &[Action]) -> Vec<Outgoing> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(o) => Some(*o),
            _ => None,
        })
        .collect()
}

fn one_send(actions: &[Action]) -> Outgoing {
    let s = sends(actions);
    assert_eq!(s.len(), 1, "{actions:?}");
    s[0]
}

/// Ticks at each of the client's times until it sends, past any note.
fn next_send(c: &mut Client, rng: &mut Rng) -> (u64, Outgoing) {
    loop {
        let t = c.next_ms();
        let s = sends(&c.tick(t, rng));
        if let [o] = s[..] {
            return (t, o);
        }
        assert!(s.is_empty(), "{s:?}");
    }
}

/// A server's reply to `xid`, read as the parser reads it.
fn reply(kind: u8, xid: u32, yiaddr: &str) -> Reply {
    wire::parse(&frame(xid, yiaddr, &lease_options(kind))).unwrap()
}

fn nak(xid: u32) -> Reply {
    wire::parse(&frame(
        xid,
        "0.0.0.0",
        &[(53, vec![6]), (54, ip("10.0.2.2").octets().to_vec())],
    ))
    .unwrap()
}

/// A client bound at `at` ms to 10.0.2.15 for an hour.
fn bound(rng: &mut Rng) -> (Client, u64) {
    let mut c = Client::new(CLIENT, 0, rng);
    let d = one_send(&c.tick(1_000, rng));
    let r = one_send(&c.reply(1_100, &reply(2, d.xid, "10.0.2.15"), rng));
    let acts = c.reply(1_200, &reply(5, r.xid, "10.0.2.15"), rng);
    assert!(
        matches!(&acts[..], [Action::Apply { old: None, .. }]),
        "{acts:?}"
    );
    (c, 1_200)
}

#[test]
fn discover_offer_request_ack_binds_and_applies_once() {
    let mut rng = Rng(1);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    assert!(c.next_ms() <= 1_000);
    assert!(c.tick(0, &mut rng).is_empty() || c.next_ms() == 0);
    let d = one_send(&c.tick(1_000, &mut rng));
    assert_eq!(d.kind, Send::Discover);
    assert_eq!(d.to, To::Broadcast);
    assert_eq!(d.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(*c.state(), State::Selecting);
    let r = one_send(&c.reply(1_100, &reply(2, d.xid, "10.0.2.15"), &mut rng));
    assert_eq!(r.kind, Send::Request);
    assert_eq!(r.xid, d.xid);
    assert_eq!(r.requested, Some(ip("10.0.2.15")));
    assert_eq!(r.server, Some(ip("10.0.2.2")));
    assert_eq!(r.to, To::Broadcast);
    let acts = c.reply(1_200, &reply(5, d.xid, "10.0.2.15"), &mut rng);
    let [Action::Apply { old: None, new }] = &acts[..] else {
        panic!("{acts:?}")
    };
    assert_eq!(new.address, ip("10.0.2.15"));
    assert_eq!(*c.state(), State::Bound);
    let held = c.held().unwrap();
    assert_eq!(held.server_mac, SERVER_MAC);
    assert_eq!(c.next_ms(), 1_200 + 1_800_000);
    // A second ack for the same exchange changes nothing.
    assert!(
        c.reply(1_300, &reply(5, d.xid, "10.0.2.15"), &mut rng)
            .is_empty()
    );
}

#[test]
fn replies_for_another_exchange_or_client_are_not_read() {
    let mut rng = Rng(2);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    let d = one_send(&c.tick(1_000, &mut rng));
    assert!(
        c.reply(1_100, &reply(2, d.xid ^ 1, "10.0.2.15"), &mut rng)
            .is_empty()
    );
    let mut other = reply(2, d.xid, "10.0.2.15");
    other.chaddr = [0x52, 0x54, 0, 9, 9, 9];
    assert!(c.reply(1_100, &other, &mut rng).is_empty());
    // An ack or a nak in SELECTING is not an answer to a DISCOVER.
    assert!(
        c.reply(1_100, &reply(5, d.xid, "10.0.2.15"), &mut rng)
            .is_empty()
    );
    assert!(c.reply(1_100, &nak(d.xid), &mut rng).is_empty());
    assert_eq!(*c.state(), State::Selecting);
    let r = one_send(&c.reply(1_100, &reply(2, d.xid, "10.0.2.15"), &mut rng));
    // In REQUESTING only the server asked counts.
    let mut elsewhere = reply(5, r.xid, "10.0.2.15");
    elsewhere.server = Some(ip("10.0.2.99"));
    assert!(c.reply(1_200, &elsewhere, &mut rng).is_empty());
    let mut elsewhere_nak = nak(r.xid);
    elsewhere_nak.server = Some(ip("10.0.2.99"));
    assert!(c.reply(1_200, &elsewhere_nak, &mut rng).is_empty());
    assert!(matches!(c.state(), State::Requesting { .. }));
}

#[test]
fn an_offer_outside_the_bounds_is_noted_and_the_next_one_taken() {
    let mut rng = Rng(3);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    let d = one_send(&c.tick(1_000, &mut rng));
    let acts = c.reply(1_100, &reply(2, d.xid, "127.0.0.1"), &mut rng);
    assert_eq!(acts, vec![Action::Note(Note::Refused(Reason::Address))]);
    assert_eq!(*c.state(), State::Selecting);
    assert_eq!(
        one_send(&c.reply(1_200, &reply(2, d.xid, "10.0.2.15"), &mut rng)).requested,
        Some(ip("10.0.2.15"))
    );
}

#[test]
fn retransmits_back_off_from_4_to_64_seconds_with_up_to_a_second_more() {
    let mut rng = Rng(4);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    let mut now = c.next_ms();
    let d = one_send(&c.tick(now, &mut rng));
    let mut times = vec![now];
    for _ in 0..8 {
        let (t, again) = next_send(&mut c, &mut rng);
        now = t;
        assert_eq!((again.kind, again.xid), (Send::Discover, d.xid));
        times.push(now);
    }
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    for (gap, base) in gaps.iter().zip([4, 8, 16, 32, 64, 64, 64, 64]) {
        assert!((base * 1000..=base * 1000 + 1000).contains(gap), "{gaps:?}");
    }
    // The secs field counts from the exchange's start.
    let (t, o) = next_send(&mut c, &mut rng);
    assert_eq!(u64::from(o.secs), (t - times[0]) / 1000);
}

#[test]
fn requesting_gives_up_after_four_requests_and_discovers_again() {
    let mut rng = Rng(5);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    let d = one_send(&c.tick(1_000, &mut rng));
    one_send(&c.reply(1_100, &reply(2, d.xid, "10.0.2.15"), &mut rng));
    for _ in 0..4 {
        assert_eq!(next_send(&mut c, &mut rng).1.kind, Send::Request);
    }
    let (_, again) = next_send(&mut c, &mut rng);
    assert_eq!(again.kind, Send::Discover);
    assert_ne!(again.xid, d.xid);
    assert_eq!(*c.state(), State::Selecting);
}

#[test]
fn a_nak_waits_ten_seconds_before_starting_over() {
    let mut rng = Rng(6);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    let d = one_send(&c.tick(1_000, &mut rng));
    one_send(&c.reply(1_100, &reply(2, d.xid, "10.0.2.15"), &mut rng));
    assert_eq!(
        c.reply(1_200, &nak(d.xid), &mut rng),
        vec![Action::Note(Note::Nak)]
    );
    assert_eq!(*c.state(), State::Init);
    assert!(sends(&c.tick(11_199, &mut rng)).is_empty());
    assert_eq!(one_send(&c.tick(11_200, &mut rng)).kind, Send::Discover);
}

#[test]
fn renewing_goes_to_the_server_then_rebinding_broadcasts_then_the_lease_ends() {
    let mut rng = Rng(7);
    let (mut c, at) = bound(&mut rng);
    let held = c.held().unwrap().clone();
    assert!(sends(&c.tick(held.t1_ms() - 1, &mut rng)).is_empty());
    let r = one_send(&c.tick(held.t1_ms(), &mut rng));
    assert_eq!(r.kind, Send::Request);
    assert_eq!(r.ciaddr, ip("10.0.2.15"));
    assert_eq!((r.requested, r.server), (None, None));
    assert_eq!(
        r.to,
        To::Server {
            mac: SERVER_MAC,
            ip: ip("10.0.2.2")
        }
    );
    assert_eq!(*c.state(), State::Renewing);
    // Half the time to T2: (3150 - 1800) / 2 s.
    assert_eq!(c.next_ms(), held.t1_ms() + 675_000);
    let again = one_send(&c.tick(c.next_ms(), &mut rng));
    assert_eq!(again.xid, r.xid);
    // The waits shrink but never under a minute, and stop at T2.
    while c.next_ms() < held.t2_ms() {
        let t = c.next_ms();
        let s = one_send(&c.tick(t, &mut rng));
        assert!(matches!(s.to, To::Server { .. }));
        assert!(c.next_ms() - t >= 60_000 || c.next_ms() == held.t2_ms());
    }
    let b = one_send(&c.tick(held.t2_ms(), &mut rng));
    assert_eq!(b.to, To::Broadcast);
    assert_eq!(b.ciaddr, ip("10.0.2.15"));
    assert_ne!(b.xid, r.xid);
    assert_eq!(*c.state(), State::Rebinding);
    while c.next_ms() < held.end_ms() {
        let t = c.next_ms();
        assert_eq!(one_send(&c.tick(t, &mut rng)).to, To::Broadcast);
    }
    let acts = c.tick(held.end_ms(), &mut rng);
    assert_eq!(acts[0], Action::Note(Note::Expired));
    assert_eq!(acts[1], Action::Remove(held.lease.clone()));
    assert_eq!(one_send(&acts).kind, Send::Discover);
    assert!(c.held().is_none());
    assert!(at > 0);
}

#[test]
fn every_renewal_ack_applies_the_lease_again_changed_or_not() {
    let mut rng = Rng(8);
    let (mut c, _) = bound(&mut rng);
    let t1 = c.held().unwrap().t1_ms();
    let r = one_send(&c.tick(t1, &mut rng));
    // The same lease: applied over itself, so the address's kernel lifetime
    // starts over.
    let acts = c.reply(t1 + 10, &reply(5, r.xid, "10.0.2.15"), &mut rng);
    let [
        Action::Apply {
            old: Some(old),
            new,
        },
    ] = &acts[..]
    else {
        panic!("{acts:?}")
    };
    assert_eq!(old, new);
    assert_eq!(*c.state(), State::Bound);
    assert_eq!(c.held().unwrap().acked_ms, t1 + 10);
    let t1 = c.held().unwrap().t1_ms();
    let r = one_send(&c.tick(t1, &mut rng));
    let acts = c.reply(t1 + 10, &reply(5, r.xid, "10.0.2.16"), &mut rng);
    let [
        Action::Apply {
            old: Some(old),
            new,
        },
    ] = &acts[..]
    else {
        panic!("{acts:?}")
    };
    assert_eq!(
        (old.address, new.address),
        (ip("10.0.2.15"), ip("10.0.2.16"))
    );
}

#[test]
fn renewing_hears_only_its_server_and_a_nak_takes_the_lease_away() {
    let mut rng = Rng(9);
    let (mut c, _) = bound(&mut rng);
    let t1 = c.held().unwrap().t1_ms();
    let r = one_send(&c.tick(t1, &mut rng));
    let mut other = nak(r.xid);
    other.server = Some(ip("10.0.2.99"));
    assert!(c.reply(t1 + 5, &other, &mut rng).is_empty());
    let lease = c.held().unwrap().lease.clone();
    let acts = c.reply(t1 + 10, &nak(r.xid), &mut rng);
    assert_eq!(acts, vec![Action::Note(Note::Nak), Action::Remove(lease)]);
    assert!(c.held().is_none());
    assert!(sends(&c.tick(t1 + 10_009, &mut rng)).is_empty());
    assert_eq!(
        one_send(&c.tick(t1 + 10_010, &mut rng)).kind,
        Send::Discover
    );
}

#[test]
fn rebinding_takes_an_ack_from_any_server() {
    let mut rng = Rng(10);
    let (mut c, _) = bound(&mut rng);
    let t2 = c.held().unwrap().t2_ms();
    let b = one_send(&c.tick(t2, &mut rng));
    let mut other = reply(5, b.xid, "10.0.2.15");
    other.server = Some(ip("10.0.2.9"));
    let acts = c.reply(t2 + 10, &other, &mut rng);
    assert!(matches!(&acts[..], [Action::Apply { .. }]), "{acts:?}");
    assert_eq!(c.held().unwrap().lease.server, ip("10.0.2.9"));
}

#[test]
fn carrier_back_renews_at_once_but_not_more_than_every_four_seconds() {
    let mut rng = Rng(11);
    let (mut c, at) = bound(&mut rng);
    c.carrier_up(at + 5_000);
    let r = one_send(&c.tick(at + 5_000, &mut rng));
    assert!(matches!(r.to, To::Server { .. }));
    for dt in [100, 200, 300] {
        c.carrier_up(at + 5_000 + dt);
        assert!(sends(&c.tick(at + 5_000 + dt, &mut rng)).is_empty());
    }
    c.carrier_up(at + 9_000);
    assert_eq!(one_send(&c.tick(at + 9_000, &mut rng)).kind, Send::Request);
    // T2 and the lease's end stay where they were.
    let held = c.held().unwrap();
    assert_eq!(held.t2_ms(), at + 3_150_000);
    assert_eq!(held.end_ms(), at + 3_600_000);
}

#[test]
fn no_lease_is_noted_after_a_minute_then_hourly() {
    let mut rng = Rng(12);
    let mut c = Client::new(CLIENT, 0, &mut rng);
    let mut notes = Vec::new();
    let mut now = 0;
    while now < 2 * 3_600_000 + 120_000 {
        now = c.next_ms();
        for a in c.tick(now, &mut rng) {
            if let Action::Note(Note::NoLease { since_ms }) = a {
                notes.push((now, since_ms));
            }
        }
    }
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert_eq!(notes[0], (60_000, 60_000));
    assert_eq!(notes[1].0, 60_000 + 3_600_000);
    assert_eq!(notes[2].0, 60_000 + 2 * 3_600_000);
}

/// N5 and N6 under anything the network sends: random replies, right and
/// wrong, at random times, with carrier flapping. No two DISCOVERs closer
/// than 4 s, nothing sent within 10 s of a NAK that was heard, and a lease
/// is due to be looked at again no later than its end.
#[test]
fn property_n5_and_n6_under_a_hostile_network() {
    for seed in 1..60u64 {
        let mut rng = Rng(seed);
        let mut net = Rng(seed * 7919);
        let mut c = Client::new(CLIENT, 0, &mut rng);
        let mut now = 0u64;
        let mut last_discover: Option<u64> = None;
        let mut quiet_until = 0u64;
        let mut last_xid = 0u32;
        let mut sent = 0;
        for _ in 0..3_000 {
            now += net.below(3_000) as u64;
            if net.below(4) == 0 {
                now = now.max(c.next_ms());
            }
            let acts = match net.below(6) {
                0 | 1 => c.tick(now, &mut rng),
                2 => {
                    c.carrier_up(now);
                    c.tick(now, &mut rng)
                }
                3 => {
                    let mut r = reply([2, 5][net.below(2)], last_xid, "10.0.2.15");
                    r.lease_secs = Some([0, 60, 120, 3600][net.below(4)]);
                    r.t1 = Some(net.u64() as u32 % 200);
                    r.t2 = Some(net.u64() as u32 % 200);
                    c.reply(now, &r, &mut rng)
                }
                4 => c.reply(now, &nak(last_xid), &mut rng),
                _ => c.reply(now, &reply(5, net.u64() as u32, "10.0.2.15"), &mut rng),
            };
            for a in &acts {
                match a {
                    Action::Send(o) => {
                        sent += 1;
                        assert!(now >= quiet_until, "sent during a NAK's wait");
                        if o.kind == Send::Discover {
                            if let Some(l) = last_discover {
                                assert!(now >= l + DISCOVER_GAP_MS, "{l} {now}");
                            }
                            last_discover = Some(now);
                        }
                        last_xid = o.xid;
                    }
                    Action::Note(Note::Nak) => quiet_until = now + NAK_WAIT_MS,
                    _ => {}
                }
            }
            if let Some(h) = c.held() {
                assert!(c.next_ms() <= h.end_ms());
            }
        }
        assert!(sent > 10);
    }
}
