#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;
use crate::entry::Entry;
use crate::renew::tests::{HOUR_MS, Lab, Machine, NOW};
use crate::service::Service;

fn raft(m: &Machine) -> &[u8] {
    m.leaf(Kind::ControlPlaneRaft)
}

fn fetch_as(lab: &mut Lab, client: &[u8], now: u64) -> (Message, Note) {
    fetch(&mut lab.reg, &lab.w.cas, client, Fetch::RaftToken, now).unwrap()
}

fn store(lab: &mut Lab, node: &str, byte: u8) {
    let incarnation = lab.reg.state().node(node).unwrap().incarnation;
    lab.reg
        .commit(&Entry::RaftToken {
            node: node.into(),
            incarnation,
            ciphertext: vec![byte; 300],
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
}

fn fetched(answer: (Message, Note)) -> Vec<u8> {
    match answer {
        (Message::Fetched { ciphertext }, Note::Fetched) => ciphertext,
        other => panic!("not fetched: {other:?}"),
    }
}

fn refused(answer: (Message, Note)) -> (Refusal, Why) {
    match answer {
        (Message::Refused(r), Note::Refused(why)) => (r, why),
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_control_plane_gets_its_stored_ciphertext() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let other = lab.join(2, "core-2", NOW);
    store(&mut lab, "core-1", 1);
    store(&mut lab, "core-2", 2);
    let written = lab.written();
    assert_eq!(fetched(fetch_as(&mut lab, raft(&m), NOW)), vec![1; 300]);
    // Each member gets only its own.
    assert_eq!(fetched(fetch_as(&mut lab, raft(&other), NOW)), vec![2; 300]);
    assert_eq!(lab.written(), written);
}

#[test]
fn nothing_stored_yet_is_a_retry_in_an_hour() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let answer = fetch_as(&mut lab, raft(&m), NOW);
    assert_eq!(
        refused(answer),
        (Refusal::Retry(Duration::from_secs(3600)), Why::NotYet)
    );
    assert!(lab.alerts().is_empty());
}

#[test]
fn only_a_raft_certificate_fetches() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    store(&mut lab, "core-1", 1);
    for kind in [
        Kind::FelixdClient,
        Kind::BrokerTls,
        Kind::BrokerInternal,
        Kind::BrokerControlPlaneClient,
        Kind::ControlPlaneApi,
    ] {
        let answer = fetch_as(&mut lab, m.leaf(kind), NOW);
        assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Kind));
    }
}

#[test]
fn a_superseded_raft_certificate_is_refused_and_alerted() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    store(&mut lab, "core-1", 1);
    let at = NOW + 12 * HOUR_MS;
    let (_, (message, _)) = lab.renew_service(&m, Service::ControlPlane, at);
    assert!(matches!(message, Message::Renewed { .. }));
    let answer = fetch_as(&mut lab, raft(&m), at);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Superseded));
    assert_eq!(
        lab.alerts(),
        vec![(
            AlertKind::SerialSuperseded,
            m.serial(Kind::ControlPlaneRaft).to_vec()
        )]
    );
}

#[test]
fn a_revoked_expired_or_foreign_certificate_gets_nothing() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    store(&mut lab, "core-1", 1);
    // A break-glass window opens renewal past expiry, nothing else.
    lab.break_glass(NOW, NOW + 48 * HOUR_MS, NOW);
    let answer = fetch_as(&mut lab, raft(&m), NOW + 24 * HOUR_MS);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Expired));
    let mut elsewhere = Lab::new();
    let theirs = elsewhere.join(1, "core-1", NOW);
    for client in [b"not a certificate".as_slice(), raft(&theirs)] {
        let answer = fetch_as(&mut lab, client, NOW);
        assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Certificate));
    }
    assert!(lab.alerts().is_empty());
    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "core-1".into(),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let answer = fetch_as(&mut lab, raft(&m), NOW);
    assert_eq!(refused(answer), (Refusal::TokenRefused, Why::Refused));
    assert_eq!(
        lab.alerts(),
        vec![(
            AlertKind::SerialRefused,
            m.serial(Kind::ControlPlaneRaft).to_vec()
        )]
    );
}
