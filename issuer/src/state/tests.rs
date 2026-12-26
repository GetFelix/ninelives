#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::entry::AlertKind;
use crate::testutil::{self, NOW, id, spki};

fn started() -> State {
    let mut s = State::default();
    s.apply(&testutil::start()).unwrap();
    s
}

/// A worker `w1` joined with token 1, serial 100, key 100.
fn with_worker() -> State {
    let mut s = started();
    s.apply(&testutil::token_made(1, Role::Worker, "w1"))
        .unwrap();
    s.apply(&testutil::joined(1, Role::Worker, "w1", 100, 100))
        .unwrap();
    s
}

/// A core `c1` joined with token 2 after hold and approval, serials from
/// 200, keys from 200.
fn with_core() -> State {
    let mut s = started();
    s.apply(&testutil::token_made(2, Role::Core, "c1")).unwrap();
    let held = testutil::held(2, Role::Core, 200);
    s.apply(&held).unwrap();
    let Entry::Held { keys, .. } = held else {
        panic!()
    };
    s.apply(&Entry::Approved {
        token: id(2),
        fingerprint: shown_fingerprint(&held_fingerprint(&keys)),
        operator: "ana".into(),
        time: NOW,
    })
    .unwrap();
    s.apply(&testutil::joined(2, Role::Core, "c1", 200, 200))
        .unwrap();
    s
}

/// Applies `entry` and checks that a refusal leaves the state unchanged.
fn refuse(s: &mut State, entry: &Entry) -> Refusal {
    let before = s.clone();
    let r = s.apply(entry).unwrap_err();
    assert_eq!(*s, before, "a refused entry changed the state");
    r
}

#[test]
fn start_comes_first_and_once() {
    let mut s = State::default();
    assert_eq!(
        refuse(&mut s, &testutil::token_made(1, Role::Worker, "w1")),
        Refusal::Start
    );
    s.apply(&testutil::start()).unwrap();
    assert_eq!(refuse(&mut s, &testutil::start()), Refusal::Start);
    assert!(s.start().is_some());
}

#[test]
fn a_worker_joins_and_its_serial_is_current() {
    let s = with_worker();
    let n = s.node("w1").unwrap();
    assert_eq!(n.role, Role::Worker);
    assert_eq!(
        n.certs.keys().copied().collect::<Vec<_>>(),
        testutil::kinds(Role::Worker)
    );
    assert!(s.is_current(&id(100)));
    assert!(s.token(&id(1)).unwrap().joined);
    assert_eq!(s.key(&key_hash(&spki(100))), Some(Owner::Cert(id(100))));
}

#[test]
fn a_token_produces_one_joined() {
    // I3.
    let mut s = with_worker();
    let again = testutil::joined(1, Role::Worker, "w1", 300, 300);
    assert_eq!(refuse(&mut s, &again), Refusal::TokenClosed);
}

#[test]
fn joined_must_match_its_token() {
    let mut s = started();
    s.apply(&testutil::token_made(1, Role::Storage, "s1"))
        .unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::joined(1, Role::Storage, "s2", 1, 1)),
        Refusal::TokenMismatch
    );
    assert_eq!(
        refuse(&mut s, &testutil::joined(1, Role::Worker, "s1", 1, 1)),
        Refusal::TokenMismatch
    );
    assert_eq!(
        refuse(&mut s, &testutil::joined(9, Role::Storage, "s1", 1, 1)),
        Refusal::NoToken
    );
    let Entry::Joined(mut j) = testutil::joined(1, Role::Storage, "s1", 1, 1) else {
        panic!()
    };
    j.certs.pop();
    assert_eq!(refuse(&mut s, &Entry::Joined(j)), Refusal::Kinds);
    s.apply(&testutil::joined(1, Role::Storage, "s1", 1, 1))
        .unwrap();
}

#[test]
fn a_held_token_joins_only_once_approved_and_only_with_its_keys() {
    let mut s = started();
    s.apply(&testutil::token_made(2, Role::Core, "c1")).unwrap();
    let held = testutil::held(2, Role::Core, 200);
    s.apply(&held).unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::joined(2, Role::Core, "c1", 200, 200)),
        Refusal::NotApproved
    );
    let Entry::Held { keys, .. } = held else {
        panic!()
    };
    let approve = |fingerprint| Entry::Approved {
        token: id(2),
        fingerprint,
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(refuse(&mut s, &approve([0; 16])), Refusal::Fingerprint);
    s.apply(&approve(shown_fingerprint(&held_fingerprint(&keys))))
        .unwrap();
    assert_eq!(
        refuse(
            &mut s,
            &approve(shown_fingerprint(&held_fingerprint(&keys)))
        ),
        Refusal::NotHeld
    );
    // Other keys than the held ones.
    assert_eq!(
        refuse(&mut s, &testutil::joined(2, Role::Core, "c1", 200, 900)),
        Refusal::NotApproved
    );
    s.apply(&testutil::joined(2, Role::Core, "c1", 200, 200))
        .unwrap();
    assert_eq!(s.key(&key_hash(&spki(200))), Some(Owner::Cert(id(200))));
}

#[test]
fn a_blocked_token_never_joins() {
    let mut s = started();
    s.apply(&testutil::token_made(2, Role::Core, "c1")).unwrap();
    let block = Entry::Blocked {
        token: id(2),
        time: NOW,
    };
    assert_eq!(refuse(&mut s, &block), Refusal::NotHeld);
    s.apply(&testutil::held(2, Role::Core, 200)).unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::held(2, Role::Core, 300)),
        Refusal::NotHeld
    );
    s.apply(&block).unwrap();
    assert_eq!(refuse(&mut s, &block), Refusal::TokenClosed);
    assert_eq!(
        refuse(&mut s, &testutil::joined(2, Role::Core, "c1", 200, 200)),
        Refusal::TokenClosed
    );
}

#[test]
fn a_revoked_token_never_joins() {
    let mut s = started();
    s.apply(&testutil::token_made(1, Role::Worker, "w1"))
        .unwrap();
    let revoke = Entry::TokenRevoked {
        token: id(1),
        operator: "ana".into(),
        time: NOW,
    };
    s.apply(&revoke).unwrap();
    assert_eq!(refuse(&mut s, &revoke), Refusal::TokenClosed);
    assert_eq!(
        refuse(&mut s, &testutil::joined(1, Role::Worker, "w1", 1, 1)),
        Refusal::TokenClosed
    );
    assert_eq!(
        refuse(&mut s, &testutil::token_made(1, Role::Worker, "w1")),
        Refusal::TokenExists
    );
}

#[test]
fn no_key_is_seen_twice() {
    // I7: across nodes, within one entry, and a held key for another token.
    let mut s = with_worker();
    s.apply(&testutil::token_made(3, Role::Worker, "w2"))
        .unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::joined(3, Role::Worker, "w2", 300, 100)),
        Refusal::Key
    );
    s.apply(&testutil::joined(3, Role::Worker, "w2", 300, 300))
        .unwrap();

    let mut s = with_worker();
    s.apply(&testutil::token_made(4, Role::Storage, "s1"))
        .unwrap();
    let Entry::Joined(mut j) = testutil::joined(4, Role::Storage, "s1", 400, 400) else {
        panic!()
    };
    j.certs[1].key = j.certs[0].key;
    assert_eq!(refuse(&mut s, &Entry::Joined(j)), Refusal::Key);

    let mut s = started();
    s.apply(&testutil::token_made(5, Role::Core, "c1")).unwrap();
    s.apply(&testutil::token_made(6, Role::Core, "c2")).unwrap();
    s.apply(&testutil::held(5, Role::Core, 500)).unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::held(6, Role::Core, 500)),
        Refusal::Key
    );
}

#[test]
fn no_serial_or_incarnation_is_seen_twice() {
    let mut s = with_worker();
    s.apply(&testutil::token_made(3, Role::Worker, "w2"))
        .unwrap();
    let Entry::Joined(mut j) = testutil::joined(3, Role::Worker, "w2", 300, 300) else {
        panic!()
    };
    j.certs[0].serial = id(100);
    assert_eq!(refuse(&mut s, &Entry::Joined(j)), Refusal::Serial);
    let Entry::Joined(mut j) = testutil::joined(3, Role::Worker, "w2", 300, 300) else {
        panic!()
    };
    j.incarnation = s.node("w1").unwrap().incarnation;
    assert_eq!(refuse(&mut s, &Entry::Joined(j)), Refusal::Incarnation);
}

#[test]
fn renewal_replaces_one_service_and_supersedes_the_old_serials() {
    let mut s = with_core();
    let r = testutil::renewed(&s, "c1", Service::Broker, 300, 300);
    s.apply(&r).unwrap();
    let Entry::Renewed(r) = r else { panic!() };
    for c in &r.certs {
        assert!(!s.is_current(&c.old));
        assert!(s.is_current(&c.new));
        assert_eq!(
            s.serial(&c.old),
            Some((
                "c1",
                Serial::Superseded {
                    kind: c.kind,
                    by: c.new
                }
            ))
        );
        assert_eq!(s.node("c1").unwrap().certs[&c.kind].serial, c.new);
    }
    // The other services are untouched.
    assert!(s.is_current(&s.node("c1").unwrap().certs[&Kind::FelixdClient].serial));
    // I2: one current serial per node and kind, for the core node's kinds.
    for &kind in ninelives_join::answer::kinds_for(Role::Core) {
        let current = (0..1000)
            .map(id)
            .filter(|serial| {
                s.is_current(serial)
                    && s.serial(serial).map(|(_, st)| st) == Some(Serial::Current { kind })
            })
            .count();
        assert_eq!(current, 1, "{kind:?}");
    }
}

#[test]
fn renewal_is_one_whole_service_of_the_nodes_role() {
    let mut s = with_core();
    let Entry::Renewed(whole) = testutil::renewed(&s, "c1", Service::Broker, 300, 300) else {
        panic!()
    };
    // Part of a service.
    let mut part = whole.clone();
    part.certs.pop();
    assert_eq!(refuse(&mut s, &Entry::Renewed(part)), Refusal::Kinds);
    // Two services.
    let Entry::Renewed(felixd) = testutil::renewed(&s, "c1", Service::Felixd, 400, 400) else {
        panic!()
    };
    let mut two = whole.clone();
    two.certs.insert(0, felixd.certs[0]);
    assert_eq!(refuse(&mut s, &Entry::Renewed(two)), Refusal::Kinds);
    // A service the role does not hold.
    let mut w = with_worker();
    let broker = Entry::Renewed(Renewed {
        node: "w1".into(),
        certs: whole.certs.clone(),
        time: NOW,
    });
    assert_eq!(refuse(&mut w, &broker), Refusal::Kinds);
    // Nothing.
    let none = Entry::Renewed(Renewed {
        node: "c1".into(),
        certs: Vec::new(),
        time: NOW,
    });
    assert_eq!(refuse(&mut s, &none), Refusal::Kinds);
    // An unknown node.
    let mut other = whole;
    other.node = "c9".into();
    assert_eq!(refuse(&mut s, &Entry::Renewed(other)), Refusal::NoNode);
}

#[test]
fn renewal_needs_the_current_serials_and_new_keys() {
    let mut s = with_core();
    let first = testutil::renewed(&s, "c1", Service::Felixd, 300, 300);
    s.apply(&first).unwrap();
    // The superseded serial again: refused (the request handles re-delivery
    // and the alert before it writes anything).
    let Entry::Renewed(mut stale) = first else {
        panic!()
    };
    stale.certs[0].new = id(301);
    stale.certs[0].key = key_hash(&spki(301));
    assert_eq!(refuse(&mut s, &Entry::Renewed(stale)), Refusal::Serial);
    // A reused key.
    let mut reused = testutil::renewed(&s, "c1", Service::Felixd, 302, 200);
    assert_eq!(refuse(&mut s, &reused), Refusal::Key);
    // A reused serial.
    reused = testutil::renewed(&s, "c1", Service::Felixd, 200, 302);
    assert_eq!(refuse(&mut s, &reused), Refusal::Serial);
}

#[test]
fn a_refused_serial_is_never_current_or_renewed() {
    // I8.
    let mut s = with_worker();
    let refuse_serial = |serial| Entry::SerialRefused {
        serial,
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(refuse(&mut s, &refuse_serial(id(999))), Refusal::Serial);
    s.apply(&refuse_serial(id(100))).unwrap();
    assert!(s.refused(&id(100)));
    assert!(!s.is_current(&id(100)));
    assert_eq!(refuse(&mut s, &refuse_serial(id(100))), Refusal::Serial);
    let r = testutil::renewed(&s, "w1", Service::Felixd, 300, 300);
    assert_eq!(refuse(&mut s, &r), Refusal::Serial);
}

#[test]
fn a_revoked_node_is_never_current_renewed_or_rejoined() {
    // I8.
    let mut s = with_worker();
    let revoke = Entry::NodeRevoked {
        node: "w1".into(),
        operator: "ana".into(),
        time: NOW,
    };
    s.apply(&revoke).unwrap();
    assert!(!s.is_current(&id(100)));
    assert_eq!(refuse(&mut s, &revoke), Refusal::NodeRevoked);
    let r = testutil::renewed(&s, "w1", Service::Felixd, 300, 300);
    assert_eq!(refuse(&mut s, &r), Refusal::NodeRevoked);
    assert_eq!(
        refuse(&mut s, &testutil::token_made(3, Role::Worker, "w1")),
        Refusal::NodeRevoked
    );
    let unknown = Entry::NodeRevoked {
        node: "w9".into(),
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(refuse(&mut s, &unknown), Refusal::NoNode);
}

#[test]
fn a_revoked_node_with_a_token_already_made_cannot_join() {
    let mut s = with_worker();
    s.apply(&testutil::token_made(3, Role::Worker, "w1"))
        .unwrap();
    s.apply(&Entry::NodeRevoked {
        node: "w1".into(),
        operator: "ana".into(),
        time: NOW,
    })
    .unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::joined(3, Role::Worker, "w1", 300, 300)),
        Refusal::NodeRevoked
    );
}

#[test]
fn a_rejoin_is_a_new_incarnation_and_retires_the_old_serials() {
    // 0008: a machine that rejoins after a wipe is a new incarnation, even
    // under the same node id. Whether the old one is still active is the
    // join's check (5), which knows the clock.
    let mut s = with_worker();
    let old = s.node("w1").unwrap().incarnation;
    s.apply(&testutil::token_made(3, Role::Worker, "w1"))
        .unwrap();
    s.apply(&testutil::joined(3, Role::Worker, "w1", 300, 300))
        .unwrap();
    let n = s.node("w1").unwrap();
    assert_ne!(n.incarnation, old);
    assert_eq!(
        s.serial(&id(100)),
        Some((
            "w1",
            Serial::Retired {
                kind: Kind::FelixdClient
            }
        ))
    );
    assert!(!s.is_current(&id(100)));
    assert!(s.is_current(&id(300)));
}

#[test]
fn alerts_change_nothing() {
    let mut s = with_worker();
    let before = s.clone();
    s.apply(&Entry::Alert {
        kind: AlertKind::WrongSecret,
        subject: id(1).to_vec(),
        time: NOW,
    })
    .unwrap();
    assert_eq!(s, before);
}

#[test]
fn the_held_fingerprint_is_the_joins() {
    // The join's KeySet::fingerprint: SHA-256 over kind byte and SPKI, in
    // kind order. Rebuilt here by hand.
    let Entry::Held { keys, .. } = testutil::held(1, Role::Storage, 1) else {
        panic!()
    };
    let mut bytes = Vec::new();
    for k in &keys {
        bytes.push(k.kind.wire());
        bytes.extend_from_slice(&k.spki);
    }
    assert_eq!(held_fingerprint(&keys), key_hash(&bytes));
}

fn raft_token(node: &str, incarnation: Id, byte: u8, time: u64) -> Entry {
    Entry::RaftToken {
        node: node.into(),
        incarnation,
        ciphertext: vec![byte; 100],
        operator: "ana".into(),
        time,
    }
}

#[test]
fn a_raft_token_is_kept_for_an_active_core_incarnation() {
    let mut s = with_core();
    let inc = s.node("c1").unwrap().incarnation;
    assert_eq!(s.node("c1").unwrap().raft_token, None);
    s.apply(&raft_token("c1", inc, 1, NOW)).unwrap();
    assert_eq!(s.node("c1").unwrap().raft_token, Some(vec![1; 100]));
    // Stored again, as after a Raft token rotation: the newest stands.
    s.apply(&raft_token("c1", inc, 2, NOW)).unwrap();
    assert_eq!(s.node("c1").unwrap().raft_token, Some(vec![2; 100]));
    assert_eq!(
        refuse(&mut s, &raft_token("c2", inc, 3, NOW)),
        Refusal::NoNode
    );
    assert_eq!(
        refuse(&mut s, &raft_token("c1", id(5), 3, NOW)),
        Refusal::NotCore
    );
    // Not while its certificates have all run out.
    assert_eq!(
        refuse(&mut s, &raft_token("c1", inc, 3, NOW + 2 * testutil::DAY)),
        Refusal::NotCore
    );
    s.apply(&Entry::NodeRevoked {
        node: "c1".into(),
        operator: "ana".into(),
        time: NOW,
    })
    .unwrap();
    assert_eq!(
        refuse(&mut s, &raft_token("c1", inc, 3, NOW)),
        Refusal::NotCore
    );
}

#[test]
fn only_a_core_node_has_a_raft_token() {
    let mut s = with_worker();
    let inc = s.node("w1").unwrap().incarnation;
    assert_eq!(
        refuse(&mut s, &raft_token("w1", inc, 1, NOW)),
        Refusal::NotCore
    );
}

/// A core token 3 for `c3`, pinned to EK `[0xe4; 32]`.
fn pinned() -> State {
    let mut s = started();
    let Entry::TokenMade(t) = testutil::token_made(3, Role::Core, "c3") else {
        panic!()
    };
    s.apply(&Entry::TokenMade(TokenMade {
        ek: Some([0xe4; 32]),
        ..t
    }))
    .unwrap();
    s
}

/// The recorded cluster key, a `TPMT_PUBLIC` the TPM code reads.
fn cluster_key() -> Vec<u8> {
    ninelives_join::tpm::command::cluster_key_template()
}

#[test]
fn a_pinned_token_joins_only_with_its_ek_and_held_cluster_key() {
    let joined = |attested| {
        let Entry::Joined(j) = testutil::joined(3, Role::Core, "c3", 300, 300) else {
            panic!()
        };
        Entry::Joined(Joined { attested, ..j })
    };
    // Held with the cluster key, which the approved fingerprint covers.
    let mut s = pinned();
    let Entry::Held { keys, time, .. } = testutil::held(3, Role::Core, 300) else {
        panic!()
    };
    let held = |cluster_key| Entry::Held {
        token: id(3),
        keys: keys.clone(),
        time,
        cluster_key,
    };
    assert_eq!(refuse(&mut s, &held(None)), Refusal::Attestation);
    s.apply(&held(Some(cluster_key()))).unwrap();
    let approve = |fingerprint| Entry::Approved {
        token: id(3),
        fingerprint,
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(
        refuse(
            &mut s,
            &approve(shown_fingerprint(&held_fingerprint(&keys)))
        ),
        Refusal::Fingerprint
    );
    s.apply(&approve(shown_fingerprint(&held_fingerprint_attested(
        &keys,
        Some(&cluster_key()),
    ))))
    .unwrap();
    // Not attested, another EK, another cluster key: refused.
    assert_eq!(refuse(&mut s, &joined(None)), Refusal::Attestation);
    let other_ek = AttestedJoin {
        ek: [0xe5; 32],
        cluster_key: cluster_key(),
    };
    assert_eq!(
        refuse(&mut s, &joined(Some(other_ek))),
        Refusal::Attestation
    );
    let mut other_key = cluster_key();
    other_key.push(0);
    let other_key = AttestedJoin {
        ek: [0xe4; 32],
        cluster_key: other_key,
    };
    assert_eq!(
        refuse(&mut s, &joined(Some(other_key))),
        Refusal::Attestation
    );
    let right = AttestedJoin {
        ek: [0xe4; 32],
        cluster_key: cluster_key(),
    };
    s.apply(&joined(Some(right.clone()))).unwrap();
    assert_eq!(s.node("c3").unwrap().attested, Some(right));
    assert_eq!(s.ek_holder(&[0xe4; 32], "other"), Some("c3"));
    assert_eq!(s.ek_holder(&[0xe4; 32], "c3"), None);
    // A second token for the same EK, under way at the same time, joins no
    // other node while this one lives.
    let Entry::TokenMade(t) = testutil::token_made(5, Role::Core, "c5") else {
        panic!()
    };
    s.apply(&Entry::TokenMade(TokenMade {
        ek: Some([0xe4; 32]),
        ..t
    }))
    .unwrap();
    let Entry::Joined(j) = testutil::joined(5, Role::Core, "c5", 500, 500) else {
        panic!()
    };
    let second = Entry::Joined(Joined {
        attested: Some(AttestedJoin {
            ek: [0xe4; 32],
            cluster_key: cluster_key(),
        }),
        ..j
    });
    assert_eq!(refuse(&mut s, &second), Refusal::Attestation);
    s.apply(&Entry::NodeRevoked {
        node: "c3".into(),
        operator: "ana".into(),
        time: NOW,
    })
    .unwrap();
    s.apply(&second).unwrap();
    // An unpinned token's Joined may not claim attestation.
    let mut s = with_worker();
    s.apply(&testutil::token_made(4, Role::Worker, "w4"))
        .unwrap();
    let Entry::Joined(j) = testutil::joined(4, Role::Worker, "w4", 400, 400) else {
        panic!()
    };
    let claimed = Entry::Joined(Joined {
        attested: Some(AttestedJoin {
            ek: [1; 32],
            cluster_key: cluster_key(),
        }),
        ..j
    });
    assert_eq!(refuse(&mut s, &claimed), Refusal::Attestation);
}

#[test]
fn a_failed_attestation_closes_a_pinned_token_and_no_other() {
    let failed = |token| Entry::AttestationFailed {
        token: id(token),
        check: 4,
        time: NOW,
    };
    let mut s = pinned();
    s.apply(&failed(3)).unwrap();
    assert!(s.token(&id(3)).unwrap().blocked);
    assert_eq!(refuse(&mut s, &failed(3)), Refusal::TokenClosed);
    let mut s = started();
    s.apply(&testutil::token_made(5, Role::Core, "c5")).unwrap();
    assert_eq!(refuse(&mut s, &failed(5)), Refusal::Attestation);
}

#[test]
fn approve_takes_exactly_what_the_console_shows() {
    let Entry::Held { keys, .. } = testutil::held(2, Role::Core, 200) else {
        panic!()
    };
    let full = held_fingerprint(&keys);
    let shown = shown_fingerprint(&full);
    let console = ninelives_join::keys::show_fingerprint(&full);
    let hex: String = shown.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(console.replace(' ', ""), hex);
    assert_eq!(&full[..16], &shown[..]);
}

/// Core tokens 11, 12 and 13 for `c1`, `c2` and `c3`, at their test
/// addresses, none joined.
fn with_core_tokens() -> State {
    let mut s = started();
    for (n, node) in [(11, "c1"), (12, "c2"), (13, "c3")] {
        s.apply(&testutil::token_made(n, Role::Core, node)).unwrap();
    }
    s
}

#[test]
fn formed_numbers_the_founders_in_order_once() {
    let mut s = with_core_tokens();
    assert_eq!(s.formed(), None);
    assert_eq!(s.next_member(), None);
    s.apply(&testutil::formed(&["c2", "c1", "c3"])).unwrap();
    let formed = s.formed().unwrap();
    assert_eq!(
        formed
            .iter()
            .map(|f| (f.node.as_str(), f.member, f.address))
            .collect::<Vec<_>>(),
        [
            ("c2", 1, testutil::machine_address("c2")),
            ("c1", 2, testutil::machine_address("c1")),
            ("c3", 3, testutil::machine_address("c3")),
        ]
    );
    assert_eq!(s.member("c2"), Some(1));
    assert_eq!(s.member("c3"), Some(3));
    assert_eq!(s.member("c4"), None);
    assert_eq!(s.founder("c1").unwrap().member, 2);
    assert_eq!(s.next_member(), Some(4));
    // Once per cluster.
    assert_eq!(
        refuse(&mut s, &testutil::formed(&["c1"])),
        Refusal::Formation
    );
}

#[test]
fn formed_names_only_core_nodes_with_a_token_at_their_address() {
    let mut s = with_core_tokens();
    s.apply(&testutil::token_made(14, Role::Storage, "s1"))
        .unwrap();
    // No token at all, a storage node's, or an address the token lacks.
    for nodes in [&["c9"][..], &["s1"], &["c1", "c2", "c9"]] {
        assert_eq!(
            refuse(&mut s, &testutil::formed(nodes)),
            Refusal::Formation,
            "{nodes:?}"
        );
    }
    let Entry::Formed {
        mut members,
        operator,
        time,
    } = testutil::formed(&["c1"])
    else {
        panic!()
    };
    members[0].address = testutil::machine_address("c2");
    let elsewhere = Entry::Formed {
        members,
        operator,
        time,
    };
    assert_eq!(refuse(&mut s, &elsewhere), Refusal::Formation);
    // A revoked token is no token.
    s.apply(&Entry::TokenRevoked {
        token: id(11),
        operator: "ana".into(),
        time: NOW,
    })
    .unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::formed(&["c1"])),
        Refusal::Formation
    );
    // A core token made before addresses gives none to form at.
    let Entry::TokenMade(t) = testutil::token_made(15, Role::Core, "c5") else {
        panic!()
    };
    s.apply(&Entry::TokenMade(TokenMade { address: None, ..t }))
        .unwrap();
    assert_eq!(s.founder_address("c5"), None);
    assert_eq!(
        refuse(&mut s, &testutil::formed(&["c5"])),
        Refusal::Formation
    );
    // Two open tokens for one node that disagree name no address.
    let Entry::TokenMade(t) = testutil::token_made(16, Role::Core, "c2") else {
        panic!()
    };
    s.apply(&Entry::TokenMade(TokenMade {
        address: Some(testutil::machine_address("c3")),
        ..t
    }))
    .unwrap();
    assert_eq!(s.founder_address("c2"), None);
    assert_eq!(
        refuse(&mut s, &testutil::formed(&["c2"])),
        Refusal::Formation
    );
    s.apply(&testutil::formed(&["c3"])).unwrap();
}

#[test]
fn formed_is_refused_once_a_core_node_has_joined() {
    // c1 joined before any Formed: a registry from before formation.md.
    let mut s = with_core();
    s.apply(&testutil::token_made(12, Role::Core, "c2"))
        .unwrap();
    assert_eq!(
        refuse(&mut s, &testutil::formed(&["c2"])),
        Refusal::Formation
    );
    // A worker that joined does not count.
    let mut s = with_core_tokens();
    s.apply(&testutil::token_made(1, Role::Worker, "w1"))
        .unwrap();
    s.apply(&testutil::joined(1, Role::Worker, "w1", 100, 100))
        .unwrap();
    s.apply(&testutil::formed(&["c1"])).unwrap();
}

#[test]
fn a_worker_s_token_has_no_address_and_a_founder_keeps_its_own() {
    let mut s = with_core_tokens();
    let Entry::TokenMade(t) = testutil::token_made(20, Role::Worker, "w1") else {
        panic!()
    };
    let worker = Entry::TokenMade(TokenMade {
        address: Some(testutil::machine_address("w1")),
        ..t
    });
    assert_eq!(refuse(&mut s, &worker), Refusal::Formation);
    // A storage token has its machine's address (formation.md, "A broker's
    // own address").
    s.apply(&testutil::token_made(22, Role::Storage, "s1"))
        .unwrap();
    assert_eq!(
        s.token(&id(22)).unwrap().address,
        Some(testutil::machine_address("s1"))
    );
    s.apply(&testutil::formed(&["c1", "c2", "c3"])).unwrap();
    // A founder's next token: at its own address, and as core.
    let Entry::TokenMade(t) = testutil::token_made(21, Role::Core, "c1") else {
        panic!()
    };
    let moved = Entry::TokenMade(TokenMade {
        address: Some(testutil::machine_address("c2")),
        ..t.clone()
    });
    assert_eq!(refuse(&mut s, &moved), Refusal::Formation);
    let none = Entry::TokenMade(TokenMade {
        address: None,
        ..t.clone()
    });
    assert_eq!(refuse(&mut s, &none), Refusal::Formation);
    let Entry::TokenMade(w) = testutil::token_made(21, Role::Worker, "c1") else {
        panic!()
    };
    assert_eq!(refuse(&mut s, &Entry::TokenMade(w)), Refusal::Formation);
    s.apply(&Entry::TokenMade(t)).unwrap();
}

#[test]
fn a_core_node_joined_after_form_gets_the_next_number_once() {
    let mut s = with_core_tokens();
    s.apply(&testutil::formed(&["c1"])).unwrap();
    // The founder joins and keeps 1; two more core nodes get 2 and 3 in
    // the order they join, whatever their tokens' order.
    s.apply(&testutil::joined(11, Role::Core, "c1", 300, 300))
        .unwrap();
    s.apply(&testutil::joined(13, Role::Core, "c3", 320, 320))
        .unwrap();
    s.apply(&testutil::joined(12, Role::Core, "c2", 340, 340))
        .unwrap();
    assert_eq!(s.member("c1"), Some(1));
    assert_eq!(s.member("c3"), Some(2));
    assert_eq!(s.member("c2"), Some(3));
    assert_eq!(
        s.node("c3").unwrap().address,
        Some(testutil::machine_address("c3"))
    );
    // A worker gets none.
    s.apply(&testutil::token_made(1, Role::Worker, "w1"))
        .unwrap();
    s.apply(&testutil::joined(1, Role::Worker, "w1", 100, 100))
        .unwrap();
    assert_eq!(s.member("w1"), None);
    assert_eq!(s.node("w1").unwrap().address, None);
    // A revoked member's number is not given again.
    s.apply(&Entry::NodeRevoked {
        node: "c2".into(),
        operator: "ana".into(),
        time: NOW,
    })
    .unwrap();
    assert_eq!(s.next_member(), Some(4));
    s.apply(&testutil::token_made(14, Role::Core, "c4"))
        .unwrap();
    s.apply(&testutil::joined(14, Role::Core, "c4", 360, 360))
        .unwrap();
    assert_eq!(s.member("c4"), Some(4));
    // A later incarnation keeps its number (whether the old one is still
    // active is the join's check, which knows the clock).
    s.apply(&testutil::token_made(15, Role::Core, "c3"))
        .unwrap();
    s.apply(&testutil::joined(15, Role::Core, "c3", 380, 380))
        .unwrap();
    assert_eq!(s.member("c3"), Some(2));
    assert_eq!(s.next_member(), Some(5));
    assert_eq!(s.members().len(), 4);
}

#[test]
fn a_core_node_joined_before_form_gets_no_number() {
    let s = with_core();
    assert_eq!(s.member("c1"), None);
    assert_eq!(s.next_member(), None);
}
