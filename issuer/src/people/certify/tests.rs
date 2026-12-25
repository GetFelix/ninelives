//! Certify's checks: only a listed, unremoved operator's own key, under a
//! list that has not run out, and only for `op/<name>` under the cluster
//! issuer.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;
use crate::cert::tests::{DAY, Key};
use crate::cert::{subject, tests::TestCa};
use crate::operators::Operator as Listed;
use crate::operators::tests::unsigned;
use crate::people::fixture::{Fixture, ISSUER, NOW_MS, operator_cert};

#[test]
fn a_listed_operator_gets_their_own_key_for_op_name_under_the_cluster_issuer() {
    let f = Fixture::new();
    let cert = operator_cert(&f.ana);
    let who = operator(&f.roster(), ISSUER, Some(&cert), NOW_MS).unwrap();
    assert_eq!(who.name, "ana");
    assert_eq!(who.subject, "op/ana");
    assert_eq!(who.principal, principal_id(ISSUER, "op/ana"));
    assert_eq!(who.spki.as_slice(), f.ana.spki.as_slice());
}

#[test]
fn the_principal_is_the_cluster_issuer_s_whatever_the_list_or_request_names() {
    let f = Fixture::new();
    let cert = operator_cert(&f.bo);
    // The issuer passed in is provisioning's; the list's own name is the
    // same by the roster's check, and nothing in the request names one.
    let who = operator(&f.roster(), ISSUER, Some(&cert), NOW_MS).unwrap();
    assert_ne!(who.principal, principal_id("idp.example", "op/bo"));
    assert_ne!(who.principal, principal_id(ISSUER, "bo"));
    assert_ne!(who.principal, principal_id("op", "bo"));
}

#[test]
fn a_removed_operator_an_unlisted_key_and_an_expired_list_get_nothing() {
    let f = Fixture::new();
    let roster = f.roster().without("bo", "ana").unwrap();
    assert_eq!(
        operator(&roster, ISSUER, Some(&operator_cert(&f.bo)), NOW_MS),
        Err(Why::NotListed)
    );
    assert_eq!(
        operator(&roster, ISSUER, Some(&operator_cert(&Key::new())), NOW_MS),
        Err(Why::NotListed)
    );
    let year = 365 * DAY * 1000;
    assert_eq!(
        operator(&roster, ISSUER, Some(&operator_cert(&f.ana)), NOW_MS + year),
        Err(Why::ListExpired)
    );
}

#[test]
fn only_a_lone_self_signed_p256_certificate_is_an_operator_s() {
    let f = Fixture::new();
    let roster = f.roster();
    assert_eq!(
        operator(&roster, ISSUER, None, NOW_MS),
        Err(Why::NoCertificate)
    );
    // A certificate under a CA, for a listed key, is not an operator's.
    let ca = TestCa::new("cluster");
    let chained = crate::cert::tests::ca_cert(&crate::cert::tests::CaSpec {
        subject: "ana",
        key: &f.ana,
        issuer: "cluster root",
        signer: &ca.root_key,
        not_before: 0,
        not_after: u64::from(u32::MAX),
        ski: None,
        ca: false,
    });
    assert_eq!(
        operator(&roster, ISSUER, Some(&chained), NOW_MS),
        Err(Why::NotOperatorCertificate)
    );
    let mut damaged = operator_cert(&f.ana);
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert_eq!(
        operator(&roster, ISSUER, Some(&damaged), NOW_MS),
        Err(Why::NotOperatorCertificate)
    );
    assert_eq!(
        operator(&roster, ISSUER, Some(b"junk"), NOW_MS),
        Err(Why::NotOperatorCertificate)
    );
}

#[test]
fn no_list_can_hold_a_name_that_makes_a_machine_subject() {
    let f = Fixture::new();
    for name in ["nl/worker-1/00/felixd", "a/b", "Ana", ""] {
        let contents = Unsigned {
            operators: vec![Listed {
                name: name.to_owned(),
                key: f.ana.fingerprint(),
            }],
            ..unsigned(2, NOW_MS + DAY * 1000, &[])
        };
        assert!(f.root.sign(&contents).is_err(), "{name}");
    }
    // Whatever a listed name is, its subject is op/ and one segment, and a
    // machine's starts nl/.
    let machine = subject("ana", &[1; 16], crate::service::Service::Felixd);
    assert!(machine.starts_with("nl/"));
    assert_ne!(crate::assertion::operator_subject("ana"), machine);
}

#[test]
fn thirty_an_hour_per_principal() {
    let mut counts = Counts::default();
    for i in 0..MAX_PER_HOUR as u64 {
        counts.take("p", NOW_MS + i).unwrap();
    }
    assert_eq!(counts.take("p", NOW_MS + 100), Err(Why::Limit));
    counts.take("q", NOW_MS + 100).unwrap();
    counts.take("p", NOW_MS + COUNT_WINDOW_MS).unwrap();
}

use crate::operators::Unsigned;
