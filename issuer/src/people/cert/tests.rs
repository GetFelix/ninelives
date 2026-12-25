//! The People certificate profile: what it says, read back the way Felix's
//! listeners read it, and the values it refuses.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::sync::Arc;

use ninelives_join::der::EKU_SERVER;
use ring::rand::SystemRandom;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::ServerName;

use super::*;
use crate::cert::tests::{DAY, Key, NOW, TestCa};
use crate::cert::{principal_id, subject};
use crate::people::fixture::{Fixture, ISSUER};

fn grant(key: &Key, lifetime: u64) -> Grant {
    Grant {
        principal: principal_id(ISSUER, "op/ana"),
        spki: key.spki.as_slice().try_into().unwrap(),
        serial: [0x11; 16],
        now: NOW,
        lifetime,
    }
}

#[test]
fn an_operator_certificate_names_its_principal_alone_for_an_hour() {
    let f = Fixture::new();
    let ca = f.ca();
    let g = grant(&f.ana, OPERATOR_LIFETIME);
    let cert = sign(&g, &ca, &SystemRandom::new()).unwrap();
    let c = join_der::parse(&cert).unwrap();
    assert_eq!(c.not_before, NOW - BACKDATE);
    assert_eq!(c.not_after, NOW + 3600);
    assert_eq!(c.spki, f.ana.spki.as_slice());
    assert_eq!(c.ekus.as_deref(), Some(&[EKU_CLIENT][..]));
    assert_eq!(c.ca, Some(false));
    assert_eq!(c.subject, [0x30, 0x00]);
    assert_eq!(principal_of(&cert), Some(g.principal.clone()));
    assert_eq!(
        join_der::sans(&c).unwrap(),
        vec![San::Uri(
            format!("felix:principal:{}", principal_id(ISSUER, "op/ana")).as_bytes()
        )]
    );
}

#[test]
fn a_person_certificate_lives_twelve_hours() {
    let f = Fixture::new();
    let cert = sign(
        &grant(&f.bo, PERSON_LIFETIME),
        &f.ca(),
        &SystemRandom::new(),
    )
    .unwrap();
    assert_eq!(join_der::parse(&cert).unwrap().not_after, NOW + 12 * 3600);
}

#[test]
fn a_certificate_never_outlives_its_intermediate() {
    let ca = TestCa::until("people", NOW + 600).ca_key();
    let key = Key::new();
    let cert = sign(&grant(&key, OPERATOR_LIFETIME), &ca, &SystemRandom::new()).unwrap();
    assert_eq!(join_der::parse(&cert).unwrap().not_after, NOW + 600);
    let gone = TestCa::until("people", NOW).ca_key();
    assert_eq!(
        sign(&grant(&key, OPERATOR_LIFETIME), &gone, &SystemRandom::new()),
        Err(SignError::Expired)
    );
}

#[test]
fn the_values_must_fit_the_profile() {
    let f = Fixture::new();
    let ca = f.ca();
    let rng = SystemRandom::new();
    let good = grant(&f.ana, OPERATOR_LIFETIME);
    for principal in [
        "",
        "op/ana",
        &"A".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
        &format!("{}/", "a".repeat(63)),
    ] {
        let g = Grant {
            principal: principal.to_owned(),
            ..good.clone()
        };
        assert_eq!(sign(&g, &ca, &rng), Err(SignError::Values), "{principal}");
    }
    for serial in [[0u8; 16], [0x80; 16]] {
        let g = Grant {
            serial,
            ..good.clone()
        };
        assert_eq!(sign(&g, &ca, &rng), Err(SignError::Values));
    }
    for lifetime in [0, PERSON_LIFETIME + 1] {
        let g = Grant {
            lifetime,
            ..good.clone()
        };
        assert_eq!(sign(&g, &ca, &rng), Err(SignError::Values));
    }
    let mut spki = good.spki;
    spki[0] ^= 1;
    let g = Grant { spki, ..good };
    assert_eq!(sign(&g, &ca, &rng), Err(SignError::Values));
}

#[test]
fn felix_s_listeners_take_it_as_a_client_certificate_under_the_people_root_only() {
    let f = Fixture::new();
    let ca = f.ca();
    let cert = sign(&grant(&f.ana, OPERATOR_LIFETIME), &ca, &SystemRandom::new()).unwrap();
    let verifier = |root: &[u8]| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(root.to_vec())).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap()
    };
    let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(NOW));
    let leaf = CertificateDer::from(cert.clone());
    let chain = [CertificateDer::from(ca.intermediate().to_vec())];
    assert!(
        verifier(ca.root())
            .verify_client_cert(&leaf, &chain, now)
            .is_ok()
    );
    // Another root, such as the cluster CA's, does not take it.
    let cluster = TestCa::new("cluster");
    assert!(
        verifier(&cluster.root)
            .verify_client_cert(&leaf, &chain, now)
            .is_err()
    );
    // An hour and a little later it has run out.
    let later = UnixTime::since_unix_epoch(std::time::Duration::from_secs(NOW + 3601));
    assert!(
        verifier(ca.root())
            .verify_client_cert(&leaf, &chain, later)
            .is_err()
    );
    // And it is no server certificate.
    let ee = EndEntityCert::try_from(&leaf).unwrap();
    let root = CertificateDer::from(ca.root());
    let anchors = [webpki::anchor_from_trusted_cert(&root).unwrap()];
    assert!(
        ee.verify_for_usage(
            &[webpki::ring::ECDSA_P256_SHA256],
            &anchors,
            &chain,
            now,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .is_err()
    );
    assert!(
        ee.verify_is_valid_for_subject_name(&ServerName::try_from(ISSUER).unwrap())
            .is_err()
    );
    assert!(
        !join_der::parse(&cert)
            .unwrap()
            .ekus
            .unwrap()
            .contains(&EKU_SERVER)
    );
}

#[test]
fn an_operator_s_principal_is_never_a_machine_s() {
    let machines = [
        subject("worker-1", &[7; 16], crate::service::Service::Felixd),
        subject("op", &[0; 16], crate::service::Service::Broker),
    ];
    for name in ["ana", "op", "nl", "a.b-c_d@e"] {
        let operator = principal_id(ISSUER, &format!("op/{name}"));
        for m in &machines {
            assert!(m.starts_with("nl/"));
            assert_ne!(operator, principal_id(ISSUER, m));
        }
    }
}

#[test]
fn principal_of_reads_only_a_lone_principal_uri() {
    let f = Fixture::new();
    let cert = sign(
        &grant(&f.ana, OPERATOR_LIFETIME),
        &f.ca(),
        &SystemRandom::new(),
    )
    .unwrap();
    assert!(principal_of(&cert).is_some());
    assert_eq!(principal_of(f.people.intermediate.as_slice()), None);
    assert_eq!(principal_of(&[0x30, 0x00]), None);
    let _ = DAY;
}
