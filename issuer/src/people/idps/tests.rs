//! The identity provider registry: each command's rules, repeats, and a
//! file that must replay exactly or not load.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;
use crate::people::fixture::{ISSUER, NOW_MS, TestIdp};

const T: &str = "cluster";

fn trust(idp: &TestIdp, two_factor: TwoFactorRule) -> Change {
    Change::Trust(TrustIdp {
        tenant: T.to_owned(),
        issuer: idp.issuer.clone(),
        client_id: "ninelives".to_owned(),
        jwks: idp.jwks(),
        max_lifetime: 3600,
        two_factor,
    })
}

fn amr() -> TwoFactorRule {
    TwoFactorRule::Amr(vec!["mfa".to_owned()])
}

fn applied(idps: &Idps, change: &Change) -> Idps {
    idps.apply(change, ISSUER, "ana", NOW_MS).unwrap().unwrap()
}

#[test]
fn trust_keys_and_untrust_each_append_one_entry_that_replays() {
    let a = TestIdp::new("https://idp.example", "k1");
    let one = applied(&Idps::default(), &trust(&a, amr()));
    let idp = one.find(T, "https://idp.example").unwrap();
    assert_eq!(idp.provider.client_id, "ninelives");
    assert_eq!(idp.provider.keys.len(), 1);
    assert_eq!(idp.operator, "ana");
    assert_eq!(Idps::read(one.bytes(), ISSUER).unwrap(), one);

    let b = TestIdp::new("https://idp.example", "k2");
    let two = applied(
        &one,
        &Change::Keys {
            tenant: T.to_owned(),
            issuer: a.issuer.clone(),
            jwks: b.jwks(),
        },
    );
    assert_eq!(two.find(T, &a.issuer).unwrap().provider.keys[0].kid(), "k2");
    assert!(two.bytes().starts_with(one.bytes()));
    assert_eq!(Idps::read(two.bytes(), ISSUER).unwrap(), two);

    let three = applied(
        &two,
        &Change::Untrust {
            tenant: T.to_owned(),
            issuer: a.issuer.clone(),
        },
    );
    assert!(three.find(T, &a.issuer).is_none());
    assert!(three.list().is_empty());
    assert_eq!(Idps::read(three.bytes(), ISSUER).unwrap(), three);
}

#[test]
fn a_repeat_is_done_with_nothing_written_and_a_different_trust_is_refused() {
    let a = TestIdp::new("https://idp.example", "k1");
    let one = applied(&Idps::default(), &trust(&a, amr()));
    // Another operator sending the same thing again: nothing to write.
    assert_eq!(
        one.apply(&trust(&a, amr()), ISSUER, "bo", NOW_MS + 5),
        Ok(None)
    );
    // Changed in any other way than its keys: Untrust, then Trust IdP.
    assert_eq!(
        one.apply(
            &trust(&a, TwoFactorRule::EnforcedByIdp),
            ISSUER,
            "ana",
            NOW_MS
        ),
        Err(Outcome::Refused)
    );
    let Change::Trust(mut other_client) = trust(&a, amr()) else {
        panic!()
    };
    other_client.client_id = "someone-else".to_owned();
    assert_eq!(
        one.apply(&Change::Trust(other_client), ISSUER, "ana", NOW_MS),
        Err(Outcome::Refused)
    );
    // Keys with the set it has: done, nothing written.
    let same = Change::Keys {
        tenant: T.to_owned(),
        issuer: a.issuer.clone(),
        jwks: a.jwks(),
    };
    assert_eq!(one.apply(&same, ISSUER, "ana", NOW_MS), Ok(None));
    // The same issuer for another tenant is another provider.
    let Change::Trust(mut elsewhere) = trust(&a, amr()) else {
        panic!()
    };
    elsewhere.tenant = "lab".to_owned();
    let two = applied(&one, &Change::Trust(elsewhere));
    assert_eq!(two.list().len(), 2);
    assert!(two.find("lab", &a.issuer).is_some());
}

#[test]
fn keys_and_untrust_of_an_unknown_provider_are_not_found() {
    let a = TestIdp::new("https://idp.example", "k1");
    let none = Idps::default();
    assert_eq!(
        none.apply(
            &Change::Keys {
                tenant: T.to_owned(),
                issuer: a.issuer.clone(),
                jwks: a.jwks(),
            },
            ISSUER,
            "ana",
            NOW_MS
        ),
        Err(Outcome::NotFound)
    );
    assert_eq!(
        none.apply(
            &Change::Untrust {
                tenant: T.to_owned(),
                issuer: a.issuer.clone(),
            },
            ISSUER,
            "ana",
            NOW_MS
        ),
        Err(Outcome::NotFound)
    );
    // Trusted for one tenant is not trusted for another.
    let one = applied(&none, &trust(&a, amr()));
    assert_eq!(
        one.apply(
            &Change::Untrust {
                tenant: "lab".to_owned(),
                issuer: a.issuer.clone(),
            },
            ISSUER,
            "ana",
            NOW_MS
        ),
        Err(Outcome::NotFound)
    );
}

#[test]
fn trust_refuses_the_cluster_issuer_bad_keys_and_bounds() {
    let none = Idps::default();
    let refused = |f: &dyn Fn(&mut TrustIdp)| {
        let Change::Trust(mut t) = trust(&TestIdp::new("https://idp.example", "k1"), amr()) else {
            panic!()
        };
        f(&mut t);
        none.apply(&Change::Trust(t), ISSUER, "ana", NOW_MS)
    };
    // The cluster issuer's name, however it would be spelled as a URL.
    let cluster = format!("https://{ISSUER}");
    assert_eq!(
        none.apply(
            &trust(&TestIdp::new(&cluster, "k"), amr()),
            &cluster,
            "ana",
            NOW_MS
        ),
        Err(Outcome::Refused)
    );
    assert_eq!(
        refused(&|t| t.issuer = "http://idp.example".to_owned()),
        Err(Outcome::Refused)
    );
    assert_eq!(
        refused(&|t| t.issuer = "https://idp.example/#x".to_owned()),
        Err(Outcome::Refused)
    );
    assert_eq!(
        refused(&|t| t.tenant = "../t".to_owned()),
        Err(Outcome::Refused)
    );
    assert_eq!(
        refused(&|t| t.jwks = r#"{"keys":[]}"#.to_owned()),
        Err(Outcome::Refused)
    );
    assert_eq!(
        refused(&|t| t.jwks = "not json".to_owned()),
        Err(Outcome::Refused)
    );
    assert_eq!(refused(&|t| t.max_lifetime = 0), Err(Outcome::Refused));
    assert_eq!(
        refused(&|t| t.max_lifetime = MAX_IDP_LIFETIME + 1),
        Err(Outcome::Refused)
    );
    assert_eq!(
        refused(&|t| t.client_id = String::new()),
        Err(Outcome::Refused)
    );
    // At most MAX_IDPS providers.
    let mut idps = Idps::default();
    for i in 0..MAX_IDPS {
        let idp = TestIdp::new(&format!("https://idp{i}.example"), "k");
        idps = applied(&idps, &trust(&idp, amr()));
    }
    let one_more = TestIdp::new("https://more.example", "k");
    assert_eq!(
        idps.apply(&trust(&one_more, amr()), ISSUER, "ana", NOW_MS),
        Err(Outcome::Refused)
    );
    assert_eq!(Idps::read(idps.bytes(), ISSUER).unwrap(), idps);
}

#[test]
fn a_file_that_does_not_chain_or_read_is_refused_whole() {
    let a = TestIdp::new("https://idp.example", "k1");
    let one = applied(&Idps::default(), &trust(&a, amr()));
    let two = applied(
        &one,
        &Change::Untrust {
            tenant: T.to_owned(),
            issuer: a.issuer.clone(),
        },
    );
    let bytes = two.bytes();
    assert_eq!(Idps::read(&[], ISSUER).unwrap(), Idps::default());
    // Any byte changed: the chain or the entry no longer holds.
    for i in [0, 5, 40, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.to_vec();
        bad[i] ^= 1;
        assert!(Idps::read(&bad, ISSUER).is_err(), "{i}");
    }
    // Cut short anywhere but between entries.
    for n in [1, 4, one.bytes().len() - 1, bytes.len() - 1] {
        assert_eq!(
            Idps::read(&bytes[..n], ISSUER),
            Err(IdpsError::Unreadable),
            "{n}"
        );
    }
    assert_eq!(
        Idps::read(&bytes[..one.bytes().len()], ISSUER).unwrap(),
        one
    );
    // The second entry alone does not chain from the start.
    assert_eq!(
        Idps::read(&bytes[one.bytes().len()..], ISSUER),
        Err(IdpsError::Chain)
    );
    // An entry the rules refuse at replay: trusted under another cluster
    // issuer's name, now this one's.
    assert_eq!(
        Idps::read(one.bytes(), "https://idp.example"),
        Err(IdpsError::Refused)
    );
}

#[test]
fn a_row_lists_each_key_s_thumbprint_and_kid() {
    let a = TestIdp::new("https://idp.example", "k1");
    let one = applied(&Idps::default(), &trust(&a, amr()));
    let Row::Idp(row) = one.list()[0].row() else {
        panic!()
    };
    assert_eq!(row.tenant, T);
    assert_eq!(row.issuer, a.issuer);
    assert_eq!(row.max_lifetime, 3600);
    assert_eq!(row.two_factor, amr());
    assert_eq!(row.operator, "ana");
    let key = &one.list()[0].provider.keys[0];
    assert_eq!(row.keys, vec![(key.thumbprint(), "k1".to_owned())]);
}

#[test]
fn a_thumbprint_is_rfc_7638_s() {
    // RFC 7638, section 3.1's RSA example key and its thumbprint.
    let jwks = r#"{"keys":[{"kty":"RSA","kid":"2011-04-29","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}]}"#;
    let keys = idtoken::keys(jwks).unwrap();
    assert_eq!(
        crate::assertion::base64url(&keys[0].thumbprint()),
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
}
