#![allow(clippy::indexing_slicing)]

use std::net::IpAddr;

use super::*;
use crate::testutil::seed_key;

fn founder(node: &str, member: u64, address: &str) -> Founder {
    Founder {
        node: node.into(),
        member,
        address: address.parse::<IpAddr>().unwrap(),
    }
}

fn founders() -> Vec<Founder> {
    vec![
        founder("core-a", 1, "10.0.0.11"),
        founder("core-b", 2, "fd00::12"),
    ]
}

fn inputs<'a>(keys: &'a [SeedKey], founders: &'a [Founder]) -> Inputs<'a> {
    Inputs {
        display_name: "lab",
        issuer: "issuer.lab.example",
        audience: "cp.lab.example",
        keys,
        founders,
    }
}

/// The whole seed, byte for byte, in Felix 0.8.1's field names.
const EXPECTED: &str = concat!(
    r#"{"display_name":"lab","idp_issuers":[{"issuer":"issuer.lab.example","#,
    r#""audiences":["cp.lab.example"],"jwks":{"keys":["#,
    r#"{"kty":"EC","crv":"P-256","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","#,
    r#""y":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","kid":"AQEBAQEBAQEBAQEBAQEBAQ","#,
    r#""use":"sig","alg":"ES256"},"#,
    r#"{"kty":"EC","crv":"P-256","x":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","#,
    r#""y":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","kid":"AgICAgICAgICAgICAgICAg","#,
    r#""use":"sig","alg":"ES256"}]},"single_use_jti":true,"#,
    r#""max_token_lifetime_seconds":60,"#,
    r#""claim_mappings":{"subject_claim":"sub","groups_claim":"groups"}}],"#,
    r#""initial_admin_principals":["group:issuer.lab.example#operators"],"#,
    r#""policies":["#,
    r#"{"subject":"role:ninelives.broker","object":"cluster:*","action":"node.view"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"tenant.manage"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"node.view"},"#,
    r#"{"subject":"role:ninelives.operator","object":"cluster:*","action":"node.manage"},"#,
    r#"{"subject":"role:node-core-a","object":"node:core-a","action":"node.manage"},"#,
    r#"{"subject":"role:node-core-b","object":"node:core-b","action":"node.manage"}],"#,
    r#""groupings":["#,
    r#"{"user":"group:issuer.lab.example#felixd","role":"role:felixd.default.node"},"#,
    r#"{"user":"group:issuer.lab.example#broker","role":"role:ninelives.broker"},"#,
    r#"{"user":"group:issuer.lab.example#operators","role":"role:ninelives.operator"},"#,
    r#"{"user":"group:issuer.lab.example#node-core-a","role":"role:node-core-a"},"#,
    r#"{"user":"group:issuer.lab.example#node-core-b","role":"role:node-core-b"}]}"#,
);

#[test]
fn the_seed_is_exactly_these_bytes() {
    let keys = [seed_key(1), seed_key(2)];
    let founders = founders();
    let seed = build(&inputs(&keys, &founders)).unwrap();
    assert_eq!(String::from_utf8(seed).unwrap(), EXPECTED);
}

#[test]
fn one_key_is_one_jwk() {
    let keys = [seed_key(3)];
    let founders = founders();
    let seed = String::from_utf8(build(&inputs(&keys, &founders)).unwrap()).unwrap();
    assert_eq!(seed.matches(r#""kty":"EC""#).count(), 1);
    assert!(seed.contains(r#""kid":"AwMDAwMDAwMDAwMDAwMDAw""#));
}

#[test]
fn a_value_that_would_need_escaping_is_refused() {
    let keys = [seed_key(1)];
    let founders = founders();
    for bad in ["", "a\"b", "a\\b", "a\nb", "é"] {
        let mut i = inputs(&keys, &founders);
        i.display_name = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
        let mut i = inputs(&keys, &founders);
        i.issuer = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
        let mut i = inputs(&keys, &founders);
        i.audience = bad;
        assert_eq!(build(&i), Err(SeedError::Value), "{bad:?}");
    }
    let odd = vec![founder("Core\"A", 1, "10.0.0.11")];
    assert_eq!(build(&inputs(&keys, &odd)), Err(SeedError::Value));
    let odd = vec![founder("core.a", 1, "10.0.0.11")];
    assert_eq!(build(&inputs(&keys, &odd)), Err(SeedError::Value));
}

#[test]
fn keys_and_founders_must_be_there() {
    let founders = founders();
    assert_eq!(build(&inputs(&[], &founders)), Err(SeedError::Keys));
    let three = [seed_key(1), seed_key(2), seed_key(3)];
    assert_eq!(build(&inputs(&three, &founders)), Err(SeedError::Keys));
    // A compressed point is no key this seed writes.
    let mut k = seed_key(1);
    k.spki[SPKI_PREFIX.len()] = 2;
    assert_eq!(build(&inputs(&[k], &founders)), Err(SeedError::Keys));
    assert_eq!(
        build(&inputs(&[seed_key(1)], &[])),
        Err(SeedError::Founders)
    );
}

#[test]
fn a_seed_too_long_for_issued_is_refused() {
    let keys = [seed_key(1)];
    let long = format!("{}.example", "a".repeat(240));
    let mut many = Vec::new();
    for n in 0..40u8 {
        many.push(founder(
            &format!("core-{n}-{}", "x".repeat(50)),
            u64::from(n) + 1,
            "10.0.0.1",
        ));
    }
    let mut i = inputs(&keys, &many);
    i.issuer = &long;
    assert_eq!(build(&i), Err(SeedError::TooLong));
    // Five founders with the longest names fit.
    let five: Vec<Founder> = (0..5u8)
        .map(|n| {
            founder(
                &format!("{n}{}", "x".repeat(62)),
                u64::from(n) + 1,
                "10.0.0.1",
            )
        })
        .collect();
    let two = [seed_key(1), seed_key(2)];
    let mut i = inputs(&two, &five);
    i.issuer = &long;
    i.audience = &long;
    assert!(build(&i).is_ok());
}
