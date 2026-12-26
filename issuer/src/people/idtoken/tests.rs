//! Person's checks, each refusal on its own, with ES256 tokens signed here
//! and RS256 ones with a test-only RSA key (`src/vectors`).
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_SHA256, RsaKeyPair,
};

use super::*;
use crate::assertion::base64url;
use crate::cert::tests::NOW;
use crate::der::{OID, tlv};

/// A test-only RSA key, PKCS#1 DER, made with `openssl genpkey` for these tests.
const RSA_DER: &[u8] = include_bytes!("../../vectors/idtoken-rsa-2048.der");
const ISS: &str = "https://idp.example";
const CLIENT: &str = "ninelives-mc";
const CLUSTER: &str = "issuer.lab.example";

struct Idp {
    ec: EcdsaKeyPair,
    rsa: RsaKeyPair,
}

impl Idp {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self {
            ec: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
                .unwrap(),
            rsa: RsaKeyPair::from_der(RSA_DER).unwrap(),
        }
    }

    fn jwks(&self) -> String {
        let point = self.ec.public_key().as_ref();
        let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(self.rsa.public());
        format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"ec1","use":"sig","x":"{}","y":"{}"}},
                {{"kty":"RSA","kid":"rsa1","n":"{}","e":"{}"}},
                {{"kty":"EC","crv":"P-256","kid":"enc1","use":"enc","x":"{}","y":"{}"}},
                {{"kty":"OKP","crv":"Ed25519","kid":"ed1","x":"AA"}}]}}"#,
            base64url(&point[1..33]),
            base64url(&point[33..65]),
            base64url(&public.n),
            base64url(&public.e),
            base64url(&point[1..33]),
            base64url(&point[33..65]),
        )
    }

    fn provider(&self, two_factor: TwoFactor) -> Provider {
        Provider {
            issuer: ISS.into(),
            client_id: CLIENT.into(),
            keys: keys(&self.jwks()).unwrap(),
            max_lifetime: 3600,
            two_factor,
        }
    }

    fn token(&self, alg: &str, kid: &str, claims: &str) -> String {
        let header = format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#);
        let signed = format!(
            "{}.{}",
            base64url(header.as_bytes()),
            base64url(claims.as_bytes())
        );
        let rng = SystemRandom::new();
        let sig = if alg == "RS256" {
            let mut sig = vec![0; self.rsa.public().modulus_len()];
            self.rsa
                .sign(&RSA_PKCS1_SHA256, &rng, signed.as_bytes(), &mut sig)
                .unwrap();
            sig
        } else {
            self.ec
                .sign(&rng, signed.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec()
        };
        format!("{signed}.{}", base64url(&sig))
    }
}

/// A device key and its PKCS#10 request.
struct Device {
    spki: [u8; SPKI_LEN],
    csr: Vec<u8>,
}

impl Device {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).unwrap();
        let spki: [u8; SPKI_LEN] = [SPKI_PREFIX.as_slice(), pair.public_key().as_ref()]
            .concat()
            .try_into()
            .unwrap();
        let info = der::seq(&[
            &tlv(INTEGER, &[0]).unwrap(),
            &der::seq(&[]).unwrap(),
            &spki,
            &tlv(0xa0, &[]).unwrap(),
        ])
        .unwrap();
        let sig = pair.sign(&rng, &info).unwrap();
        let mut bits = vec![0];
        bits.extend_from_slice(sig.as_ref());
        let csr = der::seq(&[
            &info,
            &tlv(SEQUENCE, ninelives_join::der::ECDSA_WITH_SHA256).unwrap(),
            &tlv(BIT_STRING, &bits).unwrap(),
        ])
        .unwrap();
        Self { spki, csr }
    }
}

const SALT: [u8; SALT_LEN] = [0x5a; SALT_LEN];

fn claims(device: &Device, extra: &str) -> String {
    format!(
        r#"{{"iss":"{ISS}","sub":"248289761001","aud":["{CLIENT}","other"],"exp":{},"iat":{},"auth_time":{},"nonce":"{}","amr":["pwd","mfa"]{extra}}}"#,
        NOW + 600,
        NOW - 10,
        NOW - 60,
        nonce(&SALT, &device.spki),
    )
}

fn amr() -> TwoFactor {
    TwoFactor::Amr(vec!["mfa".into()])
}

#[test]
fn a_good_token_certifies_the_csr_s_key_for_iss_and_sub() {
    let idp = Idp::new();
    let device = Device::new();
    for (alg, kid) in [("ES256", "ec1"), ("RS256", "rsa1")] {
        let token = idp.token(alg, kid, &claims(&device, ""));
        let person = check(
            &token,
            &device.csr,
            &SALT,
            &idp.provider(amr()),
            CLUSTER,
            NOW,
        )
        .unwrap();
        assert_eq!(person.spki, device.spki);
        assert_eq!(person.principal, principal_id(ISS, "248289761001"));
    }
}

#[test]
fn the_cluster_issuer_s_name_is_never_certified() {
    let idp = Idp::new();
    let device = Device::new();
    let c = claims(&device, "").replace(ISS, CLUSTER);
    let mut provider = idp.provider(amr());
    provider.issuer = CLUSTER.into();
    let token = idp.token("ES256", "ec1", &c);
    assert_eq!(
        check(&token, &device.csr, &SALT, &provider, CLUSTER, NOW),
        Err(Refusal::ClusterIssuer)
    );
}

#[test]
fn each_check_refuses_on_its_own() {
    let idp = Idp::new();
    let device = Device::new();
    let p = idp.provider(amr());
    let run = |token: &str| check(token, &device.csr, &SALT, &p, CLUSTER, NOW);
    let with = |c: &str| idp.token("ES256", "ec1", c);
    let good = claims(&device, "");

    assert_eq!(run("a.b"), Err(Refusal::Malformed));
    assert_eq!(run("a.b.c.d"), Err(Refusal::Malformed));
    assert_eq!(run(&with("[]")), Err(Refusal::Malformed));
    assert_eq!(
        run(&with(&good.replace(ISS, "https://other.example"))),
        Err(Refusal::Issuer)
    );
    assert_eq!(run(&idp.token("ES256", "nope", &good)), Err(Refusal::Key));
    assert_eq!(run(&idp.token("RS256", "ec1", &good)), Err(Refusal::Key));
    assert_eq!(run(&idp.token("ES256", "rsa1", &good)), Err(Refusal::Key));
    assert_eq!(run(&idp.token("none", "ec1", &good)), Err(Refusal::Key));
    assert_eq!(run(&idp.token("ES256", "enc1", &good)), Err(Refusal::Key));
    let token = with(&good);
    let (head, sig) = token.rsplit_once('.').unwrap();
    let other = Idp::new().token("ES256", "ec1", &good);
    let other_sig = other.rsplit_once('.').unwrap().1;
    assert_eq!(run(&format!("{head}.{other_sig}")), Err(Refusal::Signature));
    assert_eq!(
        run(&format!("{head}.{}", &sig[1..])),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        run(&with(
            &good.replace(r#"["ninelives-mc","other"]"#, r#""other""#)
        )),
        Err(Refusal::Audience)
    );
    assert!(
        run(&with(&good.replace(
            r#"["ninelives-mc","other"]"#,
            r#""ninelives-mc""#
        )))
        .is_ok()
    );
    let times = |exp: u64, iat: u64| {
        good.replace(&format!("\"exp\":{}", NOW + 600), &format!("\"exp\":{exp}"))
            .replace(&format!("\"iat\":{}", NOW - 10), &format!("\"iat\":{iat}"))
    };
    assert_eq!(run(&with(&times(NOW, NOW - 10))), Err(Refusal::Time));
    assert_eq!(run(&with(&times(NOW + 600, NOW - 601))), Err(Refusal::Time));
    assert_eq!(run(&with(&times(NOW + 600, NOW + 61))), Err(Refusal::Time));
    assert_eq!(run(&with(&times(NOW + 3600, NOW - 10))), Err(Refusal::Time));
    assert!(run(&with(&times(NOW + 3590, NOW - 10))).is_ok());
    let other_device = Device::new();
    assert_eq!(
        check(&with(&good), &other_device.csr, &SALT, &p, CLUSTER, NOW),
        Err(Refusal::Nonce)
    );
    assert_eq!(
        check(
            &with(&good),
            &device.csr,
            &[0x5b; SALT_LEN],
            &p,
            CLUSTER,
            NOW
        ),
        Err(Refusal::Nonce)
    );
    assert_eq!(
        check(&with(&good), &device.csr, &SALT[1..], &p, CLUSTER, NOW),
        Err(Refusal::Nonce)
    );
    let mut bad_csr = device.csr.clone();
    let last = bad_csr.len() - 1;
    bad_csr[last] ^= 1;
    assert_eq!(
        check(&with(&good), &bad_csr, &SALT, &p, CLUSTER, NOW),
        Err(Refusal::Csr)
    );
    assert_eq!(
        run(&with(&good.replace(r#"["pwd","mfa"]"#, r#"["pwd"]"#))),
        Err(Refusal::TwoFactor)
    );
    assert_eq!(
        run(&with(&good.replace(
            &format!("\"auth_time\":{}", NOW - 60),
            &format!("\"auth_time\":{}", NOW - 12 * 3600 - 1)
        ))),
        Err(Refusal::AuthTime)
    );
    assert_eq!(
        run(&with(
            &good.replace(&format!(",\"auth_time\":{}", NOW - 60), "")
        )),
        Err(Refusal::AuthTime)
    );
    assert_eq!(
        run(&with(
            &good.replace(r#""sub":"248289761001""#, r#""sub":"""#)
        )),
        Err(Refusal::Subject)
    );
    assert_eq!(
        run(&with(&good.replace(r#""sub":"248289761001","#, ""))),
        Err(Refusal::Subject)
    );
    // A claim twice is no token: two readers could take either.
    assert_eq!(
        run(&with(&claims(&device, r#","sub":"0""#))),
        Err(Refusal::Malformed)
    );
}

#[test]
fn the_two_factor_rules() {
    let idp = Idp::new();
    let device = Device::new();
    let token = idp.token("ES256", "ec1", &claims(&device, r#","acr":"gold""#));
    let run = |tf: TwoFactor| check(&token, &device.csr, &SALT, &idp.provider(tf), CLUSTER, NOW);
    assert!(run(TwoFactor::Acr(vec!["gold".into()])).is_ok());
    assert_eq!(
        run(TwoFactor::Acr(vec!["silver".into()])),
        Err(Refusal::TwoFactor)
    );
    assert!(run(TwoFactor::EnforcedByIdp).is_ok());
    assert_eq!(
        run(TwoFactor::Amr(vec!["hwk".into()])),
        Err(Refusal::TwoFactor)
    );
}

#[test]
fn a_jwks_needs_ids_once_and_strong_keys() {
    let idp = Idp::new();
    let k = keys(&idp.jwks()).unwrap();
    assert_eq!(k.len(), 2);
    assert_eq!(keys(r#"{"keys":[]}"#), Err(Refusal::Key));
    assert_eq!(keys("{}"), Err(Refusal::Key));
    let twice = idp.jwks().replace("rsa1", "ec1");
    assert_eq!(keys(&twice), Err(Refusal::Key));
    let no_kid = idp.jwks().replace(r#""kid":"rsa1","#, "");
    assert_eq!(keys(&no_kid), Err(Refusal::Key));
    let small = format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"r","n":"{}","e":"AQAB"}}]}}"#,
        base64url(&[0xff; 255])
    );
    assert_eq!(keys(&small), Err(Refusal::Key));
}

#[test]
fn base64url_has_one_spelling() {
    assert_eq!(base64url_decode(""), Some(vec![]));
    for bytes in [&b"a"[..], b"ab", b"abc", b"abcd", &[0xff, 0xfe, 0x00]] {
        assert_eq!(base64url_decode(&base64url(bytes)).as_deref(), Some(bytes));
    }
    for bad in ["A", "AB=", "A+", "A/", "QR", "QUJ", "AAAAA"] {
        assert_eq!(base64url_decode(bad), None, "{bad}");
    }
}

#[test]
fn a_csr_must_be_p256_and_self_signed() {
    let device = Device::new();
    assert_eq!(csr_key(&device.csr), Some(device.spki));
    assert_eq!(csr_key(&device.csr[..device.csr.len() - 1]), None);
    assert_eq!(csr_key(b""), None);
    let _ = OID;
}

#[test]
fn a_header_with_critical_extensions_is_refused() {
    let idp = Idp::new();
    let device = Device::new();
    let token = idp.token(
        "ES256",
        r#"ec1","crit":["b64"],"x":"y"#,
        &claims(&device, ""),
    );
    assert_eq!(
        check(
            &token,
            &device.csr,
            &SALT,
            &idp.provider(amr()),
            CLUSTER,
            NOW
        ),
        Err(Refusal::Malformed)
    );
}

/// Entra ID's ID token with the most groups it puts in one, 200 (then it
/// gives an overage claim): about 10 KB signed with RS256, read whole. One
/// byte over the bound is refused before anything is decoded.
#[test]
fn an_entra_token_with_200_groups_is_read_and_a_longer_one_is_not() {
    assert_eq!(MAX_TOKEN, ninelives_join::wire::MAX_ID_TOKEN);
    let idp = Idp::new();
    let device = Device::new();
    let groups: Vec<String> = (0..200u32)
        .map(|n| format!(r#""{n:08x}-1b6a-4c3e-9d2f-7a8b9c0d1e2f""#))
        .collect();
    let extra = format!(
        r#","tid":"72f988bf-86f1-41af-91ab-2d7cd011db47","groups":[{}]"#,
        groups.join(",")
    );
    let token = idp.token("RS256", "rsa1", &claims(&device, &extra));
    assert!(
        token.len() > 10_000 && token.len() <= MAX_TOKEN,
        "{}",
        token.len()
    );
    let p = idp.provider(amr());
    assert!(check(&token, &device.csr, &SALT, &p, CLUSTER, NOW).is_ok());
    assert_eq!(claimed_issuer(&token).as_deref(), Some(ISS));

    let pad = "x".repeat(MAX_TOKEN);
    let long = idp.token(
        "RS256",
        "rsa1",
        &claims(&device, &format!(r#","pad":"{pad}""#)),
    );
    assert!(long.len() > MAX_TOKEN);
    assert_eq!(
        check(&long, &device.csr, &SALT, &p, CLUSTER, NOW),
        Err(Refusal::Malformed)
    );
    assert_eq!(claimed_issuer(&long), None);
}
