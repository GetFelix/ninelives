//! The decoders and checks against real TPM output, and against structures
//! built here for the cases a real TPM will not produce.
//!
//! `vectors/` came from swtpm 0.9 and tpm2-tools 5.6: an ECC EK and an RSA
//! EK (`tpm2_createek`), an AK under the ECC EK (`tpm2_createak -G ecc -g
//! sha256 -s ecdsa`), PCR 11 extended once, a quote over sha256:4,11,12,13
//! with `qual.bin` as qualifying data, and a fixed P-256 signing key under
//! the owner hierarchy certified by the AK (`tpm2_certify`, whose
//! qualifying data is tpm2-tools' default `00 ff 55 aa`). `ak.name` is the
//! name tpm2-tools computed.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use super::*;

const AK: &[u8] = include_bytes!("vectors/ak.pub");
const AK_NAME: &[u8] = include_bytes!("vectors/ak.name");
const EK_ECC: &[u8] = include_bytes!("vectors/ek.pub");
const EK_RSA: &[u8] = include_bytes!("vectors/ekrsa.pub");
const KEY: &[u8] = include_bytes!("vectors/key.pub");
const QUOTE: &[u8] = include_bytes!("vectors/quote.msg");
const QUOTE_SIG: &[u8] = include_bytes!("vectors/quote.sig");
const PCRS: &[u8] = include_bytes!("vectors/pcrs.bin");
const QUAL: &[u8] = include_bytes!("vectors/qual.bin");
const CERTIFY: &[u8] = include_bytes!("vectors/certify.msg");
const CERTIFY_SIG: &[u8] = include_bytes!("vectors/certify.sig");
const CERTIFY_QUAL: &[u8] = &[0x00, 0xff, 0x55, 0xaa];

fn pcrs() -> [[u8; 32]; 4] {
    let mut out = [[0u8; 32]; 4];
    for (i, chunk) in PCRS.chunks(32).enumerate() {
        out[i].copy_from_slice(chunk);
    }
    out
}

fn ak() -> Public {
    Public::parse_sized(AK).unwrap()
}

#[test]
fn a_real_quote_passes_every_check() {
    let ak = ak();
    assert_eq!(ak.name().as_slice(), AK_NAME);
    let attest = check_quote(&ak, QUOTE, QUOTE_SIG, QUAL, &pcrs()).unwrap();
    assert_eq!(attest.extra_data, QUAL);
    assert!(attest.safe);
    let Attested::Quote { selection, .. } = attest.attested else {
        panic!("not a quote");
    };
    assert_eq!(selection, [(ALG_SHA256, vec![0x10, 0x38, 0x00])]);
}

#[test]
fn a_real_certify_passes_and_names_the_key() {
    let key = Public::parse_sized(KEY).unwrap();
    let attest = check_certify(&ak(), CERTIFY, CERTIFY_SIG, CERTIFY_QUAL, &key).unwrap();
    let Attested::Certify { name, .. } = attest.attested else {
        panic!("not a certify");
    };
    assert_eq!(name, key.name());
}

#[test]
fn a_real_quote_is_refused_for_each_thing_wrong() {
    let ak = ak();
    // Another exchange's qualifying data.
    assert_eq!(
        check_quote(&ak, QUOTE, QUOTE_SIG, &[0u8; 32], &pcrs()).unwrap_err(),
        Refused::Qualifying
    );
    // PCR values other than those quoted.
    let mut other = pcrs();
    other[1][0] ^= 1;
    assert_eq!(
        check_quote(&ak, QUOTE, QUOTE_SIG, QUAL, &other).unwrap_err(),
        Refused::PcrDigest
    );
    // Any byte of what the TPM signed changed: here the clock.
    let mut changed = QUOTE.to_vec();
    changed[80] ^= 1;
    assert_eq!(
        check_quote(&ak, &changed, QUOTE_SIG, QUAL, &pcrs()).unwrap_err(),
        Refused::Signature
    );
    // The signature itself changed.
    let mut sig = QUOTE_SIG.to_vec();
    sig[10] ^= 1;
    assert_eq!(
        check_quote(&ak, QUOTE, &sig, QUAL, &pcrs()).unwrap_err(),
        Refused::Signature
    );
    // A certify offered as the quote, and the reverse.
    assert_eq!(
        check_quote(&ak, CERTIFY, CERTIFY_SIG, CERTIFY_QUAL, &pcrs()).unwrap_err(),
        Refused::Kind
    );
    let key = Public::parse_sized(KEY).unwrap();
    assert_eq!(
        check_certify(&ak, QUOTE, QUOTE_SIG, QUAL, &key).unwrap_err(),
        Refused::Kind
    );
    // Signed by a key that is not the AK: the certified key is fixed but not
    // restricted, so it could sign anything.
    assert!(matches!(
        check_quote(&key, QUOTE, QUOTE_SIG, QUAL, &pcrs()).unwrap_err(),
        Refused::AttestationKey(_)
    ));
}

#[test]
fn a_certify_of_another_key_is_refused() {
    // The AK's own name is not the cluster key's.
    assert_eq!(
        check_certify(&ak(), CERTIFY, CERTIFY_SIG, CERTIFY_QUAL, &ak()).unwrap_err(),
        Refused::CertifiedName
    );
}

#[test]
fn an_ak_without_each_attribute_is_refused() {
    let base = ak();
    assert!(check_ak(&base).is_ok());
    for (set, clear) in [
        (0, attr::RESTRICTED),
        (0, attr::SIGN),
        (0, attr::FIXED_TPM),
        (0, attr::FIXED_PARENT),
        (0, attr::SENSITIVE_DATA_ORIGIN),
        (attr::DECRYPT, 0),
    ] {
        let mut changed = base.clone();
        changed.attributes = (changed.attributes | set) & !clear;
        assert!(
            matches!(check_ak(&changed), Err(Refused::AttestationKey(_))),
            "{set:x} {clear:x}"
        );
    }
}

#[test]
fn the_eks_decode_and_pin_by_their_public_area() {
    let ecc = Public::parse_sized(EK_ECC).unwrap();
    assert!(ecc.has(TPM_MADE | attr::RESTRICTED | attr::DECRYPT, attr::SIGN));
    assert_eq!(
        ecc.symmetric,
        Some(Symmetric {
            algorithm: 0x0006,
            key_bits: 128,
            mode: 0x0043
        })
    );
    assert!(matches!(
        ecc.key,
        Key::Ecc {
            curve: ECC_NIST_P256,
            ..
        }
    ));
    assert_eq!(ecc.auth_policy.len(), 32);
    assert_eq!(ecc.pin().as_slice(), &Sha256::digest(&EK_ECC[2..])[..]);

    let rsa = Public::parse_sized(EK_RSA).unwrap();
    let Key::Rsa { bits, modulus, .. } = &rsa.key else {
        panic!("not RSA");
    };
    assert_eq!((*bits, modulus.len()), (2048, 256));
    // An EK cannot sign, so it cannot stand in for the AK.
    assert!(check_ak(&rsa).is_err() && check_ak(&ecc).is_err());
}

#[test]
fn every_cut_or_extended_vector_is_refused_without_panicking() {
    for v in [AK, EK_ECC, EK_RSA, KEY] {
        for n in 0..v.len() {
            assert!(Public::parse_sized(&v[..n]).is_err());
        }
        let mut long = v.to_vec();
        long.push(0);
        assert_eq!(Public::parse_sized(&long), Err(Malformed::Trailing));
    }
    for v in [QUOTE, CERTIFY] {
        for n in 0..v.len() {
            assert!(Attest::parse(&v[..n]).is_err());
        }
        let mut long = v.to_vec();
        long.push(0);
        assert_eq!(Attest::parse(&long), Err(Malformed::Trailing));
    }
    for v in [QUOTE_SIG, CERTIFY_SIG] {
        for n in 0..v.len() {
            assert!(Signature::parse(&v[..n]).is_err());
        }
    }
}

/// An AK built in software, for structures a TPM will not produce.
struct SoftAk {
    pair: EcdsaKeyPair,
    public: Public,
}

fn tpm2b(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

impl SoftAk {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref();
        let mut t = Vec::new();
        t.extend_from_slice(&ALG_ECC.to_be_bytes());
        t.extend_from_slice(&ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&(TPM_MADE | attr::RESTRICTED | attr::SIGN | (1 << 6)).to_be_bytes());
        tpm2b(&mut t, &[]);
        t.extend_from_slice(&ALG_NULL.to_be_bytes());
        t.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        t.extend_from_slice(&ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&ECC_NIST_P256.to_be_bytes());
        t.extend_from_slice(&ALG_NULL.to_be_bytes());
        tpm2b(&mut t, &point[1..33]);
        tpm2b(&mut t, &point[33..]);
        Self {
            pair,
            public: Public::parse(&t).unwrap(),
        }
    }

    fn quote(&self, selection: &[(u16, &[u8])], digest: &[u8], qualifying: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&GENERATED.to_be_bytes());
        a.extend_from_slice(&ST_ATTEST_QUOTE.to_be_bytes());
        tpm2b(&mut a, &self.public.name());
        tpm2b(&mut a, qualifying);
        a.extend_from_slice(&[0u8; 17]);
        a.extend_from_slice(&[0u8; 8]);
        a.extend_from_slice(&u32::try_from(selection.len()).unwrap().to_be_bytes());
        for (hash, bitmap) in selection {
            a.extend_from_slice(&hash.to_be_bytes());
            a.push(u8::try_from(bitmap.len()).unwrap());
            a.extend_from_slice(bitmap);
        }
        tpm2b(&mut a, digest);
        a
    }

    fn certify(&self, name: &[u8], qualifying: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&GENERATED.to_be_bytes());
        a.extend_from_slice(&ST_ATTEST_CERTIFY.to_be_bytes());
        tpm2b(&mut a, &self.public.name());
        tpm2b(&mut a, qualifying);
        a.extend_from_slice(&[0u8; 17]);
        a.extend_from_slice(&[0u8; 8]);
        tpm2b(&mut a, name);
        tpm2b(&mut a, name);
        a
    }

    fn sign(&self, attest: &[u8]) -> Vec<u8> {
        let sig = self.pair.sign(&SystemRandom::new(), attest).unwrap();
        let sig = sig.as_ref();
        let mut s = Vec::new();
        s.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        s.extend_from_slice(&ALG_SHA256.to_be_bytes());
        tpm2b(&mut s, &sig[..32]);
        tpm2b(&mut s, &sig[32..]);
        s
    }
}

fn digest_of(pcrs: &[[u8; 32]; 4]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in pcrs {
        h.update(p);
    }
    h.finalize().to_vec()
}

#[test]
fn a_quote_must_select_exactly_the_four_pcrs_in_one_sha256_bank() {
    let ak = SoftAk::new();
    let values = [[1u8; 32], [2; 32], [3; 32], [4; 32]];
    let digest = digest_of(&values);
    let q = b"q";
    let check = |selection: &[(u16, &[u8])]| {
        let attest = ak.quote(selection, &digest, q);
        check_quote(&ak.public, &attest, &ak.sign(&attest), q, &values)
    };
    assert!(check(&[(ALG_SHA256, &[0x10, 0x38, 0x00])]).is_ok());
    // The bitmap may be shorter when the bytes it leaves out select nothing.
    assert!(check(&[(ALG_SHA256, &[0x10, 0x38])]).is_ok());
    for bad in [
        // One PCR more: PCR 0.
        vec![(ALG_SHA256, &[0x11u8, 0x38, 0x00][..])],
        // PCR 13 missing.
        vec![(ALG_SHA256, &[0x10, 0x18, 0x00][..])],
        // The SHA-1 bank.
        vec![(0x0004, &[0x10, 0x38, 0x00][..])],
        // Two banks.
        vec![
            (ALG_SHA256, &[0x10, 0x38, 0x00][..]),
            (0x0004, &[0x00, 0x00, 0x00][..]),
        ],
        // None.
        vec![],
    ] {
        assert_eq!(check(&bad).unwrap_err(), Refused::Selection, "{bad:?}");
    }
}

#[test]
fn a_software_signature_over_a_built_quote_verifies_like_the_tpms() {
    // The built structures go through the same decoders as the real ones,
    // so the two agree on the layout.
    let soft = SoftAk::new();
    assert!(check_ak(&soft.public).is_ok());
    let values = pcrs();
    let attest = soft.quote(
        &[(ALG_SHA256, &[0x10, 0x38, 0x00])],
        &digest_of(&values),
        QUAL,
    );
    let real = Attest::parse(QUOTE).unwrap();
    let built = Attest::parse(&attest).unwrap();
    assert_eq!(built.attested, real.attested);
    check_quote(&soft.public, &attest, &soft.sign(&attest), QUAL, &values).unwrap();
    // The real AK's signature does not verify the built quote.
    assert_eq!(
        check_quote(&ak(), &attest, QUOTE_SIG, QUAL, &values).unwrap_err(),
        Refused::Signature
    );
}

#[test]
fn short_signature_halves_are_left_padded() {
    let mut s = Vec::new();
    s.extend_from_slice(&ALG_ECDSA.to_be_bytes());
    s.extend_from_slice(&ALG_SHA256.to_be_bytes());
    tpm2b(&mut s, &[7; 31]);
    tpm2b(&mut s, &[9; 32]);
    let sig = Signature::parse(&s).unwrap();
    assert_eq!(sig.0[0], 0);
    assert_eq!(sig.0[1..32], [7; 31]);
    // Longer than 32 bytes is refused, not cut.
    let mut long = Vec::new();
    long.extend_from_slice(&ALG_ECDSA.to_be_bytes());
    long.extend_from_slice(&ALG_SHA256.to_be_bytes());
    tpm2b(&mut long, &[7; 33]);
    tpm2b(&mut long, &[9; 32]);
    assert_eq!(Signature::parse(&long), Err(Malformed::TooLong));
}

#[test]
fn a_certified_key_that_is_not_fixed_to_the_tpm_or_can_decrypt_is_refused() {
    // The AK certified each key truthfully; the key itself is what is wrong.
    let ak = SoftAk::new();
    let check = |key: &[u8]| {
        let key = Public::parse(key).unwrap();
        let attest = ak.certify(&key.name(), b"q");
        check_certify(&ak.public, &attest, &ak.sign(&attest), b"q", &key)
    };
    let good = &KEY[2..];
    assert!(check(good).is_ok());
    let attributes = u32::from_be_bytes(good[4..8].try_into().unwrap());
    for (set, clear) in [
        (0, attr::SIGN),
        (0, attr::FIXED_TPM),
        (0, attr::FIXED_PARENT),
        (0, attr::SENSITIVE_DATA_ORIGIN),
        (attr::DECRYPT, 0),
        (attr::RESTRICTED, 0),
    ] {
        let mut key = good.to_vec();
        key[4..8].copy_from_slice(&((attributes | set) & !clear).to_be_bytes());
        assert!(
            matches!(check(&key), Err(Refused::ClusterKey(_))),
            "{set:x} {clear:x}"
        );
    }
    // An RSA key: TPM-made, but not one a renewal can be signed with.
    let mut rsa = EK_RSA[2..].to_vec();
    rsa[4..8].copy_from_slice(&attributes.to_be_bytes());
    assert_eq!(
        check(&rsa).unwrap_err(),
        Refused::ClusterKey("not a P-256 key")
    );
}

#[test]
fn a_signed_structure_the_tpm_did_not_generate_is_refused() {
    // The signature is good, so only the magic refuses it.
    let ak = SoftAk::new();
    let values = pcrs();
    let mut attest = ak.quote(
        &[(ALG_SHA256, &[0x10, 0x38, 0x00])],
        &digest_of(&values),
        b"q",
    );
    attest[0] ^= 1;
    assert_eq!(
        check_quote(&ak.public, &attest, &ak.sign(&attest), b"q", &values).unwrap_err(),
        Refused::Malformed("attestation", Malformed::Value("magic: not TPM-generated"))
    );
}

#[test]
fn schemes_that_are_not_just_a_hash_are_refused() {
    // An RSA public area whose scheme is RSAES, which has no fields.
    let mut t = Vec::new();
    t.extend_from_slice(&ALG_RSA.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&attr::DECRYPT.to_be_bytes());
    tpm2b(&mut t, &[]);
    t.extend_from_slice(&ALG_NULL.to_be_bytes());
    let head = t.clone();
    t.extend_from_slice(&ALG_RSAES.to_be_bytes());
    t.extend_from_slice(&2048u16.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    tpm2b(&mut t, &[1; 256]);
    assert_eq!(Public::parse(&t), Err(Malformed::Value("scheme RSAES")));
    // ECDAA, with its count.
    let mut t = head;
    t[..2].copy_from_slice(&ALG_ECC.to_be_bytes());
    t.extend_from_slice(&ALG_ECDAA.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(Public::parse(&t), Err(Malformed::Value("scheme ECDAA")));
}

#[test]
fn a_renewal_signature_by_the_cluster_key_covers_the_label_and_this_exporter() {
    let key = SoftAk::new();
    let exporter = [7u8; 32];
    let message = renew_tpm_message(&exporter);
    assert_eq!(&message[..RENEW_TPM_LABEL.len()], RENEW_TPM_LABEL);
    assert_eq!(&message[RENEW_TPM_LABEL.len()..], &exporter);
    let signature = key.sign(&message);
    check_renew_signature(&key.public, &exporter, &signature).unwrap();
    // Another connection's exporter, another key, a spoiled or unreadable
    // signature: refused.
    assert_eq!(
        check_renew_signature(&key.public, &[8; 32], &signature),
        Err(Refused::Signature)
    );
    assert_eq!(
        check_renew_signature(&SoftAk::new().public, &exporter, &signature),
        Err(Refused::Signature)
    );
    let mut spoiled = signature.clone();
    let n = spoiled.len();
    spoiled[n - 1] ^= 1;
    assert_eq!(
        check_renew_signature(&key.public, &exporter, &spoiled),
        Err(Refused::Signature)
    );
    assert!(matches!(
        check_renew_signature(&key.public, &exporter, &signature[..10]),
        Err(Refused::Malformed(..))
    ));
    // The signature over the exporter alone, without the label, is not one.
    assert_eq!(
        check_renew_signature(&key.public, &exporter, &key.sign(&exporter)),
        Err(Refused::Signature)
    );
}
