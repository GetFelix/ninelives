#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use ninelives_join::keys::SPKI_PREFIX;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use super::*;
use crate::tokens::tests::scratch;

const NOW: u64 = 1_900_000_000;

fn spki() -> Vec<u8> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).unwrap();
    [SPKI_PREFIX.as_slice(), pair.public_key().as_ref()].concat()
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// UTCTime for a moment before 2050.
fn utc(secs: u64) -> Vec<u8> {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let text = format!(
        "{:02}{m:02}{d:02}{:02}{:02}{:02}Z",
        y % 100,
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    );
    tlv(0x17, text.as_bytes())
}

/// A certificate for `spki`, valid from `from` to `until`, which the join's
/// reader reads; its signature is no one's, which `ensure` does not check.
fn cert(spki: &[u8], from: u64, until: u64) -> Vec<u8> {
    let alg = tlv(
        0x30,
        &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            alg.clone(),
            tlv(0x30, &[]),
            tlv(0x30, &[utc(from), utc(until)].concat()),
            tlv(0x30, &[]),
            spki.to_vec(),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, alg, tlv(0x03, &[0, 1, 2, 3])].concat())
}

struct FakePeople {
    answers: Vec<Result<Chain, String>>,
    asked: usize,
}

impl People for FakePeople {
    fn certify(&mut self) -> Result<Chain, String> {
        self.asked += 1;
        self.answers.remove(0)
    }

    fn ask(&mut self, _command: &Command) -> Result<Answer, String> {
        Err("not asked here".to_owned())
    }
}

fn people(answers: Vec<Result<Chain, String>>) -> FakePeople {
    FakePeople { answers, asked: 0 }
}

#[test]
fn a_certificate_is_asked_for_then_held_until_ten_minutes_before_it_ends() {
    let dir = scratch("people-held");
    let store = Store::open(&dir, "cluster").unwrap();
    let key = spki();
    let leaf = cert(&key, NOW - 300, NOW + 3600);
    let mut p = people(vec![Ok((leaf.clone(), vec![0x30, 0x00]))]);
    let (path, got) = ensure(&store, &mut p, &key, NOW).unwrap();
    assert_eq!(got, Got::Certified);
    assert_eq!(path, dir.join("cluster").join(FILE));
    let text = std::fs::read(&path).unwrap();
    let chain = pem::decode_all(pem::CERTIFICATE, &text).unwrap();
    assert_eq!(chain, [leaf, vec![0x30, 0x00]]);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Held while it has 10 minutes left, asked for again after.
    assert_eq!(
        ensure(&store, &mut p, &key, NOW + 3000).unwrap().1,
        Got::Held
    );
    assert_eq!(p.asked, 1);
    let next = cert(&key, NOW + 2700, NOW + 6900);
    p.answers.push(Ok((next, vec![0x30, 0x00])));
    assert_eq!(
        ensure(&store, &mut p, &key, NOW + 3001).unwrap().1,
        Got::Certified
    );
    assert_eq!(p.asked, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn one_for_another_key_is_never_used_or_kept() {
    let dir = scratch("people-other");
    let store = Store::open(&dir, "cluster").unwrap();
    let key = spki();
    // On disk for another key: asked for again.
    let theirs = cert(&spki(), NOW - 300, NOW + 3600);
    let mut text = Vec::new();
    pem::push(&mut text, pem::CERTIFICATE, &theirs);
    pem::push(&mut text, pem::CERTIFICATE, &[0x30, 0x00]);
    store.write_file(&store.file_path(FILE), &text).unwrap();
    let mine = cert(&key, NOW - 300, NOW + 3600);
    let mut p = people(vec![Ok((mine, vec![0x30, 0x00]))]);
    assert_eq!(ensure(&store, &mut p, &key, NOW).unwrap().1, Got::Certified);
    // Answered for another key, or too short: refused, nothing written.
    let before = std::fs::read(store.file_path(FILE)).unwrap();
    let mut p = people(vec![Ok((theirs, vec![0x30, 0x00]))]);
    let error = ensure(&store, &mut p, &key, NOW + 4000).unwrap_err();
    assert!(error.contains("another key"), "{error}");
    let short = cert(&key, NOW - 300, NOW + 4300);
    let mut p = people(vec![Ok((short, vec![0x30, 0x00]))]);
    let error = ensure(&store, &mut p, &key, NOW + 4000).unwrap_err();
    assert!(error.contains("10 minutes"), "{error}");
    assert_eq!(std::fs::read(store.file_path(FILE)).unwrap(), before);
    // Refused: the reason, and nothing written.
    let mut p = people(vec![Err("nl-people refused".to_owned())]);
    assert!(ensure(&store, &mut p, &key, NOW + 4000).is_err());
    assert_eq!(std::fs::read(store.file_path(FILE)).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nl_people_is_found_beside_the_issuer_by_default() {
    assert_eq!(
        default_addresses(&["10.0.0.2:7443".to_owned(), "[2001:db8::2]:7443".to_owned()]),
        ["10.0.0.2:7444", "[2001:db8::2]:7444"]
    );
    assert_eq!(
        server_name("issuer.lab.example"),
        "people.issuer.lab.example"
    );
}

#[test]
fn each_answer_to_certify_reads_as_it_should() {
    use std::time::Duration;
    assert_eq!(
        certified(Message::Certified {
            leaf: vec![1],
            intermediate: vec![2],
            time: Duration::ZERO,
        }),
        Ok((vec![1], vec![2]))
    );
    let refused = certified(Message::Refused(Refusal::TokenRefused)).unwrap_err();
    assert!(refused.contains("not on its operator list"), "{refused}");
    let wait = certified(Message::Refused(Refusal::Retry(Duration::from_secs(30)))).unwrap_err();
    assert!(wait.contains("30 s"), "{wait}");
    assert!(certified(Message::Assert).is_err());
}

#[test]
fn a_person_s_answer_is_a_chain_or_the_reason_nl_people_gave() {
    use ninelives_join::wire::PersonRefusal;
    let chain = person_certified(Message::Certified {
        leaf: vec![0x30, 1],
        intermediate: vec![0x30, 2],
        time: std::time::Duration::ZERO,
    })
    .unwrap();
    assert_eq!(chain, (vec![0x30, 1], vec![0x30, 2]));
    let e = person_certified(Message::NotCertified(PersonRefusal::Key)).unwrap_err();
    assert!(e.contains("fx idp keys"), "{e}");
    let e = person_certified(Message::Refused(Refusal::Retry(
        std::time::Duration::from_secs(30),
    )))
    .unwrap_err();
    assert!(e.contains("wait 30 s"), "{e}");
    assert!(person_certified(Message::Refused(Refusal::BadRequest)).is_err());
    assert!(person_certified(Message::Certify).is_err());
}
