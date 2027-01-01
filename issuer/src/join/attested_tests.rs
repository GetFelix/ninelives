//! The attested join at the issuer (attested-join.md, steps 3 to 6),
//! against evidence recorded from swtpm 0.9 by the join's
//! `the_issuer_s_evidence_is_recorded_from_swtpm`: PCR 4 holds the join's
//! recorded event log, PCR 11 one extend, and the quote and the certify are
//! over the qualifying data of exporter `[5; 32]`, nonce `[6; 32]` and
//! token `[3; 16]`.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::io;
use std::rc::Rc;

use ninelives_join::keys::KeySet;
use ninelives_join::wire::{ATTESTED_VERSION, Attested};
use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::{NOW as NOW_S, World};
use crate::entry::TokenMade;
use crate::log;
use crate::seed::SeedKey;
use crate::testutil::{cluster_env, form_alone, machine_address, seed_key};

const EVIDENCE: &[u8] = include_bytes!("../vectors/attested-evidence.bin");
const NOW: u64 = NOW_S * 1000;
const EXPORTER: [u8; 32] = [5; 32];
const NONCE: [u8; 32] = [6; 32];
const TOKEN: Id = [3; 16];

/// The recorded parts.
struct Evidence {
    ek: Vec<u8>,
    ak: Vec<u8>,
    quote: Vec<u8>,
    quote_signature: Vec<u8>,
    pcrs: [[u8; 32]; 4],
    event_log: Vec<u8>,
    cluster_key: Vec<u8>,
    certify: Vec<u8>,
    certify_signature: Vec<u8>,
}

fn evidence() -> Evidence {
    let mut rest = EVIDENCE;
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        parts.push(rest[4..4 + len].to_vec());
        rest = &rest[4 + len..];
    }
    let [
        ek,
        ak,
        quote,
        quote_signature,
        pcrs,
        event_log,
        cluster_key,
        certify,
        certify_signature,
    ] = <[Vec<u8>; 9]>::try_from(parts).unwrap();
    let mut four = [[0u8; 32]; 4];
    for (out, chunk) in four.iter_mut().zip(pcrs.chunks(32)) {
        out.copy_from_slice(chunk);
    }
    Evidence {
        ek,
        ak,
        quote,
        quote_signature,
        pcrs: four,
        event_log,
        cluster_key,
        certify,
        certify_signature,
    }
}

/// The UKI the recorded log starts, by its Authenticode hash.
fn uki() -> Hash {
    Sha256::digest(b"the UKI image").into()
}

#[derive(Clone, Default)]
struct MemDisk {
    bytes: Rc<RefCell<Vec<u8>>>,
}

impl Disk for MemDisk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.bytes.borrow().clone())
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.bytes.borrow_mut().truncate(len as usize);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.bytes.borrow_mut().extend_from_slice(bytes);
        Ok(())
    }

    fn keep(&mut self, _tail: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

struct Lab {
    w: World,
    disk: MemDisk,
    reg: Registry<MemDisk>,
    policy: Policy,
    keys: Vec<SeedKey>,
    rng: SystemRandom,
}

impl Lab {
    fn new(approval: bool) -> Self {
        let w = World::new();
        let disk = MemDisk::default();
        let reg = Registry::create(disk.clone(), w.start.clone()).unwrap();
        let policy = Policy::new(approval, 7000, cluster_env())
            .unwrap()
            .with_lease_keys(crate::testutil::lease_keys());
        let mut lab = Self {
            w,
            disk,
            reg,
            policy,
            keys: vec![seed_key(1)],
            rng: SystemRandom::new(),
        };
        lab.allow(uki(), evidence().pcrs[1]);
        lab
    }

    fn joins(&mut self) -> Joins<'_, MemDisk> {
        Joins {
            registry: &mut self.reg,
            cas: &self.w.cas,
            policy: &self.policy,
            keys: &self.keys,
            rng: &self.rng,
        }
    }

    fn allow(&mut self, uki: Hash, pcr11: Hash) {
        self.reg
            .commit(&Entry::ImageAllowed {
                uki,
                kernel: None,
                pcr11,
                name: "ninelives-test".into(),
                operator: "ana".into(),
                time: NOW,
            })
            .unwrap();
    }

    /// A core token with the recorded EK's pin, or `pin`.
    fn token(&mut self, id: Id, node: &str, pin: Option<Hash>) {
        self.reg
            .commit(&Entry::TokenMade(TokenMade {
                token: id,
                secret_hash: Sha256::digest([id[0]; 32]).into(),
                role: Role::Core,
                node: node.into(),
                expiry: NOW + 60 * 60_000,
                source: None,
                operator: "ana".into(),
                time: NOW,
                ek: Some(pin.unwrap_or_else(|| Sha256::digest(evidence().ek).into())),
                address: Some(machine_address(node)),
            }))
            .unwrap();
        form_alone(&mut self.reg, Role::Core, node);
    }

    fn req(&self, now: u64) -> Request {
        Request {
            now,
            peer: "10.0.0.5".parse().unwrap(),
            exporter: EXPORTER,
        }
    }

    fn join(&mut self, id: Id, version: u16) -> Answer {
        let req = self.req(NOW);
        self.joins().join(&id, &[id[0]; 32], &req, version).unwrap()
    }

    /// A version 2 Join's Challenge, with the recorded nonce.
    fn challenge(&mut self, id: Id) -> Challenged {
        match self.join(id, ATTESTED_VERSION) {
            Answer::Challenge(mut ch, Message::Challenge { attest: true, .. }) => {
                ch.nonce = NONCE;
                ch
            }
            other => panic!("not an attested challenge: {other:?}"),
        }
    }

    fn endorse(&mut self, ch: &mut Challenged, ek: &[u8], ak: &[u8]) -> Endorsed {
        self.endorse_with_cert(ch, ek, ak, None)
    }

    fn endorse_with_cert(
        &mut self,
        ch: &mut Challenged,
        ek: &[u8],
        ak: &[u8],
        ek_cert: Option<&[u8]>,
    ) -> Endorsed {
        let req = self.req(NOW + 1000);
        self.joins().endorse(ch, ek, ak, ek_cert, &req).unwrap()
    }

    fn prove(
        &mut self,
        ch: &Challenged,
        keys: &KeySet,
        attested: Option<&Attested>,
    ) -> (Message, Note) {
        let req = self.req(NOW + 2000);
        let entries: Vec<ProofEntry> = keys
            .keys()
            .iter()
            .map(|k| ProofEntry {
                kind: k.kind(),
                spki: k.spki(),
                signature: keys.sign(k, &EXPORTER, &ch.nonce, &ch.token).unwrap(),
            })
            .collect();
        self.joins().proof(ch, &entries, attested, &req).unwrap()
    }

    fn alerts(&self) -> Vec<AlertKind> {
        log::read(&self.disk.bytes.borrow())
            .unwrap()
            .entries
            .into_iter()
            .filter_map(|(e, _)| match e {
                Entry::Alert { kind, .. } => Some(kind),
                _ => None,
            })
            .collect()
    }
}

/// What the machine sends once its TPM opened the credential: the
/// recorded evidence and the secret the issuer put in the credential.
fn attested(ch: &Challenged, ev: &Evidence) -> Attested {
    Attested {
        secret: ch.attesting.as_ref().unwrap().secret.unwrap(),
        quote: ev.quote.clone(),
        quote_signature: ev.quote_signature.clone(),
        pcrs: ev.pcrs,
        event_log: ev.event_log.clone(),
        cluster_key: ev.cluster_key.clone(),
        certify: ev.certify.clone(),
        certify_signature: ev.certify_signature.clone(),
    }
}

/// Join, Endorse with the recorded keys: the Challenge, ready for a Proof.
fn endorsed(lab: &mut Lab, id: Id) -> Challenged {
    let ev = evidence();
    let mut ch = lab.challenge(id);
    match lab.endorse(&mut ch, &ev.ek, &ev.ak) {
        Endorsed::Activate(Message::Activate { credential, secret }) => {
            assert!(!credential.is_empty() && !secret.is_empty());
        }
        other => panic!("no activate: {other:?}"),
    }
    ch
}

fn refused_why(answer: (Message, Note)) -> Why {
    match answer {
        (Message::Refused(Refusal::TokenRefused), Note::Refused(why)) => why,
        other => panic!("not token_refused: {other:?}"),
    }
}

#[test]
fn a_machine_with_the_pinned_tpm_and_an_allowed_image_joins() {
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let ch = endorsed(&mut lab, TOKEN);
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    let answer = lab.prove(&ch, &keys, Some(&attested(&ch, &evidence())));
    assert!(
        matches!(answer, (Message::Issued(_), Note::Issued)),
        "{answer:?}"
    );
    let node = lab.reg.state().node("core-1").unwrap();
    let a = node.attested.as_ref().unwrap();
    assert_eq!(a.ek, <Hash>::from(Sha256::digest(evidence().ek)));
    assert_eq!(a.cluster_key, evidence().cluster_key);
}

#[test]
fn each_failed_check_spends_the_token_and_names_its_number() {
    type Spoil = fn(&mut Attested, &mut Lab);
    let cases: [(u8, Spoil); 7] = [
        (1, |a, _| a.secret[0] ^= 1),
        (2, |a, _| a.quote_signature[10] ^= 1),
        (3, |a, _| a.pcrs[2][0] ^= 1),
        (4, |a, _| a.event_log.truncate(a.event_log.len() - 1)),
        (4, |_, lab| {
            lab.reg
                .commit(&Entry::ImageRemoved {
                    uki: uki(),
                    operator: "ana".into(),
                    time: NOW,
                })
                .unwrap();
        }),
        (5, |_, lab| {
            lab.reg
                .commit(&Entry::ImageRemoved {
                    uki: uki(),
                    operator: "ana".into(),
                    time: NOW,
                })
                .unwrap();
            lab.allow(uki(), [0x42; 32]);
        }),
        (6, |a, _| {
            // Another key's public area: the certify names the real one.
            let n = a.cluster_key.len();
            a.cluster_key[n - 1] ^= 1;
        }),
    ];
    for (check, spoil) in cases {
        let mut lab = Lab::new(false);
        lab.token(TOKEN, "core-1", None);
        let ch = endorsed(&mut lab, TOKEN);
        let mut a = attested(&ch, &evidence());
        spoil(&mut a, &mut lab);
        let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
        assert_eq!(
            refused_why(lab.prove(&ch, &keys, Some(&a))),
            Why::Attestation(check)
        );
        // Spent and alerted: the token is closed for good.
        assert!(
            lab.reg.state().token(&TOKEN).unwrap().blocked,
            "check {check}"
        );
        assert_eq!(lab.alerts(), [AlertKind::Attestation]);
        assert!(lab.reg.state().node("core-1").is_none());
        assert!(!challenged(&lab.join(TOKEN, ATTESTED_VERSION)));
    }
}

#[test]
fn a_join_without_the_pinned_ek_is_refused_and_leaves_the_token_open() {
    let ev = evidence();
    // Another EK.
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let mut ch = lab.challenge(TOKEN);
    let Endorsed::Close(Message::Refused(Refusal::TokenRefused), Note::Refused(why)) =
        lab.endorse(&mut ch, &ev.ak, &ev.ak)
    else {
        panic!()
    };
    assert_eq!(why, Why::EkMismatch);
    // A version 1 Join for the pinned token.
    assert_eq!(
        closed(lab.join(TOKEN, 1)),
        (Refusal::TokenRefused, Why::NotAttested)
    );
    assert_eq!(lab.alerts(), [AlertKind::EkMismatch, AlertKind::EkMismatch]);
    let token = lab.reg.state().token(&TOKEN).unwrap();
    assert!(token.open());
    // So the real machine still joins with it.
    let ch = endorsed(&mut lab, TOKEN);
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    let answer = lab.prove(&ch, &keys, Some(&attested(&ch, &ev)));
    assert!(matches!(answer, (Message::Issued(_), Note::Issued)));
}

#[test]
fn an_ak_that_is_not_one_spends_the_token_before_any_credential() {
    let ev = evidence();
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let mut ch = lab.challenge(TOKEN);
    // The EK in the AK's place: a storage key, not a restricted signer.
    let Endorsed::Close(Message::Refused(Refusal::TokenRefused), Note::Refused(why)) =
        lab.endorse(&mut ch, &ev.ek, &ev.ek)
    else {
        panic!()
    };
    assert_eq!(why, Why::Attestation(0));
    assert!(lab.reg.state().token(&TOKEN).unwrap().blocked);
    assert_eq!(lab.alerts(), [AlertKind::Attestation]);
}

#[test]
fn a5_an_ek_a_live_node_holds_is_refused_for_another_node() {
    let ev = evidence();
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let ch = endorsed(&mut lab, TOKEN);
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    lab.prove(&ch, &keys, Some(&attested(&ch, &ev)));
    lab.token([4; 16], "core-2", None);
    let mut ch = lab.challenge([4; 16]);
    let Endorsed::Close(_, Note::Refused(why)) = lab.endorse(&mut ch, &ev.ek, &ev.ak) else {
        panic!()
    };
    assert_eq!(why, Why::EkInUse);
    assert!(lab.reg.state().token(&[4; 16]).unwrap().open());
    // Once core-1 is revoked, its EK may join as another node.
    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "core-1".into(),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let mut ch = lab.challenge([4; 16]);
    assert!(matches!(
        lab.endorse(&mut ch, &ev.ek, &ev.ak),
        Endorsed::Activate(_)
    ));
}

#[test]
fn evidence_comes_exactly_when_it_was_asked_for() {
    let ev = evidence();
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    // Attestation asked for, and a Proof without it.
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let ch = endorsed(&mut lab, TOKEN);
    assert!(matches!(
        lab.prove(&ch, &keys, None),
        (
            Message::Refused(Refusal::BadRequest),
            Note::Refused(Why::Kinds)
        )
    ));
    // A Proof before the Endorse.
    let ch = lab.challenge(TOKEN);
    let mut a = attested(&endorsed(&mut lab, TOKEN), &ev);
    a.secret = [0; 32];
    assert_eq!(
        refused_why(lab.prove(&ch, &keys, Some(&a))),
        Why::Attestation(1)
    );
    // Not asked for (a token with no pin), and evidence sent anyway.
    let mut lab = Lab::new(false);
    lab.reg
        .commit(&Entry::TokenMade(TokenMade {
            token: [9; 16],
            secret_hash: Sha256::digest([9; 32]).into(),
            role: Role::Core,
            node: "core-9".into(),
            expiry: NOW + 60 * 60_000,
            source: None,
            operator: "ana".into(),
            time: NOW,
            ek: None,
            address: Some(machine_address("core-9")),
        }))
        .unwrap();
    form_alone(&mut lab.reg, Role::Core, "core-9");
    let req = lab.req(NOW);
    let secret = [9; 32];
    let answer = lab
        .joins()
        .join(&[9; 16], &secret, &req, ATTESTED_VERSION)
        .unwrap();
    let Answer::Challenge(mut ch, Message::Challenge { attest: false, .. }) = answer else {
        panic!("{answer:?}")
    };
    assert!(matches!(
        lab.endorse(&mut ch, &ev.ek, &ev.ak),
        Endorsed::Close(_, Note::Refused(Why::Kinds))
    ));
    let a = Attested {
        secret: [0; 32],
        ..attested_parts(&ev)
    };
    assert!(matches!(
        lab.prove(&ch, &keys, Some(&a)),
        (
            Message::Refused(Refusal::BadRequest),
            Note::Refused(Why::Kinds)
        )
    ));
}

fn attested_parts(ev: &Evidence) -> Attested {
    Attested {
        secret: [0; 32],
        quote: ev.quote.clone(),
        quote_signature: ev.quote_signature.clone(),
        pcrs: ev.pcrs,
        event_log: ev.event_log.clone(),
        cluster_key: ev.cluster_key.clone(),
        certify: ev.certify.clone(),
        certify_signature: ev.certify_signature.clone(),
    }
}

fn closed(answer: Answer) -> (Refusal, Why) {
    match answer {
        Answer::Close(Message::Refused(r), Note::Refused(why)) => (r, why),
        other => panic!("not closed: {other:?}"),
    }
}

fn challenged(answer: &Answer) -> bool {
    matches!(answer, Answer::Challenge(..))
}

#[test]
fn an_attested_core_join_is_held_with_its_cluster_key_in_the_fingerprint() {
    let ev = evidence();
    let mut lab = Lab::new(true);
    lab.token(TOKEN, "core-1", None);
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    let ch = endorsed(&mut lab, TOKEN);
    let (Message::AwaitingApproval { fingerprint }, Note::Awaiting) =
        lab.prove(&ch, &keys, Some(&attested(&ch, &ev)))
    else {
        panic!()
    };
    // The machine shows the same: its own keys, then 7 and the cluster key.
    assert_eq!(fingerprint, keys.fingerprint_attested(&ev.cluster_key));
    assert_ne!(fingerprint, keys.fingerprint());
    // The plain fingerprint does not approve it; the attested one does.
    assert!(
        lab.reg
            .commit(&Entry::Approved {
                token: TOKEN,
                fingerprint: crate::state::shown_fingerprint(&keys.fingerprint()),
                operator: "ana".into(),
                time: NOW,
            })
            .is_err()
    );
    lab.reg
        .commit(&Entry::Approved {
            token: TOKEN,
            fingerprint: crate::state::shown_fingerprint(&fingerprint),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let ch = endorsed(&mut lab, TOKEN);
    let answer = lab.prove(&ch, &keys, Some(&attested(&ch, &ev)));
    assert!(
        matches!(answer, (Message::Issued(_), Note::Issued)),
        "{answer:?}"
    );
}

#[test]
fn an_exchange_abandoned_after_the_activate_leaves_the_token_for_the_next_run() {
    // The machine's TPM opened the credential, then the connection dropped
    // before the Proof: nothing is written and the token stays open.
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let first = endorsed(&mut lab, TOKEN);
    drop(first);
    assert!(lab.alerts().is_empty());
    assert!(lab.reg.state().node("core-1").is_none());

    // The next run makes no new keys (the AK and cluster key are kept on
    // the machine), gets a new credential with a new secret, and joins.
    let ch = endorsed(&mut lab, TOKEN);
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    let answer = lab.prove(&ch, &keys, Some(&attested(&ch, &evidence())));
    assert!(
        matches!(answer, (Message::Issued(_), Note::Issued)),
        "{answer:?}"
    );

    // The first exchange's secret does not open the second.
    let mut lab = Lab::new(false);
    lab.token(TOKEN, "core-1", None);
    let old = endorsed(&mut lab, TOKEN);
    let ch = endorsed(&mut lab, TOKEN);
    let mut stale = attested(&ch, &evidence());
    stale.secret = old.attesting.as_ref().unwrap().secret.unwrap();
    assert_ne!(stale.secret, ch.attesting.as_ref().unwrap().secret.unwrap());
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    assert_eq!(
        refused_why(lab.prove(&ch, &keys, Some(&stale))),
        Why::Attestation(1)
    );
}

#[test]
fn configured_ek_ca_requires_matching_chained_ek_certificate_and_leaves_token_open_on_failure() {
    use crate::cert::{BASIC_CONSTRAINTS_LEAF, OID_BASIC_CONSTRAINTS, OID_CN, extension};
    use crate::der as cert_der;
    use ninelives_join::der::ECDSA_WITH_SHA256;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    let cn = |name: &str| {
        let attr = cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                cert_der::tlv(cert_der::OID, OID_CN).unwrap(),
                cert_der::tlv(cert_der::UTF8_STRING, name.as_bytes()).unwrap(),
            ]
            .concat(),
        )
        .unwrap();
        cert_der::tlv(
            cert_der::SEQUENCE,
            &cert_der::tlv(cert_der::SET, &attr).unwrap(),
        )
        .unwrap()
    };
    let sign_cert = |ca: &EcdsaKeyPair, issuer: &str, subject: &str, spki: &[u8], is_ca: bool| {
        let alg = cert_der::tlv(cert_der::SEQUENCE, ECDSA_WITH_SHA256).unwrap();
        let bc = if is_ca {
            cert_der::tlv(
                cert_der::SEQUENCE,
                &cert_der::tlv(cert_der::BOOLEAN, &[0xff]).unwrap(),
            )
            .unwrap()
        } else {
            BASIC_CONSTRAINTS_LEAF.to_vec()
        };
        let exts = cert_der::tlv(
            cert_der::EXTENSIONS,
            &cert_der::tlv(
                cert_der::SEQUENCE,
                &extension(OID_BASIC_CONSTRAINTS, true, &bc).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let tbs = cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                cert_der::tlv(
                    cert_der::VERSION,
                    &cert_der::tlv(cert_der::INTEGER, &[2]).unwrap(),
                )
                .unwrap(),
                cert_der::tlv(cert_der::INTEGER, &[1]).unwrap(),
                alg.clone(),
                cn(issuer),
                cert_der::tlv(
                    cert_der::SEQUENCE,
                    &[
                        cert_der::time(NOW_S - 3600).unwrap(),
                        cert_der::time(NOW_S + 86_400).unwrap(),
                    ]
                    .concat(),
                )
                .unwrap(),
                cn(subject),
                spki.to_vec(),
                exts,
            ]
            .concat(),
        )
        .unwrap();
        let sig = ca.sign(&SystemRandom::new(), &tbs).unwrap();
        cert_der::tlv(
            cert_der::SEQUENCE,
            &[
                tbs,
                alg,
                cert_der::tlv(cert_der::BIT_STRING, &[&[0][..], sig.as_ref()].concat()).unwrap(),
            ]
            .concat(),
        )
        .unwrap()
    };

    let rng = SystemRandom::new();
    let ca_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ca_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_doc.as_ref(), &rng).unwrap();
    let ca_spki = [SPKI_PREFIX.as_slice(), ca_pair.public_key().as_ref()].concat();
    let ca_cert = sign_cert(&ca_pair, "CI EK CA", "CI EK CA", &ca_spki, true);

    let ev = evidence();
    let ek_pub = Public::parse(&ev.ek).unwrap();
    let ek_spki = [SPKI_PREFIX.as_slice(), &ek_pub.p256_point().unwrap()].concat();
    let good_ek_cert = sign_cert(&ca_pair, "CI EK CA", "vTPM EK", &ek_spki, false);
    // Cert signed by the CA but for a different key.
    let wrong_key_cert = sign_cert(&ca_pair, "CI EK CA", "vTPM EK", &ca_spki, false);

    let mut lab = Lab::new(false);
    lab.policy = lab.policy.with_ek_cas(vec![ca_cert]);
    lab.token(TOKEN, "core-1", None);

    // Missing EK certificate is refused, alerted, and leaves the token open.
    let mut ch = lab.challenge(TOKEN);
    let Endorsed::Close(Message::Refused(Refusal::TokenRefused), Note::Refused(why)) =
        lab.endorse_with_cert(&mut ch, &ev.ek, &ev.ak, None)
    else {
        panic!()
    };
    assert_eq!(why, Why::EkCertificate);
    assert!(lab.reg.state().token(&TOKEN).unwrap().open());

    // Wrong-key EK certificate is refused and leaves the token open.
    let mut ch = lab.challenge(TOKEN);
    let Endorsed::Close(Message::Refused(Refusal::TokenRefused), Note::Refused(why)) =
        lab.endorse_with_cert(&mut ch, &ev.ek, &ev.ak, Some(&wrong_key_cert))
    else {
        panic!()
    };
    assert_eq!(why, Why::EkCertificate);
    assert!(lab.reg.state().token(&TOKEN).unwrap().open());

    // Valid EK certificate chains to the configured EK CA and allows full attested join.
    let mut ch = lab.challenge(TOKEN);
    assert!(matches!(
        lab.endorse_with_cert(&mut ch, &ev.ek, &ev.ak, Some(&good_ek_cert)),
        Endorsed::Activate(_)
    ));
    let keys = KeySet::generate(kinds_for(Role::Core)).unwrap();
    let answer = lab.prove(&ch, &keys, Some(&attested(&ch, &ev)));
    assert!(matches!(answer, (Message::Issued(_), Note::Issued)));
}
