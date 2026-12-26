//! The operator list: its layout, its signature, and what the registry
//! accepts as the next list or removal.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::rand::SystemRandom;
use ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING;

use super::*;
use crate::entry::{Entry, OperatorChange, Roots};
use crate::state::{Refusal, State};
use crate::testutil::{DAY, NOW};

/// An issuer root, as the ceremony holds it.
pub(crate) struct Root {
    key: EcdsaKeyPair,
    rng: SystemRandom,
    pkcs8: Vec<u8>,
}

impl Root {
    pub(crate) fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self {
            key,
            rng,
            pkcs8: pkcs8.as_ref().to_vec(),
        }
    }

    /// The same key as the certificate tests hold one, to sign the issuer
    /// root's own certificate and the server leaf.
    pub(crate) fn cert_key(&self) -> crate::cert::tests::Key {
        crate::cert::tests::Key {
            pkcs8: self.pkcs8.clone(),
            spki: self.spki(),
        }
    }

    pub(crate) fn hash(&self) -> Hash {
        key_hash(&[SPKI_PREFIX.as_slice(), self.key.public_key().as_ref()].concat())
    }

    /// A Start for a cluster whose issuer root this is.
    pub(crate) fn start(&self) -> Start {
        Start {
            issuer: "issuer.lab.example".into(),
            broker: "broker.lab.example".into(),
            control_plane: "cp.lab.example".into(),
            roots: Roots {
                issuer: self.hash(),
                cluster: [2; 32],
                internal: [3; 32],
                raft: [4; 32],
                storage: [4; 32],
                credentials: [4; 32],
            },
            time: NOW,
            log_key: None,
            people_root: None,
        }
    }

    /// A list for the start's issuer, signed.
    pub(crate) fn list(&self, sequence: u64, expiry: u64, operators: &[(&str, Hash)]) -> Vec<u8> {
        self.sign(&unsigned(sequence, expiry, operators)).unwrap()
    }

    pub(crate) fn sign(&self, contents: &Unsigned) -> Result<Vec<u8>, ListError> {
        sign(contents, &self.key, &self.rng)
    }

    /// A break-glass authorization for the start's issuer, signed.
    pub(crate) fn break_glass(
        &self,
        contents: &crate::break_glass::Unsigned,
    ) -> Result<Vec<u8>, crate::break_glass::AuthorizationError> {
        crate::break_glass::sign(contents, &self.key, &self.rng)
    }

    /// Records signed under `domain` as this root, in any order and shape.
    pub(crate) fn sign_records(
        &self,
        domain: &[u8],
        recs: &[(u16, Vec<u8>)],
        last: u16,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, content) in recs {
            records::push(&mut out, *tag, content).unwrap();
        }
        let sig = self
            .key
            .sign(&self.rng, &[domain, out.as_slice()].concat())
            .unwrap();
        records::push(&mut out, last, sig.as_ref()).unwrap();
        out
    }

    pub(crate) fn public_spki(&self) -> Vec<u8> {
        self.spki()
    }

    /// Records in any order and shape, signed as a list would be: for the
    /// rules `sign` will not break.
    fn sign_raw(&self, recs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, content) in recs {
            records::push(&mut out, *tag, content).unwrap();
        }
        let sig = self
            .key
            .sign(&self.rng, &[DOMAIN, out.as_slice()].concat())
            .unwrap();
        records::push(&mut out, TAG_SIGNATURE, sig.as_ref()).unwrap();
        out
    }

    fn spki(&self) -> Vec<u8> {
        [SPKI_PREFIX.as_slice(), self.key.public_key().as_ref()].concat()
    }
}

pub(crate) fn unsigned(sequence: u64, expiry: u64, operators: &[(&str, Hash)]) -> Unsigned {
    Unsigned {
        issuer: "issuer.lab.example".into(),
        sequence,
        expiry,
        operators: operators
            .iter()
            .map(|(name, key)| Operator {
                name: (*name).into(),
                key: *key,
            })
            .collect(),
    }
}

const ANA: Hash = [0xa1; 32];
const BO: Hash = [0xb0; 32];
const CY: Hash = [0xc7; 32];

fn three() -> Vec<(&'static str, Hash)> {
    vec![("ana", ANA), ("bo", BO), ("cy", CY)]
}

/// The fields of a good list, before its signature, for building bad ones.
fn fields(root: &Root) -> Vec<(u16, Vec<u8>)> {
    vec![
        (TAG_VERSION, VERSION.to_be_bytes().to_vec()),
        (TAG_ROOT, root.spki()),
        (TAG_ISSUER, b"issuer.lab.example".to_vec()),
        (TAG_SEQUENCE, 1u64.to_be_bytes().to_vec()),
        (TAG_EXPIRY, (NOW + DAY).to_be_bytes().to_vec()),
        (TAG_OPERATOR, [ANA.as_slice(), b"ana"].concat()),
        (TAG_OPERATOR, [BO.as_slice(), b"bo"].concat()),
    ]
}

#[test]
fn a_signed_list_reads_back_and_is_this_cluster_s() {
    let root = Root::new();
    let bytes = root.list(7, NOW + DAY, &three());
    let list = List::read(&bytes).unwrap();
    assert_eq!(list.contents, unsigned(7, NOW + DAY, &three()));
    assert_eq!(list.root.to_vec(), root.spki());
    list.check(&root.start()).unwrap();
    assert_eq!(list.by_key(&BO).unwrap().name, "bo");
    assert_eq!(list.by_name("cy").unwrap().key, CY);
    assert!(list.by_key(&[0; 32]).is_none());
    // A good list built by hand reads the same as one `sign` wrote.
    let by_hand = root.sign_raw(&fields(&root));
    assert_eq!(
        List::read(&by_hand).unwrap().contents,
        unsigned(1, NOW + DAY, &[("ana", ANA), ("bo", BO)])
    );
}

#[test]
fn every_changed_byte_is_refused() {
    let root = Root::new();
    let bytes = root.list(1, NOW + DAY, &three());
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 0x01;
        assert!(List::read(&bad).is_err(), "byte {i}");
    }
    assert!(List::read(&bytes[..bytes.len() - 1]).is_err());
    assert!(List::read(&[bytes.as_slice(), &[0]].concat()).is_err());
}

#[test]
fn another_root_or_issuer_is_not_this_cluster_s() {
    let root = Root::new();
    let other = Root::new();
    let list = List::read(&other.list(1, NOW + DAY, &three())).unwrap();
    assert_eq!(list.check(&root.start()), Err(ListError::WrongRoot));
    let mut contents = unsigned(1, NOW + DAY, &three());
    contents.issuer = "issuer.elsewhere.example".into();
    let list = List::read(&root.sign(&contents).unwrap()).unwrap();
    assert_eq!(list.check(&root.start()), Err(ListError::WrongIssuer));
}

#[test]
fn a_list_signed_without_the_domain_is_refused() {
    // A root signature over the same bytes, but not as a list.
    let root = Root::new();
    let mut out = Vec::new();
    for (tag, content) in fields(&root) {
        records::push(&mut out, tag, &content).unwrap();
    }
    let sig = root.key.sign(&root.rng, &out).unwrap();
    records::push(&mut out, TAG_SIGNATURE, sig.as_ref()).unwrap();
    assert_eq!(List::read(&out), Err(ListError::Signature));
}

#[test]
fn every_field_is_checked() {
    let root = Root::new();
    let with = |tag: u16, content: Vec<u8>| -> Vec<u8> {
        let recs: Vec<_> = fields(&root)
            .into_iter()
            .map(|(t, c)| {
                if t == tag {
                    (t, content.clone())
                } else {
                    (t, c)
                }
            })
            .collect();
        root.sign_raw(&recs)
    };
    let without = |tag: u16| -> Vec<u8> {
        let recs: Vec<_> = fields(&root)
            .into_iter()
            .filter(|(t, _)| *t != tag)
            .collect();
        root.sign_raw(&recs)
    };
    assert_eq!(
        List::read(&with(TAG_VERSION, vec![0, 2])),
        Err(ListError::Version(2))
    );
    assert_eq!(
        List::read(&with(TAG_VERSION, vec![1])),
        Err(ListError::Field(TAG_VERSION))
    );
    let mut not_p256 = root.spki();
    not_p256[0] ^= 1;
    assert_eq!(List::read(&with(TAG_ROOT, not_p256)), Err(ListError::Root));
    assert_eq!(
        List::read(&with(TAG_ROOT, vec![0x30; 90])),
        Err(ListError::Field(TAG_ROOT))
    );
    for issuer in [&b""[..], b"Upper.example", b"a..b", &[0xff]] {
        assert_eq!(
            List::read(&with(TAG_ISSUER, issuer.to_vec())),
            Err(ListError::Issuer)
        );
    }
    assert_eq!(
        List::read(&with(TAG_SEQUENCE, vec![1; 7])),
        Err(ListError::Field(TAG_SEQUENCE))
    );
    assert_eq!(
        List::read(&with(TAG_EXPIRY, vec![1; 9])),
        Err(ListError::Field(TAG_EXPIRY))
    );
    for tag in [TAG_VERSION, TAG_ROOT, TAG_ISSUER, TAG_SEQUENCE, TAG_EXPIRY] {
        assert_eq!(
            List::read(&without(tag)),
            Err(ListError::Field(tag)),
            "{tag}"
        );
    }
    assert_eq!(
        List::read(&without(TAG_OPERATOR)),
        Err(ListError::Operators)
    );
    // A field twice, and a tag past the signature.
    let mut twice = fields(&root);
    twice.insert(4, (TAG_SEQUENCE, 2u64.to_be_bytes().to_vec()));
    assert!(matches!(
        List::read(&root.sign_raw(&twice)),
        Err(ListError::Record(_))
    ));
    let mut past = root.list(1, NOW + DAY, &three());
    records::push(&mut past, 8, &[0]).unwrap();
    assert!(matches!(List::read(&past), Err(ListError::Record(_))));
    // A signature of the wrong length.
    let good = root.list(1, NOW + DAY, &three());
    let mut short_sig = good[..good.len() - 68].to_vec();
    records::push(&mut short_sig, TAG_SIGNATURE, &good[good.len() - 63..]).unwrap();
    assert_eq!(List::read(&short_sig), Err(ListError::Field(TAG_SIGNATURE)));
    assert_eq!(List::read(&[]), Err(ListError::Size));
    assert_eq!(
        List::read(&vec![0; MAX_OPERATOR_LIST + 1]),
        Err(ListError::Size)
    );
}

#[test]
fn operators_are_named_in_order_and_listed_once() {
    let root = Root::new();
    let bad: Vec<Vec<(&str, Hash)>> = vec![
        vec![],
        vec![("bo", BO), ("ana", ANA)],
        vec![("ana", ANA), ("ana", BO)],
        vec![("ana", ANA), ("bo", ANA)],
        vec![("Ana", ANA)],
        vec![("an a", ANA)],
        vec![("", ANA)],
    ];
    for ops in &bad {
        assert_eq!(
            root.sign(&unsigned(1, NOW + DAY, ops)),
            Err(ListError::Operators),
            "{ops:?}"
        );
        // And by hand, past `sign`'s own check.
        let mut recs: Vec<_> = fields(&root)
            .into_iter()
            .filter(|(t, _)| *t != TAG_OPERATOR)
            .collect();
        for (name, key) in ops {
            recs.push((TAG_OPERATOR, [key.as_slice(), name.as_bytes()].concat()));
        }
        assert_eq!(
            List::read(&root.sign_raw(&recs)),
            Err(ListError::Operators),
            "{ops:?}"
        );
    }
    let mut short = fields(&root);
    short[5] = (TAG_OPERATOR, vec![0; 31]);
    assert_eq!(
        List::read(&root.sign_raw(&short)),
        Err(ListError::Operators)
    );

    let names: Vec<String> = (0..=MAX_OPERATORS).map(|i| format!("op{i:03}")).collect();
    let many: Vec<(&str, Hash)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), [i as u8; 32]))
        .collect();
    assert_eq!(
        root.sign(&unsigned(1, NOW + DAY, &many)),
        Err(ListError::Operators)
    );
    let most = root.list(1, NOW + DAY, &many[..MAX_OPERATORS]);
    assert_eq!(
        List::read(&most).unwrap().contents.operators.len(),
        MAX_OPERATORS
    );
}

// What the registry does with lists and removals.

fn state(root: &Root) -> State {
    let mut s = State::default();
    s.apply(&Entry::Start(Box::new(root.start()))).unwrap();
    s
}

fn list_entry(bytes: Vec<u8>, time: u64) -> Entry {
    Entry::Operators {
        change: OperatorChange::List(bytes),
        operator: "ceremony".into(),
        time,
    }
}

fn removal(name: &str, by: &str) -> Entry {
    Entry::Operators {
        change: OperatorChange::Removed(name.into()),
        operator: by.into(),
        time: NOW,
    }
}

#[test]
fn the_registry_keeps_the_newest_list_less_its_removals() {
    let root = Root::new();
    let mut s = state(&root);
    assert!(s.operators().is_none());
    s.apply(&list_entry(root.list(3, NOW + DAY, &three()), NOW))
        .unwrap();
    let ops = s.operators().unwrap();
    assert_eq!(ops.name(&ANA), Some("ana"));
    assert!(!ops.expired(NOW + DAY - 1));
    assert!(ops.expired(NOW + DAY));

    s.apply(&removal("bo", "ana")).unwrap();
    assert_eq!(s.operators().unwrap().name(&BO), None);
    assert_eq!(s.operators().unwrap().name(&CY), Some("cy"));

    // A newer list says otherwise: bo is back.
    s.apply(&list_entry(root.list(4, NOW + DAY, &three()), NOW))
        .unwrap();
    assert_eq!(s.operators().unwrap().name(&BO), Some("bo"));
    assert!(s.operators().unwrap().removed.is_empty());
}

#[test]
fn an_old_list_cannot_bring_back_a_removed_operator() {
    let root = Root::new();
    let mut s = state(&root);
    s.apply(&list_entry(root.list(3, NOW + DAY, &three()), NOW))
        .unwrap();
    s.apply(&removal("bo", "ana")).unwrap();
    for sequence in [3, 2, 0] {
        assert_eq!(
            s.apply(&list_entry(root.list(sequence, NOW + DAY, &three()), NOW)),
            Err(Refusal::OperatorList),
            "{sequence}"
        );
    }
    assert_eq!(s.operators().unwrap().name(&BO), None);
}

#[test]
fn a_list_must_be_this_cluster_s_and_in_date() {
    let root = Root::new();
    let other = Root::new();
    let mut s = state(&root);
    let refused = |s: &mut State, bytes: Vec<u8>, time: u64| {
        assert_eq!(
            s.apply(&list_entry(bytes, time)),
            Err(Refusal::OperatorList)
        );
    };
    refused(&mut s, other.list(1, NOW + DAY, &three()), NOW);
    refused(&mut s, root.list(1, NOW, &three()), NOW);
    refused(&mut s, root.list(1, NOW + MAX_LIFETIME + 1, &three()), NOW);
    let mut damaged = root.list(1, NOW + DAY, &three());
    *damaged.last_mut().unwrap() ^= 1;
    refused(&mut s, damaged, NOW);
    assert!(s.operators().is_none());
    s.apply(&list_entry(root.list(1, NOW + MAX_LIFETIME, &three()), NOW))
        .unwrap();
}

#[test]
fn a_removal_needs_a_listed_name_not_the_sender_s() {
    let root = Root::new();
    let mut s = state(&root);
    assert_eq!(s.apply(&removal("bo", "ana")), Err(Refusal::Operator));
    s.apply(&list_entry(root.list(1, NOW + DAY, &three()), NOW))
        .unwrap();
    assert_eq!(s.apply(&removal("ana", "ana")), Err(Refusal::Operator));
    assert_eq!(s.apply(&removal("dee", "ana")), Err(Refusal::Operator));
    s.apply(&removal("bo", "ana")).unwrap();
    assert_eq!(s.apply(&removal("bo", "cy")), Err(Refusal::Operator));
}
