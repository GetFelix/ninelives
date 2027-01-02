//! A machine's trust roots as one signed set, and the checks a new set must
//! pass before it replaces the installed one
//! (docs/components/trust-updater.md, "The signed set" and "Checks before
//! an install").
//!
//! The join writes the issuer's current set, or, where the cluster has none,
//! an unsigned generation 1 from the roots it was given; every later
//! generation is signed by the issuer root the installed set names. `nl-trust` reads a candidate, runs [`check`] against the
//! installed set, and installs only on [`Outcome::Install`].
//!
//! Every byte of a candidate is untrusted until its signature verifies,
//! and the signature is checked before anything else in it is acted on.

use std::fmt;
use std::time::Duration;

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use crate::answer::{p256_point, self_signed_p256_ca, valid_at};
use crate::der;
use crate::keys::SPKI_LEN;
use crate::records::{self, Record};

/// The only version this reads.
pub const VERSION: u8 = 1;
/// The largest set on the wire.
pub const MAX_LEN: usize = 16 * 1024;
/// What the signature covers before the set's bytes, so a signed set never
/// reads as an operator list or a break-glass authorization.
pub const DOMAIN: &[u8] = b"ninelives trust-set v1\0";
/// The most roots one CA may have at once: the old and the new while a
/// rotation overlaps them.
pub const MAX_ROOTS: usize = 2;
/// The longest issuer name, a DNS name.
const MAX_NAME: usize = 253;
/// A P-256 signature as r and s, 32 bytes each.
pub const SIGNATURE_LEN: usize = 64;

const TAG_VERSION: u16 = 1;
const TAG_NAME: u16 = 2;
const TAG_GENERATION: u16 = 3;
const TAG_ISSUER: u16 = 4;
const TAG_CLUSTER: u16 = 5;
const TAG_INTERNAL: u16 = 6;
const TAG_RAFT: u16 = 7;
const TAG_STORAGE: u16 = 8;
const TAG_CREDENTIALS: u16 = 9;
const TAG_NEXT: u16 = 10;
const TAG_SIGNATURE: u16 = 11;
const ROOT_TAGS: [u16; 6] = [
    TAG_ISSUER,
    TAG_CLUSTER,
    TAG_INTERNAL,
    TAG_RAFT,
    TAG_STORAGE,
    TAG_CREDENTIALS,
];

/// The six CAs a machine trusts, in the order of the set's tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ca {
    /// The issuer CA: who may answer a join or a renewal.
    Issuer,
    /// Felix client and broker certificates.
    Cluster,
    /// Broker-to-broker replication.
    Internal,
    /// Control-plane Raft.
    Raft,
    /// The link between a VM disk's two copies (0029).
    Storage,
    /// What core machines state about credentials (0034).
    Credentials,
}

impl Ca {
    /// All six, in tag order.
    pub const ALL: [Ca; 6] = [
        Ca::Issuer,
        Ca::Cluster,
        Ca::Internal,
        Ca::Raft,
        Ca::Storage,
        Ca::Credentials,
    ];

    /// The file the root goes to under a generation's directory.
    #[must_use]
    pub fn file(self) -> &'static str {
        match self {
            Ca::Issuer => "issuer.pem",
            Ca::Cluster => "cluster.pem",
            Ca::Internal => "internal.pem",
            Ca::Raft => "raft.pem",
            Ca::Storage => "storage.pem",
            Ca::Credentials => "credentials.pem",
        }
    }
}

/// One set, parsed. The certificates are DER, as in the set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustSet {
    /// The cluster's issuer name, so one cluster's set is refused by another.
    pub issuer_name: Vec<u8>,
    /// Higher is newer; the join's set is 1.
    pub generation: u64,
    /// One or two roots for each CA, in [`Ca::ALL`]'s order.
    pub roots: [Vec<Vec<u8>>; 6],
    /// The SubjectPublicKeyInfo of the issuer root that must sign the next
    /// generation.
    pub next_signer: Vec<u8>,
    /// How many leading bytes of the set the signature covers.
    signed_len: usize,
    /// The signature, absent only on the join's generation 1.
    signature: Option<[u8; SIGNATURE_LEN]>,
}

impl TrustSet {
    /// The roots of one CA.
    #[must_use]
    pub fn roots(&self, ca: Ca) -> &[Vec<u8>] {
        let i = match ca {
            Ca::Issuer => 0,
            Ca::Cluster => 1,
            Ca::Internal => 2,
            Ca::Raft => 3,
            Ca::Storage => 4,
            Ca::Credentials => 5,
        };
        self.roots.get(i).map_or(&[], Vec::as_slice)
    }

    /// Whether the set carries a signature.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.signature.is_some()
    }

    /// The signature, if the set carries one.
    #[must_use]
    pub fn signature(&self) -> Option<&[u8; SIGNATURE_LEN]> {
        self.signature.as_ref()
    }

    /// The leading bytes of `raw` covered by the signature (or all of `raw`
    /// for an unsigned generation-1 set).
    #[must_use]
    pub fn signed_bytes<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        signed_part(self, raw)
    }
}

/// Why a candidate is refused. The installed set stays current for every
/// one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Empty, or longer than [`MAX_LEN`].
    Size(usize),
    /// Not records in order, or a record of the wrong size or count.
    Shape(&'static str),
    /// Not version 1.
    Version,
    /// Another cluster's set.
    OtherCluster,
    /// No signature, or one that does not verify against the key the
    /// installed set names.
    Signature,
    /// Not the generation right after the installed one, or the same
    /// generation with other signed bytes.
    Generation {
        /// The installed generation.
        installed: u64,
        /// The candidate's.
        candidate: u64,
    },
    /// A root that is not a self-signed P-256 CA certificate, or a root new
    /// to this machine that is not valid now.
    Root(Ca),
    /// A CA whose roots are all new: replacing a root with no overlap would
    /// cut the machine off its peers.
    NoOverlap(Ca),
    /// The next signer is not one of the set's own issuer roots.
    NextSigner,
    /// The installed set does not read: the trust directory is damaged, and
    /// nothing new is accepted until it is repaired by a rejoin.
    Installed,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size(n) => write!(f, "a set of {n} bytes is outside 1 to {MAX_LEN}"),
            Self::Shape(why) => write!(f, "the set is malformed: {why}"),
            Self::Version => f.write_str("the set is not version 1"),
            Self::OtherCluster => f.write_str("the set is for another cluster"),
            Self::Signature => {
                f.write_str("the set is not signed by the issuer root the installed set names")
            }
            Self::Generation {
                installed,
                candidate,
            } => write!(
                f,
                "generation {candidate} does not follow the installed generation {installed}"
            ),
            Self::Root(ca) => write!(f, "a {ca:?} root is not a valid self-signed P-256 CA"),
            Self::NoOverlap(ca) => write!(f, "every {ca:?} root is new; a rotation must overlap"),
            Self::NextSigner => f.write_str("the next signer is not one of the set's issuer roots"),
            Self::Installed => f.write_str("the installed set does not read"),
        }
    }
}

impl std::error::Error for Refused {}

/// What to do with a candidate that passed every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A newer set: install it.
    Install,
    /// The installed set again, byte for byte: nothing to do.
    Same,
}

/// Parses a set. Shape only: nothing in it is trusted until [`check`] has
/// verified its signature.
///
/// # Errors
///
/// [`Refused::Size`], [`Refused::Shape`] or [`Refused::Version`].
pub fn parse(bytes: &[u8]) -> Result<TrustSet, Refused> {
    if bytes.is_empty() || bytes.len() > MAX_LEN {
        return Err(Refused::Size(bytes.len()));
    }
    let list = records::split(bytes, TAG_SIGNATURE, &ROOT_TAGS)
        .map_err(|_| Refused::Shape("not records in order"))?;
    let one = |tag: u16| -> Result<&[u8], Refused> {
        let mut found = list.iter().filter(|r| r.tag == tag);
        match (found.next(), found.next()) {
            (Some(r), None) => Ok(r.content),
            _ => Err(Refused::Shape("a field is missing")),
        }
    };
    if one(TAG_VERSION)? != [VERSION] {
        return Err(Refused::Version);
    }
    let issuer_name = one(TAG_NAME)?;
    if issuer_name.is_empty() || issuer_name.len() > MAX_NAME {
        return Err(Refused::Shape("the issuer name's length"));
    }
    let generation = u64::from_be_bytes(
        one(TAG_GENERATION)?
            .try_into()
            .map_err(|_| Refused::Shape("the generation is not 8 bytes"))?,
    );
    let roots_of = |tag: u16| -> Result<Vec<Vec<u8>>, Refused> {
        // Counted before any is copied: the body may hold thousands.
        let of_tag = || list.iter().filter(|r| r.tag == tag);
        if !(1..=MAX_ROOTS).contains(&of_tag().count()) {
            return Err(Refused::Shape("a CA has no roots or more than two"));
        }
        let roots: Vec<Vec<u8>> = of_tag().map(|r| r.content.to_vec()).collect();
        if roots.len() == MAX_ROOTS && roots.first() == roots.last() {
            return Err(Refused::Shape("a CA lists one root twice"));
        }
        Ok(roots)
    };
    let roots = [
        roots_of(TAG_ISSUER)?,
        roots_of(TAG_CLUSTER)?,
        roots_of(TAG_INTERNAL)?,
        roots_of(TAG_RAFT)?,
        roots_of(TAG_STORAGE)?,
        roots_of(TAG_CREDENTIALS)?,
    ];
    let next_signer = one(TAG_NEXT)?;
    if p256_point(next_signer).is_none() {
        return Err(Refused::Shape("the next signer is not a P-256 key"));
    }
    let (signed_len, signature) = match list.last() {
        Some(Record {
            tag: TAG_SIGNATURE,
            content,
        }) => {
            let sig: [u8; SIGNATURE_LEN] = (*content)
                .try_into()
                .map_err(|_| Refused::Shape("the signature is not 64 bytes"))?;
            // The signature record is last, and its header is 4 bytes.
            let covered = bytes
                .len()
                .checked_sub(SIGNATURE_LEN)
                .and_then(|n| n.checked_sub(4))
                .ok_or(Refused::Shape("the signature record"))?;
            (covered, Some(sig))
        }
        _ => (bytes.len(), None),
    };
    Ok(TrustSet {
        issuer_name: issuer_name.to_vec(),
        generation,
        roots,
        next_signer: next_signer.to_vec(),
        signed_len,
        signature,
    })
}

/// Runs every check on `candidate` against the installed set, in the
/// design's order, and says whether to install it.
///
/// # Errors
///
/// The first check that fails.
pub fn check(
    installed: &[u8],
    candidate: &[u8],
    now: Duration,
) -> Result<(Outcome, TrustSet), Refused> {
    // The installed set was checked when it was installed; if it no longer
    // reads, the directory was damaged, and that is its own answer.
    let current = parse(installed).map_err(|_| Refused::Installed)?;
    // 1. Shape.
    let set = parse(candidate)?;
    // The installed set offered again. The installed bytes are trusted, so
    // equality needs no signature: generation 1 is unsigned, and a set that
    // hands the next signature to a new key is not signed by that key. The
    // signed part is compared, not the whole, since an ECDSA signature has
    // a second valid form, and a copy with it is the same set.
    if signed_part(&set, candidate) == signed_part(&current, installed) {
        return Ok((Outcome::Same, set));
    }
    // 2. This cluster.
    if set.issuer_name != current.issuer_name {
        return Err(Refused::OtherCluster);
    }
    // 3. Signed by the key the installed set names, before anything else
    //    in it is used.
    verify(&set, candidate, &current.next_signer)?;
    // 4. Exactly the next generation. Taking only the next one means every
    //    set a machine installs was signed by the key the set before named,
    //    and one set with a huge number cannot lock out the ones after it.
    if Some(set.generation) != current.generation.checked_add(1) {
        return Err(Refused::Generation {
            installed: current.generation,
            candidate: set.generation,
        });
    }
    // 5. Every root a self-signed P-256 CA; a root new to this machine must
    //    also be valid now. A root it already trusts is kept even if it has
    //    expired, so a late rotation can still overlap it.
    for ca in Ca::ALL {
        for root in set.roots(ca) {
            let known = current.roots(ca).contains(root);
            let ok = der::parse(root)
                .is_ok_and(|c| self_signed_p256_ca(&c) && (known || valid_at(&c, now)));
            if !ok {
                return Err(Refused::Root(ca));
            }
        }
    }
    // 6. Every CA keeps at least one installed root, so a step never cuts
    //    the machine off its peers; and the next signer is one of the set's
    //    own issuer roots.
    for ca in Ca::ALL {
        let kept = set.roots(ca).iter().any(|r| current.roots(ca).contains(r));
        if !kept {
            return Err(Refused::NoOverlap(ca));
        }
    }
    let names_own_root = set
        .roots(Ca::Issuer)
        .iter()
        .any(|r| der::parse(r).is_ok_and(|c| c.spki == set.next_signer.as_slice()));
    if !names_own_root {
        return Err(Refused::NextSigner);
    }
    Ok((Outcome::Install, set))
}

/// The bytes a set's signature covers: all of it, for an unsigned set.
fn signed_part<'a>(set: &TrustSet, bytes: &'a [u8]) -> &'a [u8] {
    bytes.get(..set.signed_len).unwrap_or(bytes)
}

fn verify(set: &TrustSet, bytes: &[u8], signer: &[u8]) -> Result<(), Refused> {
    let signature = set.signature.ok_or(Refused::Signature)?;
    let point = p256_point(signer).ok_or(Refused::Signature)?;
    let covered = bytes.get(..set.signed_len).ok_or(Refused::Signature)?;
    let mut message = Vec::with_capacity(DOMAIN.len().saturating_add(covered.len()));
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(covered);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&message, &signature)
        .map_err(|_| Refused::Signature)
}

/// The fields of a set, before it is signed.
#[derive(Clone, Debug)]
pub struct Unsigned<'a> {
    /// The cluster's issuer name.
    pub issuer_name: &'a [u8],
    /// The generation.
    pub generation: u64,
    /// One or two roots per CA, in [`Ca::ALL`]'s order.
    pub roots: [&'a [Vec<u8>]; 6],
    /// The issuer root that signs the next generation.
    pub next_signer: &'a [u8; SPKI_LEN],
}

/// Encodes a set without its signature: the join's generation 1 as it is,
/// or the bytes a ceremony signs (after [`DOMAIN`]) and then passes to
/// [`with_signature`].
///
/// # Errors
///
/// A field too long for a record.
pub fn encode(set: &Unsigned<'_>) -> Result<Vec<u8>, records::RecordError> {
    let mut out = Vec::new();
    records::push(&mut out, TAG_VERSION, &[VERSION])?;
    records::push(&mut out, TAG_NAME, set.issuer_name)?;
    records::push(&mut out, TAG_GENERATION, &set.generation.to_be_bytes())?;
    for (tag, roots) in ROOT_TAGS.iter().zip(set.roots.iter()) {
        for root in roots.iter() {
            records::push(&mut out, *tag, root)?;
        }
    }
    records::push(&mut out, TAG_NEXT, set.next_signer)?;
    Ok(out)
}

/// Appends a signature to bytes from [`encode`].
///
/// # Errors
///
/// Never in practice: the signature is 64 bytes.
pub fn with_signature(
    mut unsigned: Vec<u8>,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<Vec<u8>, records::RecordError> {
    records::push(&mut unsigned, TAG_SIGNATURE, signature)?;
    Ok(unsigned)
}

/// SHA-256 fingerprint of a trust set's encoded bytes (or signed prefix).
#[must_use]
pub fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Builds the join's unsigned generation-1 set from the pinned `issuer_root`
/// and the other five roots carried in the issuer's [`Issued`] answer
/// (trust-updater.md, "The signed set"). The pinned issuer root's public key
/// is named as the signer of generation 2.
///
/// # Errors
///
/// [`Refused::Root`] if `issuer_root` does not parse as a self-signed P-256 CA
/// with a valid SPKI, or [`Refused::Shape`] / [`Refused::Size`] if the
/// resulting set does not satisfy [`parse`].
pub fn from_issued(
    issuer_name: &[u8],
    issuer_root: &[u8],
    issued: &crate::wire::Issued,
) -> Result<Vec<u8>, Refused> {
    let cert = der::parse(issuer_root).map_err(|_| Refused::Root(Ca::Issuer))?;
    if !self_signed_p256_ca(&cert) {
        return Err(Refused::Root(Ca::Issuer));
    }
    let next_signer: [u8; SPKI_LEN] = cert
        .spki
        .try_into()
        .map_err(|_| Refused::Root(Ca::Issuer))?;
    let issuer_roots = [issuer_root.to_vec()];
    let cluster_roots = [issued.cluster_root.clone()];
    let internal_roots = [issued.internal_root.clone()];
    let raft_roots = [issued.raft_root.clone()];
    let storage_roots = [issued.storage_root.clone()];
    let credentials_roots = [issued.credentials_root.clone()];
    let bytes = encode(&Unsigned {
        issuer_name,
        generation: 1,
        roots: [
            &issuer_roots,
            &cluster_roots,
            &internal_roots,
            &raft_roots,
            &storage_roots,
            &credentials_roots,
        ],
        next_signer: &next_signer,
    })
    .map_err(|_| Refused::Shape("a field is too long"))?;
    let _ = parse(&bytes)?;
    Ok(bytes)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testcert::{self, NOW, Signer, Spec};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    /// An offline issuer root: its certificate and a key that signs sets.
    pub(crate) struct Root {
        pub(crate) cert: Vec<u8>,
        pub(crate) spki: [u8; SPKI_LEN],
        pair: EcdsaKeyPair,
    }

    impl Root {
        pub(crate) fn new(name: &str) -> Self {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng)
                    .unwrap();
            let mut spki = crate::keys::SPKI_PREFIX.to_vec();
            spki.extend_from_slice(pair.public_key().as_ref());
            // The certificate is signed with an ASN.1-signature key over the
            // same private key, which testcert's Signer wraps.
            let signer = Signer::from_pkcs8(name, doc.as_ref());
            let cert = testcert::sign(&Spec::ca(name, spki.clone()), &signer);
            Self {
                cert,
                spki: spki.try_into().unwrap(),
                pair,
            }
        }

        pub(crate) fn sign(&self, unsigned: Vec<u8>) -> Vec<u8> {
            let mut message = DOMAIN.to_vec();
            message.extend_from_slice(&unsigned);
            let sig = self.pair.sign(&SystemRandom::new(), &message).unwrap();
            with_signature(unsigned, sig.as_ref().try_into().unwrap()).unwrap()
        }
    }

    pub(crate) fn ca(name: &str) -> Vec<u8> {
        let s = Signer::new(name);
        testcert::sign(&Spec::ca(name, s.spki()), &s)
    }

    pub(crate) struct Cluster {
        pub(crate) issuer: Root,
        pub(crate) cluster: Vec<u8>,
        pub(crate) internal: Vec<u8>,
        pub(crate) raft: Vec<u8>,
        pub(crate) storage: Vec<u8>,
        pub(crate) credentials: Vec<u8>,
        pub(crate) first: Vec<u8>,
    }

    pub(crate) fn cluster() -> Cluster {
        let issuer = Root::new("issuer-root");
        let (cluster, internal, raft) = (ca("cluster"), ca("internal"), ca("raft"));
        let storage = ca("storage");
        let credentials = ca("credentials");
        let first = encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 1,
            roots: [
                std::slice::from_ref(&issuer.cert),
                std::slice::from_ref(&cluster),
                std::slice::from_ref(&internal),
                std::slice::from_ref(&raft),
                std::slice::from_ref(&storage),
                std::slice::from_ref(&credentials),
            ],
            next_signer: &issuer.spki,
        })
        .unwrap();
        Cluster {
            issuer,
            cluster,
            internal,
            raft,
            storage,
            credentials,
            first,
        }
    }

    pub(crate) fn now() -> Duration {
        Duration::from_secs(NOW)
    }

    #[test]
    fn the_joins_set_parses_unsigned() {
        let c = cluster();
        let set = parse(&c.first).unwrap();
        assert_eq!(set.generation, 1);
        assert!(!set.is_signed());
        assert_eq!(set.roots(Ca::Raft), std::slice::from_ref(&c.raft));
    }

    #[test]
    fn a_rotation_adds_then_removes_a_root() {
        let c = cluster();
        let new_cluster = ca("cluster-2");
        let step1 = c.issuer.sign(
            encode(&Unsigned {
                issuer_name: b"issuer.lab",
                generation: 2,
                roots: [
                    std::slice::from_ref(&c.issuer.cert),
                    &[c.cluster.clone(), new_cluster.clone()],
                    std::slice::from_ref(&c.internal),
                    std::slice::from_ref(&c.raft),
                    std::slice::from_ref(&c.storage),
                    std::slice::from_ref(&c.credentials),
                ],
                next_signer: &c.issuer.spki,
            })
            .unwrap(),
        );
        let (outcome, set) = check(&c.first, &step1, now()).unwrap();
        assert_eq!(outcome, Outcome::Install);
        assert_eq!(set.roots(Ca::Cluster).len(), 2);

        let step3 = c.issuer.sign(
            encode(&Unsigned {
                issuer_name: b"issuer.lab",
                generation: 3,
                roots: [
                    std::slice::from_ref(&c.issuer.cert),
                    std::slice::from_ref(&new_cluster),
                    std::slice::from_ref(&c.internal),
                    std::slice::from_ref(&c.raft),
                    std::slice::from_ref(&c.storage),
                    std::slice::from_ref(&c.credentials),
                ],
                next_signer: &c.issuer.spki,
            })
            .unwrap(),
        );
        assert_eq!(check(&step1, &step3, now()).unwrap().0, Outcome::Install);
        // A machine at 1 cannot skip to 3: it takes 2 first.
        assert!(matches!(
            check(&c.first, &step3, now()).unwrap_err(),
            Refused::Generation {
                installed: 1,
                candidate: 3
            }
        ));
        // A next set that replaces the cluster root with no overlap.
        let replace = c.issuer.sign(
            encode(&Unsigned {
                issuer_name: b"issuer.lab",
                generation: 2,
                roots: [
                    std::slice::from_ref(&c.issuer.cert),
                    std::slice::from_ref(&new_cluster),
                    std::slice::from_ref(&c.internal),
                    std::slice::from_ref(&c.raft),
                    std::slice::from_ref(&c.storage),
                    std::slice::from_ref(&c.credentials),
                ],
                next_signer: &c.issuer.spki,
            })
            .unwrap(),
        );
        assert_eq!(
            check(&c.first, &replace, now()).unwrap_err(),
            Refused::NoOverlap(Ca::Cluster)
        );
        // The same set again is a no-op; an older one is refused.
        assert_eq!(check(&step3, &step3, now()).unwrap().0, Outcome::Same);
        assert!(matches!(
            check(&step3, &step1, now()).unwrap_err(),
            Refused::Generation {
                installed: 3,
                candidate: 2
            }
        ));
    }

    #[test]
    fn the_issuer_root_rotates_by_naming_the_next_signer() {
        let c = cluster();
        let next = Root::new("issuer-root-2");
        let add = c.issuer.sign(
            encode(&Unsigned {
                issuer_name: b"issuer.lab",
                generation: 2,
                roots: [
                    &[c.issuer.cert.clone(), next.cert.clone()],
                    std::slice::from_ref(&c.cluster),
                    std::slice::from_ref(&c.internal),
                    std::slice::from_ref(&c.raft),
                    std::slice::from_ref(&c.storage),
                    std::slice::from_ref(&c.credentials),
                ],
                next_signer: &next.spki,
            })
            .unwrap(),
        );
        check(&c.first, &add, now()).unwrap();
        // Generation 2 offered again once installed is the same set, though
        // the key it names did not sign it.
        assert_eq!(check(&add, &add, now()).unwrap().0, Outcome::Same);
        // And the join's unsigned set offered again is the same set too.
        assert_eq!(check(&c.first, &c.first, now()).unwrap().0, Outcome::Same);
        let drop_old = |by: &Root| {
            by.sign(
                encode(&Unsigned {
                    issuer_name: b"issuer.lab",
                    generation: 3,
                    roots: [
                        std::slice::from_ref(&next.cert),
                        std::slice::from_ref(&c.cluster),
                        std::slice::from_ref(&c.internal),
                        std::slice::from_ref(&c.raft),
                        std::slice::from_ref(&c.storage),
                        std::slice::from_ref(&c.credentials),
                    ],
                    next_signer: &next.spki,
                })
                .unwrap(),
            )
        };
        // Generation 3 must be signed by the new root, not the old.
        assert_eq!(
            check(&add, &drop_old(&next), now()).unwrap().0,
            Outcome::Install
        );
        assert_eq!(
            check(&add, &drop_old(&c.issuer), now()).unwrap_err(),
            Refused::Signature
        );
    }

    #[test]
    fn each_check_refuses_its_case() {
        let c = cluster();
        let stranger = Root::new("someone-else");
        let base = |name: &'static [u8], generation, raft: &[Vec<u8>], next: &[u8; SPKI_LEN]| {
            encode(&Unsigned {
                issuer_name: name,
                generation,
                roots: [
                    std::slice::from_ref(&c.issuer.cert),
                    std::slice::from_ref(&c.cluster),
                    std::slice::from_ref(&c.internal),
                    raft,
                    std::slice::from_ref(&c.storage),
                    std::slice::from_ref(&c.credentials),
                ],
                next_signer: next,
            })
            .unwrap()
        };
        let raft = [c.raft.clone()];
        // Unsigned.
        assert_eq!(
            check(
                &c.first,
                &base(b"issuer.lab", 2, &raft, &c.issuer.spki),
                now()
            )
            .unwrap_err(),
            Refused::Signature
        );
        // Signed by a key the installed set does not name.
        let forged = stranger.sign(base(b"issuer.lab", 2, &raft, &c.issuer.spki));
        assert_eq!(
            check(&c.first, &forged, now()).unwrap_err(),
            Refused::Signature
        );
        // Another cluster.
        let other = c
            .issuer
            .sign(base(b"issuer.other", 2, &raft, &c.issuer.spki));
        assert_eq!(
            check(&c.first, &other, now()).unwrap_err(),
            Refused::OtherCluster
        );
        // A changed byte after signing.
        let mut tampered = c.issuer.sign(base(b"issuer.lab", 2, &raft, &c.issuer.spki));
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        assert!(check(&c.first, &tampered, now()).is_err());
        // A root that is not a CA certificate.
        let junk = [c.raft.clone(), b"not a certificate".to_vec()];
        let bad_root = c.issuer.sign(base(b"issuer.lab", 2, &junk, &c.issuer.spki));
        assert_eq!(
            check(&c.first, &bad_root, now()).unwrap_err(),
            Refused::Root(Ca::Raft)
        );
        // A root the machine already trusts is kept after it expires, so a
        // late rotation can still overlap it; a new root must be valid now.
        let later = Duration::from_secs(NOW + 400 * 24 * 3600);
        let fine = c.issuer.sign(base(b"issuer.lab", 2, &raft, &c.issuer.spki));
        assert_eq!(check(&c.first, &fine, later).unwrap().0, Outcome::Install);
        let old = {
            let s = Signer::new("raft-old");
            let mut spec = Spec::ca("raft-old", s.spki());
            spec.not_before = NOW - 400 * 24 * 3600;
            spec.not_after = NOW - 24 * 3600;
            testcert::sign(&spec, &s)
        };
        let with_expired = [c.raft.clone(), old];
        let expired_new = c
            .issuer
            .sign(base(b"issuer.lab", 2, &with_expired, &c.issuer.spki));
        assert_eq!(
            check(&c.first, &expired_new, now()).unwrap_err(),
            Refused::Root(Ca::Raft)
        );
        // A generation that skips ahead.
        let skip = c
            .issuer
            .sign(base(b"issuer.lab", u64::MAX, &raft, &c.issuer.spki));
        assert!(matches!(
            check(&c.first, &skip, now()).unwrap_err(),
            Refused::Generation {
                installed: 1,
                candidate: u64::MAX
            }
        ));
        // A damaged installed set is its own answer.
        assert_eq!(
            check(b"damaged", &fine, now()).unwrap_err(),
            Refused::Installed
        );
        // A next signer that is not one of the set's issuer roots.
        let elsewhere = c.issuer.sign(base(b"issuer.lab", 2, &raft, &stranger.spki));
        assert_eq!(
            check(&c.first, &elsewhere, now()).unwrap_err(),
            Refused::NextSigner
        );
        // The installed set's own fields, now signed, are the same set; a
        // same-generation set with other fields is refused.
        let signed_first = c.issuer.sign(base(b"issuer.lab", 1, &raft, &c.issuer.spki));
        assert_eq!(
            check(&c.first, &signed_first, now()).unwrap().0,
            Outcome::Same
        );
        let two_raft = [c.raft.clone(), ca("raft-2")];
        let same_gen = c
            .issuer
            .sign(base(b"issuer.lab", 1, &two_raft, &c.issuer.spki));
        assert!(matches!(
            check(&c.first, &same_gen, now()).unwrap_err(),
            Refused::Generation {
                installed: 1,
                candidate: 1
            }
        ));
        // And the honest one passes.
        assert_eq!(check(&c.first, &fine, now()).unwrap().0, Outcome::Install);
    }

    #[test]
    fn shape_is_bounded() {
        let c = cluster();
        assert_eq!(parse(&[]).unwrap_err(), Refused::Size(0));
        assert_eq!(
            parse(&vec![0; MAX_LEN + 1]).unwrap_err(),
            Refused::Size(MAX_LEN + 1)
        );
        let three = [c.raft.clone(), ca("b"), ca("c")];
        let set = encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 2,
            roots: [
                std::slice::from_ref(&c.issuer.cert),
                std::slice::from_ref(&c.cluster),
                std::slice::from_ref(&c.internal),
                &three,
                std::slice::from_ref(&c.storage),
                std::slice::from_ref(&c.credentials),
            ],
            next_signer: &c.issuer.spki,
        })
        .unwrap();
        assert!(matches!(parse(&set).unwrap_err(), Refused::Shape(_)));
        let twice = [c.raft.clone(), c.raft.clone()];
        let set = encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 2,
            roots: [
                std::slice::from_ref(&c.issuer.cert),
                std::slice::from_ref(&c.cluster),
                std::slice::from_ref(&c.internal),
                &twice,
                std::slice::from_ref(&c.storage),
                std::slice::from_ref(&c.credentials),
            ],
            next_signer: &c.issuer.spki,
        })
        .unwrap();
        assert!(matches!(parse(&set).unwrap_err(), Refused::Shape(_)));
    }

    /// P-256's group order, big-endian.
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    #[test]
    fn a_set_whose_signature_is_in_its_other_form_is_the_same_set() {
        let c = cluster();
        let two = c.issuer.sign(
            encode(&Unsigned {
                issuer_name: b"issuer.lab",
                generation: 2,
                roots: [
                    std::slice::from_ref(&c.issuer.cert),
                    std::slice::from_ref(&c.cluster),
                    std::slice::from_ref(&c.internal),
                    std::slice::from_ref(&c.raft),
                    std::slice::from_ref(&c.storage),
                    std::slice::from_ref(&c.credentials),
                ],
                next_signer: &c.issuer.spki,
            })
            .unwrap(),
        );
        // (r, s) becomes (r, n - s), which verifies too.
        let mut other = two.clone();
        let at = other.len() - 32;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(ORDER[i]) - i16::from(two[at + i]) - borrow;
            borrow = i16::from(d < 0);
            other[at + i] = d.rem_euclid(256) as u8;
        }
        assert_ne!(other, two);
        assert_eq!(check(&c.first, &other, now()).unwrap().0, Outcome::Install);
        // Installed in either form, the other form is the same set.
        assert_eq!(check(&other, &two, now()).unwrap().0, Outcome::Same);
        assert_eq!(check(&two, &other, now()).unwrap().0, Outcome::Same);
    }

    #[test]
    fn from_issued_builds_generation_1_ready_for_rotation() {
        let c = cluster();
        let issued = crate::wire::Issued {
            node_id: "node-1".to_owned(),
            role: crate::state::Role::Worker,
            incarnation: [7; 16],
            time: now(),
            cluster_root: c.cluster.clone(),
            internal_root: c.internal.clone(),
            raft_root: c.raft.clone(),
            storage_root: c.storage.clone(),
            credentials_root: c.credentials.clone(),
            certs: Vec::new(),
            env: Vec::new(),
            seed: None,
            people_root: None,
            lease_keys: None,
        };
        let gen1 = from_issued(b"issuer.lab", &c.issuer.cert, &issued).unwrap();
        assert_eq!(gen1, c.first);
        let parsed = parse(&gen1).unwrap();
        assert_eq!(
            fingerprint(parsed.signed_bytes(&gen1)),
            fingerprint(&c.first)
        );
        // Invalid issuer root is refused.
        assert_eq!(
            from_issued(b"issuer.lab", b"not-a-cert", &issued).unwrap_err(),
            Refused::Root(Ca::Issuer)
        );
    }
}
