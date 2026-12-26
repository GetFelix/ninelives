//! Replacing an intermediate (0008's prepare, activate, taint and revoke;
//! issuer.md, "Replacing an intermediate").
//!
//! An intermediate's key is made on the issuer and never leaves it. The
//! Intermediate command's key step makes the CA's next key once and gives
//! its public key to the ceremony; prepare installs the root-signed
//! certificate for it, unused; activate signs every new leaf under it,
//! while leaves under the one it supersedes stay current until they
//! expire; retire, once they all have, deletes the superseded key.
//!
//! [`Rotations`] is what the registry folds from the Intermediate entries
//! and checks their order against. [`Keys`] is where the keys live.
//! [`run`] is the command.

use std::fmt;
use std::io;

use ninelives_join::answer::MAX_LEAF_LIFETIME;
use ninelives_join::der as join_der;
use ninelives_join::keys::SPKI_LEN;
use ninelives_join::pem;
use ninelives_join::state::Data;
use ninelives_join::wire::admin::{Answer, Ca, IntermediateStep, Outcome, Page, Row};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use zeroize::Zeroizing;

use crate::cert::{CaKey, Cas, hex};
use crate::entry::{Entry, Hash, Stage, Start};
use crate::state::key_hash;

/// How long after an activation the superseded intermediate may be
/// retired, in milliseconds: the longest leaf it could have signed just
/// before, so none of its leaves is left (0008's taint step).
pub const TAINT: u64 = MAX_LEAF_LIFETIME * 1000;

/// Which intermediate a slot holds: the one provisioning installed, whose
/// certificate is in `ca.pem`, or one an Intermediate entry names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The provisioned one.
    Provisioned,
    /// One installed by a prepare.
    Installed(Vec<u8>),
}

/// The intermediate an activation superseded, until it is retired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superseded {
    /// Which one.
    pub slot: Slot,
    /// When the activation was written, in milliseconds.
    pub activated: u64,
}

/// One CA's intermediates, as the registry has them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    /// The one that signs.
    pub active: Slot,
    /// One prepared and not yet active.
    pub prepared: Option<Vec<u8>>,
    /// The one the last activation superseded, until it is retired.
    pub superseded: Option<Superseded>,
    /// The key hashes of every certificate ever prepared, so a key whose
    /// certificate was retired is never offered as the next one.
    pub used: Vec<Hash>,
}

impl Default for Rotation {
    fn default() -> Self {
        Self {
            active: Slot::Provisioned,
            prepared: None,
            superseded: None,
            used: Vec::new(),
        }
    }
}

/// Why an Intermediate entry does not follow from the ones before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderError {
    /// A prepare while one is prepared or a superseded one is not retired,
    /// an activate with nothing prepared or another certificate, a retire
    /// with nothing superseded or another certificate, or before the
    /// superseded one's leaves have all expired.
    Order,
    /// A certificate that does not read, or whose key was used before.
    Certificate,
}

/// The five CAs' rotations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rotations([Rotation; 5]);

/// The CA a leaf's [`ninelives_join::answer::Ca`] names.
#[must_use]
pub fn wire_ca(ca: ninelives_join::answer::Ca) -> Ca {
    match ca {
        ninelives_join::answer::Ca::Cluster => Ca::Cluster,
        ninelives_join::answer::Ca::Internal => Ca::Internal,
        ninelives_join::answer::Ca::Raft => Ca::Raft,
        ninelives_join::answer::Ca::Storage => Ca::Storage,
        ninelives_join::answer::Ca::Credentials => Ca::Credentials,
    }
}

/// The SHA-256 of a certificate's public key.
fn cert_key_hash(der: &[u8]) -> Option<Hash> {
    join_der::parse(der).ok().map(|c| key_hash(c.spki))
}

impl Rotations {
    /// One CA's rotation.
    #[must_use]
    pub fn get(&self, ca: Ca) -> &Rotation {
        let [cluster, internal, raft, storage, credentials] = &self.0;
        match ca {
            Ca::Cluster => cluster,
            Ca::Internal => internal,
            Ca::Raft => raft,
            Ca::Storage => storage,
            Ca::Credentials => credentials,
        }
    }

    fn get_mut(&mut self, ca: Ca) -> &mut Rotation {
        let [cluster, internal, raft, storage, credentials] = &mut self.0;
        match ca {
            Ca::Cluster => cluster,
            Ca::Internal => internal,
            Ca::Raft => raft,
            Ca::Storage => storage,
            Ca::Credentials => credentials,
        }
    }

    /// Applies one Intermediate entry, or refuses it and changes nothing.
    ///
    /// # Errors
    ///
    /// [`OrderError`].
    pub fn apply(
        &mut self,
        ca: Ca,
        certificate: &[u8],
        stage: Stage,
        time: u64,
    ) -> Result<(), OrderError> {
        let r = self.get_mut(ca);
        match stage {
            Stage::Prepared => {
                if r.prepared.is_some() || r.superseded.is_some() {
                    return Err(OrderError::Order);
                }
                let hash = cert_key_hash(certificate).ok_or(OrderError::Certificate)?;
                if r.used.contains(&hash) {
                    return Err(OrderError::Certificate);
                }
                r.used.push(hash);
                r.prepared = Some(certificate.to_vec());
            }
            Stage::Active => {
                if r.prepared.as_deref() != Some(certificate) {
                    return Err(OrderError::Order);
                }
                let old = std::mem::replace(&mut r.active, Slot::Installed(certificate.to_vec()));
                r.prepared = None;
                r.superseded = Some(Superseded {
                    slot: old,
                    activated: time,
                });
            }
            Stage::Retired => {
                let s = r.superseded.as_ref().ok_or(OrderError::Order)?;
                let same = match &s.slot {
                    Slot::Provisioned => true,
                    Slot::Installed(der) => der == certificate,
                };
                if !same || time < s.activated.saturating_add(TAINT) {
                    return Err(OrderError::Order);
                }
                r.superseded = None;
            }
        }
        Ok(())
    }
}

/// Where the intermediates' keys live, PKCS#8, by name: `cluster.key`,
/// `internal.key` and `raft.key` for the provisioned ones, and
/// `<ca>-<hash>.key` for every later one, the hash the first 8 bytes of
/// the SHA-256 of its public key in hex.
pub trait Keys: Send + Sync {
    /// The names of the keys there are.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn names(&self) -> io::Result<Vec<String>>;

    /// A key, `None` if there is none of that name.
    ///
    /// # Errors
    ///
    /// The key cannot be read.
    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>>;

    /// Writes a key, synced before it returns.
    ///
    /// # Errors
    ///
    /// The key cannot be written.
    fn write(&self, name: &str, pkcs8: &[u8]) -> io::Result<()>;

    /// Removes a key, synced; none of that name is not an error.
    ///
    /// # Errors
    ///
    /// It cannot be removed.
    fn remove(&self, name: &str) -> io::Result<()>;
}

const CREDENTIALS: &str = crate::install::CREDENTIALS;
const KEY_LABEL: &str = "PRIVATE KEY";
const FILE_MODE: u32 = 0o600;
const MAX_KEY_FILE: usize = 4096;

/// [`Keys`] in `$DATA/issuer/keys`, PEM, mode 0600.
pub struct DataKeys<D>(pub D);

impl<D> fmt::Debug for DataKeys<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataKeys")
    }
}

impl<D: Data + Send + Sync> Keys for DataKeys<D> {
    fn names(&self) -> io::Result<Vec<String>> {
        self.0.list(CREDENTIALS)
    }

    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let path = format!("{CREDENTIALS}/{name}");
        if !self.0.exists(&path)? {
            return Ok(None);
        }
        let text = self.0.read(&path, MAX_KEY_FILE)?;
        pem::decode(KEY_LABEL, &text)
            .map(Some)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a PEM private key"))
    }

    fn write(&self, name: &str, pkcs8: &[u8]) -> io::Result<()> {
        let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(pkcs8.len())));
        pem::push(&mut text, KEY_LABEL, pkcs8);
        self.0
            .write(&format!("{CREDENTIALS}/{name}"), &text, FILE_MODE)?;
        self.0.sync()
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(&format!("{CREDENTIALS}/{name}"))?;
        self.0.sync()
    }
}

/// The CA's name in key file names.
fn ca_name(ca: Ca) -> &'static str {
    match ca {
        Ca::Cluster => "cluster",
        Ca::Internal => "internal",
        Ca::Raft => "raft",
        Ca::Storage => "storage",
        Ca::Credentials => "credentials",
    }
}

/// The provisioned key's name.
#[must_use]
pub fn provisioned_name(ca: Ca) -> String {
    format!("{}.key", ca_name(ca))
}

/// A later key's name, from its key hash.
#[must_use]
pub fn key_name(ca: Ca, hash: &Hash) -> String {
    format!(
        "{}-{}.key",
        ca_name(ca),
        hex(hash.get(..8).unwrap_or_default())
    )
}

fn slot_name(ca: Ca, slot: &Slot) -> Option<String> {
    match slot {
        Slot::Provisioned => Some(provisioned_name(ca)),
        Slot::Installed(der) => cert_key_hash(der).map(|h| key_name(ca, &h)),
    }
}

/// A P-256 key's SubjectPublicKeyInfo.
fn spki_of(pkcs8: &[u8]) -> Option<[u8; SPKI_LEN]> {
    crate::provision::spki(pkcs8, &ECDSA_P256_SHA256_ASN1_SIGNING)
}

/// The CA's next key: a later key whose certificate was never prepared.
/// The key step makes at most one, so there is at most one.
fn next_key(keys: &dyn Keys, ca: Ca, r: &Rotation) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let prefix = format!("{}-", ca_name(ca));
    let mut names: Vec<String> = keys
        .names()?
        .into_iter()
        .filter(|n| n.starts_with(&prefix) && n.ends_with(".key"))
        .collect();
    names.sort();
    for name in names {
        let Some(pkcs8) = keys.read(&name)? else {
            continue;
        };
        let Some(spki) = spki_of(&pkcs8) else {
            continue;
        };
        let hash = key_hash(&spki);
        if key_name(ca, &hash) == name && !r.used.contains(&hash) {
            return Ok(Some(pkcs8));
        }
    }
    Ok(None)
}

/// A CA's intermediate with its key from the store.
fn ca_key(
    keys: &dyn Keys,
    start: &Start,
    ca: Ca,
    root: &[u8],
    certificate: &[u8],
) -> Result<CaKey, LoadError> {
    let hash = cert_key_hash(certificate).ok_or(LoadError::Certificate(ca))?;
    let pkcs8 = keys.read(&key_name(ca, &hash))?.ok_or(LoadError::Key(ca))?;
    CaKey::new(pin(start, ca), root, certificate, &pkcs8).map_err(|_| LoadError::Certificate(ca))
}

/// The root fingerprint Start pins for `ca`.
fn pin(start: &Start, ca: Ca) -> &Hash {
    match ca {
        Ca::Cluster => &start.roots.cluster,
        Ca::Internal => &start.roots.internal,
        Ca::Raft => &start.roots.raft,
        Ca::Storage => &start.roots.storage,
        Ca::Credentials => &start.roots.credentials,
    }
}

/// Why the intermediates the registry names do not load.
#[derive(Debug)]
pub enum LoadError {
    /// A key cannot be read.
    Io(io::Error),
    /// A certificate's key is not in the store.
    Key(Ca),
    /// A certificate does not read, or does not belong with its root and
    /// key.
    Certificate(Ca),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "intermediate key: {e}"),
            Self::Key(ca) => write!(f, "the {} intermediate's key is missing", ca_name(*ca)),
            Self::Certificate(ca) => {
                write!(f, "the {} intermediate does not load", ca_name(*ca))
            }
        }
    }
}

impl std::error::Error for LoadError {}

impl From<io::Error> for LoadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The provisioned intermediate for one CA, its certificate and root as
/// `ca.pem` holds them.
pub struct Provisioned {
    /// The intermediate's DER.
    pub intermediate: Vec<u8>,
    /// The root's DER.
    pub root: Vec<u8>,
}

/// The CAs as the registry's rotations leave them, from the provisioned
/// intermediates (cluster, internal, Raft, storage) and the keys. A provisioned
/// intermediate is loaded only while it is active or superseded, since a
/// retire deleted its key. Keys of retired intermediates that a retire
/// could not delete are deleted here.
///
/// # Errors
///
/// [`LoadError`].
pub fn load(
    keys: &dyn Keys,
    start: &Start,
    rotations: &Rotations,
    provisioned: [Provisioned; 5],
) -> Result<Cas, LoadError> {
    let mut built = Vec::with_capacity(5);
    for (ca, p) in [
        Ca::Cluster,
        Ca::Internal,
        Ca::Raft,
        Ca::Storage,
        Ca::Credentials,
    ]
    .into_iter()
    .zip(provisioned)
    {
        let r = rotations.get(ca);
        let slot = |slot: &Slot| -> Result<CaKey, LoadError> {
            match slot {
                Slot::Provisioned => {
                    let pkcs8 = keys
                        .read(&provisioned_name(ca))?
                        .ok_or(LoadError::Key(ca))?;
                    CaKey::new(pin(start, ca), &p.root, &p.intermediate, &pkcs8)
                        .map_err(|_| LoadError::Certificate(ca))
                }
                Slot::Installed(der) => ca_key(keys, start, ca, &p.root, der),
            }
        };
        let active = slot(&r.active)?;
        let superseded = r.superseded.as_ref().map(|s| slot(&s.slot)).transpose()?;
        let prepared = r
            .prepared
            .as_ref()
            .map(|der| ca_key(keys, start, ca, &p.root, der))
            .transpose()?;
        // The keys of retired intermediates, left by a retire that could
        // not delete them.
        let mut live: Vec<String> = [Some(&r.active), r.superseded.as_ref().map(|s| &s.slot)]
            .into_iter()
            .flatten()
            .filter_map(|s| slot_name(ca, s))
            .collect();
        live.extend(
            r.prepared
                .as_deref()
                .and_then(cert_key_hash)
                .map(|h| key_name(ca, &h)),
        );
        let retired = r
            .used
            .iter()
            .map(|h| key_name(ca, h))
            .chain(std::iter::once(provisioned_name(ca)));
        for name in retired {
            if !live.contains(&name) {
                keys.remove(&name)?;
            }
        }
        built.push(Built {
            ca,
            active,
            superseded,
            prepared,
        });
    }
    let [c, i, r, s, p]: [Built; 5] = built
        .try_into()
        .map_err(|_| LoadError::Certificate(Ca::Cluster))?;
    let mut cas = Cas::new(c.active, i.active, r.active, s.active, p.active);
    for b in [
        (c.ca, c.superseded, c.prepared),
        (i.ca, i.superseded, i.prepared),
        (r.ca, r.superseded, r.prepared),
        (s.ca, s.superseded, s.prepared),
        (p.ca, p.superseded, p.prepared),
    ] {
        cas.restore(b.0, b.1, b.2);
    }
    Ok(cas)
}

struct Built {
    ca: Ca,
    active: CaKey,
    superseded: Option<CaKey>,
    prepared: Option<CaKey>,
}

/// What the Intermediate command runs with.
pub struct Tools<'a> {
    /// The registry's Start.
    pub start: &'a Start,
    /// The rotations, before this step.
    pub rotation: &'a Rotation,
    /// The CAs.
    pub cas: &'a Cas,
    /// The keys.
    pub keys: &'a dyn Keys,
    /// For a new key.
    pub rng: &'a dyn SecureRandom,
    /// Now, in milliseconds.
    pub now: u64,
}

/// What a step decided before anything is written.
pub enum Plan {
    /// Answer at once, writing nothing.
    Answer(Answer),
    /// Write this entry; once it is written, [`finish`] the step.
    Write(Box<Entry>, Pending),
    /// The keys could not be read or written, or the random source failed:
    /// `retry`.
    Retry,
}

/// What [`finish`] does once the entry is written.
pub enum Pending {
    /// Keep the prepared intermediate.
    Prepare(Box<CaKey>),
    /// Swap in the prepared one.
    Activate,
    /// Drop the superseded one and delete its key.
    Retire(Option<String>),
}

/// Plans one step for `operator`.
#[must_use]
pub fn plan(ca: Ca, step: &IntermediateStep, operator: &str, t: &Tools<'_>) -> Plan {
    let refused = Plan::Answer(Answer::bare(Outcome::Refused));
    let entry = |certificate: Vec<u8>, stage| {
        Box::new(Entry::Intermediate {
            ca,
            certificate,
            stage,
            operator: operator.to_owned(),
            time: t.now,
        })
    };
    match step {
        IntermediateStep::Key => {
            let pkcs8 = match next_key(t.keys, ca, t.rotation) {
                Ok(Some(k)) => k,
                Ok(None) => {
                    let Ok(made) =
                        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, t.rng)
                    else {
                        return Plan::Retry;
                    };
                    let pkcs8 = Zeroizing::new(made.as_ref().to_vec());
                    let Some(spki) = spki_of(&pkcs8) else {
                        return Plan::Retry;
                    };
                    if t.keys
                        .write(&key_name(ca, &key_hash(&spki)), &pkcs8)
                        .is_err()
                    {
                        return Plan::Retry;
                    }
                    pkcs8
                }
                Err(_) => return Plan::Retry,
            };
            let Some(spki) = spki_of(&pkcs8) else {
                return Plan::Retry;
            };
            Plan::Answer(Answer {
                outcome: Outcome::Done,
                config: None,
                page: Some(Page {
                    rows: vec![Row::NextKey { ca, spki }],
                    next: None,
                }),
                log: None,
            })
        }
        IntermediateStep::Prepare { certificate } => {
            if t.rotation.prepared.is_some() || t.rotation.superseded.is_some() {
                return refused;
            }
            let pkcs8 = match next_key(t.keys, ca, t.rotation) {
                Ok(Some(k)) => k,
                Ok(None) => return refused,
                Err(_) => return Plan::Retry,
            };
            let root = t.cas.get(ca).root().to_vec();
            let Ok(key) = CaKey::new(pin(t.start, ca), &root, certificate, &pkcs8) else {
                return refused;
            };
            if crate::provision::check_dates(certificate, t.now / 1000, 0).is_err() {
                return refused;
            }
            Plan::Write(
                entry(certificate.clone(), Stage::Prepared),
                Pending::Prepare(Box::new(key)),
            )
        }
        IntermediateStep::Activate => match &t.rotation.prepared {
            Some(der) => Plan::Write(entry(der.clone(), Stage::Active), Pending::Activate),
            None => refused,
        },
        IntermediateStep::Retire => {
            let Some(s) = &t.rotation.superseded else {
                return refused;
            };
            if t.now < s.activated.saturating_add(TAINT) {
                return refused;
            }
            let Some(old) = t.cas.superseded(ca) else {
                return refused;
            };
            Plan::Write(
                entry(old.intermediate().to_vec(), Stage::Retired),
                Pending::Retire(slot_name(ca, &s.slot)),
            )
        }
    }
}

/// Finishes a step whose entry the registry wrote. A key a retire cannot
/// delete now is deleted at the next start.
pub fn finish(ca: Ca, pending: Pending, cas: &mut Cas, keys: &dyn Keys) {
    match pending {
        Pending::Prepare(key) => cas.prepare(ca, *key),
        Pending::Activate => cas.activate(ca),
        Pending::Retire(name) => {
            cas.retire(ca);
            if let Some(name) = name {
                let _ = keys.remove(&name);
            }
        }
    }
}

#[cfg(test)]
mod tests;
