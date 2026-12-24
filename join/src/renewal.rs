//! `nl-renew`'s side of renewal (renew.md; the issuer's side is issuer.md,
//! "Renewal"): which kinds a service renews, reading what is installed,
//! when the next renewal is due, the pending keys, building Renew, checking
//! Renewed and installing it. The connection itself is the binary's.
//!
//! Everything here goes through [`Data`], beneath `$DATA`, so it runs
//! against a fake disk in the tests as it does against the real one.

use std::fmt;
use std::time::Duration;

use rustls_pki_types::UnixTime;
use zeroize::Zeroizing;

use crate::answer::{self, Ca};
use crate::der;
use crate::install::path;
use crate::keys::{Key, KeySet, SPKI_LEN};
use crate::pem;
use crate::state::{CREDENTIALS, Data, MODE_CREDENTIAL, TRUST};
use crate::wire::{self, IssuedCert, Kind, Message, RenewEntry};

/// The most a certificate chain or key file may be.
const FILE_MAX: usize = 16 * 1024;
/// The most a saved Renewed may be.
const FRAME_MAX: usize = 64 * 1024;

/// The pending keys' directory's mode: the helper's alone.
pub const MODE_RENEW_DIR: u32 = 0o700;
/// The pending keys' mode.
pub const MODE_PENDING_KEYS: u32 = 0o600;

/// A service whose certificates a helper renews.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// felixd.
    Felixd,
    /// The broker.
    Broker,
    /// The control plane.
    ControlPlane,
}

impl Service {
    /// The service named on the command line: its credential directory's
    /// name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "felixd" => Some(Self::Felixd),
            "broker" => Some(Self::Broker),
            "control-plane" => Some(Self::ControlPlane),
            _ => None,
        }
    }

    /// Its credential directory's name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Felixd => "felixd",
            Self::Broker => "broker",
            Self::ControlPlane => "control-plane",
        }
    }

    /// The kinds it holds, in kind order: every one renews at once.
    #[must_use]
    pub fn kinds(self) -> &'static [Kind] {
        match self {
            Self::Felixd => &[Kind::FelixdClient],
            Self::Broker => &[
                Kind::BrokerTls,
                Kind::BrokerInternal,
                Kind::BrokerControlPlaneClient,
            ],
            Self::ControlPlane => &[Kind::ControlPlaneApi, Kind::ControlPlaneRaft],
        }
    }

    /// The certificate it connects to the issuer with, which has the client
    /// EKU (issuer.md, "Renewal").
    #[must_use]
    pub fn connects_with(self) -> Kind {
        match self {
            Self::Felixd => Kind::FelixdClient,
            Self::Broker => Kind::BrokerInternal,
            Self::ControlPlane => Kind::ControlPlaneRaft,
        }
    }

    /// `credentials/<service>/renew`.
    #[must_use]
    pub fn renew_dir(self) -> String {
        format!("{CREDENTIALS}/{}/renew", self.name())
    }

    /// `credentials/<service>/renew/renewed`: Renewed, saved once checked
    /// and before anything is installed, so a stop in the install is
    /// finished from it without the issuer.
    #[must_use]
    pub fn renewed_path(self) -> String {
        format!("{}/renewed", self.renew_dir())
    }

    /// `credentials/<service>/renew/pending.key`.
    #[must_use]
    pub fn pending_path(self) -> String {
        format!("{}/pending.key", self.renew_dir())
    }
}

/// Why a step of a renewal could not go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A file could not be read or written.
    Io(std::io::ErrorKind),
    /// An installed certificate or key does not read, or no key on disk is
    /// the certificate's.
    Installed(Kind),
    /// The pending keys do not read, or are not the service's kinds.
    Pending,
    /// The installed root for a kind's CA does not read.
    Root(Kind),
    /// Renewed is not what was asked for (renew.md, "One renewal", step 6).
    Renewed(Kind),
    /// Renewed has other kinds than the service's.
    RenewedKinds,
    /// Signing failed.
    Sign,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "file: {kind}"),
            Self::Installed(k) => write!(f, "installed {:?} does not read or match", k),
            Self::Pending => f.write_str("pending keys do not read"),
            Self::Root(k) => write!(f, "the root for {:?} does not read", k),
            Self::Renewed(k) => write!(f, "renewed {:?} is not what was asked", k),
            Self::RenewedKinds => f.write_str("renewed kinds are not the service's"),
            Self::Sign => f.write_str("signing failed"),
        }
    }
}

fn io(e: &std::io::Error) -> Error {
    Error::Io(e.kind())
}

/// One installed kind.
#[derive(Debug)]
pub struct Current {
    /// Its kind.
    pub kind: Kind,
    /// The leaf's serial, as the wire carries it: 16 bytes.
    pub serial: [u8; 16],
    /// The leaf's public key.
    pub spki: [u8; SPKI_LEN],
    /// The leaf's subject Name, whole.
    pub subject: Vec<u8>,
    /// Validity, in seconds since the epoch.
    pub not_before: u64,
    /// See `not_before`.
    pub not_after: u64,
    /// The leaf, DER.
    pub leaf: Vec<u8>,
    /// The intermediate, DER.
    pub intermediate: Vec<u8>,
}

/// A 16-byte serial from an INTEGER's content: 16 bytes, or 17 with a
/// leading zero.
fn serial16(content: &[u8]) -> Option<[u8; 16]> {
    let bytes = match content {
        [0, rest @ ..] if rest.len() == 16 => rest,
        _ => content,
    };
    bytes.try_into().ok()
}

fn read_pem(data: &impl Data, file: &str, label: &str) -> Result<Vec<Vec<u8>>, Error> {
    let text = data.read(file, FILE_MAX).map_err(|e| io(&e))?;
    pem::decode_all(label, &text).ok_or(Error::Io(std::io::ErrorKind::InvalidData))
}

/// Reads every kind the service holds, its chain and its installed key,
/// which must be the leaf's. Answers the kinds in kind order, and the
/// current keys to sign with.
///
/// # Errors
///
/// [`Error::Installed`] for a kind whose files do not read or whose key is
/// not its leaf's.
pub fn read_current(data: &impl Data, service: Service) -> Result<(Vec<Current>, KeySet), Error> {
    let mut out = Vec::new();
    let mut keys = Vec::new();
    for &kind in service.kinds() {
        let bad = Error::Installed(kind);
        let chain = read_pem(data, &path(kind, "pem"), pem::CERTIFICATE).map_err(|_| bad)?;
        let [leaf, intermediate] = <[Vec<u8>; 2]>::try_from(chain).map_err(|_| bad)?;
        let cert = der::parse(&leaf).map_err(|_| bad)?;
        let spki: [u8; SPKI_LEN] = cert.spki.try_into().map_err(|_| bad)?;
        let mut key = read_pem(data, &path(kind, "key"), pem::PRIVATE_KEY).map_err(|_| bad)?;
        if key.len() != 1 {
            return Err(bad);
        }
        let pkcs8 = Zeroizing::new(key.remove(0));
        if crate::keys::spki_of_pkcs8(&pkcs8).ok() != Some(spki) {
            return Err(bad);
        }
        keys.push((kind, pkcs8));
        out.push(Current {
            kind,
            serial: serial16(cert.serial).ok_or(bad)?,
            spki,
            subject: cert.subject.to_vec(),
            not_before: cert.not_before,
            not_after: cert.not_after,
            leaf: leaf.clone(),
            intermediate,
        });
    }
    let keys = KeySet::from_pkcs8(keys).map_err(|_| Error::Installed(service.connects_with()))?;
    Ok((out, keys))
}

/// When the next renewal is due, in seconds since the epoch: half the
/// lifetime of the kind that reaches it first, plus `jitter` (0008: 12
/// hours plus up to an hour on a 24-hour certificate).
#[must_use]
pub fn due(current: &[Current], jitter: Duration) -> u64 {
    current
        .iter()
        .map(|c| {
            let half = c.not_after.saturating_sub(c.not_before) / 2;
            c.not_before.saturating_add(half)
        })
        .min()
        .unwrap_or(0)
        .saturating_add(jitter.as_secs())
}

/// Whether the certificate it connects with has run out at `now`: then no
/// renewal can succeed (0008: no grace), and the helper stops trying.
#[must_use]
pub fn expired(current: &[Current], service: Service, now: u64) -> bool {
    current
        .iter()
        .find(|c| c.kind == service.connects_with())
        .is_none_or(|c| now > c.not_after)
}

/// The pending keys: the saved ones if they are the service's kinds, else
/// new ones, saved and synced before they are used.
///
/// # Errors
///
/// [`Error::Pending`] for a saved file that does not read as the service's
/// keys; [`Error::Io`] for a write that failed.
pub fn pending(data: &impl Data, service: Service) -> Result<KeySet, Error> {
    let file = service.pending_path();
    if data.exists(&file).map_err(|e| io(&e))? {
        let bytes = data.read(&file, FILE_MAX).map_err(|e| io(&e))?;
        let set = KeySet::decode(&bytes).map_err(|_| Error::Pending)?;
        if set.kinds() != service.kinds() {
            return Err(Error::Pending);
        }
        return Ok(set);
    }
    let set = KeySet::generate(service.kinds()).map_err(|_| Error::Sign)?;
    data.make_dir(&service.renew_dir(), MODE_RENEW_DIR)
        .map_err(|e| io(&e))?;
    let bytes = set.encode().map_err(|_| Error::Pending)?;
    data.write(&file, &bytes, MODE_PENDING_KEYS)
        .map_err(|e| io(&e))?;
    data.sync().map_err(|e| io(&e))?;
    Ok(set)
}

/// One entry per kind, in kind order, each signed by the new key and the
/// current one over the same bytes (issuer.md, "Renewal").
///
/// # Errors
///
/// [`Error::Pending`] if the sets are not the same kinds; [`Error::Sign`].
pub fn entries(
    current: &[Current],
    current_keys: &KeySet,
    pending: &KeySet,
    exporter: &[u8; 32],
) -> Result<Vec<RenewEntry>, Error> {
    let kinds: Vec<Kind> = current.iter().map(|c| c.kind).collect();
    if current_keys.kinds() != kinds || pending.kinds() != kinds {
        return Err(Error::Pending);
    }
    let mut out = Vec::with_capacity(current.len());
    for ((c, old), new) in current.iter().zip(current_keys.keys()).zip(pending.keys()) {
        let spki = new.spki();
        let sign = |set: &KeySet, key: &Key| {
            set.sign_renew(key, exporter, &c.serial, &spki)
                .map_err(|_| Error::Sign)
        };
        out.push(RenewEntry {
            kind: c.kind,
            serial: c.serial,
            current_spki: c.spki,
            spki,
            new_signature: sign(pending, new)?,
            current_signature: sign(current_keys, old)?,
        });
    }
    Ok(out)
}

/// The file name of a kind's CA root under `trust/`.
fn root_file(kind: Kind) -> String {
    let name = match answer::ca_for(kind) {
        Ca::Cluster => "cluster",
        Ca::Internal => "internal",
        Ca::Raft => "raft",
    };
    format!("{TRUST}/{name}.pem")
}

/// Checks Renewed before anything is written (renew.md, "One renewal",
/// step 6): the service's kinds in order; each leaf holds that kind's
/// pending key and the current leaf's subject, has the kind's usages and
/// chains through its intermediate to the root installed for its CA; and
/// its validity has started by the issuer's time.
///
/// # Errors
///
/// [`Error::RenewedKinds`], [`Error::Renewed`], [`Error::Root`], or
/// [`Error::Io`] reading a root.
pub fn check_renewed(
    data: &impl Data,
    certs: &[IssuedCert],
    time: Duration,
    current: &[Current],
    pending: &KeySet,
) -> Result<(), Error> {
    let kinds: Vec<Kind> = certs.iter().map(|c| c.kind).collect();
    let want: Vec<Kind> = current.iter().map(|c| c.kind).collect();
    if kinds != want || pending.kinds() != want {
        return Err(Error::RenewedKinds);
    }
    let now = UnixTime::since_unix_epoch(time);
    for ((cert, c), key) in certs.iter().zip(current).zip(pending.keys()) {
        let bad = Error::Renewed(cert.kind);
        let leaf = der::parse(&cert.leaf).map_err(|_| bad)?;
        if leaf.subject != c.subject.as_slice() || leaf.not_before > time.as_secs() {
            return Err(bad);
        }
        let mut roots = read_pem(data, &root_file(cert.kind), pem::CERTIFICATE)
            .map_err(|_| Error::Root(cert.kind))?;
        if roots.len() != 1 {
            return Err(Error::Root(cert.kind));
        }
        let root = roots.remove(0);
        let anchor = answer::installed_anchor(&root).ok_or(Error::Root(cert.kind))?;
        answer::check_leaf(cert, &key.spki(), &anchor, now).map_err(|()| bad)?;
    }
    Ok(())
}

/// Saves Renewed, which [`check_renewed`] passed, before anything is
/// installed (renew.md, "One renewal", step 7).
///
/// # Errors
///
/// [`Error::Io`]; [`Error::RenewedKinds`] if it does not encode.
pub fn save_renewed(
    data: &impl Data,
    service: Service,
    certs: &[IssuedCert],
    time: Duration,
) -> Result<(), Error> {
    let frame = Message::Renewed {
        certs: certs.to_vec(),
        time,
    }
    .encode()
    .map_err(|_| Error::RenewedKinds)?;
    data.write(&service.renewed_path(), &frame, MODE_PENDING_KEYS)
        .map_err(|e| io(&e))?;
    data.sync().map_err(|e| io(&e))
}

/// Renewed as [`save_renewed`] left it, if a renewal stopped while
/// installing it.
///
/// # Errors
///
/// [`Error::Io`]; [`Error::RenewedKinds`] for a file that is not one
/// Renewed frame.
pub fn saved_renewed(data: &impl Data, service: Service) -> Result<Option<Vec<IssuedCert>>, Error> {
    let file = service.renewed_path();
    if !data.exists(&file).map_err(|e| io(&e))? {
        return Ok(None);
    }
    let bytes = data.read(&file, FRAME_MAX).map_err(|e| io(&e))?;
    let mut rest = bytes.as_slice();
    let body = wire::read_frame(&mut rest).map_err(|_| Error::RenewedKinds)?;
    match Message::decode(&body) {
        Ok(Message::Renewed { certs, .. }) if rest.is_empty() => Ok(Some(certs)),
        _ => Err(Error::RenewedKinds),
    }
}

/// Installs saved Renewed: per kind, the chain then the key, each written
/// and renamed whole, so a stop between them leaves a new certificate
/// beside the old key and the next start installs again from the saved
/// answer. Then syncs and removes the saved answer and the pending keys.
///
/// # Errors
///
/// [`Error::Io`] for a write that failed; [`Error::Pending`] if the
/// pending keys are not the answer's.
pub fn install(
    data: &impl Data,
    service: Service,
    certs: &[IssuedCert],
    pending: &KeySet,
) -> Result<(), Error> {
    if certs.iter().map(|c| c.kind).collect::<Vec<_>>() != pending.kinds() {
        return Err(Error::Pending);
    }
    for (cert, key) in certs.iter().zip(pending.keys()) {
        let leaf = der::parse(&cert.leaf).map_err(|_| Error::Renewed(cert.kind))?;
        if leaf.spki != key.spki().as_slice() {
            return Err(Error::Pending);
        }
        let mut chain = Vec::new();
        pem::push(&mut chain, pem::CERTIFICATE, &cert.leaf);
        pem::push(&mut chain, pem::CERTIFICATE, &cert.intermediate);
        data.write(&path(cert.kind, "pem"), &chain, MODE_CREDENTIAL)
            .map_err(|e| io(&e))?;
        let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(key.pkcs8().len())));
        pem::push(&mut text, pem::PRIVATE_KEY, key.pkcs8());
        data.write(&path(cert.kind, "key"), &text, MODE_CREDENTIAL)
            .map_err(|e| io(&e))?;
    }
    data.sync().map_err(|e| io(&e))?;
    data.remove(&service.renewed_path()).map_err(|e| io(&e))?;
    data.remove(&service.pending_path()).map_err(|e| io(&e))?;
    data.sync().map_err(|e| io(&e))
}

#[cfg(test)]
mod tests;
