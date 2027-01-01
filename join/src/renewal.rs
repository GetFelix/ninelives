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
use crate::trustset::MAX_ROOTS;
use crate::wire::{self, IssuedCert, Kind, Message, RenewEntry};

/// The most a certificate chain or key file may be.
const FILE_MAX: usize = 16 * 1024;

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
    /// The link between a VM disk's two copies (0029).
    StorageReplicated,
    /// What keeps credentials, on core machines (0034).
    Credentials,
    /// What reports a machine's figures.
    Figures,
    /// What keeps the tunnel's peers.
    Tunnel,
    /// The driver of a machine's VMs.
    VmQemu,
    /// The driver of a machine's disks for VMs.
    StorageLocal,
    /// What answers the DHCP of a machine's VMs.
    GuestDhcp,
    /// felixd for the system programs, on core machines (0019).
    FelixdSystem,
    /// What hands a VM's console over.
    VmConsole,
    /// What signs links to the images' bucket.
    Links,
    /// What does the steps of an app's update.
    Apps,
    /// What opens volumes on storage boxes.
    StorageBox,
    /// What owns app VMs' guest channels (app-runner.md).
    VmGuest,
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
            "storage-replicated" => Some(Self::StorageReplicated),
            "credentials" => Some(Self::Credentials),
            "figures" => Some(Self::Figures),
            "tunnel" => Some(Self::Tunnel),
            "vm-qemu" => Some(Self::VmQemu),
            "storage-local" => Some(Self::StorageLocal),
            "guest-dhcp" => Some(Self::GuestDhcp),
            "felixd-system" => Some(Self::FelixdSystem),
            "vm-console" => Some(Self::VmConsole),
            "links" => Some(Self::Links),
            "apps" => Some(Self::Apps),
            "storage-box" => Some(Self::StorageBox),
            "vm-guest" => Some(Self::VmGuest),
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
            Self::StorageReplicated => "storage-replicated",
            Self::Credentials => "credentials",
            Self::Figures => "figures",
            Self::Tunnel => "tunnel",
            Self::VmQemu => "vm-qemu",
            Self::StorageLocal => "storage-local",
            Self::GuestDhcp => "guest-dhcp",
            Self::FelixdSystem => "felixd-system",
            Self::VmConsole => "vm-console",
            Self::Links => "links",
            Self::Apps => "apps",
            Self::StorageBox => "storage-box",
            Self::VmGuest => "vm-guest",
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
            Self::StorageReplicated => &[Kind::StoragePeer, Kind::StorageReplicatedClient],
            Self::Credentials => &[Kind::Credentials, Kind::CredentialsClient],
            Self::Figures => &[Kind::FiguresClient],
            Self::Tunnel => &[Kind::TunnelClient],
            Self::VmQemu => &[Kind::VmQemuClient],
            Self::StorageLocal => &[Kind::StorageLocalClient],
            Self::GuestDhcp => &[Kind::GuestDhcpClient],
            Self::FelixdSystem => &[Kind::FelixdSystemClient],
            Self::VmConsole => &[Kind::VmConsoleClient],
            Self::Links => &[Kind::LinksClient],
            Self::Apps => &[Kind::AppsClient],
            Self::StorageBox => &[Kind::StorageBoxClient],
            Self::VmGuest => &[Kind::VmGuestClient],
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
            Self::StorageReplicated => Kind::StorageReplicatedClient,
            Self::Credentials => Kind::CredentialsClient,
            Self::Figures => Kind::FiguresClient,
            Self::Tunnel => Kind::TunnelClient,
            Self::VmQemu => Kind::VmQemuClient,
            Self::StorageLocal => Kind::StorageLocalClient,
            Self::GuestDhcp => Kind::GuestDhcpClient,
            Self::FelixdSystem => Kind::FelixdSystemClient,
            Self::VmConsole => Kind::VmConsoleClient,
            Self::Links => Kind::LinksClient,
            Self::Apps => Kind::AppsClient,
            Self::StorageBox => Kind::StorageBoxClient,
            Self::VmGuest => Kind::VmGuestClient,
        }
    }

    /// `credentials/<service>/renew`.
    #[must_use]
    pub fn renew_dir(self) -> String {
        format!("{CREDENTIALS}/{}/renew", self.name())
    }

    /// `credentials/<service>/renew/renewed.pem`: the new certificates,
    /// saved once checked and before anything is installed, so a stop in
    /// the install is finished from them without the issuer.
    #[must_use]
    pub fn renewed_path(self) -> String {
        format!("{}/renewed.pem", self.renew_dir())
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
    /// The machine has no certificate of a kind: it joined with an image that
    /// had no such service, and only a join gives one.
    NeverJoined(Service),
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
            Self::NeverJoined(s) => write!(
                f,
                "this machine joined before its image had {}, so it has no certificate for it: \
                 wipe it and have it join again",
                s.name()
            ),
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

/// A 16-byte serial from an INTEGER's content. DER drops the leading zero
/// bytes, which one random serial in 256 has, and puts one back before a set
/// top bit, so what is left is padded to 16 again.
fn serial16(content: &[u8]) -> Option<[u8; 16]> {
    let digits = match content {
        [0, rest @ ..] => rest,
        _ => content,
    };
    let pad = 16usize.checked_sub(digits.len())?;
    let mut out = [0u8; 16];
    out.get_mut(pad..)?.copy_from_slice(digits);
    Some(out)
}

fn read_pem(data: &impl Data, file: &str, label: &str) -> Result<Vec<Vec<u8>>, Error> {
    let text = data.read(file, FILE_MAX).map_err(|e| io(&e))?;
    pem::decode_all(label, &text).ok_or(Error::Io(std::io::ErrorKind::InvalidData))
}

/// The roots in one file of a trust set: one, or two while a rotation lasts
/// (trust-updater.md).
fn read_roots(data: &impl Data, file: &str) -> Result<Vec<Vec<u8>>, Error> {
    let roots = read_pem(data, file, pem::CERTIFICATE)?;
    if roots.len() > MAX_ROOTS {
        return Err(Error::Io(std::io::ErrorKind::InvalidData));
    }
    Ok(roots)
}

/// Reads every kind the service holds, its chain and its installed key,
/// which must be the leaf's. Answers the kinds in kind order, and the
/// current keys to sign with.
///
/// # Errors
///
/// [`Error::Installed`] for a kind whose files do not read or whose key is
/// not its leaf's; [`Error::NeverJoined`] for one that isn't there.
pub fn read_current(data: &impl Data, service: Service) -> Result<(Vec<Current>, KeySet), Error> {
    let mut out = Vec::new();
    let mut keys = Vec::new();
    for &kind in service.kinds() {
        let bad = Error::Installed(kind);
        if !data.exists(&path(kind, "pem")).map_err(|e| io(&e))? {
            return Err(Error::NeverJoined(service));
        }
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
/// hours plus up to an hour on a 24-hour certificate). The jitter is at most
/// a quarter of that lifetime, so a test issuer's short certificates are
/// still renewed with a quarter of their life left.
#[must_use]
pub fn due(current: &[Current], jitter: Duration) -> u64 {
    current
        .iter()
        .map(|c| {
            let life = c.not_after.saturating_sub(c.not_before);
            let half = life / 2;
            c.not_before
                .saturating_add(half)
                .saturating_add(jitter.as_secs().min(life / 4))
        })
        .min()
        .unwrap_or(0)
}

/// Whether the certificate it connects with has run out at `now`: then a
/// renewal succeeds only in a break-glass window (0008: no grace), and the
/// helper tries once an hour.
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

/// A kind's CA roots, two while a rotation lasts: in the generation `trust/current` names once
/// `nl-trust` has installed one, else where the join wrote it.
fn root_file(data: &impl Data, kind: Kind) -> String {
    let name = match answer::ca_for(kind) {
        Ca::Cluster => "cluster",
        Ca::Internal => "internal",
        Ca::Raft => "raft",
        Ca::Storage => "storage",
        Ca::Credentials => "credentials",
    };
    match data.pointed(crate::trustdir::CURRENT) {
        Ok(Some(generation)) => format!("{TRUST}/{generation}/{name}.pem"),
        _ => format!("{TRUST}/{name}.pem"),
    }
}

/// Checks new certificates before anything is written (renew.md, "One
/// renewal", step 6): the service's kinds in order; each leaf holds that
/// kind's pending key, has the kind's usages, chains through its
/// intermediate to a root installed for its CA, and has started by
/// `time`; and, given the current leaves' subjects, names the same.
///
/// # Errors
///
/// [`Error::RenewedKinds`], [`Error::Renewed`], [`Error::Root`].
pub fn check_new(
    data: &impl Data,
    service: Service,
    certs: &[IssuedCert],
    time: Duration,
    subjects: Option<&[Vec<u8>]>,
    pending: &KeySet,
) -> Result<(), Error> {
    let kinds: Vec<Kind> = certs.iter().map(|c| c.kind).collect();
    if kinds != service.kinds() || pending.kinds() != service.kinds() {
        return Err(Error::RenewedKinds);
    }
    let now = UnixTime::since_unix_epoch(time);
    for (i, (cert, key)) in certs.iter().zip(pending.keys()).enumerate() {
        let bad = Error::Renewed(cert.kind);
        let leaf = der::parse(&cert.leaf).map_err(|_| bad)?;
        if leaf.not_before > time.as_secs() {
            return Err(bad);
        }
        if let Some(subjects) = subjects
            && subjects.get(i).map(Vec::as_slice) != Some(leaf.subject)
        {
            return Err(bad);
        }
        let roots =
            read_roots(data, &root_file(data, cert.kind)).map_err(|_| Error::Root(cert.kind))?;
        let mut chains = false;
        for root in &roots {
            let anchor = answer::installed_anchor(root).ok_or(Error::Root(cert.kind))?;
            chains |= answer::check_leaf(cert, &key.spki(), &anchor, now).is_ok();
        }
        if !chains {
            return Err(bad);
        }
    }
    Ok(())
}

/// [`check_new`] for an answer to this renewal: against the current
/// certificates' subjects and the issuer's time.
///
/// # Errors
///
/// As [`check_new`].
pub fn check_renewed(
    data: &impl Data,
    service: Service,
    certs: &[IssuedCert],
    time: Duration,
    current: &[Current],
    pending: &KeySet,
) -> Result<(), Error> {
    let subjects: Vec<Vec<u8>> = current.iter().map(|c| c.subject.clone()).collect();
    check_new(data, service, certs, time, Some(&subjects), pending)
}

/// Saves the checked certificates as `renew/renewed.pem`, each kind's leaf
/// then its intermediate in kind order, before any installed file is
/// touched (renew.md, "One renewal", step 7).
///
/// # Errors
///
/// [`Error::Io`].
pub fn save_renewed(data: &impl Data, service: Service, certs: &[IssuedCert]) -> Result<(), Error> {
    let mut text = Vec::new();
    for cert in certs {
        pem::push(&mut text, pem::CERTIFICATE, &cert.leaf);
        pem::push(&mut text, pem::CERTIFICATE, &cert.intermediate);
    }
    data.write(&service.renewed_path(), &text, MODE_PENDING_KEYS)
        .map_err(|e| io(&e))?;
    data.sync().map_err(|e| io(&e))
}

/// The certificates [`save_renewed`] left, if an install was cut short.
///
/// # Errors
///
/// [`Error::Io`]; [`Error::RenewedKinds`] for a file that is not one leaf
/// and intermediate per kind of the service.
pub fn saved_renewed(data: &impl Data, service: Service) -> Result<Option<Vec<IssuedCert>>, Error> {
    let file = service.renewed_path();
    if !data.exists(&file).map_err(|e| io(&e))? {
        return Ok(None);
    }
    let ders = read_pem(data, &file, pem::CERTIFICATE).map_err(|_| Error::RenewedKinds)?;
    if ders.len() != service.kinds().len().saturating_mul(2) {
        return Err(Error::RenewedKinds);
    }
    let certs = ders
        .as_chunks::<2>()
        .0
        .iter()
        .zip(service.kinds())
        .map(|([leaf, intermediate], &kind)| IssuedCert {
            kind,
            leaf: leaf.clone(),
            intermediate: intermediate.clone(),
        })
        .collect();
    Ok(Some(certs))
}

/// Installs checked certificates with the pending keys (renew.md, "One
/// renewal", step 8): per kind, the key then the chain, each written and
/// renamed whole; then the pending keys are removed and, last,
/// `renewed.pem`. Running it again gives the same files.
///
/// # Errors
///
/// [`Error::Io`] for a write that failed; [`Error::Pending`] if the
/// pending keys are not the certificates'.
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
        let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(key.pkcs8().len())));
        pem::push(&mut text, pem::PRIVATE_KEY, key.pkcs8());
        data.write(&path(cert.kind, "key"), &text, MODE_CREDENTIAL)
            .map_err(|e| io(&e))?;
        let mut chain = Vec::new();
        pem::push(&mut chain, pem::CERTIFICATE, &cert.leaf);
        pem::push(&mut chain, pem::CERTIFICATE, &cert.intermediate);
        data.write(&path(cert.kind, "pem"), &chain, MODE_CREDENTIAL)
            .map_err(|e| io(&e))?;
    }
    data.sync().map_err(|e| io(&e))?;
    // The keys first: the other order could leave pending keys beside
    // certificates that already use them, and a Renew naming a current
    // key as new is refused.
    data.remove(&service.pending_path()).map_err(|e| io(&e))?;
    data.sync().map_err(|e| io(&e))?;
    data.remove(&service.renewed_path()).map_err(|e| io(&e))?;
    data.sync().map_err(|e| io(&e))
}

/// How long to wait after an attempt that got no answer, or that `nl-tpm`
/// could not sign for (renew.md, "When it renews").
pub const RETRY_SOON: Duration = Duration::from_secs(600);
/// How long to wait after a refusal for good, or an answer that is not
/// what was asked: slowly enough to cost nothing, soon enough to pick up an
/// operator's fix.
pub const RETRY_SLOW: Duration = Duration::from_secs(3600);

/// What `nl-tpm` answered for this connection's exporter
/// (renew.md, "The cluster key's signature").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmAnswer {
    /// No socket, which an attested machine's `nl-tpm` may not have made
    /// yet: send no Renew.
    NoSocket,
    /// The cluster key's `TPMT_SIGNATURE`.
    Signature(Vec<u8>),
    /// A refusal, or no answer in time: send no Renew.
    Refused,
}

/// Asks `nl-tpm` for the cluster key's signature over an exporter.
pub trait Tpm {
    /// Asks once.
    fn sign(&mut self, exporter: &[u8; 32]) -> TpmAnswer;
}

/// What one attempt came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// The new certificates are installed.
    Renewed,
    /// Try again after this long, with the same pending keys.
    Retry(Duration),
    /// Refused for good (`token_refused` or `bad_request`), or the answer
    /// was not what was asked: recorded, and tried again slowly.
    Refused(&'static str),
}

/// Finishes an install that was cut short, from `renewed.pem` and without
/// the issuer, before anything else at a start (renew.md, "A crash"):
/// with no pending keys every kind is installed and the file is removed;
/// otherwise the certificates are checked again by `now` and installed.
/// Ones that have expired since, on a machine that was off, are installed
/// too: the ones they replace expired before them, and the issuer knows only
/// the new ones as current, which a break-glass renewal must present.
/// Answers whether there was one.
///
/// # Errors
///
/// As [`saved_renewed`], [`check_new`] and [`install`].
pub fn resume(data: &impl Data, service: Service, now: Duration) -> Result<bool, Error> {
    let Some(certs) = saved_renewed(data, service)? else {
        return Ok(false);
    };
    if !data.exists(&service.pending_path()).map_err(|e| io(&e))? {
        data.remove(&service.renewed_path()).map_err(|e| io(&e))?;
        data.sync().map_err(|e| io(&e))?;
        return Ok(true);
    }
    let keys = pending(data, service)?;
    let ends = certs
        .iter()
        .filter_map(|c| Some(der::parse(&c.leaf).ok()?.not_after))
        .min();
    let at = ends.map_or(now, |end| now.min(Duration::from_secs(end)));
    check_new(data, service, &certs, at, None, &keys)?;
    install(data, service, &certs, &keys)?;
    Ok(true)
}

/// One renewal over an open connection whose exporter is the renewal's
/// (renew.md, "One renewal", steps 1 and 3 to 7). The connection presents
/// the service's [`Service::connects_with`] certificate.
///
/// # Errors
///
/// A file that does not read or write, from [`read_current`], [`pending`],
/// [`save_renewed`] or [`install`]: the caller records it and tries again
/// slowly.
pub fn attempt(
    data: &impl Data,
    service: Service,
    conn: &mut impl crate::exchange::Channel,
    tpm: Option<&mut dyn Tpm>,
) -> Result<Attempt, Error> {
    let (current, current_keys) = read_current(data, service)?;
    let new = pending(data, service)?;
    let Ok(exporter) = conn.exporter() else {
        return Ok(Attempt::Retry(RETRY_SOON));
    };
    let entries = entries(&current, &current_keys, &new, &exporter)?;
    // Only a machine that joined with attestation asks nl-tpm, and sends
    // no Renew without its signature: one without would be refused and
    // raise an alert at the issuer for a machine that is only busy or still
    // starting (renew.md, "The cluster key's signature").
    let tpm_signature = match tpm {
        None => None,
        Some(tpm) => match tpm.sign(&exporter) {
            TpmAnswer::Signature(s) => Some(s),
            TpmAnswer::NoSocket | TpmAnswer::Refused => return Ok(Attempt::Retry(RETRY_SOON)),
        },
    };
    if conn
        .send(&Message::Renew {
            entries,
            tpm_signature,
        })
        .is_err()
    {
        return Ok(Attempt::Retry(RETRY_SOON));
    }
    match conn.receive() {
        Ok(Message::Renewed { certs, time }) => {
            if check_renewed(data, service, &certs, time, &current, &new).is_err() {
                return Ok(Attempt::Refused("the answer is not what was asked"));
            }
            save_renewed(data, service, &certs)?;
            install(data, service, &certs, &new)?;
            Ok(Attempt::Renewed)
        }
        Ok(Message::Refused(wire::Refusal::Retry(delay))) => Ok(Attempt::Retry(
            delay.clamp(Duration::from_secs(1), RETRY_SLOW),
        )),
        Ok(Message::Refused(wire::Refusal::TokenRefused)) => Ok(Attempt::Refused("token_refused")),
        Ok(Message::Refused(wire::Refusal::BadRequest)) => Ok(Attempt::Refused("bad_request")),
        Ok(_) => Ok(Attempt::Refused("a message out of turn")),
        Err(_) => Ok(Attempt::Retry(RETRY_SOON)),
    }
}

/// A renewal's connection: the join's session, with the renewal's
/// exporter in place of the join's.
#[derive(Debug)]
pub struct RenewSession<S: std::io::Read + std::io::Write>(pub crate::tls::Session<S>);

impl<S: std::io::Read + std::io::Write> crate::exchange::Channel for RenewSession<S> {
    fn exporter(&self) -> Result<[u8; 32], crate::state::Stop> {
        self.0.renew_exporter()
    }

    fn issuer_root(&self) -> Result<Vec<u8>, crate::state::Stop> {
        self.0.issuer_root()
    }

    fn send(&mut self, message: &Message) -> Result<(), crate::state::Stop> {
        self.0.send(message)
    }

    fn receive(&mut self) -> Result<Message, crate::state::Stop> {
        self.0.receive()
    }
}

/// The SHA-256 of each issuer root's public key, the pins a connection is
/// checked against, one or two: `issuer.pem` in the generation `trust/current` names, or the
/// join's `trust/issuer.pem` before `nl-trust` has installed one.
///
/// # Errors
///
/// [`Error::Io`] or a root that does not read.
pub fn issuer_pins(data: &impl Data) -> Result<Vec<[u8; 32]>, Error> {
    use sha2::{Digest, Sha256};
    let bad = Error::Io(std::io::ErrorKind::InvalidData);
    let file = match data.pointed(crate::trustdir::CURRENT) {
        Ok(Some(generation)) => format!("{TRUST}/{generation}/issuer.pem"),
        _ => format!("{TRUST}/issuer.pem"),
    };
    read_roots(data, &file)?
        .iter()
        .map(|root| {
            let cert = der::parse(root).map_err(|_| bad)?;
            Ok(Sha256::digest(cert.spki).into())
        })
        .collect()
}

/// The cluster roots, DER, one or two: `cluster.pem` in the generation
/// `trust/current` names, or the join's `trust/cluster.pem` before
/// `nl-trust` has installed one. The control plane's API certificate chains
/// to one of them (felix-tokens.md, "One exchange").
///
/// # Errors
///
/// [`Error::Io`] or a file that does not read.
pub fn cluster_roots(data: &impl Data) -> Result<Vec<Vec<u8>>, Error> {
    let file = match data.pointed(crate::trustdir::CURRENT) {
        Ok(Some(generation)) => format!("{TRUST}/{generation}/cluster.pem"),
        _ => format!("{TRUST}/cluster.pem"),
    };
    read_roots(data, &file)
}

/// A TLS client identity: the chain, leaf first, and the leaf key's PKCS#8.
pub type Identity = (Vec<Vec<u8>>, Zeroizing<Vec<u8>>);

/// The certificate a service connects with, as rustls takes it: its chain,
/// the leaf then the intermediate it was issued under, and the leaf key's
/// PKCS#8. The issuer trusts only the CA roots for client certificates, so
/// a leaf sent alone fails the handshake.
///
/// # Errors
///
/// As [`read_current`].
pub fn identity(current: &[Current], keys: &KeySet, service: Service) -> Result<Identity, Error> {
    identity_of(current, keys, service.connects_with())
}

/// The installed certificate of `kind`, as [`identity`] gives it: what a
/// token helper presents (felix-tokens.md).
///
/// # Errors
///
/// [`Error::Installed`] when the service holds no such certificate.
pub fn identity_of(current: &[Current], keys: &KeySet, kind: Kind) -> Result<Identity, Error> {
    let cert = current
        .iter()
        .find(|c| c.kind == kind)
        .ok_or(Error::Installed(kind))?;
    let key = keys
        .keys()
        .iter()
        .find(|k| k.kind() == kind)
        .ok_or(Error::Installed(kind))?;
    Ok((
        vec![cert.leaf.clone(), cert.intermediate.clone()],
        Zeroizing::new(key.pkcs8().to_vec()),
    ))
}

/// `nl-tpm`'s socket, as a renewal helper asks it (attested-join.md, "Its
/// socket"): the 32 exporter bytes out, then a 2-byte length and the
/// signature, or a single zero byte, all within a second.
#[cfg(unix)]
#[derive(Debug)]
pub struct TpmSocket {
    /// The socket's path.
    pub path: std::path::PathBuf,
}

#[cfg(unix)]
impl Tpm for TpmSocket {
    fn sign(&mut self, exporter: &[u8; 32]) -> TpmAnswer {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let mut stream = match UnixStream::connect(&self.path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return TpmAnswer::NoSocket,
            Err(_) => return TpmAnswer::Refused,
        };
        let second = Some(Duration::from_secs(1));
        if stream.set_read_timeout(second).is_err()
            || stream.set_write_timeout(second).is_err()
            || stream.write_all(exporter).is_err()
        {
            return TpmAnswer::Refused;
        }
        // nl-tpm closes once it has answered, so the answer is all there is.
        let mut answer = Vec::new();
        let limit = u64::try_from(MAX_TPM_SIGNATURE.saturating_add(3)).unwrap_or(u64::MAX);
        if (&mut stream).take(limit).read_to_end(&mut answer).is_err() {
            return TpmAnswer::Refused;
        }
        parse_tpm_answer(&answer)
    }
}

/// The longest signature `nl-tpm` answers, as Renew's tag 4 takes it.
pub const MAX_TPM_SIGNATURE: usize = wire::MAX_TPM_SIGNATURE;

/// `nl-tpm`'s answer: a 2-byte length and that many bytes, 1 to 256, or
/// anything else, a single zero byte included, as a refusal.
#[must_use]
pub fn parse_tpm_answer(answer: &[u8]) -> TpmAnswer {
    let Some((len, signature)) = answer.split_first_chunk::<2>() else {
        return TpmAnswer::Refused;
    };
    let n = usize::from(u16::from_be_bytes(*len));
    if n == 0 || n > MAX_TPM_SIGNATURE || signature.len() != n {
        return TpmAnswer::Refused;
    }
    TpmAnswer::Signature(signature.to_vec())
}

#[cfg(test)]
mod tests;
