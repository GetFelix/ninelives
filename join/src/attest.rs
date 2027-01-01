//! The attested join's steps on the machine (attested-join.md, "The
//! exchange, with attestation", steps 3 and 5): the EK and AK for the
//! Endorse, the credential the Activate carries, then the quote, the PCRs,
//! the trimmed event log and the cluster key's certify for the Proof.
//!
//! The exchange asks an [`Attester`] for each step, so its tests run on a
//! fake. [`Tpm`] is the real one, over a [`Transport`]: `/dev/tpmrm0` on a
//! machine, swtpm in tests.
//!
//! The AK and the cluster key are made once, on the first run, and kept
//! under `join/pending` (their private areas wrapped by the TPM, useless
//! off it), so a core join that retries while it waits for approval shows
//! the same keys each time. The EK is made from its template on each run:
//! every TPM gives the same key for the same template.

use std::fmt;

use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use crate::state::{self, Data, MODE_PENDING, MODE_PENDING_DIR, PENDING, Reason, Stop};
use crate::tpm::command::{self, Created, Error, Loaded, Transport};
use crate::tpm::eventlog;
use crate::tpm::{Reader, check_ak};
use crate::wire::MAX_EVENT_LOG;

/// `join/pending/ak`: the AK's private and public areas, each as a
/// `TPM2B`.
pub const AK: &str = "join/pending/ak";
/// `join/pending/cluster-key`: the cluster key's, the same way.
pub const CLUSTER_KEY: &str = "join/pending/cluster-key";

/// `tpm/cluster-key`: where a finished join leaves the cluster key's file
/// for `nl-tpm`, in the directory the init makes with `nl-tpm`'s group
/// (attested-join.md, "Who opens the TPM").
pub const TPM_KEY: &str = "tpm/cluster-key";

/// The kept cluster key's mode: read-only, the join's and `nl-tpm`'s.
pub const TPM_KEY_MODE: u32 = 0o440;

/// The most a saved key file may be: two `TPM2B`s of at most 1024 bytes.
pub(crate) const KEY_FILE_MAX: usize = 2 * (2 + 1024);

/// The quote's and the certify's qualifying data's label.
const LABEL: &[u8] = b"ninelives-attest-v1";

/// Where the init copies the firmware's event log on a first boot, beneath
/// `$DATA` (attested-join.md, "How the join reaches the TPM"): securityfs
/// stays unmounted, and its file is root's alone.
pub const EVENT_LOG: &str = "join/eventlog";

/// The qualifying data for the quote and the certify:
/// `SHA-256("ninelives-attest-v1" || exporter || nonce || token id)`, which
/// binds them to this TLS session and this redemption.
#[must_use]
pub fn qualifying(exporter: &[u8; 32], nonce: &[u8; 32], token_id: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LABEL);
    h.update(exporter);
    h.update(nonce);
    h.update(token_id);
    h.finalize().into()
}

/// What the Endorse carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endorsement {
    /// The EK's `TPMT_PUBLIC`.
    pub ek: Vec<u8>,
    /// The AK's `TPMT_PUBLIC`.
    pub ak: Vec<u8>,
    /// The EK's certificate from the TPM's NV index, DER, if it has one.
    pub ek_certificate: Option<Vec<u8>>,
}

/// What the Proof carries beside the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    /// The quote's `TPMS_ATTEST`.
    pub quote: Vec<u8>,
    /// Its `TPMT_SIGNATURE`.
    pub quote_signature: Vec<u8>,
    /// PCRs 4, 11, 12 and 13.
    pub pcrs: [[u8; 32]; 4],
    /// The event log, its Spec ID event and PCR 4's.
    pub event_log: Vec<u8>,
    /// The cluster key's `TPMT_PUBLIC`.
    pub cluster_key: Vec<u8>,
    /// The certify's `TPMS_ATTEST`.
    pub certify: Vec<u8>,
    /// Its `TPMT_SIGNATURE`.
    pub certify_signature: Vec<u8>,
}

/// The TPM's part of the exchange, one call per step, in order.
pub trait Attester {
    /// Step 3: makes the EK, and loads the AK and the cluster key, making
    /// and saving them on the first run.
    ///
    /// # Errors
    ///
    /// [`Stop::Retry`] for a channel or TPM failure worth retrying, or a
    /// filesystem error; [`Stop::Permanent`] with [`Reason::Tpm`] when the
    /// TPM's answers do not read or its keys are not the ones asked for.
    fn endorse(&mut self, data: &dyn Data) -> Result<Endorsement, Stop>;

    /// Step 5: opens the issuer's credential, which only this TPM can.
    ///
    /// # Errors
    ///
    /// As [`Attester::endorse`]; a credential the TPM will not open, or
    /// one that is not 32 bytes, is [`Reason::Tpm`].
    fn activate(&mut self, credential: &[u8], secret: &[u8]) -> Result<[u8; 32], Stop>;

    /// Step 5: the quote, the PCRs, the event log and the certify, over
    /// `qualifying`.
    ///
    /// # Errors
    ///
    /// As [`Attester::endorse`]; an event log that does not read, or whose
    /// PCR 4 events are over the bound, is [`Reason::Tpm`].
    fn attest(&mut self, qualifying: &[u8; 32]) -> Result<Evidence, Stop>;
}

/// The keys [`Tpm::endorse`] loaded.
struct Handles {
    ek: Loaded,
    ak: Loaded,
    cluster_key: Loaded,
}

/// The real [`Attester`].
pub struct Tpm<T: Transport> {
    tpm: T,
    /// A fresh 16-byte caller nonce for each policy session.
    nonce: Box<dyn FnMut() -> Result<[u8; 16], Stop>>,
    /// The firmware's event log, whole.
    event_log: Box<dyn Fn() -> std::io::Result<Vec<u8>>>,
    /// Whether `endorse` reads the EK certificate from NV (`NV_EK_CERT_ECC_P256`).
    read_ek_cert: bool,
    handles: Option<Handles>,
}

impl<T: Transport> fmt::Debug for Tpm<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tpm")
            .field("loaded", &self.handles.is_some())
            .field("read_ek_cert", &self.read_ek_cert)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> Tpm<T> {
    /// The TPM at `tpm`, with nonces from the system's randomness, the
    /// event log from `event_log`, [`EVENT_LOG`] beneath `$DATA`, and NV EK
    /// certificate reading enabled.
    #[must_use]
    pub fn new(tpm: T, event_log: std::path::PathBuf) -> Self {
        let rng = SystemRandom::new();
        Self::with(
            tpm,
            Box::new(move || {
                let mut n = [0u8; 16];
                rng.fill(&mut n).map_err(|_| Stop::Retry)?;
                Ok(n)
            }),
            Box::new(move || read_event_log(&event_log)),
        )
        .with_ek_cert(true)
    }

    /// The TPM at `tpm`, with `nonce` and `event_log` as given: for tests.
    /// Does not query the NV EK certificate index unless [`Tpm::with_ek_cert`]
    /// enables it.
    #[must_use]
    pub fn with(
        tpm: T,
        nonce: Box<dyn FnMut() -> Result<[u8; 16], Stop>>,
        event_log: Box<dyn Fn() -> std::io::Result<Vec<u8>>>,
    ) -> Self {
        Self {
            tpm,
            nonce,
            event_log,
            read_ek_cert: false,
            handles: None,
        }
    }

    /// Sets whether [`Attester::endorse`] reads the EK certificate from the
    /// TPM's NV index ([`command::NV_EK_CERT_ECC_P256`]).
    #[must_use]
    pub fn with_ek_cert(mut self, read: bool) -> Self {
        self.read_ek_cert = read;
        self
    }

    /// The AK or the cluster key: loaded from `path` if an earlier run
    /// saved it, else made by `make`, saved, then loaded.
    fn key(
        &mut self,
        data: &dyn Data,
        ek: u32,
        path: &str,
        make: fn(&mut T, u32, &[u8; 16]) -> Result<Created, Error>,
    ) -> Result<Loaded, Stop> {
        let created = if data.exists(path).map_err(|e| state::classify(&e))? {
            let bytes = data
                .read(path, KEY_FILE_MAX)
                .map_err(|e| state::classify(&e))?;
            decode_key(&bytes).ok_or(Stop::Permanent(Reason::Tpm))?
        } else {
            let nonce = (self.nonce)()?;
            let created = make(&mut self.tpm, ek, &nonce).map_err(stop)?;
            data.make_dir(PENDING, MODE_PENDING_DIR)
                .map_err(|e| state::classify(&e))?;
            data.write(path, &encode_key(&created)?, MODE_PENDING)
                .map_err(|e| state::classify(&e))?;
            created
        };
        let nonce = (self.nonce)()?;
        command::load_under_ek(&mut self.tpm, ek, &created, &nonce).map_err(stop)
    }

    fn handles(&self) -> Result<&Handles, Stop> {
        // A step before the Endorse is the exchange's mistake, never the
        // issuer's; the run ends for good rather than loop.
        self.handles.as_ref().ok_or(Stop::Permanent(Reason::Tpm))
    }
}

impl<T: Transport> Attester for Tpm<T> {
    fn endorse(&mut self, data: &dyn Data) -> Result<Endorsement, Stop> {
        let ek = command::create_ek(&mut self.tpm).map_err(stop)?;
        // Kept loaded from here, so they are flushed however this ends.
        let ak = self.key(data, ek.handle, AK, command::create_ak);
        let ak = match ak {
            Ok(ak) => ak,
            Err(e) => {
                let _ = command::flush(&mut self.tpm, ek.handle);
                return Err(e);
            }
        };
        let cluster_key = match self.key(data, ek.handle, CLUSTER_KEY, command::create_cluster_key)
        {
            Ok(key) => key,
            Err(e) => {
                let _ = command::flush(&mut self.tpm, ak.handle);
                let _ = command::flush(&mut self.tpm, ek.handle);
                return Err(e);
            }
        };
        let ek_certificate = if self.read_ek_cert {
            match command::read_ek_certificate(&mut self.tpm, command::NV_EK_CERT_ECC_P256) {
                Ok(cert) => cert,
                Err(e) => {
                    let _ = command::flush(&mut self.tpm, cluster_key.handle);
                    let _ = command::flush(&mut self.tpm, ak.handle);
                    let _ = command::flush(&mut self.tpm, ek.handle);
                    return Err(stop(e));
                }
            }
        } else {
            None
        };
        let endorsement = Endorsement {
            ek: ek.public.encoded.clone(),
            ak: ak.public.encoded.clone(),
            ek_certificate,
        };
        self.handles = Some(Handles {
            ek,
            ak,
            cluster_key,
        });
        // The issuer refuses an AK that is not one; checking here first
        // names the machine's fault on its own console.
        let handles = self.handles()?;
        check_ak(&handles.ak.public).map_err(|_| Stop::Permanent(Reason::Tpm))?;
        Ok(endorsement)
    }

    fn activate(&mut self, credential: &[u8], secret: &[u8]) -> Result<[u8; 32], Stop> {
        let (ak, ek) = {
            let h = self.handles()?;
            (h.ak.handle, h.ek.handle)
        };
        let nonce = (self.nonce)()?;
        let opened =
            command::activate_credential(&mut self.tpm, ak, ek, credential, secret, &nonce)
                .map_err(|e| match e {
                    // The TPM would not open it: a credential for another TPM
                    // or AK, which retrying does not change.
                    Error::Tpm(rc) if !retryable(rc) => Stop::Permanent(Reason::Tpm),
                    other => stop(other),
                })?;
        <[u8; 32]>::try_from(opened.as_slice()).map_err(|_| Stop::Permanent(Reason::Tpm))
    }

    fn attest(&mut self, qualifying: &[u8; 32]) -> Result<Evidence, Stop> {
        let (ak, cluster) = {
            let h = self.handles()?;
            (h.ak.handle, h.cluster_key.handle)
        };
        let log = (self.event_log)().map_err(|e| state::classify(&e))?;
        let event_log =
            eventlog::trim(&log, MAX_EVENT_LOG).map_err(|_| Stop::Permanent(Reason::Tpm))?;
        let pcrs = command::read_quoted_pcrs(&mut self.tpm).map_err(stop)?;
        let quoted = command::quote(&mut self.tpm, ak, qualifying).map_err(stop)?;
        let certified = command::certify(&mut self.tpm, cluster, ak, qualifying).map_err(stop)?;
        Ok(Evidence {
            quote: quoted.attest,
            quote_signature: quoted.signature,
            pcrs,
            event_log,
            cluster_key: self.handles()?.cluster_key.public.encoded.clone(),
            certify: certified.attest,
            certify_signature: certified.signature,
        })
    }
}

impl<T: Transport> Drop for Tpm<T> {
    fn drop(&mut self) {
        // The resource manager flushes a closed connection's objects too;
        // this frees them while the connection stays open.
        if let Some(h) = self.handles.take() {
            for handle in [h.cluster_key.handle, h.ak.handle, h.ek.handle] {
                let _ = command::flush(&mut self.tpm, handle);
            }
        }
    }
}

/// TPM response codes worth a retry, the warnings that pass by themselves:
/// out of object memory, session memory, memory, session handles or object
/// handles (`0x902` to `0x906`), `TPM_RC_YIELDED`, `TPM_RC_CANCELED`,
/// `TPM_RC_TESTING`, `TPM_RC_NV_RATE`, `TPM_RC_RETRY` and
/// `TPM_RC_NV_UNAVAILABLE`.
fn retryable(rc: u32) -> bool {
    matches!(rc, 0x902..=0x906 | 0x908..=0x90a | 0x920 | 0x922 | 0x923)
}

fn stop(e: Error) -> Stop {
    match e {
        Error::Io(_) => Stop::Retry,
        Error::Tpm(rc) if retryable(rc) => Stop::Retry,
        Error::Tpm(_) | Error::Malformed(_) | Error::TooLong => Stop::Permanent(Reason::Tpm),
    }
}

fn encode_key(created: &Created) -> Result<Vec<u8>, Stop> {
    let mut out = Vec::new();
    for part in [&created.private, &created.public] {
        let len = u16::try_from(part.len()).map_err(|_| Stop::Permanent(Reason::Tpm))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

pub(crate) fn decode_key(bytes: &[u8]) -> Option<Created> {
    let mut r = Reader::new(bytes);
    let private = r.sized(1024).ok()?.to_vec();
    let public = r.sized(1024).ok()?.to_vec();
    r.end().ok()?;
    Some(Created { private, public })
}

/// Reads the event log at `path`, at most [`eventlog::MAX_LOG`] bytes.
///
/// # Errors
///
/// It cannot be read, or is longer.
pub fn read_event_log(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut log = Vec::new();
    // Read one byte past the bound to see a copy that is too long.
    let limit = u64::try_from(eventlog::MAX_LOG)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut log)?;
    if log.len() > eventlog::MAX_LOG {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "event log over its bound",
        ));
    }
    Ok(log)
}

#[cfg(test)]
mod tests;
