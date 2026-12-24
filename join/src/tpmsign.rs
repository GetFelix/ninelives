//! `nl-tpm`, the one service that opens the TPM after the join, and only to
//! sign renewals with the machine's cluster key (attested-join.md, "Who
//! opens the TPM").
//!
//! At start it reads the cluster key's wrapped blob the join left in
//! `$DATA/tpm/cluster-key`, makes the EK and loads the key under it. Then,
//! on `/run/ninelives/tpm/sign`, each connection from a renewal helper's
//! uid sends the 32 bytes of its TLS exporter and nothing else; `nl-tpm`
//! builds the digest itself, SHA-256("ninelives-renew-tpm-v1" ‖ exporter),
//! so the key signs nothing but renewal proofs, and answers a 2-byte length
//! and the `TPMT_SIGNATURE`, or a single zero byte for a refusal. One
//! request per connection and at most one signature a second for each
//! helper, so a looping one neither keeps the TPM busy nor keeps the others
//! from renewing. Any other caller is turned away before anything it sends
//! is read, since `nl-tpm` answers one connection at a time.
//!
//! This is the library `nl-tpm` runs; its uid, seccomp filter, Landlock
//! rules and start under the init are the init's and the image's part.

use std::fmt;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::attest::{KEY_FILE_MAX, TPM_KEY, decode_key};
use crate::tpm::command::{self, Error, Transport};
use crate::tpm::{self, Public};

/// The directory of the socket, which `nl-tpm` owns.
pub const SOCKET_DIR: &str = "/run/ninelives/tpm";

/// The socket the renewal helpers connect to.
pub const SOCKET: &str = "/run/ninelives/tpm/sign";

/// The socket's mode: anyone may connect, and the caller's uid decides.
pub const SOCKET_MODE: u32 = 0o666;

/// A request: the exporter's 32 bytes.
pub const REQUEST: usize = 32;

/// The answer to any refusal.
pub const REFUSED: [u8; 1] = [0];

/// The least time between two signatures for one helper.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// How long a caller has to send its whole request.
pub const READ_TIMEOUT: Duration = Duration::from_secs(1);

/// The file the cluster key is read from, under `$DATA`.
pub const KEY_FILE: &str = TPM_KEY;

/// The most bytes the key file may be.
pub const KEY_FILE_LIMIT: usize = KEY_FILE_MAX;

/// Why a request got no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The caller's uid is not a renewal helper's.
    Caller,
    /// The request was not 32 bytes.
    Request,
    /// The caller's last signature was less than a second ago.
    Busy,
    /// The TPM did not sign.
    Tpm,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Caller => "not a renewal helper's uid",
            Self::Request => "not a 32-byte exporter",
            Self::Busy => "less than a second since its last signature",
            Self::Tpm => "the TPM did not sign",
        })
    }
}

/// The digest the cluster key signs for a renewal over `exporter`, as
/// [`tpm::check_renew_signature`] checks it.
#[must_use]
pub fn renewal_digest(exporter: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(tpm::renew_tpm_message(exporter)).into()
}

/// Who may ask, and when each last had a signature.
#[derive(Debug)]
pub struct Gate {
    callers: Vec<(u32, Option<Duration>)>,
}

impl Gate {
    /// A gate for the renewal helpers' uids.
    #[must_use]
    pub fn new(callers: Vec<u32>) -> Self {
        Self {
            callers: callers.into_iter().map(|uid| (uid, None)).collect(),
        }
    }

    /// Whether `uid` is a renewal helper's, so worth reading from.
    #[must_use]
    pub fn knows(&self, uid: u32) -> bool {
        self.callers.iter().any(|(known, _)| *known == uid)
    }

    /// Lets `uid` have a signature at `now`, a monotonic time, or refuses.
    /// A let-through counts against `uid`'s next second whether or not the
    /// TPM then signs, so a failing TPM is not asked more often either.
    ///
    /// # Errors
    ///
    /// [`Refusal::Caller`] or [`Refusal::Busy`].
    pub fn admit(&mut self, uid: u32, now: Duration) -> Result<(), Refusal> {
        let Some((_, at)) = self.callers.iter_mut().find(|(known, _)| *known == uid) else {
            return Err(Refusal::Caller);
        };
        if let Some(last) = *at
            && now.checked_sub(last).is_none_or(|gap| gap < MIN_INTERVAL)
        {
            return Err(Refusal::Busy);
        }
        *at = Some(now);
        Ok(())
    }
}

/// What signs a digest.
pub trait Signer {
    /// Signs `digest` and answers the `TPMT_SIGNATURE`.
    ///
    /// # Errors
    ///
    /// The TPM did not sign.
    fn sign(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, Error>;
}

/// The cluster key, loaded in a TPM.
#[derive(Debug)]
pub struct ClusterKey<T> {
    tpm: T,
    handle: u32,
    /// The key's public area.
    pub public: Public,
}

impl<T: Transport> Signer for ClusterKey<T> {
    fn sign(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, Error> {
        command::sign(&mut self.tpm, self.handle, digest)
    }
}

/// Why the cluster key could not be loaded.
#[derive(Debug)]
pub enum LoadError {
    /// The key file is not two `TPM2B`s.
    File,
    /// The key is not the cluster key's kind (its template's attributes).
    NotClusterKey,
    /// A TPM command failed.
    Tpm(Error),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File => f.write_str("the cluster key's file is malformed"),
            Self::NotClusterKey => f.write_str("the key is not a cluster key"),
            Self::Tpm(e) => write!(f, "TPM: {e}"),
        }
    }
}

/// Makes the EK, loads the cluster key from `file` (the key file's bytes)
/// under it, and flushes the EK, which the key no longer needs once
/// loaded. `nonce` is the EK policy session's caller nonce.
///
/// # Errors
///
/// See [`LoadError`].
pub fn load<T: Transport>(
    mut tpm: T,
    file: &[u8],
    nonce: &[u8; 16],
) -> Result<ClusterKey<T>, LoadError> {
    let created = decode_key(file).ok_or(LoadError::File)?;
    let template = Public::parse(&command::cluster_key_template()).map_err(|_| LoadError::File)?;
    let public = Public::parse(&created.public).map_err(|_| LoadError::File)?;
    if public.attributes != template.attributes
        || public.name_alg != template.name_alg
        || !public.auth_policy.is_empty()
        || public.p256_point().is_none()
        || !has_point(&public)
    {
        return Err(LoadError::NotClusterKey);
    }
    let ek = command::create_ek(&mut tpm).map_err(LoadError::Tpm)?;
    let loaded = command::load_under_ek(&mut tpm, ek.handle, &created, nonce);
    let flushed = command::flush(&mut tpm, ek.handle);
    let loaded = loaded.map_err(LoadError::Tpm)?;
    flushed.map_err(LoadError::Tpm)?;
    Ok(ClusterKey {
        tpm,
        handle: loaded.handle,
        public: loaded.public,
    })
}

/// A key with its point filled in, as the TPM makes it, not a template's
/// empty one.
fn has_point(public: &Public) -> bool {
    matches!(&public.key, tpm::Key::Ecc { x, y, .. } if !x.is_empty() && !y.is_empty())
}

/// Reads one request, as much of it as comes. `left` is the time the caller
/// still has, and `wait` sets how long the next read may take, so one that
/// sends a byte at a time gets no longer than one that sends nothing.
///
/// # Errors
///
/// The read failed or ran out of time.
pub fn read_request<S: std::io::Read>(
    stream: &mut S,
    mut left: impl FnMut() -> Option<Duration>,
    mut wait: impl FnMut(&S, Duration) -> std::io::Result<()>,
) -> std::io::Result<Vec<u8>> {
    let mut request = Vec::with_capacity(REQUEST);
    while request.len() < REQUEST {
        let Some(time) = left().filter(|t| !t.is_zero()) else {
            return Err(std::io::ErrorKind::TimedOut.into());
        };
        wait(stream, time)?;
        let mut buf = [0u8; REQUEST];
        let want = REQUEST.saturating_sub(request.len());
        let got = stream.read(buf.get_mut(..want).unwrap_or_default())?;
        if got == 0 {
            break;
        }
        request.extend_from_slice(buf.get(..got).unwrap_or_default());
    }
    Ok(request)
}

/// The answer to one request: the bytes to send back, and why it was
/// refused if it was. `uid` is the caller's, from `SO_PEERCRED`.
pub fn answer(
    request: &[u8],
    uid: u32,
    now: Duration,
    gate: &mut Gate,
    key: &mut impl Signer,
) -> (Vec<u8>, Option<Refusal>) {
    let refused = |why| (REFUSED.to_vec(), Some(why));
    let Ok(exporter) = <[u8; REQUEST]>::try_from(request) else {
        return refused(Refusal::Request);
    };
    if let Err(why) = gate.admit(uid, now) {
        return refused(why);
    }
    let Ok(signature) = key.sign(&renewal_digest(&exporter)) else {
        return refused(Refusal::Tpm);
    };
    let Ok(len) = u16::try_from(signature.len()) else {
        return refused(Refusal::Tpm);
    };
    if len == 0 || usize::from(len) > crate::wire::MAX_TPM_SIGNATURE {
        return refused(Refusal::Tpm);
    }
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(&signature);
    (out, None)
}

/// `nl-tpm --data PATH --callers UID[,UID...]`.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// `$DATA`.
    pub data: String,
    /// The renewal helpers' uids.
    pub callers: Vec<u32>,
}

/// Reads `nl-tpm`'s arguments, the program's name left out.
///
/// # Errors
///
/// What is wrong, for the service's output.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut data = None;
    let mut callers = None;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} takes a value"))?;
        match flag.as_str() {
            "--data" if data.is_none() => data = Some(value),
            "--callers" if callers.is_none() => {
                let mut uids = Vec::new();
                for part in value.split(',') {
                    let uid: u32 = part
                        .parse()
                        .map_err(|_| format!("--callers: `{part}` is not a uid"))?;
                    if uid == 0 || uids.contains(&uid) {
                        return Err(format!("--callers: uid {uid} is root or repeated"));
                    }
                    uids.push(uid);
                }
                callers = Some(uids);
            }
            _ => return Err(format!("unknown or repeated argument `{flag}`")),
        }
    }
    Ok(Args {
        data: data.ok_or("--data is missing")?,
        callers: callers.ok_or("--callers is missing")?,
    })
}

#[cfg(test)]
mod tests;
