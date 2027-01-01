//! TPM 2.0 commands the attested join sends (attested-join.md, "The TPM
//! code"): encoded here, sent through a [`Transport`] (the kernel's
//! resource manager, `/dev/tpmrm0`, on a machine; a socket to swtpm in
//! tests), and their responses decoded with the same bounds as every other
//! TPM structure.
//!
//! This part makes the EK from the TCG's template L-2 (ECC P-256), the AK
//! and the cluster key under it, reads the PCRs, quotes them and certifies
//! the cluster key. The EK's policy is PolicySecret on the endorsement
//! hierarchy, so every use of it as a parent runs through a fresh policy
//! session. ActivateCredential opens a credential the issuer made for the
//! AK; the issuer's MakeCredential comes with its checks.
//!
//! Every command uses the empty password of its hierarchy or key, as a
//! machine's TPM has it on first boot; the join sets no authorization
//! values.

use std::fmt;
use std::io;

use super::{
    ALG_ECC, ALG_ECDSA, ALG_NULL, ALG_RSA, ALG_SHA256, ECC_NIST_P256, Malformed, Public, Reader,
};
use super::{MAX_STRUCTURE, MAX_TPM2B, attr};

/// `TPM_ST_NO_SESSIONS`.
const ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS`.
const ST_SESSIONS: u16 = 0x8002;

/// `TPM_RH_OWNER`.
pub const RH_OWNER: u32 = 0x4000_0001;
/// `TPM_RH_ENDORSEMENT`.
pub const RH_ENDORSEMENT: u32 = 0x4000_000b;
/// `TPM_RH_NULL`.
const RH_NULL: u32 = 0x4000_0007;
/// `TPM_RS_PW`: the password session.
const RS_PW: u32 = 0x4000_0009;
/// `TPM_SE_POLICY`.
const SE_POLICY: u8 = 0x01;
/// `TPM_ALG_AES`.
const ALG_AES: u16 = 0x0006;
/// `TPM_ALG_CFB`.
const ALG_CFB: u16 = 0x0043;

const CC_ACTIVATE_CREDENTIAL: u32 = 0x0147;
const CC_CERTIFY: u32 = 0x0148;
const CC_NV_READ: u32 = 0x014e;
const CC_CREATE_PRIMARY: u32 = 0x0131;
const CC_POLICY_SECRET: u32 = 0x0151;
const CC_CREATE: u32 = 0x0153;
const CC_LOAD: u32 = 0x0157;
const CC_QUOTE: u32 = 0x0158;
const CC_FLUSH_CONTEXT: u32 = 0x0165;
const CC_NV_READ_PUBLIC: u32 = 0x0169;
const CC_START_AUTH_SESSION: u32 = 0x0176;
const CC_PCR_READ: u32 = 0x017e;

/// Standard TCG EK Credential Profile NV index for the RSA 2048 EK certificate.
pub const NV_EK_CERT_RSA_2048: u32 = 0x01c0_0002;
/// Standard TCG EK Credential Profile NV index for the ECC NIST P-256 EK certificate.
pub const NV_EK_CERT_ECC_P256: u32 = 0x01c0_000a;
/// `TPMA_NV_OWNERREAD`.
pub const TPMA_NV_OWNERREAD: u32 = 1 << 17;
/// `TPMA_NV_AUTHREAD`.
pub const TPMA_NV_AUTHREAD: u32 = 1 << 18;
/// Maximum EK certificate length read from NV (matches wire `MAX_EK_CERT`).
pub const MAX_EK_CERT: usize = crate::wire::MAX_EK_CERT;
/// Chunk size for `TPM2_NV_Read`: conservative across all hardware TPMs and swtpm.
const NV_READ_CHUNK: usize = 512;

/// How often a command asked to be sent again is sent again.
const RETRIES: usize = 3;

/// The most a response may be: a TPM's `MAX_RESPONSE_SIZE` is 4096 on
/// every TPM this targets.
pub const MAX_RESPONSE: usize = 4096;

/// The policy digest of the TCG's EK templates: PolicySecret on the
/// endorsement hierarchy (EK Credential Profile 2.0, B.3.3).
pub const EK_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// Sends one command and returns its whole response.
pub trait Transport {
    /// Sends `command` and reads the response.
    ///
    /// # Errors
    ///
    /// The channel failed.
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>>;
}

/// The kernel's TPM resource manager, `/dev/tpmrm0`: one write sends a
/// command, one read returns its whole response, and objects a process
/// leaves are flushed when it closes the file.
#[derive(Debug)]
pub struct Device(std::fs::File);

impl Device {
    /// The resource manager's device file.
    pub const PATH: &'static str = "/dev/tpmrm0";

    /// Opens `path` read-write.
    ///
    /// # Errors
    ///
    /// It cannot be opened.
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(Self)
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        (**self).exchange(command)
    }
}

impl Transport for Device {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        use std::io::{Read, Write};
        self.0.write_all(command)?;
        let mut response = vec![0u8; MAX_RESPONSE];
        let n = self.0.read(&mut response)?;
        response.truncate(n);
        Ok(response)
    }
}

/// Why a command did not give its result.
#[derive(Debug)]
pub enum Error {
    /// The channel to the TPM failed.
    Io(io::Error),
    /// The TPM answered with this response code.
    Tpm(u32),
    /// The response is not the command's.
    Malformed(Malformed),
    /// A command would be longer than a TPM takes.
    TooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "TPM: {e}"),
            Error::Tpm(rc) => write!(f, "TPM response code {rc:#x}"),
            Error::Malformed(m) => write!(f, "TPM response: {m}"),
            Error::TooLong => f.write_str("a TPM command too long to send"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Malformed> for Error {
    fn from(m: Malformed) -> Self {
        Error::Malformed(m)
    }
}

/// How a command's one authorized handle is authorized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Auth {
    /// The password session with an empty password.
    Password,
    /// A policy session that already holds the object's policy.
    Policy(u32),
}

fn sized(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::TooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Encodes a command: header, handles, the authorization area if `auth`,
/// and the parameters.
fn encode(code: u32, handles: &[u32], auth: Option<Auth>, params: &[u8]) -> Result<Vec<u8>, Error> {
    encode_auths(code, handles, auth.as_slice(), params)
}

/// [`encode`] with one session for each authorized handle, in order.
fn encode_auths(
    code: u32,
    handles: &[u32],
    auths: &[Auth],
    params: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    for h in handles {
        body.extend_from_slice(&h.to_be_bytes());
    }
    if !auths.is_empty() {
        // Each TPMS_AUTH_COMMAND: handle, empty nonce, attributes, empty
        // password or HMAC. A policy session ends with the command
        // (continueSession clear), so none is left open on the TPM.
        let mut area = Vec::new();
        for auth in auths {
            let handle = match auth {
                Auth::Password => RS_PW,
                Auth::Policy(h) => *h,
            };
            area.extend_from_slice(&handle.to_be_bytes());
            sized(&mut area, &[])?;
            area.push(0);
            sized(&mut area, &[])?;
        }
        let len = u32::try_from(area.len()).map_err(|_| Error::TooLong)?;
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(&area);
    }
    body.extend_from_slice(params);
    let tag = if !auths.is_empty() {
        ST_SESSIONS
    } else {
        ST_NO_SESSIONS
    };
    let size = body
        .len()
        .checked_add(10)
        .filter(|n| *n <= MAX_STRUCTURE.saturating_mul(2))
        .ok_or(Error::TooLong)?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(size)
            .map_err(|_| Error::TooLong)?
            .to_be_bytes(),
    );
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// A successful response's handles and parameters.
struct Response {
    bytes: Vec<u8>,
    /// Where the parameters start and end.
    params: (usize, usize),
    handles: Vec<u32>,
}

impl Response {
    fn params(&self) -> Reader<'_> {
        Reader::new(
            self.bytes
                .get(self.params.0..self.params.1)
                .unwrap_or_default(),
        )
    }
}

/// Sends a command and decodes its response's header: `handles` handles
/// come back, and with sessions a parameter size and the session's
/// acknowledgement follow.
fn call<T: Transport>(
    tpm: &mut T,
    command: &[u8],
    handles: usize,
    sessions: bool,
) -> Result<Response, Error> {
    call_n(tpm, command, handles, usize::from(sessions))
}

/// [`call`] for a command sent with `sessions` sessions.
fn call_n<T: Transport>(
    tpm: &mut T,
    command: &[u8],
    handles: usize,
    sessions: usize,
) -> Result<Response, Error> {
    let mut bytes = tpm.exchange(command).map_err(Error::Io)?;
    // TPM_RC_RETRY, TPM_RC_YIELDED and TPM_RC_TESTING ask for the same
    // command again; a few tries, then the code is the answer.
    for _ in 0..RETRIES {
        let rc = bytes
            .get(6..10)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes);
        if !matches!(rc, Some(0x922 | 0x908 | 0x90a)) {
            break;
        }
        bytes = tpm.exchange(command).map_err(Error::Io)?;
    }
    if bytes.len() > MAX_RESPONSE {
        return Err(Malformed::TooLong.into());
    }
    let mut r = Reader::new(&bytes);
    let tag = r.u16()?;
    let size = usize::try_from(r.u32()?).map_err(|_| Malformed::TooLong)?;
    if size != bytes.len() {
        return Err(Malformed::Value("response size").into());
    }
    let rc = r.u32()?;
    if rc != 0 {
        return Err(Error::Tpm(rc));
    }
    if tag
        != if sessions > 0 {
            ST_SESSIONS
        } else {
            ST_NO_SESSIONS
        }
    {
        return Err(Malformed::Value("response tag").into());
    }
    let mut got = Vec::with_capacity(handles);
    for _ in 0..handles {
        got.push(r.u32()?);
    }
    let start = bytes
        .len()
        .checked_sub(r.rest.len())
        .ok_or(Malformed::Short)?;
    if sessions == 0 {
        return Ok(Response {
            params: (start, bytes.len()),
            handles: got,
            bytes,
        });
    }
    let len = usize::try_from(r.u32()?).map_err(|_| Malformed::TooLong)?;
    let from = start.checked_add(4).ok_or(Malformed::TooLong)?;
    let to = from.checked_add(len).ok_or(Malformed::TooLong)?;
    // The acknowledgements after the parameters, one for each session
    // sent: a nonce, the attributes and an HMAC.
    let mut ack = Reader::new(bytes.get(to..).ok_or(Malformed::Short)?);
    for _ in 0..sessions {
        ack.sized(MAX_TPM2B)?;
        ack.u8()?;
        ack.sized(MAX_TPM2B)?;
    }
    ack.end()?;
    Ok(Response {
        params: (from, to),
        handles: got,
        bytes,
    })
}

/// The EK's template: the TCG's L-2, ECC P-256 (EK Credential Profile 2.0,
/// B.3.4), as a `TPMT_PUBLIC`.
#[must_use]
pub fn ek_template() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&ALG_ECC.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let attributes = attr::FIXED_TPM
        | attr::FIXED_PARENT
        | attr::SENSITIVE_DATA_ORIGIN
        | (1 << 7) // adminWithPolicy
        | attr::RESTRICTED
        | attr::DECRYPT;
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend_from_slice(&32u16.to_be_bytes());
    t.extend_from_slice(&EK_POLICY);
    for v in [ALG_AES, 128, ALG_CFB, ALG_NULL, ECC_NIST_P256, ALG_NULL] {
        t.extend_from_slice(&v.to_be_bytes());
    }
    // The unique field: x and y of 32 zero bytes each, as the template has.
    for _ in 0..2 {
        t.extend_from_slice(&32u16.to_be_bytes());
        t.extend_from_slice(&[0; 32]);
    }
    t
}

/// The RSA EK's template: the TCG's L-1, RSA 2048 (EK Credential Profile 2.0,
/// B.3.3), as a `TPMT_PUBLIC`.
#[must_use]
pub fn ek_rsa_template() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&ALG_RSA.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let attributes = attr::FIXED_TPM
        | attr::FIXED_PARENT
        | attr::SENSITIVE_DATA_ORIGIN
        | (1 << 7) // adminWithPolicy
        | attr::RESTRICTED
        | attr::DECRYPT;
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend_from_slice(&32u16.to_be_bytes());
    t.extend_from_slice(&EK_POLICY);
    // Symmetric: AES-128-CFB; scheme: NULL; keyBits: 2048; exponent: 0 (65537).
    for v in [ALG_AES, 128, ALG_CFB, ALG_NULL, 2048] {
        t.extend_from_slice(&v.to_be_bytes());
    }
    t.extend_from_slice(&0u32.to_be_bytes());
    // Unique: 256 zero bytes.
    t.extend_from_slice(&256u16.to_be_bytes());
    t.extend_from_slice(&[0u8; 256]);
    t
}

/// The AK's template: a restricted ECDSA P-256 signing key with SHA-256,
/// fixed to the TPM and made by it, used with the empty password
/// (attested-join.md, step 3).
#[must_use]
pub fn ak_template() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&ALG_ECC.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let attributes = attr::FIXED_TPM
        | attr::FIXED_PARENT
        | attr::SENSITIVE_DATA_ORIGIN
        | (1 << 6) // userWithAuth
        | attr::RESTRICTED
        | attr::SIGN;
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes());
    for v in [ALG_NULL, ALG_ECDSA, ALG_SHA256, ECC_NIST_P256, ALG_NULL] {
        t.extend_from_slice(&v.to_be_bytes());
    }
    t.extend_from_slice(&[0, 0, 0, 0]);
    t
}

/// The cluster key's template: an ECDSA P-256 signing key with SHA-256,
/// fixed to the TPM and made by it, that cannot decrypt and is not
/// restricted, so it signs a renewal's nonce (attested-join.md, step 5).
#[must_use]
pub fn cluster_key_template() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&ALG_ECC.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let attributes = attr::FIXED_TPM
        | attr::FIXED_PARENT
        | attr::SENSITIVE_DATA_ORIGIN
        | (1 << 6) // userWithAuth
        | attr::SIGN;
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes());
    for v in [ALG_NULL, ALG_ECDSA, ALG_SHA256, ECC_NIST_P256, ALG_NULL] {
        t.extend_from_slice(&v.to_be_bytes());
    }
    t.extend_from_slice(&[0, 0, 0, 0]);
    t
}

/// The parameters every create takes before its template: an empty
/// `TPM2B_SENSITIVE_CREATE` (no password, no data).
const EMPTY_SENSITIVE: [u8; 6] = [0, 4, 0, 0, 0, 0];

/// The selection of [`super::QUOTED_PCRS`] in the SHA-256 bank, as a
/// `TPML_PCR_SELECTION`.
fn quoted_selection() -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&1u32.to_be_bytes());
    s.extend_from_slice(&ALG_SHA256.to_be_bytes());
    s.push(3);
    let mut bitmap = [0u8; 3];
    for pcr in super::QUOTED_PCRS {
        if let Some(b) = bitmap.get_mut(usize::from(pcr / 8)) {
            *b |= 1 << (pcr % 8);
        }
    }
    s.extend_from_slice(&bitmap);
    s
}

/// A loaded object: its handle and its public area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// Its transient handle.
    pub handle: u32,
    /// Its public area.
    pub public: Public,
}

/// An object made under a parent: its private area, wrapped by the TPM and
/// useless off it, and its public area, both as the TPM gave them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    /// `TPM2B_PRIVATE`'s content.
    pub private: Vec<u8>,
    /// `TPM2B_PUBLIC`'s content.
    pub public: Vec<u8>,
}

/// Skips `TPM2B_CREATION_DATA`, `TPM2B_DIGEST` and `TPMT_TK_CREATION`,
/// which a create answers and nothing here uses.
fn skip_creation(r: &mut Reader<'_>) -> Result<(), Malformed> {
    r.sized(MAX_TPM2B)?;
    r.sized(MAX_TPM2B)?;
    r.u16()?;
    r.u32()?;
    r.sized(MAX_TPM2B)?;
    Ok(())
}

/// Makes the EK under the endorsement hierarchy from [`ek_template`].
/// Every TPM gives the same key for the same template, so this is the EK
/// its certificate names.
///
/// # Errors
///
/// See [`Error`].
pub fn create_ek<T: Transport>(tpm: &mut T) -> Result<Loaded, Error> {
    create_ek_from(tpm, &ek_template())
}

/// Makes the RSA 2048 EK under the endorsement hierarchy from
/// [`ek_rsa_template`].
///
/// # Errors
///
/// See [`Error`].
pub fn create_ek_rsa<T: Transport>(tpm: &mut T) -> Result<Loaded, Error> {
    create_ek_from(tpm, &ek_rsa_template())
}

fn create_ek_from<T: Transport>(tpm: &mut T, template: &[u8]) -> Result<Loaded, Error> {
    let mut params = EMPTY_SENSITIVE.to_vec();
    sized(&mut params, template)?;
    sized(&mut params, &[])?;
    params.extend_from_slice(&0u32.to_be_bytes());
    let command = encode(
        CC_CREATE_PRIMARY,
        &[RH_ENDORSEMENT],
        Some(Auth::Password),
        &params,
    )?;
    let response = call(tpm, &command, 1, true)?;
    let mut r = response.params();
    let public = Public::parse(r.sized(MAX_STRUCTURE)?)?;
    skip_creation(&mut r)?;
    r.sized(MAX_TPM2B)?;
    r.end()?;
    let handle = *response.handles.first().ok_or(Malformed::Short)?;
    Ok(Loaded { handle, public })
}

/// Starts a policy session and runs PolicySecret on the endorsement
/// hierarchy in it, which is the EK's policy. It ends with the next command
/// that uses it.
fn ek_session<T: Transport>(tpm: &mut T, nonce: &[u8; 16]) -> Result<u32, Error> {
    let mut params = Vec::new();
    sized(&mut params, nonce)?;
    sized(&mut params, &[])?;
    params.push(SE_POLICY);
    params.extend_from_slice(&ALG_NULL.to_be_bytes());
    params.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let command = encode(CC_START_AUTH_SESSION, &[RH_NULL, RH_NULL], None, &params)?;
    let response = call(tpm, &command, 1, false)?;
    let mut r = response.params();
    r.sized(MAX_TPM2B)?;
    r.end()?;
    let session = *response.handles.first().ok_or(Malformed::Short)?;

    let mut params = Vec::new();
    for _ in 0..3 {
        sized(&mut params, &[])?;
    }
    params.extend_from_slice(&0i32.to_be_bytes());
    let command = encode(
        CC_POLICY_SECRET,
        &[RH_ENDORSEMENT, session],
        Some(Auth::Password),
        &params,
    )?;
    let response = match call(tpm, &command, 0, true) {
        Ok(response) => response,
        Err(e) => {
            let _ = flush(tpm, session);
            return Err(e);
        }
    };
    // The timeout and the ticket, which nothing here keeps.
    let mut r = response.params();
    r.sized(MAX_TPM2B)?;
    r.u16()?;
    r.u32()?;
    r.sized(MAX_TPM2B)?;
    r.end()?;
    Ok(session)
}

/// Makes the AK under `ek` from [`ak_template`]. `nonce` is the policy
/// session's caller nonce, fresh for each call.
///
/// # Errors
///
/// See [`Error`].
pub fn create_ak<T: Transport>(tpm: &mut T, ek: u32, nonce: &[u8; 16]) -> Result<Created, Error> {
    create_under_ek(tpm, ek, &ak_template(), nonce)
}

/// Makes the cluster key under `ek` from [`cluster_key_template`].
///
/// # Errors
///
/// See [`Error`].
pub fn create_cluster_key<T: Transport>(
    tpm: &mut T,
    ek: u32,
    nonce: &[u8; 16],
) -> Result<Created, Error> {
    create_under_ek(tpm, ek, &cluster_key_template(), nonce)
}

fn create_under_ek<T: Transport>(
    tpm: &mut T,
    ek: u32,
    template: &[u8],
    nonce: &[u8; 16],
) -> Result<Created, Error> {
    let session = ek_session(tpm, nonce)?;
    let mut params = EMPTY_SENSITIVE.to_vec();
    sized(&mut params, template)?;
    sized(&mut params, &[])?;
    params.extend_from_slice(&0u32.to_be_bytes());
    let command = encode(CC_CREATE, &[ek], Some(Auth::Policy(session)), &params)?;
    let response = call(tpm, &command, 0, true)?;
    let mut r = response.params();
    let private = r.sized(MAX_STRUCTURE)?.to_vec();
    let public = r.sized(MAX_STRUCTURE)?.to_vec();
    skip_creation(&mut r)?;
    r.end()?;
    // It decodes; the issuer checks its attributes.
    Public::parse(&public)?;
    Ok(Created { private, public })
}

/// Loads `object`, made under `ek`, and returns its handle and public area.
///
/// # Errors
///
/// See [`Error`].
pub fn load_under_ek<T: Transport>(
    tpm: &mut T,
    ek: u32,
    object: &Created,
    nonce: &[u8; 16],
) -> Result<Loaded, Error> {
    let session = ek_session(tpm, nonce)?;
    let mut params = Vec::new();
    sized(&mut params, &object.private)?;
    sized(&mut params, &object.public)?;
    let command = encode(CC_LOAD, &[ek], Some(Auth::Policy(session)), &params)?;
    let response = call(tpm, &command, 1, true)?;
    let mut r = response.params();
    let name = r.sized(MAX_TPM2B)?.to_vec();
    r.end()?;
    let public = Public::parse(&object.public)?;
    if name.as_slice() != public.name().as_slice() {
        return Err(Malformed::Value("loaded object's name").into());
    }
    let handle = *response.handles.first().ok_or(Malformed::Short)?;
    Ok(Loaded { handle, public })
}

/// Reads PCRs 4, 11, 12 and 13 in the SHA-256 bank, in that order.
///
/// # Errors
///
/// See [`Error`]; a TPM that answers fewer or other PCRs is malformed.
pub fn read_quoted_pcrs<T: Transport>(tpm: &mut T) -> Result<[[u8; 32]; 4], Error> {
    let selection = quoted_selection();
    let command = encode(CC_PCR_READ, &[], None, &selection)?;
    let response = call(tpm, &command, 0, false)?;
    let mut r = response.params();
    r.u32()?;
    // The TPM answers what it read; it must be all four.
    let back = r.take(selection.len())?;
    if back != selection.as_slice() {
        return Err(Malformed::Value("PCRs read").into());
    }
    if r.u32()? != 4 {
        return Err(Malformed::Value("PCR count").into());
    }
    let mut out = [[0u8; 32]; 4];
    for value in &mut out {
        *value = r
            .sized(32)?
            .try_into()
            .map_err(|_| Malformed::Value("PCR length"))?;
    }
    r.end()?;
    Ok(out)
}

/// A quote's or certify's signed structure and signature, as the TPM gave
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quoted {
    /// The `TPMS_ATTEST` bytes.
    pub attest: Vec<u8>,
    /// The `TPMT_SIGNATURE` bytes.
    pub signature: Vec<u8>,
}

/// Quotes PCRs 4, 11, 12 and 13 with the AK at `ak`, over `qualifying`.
///
/// # Errors
///
/// See [`Error`].
pub fn quote<T: Transport>(tpm: &mut T, ak: u32, qualifying: &[u8]) -> Result<Quoted, Error> {
    let mut params = Vec::new();
    sized(&mut params, qualifying)?;
    params.extend_from_slice(&ALG_NULL.to_be_bytes());
    params.extend_from_slice(&quoted_selection());
    let command = encode(CC_QUOTE, &[ak], Some(Auth::Password), &params)?;
    let response = call(tpm, &command, 0, true)?;
    let mut r = response.params();
    let attest = r.sized(MAX_STRUCTURE)?.to_vec();
    let signature = r.rest.to_vec();
    super::Signature::parse(&signature)?;
    Ok(Quoted { attest, signature })
}

/// Certifies the object at `object` with the AK at `ak`, over
/// `qualifying`: the TPM says the object is in it, with the attributes
/// its public area has.
///
/// # Errors
///
/// See [`Error`].
pub fn certify<T: Transport>(
    tpm: &mut T,
    object: u32,
    ak: u32,
    qualifying: &[u8],
) -> Result<Quoted, Error> {
    let mut params = Vec::new();
    sized(&mut params, qualifying)?;
    params.extend_from_slice(&ALG_NULL.to_be_bytes());
    let command = encode_auths(
        CC_CERTIFY,
        &[object, ak],
        &[Auth::Password, Auth::Password],
        &params,
    )?;
    let response = call_n(tpm, &command, 0, 2)?;
    let mut r = response.params();
    let attest = r.sized(MAX_STRUCTURE)?.to_vec();
    let signature = r.rest.to_vec();
    super::Signature::parse(&signature)?;
    Ok(Quoted { attest, signature })
}

/// Opens the issuer's credential for the AK at `ak` with the EK at `ek`
/// (attested-join.md, step 5): only the TPM that holds both keys can, and
/// only for an AK whose name the issuer used. `blob` is the
/// `TPM2B_ID_OBJECT`'s content and `secret` the `TPM2B_ENCRYPTED_SECRET`'s.
///
/// # Errors
///
/// See [`Error`]; a credential for another AK or EK is the TPM's refusal.
pub fn activate_credential<T: Transport>(
    tpm: &mut T,
    ak: u32,
    ek: u32,
    blob: &[u8],
    secret: &[u8],
    nonce: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let session = ek_session(tpm, nonce)?;
    let mut params = Vec::new();
    sized(&mut params, blob)?;
    sized(&mut params, secret)?;
    let command = encode_auths(
        CC_ACTIVATE_CREDENTIAL,
        &[ak, ek],
        &[Auth::Password, Auth::Policy(session)],
        &params,
    )?;
    let response = call_n(tpm, &command, 0, 2)?;
    let mut r = response.params();
    let credential = r.sized(MAX_TPM2B)?.to_vec();
    r.end()?;
    Ok(credential)
}

/// Extends `pcr` in the SHA-256 bank with `digest`, as firmware and the
/// stub do. Nothing in a join extends a PCR: this is for tests that set a
/// software TPM up as a machine's would be.
///
/// # Errors
///
/// See [`Error`].
pub fn extend_pcr<T: Transport>(tpm: &mut T, pcr: u32, digest: &[u8; 32]) -> Result<(), Error> {
    const CC_PCR_EXTEND: u32 = 0x0182;
    let mut params = 1u32.to_be_bytes().to_vec();
    params.extend_from_slice(&ALG_SHA256.to_be_bytes());
    params.extend_from_slice(digest);
    let command = encode(CC_PCR_EXTEND, &[pcr], Some(Auth::Password), &params)?;
    let response = call(tpm, &command, 0, true)?;
    response.params().end()?;
    Ok(())
}

/// Signs `digest`, a SHA-256 the caller made, with the loaded unrestricted
/// signing key at `key` in its own scheme (the cluster key's ECDSA with
/// SHA-256), and answers the `TPMT_SIGNATURE` as the TPM gave it. The
/// ticket is the null one, which an unrestricted key takes.
///
/// # Errors
///
/// See [`Error`]; a signature that does not parse is malformed.
pub fn sign<T: Transport>(tpm: &mut T, key: u32, digest: &[u8; 32]) -> Result<Vec<u8>, Error> {
    const CC_SIGN: u32 = 0x015d;
    /// `TPM_ST_HASHCHECK`.
    const ST_HASHCHECK: u16 = 0x8024;
    let mut params = Vec::new();
    sized(&mut params, digest)?;
    // inScheme: TPM_ALG_NULL, the key's own.
    params.extend_from_slice(&ALG_NULL.to_be_bytes());
    // validation: TPMT_TK_HASHCHECK with TPM_RH_NULL and an empty digest.
    params.extend_from_slice(&ST_HASHCHECK.to_be_bytes());
    params.extend_from_slice(&RH_NULL.to_be_bytes());
    params.extend_from_slice(&0u16.to_be_bytes());
    let command = encode(CC_SIGN, &[key], Some(Auth::Password), &params)?;
    let response = call(tpm, &command, 0, true)?;
    let signature = response.params().rest.to_vec();
    super::Signature::parse(&signature)?;
    Ok(signature)
}

/// Decoded metadata of a TPM NV index from `TPM2_NV_ReadPublic`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvPublic {
    /// The NV index handle.
    pub index: u32,
    /// The name hash algorithm.
    pub name_alg: u16,
    /// `TPMA_NV` attribute flags.
    pub attributes: u32,
    /// Total stored byte length of the NV index.
    pub data_size: u16,
}

/// Reads an NV index's public area (`TPM2_NV_ReadPublic`).
///
/// # Errors
///
/// See [`Error`].
pub fn nv_read_public<T: Transport>(tpm: &mut T, index: u32) -> Result<NvPublic, Error> {
    let command = encode(CC_NV_READ_PUBLIC, &[index], None, &[])?;
    let response = call(tpm, &command, 0, false)?;
    let mut r = response.params();
    let pub_bytes = r.sized(MAX_STRUCTURE)?;
    // nvName (TPM2B_NAME), ignored here.
    r.sized(MAX_TPM2B)?;
    r.end()?;
    let mut np = Reader::new(pub_bytes);
    let nv_index = np.u32()?;
    let name_alg = np.u16()?;
    let attributes = np.u32()?;
    // authPolicy (TPM2B_DIGEST)
    np.sized(MAX_TPM2B)?;
    let data_size = np.u16()?;
    np.end()?;
    if nv_index != index {
        return Err(Malformed::Value("NV index").into());
    }
    Ok(NvPublic {
        index: nv_index,
        name_alg,
        attributes,
        data_size,
    })
}

/// Reads `size` bytes from NV `index` starting at `offset`, authorized by
/// `auth_handle` with an empty password (`TPM2_NV_Read`).
///
/// # Errors
///
/// See [`Error`].
pub fn nv_read<T: Transport>(
    tpm: &mut T,
    auth_handle: u32,
    index: u32,
    size: u16,
    offset: u16,
) -> Result<Vec<u8>, Error> {
    let mut params = Vec::with_capacity(4);
    params.extend_from_slice(&size.to_be_bytes());
    params.extend_from_slice(&offset.to_be_bytes());
    let command = encode(
        CC_NV_READ,
        &[auth_handle, index],
        Some(Auth::Password),
        &params,
    )?;
    let response = call(tpm, &command, 0, true)?;
    let mut r = response.params();
    let chunk = r.sized(MAX_TPM2B)?.to_vec();
    r.end()?;
    Ok(chunk)
}

/// Whether `rc` means an NV index does not exist or has not been written:
/// `TPM_RC_HANDLE` (0x8b with optional handle slot in bits 8..10) or
/// `TPM_RC_NV_UNINITIALIZED` (0x14a).
fn is_nv_absent(rc: u32) -> bool {
    rc == 0x014a || ((rc & 0x0000_00ff) == 0x8b && (rc & !0x07ff) == 0)
}

/// Reads an EK certificate from a standard TCG NV index (such as
/// [`NV_EK_CERT_ECC_P256`] or [`NV_EK_CERT_RSA_2048`]). Returns `Ok(None)`
/// when the NV index is absent, empty, uninitialized, or does not allow
/// owner/auth reads.
///
/// # Errors
///
/// See [`Error`]; an index larger than [`MAX_EK_CERT`] is [`Malformed::TooLong`].
pub fn read_ek_certificate<T: Transport>(
    tpm: &mut T,
    index: u32,
) -> Result<Option<Vec<u8>>, Error> {
    let info = match nv_read_public(tpm, index) {
        Ok(info) => info,
        Err(Error::Tpm(rc)) if is_nv_absent(rc) => return Ok(None),
        Err(e) => return Err(e),
    };
    let total = usize::from(info.data_size);
    if total == 0 {
        return Ok(None);
    }
    if total > MAX_EK_CERT {
        return Err(Malformed::TooLong.into());
    }
    let auth_handle = if info.attributes & TPMA_NV_OWNERREAD != 0 {
        RH_OWNER
    } else if info.attributes & TPMA_NV_AUTHREAD != 0 {
        index
    } else {
        return Ok(None);
    };
    let mut cert = Vec::with_capacity(total);
    while cert.len() < total {
        let remaining = total.saturating_sub(cert.len());
        let want = u16::try_from(remaining.min(NV_READ_CHUNK)).map_err(|_| Malformed::TooLong)?;
        let offset = u16::try_from(cert.len()).map_err(|_| Malformed::TooLong)?;
        let chunk = match nv_read(tpm, auth_handle, index, want, offset) {
            Ok(c) => c,
            Err(Error::Tpm(rc)) if is_nv_absent(rc) => return Ok(None),
            Err(e) => return Err(e),
        };
        if chunk.is_empty() || chunk.len() > remaining {
            return Err(Malformed::Value("NV read length").into());
        }
        cert.extend_from_slice(&chunk);
    }
    Ok(Some(cert))
}

/// Flushes a transient object or session.
///
/// # Errors
///
/// See [`Error`].
pub fn flush<T: Transport>(tpm: &mut T, handle: u32) -> Result<(), Error> {
    let command = encode(CC_FLUSH_CONTEXT, &[], None, &handle.to_be_bytes())?;
    let response = call(tpm, &command, 0, false)?;
    response.params().end()?;
    Ok(())
}

#[cfg(test)]
mod tests;
