//! TPM 2.0 PCR-bound key sealing and unsealing for the data partition
//! (S16, docs/components/data.md, docs/components/image.md).
//!
//! Speaks TPM 2.0 Library Part 3 directly over a [`TpmTransport`] (the kernel's
//! `/dev/tpmrm0` resource manager in production, or a deterministic emulator in
//! tests) with zero external crates and zero `unsafe`:
//!
//! - **Seal**: creates the deterministic ECC P-256 Storage Root Key (SRK) under
//!   `TPM_RH_OWNER`, reads the selected SHA-256 PCRs (`TPM2_PCR_Read`), runs a
//!   trial policy session (`TPM2_StartAuthSession(TPM_SE_TRIAL)` +
//!   `TPM2_PolicyPCR` + `TPM2_PolicyGetDigest`) to derive the exact 32-byte
//!   `authPolicy`, and seals the 64-byte volume key in a `TPM_ALG_KEYEDHASH`
//!   object (`TPM2_Create`) with `FIXED_TPM | FIXED_PARENT | ADMIN_WITH_POLICY`
//!   and **without** `USER_WITH_AUTH` so password auth cannot bypass the PCR
//!   policy.
//! - **Unseal**: recreates the SRK, loads the sealed blob (`TPM2_Load`), starts
//!   a live policy session (`TPM2_StartAuthSession(TPM_SE_POLICY)` +
//!   `TPM2_PolicyPCR` with empty digest so the TPM binds its *current* PCR
//!   bank), and executes `TPM2_Unseal`. Any change to a bound PCR causes the
//!   TPM to reject the unseal with `TPM_RC_POLICY_FAIL`, mapped to
//!   [`CryptError::PcrMismatch`].
//!
//! Every command and response buffer that touches raw key bytes is wiped with
//! [`crate::sealed::wipe`] before leaving scope, and every transient TPM handle
//! and session is flushed unconditionally.

use crate::data::crypt::{CryptError, VOLUME_KEY_LEN, VolumeKey};
use crate::sealed::wipe;

/// `TPM_ST_NO_SESSIONS`.
pub(crate) const ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS`.
pub(crate) const ST_SESSIONS: u16 = 0x8002;

/// `TPM_RH_OWNER`.
pub(crate) const RH_OWNER: u32 = 0x4000_0001;
/// `TPM_RH_NULL`.
pub(crate) const RH_NULL: u32 = 0x4000_0007;
/// `TPM_RS_PW`: password session.
pub(crate) const RS_PW: u32 = 0x4000_0009;

/// `TPM_SE_POLICY`: live policy authorization session.
pub(crate) const SE_POLICY: u8 = 0x01;
/// `TPM_SE_TRIAL`: trial session to compute an `authPolicy` digest.
pub(crate) const SE_TRIAL: u8 = 0x03;

/// `TPM_ALG_AES`.
pub(crate) const ALG_AES: u16 = 0x0006;
/// `TPM_ALG_KEYEDHASH`.
pub(crate) const ALG_KEYEDHASH: u16 = 0x0008;
/// `TPM_ALG_SHA256`.
pub(crate) const ALG_SHA256: u16 = 0x000b;
/// `TPM_ALG_NULL`.
pub(crate) const ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_ECC`.
pub(crate) const ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_CFB`.
pub(crate) const ALG_CFB: u16 = 0x0043;
/// `TPM_ECC_NIST_P256`.
pub(crate) const ECC_NIST_P256: u16 = 0x0003;

pub(crate) const CC_CREATE_PRIMARY: u32 = 0x0131;
pub(crate) const CC_CREATE: u32 = 0x0153;
pub(crate) const CC_LOAD: u32 = 0x0157;
pub(crate) const CC_UNSEAL: u32 = 0x015e;
pub(crate) const CC_FLUSH_CONTEXT: u32 = 0x0165;
pub(crate) const CC_START_AUTH_SESSION: u32 = 0x0176;
pub(crate) const CC_PCR_READ: u32 = 0x017e;
pub(crate) const CC_POLICY_PCR: u32 = 0x017f;
pub(crate) const CC_POLICY_GET_DIGEST: u32 = 0x0189;

/// `TPMA_OBJECT` bits.
pub(crate) const ATTR_FIXED_TPM: u32 = 1 << 1;
pub(crate) const ATTR_FIXED_PARENT: u32 = 1 << 4;
pub(crate) const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
pub(crate) const ATTR_USER_WITH_AUTH: u32 = 1 << 6;
pub(crate) const ATTR_ADMIN_WITH_POLICY: u32 = 1 << 7;
pub(crate) const ATTR_NO_DA: u32 = 1 << 10;
pub(crate) const ATTR_RESTRICTED: u32 = 1 << 16;
pub(crate) const ATTR_DECRYPT: u32 = 1 << 17;

/// `TPM_RC_POLICY_FAIL` (format-1 base `0x1d` | `0x80` = `0x9d`, typically
/// session 1 `0x099d`).
#[cfg(test)]
pub(crate) const RC_POLICY_FAIL_SESSION1: u32 = 0x0000_099d;

/// Maximum TPM response size (4 KiB across TCG PC Client TPM 2.0 devices).
pub(crate) const MAX_RESPONSE: usize = 4096;
/// Maximum size of a single `TPM2B_PUBLIC` or `TPM2B_PRIVATE` field in a
/// sealed blob.
pub(crate) const MAX_BLOB_PART: usize = 2048;
/// Maximum encoded size of a [`SealedKeyBlob`].
pub(crate) const MAX_SEALED_BLOB: usize = 4096 + 64;

/// Default measured-boot PCRs bound when sealing the data partition key:
/// - PCR 7: Secure Boot policy and authority
/// - PCR 11: Unified Kernel Image (UKI) measurement
/// - PCR 12: Kernel command line
/// - PCR 13: System extensions / addons
pub(crate) const DEFAULT_PCRS: &[u8] = &[7, 11, 12, 13];

/// Magic prefix for a serialized [`SealedKeyBlob`].
pub(crate) const SEALED_MAGIC: &[u8; 8] = b"NLSEAL1\0";
const SEALED_VERSION: u16 = 1;
const RETRIES: usize = 3;
const EIO: i32 = 5;
const EACCES: i32 = 13;

/// Selected SHA-256 PCR indices bound into the TPM sealing policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PcrPolicy {
    pcrs: Vec<u8>,
}

impl PcrPolicy {
    /// Default NineLives measured-boot PCR policy (`[7, 11, 12, 13]`).
    pub(crate) fn measured_boot() -> Self {
        Self {
            pcrs: DEFAULT_PCRS.to_vec(),
        }
    }

    /// Builds a validated PCR policy from `pcrs`. Rejects empty lists,
    /// indices `>= 24`, or duplicates.
    pub(crate) fn new(pcrs: &[u8]) -> Result<Self, CryptError> {
        if pcrs.is_empty() {
            return Err(CryptError::InvalidPolicy);
        }
        let mut sorted = Vec::with_capacity(pcrs.len());
        for &pcr in pcrs {
            if pcr >= 24 || sorted.contains(&pcr) {
                return Err(CryptError::InvalidPolicy);
            }
            sorted.push(pcr);
        }
        sorted.sort_unstable();
        Ok(Self { pcrs: sorted })
    }

    /// Sorted PCR indices.
    pub(crate) fn pcrs(&self) -> &[u8] {
        &self.pcrs
    }

    /// 24-bit bitmask of selected PCRs.
    pub(crate) fn mask(&self) -> u32 {
        let mut mask = 0u32;
        for &pcr in &self.pcrs {
            if let Some(bit) = 1u32.checked_shl(u32::from(pcr)) {
                mask |= bit;
            }
        }
        mask
    }

    /// Reconstructs a policy from a 24-bit mask.
    pub(crate) fn from_mask(mask: u32) -> Result<Self, CryptError> {
        if mask == 0 || (mask & !0x00ff_ffff) != 0 {
            return Err(CryptError::InvalidPolicy);
        }
        let mut pcrs = Vec::new();
        for pcr in 0u8..24 {
            if let Some(bit) = 1u32.checked_shl(u32::from(pcr))
                && (mask & bit) != 0
            {
                pcrs.push(pcr);
            }
        }
        Ok(Self { pcrs })
    }

    /// Wire-encoded `TPML_PCR_SELECTION` for the SHA-256 bank (10 bytes).
    pub(crate) fn selection_wire(&self) -> [u8; 10] {
        let mut out = [0u8; 10];
        let count = 1u32.to_be_bytes();
        let alg = ALG_SHA256.to_be_bytes();
        if let Some(dst) = out.get_mut(0..4) {
            dst.copy_from_slice(&count);
        }
        if let Some(dst) = out.get_mut(4..6) {
            dst.copy_from_slice(&alg);
        }
        if let Some(slot) = out.get_mut(6) {
            *slot = 3; // sizeofSelect = 3 bytes (24 PCRs)
        }
        for &pcr in &self.pcrs {
            let byte_idx = usize::from(pcr / 8);
            let bit = 1u8.checked_shl(u32::from(pcr % 8)).unwrap_or(0);
            if let Some(slot) = out.get_mut(7usize.saturating_add(byte_idx)) {
                *slot |= bit;
            }
        }
        out
    }
}

/// Self-describing TPM 2.0 sealed key blob stored in the LUKS2 token area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SealedKeyBlob {
    /// PCR bank algorithm (must be [`ALG_SHA256`]).
    pub(crate) pcr_bank: u16,
    /// Bitmask of bound PCRs (`0..24`).
    pub(crate) pcr_mask: u32,
    /// Minimum image version floor metadata (0 if unset; S13 rollback tracking).
    pub(crate) min_version: u32,
    /// `TPM2B_PUBLIC` content returned by `TPM2_Create`.
    pub(crate) public: Vec<u8>,
    /// `TPM2B_PRIVATE` content returned by `TPM2_Create`.
    pub(crate) private: Vec<u8>,
}

impl SealedKeyBlob {
    /// Serializes into the `NLSEAL1\0` wire format.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, CryptError> {
        if self.pcr_bank != ALG_SHA256
            || self.pcr_mask == 0
            || (self.pcr_mask & !0x00ff_ffff) != 0
            || self.public.is_empty()
            || self.private.is_empty()
            || self.public.len() > MAX_BLOB_PART
            || self.private.len() > MAX_BLOB_PART
        {
            return Err(CryptError::CorruptedToken);
        }
        let pub_len = u16::try_from(self.public.len()).map_err(|_| CryptError::CorruptedToken)?;
        let priv_len = u16::try_from(self.private.len()).map_err(|_| CryptError::CorruptedToken)?;
        let total = 8usize
            .saturating_add(2)
            .saturating_add(2)
            .saturating_add(4)
            .saturating_add(4)
            .saturating_add(2)
            .saturating_add(self.public.len())
            .saturating_add(2)
            .saturating_add(self.private.len());
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(SEALED_MAGIC);
        out.extend_from_slice(&SEALED_VERSION.to_be_bytes());
        out.extend_from_slice(&self.pcr_bank.to_be_bytes());
        out.extend_from_slice(&self.pcr_mask.to_be_bytes());
        out.extend_from_slice(&self.min_version.to_be_bytes());
        out.extend_from_slice(&pub_len.to_be_bytes());
        out.extend_from_slice(&self.public);
        out.extend_from_slice(&priv_len.to_be_bytes());
        out.extend_from_slice(&self.private);
        Ok(out)
    }

    /// Parses and strictly validates an `NLSEAL1\0` wire blob.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CryptError> {
        if bytes.len() > MAX_SEALED_BLOB {
            return Err(CryptError::CorruptedToken);
        }
        let mut r = Reader(bytes);
        if r.take(8).map_err(|_| CryptError::CorruptedToken)? != SEALED_MAGIC {
            return Err(CryptError::CorruptedToken);
        }
        let version = r.u16().map_err(|_| CryptError::CorruptedToken)?;
        if version != SEALED_VERSION {
            return Err(CryptError::CorruptedToken);
        }
        let pcr_bank = r.u16().map_err(|_| CryptError::CorruptedToken)?;
        if pcr_bank != ALG_SHA256 {
            return Err(CryptError::CorruptedToken);
        }
        let pcr_mask = r.u32().map_err(|_| CryptError::CorruptedToken)?;
        PcrPolicy::from_mask(pcr_mask).map_err(|_| CryptError::CorruptedToken)?;
        let min_version = r.u32().map_err(|_| CryptError::CorruptedToken)?;
        let public = r
            .sized(MAX_BLOB_PART)
            .map_err(|_| CryptError::CorruptedToken)?
            .to_vec();
        let private = r
            .sized(MAX_BLOB_PART)
            .map_err(|_| CryptError::CorruptedToken)?
            .to_vec();
        if public.is_empty() || private.is_empty() || !r.0.is_empty() {
            return Err(CryptError::CorruptedToken);
        }
        Ok(Self {
            pcr_bank,
            pcr_mask,
            min_version,
            public,
            private,
        })
    }

    /// Encodes the blob as lowercase hex for LUKS2 JSON token storage.
    pub(crate) fn to_hex(&self) -> Result<String, CryptError> {
        Ok(encode_hex(&self.encode()?))
    }

    /// Decodes a hex-encoded blob from a LUKS2 JSON token.
    pub(crate) fn from_hex(hex: &str) -> Result<Self, CryptError> {
        let bytes = decode_hex(hex).ok_or(CryptError::CorruptedToken)?;
        Self::decode(&bytes)
    }
}

/// Low-level transport error when talking to `/dev/tpmrm0` or an emulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TpmTransportError {
    /// No TPM device is present on this machine.
    Absent,
    /// OS I/O error with errno.
    Io(i32),
}

/// Low-level byte-exchange transport to a TPM 2.0 device.
pub(crate) trait TpmTransport {
    /// Whether the TPM device is reachable.
    fn is_available(&mut self) -> bool;
    /// Sends one complete TPM 2.0 command frame and returns the complete
    /// response frame.
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmTransportError>;
}

/// High-level TPM 2.0 sealing/unsealing abstraction used by `data::crypt`.
pub(crate) trait TpmSealer {
    /// Whether a TPM 2.0 device is present and usable.
    fn is_available(&mut self) -> bool;
    /// Seals `key` to the TPM bound to `policy`'s current PCR values.
    fn seal(&mut self, key: &VolumeKey, policy: &PcrPolicy) -> Result<SealedKeyBlob, CryptError>;
    /// Unseals `blob` from the TPM verifying `policy`'s current PCR values.
    fn unseal(&mut self, blob: &SealedKeyBlob, policy: &PcrPolicy)
    -> Result<VolumeKey, CryptError>;
}

/// Real TPM 2.0 sealer speaking Library Part 3 commands over `T`.
pub(crate) struct Tpm2Sealer<T: TpmTransport> {
    transport: T,
    nonce_counter: u64,
}

impl<T: TpmTransport> Tpm2Sealer<T> {
    pub(crate) fn new(transport: T) -> Self {
        Self {
            transport,
            nonce_counter: 1,
        }
    }

    fn next_nonce(&mut self) -> [u8; 16] {
        let n = self.nonce_counter;
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let digest = sha256(&n.to_be_bytes());
        let mut out = [0u8; 16];
        if let Some(src) = digest.get(..16) {
            out.copy_from_slice(src);
        }
        out
    }

    fn create_srk(&mut self) -> Result<u32, TpmCallError> {
        let template = srk_template();
        let mut params = EMPTY_SENSITIVE.to_vec();
        sized(&mut params, &template)?;
        sized(&mut params, &[])?;
        params.extend_from_slice(&0u32.to_be_bytes());
        let cmd = encode_command(
            CC_CREATE_PRIMARY,
            &[RH_OWNER],
            Some(Auth::Password),
            &params,
        )?;
        let resp = self.call(&cmd, 1, true)?;
        resp.handles.first().copied().ok_or(TpmCallError::Malformed)
    }

    fn pcr_read(&mut self, policy: &PcrPolicy) -> Result<Vec<[u8; 32]>, TpmCallError> {
        let selection = policy.selection_wire();
        let cmd = encode_command(CC_PCR_READ, &[], None, &selection)?;
        let resp = self.call(&cmd, 0, false)?;
        let mut r = resp.params();
        let _update_counter = r.u32()?;
        let back = r.take(selection.len())?;
        if back != selection.as_slice() {
            return Err(TpmCallError::Malformed);
        }
        let count = usize::try_from(r.u32()?).map_err(|_| TpmCallError::Malformed)?;
        if count != policy.pcrs().len() {
            return Err(TpmCallError::Malformed);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let bytes = r.sized(32)?;
            let digest: [u8; 32] = bytes.try_into().map_err(|_| TpmCallError::Malformed)?;
            out.push(digest);
        }
        r.end()?;
        Ok(out)
    }

    fn start_policy_session(&mut self, session_type: u8) -> Result<u32, TpmCallError> {
        let nonce = self.next_nonce();
        let mut params = Vec::with_capacity(32);
        sized(&mut params, &nonce)?;
        sized(&mut params, &[])?;
        params.push(session_type);
        params.extend_from_slice(&ALG_NULL.to_be_bytes());
        params.extend_from_slice(&ALG_SHA256.to_be_bytes());
        let cmd = encode_command(CC_START_AUTH_SESSION, &[RH_NULL, RH_NULL], None, &params)?;
        let resp = self.call(&cmd, 1, false)?;
        let mut r = resp.params();
        let _tpm_nonce = r.sized(MAX_BLOB_PART)?;
        r.end()?;
        resp.handles.first().copied().ok_or(TpmCallError::Malformed)
    }

    fn policy_pcr(
        &mut self,
        session: u32,
        pcr_digest: &[u8],
        policy: &PcrPolicy,
    ) -> Result<(), TpmCallError> {
        let mut params =
            Vec::with_capacity(2usize.saturating_add(pcr_digest.len()).saturating_add(10));
        sized(&mut params, pcr_digest)?;
        params.extend_from_slice(&policy.selection_wire());
        let cmd = encode_command(CC_POLICY_PCR, &[session], None, &params)?;
        let resp = self.call(&cmd, 0, false)?;
        resp.params().end()?;
        Ok(())
    }

    fn policy_get_digest(&mut self, session: u32) -> Result<[u8; 32], TpmCallError> {
        let cmd = encode_command(CC_POLICY_GET_DIGEST, &[session], None, &[])?;
        let resp = self.call(&cmd, 0, false)?;
        let mut r = resp.params();
        let digest = r.sized(32)?;
        r.end()?;
        digest.try_into().map_err(|_| TpmCallError::Malformed)
    }

    fn create_sealed(
        &mut self,
        srk: u32,
        key: &VolumeKey,
        auth_policy: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), TpmCallError> {
        let mut sensitive = Vec::with_capacity(4usize.saturating_add(VOLUME_KEY_LEN));
        // userAuth = empty
        sized(&mut sensitive, &[])?;
        // data = volume key bytes
        sized(&mut sensitive, key.as_bytes())?;

        let template = sealed_data_template(auth_policy);
        let mut params = Vec::with_capacity(
            sensitive
                .len()
                .saturating_add(template.len())
                .saturating_add(16),
        );
        sized(&mut params, &sensitive)?;
        wipe(&mut sensitive);
        sized(&mut params, &template)?;
        // outsideInfo = empty, creationPCR = 0 selections
        sized(&mut params, &[])?;
        params.extend_from_slice(&0u32.to_be_bytes());

        let cmd_res = encode_command(CC_CREATE, &[srk], Some(Auth::Password), &params);
        wipe(&mut params);
        let mut cmd = cmd_res?;
        let resp_res = self.call(&cmd, 0, true);
        wipe(&mut cmd);
        let resp = resp_res?;

        let mut r = resp.params();
        let private = r.sized(MAX_BLOB_PART)?.to_vec();
        let public = r.sized(MAX_BLOB_PART)?.to_vec();
        // Remaining creationData / creationHash / creationTicket are ignored.
        if private.is_empty() || public.is_empty() {
            return Err(TpmCallError::Malformed);
        }
        Ok((public, private))
    }

    fn load_object(&mut self, srk: u32, blob: &SealedKeyBlob) -> Result<u32, TpmCallError> {
        let mut params = Vec::with_capacity(
            blob.private
                .len()
                .saturating_add(blob.public.len())
                .saturating_add(4),
        );
        sized(&mut params, &blob.private)?;
        sized(&mut params, &blob.public)?;
        let cmd = encode_command(CC_LOAD, &[srk], Some(Auth::Password), &params)?;
        let resp = self.call(&cmd, 1, true)?;
        resp.handles.first().copied().ok_or(TpmCallError::Malformed)
    }

    fn unseal_object(&mut self, handle: u32, session: u32) -> Result<VolumeKey, TpmCallError> {
        let cmd = encode_command(CC_UNSEAL, &[handle], Some(Auth::Policy(session)), &[])?;
        let mut resp = self.call(&cmd, 0, true)?;
        let parsed = (|| -> Result<VolumeKey, TpmCallError> {
            let mut r = resp.params();
            let raw = r.sized(VOLUME_KEY_LEN)?;
            r.end()?;
            let arr: [u8; VOLUME_KEY_LEN] = raw.try_into().map_err(|_| TpmCallError::Malformed)?;
            VolumeKey::from_bytes(arr).map_err(|_| TpmCallError::Malformed)
        })();
        wipe(&mut resp.bytes);
        parsed
    }

    fn flush(&mut self, handle: u32) {
        if let Ok(cmd) = encode_command(CC_FLUSH_CONTEXT, &[], None, &handle.to_be_bytes()) {
            let _ = self.call(&cmd, 0, false);
        }
    }

    fn call(
        &mut self,
        command: &[u8],
        handles: usize,
        sessions: bool,
    ) -> Result<Response, TpmCallError> {
        let mut bytes = self.transport.exchange(command)?;
        for _ in 0..RETRIES {
            let rc = bytes
                .get(6..10)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_be_bytes);
            if !matches!(rc, Some(0x922 | 0x908 | 0x90a)) {
                break;
            }
            bytes = self.transport.exchange(command)?;
        }
        if bytes.len() > MAX_RESPONSE {
            wipe(&mut bytes);
            return Err(TpmCallError::Malformed);
        }
        let mut r = Reader(&bytes);
        let tag = r.u16()?;
        let size = usize::try_from(r.u32()?).map_err(|_| TpmCallError::Malformed)?;
        if size != bytes.len() {
            wipe(&mut bytes);
            return Err(TpmCallError::Malformed);
        }
        let rc = r.u32()?;
        if rc != 0 {
            wipe(&mut bytes);
            return Err(TpmCallError::Tpm(rc));
        }
        let expected_tag = if sessions {
            ST_SESSIONS
        } else {
            ST_NO_SESSIONS
        };
        if tag != expected_tag {
            wipe(&mut bytes);
            return Err(TpmCallError::Malformed);
        }
        let mut got_handles = Vec::with_capacity(handles);
        for _ in 0..handles {
            got_handles.push(r.u32()?);
        }
        let start = bytes
            .len()
            .checked_sub(r.0.len())
            .ok_or(TpmCallError::Malformed)?;
        if !sessions {
            return Ok(Response {
                params: (start, bytes.len()),
                handles: got_handles,
                bytes,
            });
        }
        let len = usize::try_from(r.u32()?).map_err(|_| TpmCallError::Malformed)?;
        let from = start.checked_add(4).ok_or(TpmCallError::Malformed)?;
        let to = from.checked_add(len).ok_or(TpmCallError::Malformed)?;
        let ack_bytes = bytes.get(to..).ok_or(TpmCallError::Malformed)?;
        let mut ack = Reader(ack_bytes);
        let _nonce = ack.sized(MAX_BLOB_PART)?;
        let _attrs = ack.u8()?;
        let _hmac = ack.sized(MAX_BLOB_PART)?;
        ack.end()?;
        Ok(Response {
            params: (from, to),
            handles: got_handles,
            bytes,
        })
    }
}

impl<T: TpmTransport> TpmSealer for Tpm2Sealer<T> {
    fn is_available(&mut self) -> bool {
        self.transport.is_available()
    }

    fn seal(&mut self, key: &VolumeKey, policy: &PcrPolicy) -> Result<SealedKeyBlob, CryptError> {
        if !self.transport.is_available() {
            return Err(CryptError::TpmUnavailable);
        }
        let pcr_values = self.pcr_read(policy).map_err(|e| e.into_seal_error())?;
        let mut concat = Vec::with_capacity(pcr_values.len().saturating_mul(32));
        for v in &pcr_values {
            concat.extend_from_slice(v);
        }
        let pcr_digest = sha256(&concat);

        let trial = self
            .start_policy_session(SE_TRIAL)
            .map_err(|e| e.into_seal_error())?;
        let auth_policy = match self
            .policy_pcr(trial, &pcr_digest, policy)
            .and_then(|()| self.policy_get_digest(trial))
        {
            Ok(d) => {
                self.flush(trial);
                d
            }
            Err(e) => {
                self.flush(trial);
                return Err(e.into_seal_error());
            }
        };

        let srk = self.create_srk().map_err(|e| e.into_seal_error())?;
        let created = self.create_sealed(srk, key, &auth_policy);
        self.flush(srk);
        let (public, private) = created.map_err(|e| e.into_seal_error())?;

        Ok(SealedKeyBlob {
            pcr_bank: ALG_SHA256,
            pcr_mask: policy.mask(),
            min_version: 0,
            public,
            private,
        })
    }

    fn unseal(
        &mut self,
        blob: &SealedKeyBlob,
        policy: &PcrPolicy,
    ) -> Result<VolumeKey, CryptError> {
        if blob.pcr_bank != ALG_SHA256 || blob.pcr_mask != policy.mask() {
            return Err(CryptError::PcrMismatch);
        }
        if !self.transport.is_available() {
            return Err(CryptError::TpmUnavailable);
        }
        let srk = self.create_srk().map_err(|e| e.into_unseal_error())?;
        let loaded = match self.load_object(srk, blob) {
            Ok(h) => h,
            Err(e) => {
                self.flush(srk);
                return Err(e.into_unseal_error());
            }
        };
        let session = match self.start_policy_session(SE_POLICY) {
            Ok(s) => s,
            Err(e) => {
                self.flush(loaded);
                self.flush(srk);
                return Err(e.into_unseal_error());
            }
        };
        // Empty digest instructs the TPM to hash its *current* PCR values into
        // the policy session, so any boot-state divergence fails TPM2_Unseal.
        let unsealed = self
            .policy_pcr(session, &[], policy)
            .and_then(|()| self.unseal_object(loaded, session));
        self.flush(session);
        self.flush(loaded);
        self.flush(srk);
        unsealed.map_err(|e| e.into_unseal_error())
    }
}

/// Whether a TPM 2.0 response code indicates a PCR policy authorization failure.
pub(crate) fn is_policy_fail(rc: u32) -> bool {
    // Format-1 response codes have bit 7 set (`0x80`); bits 0..6 carry the
    // error number:
    // - `0x1d` (`0x9d` with FMT1): `TPM_RC_POLICY_FAIL`
    // - `0x0e` (`0x8e` with FMT1): `TPM_RC_AUTH_FAIL`
    // - `0x1c` (`0x9c` with FMT1): `TPM_RC_POLICY_CC`
    // Format-0 `TPM_RC_PCR_CHANGED` is `0x127`.
    if rc == 0x0127 {
        return true;
    }
    if (rc & 0x80) != 0 {
        let code = rc & 0x7f;
        return matches!(code, 0x1d | 0x0e | 0x1c);
    }
    false
}

#[derive(Clone, Copy, Debug)]
enum TpmCallError {
    Absent,
    Io(i32),
    Tpm(u32),
    Malformed,
}

impl From<TpmTransportError> for TpmCallError {
    fn from(e: TpmTransportError) -> Self {
        match e {
            TpmTransportError::Absent => Self::Absent,
            TpmTransportError::Io(errno) => Self::Io(errno),
        }
    }
}

impl TpmCallError {
    fn into_seal_error(self) -> CryptError {
        match self {
            Self::Absent => CryptError::TpmUnavailable,
            Self::Io(errno) => CryptError::SealFailed(errno),
            Self::Tpm(_) | Self::Malformed => CryptError::SealFailed(EIO),
        }
    }

    fn into_unseal_error(self) -> CryptError {
        match self {
            Self::Absent => CryptError::TpmUnavailable,
            Self::Io(errno) => CryptError::UnsealFailed(errno),
            Self::Tpm(rc) if is_policy_fail(rc) => CryptError::PcrMismatch,
            Self::Tpm(_) => CryptError::UnsealFailed(EACCES),
            Self::Malformed => CryptError::UnsealFailed(EIO),
        }
    }
}

/// TCG SRK ECC NIST P-256 `TPMT_PUBLIC` template under `TPM_RH_OWNER`.
pub(crate) fn srk_template() -> Vec<u8> {
    let mut t = Vec::with_capacity(96);
    t.extend_from_slice(&ALG_ECC.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let attrs = ATTR_FIXED_TPM
        | ATTR_FIXED_PARENT
        | ATTR_SENSITIVE_DATA_ORIGIN
        | ATTR_USER_WITH_AUTH
        | ATTR_NO_DA
        | ATTR_RESTRICTED
        | ATTR_DECRYPT;
    t.extend_from_slice(&attrs.to_be_bytes());
    // authPolicy = empty
    t.extend_from_slice(&0u16.to_be_bytes());
    for v in [ALG_AES, 128, ALG_CFB, ALG_NULL, ECC_NIST_P256, ALG_NULL] {
        t.extend_from_slice(&v.to_be_bytes());
    }
    // unique.ecc: x and y of 32 zero bytes each
    for _ in 0..2 {
        t.extend_from_slice(&32u16.to_be_bytes());
        t.extend_from_slice(&[0u8; 32]);
    }
    t
}

/// `TPM_ALG_KEYEDHASH` sealed-data `TPMT_PUBLIC` template bound exclusively to
/// `auth_policy` (`USER_WITH_AUTH` is intentionally NOT set).
pub(crate) fn sealed_data_template(auth_policy: &[u8; 32]) -> Vec<u8> {
    let mut t = Vec::with_capacity(48);
    t.extend_from_slice(&ALG_KEYEDHASH.to_be_bytes());
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    let attrs = ATTR_FIXED_TPM | ATTR_FIXED_PARENT | ATTR_ADMIN_WITH_POLICY | ATTR_NO_DA;
    t.extend_from_slice(&attrs.to_be_bytes());
    t.extend_from_slice(&32u16.to_be_bytes());
    t.extend_from_slice(auth_policy);
    // parameters.keyedHashDetail.scheme = TPM_ALG_NULL
    t.extend_from_slice(&ALG_NULL.to_be_bytes());
    // unique.keyedHash = empty
    t.extend_from_slice(&0u16.to_be_bytes());
    t
}

const EMPTY_SENSITIVE: [u8; 6] = [0, 4, 0, 0, 0, 0];

#[derive(Clone, Copy)]
enum Auth {
    Password,
    Policy(u32),
}

fn sized(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TpmCallError> {
    let len = u16::try_from(bytes.len()).map_err(|_| TpmCallError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_command(
    code: u32,
    handles: &[u32],
    auth: Option<Auth>,
    params: &[u8],
) -> Result<Vec<u8>, TpmCallError> {
    let mut body = Vec::new();
    for h in handles {
        body.extend_from_slice(&h.to_be_bytes());
    }
    if let Some(auth) = auth {
        let mut area = Vec::with_capacity(16);
        let handle = match auth {
            Auth::Password => RS_PW,
            Auth::Policy(h) => h,
        };
        area.extend_from_slice(&handle.to_be_bytes());
        sized(&mut area, &[])?;
        area.push(0); // sessionAttributes: continueSession = 0
        sized(&mut area, &[])?;
        let area_len = u32::try_from(area.len()).map_err(|_| TpmCallError::Malformed)?;
        body.extend_from_slice(&area_len.to_be_bytes());
        body.extend_from_slice(&area);
    }
    body.extend_from_slice(params);
    let tag = if auth.is_some() {
        ST_SESSIONS
    } else {
        ST_NO_SESSIONS
    };
    let size = body
        .len()
        .checked_add(10)
        .filter(|n| *n <= MAX_RESPONSE)
        .ok_or(TpmCallError::Malformed)?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(size)
            .map_err(|_| TpmCallError::Malformed)?
            .to_be_bytes(),
    );
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

struct Response {
    bytes: Vec<u8>,
    params: (usize, usize),
    handles: Vec<u32>,
}

impl Response {
    fn params(&self) -> Reader<'_> {
        Reader(
            self.bytes
                .get(self.params.0..self.params.1)
                .unwrap_or_default(),
        )
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TpmCallError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(TpmCallError::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, TpmCallError> {
        let b = self.take(1)?;
        b.first().copied().ok_or(TpmCallError::Malformed)
    }

    fn u16(&mut self) -> Result<u16, TpmCallError> {
        let arr: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| TpmCallError::Malformed)?;
        Ok(u16::from_be_bytes(arr))
    }

    fn u32(&mut self) -> Result<u32, TpmCallError> {
        let arr: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| TpmCallError::Malformed)?;
        Ok(u32::from_be_bytes(arr))
    }

    fn sized(&mut self, max: usize) -> Result<&'a [u8], TpmCallError> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(TpmCallError::Malformed);
        }
        self.take(len)
    }

    fn end(&self) -> Result<(), TpmCallError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(TpmCallError::Malformed)
        }
    }
}

/// Lowercase hex encoding.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            out.push(char::from(
                *DIGITS.get(usize::from(nibble)).unwrap_or(&b'0'),
            ));
        }
    }
    out
}

/// Strict hex decoding (even length, ASCII hex digits only).
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
            b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
            _ => None,
        }
    };
    let mut i = 0usize;
    while let (Some(&hi), Some(&lo)) = (bytes.get(i), bytes.get(i.saturating_add(1))) {
        out.push((nibble(hi)? << 4) | nibble(lo)?);
        i = i.saturating_add(2);
    }
    Some(out)
}

/// FIPS 180-4 SHA-256 (pure Rust, zero external crates, zero `unsafe`).
///
/// Used for both LUKS2 binary header checksums and TPM 2.0 `PolicyPCR` digests.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut offset = 0usize;
    while let Some(block) = padded.get(offset..offset.saturating_add(64)) {
        let mut w = [0u32; 64];
        for i in 0usize..16 {
            let at = i.saturating_mul(4);
            let word = block
                .get(at..at.saturating_add(4))
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(0, u32::from_be_bytes);
            if let Some(slot) = w.get_mut(i) {
                *slot = word;
            }
        }
        for i in 16usize..64 {
            let w15 = w.get(i.saturating_sub(15)).copied().unwrap_or(0);
            let w2 = w.get(i.saturating_sub(2)).copied().unwrap_or(0);
            let w16 = w.get(i.saturating_sub(16)).copied().unwrap_or(0);
            let w7 = w.get(i.saturating_sub(7)).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let ki = K.get(i).copied().unwrap_or(0);
            let wi = w.get(i).copied().unwrap_or(0);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        let add = [a, b, c, d, e, f, g, hh];
        for (dst, val) in h.iter_mut().zip(add) {
            *dst = dst.wrapping_add(val);
        }
        offset = offset.saturating_add(64);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let at = i.saturating_mul(4);
        if let Some(dst) = out.get_mut(at..at.saturating_add(4)) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests;
