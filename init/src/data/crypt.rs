//! S16 encryption at rest for the machine's data partition (`ninelives-data`,
//! mounted at `/var/lib/ninelives`; docs/components/data.md, ADR 0037).
//!
//! Orchestrates LUKS2 (`aes-xts-plain64`, 512-bit key / 256-bit effective AES,
//! 4096-byte sectors, Argon2id PBKDF, optional `hmac-sha256` integrity per ADR
//! 0037) provisioning, TPM 2.0 PCR-bound key sealing and unsealing, memory
//! zeroization, and S25 cryptographic wipe:
//!
//! - **First boot** (blank or explicitly marked data partition): generates a
//!   fresh 64-byte CSPRNG volume key, seals it to the machine's TPM 2.0 bound
//!   to the configured PCR policy (default `[7, 11, 12, 13]`), formats the
//!   LUKS2 container storing the sealed blob as a LUKS2 token, unlocks the
//!   mapping (`nl-data`), immediately zeroizes the key in memory, and formats
//!   the hardened ext4 filesystem inside the decrypted mapping.
//! - **Subsequent boots** (valid LUKS2 header): reads the sealed token from the
//!   LUKS2 header, unseals the key from TPM 2.0 (hard-failing on any PCR
//!   mismatch), unlocks `nl-data`, immediately zeroizes the key, and returns
//!   the mapped block device for mounting with `nosuid,nodev,noexec,prjquota`.
//! - **Fail-closed safety**: never formats a corrupted LUKS header, an existing
//!   plaintext ext4 filesystem, a wiped partition, or any unknown non-empty
//!   partition; never falls back silently to plaintext or an unsealed keyfile
//!   when TPM sealing is required.
//! - **S25 cryptographic wipe**: closes the mapping, erases all LUKS2 keyslots,
//!   shreds the LUKS2 header & token area, removes any dev fallback keyfile,
//!   and writes a wiped tombstone (`NLWIPED1`) so prior ciphertext is
//!   permanently unrecoverable and never mistaken for a fresh blank partition.

use std::fmt;

use crate::data::tpm_seal::{PcrPolicy, SealedKeyBlob, TpmSealer, sha256};
use crate::machine::Failure;
use crate::sealed::wipe;

/// Device-mapper mapping name for the unlocked data partition (`/dev/mapper/nl-data`).
pub(crate) const DATA_MAPPING: &str = "nl-data";
/// 512-bit key for `aes-xts-plain64` (256-bit effective AES-XTS).
pub(crate) const VOLUME_KEY_LEN: usize = 64;
/// Default dm-crypt cipher specification.
pub(crate) const CIPHER: &str = "aes-xts-plain64";
/// 4096-byte encryption sector size (matches ext4 block size).
pub(crate) const SECTOR_SIZE: u32 = 4096;
/// LUKS2 keyslot PBKDF algorithm.
pub(crate) const PBKDF: &str = "argon2id";
/// Optional dm-integrity MAC algorithm per ADR 0037.
pub(crate) const INTEGRITY_ALG: &str = "hmac-sha256";
/// LUKS2 token type identifier stored in JSON metadata.
pub(crate) const TOKEN_TYPE: &str = "ninelives-tpm2";

/// Primary LUKS2 binary header magic (`LUKS\xba\xbe`).
pub(crate) const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
/// Secondary LUKS2 binary header magic (`SKUL\xba\xbe`).
pub(crate) const LUKS2_SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
/// LUKS2 binary header length in bytes.
pub(crate) const LUKS2_HEADER_SIZE: usize = 4096;
/// Supported LUKS2 version number.
pub(crate) const LUKS2_VERSION: u16 = 2;
/// Minimum valid LUKS2 header + JSON area size (16 KiB).
pub(crate) const LUKS2_MIN_HDR_SIZE: u64 = 16 * 1024;
/// Maximum valid LUKS2 header + JSON area size (4 MiB).
pub(crate) const LUKS2_MAX_HDR_SIZE: u64 = 4 * 1024 * 1024;
/// Offset of the 64-byte checksum field within the 4096-byte binary header.
const LUKS2_CSUM_OFFSET: usize = 0x1c0;
const LUKS2_CSUM_LEN: usize = 64;

/// Explicit marker for a fresh unformatted data partition (512-byte sector).
pub(crate) const DATA_MARKER_TEXT: &[u8] = b"ninelives data partition, not formatted, v1\n";
/// Tombstone written at offset 0 by S25 cryptographic wipe so a wiped
/// partition cannot be unlocked or mistaken for a blank partition.
pub(crate) const WIPED_MARKER: &[u8; 8] = b"NLWIPED1";

/// ext4 superblock magic (`0xEF53`, little-endian) at byte offset `1024 + 56`.
const EXT4_MAGIC_OFFSET: usize = 1080;
const EXT4_MAGIC: [u8; 2] = [0x53, 0xef];

/// Boot record step names for encryption failures.
pub(crate) const STEP_PROBE: &str = "data partition: crypt probe";
pub(crate) const STEP_TPM: &str = "data partition: tpm seal/unseal";
pub(crate) const STEP_PCR: &str = "data partition: pcr mismatch";
pub(crate) const STEP_FORMAT: &str = "data partition: luks format";
pub(crate) const STEP_OPEN: &str = "data partition: luks open";
pub(crate) const STEP_FS_FORMAT: &str = "data partition: ext4 format";
pub(crate) const STEP_HEADER: &str = "data partition: corrupted luks header";
pub(crate) const STEP_UNENCRYPTED: &str = "data partition: unencrypted partition refused";
pub(crate) const STEP_UNKNOWN: &str = "data partition: unknown partition refused";
pub(crate) const STEP_WIPED: &str = "data partition: wiped partition";
pub(crate) const STEP_KEYFILE: &str = "data partition: dev keyfile";
pub(crate) const STEP_POLICY: &str = "data partition: invalid encryption policy";

const EIO: i32 = 5;
const EACCES: i32 = 13;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EUCLEAN: i32 = 117;
const EKEYREJECTED: i32 = 129;
const EKEYREVOKED: i32 = 128;

/// 512-bit AES-XTS volume key that zeroizes itself on [`Drop`] and never
/// formats its bytes in `Debug`.
#[derive(PartialEq, Eq)]
pub(crate) struct VolumeKey([u8; VOLUME_KEY_LEN]);

impl VolumeKey {
    /// Validates and wraps 64 raw key bytes. Rejects all-zero keys and XTS
    /// keys where the two 256-bit halves are equal (`K1 == K2`, disallowed by
    /// IEEE P1619 / Linux `dm-crypt`).
    pub(crate) fn from_bytes(mut raw: [u8; VOLUME_KEY_LEN]) -> Result<Self, CryptError> {
        let all_zero = raw.iter().all(|&b| b == 0);
        let halves_equal = raw.get(..32) == raw.get(32..);
        if all_zero || halves_equal {
            wipe(&mut raw);
            return Err(CryptError::WeakKey);
        }
        Ok(Self(raw))
    }

    /// Raw key material for passing directly into TPM sealing or `cryptsetup`.
    pub(crate) fn as_bytes(&self) -> &[u8; VOLUME_KEY_LEN] {
        &self.0
    }
}

impl Drop for VolumeKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeKey(..)")
    }
}

/// First 512 bytes of an explicitly marked fresh data partition.
pub(crate) fn data_marker() -> [u8; 512] {
    let mut out = [0u8; 512];
    if let Some(head) = out.get_mut(..DATA_MARKER_TEXT.len()) {
        head.copy_from_slice(DATA_MARKER_TEXT);
    }
    out
}

/// Parsed fields of a verified 4096-byte LUKS2 primary binary header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Luks2Header {
    pub(crate) hdr_size: u64,
    pub(crate) seqid: u64,
    pub(crate) label: String,
    pub(crate) uuid: String,
    pub(crate) subsystem: String,
}

impl Luks2Header {
    /// Parses and cryptographically verifies a 4096-byte LUKS2 primary binary
    /// header (magic, version == 2, `hdr_size` power of 2 in 16 KiB..=4 MiB,
    /// `seqid >= 1`, `csum_alg == "sha256"`, `hdr_offset == 0`, and SHA-256
    /// header checksum at `0x1c0..0x200`).
    pub(crate) fn parse(block: &[u8; LUKS2_HEADER_SIZE]) -> Result<Self, CryptError> {
        if block.get(0..6) != Some(&LUKS2_MAGIC[..]) {
            return Err(CryptError::CorruptedHeader);
        }
        let version = u16::from_be_bytes(
            block
                .get(6..8)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .ok_or(CryptError::CorruptedHeader)?,
        );
        if version != LUKS2_VERSION {
            return Err(CryptError::CorruptedHeader);
        }
        let hdr_size = read_be_u64(block, 8)?;
        if !(LUKS2_MIN_HDR_SIZE..=LUKS2_MAX_HDR_SIZE).contains(&hdr_size)
            || !hdr_size.is_power_of_two()
        {
            return Err(CryptError::CorruptedHeader);
        }
        let seqid = read_be_u64(block, 16)?;
        if seqid == 0 {
            return Err(CryptError::CorruptedHeader);
        }
        let label = read_nul_str(block.get(24..72).ok_or(CryptError::CorruptedHeader)?)?;
        let csum_alg = read_nul_str(block.get(72..104).ok_or(CryptError::CorruptedHeader)?)?;
        if csum_alg != "sha256" {
            return Err(CryptError::CorruptedHeader);
        }
        let uuid = read_nul_str(block.get(168..208).ok_or(CryptError::CorruptedHeader)?)?;
        let subsystem = read_nul_str(block.get(208..256).ok_or(CryptError::CorruptedHeader)?)?;
        let hdr_offset = read_be_u64(block, 256)?;
        if hdr_offset != 0 {
            return Err(CryptError::CorruptedHeader);
        }
        // Verify SHA-256 checksum over the 4096-byte header with checksum
        // field zeroed (per LUKS2 on-disk format specification).
        let stored = block
            .get(LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET.saturating_add(LUKS2_CSUM_LEN))
            .ok_or(CryptError::CorruptedHeader)?;
        let stored_digest = stored.get(..32).ok_or(CryptError::CorruptedHeader)?;
        let stored_pad = stored.get(32..).ok_or(CryptError::CorruptedHeader)?;
        if !stored_pad.iter().all(|&b| b == 0) {
            return Err(CryptError::CorruptedHeader);
        }
        let mut copy = *block;
        if let Some(csum_slot) =
            copy.get_mut(LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET.saturating_add(LUKS2_CSUM_LEN))
        {
            csum_slot.fill(0);
        }
        let expected = sha256(&copy);
        if stored_digest != expected.as_slice() {
            return Err(CryptError::CorruptedHeader);
        }
        Ok(Self {
            hdr_size,
            seqid,
            label,
            uuid,
            subsystem,
        })
    }

    /// Encodes a spec-compliant 4096-byte LUKS2 primary binary header with a
    /// valid SHA-256 checksum.
    #[cfg(test)]
    pub(crate) fn encode(&self, salt: &[u8; 64]) -> Result<[u8; LUKS2_HEADER_SIZE], CryptError> {
        if !(LUKS2_MIN_HDR_SIZE..=LUKS2_MAX_HDR_SIZE).contains(&self.hdr_size)
            || !self.hdr_size.is_power_of_two()
            || self.seqid == 0
            || self.label.len() >= 48
            || self.uuid.len() >= 40
            || self.subsystem.len() >= 48
        {
            return Err(CryptError::CorruptedHeader);
        }
        let mut buf = [0u8; LUKS2_HEADER_SIZE];
        put_slice(&mut buf, 0, LUKS2_MAGIC)?;
        put_slice(&mut buf, 6, &LUKS2_VERSION.to_be_bytes())?;
        put_slice(&mut buf, 8, &self.hdr_size.to_be_bytes())?;
        put_slice(&mut buf, 16, &self.seqid.to_be_bytes())?;
        put_slice(&mut buf, 24, self.label.as_bytes())?;
        put_slice(&mut buf, 72, b"sha256")?;
        put_slice(&mut buf, 104, salt)?;
        put_slice(&mut buf, 168, self.uuid.as_bytes())?;
        put_slice(&mut buf, 208, self.subsystem.as_bytes())?;
        // hdr_offset = 0 (already zeroed at 256..264)
        let digest = sha256(&buf);
        put_slice(&mut buf, LUKS2_CSUM_OFFSET, &digest)?;
        Ok(buf)
    }
}

fn read_be_u64(block: &[u8], offset: usize) -> Result<u64, CryptError> {
    let bytes: [u8; 8] = block
        .get(offset..offset.saturating_add(8))
        .and_then(|b| b.try_into().ok())
        .ok_or(CryptError::CorruptedHeader)?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_nul_str(field: &[u8]) -> Result<String, CryptError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let slice = field.get(..end).ok_or(CryptError::CorruptedHeader)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| CryptError::CorruptedHeader)
}

#[cfg(test)]
fn put_slice(buf: &mut [u8], at: usize, src: &[u8]) -> Result<(), CryptError> {
    let dst = buf
        .get_mut(at..at.saturating_add(src.len()))
        .ok_or(CryptError::CorruptedHeader)?;
    dst.copy_from_slice(src);
    Ok(())
}

/// Encodes a [`SealedKeyBlob`] as a LUKS2 JSON token object suitable for
/// `cryptsetup token import`.
pub(crate) fn encode_luks2_token(blob: &SealedKeyBlob) -> Result<String, CryptError> {
    let hex = blob.to_hex()?;
    Ok(format!(
        "{{\"type\":\"{TOKEN_TYPE}\",\"keyslots\":[\"0\"],\"blob\":\"{hex}\"}}"
    ))
}

/// Parses a LUKS2 JSON token exported by `cryptsetup token export`, verifying
/// `"type":"ninelives-tpm2"` and decoding `"blob"`.
pub(crate) fn decode_luks2_token(json: &str) -> Result<SealedKeyBlob, CryptError> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(CryptError::CorruptedToken);
    }
    let kind = extract_json_string(trimmed, "type").ok_or(CryptError::CorruptedToken)?;
    if kind != TOKEN_TYPE {
        return Err(CryptError::CorruptedToken);
    }
    let hex = extract_json_string(trimmed, "blob").ok_or(CryptError::CorruptedToken)?;
    SealedKeyBlob::from_hex(hex)
}

/// Minimal, bounded extractor for flat string fields in LUKS2 token JSON.
fn extract_json_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let after_key = json.get(pos.saturating_add(needle.len())..)?;
    let after_ws = after_key.trim_start();
    let after_colon = after_ws.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let end_quote = after_quote.find('"')?;
    let value = after_quote.get(..end_quote)?;
    if value.contains('\\') {
        return None;
    }
    Some(value)
}

/// Classification of the raw data partition from its first 4096 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PartitionState {
    /// Fresh unformatted partition (all zeros or explicit `DATA_MARKER`).
    Blank,
    /// Valid LUKS2 primary header with verified SHA-256 checksum.
    Luks2(Luks2Header),
    /// LUKS magic present, but header version/size/checksum is invalid.
    CorruptedLuks,
    /// Unencrypted ext4 filesystem (`0xEF53` superblock magic).
    PlaintextExt4,
    /// S25 cryptographically wiped partition (`NLWIPED1` tombstone).
    Wiped,
    /// Non-empty unrecognized data (e.g. XFS, random bytes, foreign filesystem).
    UnknownNonEmpty,
}

/// Classifies the data partition from its first 4096 bytes.
///
/// Never treats a non-empty unknown partition, corrupted LUKS header, wiped
/// partition, or existing plaintext ext4 filesystem as [`PartitionState::Blank`].
pub(crate) fn probe_partition(first_4k: &[u8; LUKS2_HEADER_SIZE]) -> PartitionState {
    if first_4k.get(..WIPED_MARKER.len()) == Some(&WIPED_MARKER[..]) {
        return PartitionState::Wiped;
    }
    if first_4k.get(..LUKS2_MAGIC.len()) == Some(&LUKS2_MAGIC[..])
        || first_4k.get(..LUKS2_SECONDARY_MAGIC.len()) == Some(&LUKS2_SECONDARY_MAGIC[..])
    {
        return match Luks2Header::parse(first_4k) {
            Ok(hdr) => PartitionState::Luks2(hdr),
            Err(_) => PartitionState::CorruptedLuks,
        };
    }
    if first_4k.iter().all(|&b| b == 0) {
        return PartitionState::Blank;
    }
    let marker = data_marker();
    if first_4k.get(..512) == Some(&marker[..])
        && first_4k
            .get(512..)
            .is_some_and(|rest| rest.iter().all(|&b| b == 0))
    {
        return PartitionState::Blank;
    }
    if first_4k.get(EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET.saturating_add(2)) == Some(&EXT4_MAGIC[..])
    {
        return PartitionState::PlaintextExt4;
    }
    PartitionState::UnknownNonEmpty
}

/// Parameters passed to [`CryptBackend::luks_format`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LuksFormatSpec {
    pub(crate) cipher: &'static str,
    pub(crate) key_bits: u32,
    pub(crate) sector_size: u32,
    pub(crate) pbkdf: &'static str,
    pub(crate) integrity: Option<&'static str>,
    pub(crate) label: String,
}

impl LuksFormatSpec {
    pub(crate) fn ninelives(label: &str, integrity: bool) -> Self {
        Self {
            cipher: CIPHER,
            key_bits: 512,
            sector_size: SECTOR_SIZE,
            pbkdf: PBKDF,
            integrity: integrity.then_some(INTEGRITY_ALG),
            label: label.to_owned(),
        }
    }
}

/// Data partition encryption policy from `init.toml` (`[machine]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EncryptionPolicy {
    /// Pre-M4 plaintext mode: partition is mounted directly without LUKS2.
    Off,
    /// Production S16 policy: LUKS2 encryption with key sealed to TPM 2.0
    /// PCR policy. Hard-fails if TPM is absent, PCRs mismatch, or the
    /// partition is unencrypted or corrupted.
    TpmRequired { pcrs: PcrPolicy, integrity: bool },
    /// Explicitly configured dev/no-TPM fallback: uses TPM 2.0 when available
    /// (and STILL hard-fails on PCR mismatch or TPM-sealed volumes), and falls
    /// back to an explicit keyfile ONLY when no TPM device exists. Still
    /// encrypts with LUKS2 — never skips encryption.
    DevFallback {
        pcrs: PcrPolicy,
        keyfile_path: String,
        integrity: bool,
    },
}

/// Where the volume key came from during provisioning or unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeySource {
    Tpm2,
    DevKeyfile,
}

/// Result of [`provision_or_unlock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnlockOutcome {
    /// Encryption is off; mount the raw partition directly.
    Plaintext(String),
    /// First-boot provisioning succeeded; mount `mapped_device`.
    Provisioned {
        mapped_device: String,
        key_source: KeySource,
    },
    /// Subsequent-boot unlock succeeded; mount `mapped_device`.
    Unlocked {
        mapped_device: String,
        key_source: KeySource,
    },
}

impl UnlockOutcome {
    /// Block device name under `/dev` to pass to `mount(2)`.
    pub(crate) fn mount_device(&self) -> &str {
        match self {
            Self::Plaintext(dev)
            | Self::Provisioned {
                mapped_device: dev, ..
            }
            | Self::Unlocked {
                mapped_device: dev, ..
            } => dev.as_str(),
        }
    }
}

/// Failure modes for data partition encryption orchestration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CryptError {
    ProbeIo(i32),
    RandomFailed(i32),
    WeakKey,
    TpmUnavailable,
    PcrMismatch,
    SealFailed(i32),
    UnsealFailed(i32),
    MissingToken,
    CorruptedToken,
    CorruptedHeader,
    UnencryptedPartition,
    UnknownPartition,
    Wiped,
    KeyslotErased,
    FormatFailed(i32),
    OpenFailed(i32),
    FilesystemFormatFailed(i32),
    CloseFailed(i32),
    WipeFailed(i32),
    KeyfileIo(i32),
    InvalidPolicy,
}

impl CryptError {
    /// Converts to PID 1's structured boot [`Failure`].
    pub(crate) fn to_failure(self) -> Failure {
        let (step, errno) = match self {
            Self::ProbeIo(e) => (STEP_PROBE, e),
            Self::RandomFailed(e) => (STEP_FORMAT, e),
            Self::WeakKey => (STEP_FORMAT, EINVAL),
            Self::TpmUnavailable => (STEP_TPM, ENODEV),
            Self::PcrMismatch => (STEP_PCR, EKEYREJECTED),
            Self::SealFailed(e) | Self::UnsealFailed(e) => (STEP_TPM, e),
            Self::MissingToken | Self::CorruptedToken => (STEP_HEADER, EUCLEAN),
            Self::CorruptedHeader => (STEP_HEADER, EUCLEAN),
            Self::UnencryptedPartition => (STEP_UNENCRYPTED, EACCES),
            Self::UnknownPartition => (STEP_UNKNOWN, EUCLEAN),
            Self::Wiped => (STEP_WIPED, EKEYREVOKED),
            Self::KeyslotErased => (STEP_OPEN, EKEYREVOKED),
            Self::FormatFailed(e) => (STEP_FORMAT, e),
            Self::OpenFailed(e) => (STEP_OPEN, e),
            Self::FilesystemFormatFailed(e) => (STEP_FS_FORMAT, e),
            Self::CloseFailed(e) => (STEP_OPEN, e),
            Self::WipeFailed(e) => (STEP_WIPED, e),
            Self::KeyfileIo(e) => (STEP_KEYFILE, e),
            Self::InvalidPolicy => (STEP_POLICY, EINVAL),
        };
        Failure { step, errno }
    }
}

/// Backend abstraction for LUKS2 / dm-crypt operations, CSPRNG, and ext4
/// formatting. Production runs real Linux `cryptsetup`/`mke2fs`/`getrandom`;
/// tests run an in-memory deterministic backend without root or loop devices.
pub(crate) trait CryptBackend {
    /// Reads the first 4096 bytes of `/dev/<device>`.
    fn probe_header(&mut self, device: &str) -> Result<[u8; LUKS2_HEADER_SIZE], CryptError>;
    /// Generates a fresh 64-byte CSPRNG [`VolumeKey`].
    fn random_key(&mut self) -> Result<VolumeKey, CryptError>;
    /// Formats `/dev/<device>` with LUKS2 using `key` and `spec`, and imports
    /// `sealed_token` (if present) into the LUKS2 token metadata.
    fn luks_format(
        &mut self,
        device: &str,
        key: &VolumeKey,
        spec: &LuksFormatSpec,
        sealed_token: Option<&SealedKeyBlob>,
    ) -> Result<(), CryptError>;
    /// Reads the NineLives TPM2 sealed token from the LUKS2 header metadata on
    /// `/dev/<device>`, if present.
    fn read_sealed_token(&mut self, device: &str) -> Result<Option<SealedKeyBlob>, CryptError>;
    /// Unlocks `/dev/<device>` into `/dev/mapper/<mapping_name>` using `key`,
    /// returning the block device path relative to `/dev` (e.g. `"mapper/nl-data"`).
    fn luks_open(
        &mut self,
        device: &str,
        mapping_name: &str,
        key: &VolumeKey,
    ) -> Result<String, CryptError>;
    /// Formats a hardened ext4 filesystem (matching `docs/components/data.md`)
    /// inside the freshly unlocked `/dev/<mapped_device>`.
    fn format_filesystem(&mut self, mapped_device: &str) -> Result<(), CryptError>;
    /// Tears down `/dev/mapper/<mapping_name>` if active.
    fn luks_close(&mut self, mapping_name: &str) -> Result<(), CryptError>;
    /// S25 cryptographic wipe: erases all LUKS2 keyslots, shreds primary and
    /// secondary headers & token metadata, and writes [`WIPED_MARKER`].
    fn luks_wipe(&mut self, device: &str) -> Result<(), CryptError>;
    /// Reads an explicit dev-fallback keyfile (only used under
    /// [`EncryptionPolicy::DevFallback`] when no TPM is present).
    fn read_dev_keyfile(&mut self, path: &str) -> Result<Option<VolumeKey>, CryptError>;
    /// Atomically writes an explicit dev-fallback keyfile with mode `0400`.
    fn write_dev_keyfile(&mut self, path: &str, key: &VolumeKey) -> Result<(), CryptError>;
    /// Removes an explicit dev-fallback keyfile during S25 wipe.
    fn remove_dev_keyfile(&mut self, path: &str) -> Result<(), CryptError>;
}

/// First-boot provisioning or subsequent-boot unlock for `device` under
/// `policy`.
///
/// Key material is dropped (and therefore volatile-zeroized in memory) before
/// formatting the filesystem or returning to the caller.
pub(crate) fn provision_or_unlock(
    backend: &mut impl CryptBackend,
    tpm: &mut impl TpmSealer,
    device: &str,
    label: &str,
    policy: &EncryptionPolicy,
) -> Result<UnlockOutcome, CryptError> {
    let (pcrs, dev_keyfile, integrity) = match policy {
        EncryptionPolicy::Off => return Ok(UnlockOutcome::Plaintext(device.to_owned())),
        EncryptionPolicy::TpmRequired { pcrs, integrity } => (pcrs, None, *integrity),
        EncryptionPolicy::DevFallback {
            pcrs,
            keyfile_path,
            integrity,
        } => {
            if keyfile_path.is_empty() {
                return Err(CryptError::InvalidPolicy);
            }
            (pcrs, Some(keyfile_path.as_str()), *integrity)
        }
    };

    let first_4k = backend.probe_header(device)?;
    match probe_partition(&first_4k) {
        PartitionState::Blank => {
            let spec = LuksFormatSpec::ninelives(label, integrity);
            provision_blank(backend, tpm, device, &spec, pcrs, dev_keyfile)
        }
        PartitionState::Luks2(_header) => unlock_existing(backend, tpm, device, pcrs, dev_keyfile),
        PartitionState::CorruptedLuks => Err(CryptError::CorruptedHeader),
        PartitionState::PlaintextExt4 => Err(CryptError::UnencryptedPartition),
        PartitionState::Wiped => Err(CryptError::Wiped),
        PartitionState::UnknownNonEmpty => Err(CryptError::UnknownPartition),
    }
}

fn provision_blank(
    backend: &mut impl CryptBackend,
    tpm: &mut impl TpmSealer,
    device: &str,
    spec: &LuksFormatSpec,
    pcrs: &PcrPolicy,
    dev_keyfile: Option<&str>,
) -> Result<UnlockOutcome, CryptError> {
    let use_tpm = if tpm.is_available() {
        true
    } else if dev_keyfile.is_some() {
        false
    } else {
        return Err(CryptError::TpmUnavailable);
    };

    let key = backend.random_key()?;
    let (sealed_token, key_source) = if use_tpm {
        let blob = tpm.seal(&key, pcrs)?;
        (Some(blob), KeySource::Tpm2)
    } else {
        let path = dev_keyfile.ok_or(CryptError::InvalidPolicy)?;
        backend.write_dev_keyfile(path, &key)?;
        (None, KeySource::DevKeyfile)
    };

    if let Err(e) = backend.luks_format(device, &key, spec, sealed_token.as_ref()) {
        if let Some(path) = dev_keyfile
            && !use_tpm
        {
            let _ = backend.remove_dev_keyfile(path);
        }
        drop(key);
        return Err(e);
    }

    let mapped = match backend.luks_open(device, DATA_MAPPING, &key) {
        Ok(m) => m,
        Err(e) => {
            drop(key);
            return Err(e);
        }
    };
    // Zeroize key material in memory immediately after dm-crypt holds it.
    drop(key);

    if let Err(e) = backend.format_filesystem(&mapped) {
        let _ = backend.luks_close(DATA_MAPPING);
        return Err(e);
    }

    Ok(UnlockOutcome::Provisioned {
        mapped_device: mapped,
        key_source,
    })
}

fn unlock_existing(
    backend: &mut impl CryptBackend,
    tpm: &mut impl TpmSealer,
    device: &str,
    pcrs: &PcrPolicy,
    dev_keyfile: Option<&str>,
) -> Result<UnlockOutcome, CryptError> {
    let token = backend.read_sealed_token(device)?;
    let (key, key_source) = match token {
        Some(blob) => {
            // A TPM-sealed volume ALWAYS requires the TPM and matching PCRs,
            // even if DevFallback is configured.
            if !tpm.is_available() {
                return Err(CryptError::TpmUnavailable);
            }
            let unsealed = tpm.unseal(&blob, pcrs)?;
            (unsealed, KeySource::Tpm2)
        }
        None => {
            let Some(path) = dev_keyfile else {
                return Err(CryptError::MissingToken);
            };
            let loaded = backend
                .read_dev_keyfile(path)?
                .ok_or(CryptError::KeyfileIo(EIO))?;
            (loaded, KeySource::DevKeyfile)
        }
    };

    let mapped = match backend.luks_open(device, DATA_MAPPING, &key) {
        Ok(m) => m,
        Err(e) => {
            drop(key);
            return Err(e);
        }
    };
    // Zeroize key material in memory immediately after dm-crypt holds it.
    drop(key);

    Ok(UnlockOutcome::Unlocked {
        mapped_device: mapped,
        key_source,
    })
}

/// S25 cryptographic wipe of the machine's encrypted data partition: closes
/// any active mapping, erases all LUKS2 keyslots, shreds headers & token
/// metadata, writes the [`WIPED_MARKER`] tombstone, and deletes any explicit
/// dev keyfile so prior ciphertext is permanently unrecoverable.
pub(crate) fn wipe_data_partition(
    backend: &mut impl CryptBackend,
    device: &str,
    policy: &EncryptionPolicy,
) -> Result<(), CryptError> {
    let _ = backend.luks_close(DATA_MAPPING);
    backend.luks_wipe(device)?;
    if let EncryptionPolicy::DevFallback { keyfile_path, .. } = policy {
        backend.remove_dev_keyfile(keyfile_path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
