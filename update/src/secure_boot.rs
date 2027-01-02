//! UEFI Secure Boot UKI verification and `dbx` revocation policy (#9, S13, S22).
//!
//! Zero external crates beyond `nl-update`'s existing dependencies and zero `unsafe`
//! code (`#![deny(unsafe_code)]`).
//!
//! Enforces fail-closed checks on Unified Kernel Images (`*.efi`) prior to staging:
//! 1. Strict PE32 / PE32+ header validation (`MZ`, `PE\0\0`, COFF header, Optional
//!    Header, section bounds, and duplicate-section rejection).
//! 2. Authenticode `WIN_CERTIFICATE` table presence and bounds validation
//!    (`wRevision == 0x0200`, `wCertificateType == 0x0002`, residing cleanly at
//!    the tail of the PE image so trailing data cannot be smuggled past hashing).
//! 3. Microsoft PE/COFF Authenticode SHA-256 digest calculation (excluding the
//!    4-byte `CheckSum`, 8-byte Security Data Directory entry, and Certificate
//!    Table).
//! 4. `dbx` SHA-256 revocation check — supports JSON revocation manifests,
//!    standard UEFI `EFI_SIGNATURE_LIST` (`.esl` with `EFI_CERT_SHA256_GUID`),
//!    and UEFI `EFI_VARIABLE_AUTHENTICATION_2` (`.auth`) payloads — refusing any
//!    UKI whose Authenticode digest or raw file SHA-256 is revoked.
//! 5. `dm-verity` root hash binding inside the UKI's `.cmdline` PE section
//!    (supporting both NineLives' `dm-mod.create="... verity ... sha256 <hash> ..."`
//!    and `verity.root_hash=<hash>` forms) verified against the signed
//!    [`UpdateManifest`].
//! 6. Kernel command-line hardening enforcement (always forbidding weakening
//!    flags such as `rw`, `mitigations=off`, `lockdown=none`, `nokaslr`,
//!    `module.sig_enforce=0`, and optionally requiring `ro`,
//!    `lockdown=confidentiality`, and `module.sig_enforce=1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::{
    SHA256_LEN, UpdateManifest, hex_decode, hex_encode, open_regular_nofollow, sha256_hex,
};

/// Maximum UKI file size read into memory for Secure Boot verification (128 MiB).
pub const MAX_UKI_BYTES: usize = 128 * 1024 * 1024;

/// Maximum `dbx` revocation file size (4 MiB).
pub const MAX_DBX_BYTES: usize = 4 * 1024 * 1024;

/// PE32 Optional Header magic.
pub const PE32_MAGIC: u16 = 0x010b;

/// PE32+ (64-bit x86_64 / aarch64 UEFI) Optional Header magic.
pub const PE32_PLUS_MAGIC: u16 = 0x020b;

/// Data directory index for the PE Certificate Table (`IMAGE_DIRECTORY_ENTRY_SECURITY`).
const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;

/// `WIN_CERT_REVISION_2_0`.
pub const WIN_CERT_REVISION_2_0: u16 = 0x0200;

/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA` (Authenticode PKCS#7 SignedData).
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// `WIN_CERT_TYPE_EFI_GUID` (UEFI authenticated variable signature header).
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0ef1;

/// `EFI_CERT_SHA256_GUID` (`c1c41626-504c-4092-aca9-41f936934328`) in UEFI mixed-endian bytes.
pub const EFI_CERT_SHA256_GUID_LE: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

/// `EFI_CERT_TYPE_PKCS7_GUID` (`4aafd29d-68df-49ee-8aa9-347d375665a7`) in UEFI mixed-endian bytes.
pub const EFI_CERT_TYPE_PKCS7_GUID_LE: [u8; 16] = [
    0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7,
];

/// Unconditionally forbidden security-weakening kernel command-line tokens.
const FORBIDDEN_CMDLINE_TOKENS: &[&str] = &[
    "rw",
    "nokaslr",
    "single",
    "debug",
    "enforcing=0",
    "selinux=0",
    "mitigations=off",
    "lockdown=none",
    "module.sig_enforce=0",
    "pti=off",
    "nopti",
    "nospectre_v1",
    "nospectre_v2",
];

/// Set of revoked SHA-256 digests (`dbx`), loaded from JSON, `.esl`, or `.auth`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbxRevocationList {
    revoked: BTreeSet<[u8; SHA256_LEN]>,
}

#[derive(Deserialize)]
struct DbxJsonDoc {
    #[serde(default)]
    revoked_sha256: Vec<String>,
}

impl DbxRevocationList {
    /// Creates an empty `dbx` revocation list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a lowercase 64-character hex SHA-256 digest into the revocation set.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::InvalidDbx`] if `digest_hex` is not 64 hex chars.
    pub fn insert_hex(&mut self, digest_hex: &str) -> Result<(), SecureBootError> {
        let digest = parse_sha256_hex(digest_hex)
            .map_err(|msg| SecureBootError::InvalidDbx(format!("invalid dbx digest: {msg}")))?;
        self.revoked.insert(digest);
        Ok(())
    }

    /// Builds a `dbx` list from hex-encoded SHA-256 digests.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::InvalidDbx`] on any malformed digest.
    pub fn from_hex_digests(digests: &[&str]) -> Result<Self, SecureBootError> {
        let mut list = Self::new();
        for &d in digests {
            list.insert_hex(d)?;
        }
        Ok(list)
    }

    /// Parses a JSON `dbx` manifest (`{"revoked_sha256": [...]}`).
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::InvalidDbx`] on invalid JSON or invalid hex digests.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, SecureBootError> {
        if bytes.len() > MAX_DBX_BYTES {
            return Err(SecureBootError::InvalidDbx(format!(
                "dbx exceeds maximum size of {MAX_DBX_BYTES} bytes"
            )));
        }
        let doc: DbxJsonDoc = serde_json::from_slice(bytes)
            .map_err(|e| SecureBootError::InvalidDbx(format!("invalid dbx JSON: {e}")))?;
        let mut list = Self::new();
        for item in &doc.revoked_sha256 {
            list.insert_hex(item)?;
        }
        Ok(list)
    }

    /// Parses one or more concatenated UEFI `EFI_SIGNATURE_LIST` (`.esl`) records,
    /// collecting every `EFI_CERT_SHA256_GUID` 32-byte digest.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::InvalidDbx`] if the binary ESL structure is malformed.
    pub fn from_esl_bytes(bytes: &[u8]) -> Result<Self, SecureBootError> {
        if bytes.len() > MAX_DBX_BYTES {
            return Err(SecureBootError::InvalidDbx(format!(
                "dbx ESL exceeds maximum size of {MAX_DBX_BYTES} bytes"
            )));
        }
        let mut list = Self::new();
        let mut pos: usize = 0;
        let total = bytes.len();
        while pos < total {
            let header_end = pos
                .checked_add(28)
                .ok_or_else(|| SecureBootError::InvalidDbx("ESL offset overflow".to_owned()))?;
            if header_end > total {
                return Err(SecureBootError::InvalidDbx(
                    "truncated EFI_SIGNATURE_LIST header".to_owned(),
                ));
            }
            let sig_type = bytes
                .get(pos..pos.saturating_add(16))
                .ok_or_else(|| SecureBootError::InvalidDbx("missing SignatureType".to_owned()))?;
            let list_size = usize::try_from(read_u32_le(bytes, pos.saturating_add(16))?)
                .map_err(|_| SecureBootError::InvalidDbx("list_size overflow".to_owned()))?;
            let header_size = usize::try_from(read_u32_le(bytes, pos.saturating_add(20))?)
                .map_err(|_| SecureBootError::InvalidDbx("header_size overflow".to_owned()))?;
            let sig_size = usize::try_from(read_u32_le(bytes, pos.saturating_add(24))?)
                .map_err(|_| SecureBootError::InvalidDbx("sig_size overflow".to_owned()))?;

            let list_end = pos
                .checked_add(list_size)
                .ok_or_else(|| SecureBootError::InvalidDbx("ESL list_end overflow".to_owned()))?;
            if list_size < 28 || list_end > total {
                return Err(SecureBootError::InvalidDbx(format!(
                    "invalid EFI_SIGNATURE_LIST size {list_size}"
                )));
            }
            let entries_off = header_end.checked_add(header_size).ok_or_else(|| {
                SecureBootError::InvalidDbx("ESL header_size overflow".to_owned())
            })?;
            if entries_off > list_end {
                return Err(SecureBootError::InvalidDbx(
                    "EFI_SIGNATURE_LIST header_size exceeds list bounds".to_owned(),
                ));
            }
            let entries_len = list_end.saturating_sub(entries_off);
            if sig_size <= 16 || entries_len == 0 || !entries_len.is_multiple_of(sig_size) {
                return Err(SecureBootError::InvalidDbx(format!(
                    "invalid SignatureSize {sig_size} for entries length {entries_len}"
                )));
            }
            let mut cursor = entries_off;
            while cursor < list_end {
                let data_start = cursor.checked_add(16).ok_or_else(|| {
                    SecureBootError::InvalidDbx("entry offset overflow".to_owned())
                })?;
                let next = cursor
                    .checked_add(sig_size)
                    .ok_or_else(|| SecureBootError::InvalidDbx("entry end overflow".to_owned()))?;
                if sig_type == EFI_CERT_SHA256_GUID_LE {
                    let payload = bytes.get(data_start..next).ok_or_else(|| {
                        SecureBootError::InvalidDbx("truncated SHA-256 ESL entry".to_owned())
                    })?;
                    let arr: [u8; SHA256_LEN] = payload.try_into().map_err(|_| {
                        SecureBootError::InvalidDbx(format!(
                            "EFI_CERT_SHA256 entry must be 32 bytes, got {}",
                            payload.len()
                        ))
                    })?;
                    list.revoked.insert(arr);
                }
                cursor = next;
            }
            pos = list_end;
        }
        Ok(list)
    }

    /// Auto-detects and parses a `dbx` file in JSON, UEFI `.auth`, or UEFI `.esl` format.
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::InvalidDbx`] on malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SecureBootError> {
        if bytes.len() > MAX_DBX_BYTES {
            return Err(SecureBootError::InvalidDbx(format!(
                "dbx exceeds maximum size of {MAX_DBX_BYTES} bytes"
            )));
        }
        let trimmed = trim_ascii_start(bytes);
        if trimmed.first() == Some(&b'{') {
            return Self::from_json_bytes(bytes);
        }
        // Check for EFI_VARIABLE_AUTHENTICATION_2 (.auth) wrapper:
        // offset 20..22 = WIN_CERT_REVISION_2_0, offset 22..24 = WIN_CERT_TYPE_EFI_GUID,
        // offset 24..40 = EFI_CERT_TYPE_PKCS7_GUID_LE.
        if bytes.len() >= 40
            && read_u16_le(bytes, 20).ok() == Some(WIN_CERT_REVISION_2_0)
            && read_u16_le(bytes, 22).ok() == Some(WIN_CERT_TYPE_EFI_GUID)
            && bytes.get(24..40) == Some(EFI_CERT_TYPE_PKCS7_GUID_LE.as_slice())
        {
            let dw_length = usize::try_from(read_u32_le(bytes, 16)?)
                .map_err(|_| SecureBootError::InvalidDbx("auth dwLength overflow".to_owned()))?;
            let payload_off = 16usize.checked_add(dw_length).ok_or_else(|| {
                SecureBootError::InvalidDbx("auth payload offset overflow".to_owned())
            })?;
            if dw_length <= 24 || payload_off > bytes.len() {
                return Err(SecureBootError::InvalidDbx(
                    "invalid EFI_VARIABLE_AUTHENTICATION_2 dwLength".to_owned(),
                ));
            }
            let esl_slice = bytes
                .get(payload_off..)
                .ok_or_else(|| SecureBootError::InvalidDbx("missing auth payload".to_owned()))?;
            return Self::from_esl_bytes(esl_slice);
        }
        Self::from_esl_bytes(bytes)
    }

    /// Loads a `dbx` file from disk (`O_NOFOLLOW`, bounded by [`MAX_DBX_BYTES`]).
    ///
    /// # Errors
    ///
    /// Returns [`SecureBootError::Io`] or [`SecureBootError::InvalidDbx`].
    pub fn load_file(path: &Path) -> Result<Self, SecureBootError> {
        let raw = read_regular_capped(path, MAX_DBX_BYTES)?;
        Self::from_bytes(&raw)
    }

    /// Returns `true` if `digest` is revoked in this `dbx`.
    #[must_use]
    pub fn contains(&self, digest: &[u8; SHA256_LEN]) -> bool {
        self.revoked.contains(digest)
    }

    /// Number of revoked SHA-256 digests in this `dbx`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.revoked.len()
    }

    /// Returns `true` when no digests are revoked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.revoked.is_empty()
    }
}

/// Secure Boot verification policy enforced on candidate UKI images.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureBootPolicy {
    /// Require a valid, non-empty Authenticode `WIN_CERTIFICATE` table on the UKI.
    pub require_authenticode_signature: bool,
    /// Require the UKI's `.cmdline` PE section to carry a `dm-verity` root hash
    /// matching the manifest's `verity_root_hash_hex`.
    pub require_verity_binding: bool,
    /// Require explicit `ro`, `lockdown=confidentiality`, and `module.sig_enforce=1`
    /// tokens in the UKI's `.cmdline` section.
    pub require_cmdline_hardening: bool,
    /// Forbidden SHA-256 digest list (`dbx`).
    pub dbx: DbxRevocationList,
}

impl Default for SecureBootPolicy {
    fn default() -> Self {
        Self {
            require_authenticode_signature: true,
            require_verity_binding: true,
            require_cmdline_hardening: false,
            dbx: DbxRevocationList::new(),
        }
    }
}

impl SecureBootPolicy {
    /// Creates a policy with the given `dbx` revocation list and standard checks enabled.
    #[must_use]
    pub fn with_dbx(dbx: DbxRevocationList) -> Self {
        Self {
            dbx,
            ..Self::default()
        }
    }
}

/// Structured result returned when a UKI passes Secure Boot policy verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UkiVerification {
    /// PE format (`"pe32+"` or `"pe32"`).
    pub pe_format: String,
    /// COFF `Machine` identifier (e.g. `0x8664` for x86_64, `0xaa64` for aarch64).
    pub machine: u16,
    /// Microsoft PE/COFF Authenticode SHA-256 digest in lowercase hex.
    pub authenticode_sha256_hex: String,
    /// Raw UKI file SHA-256 digest in lowercase hex.
    pub file_sha256_hex: String,
    /// Whether a structurally valid Authenticode `WIN_CERTIFICATE` table is present.
    pub has_authenticode_signature: bool,
    /// Byte length of the PE Certificate Table (`0` if unsigned).
    pub certificate_table_bytes: u32,
    /// `dm-verity` root hash extracted from `.cmdline`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verity_root_hash_hex: Option<String>,
    /// Number of `dbx` entries checked.
    pub dbx_checked_entries: usize,
    /// Whether strict UKI cmdline hardening flags were verified.
    pub cmdline_hardening_checked: bool,
}

/// Errors returned by PE/COFF UKI Secure Boot verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecureBootError {
    /// PE/COFF header or section layout is truncated, corrupt, or non-conforming.
    InvalidPe(String),
    /// UKI has no Authenticode certificate table when a signature is required.
    MissingSignature,
    /// Authenticode `WIN_CERTIFICATE` header or bounds are invalid.
    InvalidCertificateTable(String),
    /// UKI digest matched an entry in the `dbx` revocation list.
    RevokedByDbx {
        /// Which digest matched (`"authenticode_sha256"` or `"file_sha256"`).
        kind: &'static str,
        /// Lowercase hex SHA-256 digest that matched.
        digest_hex: String,
    },
    /// UKI is missing the `.cmdline` PE section needed for verity/hardening checks.
    MissingCmdline,
    /// UKI `.cmdline` contains no `dm-verity` root hash binding.
    MissingVerityRootHash,
    /// UKI `.cmdline` `dm-verity` root hash does not match the expected manifest hash.
    VerityRootHashMismatch { expected: String, actual: String },
    /// UKI `.cmdline` violates Secure Boot hardening policy.
    CmdlineHardeningViolation(String),
    /// `dbx` revocation input could not be parsed.
    InvalidDbx(String),
    /// Filesystem I/O failure.
    Io(String),
}

impl fmt::Display for SecureBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecureBootError::InvalidPe(msg) => write!(f, "invalid PE/COFF UKI: {msg}"),
            SecureBootError::MissingSignature => {
                write!(
                    f,
                    "UKI is unsigned (missing Authenticode certificate table)"
                )
            }
            SecureBootError::InvalidCertificateTable(msg) => {
                write!(f, "invalid Authenticode certificate table: {msg}")
            }
            SecureBootError::RevokedByDbx { kind, digest_hex } => {
                write!(f, "UKI revoked by dbx ({kind} {digest_hex})")
            }
            SecureBootError::MissingCmdline => {
                write!(f, "UKI is missing required `.cmdline` PE section")
            }
            SecureBootError::MissingVerityRootHash => {
                write!(f, "UKI `.cmdline` is missing dm-verity root hash binding")
            }
            SecureBootError::VerityRootHashMismatch { expected, actual } => write!(
                f,
                "UKI dm-verity root hash mismatch: cmdline has {actual}, manifest expects {expected}"
            ),
            SecureBootError::CmdlineHardeningViolation(msg) => {
                write!(f, "UKI cmdline hardening violation: {msg}")
            }
            SecureBootError::InvalidDbx(msg) => write!(f, "invalid dbx revocation list: {msg}"),
            SecureBootError::Io(msg) => write!(f, "secure boot I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SecureBootError {}

struct ParsedSection {
    name: String,
    virtual_size: usize,
    raw_size: usize,
    raw_ptr: usize,
}

struct ParsedPe {
    is_pe32_plus: bool,
    machine: u16,
    size_of_headers: usize,
    checksum_offset: usize,
    cert_dir_offset: usize,
    cert_table_offset: usize,
    cert_table_size: u32,
    sections: Vec<ParsedSection>,
}

fn parse_pe(data: &[u8]) -> Result<ParsedPe, SecureBootError> {
    let total = data.len();
    if total < 64 || data.get(0..2) != Some(b"MZ".as_slice()) {
        return Err(SecureBootError::InvalidPe(
            "missing MZ DOS header magic".to_owned(),
        ));
    }
    let pe_off = usize::try_from(read_u32_le(data, 0x3c)?)
        .map_err(|_| SecureBootError::InvalidPe("e_lfanew overflow".to_owned()))?;
    let coff_end = pe_off
        .checked_add(24)
        .ok_or_else(|| SecureBootError::InvalidPe("e_lfanew overflow".to_owned()))?;
    if pe_off < 64 || coff_end > total {
        return Err(SecureBootError::InvalidPe(
            "e_lfanew out of bounds".to_owned(),
        ));
    }
    let sig_end = pe_off
        .checked_add(4)
        .ok_or_else(|| SecureBootError::InvalidPe("PE signature overflow".to_owned()))?;
    if data.get(pe_off..sig_end) != Some(b"PE\0\0".as_slice()) {
        return Err(SecureBootError::InvalidPe(
            "missing PE\\0\\0 signature".to_owned(),
        ));
    }

    let machine = read_u16_le(data, sig_end)?;
    let num_sections = usize::from(read_u16_le(
        data,
        pe_off
            .checked_add(6)
            .ok_or_else(|| SecureBootError::InvalidPe("header offset overflow".to_owned()))?,
    )?);
    let size_of_opt = usize::from(read_u16_le(
        data,
        pe_off
            .checked_add(20)
            .ok_or_else(|| SecureBootError::InvalidPe("header offset overflow".to_owned()))?,
    )?);

    let opt_off = coff_end;
    let opt_end = opt_off
        .checked_add(size_of_opt)
        .ok_or_else(|| SecureBootError::InvalidPe("optional header overflow".to_owned()))?;
    if opt_end > total || size_of_opt < 96 {
        return Err(SecureBootError::InvalidPe(
            "optional header truncated or out of bounds".to_owned(),
        ));
    }

    let magic = read_u16_le(data, opt_off)?;
    let (is_pe32_plus, num_rva_rel, data_dirs_rel, min_opt_size) = match magic {
        PE32_PLUS_MAGIC => (
            true,
            108usize,
            112usize,
            112usize.saturating_add(
                IMAGE_DIRECTORY_ENTRY_SECURITY
                    .saturating_add(1)
                    .saturating_mul(8),
            ),
        ),
        PE32_MAGIC => (
            false,
            92usize,
            96usize,
            96usize.saturating_add(
                IMAGE_DIRECTORY_ENTRY_SECURITY
                    .saturating_add(1)
                    .saturating_mul(8),
            ),
        ),
        other => {
            return Err(SecureBootError::InvalidPe(format!(
                "unsupported PE optional header magic {other:#06x}"
            )));
        }
    };
    if size_of_opt < min_opt_size {
        return Err(SecureBootError::InvalidPe(
            "optional header too small for security data directory".to_owned(),
        ));
    }

    let size_of_headers = usize::try_from(read_u32_le(
        data,
        opt_off.checked_add(60).ok_or_else(|| {
            SecureBootError::InvalidPe("SizeOfHeaders offset overflow".to_owned())
        })?,
    )?)
    .map_err(|_| SecureBootError::InvalidPe("SizeOfHeaders overflow".to_owned()))?;
    let checksum_offset = opt_off
        .checked_add(64)
        .ok_or_else(|| SecureBootError::InvalidPe("CheckSum offset overflow".to_owned()))?;
    let num_rva_and_sizes = usize::try_from(read_u32_le(
        data,
        opt_off
            .checked_add(num_rva_rel)
            .ok_or_else(|| SecureBootError::InvalidPe("NumberOfRvaAndSizes overflow".to_owned()))?,
    )?)
    .map_err(|_| SecureBootError::InvalidPe("NumberOfRvaAndSizes overflow".to_owned()))?;
    if num_rva_and_sizes <= IMAGE_DIRECTORY_ENTRY_SECURITY {
        return Err(SecureBootError::InvalidPe(
            "optional header lacks security data directory".to_owned(),
        ));
    }

    let cert_dir_offset = opt_off
        .checked_add(data_dirs_rel)
        .and_then(|o| o.checked_add(IMAGE_DIRECTORY_ENTRY_SECURITY.saturating_mul(8)))
        .ok_or_else(|| SecureBootError::InvalidPe("cert_dir offset overflow".to_owned()))?;
    let cert_table_offset = usize::try_from(read_u32_le(data, cert_dir_offset)?)
        .map_err(|_| SecureBootError::InvalidPe("cert_table_offset overflow".to_owned()))?;
    let cert_table_size = read_u32_le(
        data,
        cert_dir_offset.checked_add(4).ok_or_else(|| {
            SecureBootError::InvalidPe("cert_table_size offset overflow".to_owned())
        })?,
    )?;
    let cert_table_size_usize = usize::try_from(cert_table_size)
        .map_err(|_| SecureBootError::InvalidPe("cert_table_size overflow".to_owned()))?;

    let sec_table_off = opt_end;
    let sec_table_bytes = num_sections
        .checked_mul(40)
        .ok_or_else(|| SecureBootError::InvalidPe("section table size overflow".to_owned()))?;
    let sec_table_end = sec_table_off
        .checked_add(sec_table_bytes)
        .ok_or_else(|| SecureBootError::InvalidPe("section table end overflow".to_owned()))?;
    if sec_table_end > total || size_of_headers < sec_table_end || size_of_headers > total {
        return Err(SecureBootError::InvalidPe(
            "section table or SizeOfHeaders out of bounds".to_owned(),
        ));
    }

    if cert_table_size_usize > 0 {
        let cert_end = cert_table_offset
            .checked_add(cert_table_size_usize)
            .ok_or_else(|| {
                SecureBootError::InvalidCertificateTable(
                    "certificate table end overflow".to_owned(),
                )
            })?;
        if cert_table_offset < size_of_headers || cert_end != total {
            return Err(SecureBootError::InvalidCertificateTable(format!(
                "certificate table [{cert_table_offset}, {cert_end}) must reside at end of image (len={total})"
            )));
        }
    } else if cert_table_offset != 0 {
        return Err(SecureBootError::InvalidCertificateTable(
            "non-zero certificate table offset with zero size".to_owned(),
        ));
    }

    let file_end = total.saturating_sub(cert_table_size_usize);
    let mut sections = Vec::with_capacity(num_sections);
    let mut seen_names = BTreeSet::new();
    for i in 0..num_sections {
        let off = sec_table_off
            .checked_add(i.saturating_mul(40))
            .ok_or_else(|| SecureBootError::InvalidPe("section offset overflow".to_owned()))?;
        let name_end = off
            .checked_add(8)
            .ok_or_else(|| SecureBootError::InvalidPe("section name overflow".to_owned()))?;
        let raw_name = data
            .get(off..name_end)
            .ok_or_else(|| SecureBootError::InvalidPe("truncated section name".to_owned()))?;
        let trimmed = trim_nul_end(raw_name);
        if !trimmed.is_ascii() {
            return Err(SecureBootError::InvalidPe(format!(
                "non-ASCII PE section name at index {i}"
            )));
        }
        let name = String::from_utf8(trimmed.to_vec())
            .map_err(|_| SecureBootError::InvalidPe("invalid section name UTF-8".to_owned()))?;
        if !seen_names.insert(name.clone()) {
            return Err(SecureBootError::InvalidPe(format!(
                "duplicate PE section `{name}`"
            )));
        }
        let virtual_size = usize::try_from(read_u32_le(data, off.saturating_add(8))?)
            .map_err(|_| SecureBootError::InvalidPe("virtual_size overflow".to_owned()))?;
        let raw_size = usize::try_from(read_u32_le(data, off.saturating_add(16))?)
            .map_err(|_| SecureBootError::InvalidPe("raw_size overflow".to_owned()))?;
        let raw_ptr = usize::try_from(read_u32_le(data, off.saturating_add(20))?)
            .map_err(|_| SecureBootError::InvalidPe("raw_ptr overflow".to_owned()))?;
        if raw_size > 0 {
            let raw_end = raw_ptr
                .checked_add(raw_size)
                .ok_or_else(|| SecureBootError::InvalidPe("section raw end overflow".to_owned()))?;
            if raw_ptr < size_of_headers || raw_end > file_end {
                return Err(SecureBootError::InvalidPe(format!(
                    "section `{name}` raw range [{raw_ptr}, {raw_end}) out of bounds"
                )));
            }
        }
        sections.push(ParsedSection {
            name,
            virtual_size,
            raw_size,
            raw_ptr,
        });
    }

    Ok(ParsedPe {
        is_pe32_plus,
        machine,
        size_of_headers,
        checksum_offset,
        cert_dir_offset,
        cert_table_offset,
        cert_table_size,
        sections,
    })
}

fn compute_authenticode_digest(
    data: &[u8],
    pe: &ParsedPe,
) -> Result<[u8; SHA256_LEN], SecureBootError> {
    let mut hasher = Sha256::new();
    let after_csum = pe
        .checksum_offset
        .checked_add(4)
        .ok_or_else(|| SecureBootError::InvalidPe("checksum end overflow".to_owned()))?;
    let after_cert_dir = pe
        .cert_dir_offset
        .checked_add(8)
        .ok_or_else(|| SecureBootError::InvalidPe("cert_dir end overflow".to_owned()))?;

    let part1 = data
        .get(0..pe.checksum_offset)
        .ok_or_else(|| SecureBootError::InvalidPe("header part 1 out of bounds".to_owned()))?;
    let part2 = data
        .get(after_csum..pe.cert_dir_offset)
        .ok_or_else(|| SecureBootError::InvalidPe("header part 2 out of bounds".to_owned()))?;
    let part3 = data
        .get(after_cert_dir..pe.size_of_headers)
        .ok_or_else(|| SecureBootError::InvalidPe("header part 3 out of bounds".to_owned()))?;

    hasher.update(part1);
    hasher.update(part2);
    hasher.update(part3);

    let mut non_empty: Vec<&ParsedSection> =
        pe.sections.iter().filter(|s| s.raw_size > 0).collect();
    non_empty.sort_by_key(|s| s.raw_ptr);

    let mut sum_hashed = pe.size_of_headers;
    let mut prev_end = pe.size_of_headers;
    for sec in non_empty {
        if sec.raw_ptr < prev_end {
            return Err(SecureBootError::InvalidPe(format!(
                "overlapping PE section `{}` at {} < {}",
                sec.name, sec.raw_ptr, prev_end
            )));
        }
        let sec_end = sec
            .raw_ptr
            .checked_add(sec.raw_size)
            .ok_or_else(|| SecureBootError::InvalidPe("section end overflow".to_owned()))?;
        let slice = data
            .get(sec.raw_ptr..sec_end)
            .ok_or_else(|| SecureBootError::InvalidPe("section bytes out of bounds".to_owned()))?;
        hasher.update(slice);
        sum_hashed = sum_hashed
            .checked_add(sec.raw_size)
            .ok_or_else(|| SecureBootError::InvalidPe("hashed length overflow".to_owned()))?;
        prev_end = sec_end;
    }

    let cert_size = usize::try_from(pe.cert_table_size)
        .map_err(|_| SecureBootError::InvalidPe("cert_table_size overflow".to_owned()))?;
    let file_end = data.len().saturating_sub(cert_size);
    if file_end > sum_hashed {
        let tail = data
            .get(sum_hashed..file_end)
            .ok_or_else(|| SecureBootError::InvalidPe("trailing data out of bounds".to_owned()))?;
        hasher.update(tail);
    }

    let digest = hasher.finalize();
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Computes the Microsoft PE/COFF Authenticode SHA-256 digest of `data`.
///
/// # Errors
///
/// Returns [`SecureBootError::InvalidPe`] or [`SecureBootError::InvalidCertificateTable`]
/// if `data` is not a well-formed PE32/PE32+ image.
pub fn pe_authenticode_sha256(data: &[u8]) -> Result<[u8; SHA256_LEN], SecureBootError> {
    let pe = parse_pe(data)?;
    compute_authenticode_digest(data, &pe)
}

fn validate_certificate_table(data: &[u8], pe: &ParsedPe) -> Result<bool, SecureBootError> {
    let table_len = usize::try_from(pe.cert_table_size).map_err(|_| {
        SecureBootError::InvalidCertificateTable("cert_table_size overflow".to_owned())
    })?;
    if table_len == 0 {
        return Ok(false);
    }
    if table_len < 8 {
        return Err(SecureBootError::InvalidCertificateTable(
            "certificate table truncated (< 8 bytes)".to_owned(),
        ));
    }
    let table_end = pe.cert_table_offset.checked_add(table_len).ok_or_else(|| {
        SecureBootError::InvalidCertificateTable("certificate table end overflow".to_owned())
    })?;
    let table = data.get(pe.cert_table_offset..table_end).ok_or_else(|| {
        SecureBootError::InvalidCertificateTable("certificate table out of bounds".to_owned())
    })?;
    let dw_length = usize::try_from(read_u32_le(table, 0)?)
        .map_err(|_| SecureBootError::InvalidCertificateTable("dwLength overflow".to_owned()))?;
    let w_rev = read_u16_le(table, 4)?;
    let w_type = read_u16_le(table, 6)?;
    if w_rev != WIN_CERT_REVISION_2_0 {
        return Err(SecureBootError::InvalidCertificateTable(format!(
            "unsupported WIN_CERTIFICATE revision {w_rev:#06x}"
        )));
    }
    if w_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
        return Err(SecureBootError::InvalidCertificateTable(format!(
            "unsupported WIN_CERTIFICATE type {w_type:#06x}, expected PKCS_SIGNED_DATA"
        )));
    }
    if dw_length <= 8 || dw_length > table_len {
        return Err(SecureBootError::InvalidCertificateTable(format!(
            "invalid WIN_CERTIFICATE dwLength {dw_length} for table size {table_len}"
        )));
    }
    Ok(true)
}

/// Extracts a 64-character lowercase hex `dm-verity` root hash from a kernel
/// command line (`verity.root_hash=<hex>` or NineLives' `dm-mod.create="... verity ... sha256 <hex> ..."`).
///
/// # Errors
///
/// Returns [`SecureBootError::CmdlineHardeningViolation`] if a verity parameter is
/// present but malformed or all-zeros.
pub fn extract_verity_root_hash(cmdline: &str) -> Result<Option<String>, SecureBootError> {
    let tokens = split_cmdline_tokens(cmdline)?;
    for tok in &tokens {
        if let Some(val) = tok.strip_prefix("verity.root_hash=") {
            let norm = val.to_ascii_lowercase();
            validate_nonzero_sha256_hex(&norm, "verity.root_hash")?;
            return Ok(Some(norm));
        }
        if let Some(create_val) = tok.strip_prefix("dm-mod.create=") {
            let mut parts = create_val.splitn(5, ',');
            let _name = parts.next();
            let _uuid = parts.next();
            let _minor = parts.next();
            let _flags = parts.next();
            let Some(table) = parts.next() else {
                return Err(SecureBootError::CmdlineHardeningViolation(
                    "malformed dm-mod.create table".to_owned(),
                ));
            };
            let fields: Vec<&str> = table.split_whitespace().collect();
            // 0 <sectors> verity 1 <data> <hash> <dbs> <hbs> <blocks> <start> sha256 <roothash> <salt> ...
            if fields.get(2) == Some(&"verity") && fields.get(10) == Some(&"sha256") {
                let Some(&raw_hash) = fields.get(11) else {
                    return Err(SecureBootError::CmdlineHardeningViolation(
                        "dm-mod.create verity table missing root hash".to_owned(),
                    ));
                };
                let norm = raw_hash.to_ascii_lowercase();
                validate_nonzero_sha256_hex(&norm, "dm-mod.create roothash")?;
                return Ok(Some(norm));
            }
        }
    }
    Ok(None)
}

fn check_cmdline_hardening(cmdline: &str, require_strict: bool) -> Result<(), SecureBootError> {
    let tokens = split_cmdline_tokens(cmdline)?;
    for tok in &tokens {
        if FORBIDDEN_CMDLINE_TOKENS.contains(&tok.as_str()) {
            return Err(SecureBootError::CmdlineHardeningViolation(format!(
                "forbidden security-weakening flag `{tok}`"
            )));
        }
        if tok.starts_with("init=/bin/") || tok.starts_with("init=/sbin/") {
            return Err(SecureBootError::CmdlineHardeningViolation(format!(
                "forbidden interactive init override `{tok}`"
            )));
        }
    }
    if require_strict {
        if !tokens.iter().any(|t| t == "ro") {
            return Err(SecureBootError::CmdlineHardeningViolation(
                "missing required `ro` read-only root flag".to_owned(),
            ));
        }
        if !tokens.iter().any(|t| t == "lockdown=confidentiality") {
            return Err(SecureBootError::CmdlineHardeningViolation(
                "missing required `lockdown=confidentiality` flag".to_owned(),
            ));
        }
        if !tokens.iter().any(|t| t == "module.sig_enforce=1") {
            return Err(SecureBootError::CmdlineHardeningViolation(
                "missing required `module.sig_enforce=1` flag".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Verifies a UKI image's PE/COFF structure, Authenticode signature table,
/// `dbx` revocation status, `dm-verity` root hash binding, and cmdline policy.
///
/// # Errors
///
/// Fails closed on any PE corruption, missing signature, `dbx` revocation match,
/// `dm-verity` root hash mismatch, or cmdline hardening violation.
pub fn verify_uki_bytes(
    data: &[u8],
    expected_verity_root_hash: Option<&str>,
    policy: &SecureBootPolicy,
) -> Result<UkiVerification, SecureBootError> {
    if data.len() > MAX_UKI_BYTES {
        return Err(SecureBootError::InvalidPe(format!(
            "UKI exceeds maximum size of {MAX_UKI_BYTES} bytes"
        )));
    }
    let pe = parse_pe(data)?;
    let has_signature = validate_certificate_table(data, &pe)?;
    if policy.require_authenticode_signature && !has_signature {
        return Err(SecureBootError::MissingSignature);
    }

    let auth_digest = compute_authenticode_digest(data, &pe)?;
    let auth_hex = hex_encode(&auth_digest);
    if policy.dbx.contains(&auth_digest) {
        return Err(SecureBootError::RevokedByDbx {
            kind: "authenticode_sha256",
            digest_hex: auth_hex,
        });
    }

    let file_digest_raw = Sha256::digest(data);
    let mut file_digest = [0u8; SHA256_LEN];
    file_digest.copy_from_slice(&file_digest_raw);
    let file_hex = hex_encode(&file_digest);
    if policy.dbx.contains(&file_digest) {
        return Err(SecureBootError::RevokedByDbx {
            kind: "file_sha256",
            digest_hex: file_hex,
        });
    }

    let sections = extract_section_map(data, &pe);
    let cmdline_opt = match sections.get(".cmdline") {
        Some(raw) => {
            let trimmed = trim_nul_end(raw);
            let s = std::str::from_utf8(trimmed).map_err(|_| {
                SecureBootError::InvalidPe("`.cmdline` section is not valid UTF-8/ASCII".to_owned())
            })?;
            Some(s)
        }
        None => None,
    };

    let mut verity_root_hash_hex = None;
    if let Some(cmdline) = cmdline_opt {
        check_cmdline_hardening(cmdline, policy.require_cmdline_hardening)?;
        verity_root_hash_hex = extract_verity_root_hash(cmdline)?;
    } else if policy.require_verity_binding
        || policy.require_cmdline_hardening
        || expected_verity_root_hash.is_some()
    {
        return Err(SecureBootError::MissingCmdline);
    }

    if policy.require_verity_binding || expected_verity_root_hash.is_some() {
        let Some(ref actual_hash) = verity_root_hash_hex else {
            return Err(SecureBootError::MissingVerityRootHash);
        };
        if let Some(expected) = expected_verity_root_hash {
            let norm_expected = expected.to_ascii_lowercase();
            validate_nonzero_sha256_hex(&norm_expected, "expected_verity_root_hash")?;
            if *actual_hash != norm_expected {
                return Err(SecureBootError::VerityRootHashMismatch {
                    expected: norm_expected,
                    actual: actual_hash.clone(),
                });
            }
        }
    }

    Ok(UkiVerification {
        pe_format: if pe.is_pe32_plus {
            "pe32+".to_owned()
        } else {
            "pe32".to_owned()
        },
        machine: pe.machine,
        authenticode_sha256_hex: auth_hex,
        file_sha256_hex: file_hex,
        has_authenticode_signature: has_signature,
        certificate_table_bytes: pe.cert_table_size,
        verity_root_hash_hex,
        dbx_checked_entries: policy.dbx.len(),
        cmdline_hardening_checked: policy.require_cmdline_hardening,
    })
}

/// Reads and verifies a UKI file on disk (`O_NOFOLLOW`, bounded by [`MAX_UKI_BYTES`]).
///
/// # Errors
///
/// Returns [`SecureBootError`] on I/O errors or any Secure Boot policy violation.
pub fn verify_uki_file(
    path: &Path,
    expected_verity_root_hash: Option<&str>,
    policy: &SecureBootPolicy,
) -> Result<UkiVerification, SecureBootError> {
    let bytes = read_regular_capped(path, MAX_UKI_BYTES)?;
    verify_uki_bytes(&bytes, expected_verity_root_hash, policy)
}

/// Verifies the kernel/UKI artifact referenced by an [`UpdateManifest`] inside
/// `artifacts_dir` against `policy` and the manifest's `verity_root_hash_hex`.
///
/// # Errors
///
/// Returns [`SecureBootError`] if the UKI file fails Secure Boot, `dbx`, or
/// `dm-verity` root-hash binding checks.
pub fn verify_manifest_uki(
    manifest: &UpdateManifest,
    artifacts_dir: &Path,
    policy: &SecureBootPolicy,
) -> Result<UkiVerification, SecureBootError> {
    let uki_path = artifacts_dir.join(&manifest.artifacts.kernel.filename);
    let expected = if policy.require_verity_binding {
        Some(manifest.artifacts.verity_root_hash_hex.as_str())
    } else {
        None
    };
    verify_uki_file(&uki_path, expected, policy)
}

// ---------------------------------------------------------------------------
// Internal helpers (zero panics, zero indexing/slicing, checked arithmetic)

fn extract_section_map<'a>(data: &'a [u8], pe: &ParsedPe) -> BTreeMap<String, &'a [u8]> {
    let mut out = BTreeMap::new();
    for s in &pe.sections {
        let len = if s.virtual_size > 0 {
            s.virtual_size.min(s.raw_size)
        } else {
            s.raw_size
        };
        if let Some(end) = s.raw_ptr.checked_add(len)
            && let Some(slice) = data.get(s.raw_ptr..end)
        {
            out.insert(s.name.clone(), slice);
        }
    }
    out
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, SecureBootError> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| SecureBootError::InvalidPe("u16 offset overflow".to_owned()))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| SecureBootError::InvalidPe("truncated u16 field".to_owned()))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| SecureBootError::InvalidPe("invalid u16 slice".to_owned()))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, SecureBootError> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| SecureBootError::InvalidPe("u32 offset overflow".to_owned()))?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| SecureBootError::InvalidPe("truncated u32 field".to_owned()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| SecureBootError::InvalidPe("invalid u32 slice".to_owned()))?;
    Ok(u32::from_le_bytes(arr))
}

fn trim_nul_end(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if last == 0 {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_sha256_hex(hex_str: &str) -> Result<[u8; SHA256_LEN], String> {
    let norm = hex_str.trim().to_ascii_lowercase();
    let raw = hex_decode(&norm)?;
    let arr: [u8; SHA256_LEN] = raw
        .try_into()
        .map_err(|_| format!("expected 64 hex chars (32 bytes), got {} chars", norm.len()))?;
    Ok(arr)
}

fn validate_nonzero_sha256_hex(hex_str: &str, field: &str) -> Result<(), SecureBootError> {
    let arr = parse_sha256_hex(hex_str)
        .map_err(|e| SecureBootError::CmdlineHardeningViolation(format!("invalid {field}: {e}")))?;
    if arr == [0u8; SHA256_LEN] {
        return Err(SecureBootError::CmdlineHardeningViolation(format!(
            "{field} must not be all zeros"
        )));
    }
    Ok(())
}

/// Splits a Linux kernel command line respecting double-quoted values
/// (e.g., `dm-mod.create="root,,,ro,0 2048 verity ..."`).
fn split_cmdline_tokens(cmdline: &str) -> Result<Vec<String>, SecureBootError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in cmdline.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch.is_ascii_whitespace() && !in_quotes {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if in_quotes {
        return Err(SecureBootError::CmdlineHardeningViolation(
            "unterminated quote in UKI `.cmdline`".to_owned(),
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn read_regular_capped(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SecureBootError> {
    let mut file = open_regular_nofollow(path).map_err(|e| SecureBootError::Io(e.to_string()))?;
    let mut out = Vec::new();
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    Read::take(&mut file, cap)
        .read_to_end(&mut out)
        .map_err(|e| SecureBootError::Io(format!("read {}: {e}", path.display())))?;
    if out.len() > max_bytes {
        return Err(SecureBootError::Io(format!(
            "{}: exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(out)
}

/// Helper re-exported for tests/callers wanting the raw SHA-256 of an image slice.
#[must_use]
pub fn raw_file_sha256_hex(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    /// Builds a minimal valid PE32+ UKI image with arbitrary sections and optional
    /// Authenticode `WIN_CERTIFICATE` payload.
    fn build_synthetic_uki(sections: &[(&str, &[u8])], cert_payload: Option<&[u8]>) -> Vec<u8> {
        let pe_off: usize = 0x80;
        let opt_size: usize = 240; // Standard PE32+ Optional Header with 16 data directories
        let sec_table_off = pe_off + 24 + opt_size;
        let sec_table_end = sec_table_off + sections.len() * 40;
        let size_of_headers = (sec_table_end + 511) & !511;

        let mut img = vec![0u8; size_of_headers];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        // Machine = x86_64 (0x8664), NumberOfSections
        img[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        img[pe_off + 6..pe_off + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        img[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());

        let opt_off = pe_off + 24;
        img[opt_off..opt_off + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        img[opt_off + 60..opt_off + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes());
        img[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes());

        let mut rva: u32 = 0x1000;
        for (idx, (name, body)) in sections.iter().enumerate() {
            let raw_ptr = img.len();
            let padded_len = (body.len() + 511) & !511;
            let raw_size = padded_len.max(512);
            img.extend_from_slice(body);
            img.resize(raw_ptr + raw_size, 0);

            let sh = sec_table_off + idx * 40;
            let mut name_buf = [0u8; 8];
            let nb = name.as_bytes();
            name_buf[..nb.len().min(8)].copy_from_slice(&nb[..nb.len().min(8)]);
            img[sh..sh + 8].copy_from_slice(&name_buf);
            img[sh + 8..sh + 12].copy_from_slice(&(body.len() as u32).to_le_bytes());
            img[sh + 12..sh + 16].copy_from_slice(&rva.to_le_bytes());
            img[sh + 16..sh + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
            img[sh + 20..sh + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
            rva += ((raw_size as u32) + 0xfff) & !0xfff;
        }

        if let Some(pkcs7) = cert_payload {
            let pad = (8 - (img.len() % 8)) % 8;
            img.resize(img.len() + pad, 0);
            let cert_off = img.len();
            let dw_len = (8 + pkcs7.len()) as u32;
            img.extend_from_slice(&dw_len.to_le_bytes());
            img.extend_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
            img.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
            img.extend_from_slice(pkcs7);
            let cpad = (8 - ((img.len() - cert_off) % 8)) % 8;
            img.resize(img.len() + cpad, 0);
            let cert_size = (img.len() - cert_off) as u32;

            let cert_dir = opt_off + 112 + IMAGE_DIRECTORY_ENTRY_SECURITY * 8;
            img[cert_dir..cert_dir + 4].copy_from_slice(&(cert_off as u32).to_le_bytes());
            img[cert_dir + 4..cert_dir + 8].copy_from_slice(&cert_size.to_le_bytes());
        }

        img
    }

    fn build_esl_sha256_bytes(digests: &[[u8; 32]]) -> Vec<u8> {
        let sig_size: u32 = 16 + 32;
        let list_size: u32 = 28 + sig_size * (digests.len() as u32);
        let mut out = Vec::with_capacity(list_size as usize);
        out.extend_from_slice(&EFI_CERT_SHA256_GUID_LE);
        out.extend_from_slice(&list_size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&sig_size.to_le_bytes());
        for d in digests {
            out.extend_from_slice(&[0xaa; 16]); // owner GUID
            out.extend_from_slice(d);
        }
        out
    }

    #[test]
    fn valid_signed_uki_with_dm_verity_cmdline_verifies() {
        let roothash = sha256_hex(b"ninelives-root-erofs-v1");
        let cmdline = format!(
            "init=/usr/lib/ninelives/init ro lockdown=confidentiality module.sig_enforce=1 \
             dm-mod.create=\"root,,,ro,0 8192 verity 1 /dev/vda2 /dev/vda3 4096 4096 1024 0 sha256 {roothash} aabbccdd 1 panic_on_corruption\""
        );
        let uki = build_synthetic_uki(
            &[
                (".linux", b"kernel-image-bytes"),
                (".cmdline", cmdline.as_bytes()),
            ],
            Some(b"fake-der-pkcs7-signeddata-blob"),
        );

        let policy = SecureBootPolicy {
            require_cmdline_hardening: true,
            ..SecureBootPolicy::default()
        };
        let res = verify_uki_bytes(&uki, Some(&roothash), &policy).unwrap();
        assert_eq!(res.pe_format, "pe32+");
        assert_eq!(res.machine, 0x8664);
        assert!(res.has_authenticode_signature);
        assert_eq!(res.verity_root_hash_hex.as_deref(), Some(roothash.as_str()));
        assert!(res.cmdline_hardening_checked);
    }

    #[test]
    fn authenticode_digest_ignores_checksum_and_cert_table_but_detects_code_tampering() {
        let cmdline = format!("ro verity.root_hash={}", sha256_hex(b"root-tree"));
        let unsigned = build_synthetic_uki(
            &[
                (".linux", b"kernel-payload-v1"),
                (".cmdline", cmdline.as_bytes()),
            ],
            None,
        );
        let mut signed = build_synthetic_uki(
            &[
                (".linux", b"kernel-payload-v1"),
                (".cmdline", cmdline.as_bytes()),
            ],
            Some(b"pkcs7-signature-bytes-1234567890"),
        );

        let d_unsigned = pe_authenticode_sha256(&unsigned).unwrap();
        let d_signed = pe_authenticode_sha256(&signed).unwrap();
        assert_eq!(d_unsigned, d_signed);

        // Mutating PE CheckSum (opt_off + 64 = 0x80 + 24 + 64 = 0xd8) must NOT change digest.
        signed[0xd8..0xdc].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(pe_authenticode_sha256(&signed).unwrap(), d_unsigned);

        // Flipping 1 byte inside `.linux` MUST change the Authenticode digest.
        let linux_off = 0x400; // size_of_headers for 2 sections
        signed[linux_off] ^= 0x01;
        assert_ne!(pe_authenticode_sha256(&signed).unwrap(), d_unsigned);
    }

    #[test]
    fn rejects_truncated_and_corrupt_pe_images() {
        let policy = SecureBootPolicy::default();
        assert!(matches!(
            verify_uki_bytes(b"short", None, &policy),
            Err(SecureBootError::InvalidPe(_))
        ));
        let mut bad_pe = build_synthetic_uki(&[(".linux", b"abc")], Some(b"sig"));
        bad_pe[0x80..0x84].copy_from_slice(b"NOPE");
        assert!(matches!(
            verify_uki_bytes(&bad_pe, None, &policy),
            Err(SecureBootError::InvalidPe(_))
        ));

        // Duplicate section name rejected.
        let dup = build_synthetic_uki(&[(".cmdline", b"ro"), (".cmdline", b"rw")], Some(b"sig"));
        assert!(matches!(
            verify_uki_bytes(&dup, None, &policy),
            Err(SecureBootError::InvalidPe(_))
        ));
    }

    #[test]
    fn rejects_unsigned_uki_and_revoked_dbx_entries() {
        let roothash = sha256_hex(b"root-v2");
        let cmdline = format!("ro verity.root_hash={roothash}");
        let unsigned =
            build_synthetic_uki(&[(".linux", b"k"), (".cmdline", cmdline.as_bytes())], None);
        assert!(matches!(
            verify_uki_bytes(&unsigned, Some(&roothash), &SecureBootPolicy::default()),
            Err(SecureBootError::MissingSignature)
        ));

        let signed = build_synthetic_uki(
            &[(".linux", b"k"), (".cmdline", cmdline.as_bytes())],
            Some(b"valid-pkcs7-payload"),
        );
        let auth_digest = pe_authenticode_sha256(&signed).unwrap();

        // Revoke via UEFI binary EFI_SIGNATURE_LIST (.esl).
        let esl = build_esl_sha256_bytes(&[auth_digest]);
        let dbx = DbxRevocationList::from_bytes(&esl).unwrap();
        assert_eq!(dbx.len(), 1);
        let policy = SecureBootPolicy::with_dbx(dbx);
        assert!(matches!(
            verify_uki_bytes(&signed, Some(&roothash), &policy),
            Err(SecureBootError::RevokedByDbx {
                kind: "authenticode_sha256",
                ..
            })
        ));

        // Also revoke via JSON using raw file SHA-256.
        let file_sha = sha256_hex(&signed);
        let dbx_json = format!(r#"{{"revoked_sha256": ["{file_sha}"]}}"#);
        let dbx2 = DbxRevocationList::from_bytes(dbx_json.as_bytes()).unwrap();
        let policy2 = SecureBootPolicy::with_dbx(dbx2);
        assert!(matches!(
            verify_uki_bytes(&signed, Some(&roothash), &policy2),
            Err(SecureBootError::RevokedByDbx {
                kind: "file_sha256",
                ..
            })
        ));
    }

    #[test]
    fn rejects_verity_roothash_mismatch_and_cmdline_weakening() {
        let actual = sha256_hex(b"actual-root");
        let expected = sha256_hex(b"expected-root");
        let cmdline = format!("ro verity.root_hash={actual}");
        let signed = build_synthetic_uki(
            &[(".linux", b"k"), (".cmdline", cmdline.as_bytes())],
            Some(b"sig-payload"),
        );
        assert!(matches!(
            verify_uki_bytes(&signed, Some(&expected), &SecureBootPolicy::default()),
            Err(SecureBootError::VerityRootHashMismatch { .. })
        ));

        // Forbidden weakening flag (`mitigations=off`) rejected even without strict mode.
        let weak_cmd = format!("ro mitigations=off verity.root_hash={expected}");
        let weak_uki = build_synthetic_uki(
            &[(".linux", b"k"), (".cmdline", weak_cmd.as_bytes())],
            Some(b"sig-payload"),
        );
        assert!(matches!(
            verify_uki_bytes(&weak_uki, Some(&expected), &SecureBootPolicy::default()),
            Err(SecureBootError::CmdlineHardeningViolation(_))
        ));

        // Missing `lockdown=confidentiality` rejected when `require_cmdline_hardening = true`.
        let strict = SecureBootPolicy {
            require_cmdline_hardening: true,
            ..SecureBootPolicy::default()
        };
        assert!(matches!(
            verify_uki_bytes(&signed, Some(&actual), &strict),
            Err(SecureBootError::CmdlineHardeningViolation(_))
        ));
    }
}
