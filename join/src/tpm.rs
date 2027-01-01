//! The TPM 2.0 structures the attested join exchanges
//! (docs/components/attested-join.md, "The TPM code", #268): public areas,
//! `TPMS_ATTEST` and ECDSA signatures, decoded from the TPM's wire format,
//! and the issuer's checks on them.
//!
//! The layouts are TPM 2.0 Library Part 2's. Every integer is big-endian,
//! every `TPM2B_*` is a 2-byte size and that many bytes, and a decoder
//! refuses bytes left over. Both sides take these from the other side, so
//! every decoder is bounded by its input and has a fuzz target.
//!
//! This is slice 2: decoding and checking. Sending commands to
//! `/dev/tpmrm0` and `MakeCredential` come with the join's and the issuer's
//! steps.

use std::fmt;

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};

/// `TPM_GENERATED_VALUE`: every structure the TPM signs starts with it, so
/// a signed `TPMS_ATTEST` cannot be a digest the caller chose.
pub const GENERATED: u32 = 0xff54_4347;
/// `TPM_ST_ATTEST_CERTIFY`.
pub const ST_ATTEST_CERTIFY: u16 = 0x8017;
/// `TPM_ST_ATTEST_QUOTE`.
pub const ST_ATTEST_QUOTE: u16 = 0x8018;

/// `TPM_ALG_RSA`.
pub const ALG_RSA: u16 = 0x0001;
/// `TPM_ALG_SHA256`.
pub const ALG_SHA256: u16 = 0x000b;
/// `TPM_ALG_NULL`.
pub const ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_ECDSA`.
pub const ALG_ECDSA: u16 = 0x0018;
/// `TPM_ALG_ECC`.
pub const ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_RSAES`.
const ALG_RSAES: u16 = 0x0015;
/// `TPM_ALG_ECDAA`.
const ALG_ECDAA: u16 = 0x001a;
/// `TPM_ECC_NIST_P256`.
pub const ECC_NIST_P256: u16 = 0x0003;

/// `TPMA_OBJECT` bits the checks name.
pub mod attr {
    /// `fixedTPM`: the key cannot leave this TPM.
    pub const FIXED_TPM: u32 = 1 << 1;
    /// `fixedParent`: the key cannot move to another parent.
    pub const FIXED_PARENT: u32 = 1 << 4;
    /// `sensitiveDataOrigin`: the TPM made the private part.
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    /// `restricted`: a signing key signs only what the TPM produced.
    pub const RESTRICTED: u32 = 1 << 16;
    /// `decrypt`.
    pub const DECRYPT: u32 = 1 << 17;
    /// `sign`.
    pub const SIGN: u32 = 1 << 18;
}

/// The PCRs a join's quote covers, in the SHA-256 bank (attested-join.md,
/// "The exchange, with attestation", step 5).
pub const QUOTED_PCRS: [u8; 4] = [4, 11, 12, 13];

/// The most any one `TPM2B_*` in these structures holds: an RSA 4096
/// modulus is 512 bytes, and nothing else comes near it.
pub const MAX_TPM2B: usize = 1024;
/// The most a public area or an attest structure may be, whole.
pub const MAX_STRUCTURE: usize = 2048;
/// The most `TPMS_PCR_SELECTION` entries a quote may carry: one per bank.
const MAX_BANKS: u32 = 16;
/// The most bytes in one bank's PCR bitmap (`PCR_SELECT_MAX`).
const MAX_SELECT: u8 = 4;

/// Why bytes are not the structure they should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// It ends early.
    Short,
    /// Bytes are left after it.
    Trailing,
    /// A size is over its bound.
    TooLong,
    /// A field holds a value this code does not take.
    Value(&'static str),
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::Short => f.write_str("it ends early"),
            Malformed::Trailing => f.write_str("bytes are left after it"),
            Malformed::TooLong => f.write_str("a size is over its bound"),
            Malformed::Value(what) => write!(f, "unsupported {what}"),
        }
    }
}

impl std::error::Error for Malformed {}

/// Reads TPM wire format, never past its input.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Malformed::Short)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let bytes = self.take(N)?;
        bytes.try_into().map_err(|_| Malformed::Short)
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A `TPM2B_*`: a 2-byte size and at most `max` bytes.
    pub(crate) fn sized(&mut self, max: usize) -> Result<&'a [u8], Malformed> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(Malformed::TooLong);
        }
        self.take(len)
    }

    pub(crate) fn end(&self) -> Result<(), Malformed> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Malformed::Trailing)
        }
    }
}

/// A `TPMT_SYM_DEF_OBJECT` that is not null: algorithm, key bits and mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symmetric {
    /// The algorithm, such as `TPM_ALG_AES`.
    pub algorithm: u16,
    /// Its key size in bits.
    pub key_bits: u16,
    /// Its mode, such as `TPM_ALG_CFB`.
    pub mode: u16,
}

/// A scheme with a hash (`TPMT_ECC_SCHEME`, `TPMT_RSA_SCHEME`,
/// `TPMT_KDF_SCHEME`) that is not null.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scheme {
    /// The scheme, such as `TPM_ALG_ECDSA`.
    pub scheme: u16,
    /// Its hash, such as `TPM_ALG_SHA256`.
    pub hash: u16,
}

/// The key half of a public area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// `TPM_ALG_ECC`.
    Ecc {
        /// The curve, such as `TPM_ECC_NIST_P256`.
        curve: u16,
        /// The signing or key-exchange scheme, if any.
        scheme: Option<Scheme>,
        /// The KDF, if any.
        kdf: Option<Scheme>,
        /// The point's x coordinate, as the TPM gave it.
        x: Vec<u8>,
        /// Its y coordinate.
        y: Vec<u8>,
    },
    /// `TPM_ALG_RSA`.
    Rsa {
        /// The scheme, if any.
        scheme: Option<Scheme>,
        /// The modulus size in bits.
        bits: u16,
        /// The public exponent; 0 means 65537.
        exponent: u32,
        /// The modulus.
        modulus: Vec<u8>,
    },
}

/// A decoded `TPMT_PUBLIC`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    /// The hash its name is computed with.
    pub name_alg: u16,
    /// `TPMA_OBJECT`.
    pub attributes: u32,
    /// Its policy digest; empty when it has none.
    pub auth_policy: Vec<u8>,
    /// The symmetric algorithm of a storage key, such as an EK; `None` for
    /// a signing key.
    pub symmetric: Option<Symmetric>,
    /// The key.
    pub key: Key,
    /// The `TPMT_PUBLIC` bytes, as decoded: what its name hashes.
    pub encoded: Vec<u8>,
}

impl Public {
    /// Decodes a `TPM2B_PUBLIC`: a 2-byte size and a `TPMT_PUBLIC`.
    ///
    /// # Errors
    ///
    /// It is not one, or holds a type, curve or scheme shape this code does
    /// not take.
    pub fn parse_sized(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut r = Reader::new(bytes);
        let inner = r.sized(MAX_STRUCTURE)?;
        r.end()?;
        Self::parse(inner)
    }

    /// Decodes a `TPMT_PUBLIC`.
    ///
    /// # Errors
    ///
    /// As [`Public::parse_sized`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() > MAX_STRUCTURE {
            return Err(Malformed::TooLong);
        }
        let mut r = Reader::new(bytes);
        let kind = r.u16()?;
        let name_alg = r.u16()?;
        if name_alg != ALG_SHA256 {
            return Err(Malformed::Value("name algorithm"));
        }
        let attributes = r.u32()?;
        let auth_policy = r.sized(MAX_TPM2B)?.to_vec();
        let symmetric = symmetric(&mut r)?;
        let key = match kind {
            ALG_ECC => {
                let signing = scheme(&mut r)?;
                let curve = r.u16()?;
                let kdf = scheme(&mut r)?;
                let x = r.sized(MAX_TPM2B)?.to_vec();
                let y = r.sized(MAX_TPM2B)?.to_vec();
                Key::Ecc {
                    curve,
                    scheme: signing,
                    kdf,
                    x,
                    y,
                }
            }
            ALG_RSA => {
                let signing = scheme(&mut r)?;
                let bits = r.u16()?;
                let exponent = r.u32()?;
                let modulus = r.sized(MAX_TPM2B)?.to_vec();
                Key::Rsa {
                    scheme: signing,
                    bits,
                    exponent,
                    modulus,
                }
            }
            _ => return Err(Malformed::Value("key type")),
        };
        r.end()?;
        Ok(Self {
            name_alg,
            attributes,
            auth_policy,
            symmetric,
            key,
            encoded: bytes.to_vec(),
        })
    }

    /// Its TPM name: the name algorithm and the SHA-256 of the `TPMT_PUBLIC`.
    #[must_use]
    pub fn name(&self) -> [u8; 34] {
        let mut name = [0u8; 34];
        let (alg, digest) = name.split_at_mut(2);
        alg.copy_from_slice(&ALG_SHA256.to_be_bytes());
        digest.copy_from_slice(&Sha256::digest(&self.encoded));
        name
    }

    /// The SHA-256 of the `TPMT_PUBLIC`: what a token pins an EK by.
    #[must_use]
    pub fn pin(&self) -> [u8; 32] {
        Sha256::digest(&self.encoded).into()
    }

    /// Whether every bit of `set` is set and none of `clear` is.
    #[must_use]
    pub fn has(&self, set: u32, clear: u32) -> bool {
        self.attributes & set == set && self.attributes & clear == 0
    }

    /// The uncompressed P-256 point, `04 || x || y`, for an ECC P-256 key.
    #[must_use]
    pub fn p256_point(&self) -> Option<[u8; 65]> {
        let Key::Ecc { curve, x, y, .. } = &self.key else {
            return None;
        };
        if *curve != ECC_NIST_P256 {
            return None;
        }
        let mut point = [0u8; 65];
        let (tag, xy) = point.split_at_mut(1);
        tag.copy_from_slice(&[4]);
        let (px, py) = xy.split_at_mut(32);
        left_pad(px, x)?;
        left_pad(py, y)?;
        Some(point)
    }
}

/// Copies `value` into the end of `out`, which is zeroed before; `None`
/// when it is longer.
fn left_pad(out: &mut [u8], value: &[u8]) -> Option<()> {
    let start = out.len().checked_sub(value.len())?;
    out.fill(0);
    out.get_mut(start..)?.copy_from_slice(value);
    Some(())
}

fn symmetric(r: &mut Reader<'_>) -> Result<Option<Symmetric>, Malformed> {
    let algorithm = r.u16()?;
    if algorithm == ALG_NULL {
        return Ok(None);
    }
    Ok(Some(Symmetric {
        algorithm,
        key_bits: r.u16()?,
        mode: r.u16()?,
    }))
}

fn scheme(r: &mut Reader<'_>) -> Result<Option<Scheme>, Malformed> {
    let scheme = r.u16()?;
    if scheme == ALG_NULL {
        return Ok(None);
    }
    // Two schemes are not just a hash: ECDAA carries a count after it, and
    // RSAES carries nothing. No key here uses either, and read as the
    // others they would shift every field after them.
    if scheme == ALG_ECDAA {
        return Err(Malformed::Value("scheme ECDAA"));
    }
    if scheme == ALG_RSAES {
        return Err(Malformed::Value("scheme RSAES"));
    }
    Ok(Some(Scheme {
        scheme,
        hash: r.u16()?,
    }))
}

/// What a `TPMS_ATTEST` says was attested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attested {
    /// `TPMS_QUOTE_INFO`.
    Quote {
        /// Each bank's hash and PCR bitmap, as given.
        selection: Vec<(u16, Vec<u8>)>,
        /// The digest of the selected PCRs' values.
        digest: Vec<u8>,
    },
    /// `TPMS_CERTIFY_INFO`.
    Certify {
        /// The certified object's name.
        name: Vec<u8>,
        /// Its qualified name.
        qualified_name: Vec<u8>,
    },
}

/// A decoded `TPMS_ATTEST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attest {
    /// The signing key's qualified name.
    pub qualified_signer: Vec<u8>,
    /// The caller's qualifying data.
    pub extra_data: Vec<u8>,
    /// The TPM's clock, in milliseconds.
    pub clock: u64,
    /// The reset count.
    pub reset_count: u32,
    /// The restart count.
    pub restart_count: u32,
    /// Whether the clock has not gone back.
    pub safe: bool,
    /// The TPM firmware's version.
    pub firmware: u64,
    /// What was attested.
    pub attested: Attested,
}

impl Attest {
    /// Decodes the bytes the TPM signed: a `TPMS_ATTEST`, the content of a
    /// `TPM2B_ATTEST`. Only quotes and certifies are taken.
    ///
    /// # Errors
    ///
    /// It is not one, its magic is not [`GENERATED`], or it is another kind.
    pub fn parse(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() > MAX_STRUCTURE {
            return Err(Malformed::TooLong);
        }
        let mut r = Reader::new(bytes);
        if r.u32()? != GENERATED {
            return Err(Malformed::Value("magic: not TPM-generated"));
        }
        let kind = r.u16()?;
        let qualified_signer = r.sized(MAX_TPM2B)?.to_vec();
        let extra_data = r.sized(MAX_TPM2B)?.to_vec();
        let clock = r.u64()?;
        let reset_count = r.u32()?;
        let restart_count = r.u32()?;
        let safe = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Malformed::Value("clock safe flag")),
        };
        let firmware = r.u64()?;
        let attested = match kind {
            ST_ATTEST_QUOTE => {
                let count = r.u32()?;
                if count > MAX_BANKS {
                    return Err(Malformed::TooLong);
                }
                let mut selection = Vec::new();
                for _ in 0..count {
                    let hash = r.u16()?;
                    let size = r.u8()?;
                    if size > MAX_SELECT {
                        return Err(Malformed::TooLong);
                    }
                    selection.push((hash, r.take(usize::from(size))?.to_vec()));
                }
                let digest = r.sized(MAX_TPM2B)?.to_vec();
                Attested::Quote { selection, digest }
            }
            ST_ATTEST_CERTIFY => Attested::Certify {
                name: r.sized(MAX_TPM2B)?.to_vec(),
                qualified_name: r.sized(MAX_TPM2B)?.to_vec(),
            },
            _ => return Err(Malformed::Value("attestation type")),
        };
        r.end()?;
        Ok(Self {
            qualified_signer,
            extra_data,
            clock,
            reset_count,
            restart_count,
            safe,
            firmware,
            attested,
        })
    }
}

/// An ECDSA P-256 signature from a `TPMT_SIGNATURE`, as `r || s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; 64]);

impl Signature {
    /// Decodes a `TPMT_SIGNATURE`. Only ECDSA with SHA-256 is taken.
    ///
    /// # Errors
    ///
    /// It is not one, or is another scheme, or `r` or `s` is longer than 32
    /// bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut r = Reader::new(bytes);
        if r.u16()? != ALG_ECDSA {
            return Err(Malformed::Value("signature scheme"));
        }
        if r.u16()? != ALG_SHA256 {
            return Err(Malformed::Value("signature hash"));
        }
        let sig_r = r.sized(32)?;
        let sig_s = r.sized(32)?;
        r.end()?;
        let mut out = [0u8; 64];
        let (pr, ps) = out.split_at_mut(32);
        left_pad(pr, sig_r).ok_or(Malformed::TooLong)?;
        left_pad(ps, sig_s).ok_or(Malformed::TooLong)?;
        Ok(Self(out))
    }
}

/// Why the issuer refuses what a machine sent (attested-join.md, step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A structure does not decode.
    Malformed(&'static str, Malformed),
    /// The AK is not a restricted, TPM-made, fixed P-256 ECDSA signing key.
    AttestationKey(&'static str),
    /// The structure is a different kind from the one asked for.
    Kind,
    /// The AK's signature does not verify.
    Signature,
    /// The qualifying data is not this exchange's.
    Qualifying,
    /// The quote does not select exactly PCRs 4, 11, 12 and 13 in the
    /// SHA-256 bank.
    Selection,
    /// The quote's digest is not the digest of the PCR values sent.
    PcrDigest,
    /// The certified name is not the cluster key's.
    CertifiedName,
    /// The cluster key is not a fixed, TPM-made signing key.
    ClusterKey(&'static str),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Malformed(what, why) => write!(f, "{what}: {why}"),
            Refused::AttestationKey(why) => write!(f, "attestation key: {why}"),
            Refused::Kind => f.write_str("not the attestation asked for"),
            Refused::Signature => f.write_str("the attestation key's signature does not verify"),
            Refused::Qualifying => f.write_str("the qualifying data is not this exchange's"),
            Refused::Selection => {
                f.write_str("the quote does not cover exactly PCRs 4, 11, 12 and 13 (SHA-256)")
            }
            Refused::PcrDigest => f.write_str("the quote's digest is not the PCR values sent"),
            Refused::CertifiedName => f.write_str("the certified key is not the cluster key"),
            Refused::ClusterKey(why) => write!(f, "cluster key: {why}"),
        }
    }
}

impl std::error::Error for Refused {}

/// What every key the TPM made and keeps has: `fixedTPM`, `fixedParent`
/// and `sensitiveDataOrigin`.
pub const TPM_MADE: u32 = attr::FIXED_TPM | attr::FIXED_PARENT | attr::SENSITIVE_DATA_ORIGIN;

/// Checks the AK's public area: restricted, sign, fixed to this TPM and
/// made by it, not decrypt, and an ECDSA P-256 key with SHA-256, so only
/// the TPM can have made it and it signs only what the TPM produced.
///
/// # Errors
///
/// [`Refused::AttestationKey`] with the first thing wrong.
pub fn check_ak(ak: &Public) -> Result<[u8; 65], Refused> {
    if !ak.has(TPM_MADE | attr::RESTRICTED | attr::SIGN, attr::DECRYPT) {
        return Err(Refused::AttestationKey(
            "not restricted, sign, fixedTPM, fixedParent and sensitiveDataOrigin without decrypt",
        ));
    }
    let Key::Ecc { scheme, .. } = &ak.key else {
        return Err(Refused::AttestationKey("not an ECC key"));
    };
    if *scheme
        != Some(Scheme {
            scheme: ALG_ECDSA,
            hash: ALG_SHA256,
        })
    {
        return Err(Refused::AttestationKey("not ECDSA with SHA-256"));
    }
    ak.p256_point()
        .ok_or(Refused::AttestationKey("not a P-256 key"))
}

/// Decodes `attest`, checks it is TPM-generated, of `kind`, signed by `ak`
/// and carries `qualifying`.
fn signed(
    ak: &Public,
    attest: &[u8],
    signature: &[u8],
    qualifying: &[u8],
    kind: u16,
) -> Result<Attest, Refused> {
    let point = check_ak(ak)?;
    // The type is read before the whole, so a well-formed attest of the
    // other kind says so rather than failing to decode.
    let header: Option<[u8; 6]> = attest.get(..6).and_then(|h| h.try_into().ok());
    if let Some([_, _, _, _, a, b]) = header
        && u16::from_be_bytes([a, b]) != kind
    {
        return Err(Refused::Kind);
    }
    let parsed = Attest::parse(attest).map_err(|e| Refused::Malformed("attestation", e))?;
    let signature = Signature::parse(signature).map_err(|e| Refused::Malformed("signature", e))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(attest, &signature.0)
        .map_err(|_| Refused::Signature)?;
    if parsed.extra_data != qualifying {
        return Err(Refused::Qualifying);
    }
    Ok(parsed)
}

/// What a renewal's TPM signature covers, before the TPM's SHA-256
/// (attested-join.md, "Renewal layouts"): the label, then the Renew
/// connection's exporter output. The label keeps it apart from every other
/// use of the cluster key.
pub const RENEW_TPM_LABEL: &[u8] = b"ninelives-renew-tpm-v1";

/// The message a renewal's TPM signature is over; the TPM signs its SHA-256.
#[must_use]
pub fn renew_tpm_message(exporter: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(RENEW_TPM_LABEL.len().saturating_add(32));
    m.extend_from_slice(RENEW_TPM_LABEL);
    m.extend_from_slice(exporter);
    m
}

/// Checks a renewal's signature by the cluster key the node joined with,
/// over [`renew_tpm_message`] of `exporter`.
///
/// # Errors
///
/// [`Refused::ClusterKey`] for a key that is not P-256,
/// [`Refused::Malformed`] for a signature that does not read, and
/// [`Refused::Signature`] for one that does not verify.
pub fn check_renew_signature(
    cluster_key: &Public,
    exporter: &[u8; 32],
    signature: &[u8],
) -> Result<(), Refused> {
    let point = cluster_key
        .p256_point()
        .ok_or(Refused::ClusterKey("not a P-256 key"))?;
    let signature = Signature::parse(signature).map_err(|e| Refused::Malformed("signature", e))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&renew_tpm_message(exporter), &signature.0)
        .map_err(|_| Refused::Signature)
}

/// Checks a quote (attested-join.md, step 6, checks 2 and 3): signed by
/// `ak`, over `qualifying`, selecting exactly [`QUOTED_PCRS`] in the
/// SHA-256 bank, with the digest of `pcrs`, the four values in that order.
///
/// # Errors
///
/// The first check that fails.
pub fn check_quote(
    ak: &Public,
    attest: &[u8],
    signature: &[u8],
    qualifying: &[u8],
    pcrs: &[[u8; 32]; 4],
) -> Result<Attest, Refused> {
    let parsed = signed(ak, attest, signature, qualifying, ST_ATTEST_QUOTE)?;
    let Attested::Quote { selection, digest } = &parsed.attested else {
        return Err(Refused::Kind);
    };
    let [(hash, bitmap)] = selection.as_slice() else {
        return Err(Refused::Selection);
    };
    if *hash != ALG_SHA256 || !bitmap_is(bitmap, &QUOTED_PCRS) {
        return Err(Refused::Selection);
    }
    // The TPM hashes the selected PCRs in ascending index order, which is
    // QUOTED_PCRS's order.
    let mut h = Sha256::new();
    for value in pcrs {
        h.update(value);
    }
    if digest.as_slice() != h.finalize().as_slice() {
        return Err(Refused::PcrDigest);
    }
    Ok(parsed)
}

/// Whether `bitmap` selects exactly `pcrs` and nothing else.
fn bitmap_is(bitmap: &[u8], pcrs: &[u8]) -> bool {
    let mut want = [0u8; MAX_SELECT as usize];
    for pcr in pcrs {
        let (byte, bit) = (usize::from(pcr / 8), pcr % 8);
        match want.get_mut(byte) {
            Some(b) => *b |= 1 << bit,
            None => return false,
        }
    }
    // Every selected byte matches, and any byte the bitmap does not carry
    // selects nothing.
    want.iter().enumerate().all(|(i, w)| match bitmap.get(i) {
        Some(b) => b == w,
        None => *w == 0,
    })
}

/// Checks a certify of the cluster key (attested-join.md, step 6, checks 2
/// and 6): signed by `ak`, over `qualifying`, naming `cluster_key`, which
/// is a fixed, TPM-made signing key that cannot decrypt.
///
/// # Errors
///
/// The first check that fails.
pub fn check_certify(
    ak: &Public,
    attest: &[u8],
    signature: &[u8],
    qualifying: &[u8],
    cluster_key: &Public,
) -> Result<Attest, Refused> {
    let parsed = signed(ak, attest, signature, qualifying, ST_ATTEST_CERTIFY)?;
    let Attested::Certify { name, .. } = &parsed.attested else {
        return Err(Refused::Kind);
    };
    if name.as_slice() != cluster_key.name().as_slice() {
        return Err(Refused::CertifiedName);
    }
    if !cluster_key.has(TPM_MADE | attr::SIGN, attr::DECRYPT | attr::RESTRICTED) {
        return Err(Refused::ClusterKey(
            "not unrestricted sign, fixedTPM, fixedParent and sensitiveDataOrigin without decrypt",
        ));
    }
    if cluster_key.p256_point().is_none() {
        return Err(Refused::ClusterKey("not a P-256 key"));
    }
    Ok(parsed)
}

pub mod command;
pub mod eventlog;
#[cfg(test)]
pub(crate) mod testing;

#[cfg(test)]
mod tests;
