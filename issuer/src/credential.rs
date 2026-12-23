//! MakeCredential in software (attested-join.md, step 4): a secret
//! encrypted to a machine's EK and bound to its AK's name, which only the
//! TPM holding both keys can open with ActivateCredential. The issuer needs
//! no TPM of its own for it.
//!
//! The steps are TPM 2.0 Part 1's "Protection of Credentials" with the
//! ECC secret sharing of its Annex C: an ephemeral ECDH key with the EK
//! gives a seed through KDFe; KDFa turns the seed into an AES-128 key for
//! the credential, in CFB mode with a zero IV, and an HMAC key over the
//! result and the AK's name.
//!
//! An ECC P-256 EK (the TCG's template L-2) only, for now. An RSA EK needs
//! RSA-OAEP, which the issuer's crypto library does not do.

use std::fmt;

use aes::Aes128;
use aes::cipher::{Block, BlockCipherEncrypt, KeyInit};
use ninelives_join::tpm::{ALG_SHA256, ECC_NIST_P256, Key, Public, attr};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hmac;
use ring::rand::SecureRandom;
use sha2::{Digest, Sha256};

/// The longest credential: a SHA-256's size, as the exchange sends.
pub const MAX_CREDENTIAL: usize = 32;

/// A credential: the `TPM2B_ID_OBJECT`'s and the `TPM2B_ENCRYPTED_SECRET`'s
/// contents, as ActivateCredential takes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    /// The integrity HMAC and the encrypted secret.
    pub blob: Vec<u8>,
    /// The ephemeral ECDH public point.
    pub secret: Vec<u8>,
}

/// Why no credential was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmade {
    /// The EK is not an ECC P-256 storage key with AES-128-CFB and SHA-256
    /// names, the only EK this makes credentials for.
    Ek,
    /// The secret is empty or longer than [`MAX_CREDENTIAL`].
    Secret,
    /// The random source or the ECDH failed.
    Crypto,
}

impl fmt::Display for Unmade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unmade::Ek => "the EK is not an ECC P-256 EK this issuer can make credentials for",
            Unmade::Secret => "the credential is empty or too long",
            Unmade::Crypto => "the key agreement failed",
        })
    }
}

impl std::error::Error for Unmade {}

/// KDFa with HMAC-SHA256 (Part 1, 11.4.10.2): `bits` bits from `key`, for
/// `label` (without its terminating zero, which this adds) and the two
/// contexts.
fn kdfa(key: &[u8], label: &[u8], context_u: &[u8], context_v: &[u8], bits: u32) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let want = usize::try_from(bits / 8).unwrap_or(0);
    let mut out = Vec::with_capacity(want.saturating_add(32));
    let mut counter = 1u32;
    while out.len() < want {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&counter.to_be_bytes());
        ctx.update(label);
        ctx.update(&[0]);
        ctx.update(context_u);
        ctx.update(context_v);
        ctx.update(&bits.to_be_bytes());
        out.extend_from_slice(ctx.sign().as_ref());
        counter = counter.saturating_add(1);
    }
    out.truncate(want);
    out
}

/// KDFe with SHA-256 (Part 1, 11.4.10.3): `bits` bits from the shared
/// secret `z`, for `label` (terminating zero added) and the two parties'
/// x coordinates.
fn kdfe(z: &[u8], label: &[u8], party_u: &[u8], party_v: &[u8], bits: u32) -> Vec<u8> {
    let want = usize::try_from(bits / 8).unwrap_or(0);
    let mut out = Vec::with_capacity(want.saturating_add(32));
    let mut counter = 1u32;
    while out.len() < want {
        let mut h = Sha256::new();
        h.update(counter.to_be_bytes());
        h.update(z);
        h.update(label);
        h.update([0]);
        h.update(party_u);
        h.update(party_v);
        out.extend_from_slice(&h.finalize());
        counter = counter.saturating_add(1);
    }
    out.truncate(want);
    out
}

/// AES-128 in CFB mode (CFB128) from `iv`. The TPM's credential
/// protection uses a zero IV.
fn cfb_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes128::new_from_slice(key).ok()?;
    let mut feedback = Block::<Aes128>::default();
    feedback.copy_from_slice(iv);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut stream = feedback;
        cipher.encrypt_block(&mut stream);
        let start = out.len();
        out.extend(chunk.iter().zip(stream.iter()).map(|(p, k)| p ^ k));
        let written = out.get(start..)?;
        if written.len() == 16 {
            feedback.copy_from_slice(written);
        }
    }
    Some(out)
}

/// The EK's point, `04 || x || y`, if it is the EK this takes: ECC P-256,
/// SHA-256 names, a restricted decrypt key whose children are protected
/// with AES-128 in CFB mode.
fn ek_point(ek: &Public) -> Option<[u8; 65]> {
    let Key::Ecc { curve, x, y, .. } = &ek.key else {
        return None;
    };
    let symmetric = ek.symmetric?;
    if *curve != ECC_NIST_P256
        || ek.name_alg != ALG_SHA256
        || !ek.has(attr::RESTRICTED | attr::DECRYPT, attr::SIGN)
        || (symmetric.algorithm, symmetric.key_bits, symmetric.mode) != (0x0006, 128, 0x0043)
        || x.len() != 32
        || y.len() != 32
    {
        return None;
    }
    let mut point = [0u8; 65];
    let (tag, xy) = point.split_at_mut(1);
    tag.copy_from_slice(&[4]);
    let (px, py) = xy.split_at_mut(32);
    px.copy_from_slice(x);
    py.copy_from_slice(y);
    Some(point)
}

fn sized(out: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    out.extend_from_slice(&u16::try_from(bytes.len()).ok()?.to_be_bytes());
    out.extend_from_slice(bytes);
    Some(())
}

/// The `TPMS_ID_OBJECT` that protects `secret` for the object named
/// `ak_name` with the seed both sides share: the HMAC, then the encrypted
/// `TPM2B_DIGEST`.
fn protect(seed: &[u8], ak_name: &[u8], secret: &[u8]) -> Result<Vec<u8>, Unmade> {
    let sym = kdfa(seed, b"STORAGE", ak_name, &[], 128);
    let mut plain = Vec::with_capacity(secret.len().saturating_add(2));
    sized(&mut plain, secret).ok_or(Unmade::Secret)?;
    let encrypted = cfb_encrypt(&sym, &[0; 16], &plain).ok_or(Unmade::Crypto)?;
    let integrity = hmac::Key::new(hmac::HMAC_SHA256, &kdfa(seed, b"INTEGRITY", &[], &[], 256));
    let mut ctx = hmac::Context::with_key(&integrity);
    ctx.update(&encrypted);
    ctx.update(ak_name);
    let mut blob = Vec::new();
    sized(&mut blob, ctx.sign().as_ref()).ok_or(Unmade::Crypto)?;
    blob.extend_from_slice(&encrypted);
    Ok(blob)
}

/// Makes a credential carrying `secret` for the AK named `ak_name`, which
/// only the TPM holding `ek` can open.
///
/// # Errors
///
/// See [`Unmade`].
pub fn make(
    ek: &Public,
    ak_name: &[u8],
    secret: &[u8],
    rng: &dyn SecureRandom,
) -> Result<Credential, Unmade> {
    if secret.is_empty() || secret.len() > MAX_CREDENTIAL {
        return Err(Unmade::Secret);
    }
    let point = ek_point(ek).ok_or(Unmade::Ek)?;
    let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, rng).map_err(|_| Unmade::Crypto)?;
    let public = ephemeral.compute_public_key().map_err(|_| Unmade::Crypto)?;
    let public = public.as_ref();
    let (eu_x, eu_y) = (
        public.get(1..33).ok_or(Unmade::Crypto)?,
        public.get(33..65).ok_or(Unmade::Crypto)?,
    );
    let ek_x = point.get(1..33).ok_or(Unmade::Crypto)?;
    let seed = agree_ephemeral(ephemeral, &UnparsedPublicKey::new(&ECDH_P256, point), |z| {
        kdfe(z, b"IDENTITY", eu_x, ek_x, 256)
    })
    .map_err(|_| Unmade::Crypto)?;

    let blob = protect(&seed, ak_name, secret)?;

    let mut point_out = Vec::with_capacity(68);
    sized(&mut point_out, eu_x).ok_or(Unmade::Crypto)?;
    sized(&mut point_out, eu_y).ok_or(Unmade::Crypto)?;
    Ok(Credential {
        blob,
        secret: point_out,
    })
}

#[cfg(test)]
mod tests;
