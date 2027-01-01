//! MakeCredential in software (attested-join.md, step 4): a secret
//! encrypted to a machine's EK and bound to its AK's name, which only the
//! TPM holding both keys can open with ActivateCredential. The issuer needs
//! no TPM of its own for it.
//!
//! The steps are TPM 2.0 Part 1's "Protection of Credentials" with both:
//! - ECC secret sharing (Annex C, template L-2, ECC P-256): an ephemeral ECDH
//!   key with the EK gives a seed through KDFe;
//! - RSA secret sharing (Annex B.10.2, template L-1, RSA 2048): a random
//!   32-byte seed encrypted to the EK with RSAES-OAEP-SHA256 and label
//!   `"IDENTITY\0"`.
//!
//! In both cases KDFa turns the seed into an AES-128 key for the credential
//! in CFB mode with a zero IV, and an HMAC key over the result and the AK's
//! name.

use std::fmt;

use aes::Aes128;
use aes::cipher::{Block, BlockCipherEncrypt, KeyInit};
use ninelives_join::tpm::{ALG_SHA256, ECC_NIST_P256, Key, Public, TPM_MADE, attr};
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
    /// The ephemeral ECDH public point (ECC EK) or OAEP ciphertext (RSA EK).
    pub secret: Vec<u8>,
}

/// Why no credential was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmade {
    /// The EK is not an ECC P-256 or RSA 2048 storage key with AES-128-CFB
    /// and SHA-256 names.
    Ek,
    /// The secret is empty or longer than [`MAX_CREDENTIAL`].
    Secret,
    /// The random source or the key agreement / encryption failed.
    Crypto,
}

impl fmt::Display for Unmade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unmade::Ek => {
                "the EK is not an ECC P-256 or RSA 2048 EK this issuer can make credentials for"
            }
            Unmade::Secret => "the credential is empty or too long",
            Unmade::Crypto => "the key agreement or encryption failed",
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

/// Common storage-key attributes shared by ECC L-2 and RSA L-1 EKs.
fn valid_ek_common(ek: &Public) -> bool {
    let Some(symmetric) = ek.symmetric else {
        return false;
    };
    ek.name_alg == ALG_SHA256
        && ek.has(TPM_MADE | attr::RESTRICTED | attr::DECRYPT, attr::SIGN)
        && (symmetric.algorithm, symmetric.key_bits, symmetric.mode) == (0x0006, 128, 0x0043)
}

/// The EK's point, `04 || x || y`, if it is a valid ECC P-256 EK.
fn ek_point(ek: &Public) -> Option<[u8; 65]> {
    if !valid_ek_common(ek) {
        return None;
    }
    let Key::Ecc { curve, x, y, .. } = &ek.key else {
        return None;
    };
    if *curve != ECC_NIST_P256 || x.len() != 32 || y.len() != 32 {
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

/// The RSA 2048 EK's modulus (256 bytes big-endian) and odd exponent >= 3,
/// if it is a valid RSA 2048 EK.
fn ek_rsa(ek: &Public) -> Option<([u8; 256], u32)> {
    if !valid_ek_common(ek) {
        return None;
    }
    let Key::Rsa {
        bits,
        exponent,
        modulus,
        ..
    } = &ek.key
    else {
        return None;
    };
    if *bits != 2048 {
        return None;
    }
    let n: [u8; 256] = modulus.as_slice().try_into().ok()?;
    // 2048-bit odd modulus: MSB and LSB both set.
    let first = *n.first()?;
    let last = *n.last()?;
    if (first & 0x80) == 0 || (last & 1) == 0 {
        return None;
    }
    let exp = if *exponent == 0 { 65_537 } else { *exponent };
    if exp < 3 || (exp & 1) == 0 {
        return None;
    }
    Some((n, exp))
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

/// XORs `MGF1-SHA256(seed, out.len())` into `out` (RFC 8017 B.2.1).
fn mgf1_sha256_xor(seed: &[u8], out: &mut [u8]) {
    let mut counter = 0u32;
    for chunk in out.chunks_mut(32) {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        let digest = h.finalize();
        for (o, d) in chunk.iter_mut().zip(digest.iter()) {
            *o ^= *d;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Encodes `seed` (32 bytes) with RSAES-OAEP-SHA256 for a 2048-bit modulus
/// using TPM 2.0's `"IDENTITY\0"` label and caller-supplied 32-byte `oaep_seed`.
pub(crate) fn oaep_encode_2048(seed: &[u8; 32], oaep_seed: &[u8; 32]) -> [u8; 256] {
    // k = 256, hLen = 32, mLen = 32 => PS = 158 zero bytes, DB = 223 bytes.
    let mut em = [0u8; 256];
    let lhash = Sha256::digest(b"IDENTITY\0");
    let (_, rest) = em.split_at_mut(1);
    let (masked_seed, masked_db) = rest.split_at_mut(32);
    // masked_db starts as DB = lHash (32) || PS (158 zeros) || 0x01 || seed (32).
    let (db_lhash, after_lhash) = masked_db.split_at_mut(32);
    db_lhash.copy_from_slice(&lhash);
    let (_, tail) = after_lhash.split_at_mut(158);
    let (one, db_msg) = tail.split_at_mut(1);
    one.copy_from_slice(&[0x01]);
    db_msg.copy_from_slice(seed);
    // maskedDB = DB ^ MGF1(oaep_seed, 223)
    mgf1_sha256_xor(oaep_seed, masked_db);
    // maskedSeed = oaep_seed ^ MGF1(maskedDB, 32)
    masked_seed.copy_from_slice(oaep_seed);
    mgf1_sha256_xor(masked_db, masked_seed);
    em
}

/// 2048-bit unsigned integer in 32 little-endian 64-bit limbs.
type U2048 = [u64; 32];

fn u2048_from_be(bytes: &[u8; 256]) -> U2048 {
    let mut out = [0u64; 32];
    let (chunks, _) = bytes.as_chunks::<8>();
    for (limb, chunk) in out.iter_mut().rev().zip(chunks) {
        *limb = u64::from_be_bytes(*chunk);
    }
    out
}

fn u2048_to_be(limbs: &U2048) -> [u8; 256] {
    let mut out = [0u8; 256];
    let (chunks, _) = out.as_chunks_mut::<8>();
    for (limb, chunk) in limbs.iter().rev().zip(chunks) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn u2048_ge(a: &U2048, b: &U2048) -> bool {
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        if x != y {
            return x > y;
        }
    }
    true
}

fn u2048_sub_assign(a: &mut U2048, b: &U2048) {
    let mut borrow = 0u128;
    for (x, &y) in a.iter_mut().zip(b.iter()) {
        let diff = u128::from(*x)
            .wrapping_sub(u128::from(y))
            .wrapping_sub(borrow);
        *x = diff as u64;
        borrow = (diff >> 127) & 1;
    }
}

/// Computes `-n0^{-1} mod 2^64` for odd `n0`.
fn mont_n0_inv(n0: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Computes `2^4096 mod n` by repeated modular doubling.
fn mont_r2(n: &U2048) -> U2048 {
    let mut r = [0u64; 32];
    if let Some(first) = r.first_mut() {
        *first = 1;
    }
    for _ in 0..4096 {
        let mut carry = 0u64;
        for limb in &mut r {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || u2048_ge(&r, n) {
            u2048_sub_assign(&mut r, n);
        }
    }
    r
}

/// CIOS Montgomery multiplication: `a * b * R^{-1} mod n` (`R = 2^2048`).
fn mont_mul(a: &U2048, b: &U2048, n: &U2048, n0_inv: u64) -> U2048 {
    let mut t = [0u64; 32];
    let mut t32 = 0u64;
    let n0 = n.first().copied().unwrap_or(0);
    for &ai_limb in a {
        let ai = u128::from(ai_limb);
        let mut carry = 0u128;
        for (tj, &bj) in t.iter_mut().zip(b.iter()) {
            let prod = ai
                .wrapping_mul(u128::from(bj))
                .wrapping_add(u128::from(*tj))
                .wrapping_add(carry);
            *tj = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t32).wrapping_add(carry);
        t32 = sum as u64;
        let t33 = (sum >> 64) as u64;

        let t0 = t.first().copied().unwrap_or(0);
        let m = u128::from(t0.wrapping_mul(n0_inv));
        let first = m.wrapping_mul(u128::from(n0)).wrapping_add(u128::from(t0));
        let mut carry = first >> 64;
        for j in 1..32usize {
            let nj = n.get(j).copied().unwrap_or(0);
            let tj = t.get(j).copied().unwrap_or(0);
            let prod = m
                .wrapping_mul(u128::from(nj))
                .wrapping_add(u128::from(tj))
                .wrapping_add(carry);
            if let Some(prev) = t.get_mut(j.saturating_sub(1)) {
                *prev = prod as u64;
            }
            carry = prod >> 64;
        }
        let sum = u128::from(t32).wrapping_add(carry);
        if let Some(last) = t.last_mut() {
            *last = sum as u64;
        }
        t32 = t33.wrapping_add((sum >> 64) as u64);
    }
    if t32 != 0 || u2048_ge(&t, n) {
        u2048_sub_assign(&mut t, n);
    }
    t
}

/// Computes `base^exp mod modulus` for 2048-bit odd `modulus` and `base < modulus`.
pub(crate) fn rsa_mod_pow_2048(base: &[u8; 256], exp: u32, modulus: &[u8; 256]) -> [u8; 256] {
    let n = u2048_from_be(modulus);
    let m = u2048_from_be(base);
    let n0_inv = mont_n0_inv(n.first().copied().unwrap_or(1));
    let r2 = mont_r2(&n);
    let mut one = [0u64; 32];
    if let Some(first) = one.first_mut() {
        *first = 1;
    }
    let m_mont = mont_mul(&m, &r2, &n, n0_inv);
    let mut acc = mont_mul(&one, &r2, &n, n0_inv);
    let bits = 32u32.saturating_sub(exp.leading_zeros());
    for shift in (0..bits).rev() {
        acc = mont_mul(&acc, &acc, &n, n0_inv);
        if (exp.wrapping_shr(shift) & 1) == 1 {
            acc = mont_mul(&acc, &m_mont, &n, n0_inv);
        }
    }
    let out = mont_mul(&acc, &one, &n, n0_inv);
    u2048_to_be(&out)
}

/// Makes a credential carrying `secret` for the AK named `ak_name`, which
/// only the TPM holding `ek` (ECC P-256 L-2 or RSA 2048 L-1) can open.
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
    if let Some(point) = ek_point(ek) {
        let ephemeral =
            EphemeralPrivateKey::generate(&ECDH_P256, rng).map_err(|_| Unmade::Crypto)?;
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
        return Ok(Credential {
            blob,
            secret: point_out,
        });
    }
    if let Some((modulus, exp)) = ek_rsa(ek) {
        let mut seed = [0u8; 32];
        let mut oaep_seed = [0u8; 32];
        rng.fill(&mut seed).map_err(|_| Unmade::Crypto)?;
        rng.fill(&mut oaep_seed).map_err(|_| Unmade::Crypto)?;
        let blob = protect(&seed, ak_name, secret)?;
        let em = oaep_encode_2048(&seed, &oaep_seed);
        let cipher = rsa_mod_pow_2048(&em, exp, &modulus);
        return Ok(Credential {
            blob,
            secret: cipher.to_vec(),
        });
    }
    Err(Unmade::Ek)
}

#[cfg(test)]
mod tests;
