//! An image's encrypted blocks (vm-images.md, "Encryption"): 1 MiB blocks,
//! those of all zeros left out and marked absent in [`Present`], each other
//! one sealed with ChaCha20-Poly1305 under the image's own key, its index as
//! nonce and the image's id and index as associated data, and stored back
//! to back. Each image's key is kept in its record wrapped under its
//! namespace's images key, which `nl-links` derives from the cluster's.
//!
//! fx makes an object with [`scan`] (the id and which blocks hold data)
//! then [`encrypt`]; a fetch opens each block with [`open_block`] and checks
//! the image with [`ImageCheck`].

#[cfg(test)]
mod tests;

use std::fmt;
use std::io::{self, Read};

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest::{Context, SHA256};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::SecureRandom;

pub use crate::present::{BLOCK, Present, TAG, block_len, object_len, object_offset};
use crate::{ImageId, MAX_LENGTH};

/// An image's own key.
#[derive(Clone, PartialEq, Eq)]
pub struct ImageKey(pub [u8; 32]);

impl fmt::Debug for ImageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageKey(..)")
    }
}

impl ImageKey {
    pub fn random(rng: &dyn SecureRandom) -> Result<Self, KeyError> {
        let mut k = [0u8; 32];
        rng.fill(&mut k).map_err(|_| KeyError)?;
        Ok(Self(k))
    }

    fn aead(&self) -> Result<LessSafeKey, KeyError> {
        Ok(LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &self.0).map_err(|_| KeyError)?,
        ))
    }
}

/// A key did not work: a block or a wrapped key does not open, or the
/// system's randomness failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key did not open or could not be made")
    }
}

impl std::error::Error for KeyError {}

fn block_nonce(i: u64) -> Nonce {
    let mut n = [0u8; NONCE_LEN];
    if let Some(head) = n.get_mut(..8) {
        head.copy_from_slice(&i.to_le_bytes());
    }
    Nonce::assume_unique_for_key(n)
}

fn block_aad(id: &ImageId, i: u64) -> [u8; 40] {
    let mut a = [0u8; 40];
    if let Some(head) = a.get_mut(..32) {
        head.copy_from_slice(id.bytes());
    }
    if let Some(tail) = a.get_mut(32..) {
        tail.copy_from_slice(&i.to_le_bytes());
    }
    a
}

/// Block `i` of image `id`, sealed.
pub fn seal_block(key: &ImageKey, id: &ImageId, i: u64, plain: &[u8]) -> Result<Vec<u8>, KeyError> {
    let mut out = plain.to_vec();
    key.aead()?
        .seal_in_place_append_tag(block_nonce(i), Aad::from(block_aad(id, i)), &mut out)
        .map_err(|_| KeyError)?;
    Ok(out)
}

/// Block `i` of image `id`, opened: refused if it was changed, or is
/// another block's or another image's.
pub fn open_block(
    key: &ImageKey,
    id: &ImageId,
    i: u64,
    sealed: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let mut buf = sealed.to_vec();
    let n = key
        .aead()?
        .open_in_place(block_nonce(i), Aad::from(block_aad(id, i)), &mut buf)
        .map_err(|_| KeyError)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

/// A namespace's images key: HKDF-SHA256 of the cluster's images key, the
/// namespace's name as info.
pub struct NamespaceKey(LessSafeKey);

const WRAP_SALT: &[u8] = b"ninelives images key v1";

impl NamespaceKey {
    pub fn derive(cluster: &[u8; 32], namespace: &str) -> Result<Self, KeyError> {
        let prk = Salt::new(HKDF_SHA256, WRAP_SALT).extract(cluster);
        let info = [namespace.as_bytes()];
        let okm = prk
            .expand(&info, &CHACHA20_POLY1305)
            .map_err(|_| KeyError)?;
        Ok(Self(LessSafeKey::new(UnboundKey::from(okm))))
    }

    /// `key` wrapped for image `id`: a random nonce, then the sealed key.
    pub fn wrap(
        &self,
        rng: &dyn SecureRandom,
        id: &ImageId,
        key: &ImageKey,
    ) -> Result<Vec<u8>, KeyError> {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill(&mut nonce).map_err(|_| KeyError)?;
        let mut body = key.0.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(id.bytes()),
                &mut body,
            )
            .map_err(|_| KeyError)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// The image's key from its record's wrapped form.
    pub fn unwrap(&self, id: &ImageId, wrapped: &[u8]) -> Result<ImageKey, KeyError> {
        let (nonce, body) = wrapped.split_first_chunk::<NONCE_LEN>().ok_or(KeyError)?;
        let mut body = body.to_vec();
        let plain = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(id.bytes()),
                &mut body,
            )
            .map_err(|_| KeyError)?;
        Ok(ImageKey(plain.try_into().map_err(|_| KeyError)?))
    }
}

/// Reads `raw` until `buf` is full or it ends.
fn fill(raw: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while let Some(rest) = buf.get_mut(n..) {
        if rest.is_empty() {
            break;
        }
        match raw.read(rest) {
            Ok(0) => break,
            Ok(m) => n = n.saturating_add(m),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn digest(c: Context) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

/// fx's first pass: the image's id, length and which blocks hold data.
pub fn scan(mut raw: impl Read) -> io::Result<(ImageId, u64, Present)> {
    let mut whole = Context::new(&SHA256);
    let mut bits = Vec::new();
    let mut length = 0u64;
    let mut buf = vec![0u8; usize::try_from(BLOCK).unwrap_or(1 << 20)];
    loop {
        let n = fill(&mut raw, &mut buf)?;
        if n == 0 {
            break;
        }
        let block = buf.get(..n).unwrap_or_default();
        whole.update(block);
        let i = length / BLOCK;
        if usize::try_from(i / 8).unwrap_or(usize::MAX) >= bits.len() {
            bits.push(0u8);
        }
        if block.iter().any(|b| *b != 0)
            && let Some(b) = bits.last_mut()
        {
            *b |= 1 << (i % 8);
        }
        length = length.saturating_add(n as u64);
        if length > MAX_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the image is over 2 TiB",
            ));
        }
        if (n as u64) < BLOCK {
            break;
        }
    }
    let present = Present::from_bits(bits, length)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no image"))?;
    Ok((ImageId::from_digest(digest(whole)), length, present))
}

/// fx's second pass: the object, in order, to `out`, one sealed block at a
/// time. `raw` must be the bytes [`scan`] read; a block that now differs in
/// whether it holds data is an error.
pub fn encrypt(
    mut raw: impl Read,
    key: &ImageKey,
    id: &ImageId,
    present: &Present,
    mut out: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut buf = vec![0u8; usize::try_from(BLOCK).unwrap_or(1 << 20)];
    for i in 0..present.blocks() {
        let n = fill(&mut raw, &mut buf)?;
        let block = buf.get(..n).unwrap_or_default();
        if n as u64 == 0 || block.iter().any(|b| *b != 0) != present.has(i) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the image changed between its two reads",
            ));
        }
        if present.has(i) {
            let sealed =
                seal_block(key, id, i, block).map_err(|e| io::Error::other(e.to_string()))?;
            out(&sealed)?;
        }
    }
    Ok(())
}

/// The image's SHA-256 over its blocks in order, absent ones as zeros:
/// what a fetch checks the id with.
pub struct ImageCheck {
    whole: Context,
    length: u64,
    at: u64,
}

impl ImageCheck {
    pub fn new(length: u64) -> Self {
        Self {
            whole: Context::new(&SHA256),
            length,
            at: 0,
        }
    }

    /// The next block's bytes, or `None` for an absent block.
    pub fn block(&mut self, bytes: Option<&[u8]>) {
        static ZEROS: [u8; 1 << 20] = [0; 1 << 20];
        let len = block_len(self.length, self.at / BLOCK);
        match bytes {
            Some(b) => self.whole.update(b),
            None => self.whole.update(
                ZEROS
                    .get(..usize::try_from(len).unwrap_or(0))
                    .unwrap_or_default(),
            ),
        }
        self.at = self.at.saturating_add(len);
    }

    /// Every block given, and the whole is `id`.
    pub fn finish(self, id: &ImageId) -> bool {
        self.at == self.length && digest(self.whole) == *id.bytes()
    }
}
