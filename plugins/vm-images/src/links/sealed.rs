//! Sealing an answer to the request's key, and opening it.

use std::fmt;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::SecureRandom;

use super::{Answer, Request};

const SALT: &[u8] = b"ninelives nl-links answer v1";

/// Sealing or opening failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealError;

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the answer does not open with this request's key")
    }
}

impl std::error::Error for SealError {}

fn cipher(shared: &[u8], ours: &[u8], theirs: &[u8]) -> Result<LessSafeKey, SealError> {
    let info = [ours, theirs];
    let prk = Salt::new(HKDF_SHA256, SALT).extract(shared);
    let okm = prk
        .expand(&info, &CHACHA20_POLY1305)
        .map_err(|_| SealError)?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

/// The requester's side: a key for one request, and the answer opened
/// with it.
pub struct Opener {
    private: EphemeralPrivateKey,
    public: [u8; 32],
}

impl Opener {
    pub fn new(rng: &dyn SecureRandom) -> Result<Self, SealError> {
        let private = EphemeralPrivateKey::generate(&X25519, rng).map_err(|_| SealError)?;
        let public = private
            .compute_public_key()
            .map_err(|_| SealError)?
            .as_ref()
            .try_into()
            .map_err(|_| SealError)?;
        Ok(Self { private, public })
    }

    /// The key that goes in the request.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// Opens the answer to `request`; the key is used up.
    pub fn open(self, request: &[u8; 16], sealed: &[u8]) -> Result<Answer, SealError> {
        let (theirs, body) = sealed.split_first_chunk::<32>().ok_or(SealError)?;
        let public = self.public;
        let key = agreement::agree_ephemeral(
            self.private,
            &UnparsedPublicKey::new(&X25519, theirs),
            |shared| cipher(shared, theirs, &public),
        )
        .map_err(|_| SealError)??;
        let mut body = body.to_vec();
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key([0; 12]),
                Aad::from(request),
                &mut body,
            )
            .map_err(|_| SealError)?;
        Answer::decode(plain).map_err(|_| SealError)
    }
}

/// `nl-links`'s side: `answer` sealed to the request's key.
pub fn seal(
    rng: &dyn SecureRandom,
    request: &Request,
    answer: &Answer,
) -> Result<Vec<u8>, SealError> {
    seal_to(rng, &request.request, &request.key, answer)
}

/// `answer` sealed to the X25519 key `to`, for the request with this id:
/// [`Opener::open`] takes both.
pub fn seal_to(
    rng: &dyn SecureRandom,
    request: &[u8; 16],
    to: &[u8; 32],
    answer: &Answer,
) -> Result<Vec<u8>, SealError> {
    let private = EphemeralPrivateKey::generate(&X25519, rng).map_err(|_| SealError)?;
    let ours: [u8; 32] = private
        .compute_public_key()
        .map_err(|_| SealError)?
        .as_ref()
        .try_into()
        .map_err(|_| SealError)?;
    let key = agreement::agree_ephemeral(
        private,
        &UnparsedPublicKey::new(&X25519, to),
        |shared| cipher(shared, &ours, to),
    )
    .map_err(|_| SealError)??;
    let mut body = answer.encode();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key([0; 12]),
        Aad::from(request),
        &mut body,
    )
    .map_err(|_| SealError)?;
    let mut out = ours.to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}
