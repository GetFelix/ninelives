//! Asking `nl-links` for signed links (vm-images.md, "Signed links"): the
//! request on `plg.vm.images.links`, and the answer on its reply stream,
//! sealed to a key the requester made for that request alone, so no one
//! else who reads the stream can use a link, and nothing keeps one.
//!
//! Sealing: X25519 between the request's key and a key `nl-links` makes
//! for the answer, HKDF-SHA256 to a ChaCha20-Poly1305 key, the request id as
//! associated data. Each answer has a key of its own, so its nonce is zero.

#[cfg(test)]
mod tests;

use std::fmt;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{HKDF_SHA256, Salt};
use ring::rand::SecureRandom;

use crate::ImageId;

const SALT: &[u8] = b"ninelives nl-links answer v1";

/// What a link is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// Read an image's object.
    Read,
    /// Start a multipart upload: one link, to create it.
    Create,
    /// The rest of an upload: a link per part, one to list the parts the
    /// store holds, and one to complete it.
    Upload { upload_id: String },
    /// Abort an upload.
    Abort { upload_id: String },
    /// Delete an image's object, once its record is gone.
    Delete,
}

/// A request on `plg.vm.images.links`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub request: [u8; 16],
    pub what: What,
    pub namespace: String,
    pub image: ImageId,
    /// The requester's X25519 public key for this request.
    pub key: [u8; 32],
}

/// A message that does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a links message")
    }
}

impl std::error::Error for Malformed {}

/// The longest upload id taken; S3's are well under it.
const MAX_UPLOAD_ID: usize = 1024;

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&u16::try_from(s.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let (b, rest) = self.0.split_at_checked(n).ok_or(Malformed)?;
        self.0 = rest;
        Ok(b)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.take(N)?.try_into().map_err(|_| Malformed)
    }

    fn str(&mut self, max: usize) -> Result<&'a str, Malformed> {
        let n = usize::from(u16::from_le_bytes(self.array()?));
        if n == 0 || n > max {
            return Err(Malformed);
        }
        std::str::from_utf8(self.take(n)?).map_err(|_| Malformed)
    }
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.request);
        match &self.what {
            What::Read => out.push(1),
            What::Create => out.push(2),
            What::Upload { upload_id } => {
                out.push(3);
                put_str(&mut out, upload_id);
            }
            What::Abort { upload_id } => {
                out.push(4);
                put_str(&mut out, upload_id);
            }
            What::Delete => out.push(5),
        }
        put_str(&mut out, &self.namespace);
        out.extend_from_slice(self.image.bytes());
        out.extend_from_slice(&self.key);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut f = Fields(bytes);
        let request = f.array()?;
        let [kind] = f.array()?;
        let what = match kind {
            1 => What::Read,
            2 => What::Create,
            3 => What::Upload {
                upload_id: f.str(MAX_UPLOAD_ID)?.to_owned(),
            },
            4 => What::Abort {
                upload_id: f.str(MAX_UPLOAD_ID)?.to_owned(),
            },
            5 => What::Delete,
            _ => return Err(Malformed),
        };
        let namespace = f.str(255)?.to_owned();
        let image = ImageId::from_digest(f.array()?);
        let key = f.array()?;
        if !f.0.is_empty() {
            return Err(Malformed);
        }
        Ok(Self {
            request,
            what,
            namespace,
            image,
            key,
        })
    }
}

/// One link: the method and the URL, signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub method: String,
    pub url: String,
}

/// What `nl-links` answers, before sealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Links(Vec<Link>),
    /// Why not: a short word (`grant`, `state`, `record`, `failed`).
    Refused(String),
}

impl Answer {
    /// One line each: `link <method> <url>`, or `refused <reason>`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        match self {
            Answer::Links(links) => {
                for l in links {
                    out.push_str("link ");
                    out.push_str(&l.method);
                    out.push(' ');
                    out.push_str(&l.url);
                    out.push('\n');
                }
            }
            Answer::Refused(why) => {
                out.push_str("refused ");
                out.push_str(why);
                out.push('\n');
            }
        }
        out.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let text = std::str::from_utf8(bytes).map_err(|_| Malformed)?;
        if let Some(why) = text.strip_prefix("refused ") {
            let why = why.strip_suffix('\n').ok_or(Malformed)?;
            if why.is_empty() || why.contains(char::is_whitespace) {
                return Err(Malformed);
            }
            return Ok(Answer::Refused(why.to_owned()));
        }
        let mut links = Vec::new();
        for line in text.split_terminator('\n') {
            let rest = line.strip_prefix("link ").ok_or(Malformed)?;
            let (method, url) = rest.split_once(' ').ok_or(Malformed)?;
            if !matches!(method, "GET" | "PUT" | "POST" | "DELETE")
                || !url.starts_with("https://")
                || url.contains(char::is_whitespace)
            {
                return Err(Malformed);
            }
            links.push(Link {
                method: method.to_owned(),
                url: url.to_owned(),
            });
        }
        if links.is_empty() || !text.ends_with('\n') {
            return Err(Malformed);
        }
        Ok(Answer::Links(links))
    }
}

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
    let private = EphemeralPrivateKey::generate(&X25519, rng).map_err(|_| SealError)?;
    let ours: [u8; 32] = private
        .compute_public_key()
        .map_err(|_| SealError)?
        .as_ref()
        .try_into()
        .map_err(|_| SealError)?;
    let key = agreement::agree_ephemeral(
        private,
        &UnparsedPublicKey::new(&X25519, &request.key),
        |shared| cipher(shared, &ours, &request.key),
    )
    .map_err(|_| SealError)??;
    let mut body = answer.encode();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key([0; 12]),
        Aad::from(&request.request),
        &mut body,
    )
    .map_err(|_| SealError)?;
    let mut out = ours.to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}
