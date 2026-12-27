//! Asking `nl-links` for signed links (vm-images.md, "Signed links"): the
//! request on [`READ`] or through admission, and the answer on [`REPLY`],
//! sealed to a key the requester made for that request alone, so no one
//! else who reads the stream can use a link, and nothing keeps one.
//!
//! Sealing: X25519 between the request's key and a key `nl-links` makes
//! for the answer, HKDF-SHA256 to a ChaCha20-Poly1305 key, the request id as
//! associated data. Each answer has a key of its own, so its nonce is zero.

#[cfg(feature = "bytes")]
mod sealed;
#[cfg(all(test, feature = "bytes"))]
mod tests;

use std::fmt;

#[cfg(feature = "bytes")]
pub use sealed::{Opener, SealError, seal, seal_to};

use crate::ImageId;

/// Machines' requests to read an image, a [`Request`] each.
pub const READ: &str = "plg.vm.images.links.read";
/// The answers, a [`reply`] each. In memory, and gone after a minute.
pub const REPLY: &str = "plg.vm.images.links.reply";
use crate::record::{base64, unbase64};

/// What a link is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// Read an image's object.
    Read,
    /// Start a multipart upload: one link, to create it.
    Create,
    /// The rest of an upload: a link for each of up to [`PARTS_PER_ANSWER`]
    /// parts from `first` (counted from 0), then one to list the parts the
    /// store holds, and one to complete it. The image's key comes too, so an
    /// upload whose fx stopped can go on.
    Upload { upload_id: String, first: u32 },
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

/// The most part links one answer carries, so an answer stays well under
/// a Felix message however large the image: about 400 bytes a link.
pub const PARTS_PER_ANSWER: u32 = 1000;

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
            What::Upload { upload_id, first } => {
                out.push(3);
                put_str(&mut out, upload_id);
                out.extend_from_slice(&first.to_le_bytes());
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
                first: u32::from_le_bytes(f.array()?),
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

/// What `nl-links` grants: the signed links, in order, and the image's key
/// where the request needs it (`read`, `create` and `upload`), with its wrapped form
/// for the record on `create`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub links: Vec<Link>,
    pub key: Option<[u8; 32]>,
    pub wrapped: Option<Vec<u8>>,
}

/// The longest wrapped key an answer carries: nonce, key and tag.
const MAX_WRAPPED: usize = 12 + 32 + 16;

/// What `nl-links` answers, before sealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Granted(Granted),
    /// Why not: a short word (`grant`, `state`, `record`, `failed`).
    Refused(String),
}

impl Answer {
    /// One line each: `link <method> <url>`, then `key <base64>` and
    /// `wrapped <base64>` where given; or `refused <reason>`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        match self {
            Answer::Granted(g) => {
                for l in &g.links {
                    out.push_str("link ");
                    out.push_str(&l.method);
                    out.push(' ');
                    out.push_str(&l.url);
                    out.push('\n');
                }
                if let Some(key) = &g.key {
                    out.push_str("key ");
                    out.push_str(&base64(key));
                    out.push('\n');
                }
                if let Some(wrapped) = &g.wrapped {
                    out.push_str("wrapped ");
                    out.push_str(&base64(wrapped));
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
        let mut key = None;
        let mut wrapped = None;
        for line in text.split_terminator('\n') {
            if let Some(b64) = line.strip_prefix("key ") {
                if key.is_some() || wrapped.is_some() {
                    return Err(Malformed);
                }
                let bytes: [u8; 32] = unbase64(b64)
                    .ok_or(Malformed)?
                    .try_into()
                    .map_err(|_| Malformed)?;
                key = Some(bytes);
                continue;
            }
            if let Some(b64) = line.strip_prefix("wrapped ") {
                if wrapped.is_some() {
                    return Err(Malformed);
                }
                let bytes = unbase64(b64).ok_or(Malformed)?;
                if bytes.is_empty() || bytes.len() > MAX_WRAPPED {
                    return Err(Malformed);
                }
                wrapped = Some(bytes);
                continue;
            }
            // Links come first.
            if key.is_some() || wrapped.is_some() {
                return Err(Malformed);
            }
            let rest = line.strip_prefix("link ").ok_or(Malformed)?;
            let (method, url) = rest.split_once(' ').ok_or(Malformed)?;
            if !matches!(method, "GET" | "HEAD" | "PUT" | "POST" | "DELETE")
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
        Ok(Answer::Granted(Granted {
            links,
            key,
            wrapped,
        }))
    }
}

/// A record on `plg.vm.images.links.reply`: the request's id, then the
/// answer sealed to its key. The id is in the clear so that each requester
/// passes over the others' answers without trying to open them; it says
/// nothing an observer of the request stream did not see already.
pub fn reply(request: &[u8; 16], sealed: &[u8]) -> Vec<u8> {
    let mut out = request.to_vec();
    out.extend_from_slice(sealed);
    out
}

/// A reply record's request id and sealed answer.
pub fn split_reply(bytes: &[u8]) -> Option<(&[u8; 16], &[u8])> {
    bytes.split_first_chunk::<16>()
}
