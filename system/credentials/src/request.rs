//! What a person asks for, and signs.
//!
//! The log carries the request, but the log's word isn't enough: a storage
//! machine that is taken over can write what it likes there. So the person's
//! device signs, and each core machine checks that itself.

use serde_json::{Map, Value, json};

use crate::codec::{In, Out, hex, unhex};
use crate::name::Name;
use crate::signature::Signature;
use crate::target::Targets;

#[cfg(feature = "keys")]
mod person;
#[cfg(feature = "keys")]
pub use person::Checked;

/// A SHA-256.
pub type Hash = [u8; 32];

/// The longest note.
const MAX_NOTE: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub name: Name,
    /// The version it is about. For `Delete`, the newest there is: what is set
    /// after it stays, so an old request that is shown again ends nothing new.
    pub version: u32,
    pub does: Does,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Does {
    /// Takes a value in, by the hash of its sealed form.
    Set {
        targets: Targets,
        sealed: Hash,
        note: String,
    },
    /// Has a core machine draw a value of so many bytes.
    Make { targets: Targets, bytes: u8 },
    /// Ends one version.
    End,
    /// Ends every version up to this one.
    Delete,
}

impl Request {
    /// The request's type.
    pub fn kind(&self) -> &'static str {
        match self.does {
            Does::Set { .. } => "ninelives:credential/set@1",
            Does::Make { .. } => "ninelives:credential/make@1",
            Does::End => "ninelives:credential/end@1",
            Does::Delete => "ninelives:credential/delete@1",
        }
    }

    /// Whether every part of it is in its bounds.
    fn is_fit(&self) -> bool {
        let does = match &self.does {
            Does::Set { note, .. } => note.chars().count() <= MAX_NOTE,
            Does::Make { bytes, .. } => (16..=64).contains(bytes),
            Does::End | Does::Delete => true,
        };
        self.name.is_credential() && self.version > 0 && does
    }
}

/// A request with its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    request: Request,
    time_s: u64,
    signature: Signature,
}

impl Signed {
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// When it was signed, by the clock of whoever did.
    pub fn time_s(&self) -> u64 {
        self.time_s
    }

    /// The body of the request on the log. Its type is [`Request::kind`] and
    /// its key the name's last part.
    pub fn to_body(&self) -> Value {
        let mut signature = Out::new("person");
        signature.u64(self.time_s);
        self.signature.write(&mut signature);
        let mut body = Map::new();
        let mut put = |key: &str, value: Value| body.insert(key.to_owned(), value);
        put("version", self.request.version.into());
        put("signature", hex(&signature.done()).into());
        match &self.request.does {
            Does::Set {
                targets,
                sealed,
                note,
            } => {
                put("for", targets.to_json());
                put("sealed", hex(sealed).into());
                if !note.is_empty() {
                    put("note", json!(note));
                }
            }
            Does::Make { targets, bytes } => {
                put("for", targets.to_json());
                put("bytes", json!(bytes));
            }
            Does::End | Does::Delete => {}
        }
        body.into()
    }

    /// Reads a request of type `kind` about `name`. `None` for a body that has
    /// anything missing, wrong or unknown in it.
    pub fn from_body(kind: &str, name: Name, body: &Value) -> Option<Signed> {
        let body = body.as_object()?;
        let targets = || Targets::from_json(body.get("for")?);
        let does = match kind {
            "ninelives:credential/set@1" => Does::Set {
                targets: targets()?,
                sealed: unhex(body.get("sealed")?.as_str()?)?.try_into().ok()?,
                note: match body.get("note") {
                    None => String::new(),
                    Some(note) => note.as_str().filter(|n| !n.is_empty())?.to_owned(),
                },
            },
            "ninelives:credential/make@1" => Does::Make {
                targets: targets()?,
                bytes: body.get("bytes")?.as_u64()?.try_into().ok()?,
            },
            "ninelives:credential/end@1" => Does::End,
            "ninelives:credential/delete@1" => Does::Delete,
            _ => return None,
        };
        let raw = unhex(body.get("signature")?.as_str()?)?;
        let mut from = In::new(&raw, "person").ok()?;
        let signed = Signed {
            request: Request {
                name,
                version: body.get("version")?.as_u64()?.try_into().ok()?,
                does,
            },
            time_s: from.u64().ok()?,
            signature: Signature::read(&mut from).ok()?,
        };
        from.end().ok()?;
        let whole = signed.request.is_fit() && signed.to_body().as_object() == Some(body);
        whole.then_some(signed)
    }
}
