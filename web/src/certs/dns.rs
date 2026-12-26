//! DNS-01 (RFC 8555, 8.4): the record that shows an authority a name is
//! ours, for a host the internet can't reach, such as a name inside a home.
//!
//! The edge machine that orders the certificate writes the record it needs
//! as an observed record ([`observed`]), and the small workload for the DNS
//! provider sets it by a web call. Any machine may write observed records,
//! so the workload acts only on [`read`]'s answer: a challenge record under
//! an address that is open, with a value of the one shape a challenge has.
//! It can't be made to set any other record, or to hold more than a few.
//!
//! [`cloudflare`] is the first provider: what to send, and what its answer
//! says. The provider's token is felixd-http's credential for its address,
//! so it is never on the log or in the workload.

use sha2::{Digest, Sha256};

use super::key::base64url;
use crate::host;

/// What a challenge record's name begins with.
pub const PREFIX: &str = "_acme-challenge.";

/// The key an observed record of a challenge goes by: `dns/<name>`.
const KEY: &str = "dns/";

/// The longest a DNS name is in text (RFC 1035, 2.3.4).
const LONGEST: usize = 253;

/// A value's length: a SHA-256 in base64url without padding.
const VALUE: usize = 43;

/// The record a challenge for `host` is shown in.
pub fn name(host: &str) -> String {
    format!("{PREFIX}{host}")
}

/// What the record holds for a challenge answered with `authorization`
/// ([`super::key::Key::authorization`]): its SHA-256, in base64url.
pub fn value(authorization: &str) -> String {
    base64url(&Sha256::digest(authorization.as_bytes()))
}

/// A challenge record as a machine asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The address it is for, without [`PREFIX`].
    pub host: String,
    /// What the record holds, or `None` when it is withdrawn.
    pub value: Option<String>,
}

impl Asked {
    /// The record's name.
    pub fn name(&self) -> String {
        name(&self.host)
    }
}

/// Why an observed record isn't one to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Its key isn't a challenge record's.
    NotChallenge,
    /// The name after [`PREFIX`] isn't a host name.
    Name,
    /// No address with that host name is open.
    Closed,
    /// The value isn't a challenge's.
    Value,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::NotChallenge => "it isn't a challenge record",
            Refused::Name => "its name isn't a host's",
            Refused::Closed => "no address by that name is open",
            Refused::Value => "its value isn't a challenge's",
        })
    }
}

/// The observed record a machine writes to have `asked` set: its key and
/// body. An empty body withdraws it.
pub fn observed(asked: &Asked) -> (String, Vec<u8>) {
    let body = asked.value.clone().unwrap_or_default().into_bytes();
    (format!("{KEY}{}", asked.name()), body)
}

/// The observed record at `key` with `body`, if it is a challenge record for
/// an address that `open` says is open, with a value a challenge has.
pub fn read(key: &str, body: &[u8], open: impl Fn(&str) -> bool) -> Result<Asked, Refused> {
    let name = key.strip_prefix(KEY).ok_or(Refused::NotChallenge)?;
    let host = name.strip_prefix(PREFIX).ok_or(Refused::NotChallenge)?;
    if name.len() > LONGEST || !host::valid(host) {
        return Err(Refused::Name);
    }
    if !open(host) {
        return Err(Refused::Closed);
    }
    let value = match body {
        [] => None,
        value if is_value(value) => Some(String::from_utf8_lossy(value).into_owned()),
        _ => return Err(Refused::Value),
    };
    Ok(Asked {
        host: host.to_owned(),
        value,
    })
}

fn is_value(value: &[u8]) -> bool {
    value.len() == VALUE
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Cloudflare's API (v4): a challenge record is a TXT record in a zone, set
/// with a short life and deleted by its id once withdrawn.
pub mod cloudflare {
    use serde_json::{Value, json};

    use super::Asked;

    /// Its API's address.
    pub const API: &str = "https://api.cloudflare.com/client/v4";

    /// A record lives this long in resolvers' caches, in seconds: the least
    /// Cloudflare takes.
    const TTL: u64 = 60;

    /// One web call to the provider.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Call {
        pub method: &'static str,
        pub url: String,
        /// JSON, when there is a body.
        pub body: Option<String>,
    }

    /// Whether `zone` is one of Cloudflare's zone ids: 32 hex digits. It goes
    /// into a path.
    pub fn is_zone(zone: &str) -> bool {
        zone.len() == 32 && zone.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Whether `id` is a record's id as Cloudflare gives one. It goes into a
    /// path too.
    pub fn is_record(id: &str) -> bool {
        (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
    }

    /// Sets `asked`'s record in `zone`. `None` for a withdrawn one, which is
    /// deleted by its id instead.
    pub fn create(zone: &str, asked: &Asked) -> Option<Call> {
        let value = asked.value.as_ref()?;
        let body = json!({
            "type": "TXT",
            "name": asked.name(),
            "content": format!("\"{value}\""),
            "ttl": TTL,
        });
        Some(Call {
            method: "POST",
            url: format!("{API}/zones/{zone}/dns_records"),
            body: Some(body.to_string()),
        })
    }

    /// Deletes the record `id` in `zone`.
    pub fn delete(zone: &str, id: &str) -> Call {
        Call {
            method: "DELETE",
            url: format!("{API}/zones/{zone}/dns_records/{id}"),
            body: None,
        }
    }

    /// The id of the record an answer to [`create`] made, or what Cloudflare
    /// said was wrong, in its own words.
    pub fn created(status: u16, body: &[u8]) -> Result<String, String> {
        let answer: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let id = answer.pointer("/result/id").and_then(Value::as_str);
        match id {
            Some(id) if (200..300).contains(&status) && is_record(id) => Ok(id.to_owned()),
            _ => Err(said(status, &answer)),
        }
    }

    /// Whether an answer to [`delete`] means the record is gone: deleted now,
    /// or already.
    pub fn deleted(status: u16) -> bool {
        (200..300).contains(&status) || status == 404
    }

    fn said(status: u16, answer: &Value) -> String {
        let errors = answer.get("errors").and_then(Value::as_array);
        let first = errors.and_then(|e| e.first());
        let message = first.and_then(|e| e.get("message")).and_then(Value::as_str);
        let message = message.unwrap_or("no reason given");
        format!(
            "Cloudflare answered {status}: {}",
            super::super::shown(message)
        )
    }
}
