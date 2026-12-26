//! The open addresses, as admission's decisions say (web-gateway.md, "Opening
//! an address").
//!
//! Admission grants `ninelives:web/open@1` with the host name as the key and
//! the address as the body, and `web/close@1` to close it. Its output stream
//! is kept whole (felixd's `keeps_output`), so a gateway that reads it from
//! the start knows every address, and any number of gateways agree. Nothing
//! else opens one: the gateway has no address of its own.
//!
//! [`Addresses::decided`] takes one decision's payload, as felixd writes it
//! (`{"format", "request", "outcome": "granted", "type", "key", "body"}`),
//! after the caller has taken it out of the output record. A decision about
//! anything else is passed over. A decision is applied once: one at or before
//! the last request applied is a copy, which a change of holder can write.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::call::{Address, BODY, BY_S, MOST_BODY, Route};
use crate::host;
use crate::serve::PER_CLIENT;

pub const OPEN: &str = "ninelives:web/open@1";
pub const CLOSE: &str = "ninelives:web/close@1";

/// An address admission let open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The app whose programs it reaches.
    pub app: String,
    pub address: Address,
    /// The hash its site's tar has, `sha256:<hex>`, if it has one.
    pub site: Option<String>,
    /// Outputs of its programs that pages may follow.
    pub live: Vec<Live>,
    /// The `sys.intake` offset of the request that opened it as it is.
    pub request: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Live {
    pub path: String,
    pub program: String,
    pub view: String,
}

/// What a decision changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Opened(String),
    Closed(String),
    /// Admission granted it, but its body doesn't read here, so it is kept
    /// closed: a gateway older than admission's rules, or the other way round.
    Unread {
        host: String,
        why: String,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Addresses {
    open: BTreeMap<String, Opened>,
    /// The latest request applied.
    last: Option<u64>,
}

impl Addresses {
    pub fn get(&self, host: &str) -> Option<&Opened> {
        self.open.get(host)
    }

    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.open.keys().map(String::as_str)
    }

    /// Applies one decision of admission's, whose JSON is `payload`.
    pub fn decided(&mut self, payload: &[u8]) -> Option<Change> {
        let decision: Decision = serde_json::from_slice(payload).ok()?;
        if decision.outcome != "granted" || ![OPEN, CLOSE].contains(&decision.kind.as_str()) {
            return None;
        }
        if self.last.is_some_and(|last| decision.request <= last) {
            return None;
        }
        self.last = Some(decision.request);
        let host = decision.key;
        if decision.kind == CLOSE {
            self.open.remove(&host);
            return Some(Change::Closed(host));
        }
        match opened(&host, decision.body, decision.request) {
            Ok(opened) => {
                self.open.insert(host.clone(), opened);
                Some(Change::Opened(host))
            }
            Err(why) => {
                self.open.remove(&host);
                Some(Change::Unread { host, why })
            }
        }
    }
}

#[derive(Deserialize)]
struct Decision {
    request: u64,
    outcome: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    body: Value,
}

/// The body as admission keeps it (system/admission/src/web.rs).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    app: String,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    calls: Vec<Call>,
    #[serde(default)]
    live: Vec<Live>,
    #[serde(default)]
    headers: Vec<String>,
    who: Value,
    #[serde(default)]
    limits: Limits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    path: String,
    to: String,
    what: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    per_person_s: Option<u32>,
    by_s: Option<u64>,
    body_kib: Option<u64>,
}

/// The address `body` opens at `host`, checked again: the gateway serves
/// nothing it wouldn't have let open, whatever wrote the record.
fn opened(host: &str, body: Value, request: u64) -> Result<Opened, String> {
    let body: Body = serde_json::from_value(body).map_err(|e| e.to_string())?;
    if !host::valid(host) {
        return Err("it isn't a host name".into());
    }
    if body.who != "anyone" {
        return Err("only `anyone` is served until sign-in".into());
    }
    let plain = |path: &str| path.starts_with('/') && path.ends_with('/') && !path.contains("..");
    let mut calls = Vec::new();
    for call in body.calls {
        if !plain(&call.path) || call.to.is_empty() || call.what.is_empty() {
            return Err(format!("the call at {} isn't one", call.path));
        }
        // `to` is the workload's id, as the app's items name it
        // (`receipts-desk`); admission checked that it is the app's.
        calls.push(Route {
            path: call.path,
            to: call.to,
            what: call.what,
        });
    }
    if let Some(live) = body.live.iter().find(|live| !plain(&live.path)) {
        return Err(format!("the live view at {} isn't one", live.path));
    }
    let by_s = body.limits.by_s.unwrap_or(BY_S);
    let body_bytes = body
        .limits
        .body_kib
        .map_or(BODY, |kib| kib.saturating_mul(1024));
    let per_s = body.limits.per_person_s.unwrap_or(PER_CLIENT.0);
    if !(1..=BY_S).contains(&by_s) || body_bytes > MOST_BODY || !(1..=100).contains(&per_s) {
        return Err("its limits are past the gateway's".into());
    }
    Ok(Opened {
        app: body.app,
        address: Address {
            host: host.to_owned(),
            calls,
            headers: body.headers,
            by_s,
            body: body_bytes,
            per_s,
        },
        site: body.site,
        live: body.live,
        request,
    })
}
