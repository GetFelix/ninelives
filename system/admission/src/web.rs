//! Requests for an address on the web (docs/components/web-gateway.md,
//! "Opening an address"), which the gateways act on.
//!
//! An address sends what strangers ask to programs of one app, so it may name
//! only that app's programs, and needs `app.update` on the app beside
//! `web.open` on the host name. A host name is one app's: another's is
//! refused as `exists`. Sign-in and web software in a VM aren't built, so an
//! address is open to `anyone` or refused, never quietly opened wider.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_library::app::Apps;
use serde_json::{Map, Value, json};

use crate::{invalid, not_supported};

/// A grant on an app, to give it an address.
const APP_UPDATE: &str = "app.update";

pub(crate) const ALSO: &[&str] = &[APP_UPDATE];

/// The resource admission keeps an address under.
const RESOURCE: &str = "web";

/// The longest host name: 253, less a challenge record's prefix.
const LONGEST: usize = 237;
/// The most calls and live views one address has.
const MOST: usize = 32;
/// The most calls a second from one person, the latest a call may be taken
/// up, and the largest body: what a gateway allows at most.
const PER_PERSON_S: u64 = 100;
const BY_S: u64 = 30;
const BODY_KIB: u64 = 4096;
/// The most headers an address passes on beside the gateway's own.
const HEADERS: usize = 16;
/// Headers that never go on the log: who the browser is, and where.
const NEVER: &[&str] = &[
    "authorization",
    "cookie",
    "forwarded",
    "host",
    "proxy-authorization",
    "x-forwarded-for",
    "x-real-ip",
];

pub(crate) fn open(asked: &Asked) -> Result<Allowed, Refusal> {
    let host = &asked.request.key;
    if !host_ok(host) {
        return Err(Refusal::new(
            "invalid_key",
            "a host name is whole and plain: a-z, 0-9 and -, parts joined by dots, not an address",
        ));
    }
    let body = asked
        .request
        .body
        .as_object()
        .ok_or_else(|| invalid("the body isn't an object"))?;
    for field in body.keys() {
        let known = [
            "app", "site", "calls", "live", "headers", "who", "limits", "pages",
        ];
        if !known.contains(&field.as_str()) {
            return Err(invalid(format!("an address has no field {field}")));
        }
    }
    let app = body
        .get("app")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("an address names its app"))?;
    if body.contains_key("pages") {
        return Err(not_supported("web software in a VM (`pages`)"));
    }
    match body.get("who") {
        Some(Value::String(who)) if who == "anyone" => {}
        Some(Value::Object(_)) => return Err(not_supported("signing in at the gateway")),
        Some(_) => return Err(invalid("`who` is \"anyone\", people or groups")),
        None => {
            return Err(invalid(
                "an address says who may use it: there is no default",
            ));
        }
    }
    asked.holds(APP_UPDATE, app)?;
    if let Some(held) = asked.other(RESOURCE, host)
        && held.body.get("app").and_then(Value::as_str) != Some(app)
    {
        return Err(Refusal::new(
            "exists",
            format!("{host} is another app's address"),
        ));
    }
    let programs = programs(asked, app)?;
    let mut kept = Map::new();
    kept.insert("app".to_owned(), json!(app));
    kept.insert("who".to_owned(), json!("anyone"));
    if let Some(site) = body.get("site") {
        let site = site.as_str().filter(|s| site_ok(s));
        let site = site.ok_or_else(|| invalid("`site` is sha256: and 64 hex digits"))?;
        kept.insert("site".to_owned(), json!(site));
    }
    let calls = list(body, "calls", &["path", "to", "what"])?;
    for call in &calls {
        path_ok(call, "a call's")?;
        let to = text(call, "to")?;
        if !programs.iter().any(|p| p == to) {
            return Err(invalid(format!("{to} isn't a program of {app}")));
        }
        let what = text(call, "what")?;
        if what.is_empty() || what.len() > 128 || !what.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid("a call's `what` is 1 to 128 printable characters"));
        }
    }
    let live = list(body, "live", &["path", "program", "view"])?;
    for view in &live {
        path_ok(view, "a live view's")?;
        let program = text(view, "program")?;
        if !programs.iter().any(|p| p == program) {
            return Err(invalid(format!("{program} isn't a program of {app}")));
        }
        let name = text(view, "view")?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid("a view's name is 1 to 64 of a-z, 0-9, - and _"));
        }
    }
    if calls.is_empty() && live.is_empty() && !kept.contains_key("site") {
        return Err(invalid("an address has a site, calls or live views"));
    }
    kept.insert("calls".to_owned(), Value::Array(calls));
    kept.insert("live".to_owned(), Value::Array(live));
    if let Some(headers) = body.get("headers") {
        kept.insert("headers".to_owned(), headers_ok(headers)?);
    }
    if let Some(limits) = body.get("limits") {
        kept.insert("limits".to_owned(), limits_ok(limits)?);
    }
    Ok(Change::Hold(Value::Object(kept)).into())
}

/// Closes an address of the requester's app: the same grants as opening it.
pub(crate) fn close(asked: &Asked) -> Result<Allowed, Refusal> {
    crate::networks::nothing(asked)?;
    let host = &asked.request.key;
    let Some(held) = asked.other(RESOURCE, host) else {
        return Err(Refusal::new("not_open", format!("{host} isn't open")));
    };
    let app = held
        .body
        .get("app")
        .and_then(Value::as_str)
        .unwrap_or_default();
    asked.holds(APP_UPDATE, app)?;
    Ok(Change::Delete.into())
}

/// The names of the programs app `app` ever started.
fn programs(asked: &Asked, app: &str) -> Result<Vec<String>, Refusal> {
    let kept = asked.resources.get("app").and_then(|apps| apps.get(app));
    let Some(kept) = kept else {
        return Err(Refusal::new("no_app", format!("there is no app {app}")));
    };
    let apps = Apps::from_kept([(app, &kept.body)]).map_err(crate::library::refused)?;
    Ok(apps
        .programs_of(app)
        .map(|(name, _)| name.to_owned())
        .collect())
}

fn list(body: &Map<String, Value>, field: &str, fields: &[&str]) -> Result<Vec<Value>, Refusal> {
    let Some(found) = body.get(field) else {
        return Ok(Vec::new());
    };
    let found = found
        .as_array()
        .ok_or_else(|| invalid(format!("`{field}` is a list")))?;
    if found.len() > MOST {
        return Err(invalid(format!("an address has at most {MOST} {field}")));
    }
    for entry in found {
        let entry = entry
            .as_object()
            .ok_or_else(|| invalid(format!("each of `{field}` is an object")))?;
        if entry.len() != fields.len() || !fields.iter().all(|f| entry.contains_key(*f)) {
            return Err(invalid(format!(
                "each of `{field}` has {}",
                fields.join(", ")
            )));
        }
    }
    Ok(found.clone())
}

fn text<'a>(entry: &'a Value, field: &str) -> Result<&'a str, Refusal> {
    entry
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("`{field}` is text")))
}

/// A path begins and ends with `/`, or is `/`, and is plain.
fn path_ok(entry: &Value, whose: &str) -> Result<(), Refusal> {
    let path = text(entry, "path")?;
    let plain = path.len() <= 256
        && path.starts_with('/')
        && path.ends_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| part == "." || part == "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b));
    if plain {
        Ok(())
    } else {
        Err(invalid(format!(
            "{whose} path begins and ends with / and is plain"
        )))
    }
}

fn limits_ok(limits: &Value) -> Result<Value, Refusal> {
    let fields = limits
        .as_object()
        .ok_or_else(|| invalid("`limits` is an object"))?;
    let mut kept = Map::new();
    for (name, value) in fields {
        let most = match name.as_str() {
            "per_person_s" => PER_PERSON_S,
            "by_s" => BY_S,
            "body_kib" => BODY_KIB,
            _ => return Err(invalid(format!("there is no limit {name}"))),
        };
        let value = value
            .as_u64()
            .filter(|v| (1..=most).contains(v))
            .ok_or_else(|| invalid(format!("`{name}` is 1 to {most}")))?;
        kept.insert(name.clone(), json!(value));
    }
    Ok(Value::Object(kept))
}

/// Header names in lower case, none of which says who or where the browser is.
fn headers_ok(headers: &Value) -> Result<Value, Refusal> {
    let names = headers
        .as_array()
        .filter(|names| names.len() <= HEADERS)
        .ok_or_else(|| invalid(format!("`headers` is a list of at most {HEADERS}")))?;
    for name in names {
        let name = name.as_str().unwrap_or_default();
        let plain = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !plain || NEVER.contains(&name) {
            return Err(invalid(format!(
                "{name:?} isn't a header an address passes on: names are in lower case, never {}",
                NEVER.join(", ")
            )));
        }
    }
    Ok(headers.clone())
}

fn site_ok(site: &str) -> bool {
    site.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// As the gateway's `host::valid`: a name a browser can ask for, whole and
/// in lower case, never an address.
fn host_ok(name: &str) -> bool {
    let part = |part: &str| {
        (1..=63).contains(&part.len())
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= LONGEST
        && name.contains('.')
        && name.split('.').all(part)
        && !last.bytes().all(|b| b.is_ascii_digit())
}
