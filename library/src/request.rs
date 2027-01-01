//! What a person may ask about the library and about apps: the bodies of
//! `ninelives:library/*` and `ninelives:app/*` requests (#504), checked before
//! admission accepts one.
//!
//! Admission's rule table calls these after it has read the request's envelope
//! and found the requester's grant, and it checks each [`Item`] of an app by
//! the rule and grant of the item's own type. Whether the key is there already
//! is the table's to say, the same way for every type.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::entry::{Id, Version};
use crate::manifest::{self, MAX_PROGRAMS};
use crate::text::is_id;

/// The longest name an app has. Its programs' names begin with it, and
/// felixd's ids end at 64.
pub const MAX_APP: usize = 48;

/// Why a request is refused: a word a program compares, and what to tell the
/// person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub reason: &'static str,
    pub detail: String,
}

pub(crate) fn refused<T>(reason: &'static str, detail: impl Into<String>) -> Result<T, Refused> {
    Err(Refused {
        reason,
        detail: detail.into(),
    })
}

pub(crate) fn invalid<T>(detail: impl Into<String>) -> Result<T, Refused> {
    refused("invalid_body", detail)
}

/// One version of one entry, by the hash of its manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub entry: Id,
    pub version: Version,
    /// The manifest's sha256, 64 hex digits.
    pub manifest: String,
}

/// A `library/offer@1` or `library/withdraw@1` request for `key`, which is
/// `publisher_entry`. Neither part may hold a `_`. A dot between them would be
/// any character in a grant's pattern, so `acme..*` would reach a publisher
/// `acmex`.
///
/// `signed` holds the publishers whose entries come from an index they sign. An
/// offer under one of those names would pass for theirs, so it is refused
/// whoever asks. `offered` says which manifest a version already stands for: a
/// version means one manifest for good, and only what was offered can be
/// withdrawn.
pub fn offer(
    key: &str,
    body: &Value,
    withdraw: bool,
    signed: &BTreeSet<String>,
    offered: impl Fn(&Offer) -> Option<String>,
) -> Result<Offer, Refused> {
    let mut body = Body::new(body)?;
    let entry = key
        .split_once('_')
        .and_then(|(publisher, name)| Id::new(publisher, name));
    let Some(entry) = entry else {
        return refused(
            "invalid_key",
            format!("{} is not publisher_entry", shown(key)),
        );
    };
    let offer = Offer {
        version: body.version()?,
        manifest: body.manifest()?,
        entry,
    };
    body.end()?;
    if signed.contains(&offer.entry.publisher) {
        return refused(
            "signed_publisher",
            format!(
                "entries of {} come from the index it signs",
                offer.entry.publisher
            ),
        );
    }
    let name = format!("{} {}", offer.entry, offer.version);
    match offered(&offer) {
        Some(manifest) if manifest != offer.manifest => refused(
            "another_manifest",
            format!("{name} already stands for sha256:{manifest}"),
        ),
        None if withdraw => refused("no_such", format!("{name} was never offered")),
        _ => Ok(offer),
    }
}

/// An app, whole: what it was started from, and all that runs in it.
#[derive(Clone, Debug, PartialEq)]
pub struct App {
    pub entry: Offer,
    /// At least one, each with a name of its own.
    pub items: Vec<Item>,
}

/// One thing an app runs, to be checked by the rule of its own type.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    /// A felixd workload: its id, and the request as felixd reads it.
    Workload { id: String, request: Value },
    /// A resource of a plugin's, such as a VM.
    Resource {
        kind: String,
        key: String,
        body: Value,
    },
}

impl Item {
    pub fn name(&self) -> &str {
        match self {
            Item::Workload { id, .. } => id,
            Item::Resource { key, .. } => key,
        }
    }

    /// As a request holds it, which [`Item::read`] reads.
    pub fn write(&self) -> Value {
        match self {
            Item::Workload { request, .. } => json!({"workload": request}),
            Item::Resource { kind, key, body } => {
                json!({"type": kind, "key": key, "body": body})
            }
        }
    }

    pub(crate) fn read(value: Value) -> Result<Item, Refused> {
        item(value)
    }
}

/// The types an app may hold beside workloads. An app starts things; a request
/// to stop, delete or reboot one is made for itself, where the person sees it.
const RESOURCES: [&str; 1] = ["ninelives:vm/create@1"];

/// An `app/start@1` or `app/update@1` request for `key`, the app's name. Both
/// hold the app whole. What an update may change is for [`crate::app`].
pub fn start(key: &str, body: &Value) -> Result<App, Refused> {
    app_name(key)?;
    let mut body = Body::new(body)?;
    let app = App {
        entry: Offer {
            entry: body.entry()?,
            version: body.version()?,
            manifest: body.manifest()?,
        },
        items: body.items(key)?,
    };
    body.end()?;
    Ok(app)
}

/// An `app/stop@1` request for `key`. It says nothing more: stopping deletes no
/// stream and no volume, and whoever wants that asks for it by name.
pub fn stop(key: &str, body: &Value) -> Result<(), Refused> {
    app_name(key)?;
    Body::new(body)?.end()
}

/// How long a copy is there if nobody says, and at most.
pub const HOURS: u64 = 24;
pub const MAX_HOURS: u64 = 7 * 24;

/// An `app/copy@1` request ([copies-and-undo.md]). The copy's own name is the key.
///
/// [copies-and-undo.md]: ../../docs/components/copies-and-undo.md
#[derive(Clone, Debug, PartialEq)]
pub struct CopyAsk {
    /// The app it is a copy of.
    pub of: String,
    pub hours: u64,
    /// The programs of the app that the copy doesn't have.
    pub without: BTreeSet<String>,
    /// The programs that get less than the app's have.
    pub less: BTreeMap<String, Less>,
    /// Starting state (`start_from` seed) for each copied Wasm program, keyed
    /// by the original program's workload id. `None` (`null` in JSON) starts
    /// the copied program fresh without a seed; `Some(value)` carries the
    /// felixd seed object for `spec.start_from`.
    pub seeds: BTreeMap<String, Option<Value>>,
}

/// What a copied VM has, where that isn't what its original has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Less {
    pub vcpus: Option<u64>,
    pub memory_mib: Option<u64>,
}

pub fn copy(key: &str, body: &Value) -> Result<CopyAsk, Refused> {
    app_name(key)?;
    let mut body = Body::new(body)?;
    let of = body.text("of")?;
    if !is_id(&of, MAX_APP) {
        return invalid(format!("of {} is not an app's name", shown(&of)));
    }
    let hours = body.number("hours")?.unwrap_or(HOURS);
    if !(1..=MAX_HOURS).contains(&hours) {
        return invalid(format!("hours is 1 to {MAX_HOURS}"));
    }
    let allow = body.names("allow")?;
    if let Some(name) = allow.first() {
        return refused(
            "not_supported",
            format!("letting a copy ask {} isn't built yet", shown(name)),
        );
    }
    let without = body.names("without")?;
    let mut less = BTreeMap::new();
    let asked = match body.0.remove("less") {
        None => Map::new(),
        Some(Value::Object(asked)) if asked.len() <= MAX_PROGRAMS => asked,
        Some(_) => return invalid("less is not programs with what each gets"),
    };
    for (name, asked) in asked {
        let mut asked = Body::of(asked)?;
        let gets = Less {
            vcpus: asked.number("vcpus")?,
            memory_mib: asked.number("memory_mib")?,
        };
        asked.end()?;
        less.insert(name, gets);
    }
    let mut seeds = BTreeMap::new();
    let given_seeds = match body.0.remove("seeds") {
        None => Map::new(),
        Some(Value::Object(given)) if given.len() <= MAX_PROGRAMS => given,
        Some(_) => return invalid("seeds is not programs with a seed or null"),
    };
    for (name, value) in given_seeds {
        match value {
            Value::Null => {
                seeds.insert(name, None);
            }
            Value::Object(map) => {
                let ok = map.get("workload").and_then(Value::as_str).is_some()
                    && map.get("at").and_then(Value::as_u64).is_some()
                    && map.get("module").and_then(Value::as_str).is_some()
                    && map.get("chunks").and_then(Value::as_array).is_some();
                if !ok {
                    return invalid(format!(
                        "seed for {} is not a felixd seed object",
                        shown(&name)
                    ));
                }
                seeds.insert(name, Some(Value::Object(map)));
            }
            _ => {
                return invalid(format!(
                    "seed for {} must be a seed object or null",
                    shown(&name)
                ));
            }
        }
    }
    body.end()?;
    Ok(CopyAsk {
        of,
        hours,
        without,
        less,
        seeds,
    })
}

/// An `app/keep@1` or `app/end@1` request: the copy that is the key, and nothing
/// more.
pub fn of_copy(key: &str, body: &Value) -> Result<(), Refused> {
    stop(key, body)
}

fn app_name(key: &str) -> Result<(), Refused> {
    if is_id(key, MAX_APP) {
        Ok(())
    } else {
        refused(
            "invalid_key",
            format!("{} is not 1 to {MAX_APP} of a-z, 0-9 and -", shown(key)),
        )
    }
}

/// A body being read: what is left of it. A field nobody took is a refusal, so
/// a request never means less than the person asked.
pub(crate) struct Body(Map<String, Value>);

impl Body {
    pub(crate) fn new(body: &Value) -> Result<Body, Refused> {
        Body::of(body.clone())
    }

    /// The same without a copy, which counts where there is much of it.
    pub(crate) fn of(body: Value) -> Result<Body, Refused> {
        match body {
            Value::Object(fields) => Ok(Body(fields)),
            _ => invalid("the body is not an object"),
        }
    }

    pub(crate) fn text(&mut self, key: &str) -> Result<String, Refused> {
        match self.0.remove(key) {
            Some(Value::String(text)) => Ok(text),
            Some(_) => invalid(format!("{key} is not text")),
            None => invalid(format!("{key} is missing")),
        }
    }

    pub(crate) fn value(&mut self, key: &str) -> Result<Value, Refused> {
        match self.0.remove(key) {
            Some(value) => Ok(value),
            None => invalid(format!("{key} is missing")),
        }
    }

    pub(crate) fn optional(&mut self, key: &str) -> Option<Value> {
        self.0.remove(key)
    }

    pub(crate) fn offset(&mut self, key: &str) -> Result<u64, Refused> {
        match self.0.remove(key).as_ref().and_then(Value::as_u64) {
            Some(offset) => Ok(offset),
            None => invalid(format!("{key} is not the offset of a decision")),
        }
    }

    /// A number that may be left out.
    fn number(&mut self, key: &str) -> Result<Option<u64>, Refused> {
        match self.0.remove(key) {
            None => Ok(None),
            Some(value) => value.as_u64().map_or_else(
                || invalid(format!("{key} is not a number of 0 or more")),
                |n| Ok(Some(n)),
            ),
        }
    }

    /// Names of an app's programs, or none.
    fn names(&mut self, key: &str) -> Result<BTreeSet<String>, Refused> {
        let list = match self.0.remove(key) {
            None => return Ok(BTreeSet::new()),
            Some(Value::Array(list)) if list.len() <= MAX_PROGRAMS => list,
            Some(_) => return invalid(format!("{key} is not a list of up to {MAX_PROGRAMS}")),
        };
        let names = list.into_iter().map(|name| match name {
            Value::String(name) => Ok(name),
            _ => invalid(format!("{key} is not names")),
        });
        names.collect()
    }

    pub(crate) fn entry(&mut self) -> Result<Id, Refused> {
        let text = self.text("entry")?;
        let id = text
            .split_once('/')
            .and_then(|(publisher, name)| Id::new(publisher, name));
        id.map_or_else(
            || invalid(format!("entry {} is not publisher/name", shown(&text))),
            Ok,
        )
    }

    pub(crate) fn version(&mut self) -> Result<Version, Refused> {
        let text = self.text("version")?;
        Version::read(&text).map_or_else(
            || invalid(format!("version {} is not one such as 1.0.0", shown(&text))),
            Ok,
        )
    }

    pub(crate) fn manifest(&mut self) -> Result<String, Refused> {
        let text = self.text("manifest")?;
        manifest::hash(&text).map_or_else(
            || invalid("manifest is not sha256: and 64 hex digits"),
            |hash| Ok(hash.to_owned()),
        )
    }

    fn items(&mut self, app: &str) -> Result<Vec<Item>, Refused> {
        let list = match self.0.remove("items") {
            Some(Value::Array(list)) => list,
            Some(_) => return invalid("items is not a list"),
            None => return invalid("items is missing"),
        };
        if list.is_empty() || list.len() > MAX_PROGRAMS {
            return invalid(format!(
                "an app has 1 to {MAX_PROGRAMS} items, not {}",
                list.len()
            ));
        }
        let mut names = BTreeSet::new();
        let mut items = Vec::with_capacity(list.len());
        for (n, value) in list.into_iter().enumerate() {
            let item = item(value).map_err(|refused| Refused {
                detail: format!("items[{n}]: {}", refused.detail),
                ..refused
            })?;
            let name = item.name().to_owned();
            // What an app starts is told by its name, so it cannot take one
            // that is another's, nor hide what it starts.
            let own = name
                .strip_prefix(app)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|rest| !rest.is_empty());
            if !own || !is_id(&name, 64) {
                return refused(
                    "not_its_own",
                    format!(
                        "items[{n}]: {} is not a name of {app}'s own, which begin with {app}- and \
                         are up to 64 of a-z, 0-9 and -",
                        shown(&name)
                    ),
                );
            }
            if !names.insert(name.clone()) {
                return invalid(format!("items[{n}]: {name} is listed twice"));
            }
            items.push(item);
        }
        Ok(items)
    }

    pub(crate) fn end(self) -> Result<(), Refused> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(key) => invalid(format!("{} is not a field this build knows", shown(key))),
        }
    }
}

fn item(value: Value) -> Result<Item, Refused> {
    let mut fields = Body::of(value)?;
    if let Some(request) = fields.0.remove("workload") {
        fields.end()?;
        let id = match request.get("id") {
            Some(Value::String(id)) => id.clone(),
            _ => return invalid("the workload has no id"),
        };
        return Ok(Item::Workload { id, request });
    }
    let kind = fields.text("type")?;
    if !RESOURCES.contains(&kind.as_str()) {
        return refused(
            "unknown_type",
            format!("{} is not something an app starts", shown(&kind)),
        );
    }
    let key = fields.text("key")?;
    let Some(body) = fields.0.remove("body") else {
        return invalid("body is missing");
    };
    fields.end()?;
    Ok(Item::Resource { kind, key, body })
}

/// `text` as a refusal shows it, which is on the log and on a person's screen:
/// quoted, with nothing in it that hides, and not longer than a name is.
pub(crate) fn shown(text: &str) -> String {
    const MOST: usize = 64;
    let mut short: String = text.chars().take(MOST).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    format!("{short:?}")
}
