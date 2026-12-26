//! Stored passwords and keys, as the core machines tell of them
//! (docs/components/credentials.md, "On the log"): the cache `credentials` in
//! `system` has, for each version of each credential and each core machine,
//! what that machine sees of it, under
//! `state/<tenant>/<namespace>/<name>/<version>/<machine>`. No value is ever
//! there in the clear, and nothing here reads the sealed ones.
//!
//! fx's `credential` commands read through here, and so can mission control.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::cluster::Caches;
use crate::walk::ReadError;

/// The namespace `nl-credentials` runs in (0019).
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// Its cache.
pub const CACHE: &str = "credentials";

/// Its stream for people and pages.
pub const OUT: &str = "plg.credentials.out";

/// The first part of the keys that hold a core machine's sealing key.
pub const KEYS: &str = "key/";

const STATES: &str = "state/";

/// What a version is, to one core machine or to all that tell of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// A word this build does not know.
    Unknown,
    /// Its number is used up, and no value will ever be under it.
    Burnt,
    /// Not in more than half of the core machines' books yet.
    Waits,
    /// No value can get more than half any more.
    Split,
    /// Another value than this machine's is the one in use.
    Another,
    InUse,
    /// Given out no more.
    Ended,
}

impl State {
    fn read(word: &str) -> State {
        match word {
            "burnt" => State::Burnt,
            "waits" => State::Waits,
            "split" => State::Split,
            "another" => State::Another,
            "in_use" => State::InUse,
            "ended" => State::Ended,
            _ => State::Unknown,
        }
    }

    /// For people.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Burnt => "never set",
            State::Waits => "waiting",
            State::Split => "never agreed on",
            State::Another => "another value",
            State::InUse => "in use",
            State::Ended => "ended",
            State::Unknown => "unknown",
        }
    }
}

/// What one core machine says of a version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub state: State,
    /// The core machines whose books have it.
    pub held_by: BTreeSet<String>,
    /// Of one that ended: those whose books don't say so yet.
    pub missing: BTreeSet<String>,
    /// Where its value may go, as the request had it.
    pub targets: Option<Value>,
    /// The principal that set it.
    pub set_by: Option<String>,
    /// The SHA-256 of its sealed value, in hex.
    pub sealed: Option<String>,
}

impl Told {
    /// Reads a `credential.version` record. `None` for anything else.
    pub fn read(raw: &[u8]) -> Option<Told> {
        let record: Value = serde_json::from_slice(raw).ok()?;
        if record.get("format")? != 1 || record.get("type")? != "credential.version" {
            return None;
        }
        let names = |field: &str| {
            let list = record.get(field).and_then(Value::as_array);
            let list = list.into_iter().flatten().filter_map(Value::as_str);
            list.map(str::to_owned).collect()
        };
        let text = |field: &str| Some(record.get(field)?.as_str()?.to_owned());
        Some(Told {
            state: State::read(record.get("state")?.as_str()?),
            held_by: names("in"),
            missing: names("missing"),
            targets: record.get("for").cloned(),
            set_by: text("set_by"),
            sealed: text("sealed"),
        })
    }
}

/// One version, by what each core machine says of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Version(pub BTreeMap<String, Told>);

impl Version {
    /// What it is: ended once any core machine says so, since that one gives
    /// it out no more and the others follow; in use once any says that more
    /// than half have it; otherwise the furthest that any has got.
    pub fn state(&self) -> State {
        let all = self.0.values().map(|told| told.state);
        all.max().unwrap_or(State::Unknown)
    }

    /// Of one that ended: the core machines that may still give it out.
    pub fn missing(&self) -> BTreeSet<&str> {
        let mut ended = self.0.values().filter(|t| t.state == State::Ended);
        // Each knows only what it has heard. What one of them has heard is so.
        let mut missing: BTreeSet<&str> = match ended.next() {
            Some(first) => first.missing.iter().map(String::as_str).collect(),
            None => return BTreeSet::new(),
        };
        for told in ended {
            missing.retain(|machine| told.missing.contains(*machine));
        }
        missing
    }

    /// What the machine that knows most of it says.
    pub fn told(&self) -> Option<&Told> {
        let state = self.state();
        let same = self.0.values().filter(|told| told.state == state);
        same.max_by_key(|told| told.held_by.len())
    }

    /// Where its value may go, and who set it.
    pub fn set(&self) -> Option<(&Value, &str)> {
        let told = self.0.values().filter(|t| t.state != State::Another);
        let mut told = told.filter_map(|t| Some((t.targets.as_ref()?, t.set_by.as_deref()?)));
        told.next()
    }
}

/// Every credential of `tenant` in `namespace`, by name, with its versions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credentials(pub BTreeMap<String, BTreeMap<u32, Version>>);

impl Credentials {
    /// Folds the states among the cache's `entries`.
    pub fn of(entries: &BTreeMap<String, Vec<u8>>, tenant: &str, namespace: &str) -> Credentials {
        let mut all = Credentials::default();
        let within = format!("{STATES}{tenant}/{namespace}/");
        for (key, raw) in entries {
            let Some(rest) = key.strip_prefix(&within) else {
                continue;
            };
            let mut parts = rest.split('/');
            let (Some(name), Some(version), Some(machine), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Ok(version), Some(told)) = (version.parse(), Told::read(raw)) else {
                continue;
            };
            let versions = all.0.entry(name.to_owned()).or_default();
            let version: &mut Version = versions.entry(version).or_default();
            version.0.insert(machine.to_owned(), told);
        }
        all
    }

    /// Reads them from `control`, a reader of [`NAMESPACE`].
    pub async fn read<C: Caches>(control: &C, tenant: &str) -> Result<Credentials, ReadError> {
        let entries = control.entries(CACHE).await?;
        Ok(Credentials::of(&entries, tenant, NAMESPACE))
    }

    /// The newest version of `name`, ended and burnt ones included: the next
    /// one is after it.
    pub fn newest(&self, name: &str) -> Option<u32> {
        self.0.get(name)?.keys().next_back().copied()
    }
}

/// The key under which `machine` tells of a version.
pub fn state_key(full_name: &str, version: u32, machine: &str) -> String {
    format!("{STATES}{full_name}/{version}/{machine}")
}

/// What a core machine said of a request that it didn't take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub machine: String,
    /// The word a program compares.
    pub word: String,
    /// For people.
    pub reason: String,
}

/// The refusal of the request at `request` on `sys.intake`, when `record` of
/// [`OUT`] is one.
pub fn refused(record: &[u8], request: u64) -> Option<Refused> {
    let record: Value = serde_json::from_slice(record).ok()?;
    let is = |field: &str, value: &Value| record.get(field) == Some(value);
    let ours = is("format", &1.into())
        && is("type", &"credential.refused".into())
        && is("request", &request.into());
    let text = |field: &str| Some(record.get(field)?.as_str()?.to_owned());
    ours.then(|| {
        Some(Refused {
            machine: text("machine")?,
            word: text("word")?,
            reason: text("reason")?,
        })
    })?
}

#[cfg(test)]
mod tests;
