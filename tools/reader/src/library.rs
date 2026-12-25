//! The workload library's entries, as the `library` program keeps them in
//! felixd's `views` cache (docs/components/library.md, "The view"; #505).
//!
//! `library` is a system program and runs in `system` (0019), so its view and
//! its output stream are read there: callers pass a reader of that namespace,
//! which [`crate::felix::Felix::beside`] makes. Each entry is the newest
//! version of one publisher's entry, under the view key
//! `library/entry/<publisher>/<name>`, and names the output record on
//! `wl.library.out` it was folded from, so what it says can be checked on
//! the log, and walked back from.
//!
//! fx's `/lib` reads through here, and mission control can read the same.

use std::collections::BTreeMap;

use felixd_core::names;
use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use serde_json::Value;

use crate::cluster::Caches;
use crate::path::valid_id;
use crate::walk::{Log, ReadError};

/// The program's workload id.
pub const WORKLOAD: &str = "library";

/// The output it writes each entry under, and so the view's name.
pub const OUTPUT: &str = "entry";

/// The namespace it runs in (0019).
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// The key under `library/entry/` that holds a publisher's index, not an
/// entry: an id has exactly one `/`, and `index` is no publisher's name.
const INDEX: &str = "index";

/// The output key of an entry: `<publisher>/<name>`.
pub fn output_key(publisher: &str, name: &str) -> String {
    format!("{publisher}/{name}")
}

/// The `views` key that holds an entry's newest version.
pub fn view_key(publisher: &str, name: &str) -> String {
    views::entry_key(WORKLOAD, OUTPUT, &output_key(publisher, name))
}

/// The stream the program writes its entries to.
pub fn stream() -> String {
    names::output_stream(WORKLOAD)
}

/// One entry, as the view holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The offset on [`stream`] of the output it was folded from.
    pub at: u64,
    /// The entry's JSON, or `None` when it is too large for the cache and is
    /// read from the output record at `at`.
    pub json: Option<Vec<u8>>,
    /// Older versions the view keeps beside it, `<name>@<version>`.
    pub versions: usize,
}

/// What an entry says of itself, in a few fields, for a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub version: String,
    /// `offered`, `withdrawn` or `blocked`.
    pub state: String,
    pub name: String,
}

impl Entry {
    /// The fields a listing shows, if its JSON reads as the library's.
    pub fn summary(&self) -> Option<Summary> {
        let value: Value = serde_json::from_slice(self.json.as_deref()?).ok()?;
        let text = |key: &str| value.get(key)?.as_str().map(str::to_owned);
        Some(Summary {
            version: text("version")?,
            state: text("state")?,
            name: text("name")?,
        })
    }
}

/// Every entry in the view, by publisher and name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Catalog {
    pub publishers: BTreeMap<String, BTreeMap<String, Entry>>,
    /// Keys whose publisher or name is no path segment, or whose value does
    /// not decode, left out.
    pub unnamed: usize,
}

/// A view value as an [`Entry`]: `None` for a deleted key, which the library
/// never writes (L5), and for one that does not decode.
fn entry(value: &[u8]) -> Option<Entry> {
    let decoded = ViewEntry::decode(value).ok()?;
    let json = match decoded.value {
        ViewValue::Payload(bytes) => Some(bytes),
        ViewValue::Elsewhere => None,
        ViewValue::Deleted => return None,
    };
    Some(Entry {
        at: decoded.at,
        json,
        versions: 0,
    })
}

/// The publisher and name a key under the view's prefix names, if it is an
/// entry's newest version: not an index, not a `@<version>`.
fn named(rest: &str) -> Option<(&str, &str)> {
    let (publisher, name) = rest.split_once('/')?;
    (publisher != INDEX && !name.contains('@')).then_some((publisher, name))
}

/// Every entry the view holds, read in `control`, the program's namespace.
pub async fn catalog<C: Caches>(control: &C) -> Result<Catalog, ReadError> {
    let all = control.entries(names::VIEWS).await?;
    let prefix = views::prefix(WORKLOAD, OUTPUT);
    let mut catalog = Catalog::default();
    let mut versions: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (key, value) in all.range(prefix.clone()..) {
        let Some(rest) = key.strip_prefix(&prefix) else {
            break;
        };
        if let Some((publisher, versioned)) = rest.split_once('/')
            && let Some((name, _)) = versioned.split_once('@')
        {
            let count = versions
                .entry((publisher.to_owned(), name.to_owned()))
                .or_default();
            *count = count.saturating_add(1);
            continue;
        }
        let Some((publisher, name)) = named(rest) else {
            continue;
        };
        match entry(value) {
            Some(found) if valid_id(publisher) && valid_id(name) => {
                let entries = catalog.publishers.entry(publisher.to_owned()).or_default();
                entries.insert(name.to_owned(), found);
            }
            _ => catalog.unnamed = catalog.unnamed.saturating_add(1),
        }
    }
    for ((publisher, name), count) in versions {
        let found = catalog
            .publishers
            .get_mut(&publisher)
            .and_then(|entries| entries.get_mut(&name));
        if let Some(found) = found {
            found.versions = count;
        }
    }
    Ok(catalog)
}

/// One entry, with one key read in `control`. `None` when the view has none.
pub async fn one<C: Log>(
    control: &C,
    publisher: &str,
    name: &str,
) -> Result<Option<Entry>, ReadError> {
    let value = control
        .cache_get(names::VIEWS, &view_key(publisher, name))
        .await?;
    Ok(value.as_deref().and_then(entry))
}

#[cfg(test)]
mod tests;
