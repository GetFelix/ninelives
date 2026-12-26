//! `/lib`: the workload library's entries, computed from the `library`
//! program's view (library.md, "The view"; names.md, "Computed paths").
//!
//! | Path | Is |
//! |---|---|
//! | `/lib/` | the publishers with an entry in the view |
//! | `/lib/<publisher>/` | that publisher's entries, the newest version of each |
//! | `/lib/<publisher>/<entry>` | `views` key `library/entry/<publisher>/<entry>`: the entry's JSON |
//!
//! All of it is read in `system`, where the program runs (0019). An entry is
//! one output of the program, `entry` keyed `<publisher>/<entry>` on
//! `wl.library.out`, so `fx at` reads its history there and `fx why` walks
//! back from it to the manifest and index on `inputs.library`. An entry never
//! leaves the view (L5): a withdrawn one says so in its `state`.

use anyhow::{Result, anyhow};
use felixd_core::names;

use ninelives_reader::cluster::Caches;
use ninelives_reader::library::{self, Catalog, NAMESPACE, OUTPUT};
use ninelives_reader::path::{At, StreamRef, valid_id};
use ninelives_reader::walk::{self, Bytes, Log, Meta};

use super::{Item, Listing, Then, keyed_output, last_picked, read_error};
use crate::at::{self as replay, Target};
use crate::cat::{self, Catted, Line, Through};
use crate::render::escape;

/// The directory.
pub(crate) const TOP: &str = "lib";

/// A path under `/lib`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    pub(crate) publisher: Option<String>,
    /// The entry, under a publisher.
    pub(crate) entry: Option<String>,
}

/// Parses `/lib`, `/lib/<publisher>`, `/lib/<publisher>/` and
/// `/lib/<publisher>/<entry>`. `None` for a path not under `/lib`.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    let rest = text.strip_prefix('/')?.strip_prefix(TOP)?;
    let below = match rest {
        "" | "/" => "",
        rest => rest.strip_prefix('/')?,
    };
    let path = |publisher: Option<&str>, entry: Option<&str>| Path {
        text: text.to_owned(),
        publisher: publisher.map(str::to_owned),
        entry: entry.map(str::to_owned),
    };
    if below.is_empty() {
        return Some(Ok(path(None, None)));
    }
    let (publisher, entry) = below.split_once('/').unwrap_or((below, ""));
    let named = |what: &str, name: &str| {
        format!(
            "/{TOP}/{}: a {what} is named by 1 to 64 characters of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )
    };
    if !valid_id(publisher) {
        return Some(Err(named("publisher", publisher)));
    }
    let entry = entry.strip_suffix('/').unwrap_or(entry);
    if entry.is_empty() {
        return Some(Ok(path(Some(publisher), None)));
    }
    if let Some((name, _)) = entry.split_once('/') {
        return Some(Err(format!(
            "/{TOP}/{publisher}/{}: an entry is one name, with nothing under it; fx cat shows it",
            escape(name.as_bytes())
        )));
    }
    if !valid_id(entry) {
        return Some(Err(named("library entry", entry)));
    }
    Some(Ok(path(Some(publisher), Some(entry))))
}

fn view() -> String {
    format!("the library program's view in {NAMESPACE}")
}

/// What an entry says in a listing.
fn says(entry: &library::Entry) -> String {
    let versions = match entry.versions {
        0 | 1 => String::new(),
        n => format!(", {n} versions kept"),
    };
    match entry.summary() {
        Some(s) => format!(
            "{} {}, {}{versions}",
            escape(s.name.as_bytes()),
            escape(s.version.as_bytes()),
            escape(s.state.as_bytes())
        ),
        None if entry.json.is_none() => format!(
            "too large for the cache: {}@{}{versions}",
            library::stream(),
            entry.at
        ),
        None => format!("an entry fx does not read{versions}"),
    }
}

fn missing(publisher: &str, name: &str) -> String {
    format!(
        "no library entry {publisher}/{name}: {} in {NAMESPACE} has no key {} (never offered, \
         or the library program has not read it yet)",
        names::VIEWS,
        library::view_key(publisher, name)
    )
}

/// `fx ls` on a `/lib` path, read in `control`, the library's namespace.
pub(crate) async fn ls<C: Log + Caches>(control: &C, path: &Path) -> Result<Listing, String> {
    if let (Some(publisher), Some(name)) = (&path.publisher, &path.entry) {
        let entry = library::one(control, publisher, name)
            .await
            .map_err(|e| read_error(names::VIEWS, e))?
            .ok_or_else(|| missing(publisher, name))?;
        return Ok(Listing {
            path: path.text.clone(),
            directory: false,
            heading: format!("computed: library entry {publisher}/{name}"),
            items: vec![Item::Entry {
                name: name.clone(),
                says: says(&entry),
            }],
            from: format!(
                "/{TOP}: computed from {} key {} in {NAMESPACE}",
                names::VIEWS,
                library::view_key(publisher, name)
            ),
        });
    }
    let catalog: Catalog = library::catalog(control)
        .await
        .map_err(|e| read_error(names::VIEWS, e))?;
    let unnamed = if catalog.unnamed > 0 {
        format!(
            "; {} more whose names are no path segment or whose entry does not read, left out",
            catalog.unnamed
        )
    } else {
        String::new()
    };
    let Some(publisher) = &path.publisher else {
        let items: Vec<Item> = catalog
            .publishers
            .iter()
            .map(|(publisher, entries)| Item::Resource {
                name: publisher.clone(),
                says: match entries.len() {
                    1 => "1 entry".to_owned(),
                    n => format!("{n} entries"),
                },
            })
            .collect();
        let from = format!(
            "/{TOP}: {} publishers from {} keys library/entry/* in {NAMESPACE}, {}{unnamed}",
            items.len(),
            names::VIEWS,
            view()
        );
        return Ok(Listing {
            path: format!("/{TOP}/"),
            directory: true,
            heading: "computed: the workload library".to_owned(),
            items,
            from,
        });
    };
    let entries = catalog.publishers.get(publisher);
    let items: Vec<Item> = entries
        .into_iter()
        .flatten()
        .map(|(name, entry)| Item::Entry {
            name: name.clone(),
            says: says(entry),
        })
        .collect();
    let from = format!(
        "/{TOP}/{publisher}: {} entries from {} keys library/entry/{publisher}/* in \
         {NAMESPACE}, {}{unnamed}",
        items.len(),
        names::VIEWS,
        view()
    );
    Ok(Listing {
        path: format!("/{TOP}/{publisher}/"),
        directory: true,
        heading: format!("computed: {publisher}'s library entries"),
        items,
        from,
    })
}

/// The entry a path names, or why it names none.
fn entry_of(path: &Path, command: &str) -> Result<(String, String), String> {
    match (&path.publisher, &path.entry) {
        (Some(publisher), Some(entry)) => Ok((publisher.clone(), entry.clone())),
        (Some(publisher), None) => Err(format!(
            "/{TOP}/{publisher}/ is a directory; fx {command} takes one entry, such as \
             /{TOP}/{publisher}/<entry>"
        )),
        (None, _) => Err(format!(
            "/{TOP}/ is a directory; fx {command} takes one entry, such as \
             /{TOP}/<publisher>/<entry>"
        )),
    }
}

/// `fx cat` on a `/lib` entry: its JSON from the view, or from the output
/// record it was folded from when it is too large for the cache.
pub(crate) async fn cat<C: Log>(control: &C, path: &Path) -> Result<Catted, String> {
    let (publisher, name) = entry_of(path, "cat")?;
    let entry = library::one(control, &publisher, &name)
        .await
        .map_err(|e| read_error(names::VIEWS, e))?
        .ok_or_else(|| missing(&publisher, &name))?;
    let stream = library::stream();
    let points = format!(
        "{}, folded from {}@{}",
        view(),
        escape(stream.as_bytes()),
        entry.at
    );
    let shown = match entry.json {
        Some(json) => cat::Shown::Value {
            cache: names::VIEWS.to_owned(),
            key: library::view_key(&publisher, &name),
            value: Bytes::of(&json),
        },
        None => {
            let stream = StreamRef::named(&stream);
            let end = entry.at.saturating_add(1);
            let records = walk::read(control, &stream, entry.at, end)
                .await
                .map_err(|e| format!("{:#}", ninelives_reader::error::failed(&stream, e)))?;
            let lines = records
                .into_iter()
                .map(|rec| Line {
                    offset: rec.offset,
                    meta: Meta {
                        timestamp_micros: rec.timestamp_micros,
                        publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
                    },
                    what: cat::decoded(&rec.payload),
                })
                .collect();
            cat::Shown::Records {
                stream,
                workload: Some(library::WORKLOAD.to_owned()),
                from: entry.at,
                tail: end,
                records: lines,
            }
        }
    };
    Ok(Catted {
        path: path.text.clone(),
        through: Through::Computed { points },
        shown,
    })
}

/// `fx at <position> /lib/<publisher>/<entry>`: the library's last `entry`
/// output for it as of `target` on its output stream.
pub(crate) async fn at<C: Log>(control: &C, path: &Path, target: Target) -> Result<Then> {
    let (publisher, name) = entry_of(path, "at").map_err(|e| anyhow!(e))?;
    let key = library::output_key(&publisher, &name);
    let stream = StreamRef::named(&library::stream());
    let tail = replay::tail(control, &stream).await?;
    let end = replay::end_of(control, &stream, target, tail).await?;
    let pick = move |rec: &walk::Rec| keyed_output(&rec.payload, OUTPUT, &key);
    let found = last_picked(control, &stream, end, &pick).await?;
    Ok(Then {
        path: path.text.clone(),
        stream,
        end,
        namespace: Some(NAMESPACE),
        what: format!(
            "the library program's {OUTPUT} outputs for {publisher}/{name}, in {NAMESPACE}"
        ),
        found,
    })
}

/// `fx why /lib/<publisher>/<entry>`: the output the entry was folded from,
/// to walk back from.
pub(crate) async fn why_from<C: Log>(control: &C, path: &Path) -> Result<(String, At), String> {
    let (publisher, name) = entry_of(path, "why")?;
    let entry = library::one(control, &publisher, &name)
        .await
        .map_err(|e| read_error(names::VIEWS, e))?
        .ok_or_else(|| missing(&publisher, &name))?;
    let at = At {
        stream: StreamRef::named(&library::stream()),
        offset: entry.at,
    };
    let lead = format!(
        "{}  the entry, {} key {} in {NAMESPACE}, was folded from {}",
        escape(path.text.as_bytes()),
        names::VIEWS,
        library::view_key(&publisher, &name),
        at.path()
    );
    Ok((lead, at))
}

#[cfg(test)]
mod tests;
