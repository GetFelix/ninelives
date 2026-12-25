//! `fx ls <path>`: a directory of the name service's tree, or what one path
//! names (names.md, "Resolution"). It reads only.
//!
//! fx's own paths (`/proc`, `/stream`, `/sys`) and #505's computed ones are
//! answered with no read, so they keep working with no name service
//! running. Any other path is read from the tree the `names` workload keeps,
//! in the view of the principal fx connects as and then the root view.

use std::fmt::Write as _;

use serde_json::{Value, json};

use ninelives_reader::names::{self as tree, Bound, Item, Names, Read, STREAMS, Unrendered};
use ninelives_reader::path::{self, Space, StreamRef};
use ninelives_reader::walk::Log;
use nl_names::{Entry, Target, check_dir, check_name};

use crate::render::{escape, escaped};

/// What `fx ls` was asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// A directory: `/`, or a path ending in `/`.
    Dir(String),
    /// A path with no trailing `/`: the directory of the names under it if
    /// there are any, or else the name itself.
    Path(String),
    /// One of fx's own paths, which names exactly this stream.
    Stream(String, StreamRef),
    /// The directory of one of fx's own paths, which fx does not list yet.
    BuiltInDir(String),
    /// Under one of #505's computed paths that is not built yet, `/net`. The
    /// built ones are parsed by [`crate::computed::asked`] first.
    Computed(String),
}

/// Parses `fx ls`'s path.
pub(crate) fn parse(text: &str) -> Result<Ask, String> {
    if text == "/" {
        return Ok(Ask::Dir(text.to_owned()));
    }
    let Some(rest) = text.strip_prefix('/') else {
        return Err("a path starts with /, such as /svc/ or /svc/orders".to_owned());
    };
    let (top, below) = rest.split_once('/').unwrap_or((rest, ""));
    if STREAMS.contains(&top) {
        if below.is_empty() {
            return Ok(Ask::BuiltInDir(top.to_owned()));
        }
        let stream = path::parse_path(text).map_err(|e| e.to_string())?;
        return Ok(Ask::Stream(text.to_owned(), stream));
    }
    if tree::computed(top) {
        return Ok(Ask::Computed(top.to_owned()));
    }
    if text.ends_with('/') {
        check_dir(text)?;
        return Ok(Ask::Dir(text.to_owned()));
    }
    check_name(text)?;
    Ok(Ask::Path(text.to_owned()))
}

/// Who fx resolves as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Viewer {
    /// The principal the token names, if fx could read one.
    pub(crate) principal: Option<String>,
    /// Its view's key prefix, `u:<segment>`, when it has a view of its own.
    pub(crate) view: Option<String>,
}

impl Viewer {
    pub(crate) fn of(principal: Option<String>) -> Viewer {
        let view = principal.as_deref().and_then(nl_names::own_view);
        Viewer { principal, view }
    }
}

/// What `fx ls` shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    /// The path as asked.
    pub(crate) path: String,
    pub(crate) viewer: Option<Viewer>,
    /// Where the tree came from; `None` when nothing was read.
    pub(crate) names: Option<Names>,
    pub(crate) shown: Shown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Shown {
    /// A directory's lines.
    Dir(Vec<Item>),
    /// A name and what it is bound to.
    Name(Bound),
    /// One of fx's own paths and its stream.
    Stream(StreamRef),
}

/// The answer to an ask that needs no read: fx's own paths and the computed
/// ones. `None` for an ask that reads the tree.
pub(crate) fn unread(ask: &Ask) -> Option<Result<Listing, String>> {
    match ask {
        Ask::Stream(text, stream) => Some(Ok(Listing {
            path: text.clone(),
            viewer: None,
            names: None,
            shown: Shown::Stream(stream.clone()),
        })),
        Ask::BuiltInDir(top) => Some(Err(format!(
            "/{top}/ is fx's own path, computed from felixd, and fx ls does not list it yet; \
             give a path under it, such as {}",
            match top.as_str() {
                "proc" => "/proc/<id>",
                "stream" => "/stream/<name>",
                _ => "/sys/<name>",
            }
        ))),
        Ask::Computed(top) => Some(Err(format!(
            "/{top}/ is computed, not bound, and its paths (#505) are not built yet"
        ))),
        Ask::Dir(_) | Ask::Path(_) => None,
    }
}

/// Answers an ask that reads the tree, from `log`, as `viewer`.
pub(crate) async fn ls<L: Log>(log: &L, viewer: Viewer, ask: &Ask) -> Result<Listing, String> {
    if let Some(answer) = unread(ask) {
        return answer;
    }
    let names = tree::read(log).await.map_err(|e| e.to_string())?;
    answer(names, viewer, ask)
}

/// What `ask` shows of the tree `names` read, as `viewer`.
pub(crate) fn answer(names: Names, viewer: Viewer, ask: &Ask) -> Result<Listing, String> {
    let (text, dir_only) = match ask {
        Ask::Dir(text) => (text.as_str(), true),
        Ask::Path(text) => (text.as_str(), false),
        _ => return unread(ask).unwrap_or_else(|| Err("nothing to read".to_owned())),
    };
    let read = match &names {
        Names::Read(read) => read,
        Names::NotRunning if text == "/" => {
            let items = tree::list(&nl_names::Tree::default(), None, "/");
            return Ok(Listing {
                path: text.to_owned(),
                viewer: Some(viewer),
                names: Some(names),
                shown: Shown::Dir(items),
            });
        }
        Names::NotRunning => {
            return Err(format!(
                "the name service isn't running in this namespace (no workload {} in the \
                 workloads cache), so only fx's own paths resolve: /proc/<id>, /stream/<name> \
                 and /sys/<name>",
                tree::WORKLOAD
            ));
        }
    };
    let own = viewer.view.as_deref();
    let dir = if dir_only {
        text.to_owned()
    } else {
        format!("{text}/")
    };
    let items = tree::list(&read.tree, own, &dir);
    let shown = if !items.is_empty() {
        Shown::Dir(items)
    } else if dir_only {
        return Err(format!("no name is bound under {text}"));
    } else {
        match tree::resolve(&read.tree, own, text) {
            Some(bound) => Shown::Name(bound),
            None => {
                let views = if own.is_some() {
                    "in your view or the root view"
                } else {
                    "in the root view"
                };
                return Err(format!("{text} is not bound {views}"));
            }
        }
    };
    Ok(Listing {
        path: if dir_only || matches!(shown, Shown::Name(_)) {
            text.to_owned()
        } else {
            dir
        },
        viewer: Some(viewer),
        names: Some(names),
        shown,
    })
}

/// A target as people read it.
fn target_text(target: &Target) -> String {
    match target {
        Target::Stream { stream } => format!("stream {}", escape(stream.as_bytes())),
        Target::Workload { workload } => format!("workload {}", escape(workload.as_bytes())),
        Target::Cache { cache, key } => format!(
            "cache {} key {}",
            escape(cache.as_bytes()),
            escape(key.as_bytes())
        ),
    }
}

/// Where a name came from: its view and who bound it, so a person can tell
/// a name someone else chose for them (names.md, "Security").
fn bound_text(bound: &Bound) -> String {
    let Entry {
        target,
        bound_by,
        request,
    } = &bound.entry;
    let shadows = if bound.shadows_root {
        ", over the root view's"
    } else {
        ""
    };
    format!(
        "{}  ({} view, bound by {} at sys.names.in@{request}{shadows})",
        target_text(target),
        bound.seen.word(),
        escape(bound_by.as_bytes())
    )
}

fn stream_text(stream: &StreamRef) -> String {
    let name = escape(stream.name.as_bytes());
    match (stream.output_of(), stream.space) {
        (Some(id), _) => format!("workload {id}, its outputs on stream {name}"),
        (None, Space::System) => format!("system stream {name}"),
        (None, Space::Workload) => format!("stream {name}"),
    }
}

fn viewer_text(viewer: &Viewer) -> String {
    match (&viewer.principal, &viewer.view) {
        (Some(p), Some(view)) => format!(
            "as {}: your view ({view}), then the root view",
            escape(p.as_bytes())
        ),
        (Some(p), None) => format!(
            "as {}: the root view only, since that principal has no view of its own",
            escape(p.as_bytes())
        ),
        (None, _) => "the root view only: the token names no principal fx can read".to_owned(),
    }
}

fn names_text(names: &Names) -> String {
    match names {
        Names::NotRunning => {
            "names: the name service isn't running, so only the built-ins are listed".to_owned()
        }
        Names::Read(read) => {
            let out = tree::WORKLOAD;
            let from = match (read.snapshot, read.unrendered) {
                (Some((offset, input)), _) => format!(
                    "the rendering of the snapshot at wl.{out}.snap@{offset} (requests to {input})"
                ),
                (None, Some(Unrendered::NoRendering(offset))) => format!(
                    "the start of wl.{out}.out, since the snapshot at wl.{out}.snap@{offset} has \
                     no rendering"
                ),
                (None, _) => format!("the start of wl.{out}.out, since {out} has no snapshot yet"),
            };
            format!(
                "names: from {from} and {} entry outputs after it, to wl.{out}.out@{}",
                read.folded, read.through
            )
        }
    }
}

/// The listing as text, for people: the path and whose view, a line a
/// name, and where the tree came from. Every byte from the log is escaped
/// (I2).
pub(crate) fn text(listing: &Listing) -> String {
    let mut out = String::new();
    match &listing.shown {
        Shown::Stream(stream) => {
            let _ = writeln!(
                out,
                "{}  {}  (fx's own path)",
                listing.path,
                stream_text(stream)
            );
            return out;
        }
        Shown::Name(bound) => {
            let _ = writeln!(out, "{}  {}", listing.path, bound_text(bound));
        }
        Shown::Dir(items) => {
            let viewer = listing.viewer.as_ref().map(viewer_text).unwrap_or_default();
            let _ = writeln!(out, "{}  {viewer}", listing.path);
            for item in items {
                let line = match item {
                    Item::Name { name, bound } => format!("{name}  {}", bound_text(bound)),
                    Item::Dir { name } => format!("{name}/"),
                    Item::BuiltIn { name } => format!("{name}/  fx's own path"),
                    Item::Computed { name } if crate::computed::built(name) => {
                        format!("{name}/  computed (#505)")
                    }
                    Item::Computed { name } => format!("{name}/  computed, not built yet (#505)"),
                };
                let _ = writeln!(out, "{line}");
            }
        }
    }
    if let Some(names) = &listing.names {
        let _ = writeln!(out, "{}", names_text(names));
    }
    out
}

fn target_json(target: &Target) -> Value {
    serde_json::to_value(target).unwrap_or(Value::Null)
}

fn bound_json(bound: &Bound) -> Value {
    json!({
        "kind": "name",
        "view": bound.seen.word(),
        "target": target_json(&bound.entry.target),
        "bound_by": bound.entry.bound_by,
        "request": bound.entry.request,
        "shadows_root": bound.shadows_root,
    })
}

fn names_json(names: &Names) -> Value {
    match names {
        Names::NotRunning => json!({ "running": false }),
        Names::Read(Read {
            snapshot,
            unrendered,
            folded,
            through,
            ..
        }) => json!({
            "running": true,
            "snapshot": snapshot.map(|(offset, input)| json!({ "offset": offset, "input": input })),
            "unrendered": match unrendered {
                None => Value::Null,
                Some(Unrendered::NoSnapshot) => json!("no snapshot"),
                Some(Unrendered::NoRendering(_)) => json!("no rendering"),
            },
            "folded": folded,
            "through": through,
        }),
    }
}

/// The listing as one JSON object, every string escaped (I2).
pub(crate) fn json(listing: &Listing) -> String {
    let child = |name: &str, suffix: &str| {
        if listing.path.ends_with('/') {
            format!("{}{name}{suffix}", listing.path)
        } else {
            format!("{}/{name}{suffix}", listing.path)
        }
    };
    let entries: Vec<Value> = match &listing.shown {
        Shown::Stream(stream) => vec![json!({
            "path": listing.path,
            "kind": "built-in",
            "stream": stream.name,
            "space": match stream.space {
                Space::Workload => "workload",
                Space::System => "system",
            },
        })],
        Shown::Name(bound) => {
            let mut value = bound_json(bound);
            if let Value::Object(map) = &mut value {
                map.insert("path".to_owned(), json!(listing.path));
            }
            vec![value]
        }
        Shown::Dir(items) => items
            .iter()
            .map(|item| match item {
                Item::Name { name, bound } => {
                    let mut value = bound_json(bound);
                    if let Value::Object(map) = &mut value {
                        map.insert("name".to_owned(), json!(name));
                        map.insert("path".to_owned(), json!(child(name, "")));
                    }
                    value
                }
                Item::Dir { name } => {
                    json!({ "name": name, "path": child(name, "/"), "kind": "directory" })
                }
                Item::BuiltIn { name } => {
                    json!({ "name": name, "path": child(name, "/"), "kind": "built-in" })
                }
                Item::Computed { name } => json!({
                    "name": name,
                    "path": child(name, "/"),
                    "kind": "computed",
                    "built": crate::computed::built(name),
                }),
            })
            .collect(),
    };
    let viewer = listing.viewer.as_ref();
    escaped(json!({
        "path": listing.path,
        "directory": matches!(listing.shown, Shown::Dir(_)),
        "principal": viewer.and_then(|v| v.principal.clone()),
        "view": viewer.and_then(|v| v.view.clone()),
        "names": listing.names.as_ref().map(names_json),
        "entries": entries,
        "complete": true,
    }))
    .to_string()
}

#[cfg(test)]
mod tests;
