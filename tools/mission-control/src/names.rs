//! The tree of names (docs/components/names.md) as pages show it: what each
//! path is bound to for the person signed in, and the directories made from
//! felixd's own records. `fx ls` on the same path lists the same.

use std::collections::BTreeMap;
use std::fmt;

/// What a name is bound to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Target {
    Stream(String),
    Workload(String),
    Entry { cache: String, key: String },
}

/// As `fx ls` writes it.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Stream(name) => write!(f, "stream {name}"),
            Target::Workload(id) => write!(f, "workload {id}"),
            Target::Entry { cache, key } => write!(f, "cache {cache} key {key}"),
        }
    }
}

/// One name, as the person's own view and the root view give it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Name {
    pub(crate) path: String,
    pub(crate) target: Target,
    /// It is in the person's own view, not the root view.
    pub(crate) own: bool,
    /// The root view binds the same path, which this one hides.
    pub(crate) hides_root: bool,
    /// Who bound it, as the broker recorded it.
    pub(crate) by: String,
    /// The request that bound it, by its offset.
    pub(crate) request: u64,
}

/// What the name service holds.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Bound {
    /// The name service runs in this namespace.
    pub(crate) runs: bool,
    /// By path.
    pub(crate) names: Vec<Name>,
}

impl crate::feed::Hollow for Bound {
    fn hollow(&self) -> bool {
        self.runs && self.names.is_empty()
    }
}

/// One thing in a directory made from felixd's records.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Thing {
    pub(crate) id: String,
    /// How it is, in a few words.
    pub(crate) says: String,
    /// The class of its dot: `ok`, `warn`, `bad` or `dim`.
    pub(crate) dot: &'static str,
    /// The machine it was last seen on, for a virtual machine.
    pub(crate) host: Option<String>,
}

/// What is known now. `None` was not read.
#[derive(Clone, Copy)]
pub(crate) struct Known<'a> {
    pub(crate) machines: Option<&'a [Thing]>,
    /// Machines that stopped reporting. felixd has no entry for one, so it has
    /// no path.
    pub(crate) lost: &'a [String],
    pub(crate) vms: Option<&'a [Thing]>,
    pub(crate) workloads: Option<&'a [Thing]>,
    pub(crate) bound: Option<&'a Bound>,
}

/// The directories at `/` that no name can take, in order, and what each
/// holds. `None` is not built yet.
const TOPS: [(&str, Option<&str>); 10] = [
    ("app", None),
    ("lib", None),
    ("net", None),
    ("node", Some("machines, from felixd's own records")),
    ("proc", Some("programs, by id")),
    ("stream", Some("streams, by the name Felix has for each")),
    ("sys", Some("felixd's own streams")),
    ("vm", Some("virtual machines")),
    ("vol", None),
    ("web", None),
];

/// Where a line of a directory leads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum To {
    /// Another path of the tree.
    Path(String),
    Workload(String),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Line {
    /// Its name in the directory; a directory's ends in `/`.
    pub(crate) name: String,
    pub(crate) says: String,
    /// The view and who bound it, for a name.
    pub(crate) bound: Option<Name>,
    pub(crate) to: Option<To>,
}

/// What a path shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Shown {
    /// The path as fx takes it: a directory's ends in `/`.
    pub(crate) path: String,
    pub(crate) lines: Vec<Line>,
    /// What the path itself is bound to. A path can be a name and a directory.
    pub(crate) bound: Option<Name>,
    /// What else to say of it.
    pub(crate) note: Option<String>,
    /// The command that shows the same.
    pub(crate) fx: Option<String>,
}

/// What live value can be fetched and rendered inline for a leaf path in the tree of names.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum ValueTarget {
    Cache {
        namespace: Option<String>,
        cache: String,
        key: String,
    },
    Stream {
        namespace: Option<String>,
        stream: String,
        filter: Option<String>,
    },
}

/// Decoded live value shown in the Names browser.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct ReadValueView {
    pub(crate) source: String,
    pub(crate) format: String,
    pub(crate) body: String,
    pub(crate) bytes: usize,
}

/// Resolves a leaf path in the tree of names to its underlying Felix cache key or stream.
pub(crate) fn value_target(parts: &[String], shown: &Shown) -> Option<ValueTarget> {
    if let Some(name) = &shown.bound {
        return Some(match &name.target {
            Target::Entry { cache, key } => ValueTarget::Cache {
                namespace: None,
                cache: cache.clone(),
                key: key.clone(),
            },
            Target::Stream(stream) => ValueTarget::Stream {
                namespace: None,
                stream: stream.clone(),
                filter: None,
            },
            Target::Workload(id) => ValueTarget::Cache {
                namespace: None,
                cache: "workloads".to_string(),
                key: id.clone(),
            },
        });
    }
    let slice: Vec<&str> = parts.iter().map(String::as_str).collect();
    match slice.as_slice() {
        ["vm", name, "spec"] => Some(ValueTarget::Cache {
            namespace: Some("system".to_string()),
            cache: "views".to_string(),
            key: format!("vm-placement/desired/vm-qemu.vm.{name}"),
        }),
        ["vm", name, "state"] => Some(ValueTarget::Cache {
            namespace: None,
            cache: "observed".to_string(),
            key: format!("vm-qemu.vm.{name}"),
        }),
        ["vm", name, "log"] => Some(ValueTarget::Stream {
            namespace: Some("system".to_string()),
            stream: "obs.vm-qemu".to_string(),
            filter: Some(format!("vm-qemu.vm.{name}")),
        }),
        ["node", id, "state"] => Some(ValueTarget::Cache {
            namespace: None,
            cache: "nodes".to_string(),
            key: (*id).to_string(),
        }),
        ["node", id, "log"] => Some(ValueTarget::Stream {
            namespace: None,
            stream: "sys.facts".to_string(),
            filter: Some((*id).to_string()),
        }),
        ["proc", id] => Some(ValueTarget::Cache {
            namespace: None,
            cache: "workloads".to_string(),
            key: (*id).to_string(),
        }),
        _ => None,
    }
}

/// Why a path shows nothing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Nothing {
    /// Nothing is there.
    Absent(String),
    /// This machine was there and stopped reporting.
    Lost(String),
    /// What would say so was not read.
    Unread(&'static str),
}

pub(crate) const NOT_RUNNING: &str = "The name service is not running in this namespace, so no name is bound. The directories made from felixd's records are here without it.";

/// Whether `text` can be one part of a path (names.md, "Paths").
pub(crate) fn segment(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text != "."
        && text != ".."
        && text
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

/// The parts of a path a person typed or a page's address names. `None` when
/// it is no path.
pub(crate) fn parts(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    rest.split('/')
        .map(|p| segment(p).then(|| p.to_string()))
        .collect()
}

/// What is at the path of these `parts`.
pub(crate) fn show(parts: &[String], known: &Known) -> Result<Shown, Nothing> {
    let whole = format!("/{}", parts.join("/"));
    if !parts.iter().all(|p| segment(p)) {
        return Err(Nothing::Absent(
            "A path has parts of a-z, 0-9, “-”, “_” and “.”, with “/” between them.".to_string(),
        ));
    }
    let Some((top, below)) = parts.split_first() else {
        return Ok(root(known));
    };
    match TOPS.iter().find(|(name, _)| name == top) {
        None => named(&whole, known),
        Some((_, None)) => Err(Nothing::Absent(format!(
            "/{top}/ is kept for things that have no path yet."
        ))),
        Some(_) => match (top.as_str(), below) {
            ("node", []) => things(&whole, known.machines, "machines").map(|mut s| {
                if !known.lost.is_empty() {
                    s.note = Some(format!(
                        "{} stopped reporting. A machine has no path until it reports again.",
                        machines(known.lost.len())
                    ));
                }
                s
            }),
            ("vm", []) => things(&whole, known.vms, "virtual machines"),
            ("proc", []) => things(&whole, known.workloads, "programs").map(|s| Shown {
                note: Some("fx does not list /proc/ yet. It takes each path here.".to_string()),
                fx: None,
                ..s
            }),
            ("node", [id, ..]) if known.lost.contains(id) => Err(Nothing::Lost(id.clone())),
            ("node", [id, file @ ..]) => {
                let found = one(top, id, known.machines, "machines", &node(id))?;
                part(found, file)
            }
            ("vm", [name, file @ ..]) => {
                let found = one(top, name, known.vms, "virtual machines", &vm(name))?;
                part(found, file)
            }
            ("proc", [id]) => {
                let found = one(top, id, known.workloads, "programs", &[])?;
                Ok(Shown {
                    lines: vec![line(id, "open its page", Some(To::Workload(id.clone())))],
                    path: whole,
                    fx: Some(format!("fx cat /proc/{id}")),
                    ..found
                })
            }
            ("stream" | "sys", _) => Ok(Shown {
                path: format!("/{top}/"),
                lines: Vec::new(),
                bound: None,
                note: Some(format!(
                    "Nothing lists these yet. Give a record's path in the search box, such as {}.",
                    if top == "sys" {
                        "/sys/intake@12"
                    } else {
                        "/stream/orders@12"
                    }
                )),
                fx: None,
            }),
            _ => Err(Nothing::Absent(format!("Nothing is at {whole}."))),
        },
    }
}

fn machines(n: usize) -> String {
    match n {
        1 => "1 machine".to_string(),
        n => format!("{n} machines"),
    }
}

fn line(name: &str, says: &str, to: Option<To>) -> Line {
    Line {
        name: name.to_string(),
        says: says.to_string(),
        bound: None,
        to,
    }
}

/// What `/node/<id>/` holds: the names in it and what each points at, as
/// `fx ls` says it.
fn node(id: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "state",
            format!("cache nodes key {id}: what its felixd says of itself"),
        ),
        ("log", format!("stream sys.facts: what {id} wrote")),
    ]
}

fn vm(name: &str) -> Vec<(&'static str, String)> {
    let key = format!("vm-qemu.vm.{name}");
    vec![
        (
            "state",
            format!("cache observed key {key}: what its driver last saw"),
        ),
        (
            "spec",
            format!("cache views key vm-placement/desired/{key} in system: what is wanted of it"),
        ),
        (
            "log",
            format!("stream obs.vm-qemu in system: what its driver did, about {key}"),
        ),
    ]
}

fn root(known: &Known) -> Shown {
    let bound = known.bound.map_or(&[][..], |b| &b.names);
    let mut lines = list(bound, "/");
    for (name, what) in TOPS {
        lines.push(match what {
            Some(what) => line(
                &format!("{name}/"),
                what,
                Some(To::Path(format!("/{name}/"))),
            ),
            None => line(
                &format!("{name}/"),
                "kept, nothing has a path here yet",
                None,
            ),
        });
    }
    lines.sort_by(|a, b| a.name.cmp(&b.name));
    Shown {
        path: "/".to_string(),
        lines,
        bound: None,
        note: known
            .bound
            .filter(|b| !b.runs)
            .map(|_| NOT_RUNNING.to_string()),
        fx: Some("fx ls /".to_string()),
    }
}

/// A directory of things felixd's records name.
fn things(whole: &str, all: Option<&[Thing]>, what: &'static str) -> Result<Shown, Nothing> {
    let all = all.ok_or(Nothing::Unread(what))?;
    let lines: Vec<Line> = all
        .iter()
        .filter(|t| segment(&t.id))
        .map(|t| {
            let to = Some(To::Path(format!("{whole}/{}", t.id)));
            line(&format!("{}/", t.id), &t.says, to)
        })
        .collect();
    let left = all.len().saturating_sub(lines.len());
    Ok(Shown {
        path: format!("{whole}/"),
        note: match (lines.is_empty(), left) {
            (true, 0) => Some(format!("There are no {what}.")),
            (_, 0) => None,
            (_, n) => Some(format!("{n} more have a name that cannot be in a path.")),
        },
        lines,
        bound: None,
        fx: Some(format!("fx ls {whole}")),
    })
}

/// All of one thing's directory, or the `file` in it that a path names.
fn part(whole: Shown, file: &[String]) -> Result<Shown, Nothing> {
    let Some(first) = file.first() else {
        return Ok(whole);
    };
    let path = format!("{}{}", whole.path, file.join("/"));
    let found = whole.lines.into_iter().find(|l| l.name == *first);
    match (found, file) {
        (Some(found), [_]) => Ok(Shown {
            lines: vec![Line { to: None, ..found }],
            fx: Some(format!("fx cat {path}")),
            path,
            ..whole
        }),
        _ => Err(Nothing::Absent(format!("Nothing is at {path}."))),
    }
}

/// One of those things.
fn one(
    top: &str,
    id: &str,
    all: Option<&[Thing]>,
    what: &'static str,
    files: &[(&'static str, String)],
) -> Result<Shown, Nothing> {
    let all = all.ok_or(Nothing::Unread(what))?;
    let Some(thing) = all.iter().find(|t| t.id == id) else {
        return Err(Nothing::Absent(format!(
            "None of the {what} is called {id}."
        )));
    };
    let whole = format!("/{top}/{id}");
    let leads = |file: &str| Some(To::Path(format!("{whole}/{file}")));
    Ok(Shown {
        lines: files
            .iter()
            .map(|(name, says)| line(name, says, leads(name)))
            .collect(),
        path: format!("{whole}/"),
        bound: None,
        note: Some(format!("{id}: {}.", thing.says)),
        fx: Some(format!("fx ls {whole}")),
    })
}

/// A path the name service holds, or a directory of them.
fn named(whole: &str, known: &Known) -> Result<Shown, Nothing> {
    let bound = known.bound.ok_or(Nothing::Unread("names"))?;
    let lines = list(&bound.names, &format!("{whole}/"));
    let name = bound.names.iter().find(|n| n.path == whole).cloned();
    if lines.is_empty() && name.is_none() {
        return Err(Nothing::Absent(if bound.runs {
            format!("No name is bound at {whole}, or under it.")
        } else {
            NOT_RUNNING.to_string()
        }));
    }
    let (path, fx) = if lines.is_empty() {
        (whole.to_string(), format!("fx cat {whole}"))
    } else {
        (format!("{whole}/"), format!("fx ls {whole}/"))
    };
    Ok(Shown {
        path,
        lines,
        bound: name,
        note: None,
        fx: Some(fx),
    })
}

/// The names directly in `dir`, `/` or a path that ends in `/`, and the
/// directories under it, a name before a directory it shares its name with.
fn list(names: &[Name], dir: &str) -> Vec<Line> {
    let mut found: BTreeMap<(&str, bool), Line> = BTreeMap::new();
    for n in names {
        let Some(rest) = n.path.strip_prefix(dir) else {
            continue;
        };
        let (child, deeper) = match rest.split_once('/') {
            Some((child, _)) => (child, true),
            None => (rest, false),
        };
        if child.is_empty() || (dir == "/" && TOPS.iter().any(|(top, _)| *top == child)) {
            continue;
        }
        let to = Some(To::Path(format!("{dir}{child}")));
        let mut at = if deeper {
            line(&format!("{child}/"), "directory", to)
        } else {
            line(child, &n.target.to_string(), to)
        };
        at.bound = (!deeper).then(|| n.clone());
        found.entry((child, deeper)).or_insert(at);
    }
    found.into_values().collect()
}

/// A row of the tree beside the pages.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Row {
    /// 0 is a directory at `/`.
    pub(crate) depth: usize,
    /// The path its page is at.
    pub(crate) path: String,
    pub(crate) name: String,
    pub(crate) word: String,
    pub(crate) dot: &'static str,
    /// Whether a directory's rows are shown. `None` is not a directory.
    pub(crate) open: Option<bool>,
}

/// The most rows of one directory or heading the tree shows. The page has them
/// all.
pub(crate) const MOST: usize = 50;
/// A directory at `/` with no more than this is open to begin with.
const FEW: usize = 12;

/// The tree's rows. `turned` is each directory a person opened or closed.
/// What has no path yet, or no list, is on the page of `/` only.
pub(crate) fn rows(known: &Known, turned: &BTreeMap<String, bool>) -> Vec<Row> {
    let mut out = Vec::new();
    for at in root(known).lines {
        let name = at.name.trim_end_matches('/');
        let things = match name {
            "node" => known.machines,
            "proc" => known.workloads,
            "vm" => known.vms,
            _ if TOPS.iter().any(|(top, _)| *top == name) => continue,
            _ => {
                branch(&mut out, &at, 0, known, turned);
                continue;
            }
        };
        let Some(things) = things else { continue };
        let path = format!("/{name}");
        let some: Vec<&Thing> = things.iter().filter(|t| segment(&t.id)).collect();
        let open = turned.get(&path).copied().unwrap_or(some.len() <= FEW);
        let lost = if name == "node" { known.lost.len() } else { 0 };
        out.push(Row {
            depth: 0,
            name: at.name.clone(),
            word: match lost {
                0 => some.len().to_string(),
                n => format!("{}, {n} lost", some.len()),
            },
            dot: if lost > 0 { "bad" } else { "" },
            open: Some(open),
            path: path.clone(),
        });
        if !open {
            continue;
        }
        for t in some.iter().take(MOST) {
            out.push(Row {
                depth: 1,
                path: format!("{path}/{}", t.id),
                name: t.id.clone(),
                word: t.says.clone(),
                dot: t.dot,
                open: None,
            });
        }
        more(&mut out, 1, &path, some.len());
    }
    out
}

/// Adds a name, or a directory of names and what is in it.
fn branch(
    out: &mut Vec<Row>,
    at: &Line,
    depth: usize,
    known: &Known,
    turned: &BTreeMap<String, bool>,
) {
    let Some(To::Path(path)) = &at.to else { return };
    let mut row = Row {
        depth,
        path: path.clone(),
        name: at.name.clone(),
        word: String::new(),
        dot: "",
        open: None,
    };
    if let Some(name) = &at.bound {
        row.word = match name.target {
            Target::Stream(_) => "stream",
            Target::Workload(_) => "program",
            Target::Entry { .. } => "cache entry",
        }
        .to_string();
        out.push(row);
        return;
    }
    let inside = known
        .bound
        .map_or_else(Vec::new, |b| list(&b.names, &format!("{path}/")));
    let open = turned
        .get(path)
        .copied()
        .unwrap_or(depth == 0 && inside.len() <= FEW);
    row.word = inside.len().to_string();
    row.open = Some(open);
    out.push(row);
    if open {
        let below = depth.saturating_add(1);
        for child in inside.iter().take(MOST) {
            branch(out, child, below, known, turned);
        }
        more(out, below, path, inside.len());
    }
}

/// Says how many of a directory's rows were left out.
fn more(out: &mut Vec<Row>, depth: usize, path: &str, all: usize) {
    if let Some(name) = left_out(all.saturating_sub(MOST)) {
        out.push(Row {
            depth,
            path: path.to_string(),
            name,
            word: String::new(),
            dot: "",
            open: None,
        });
    }
}

/// The line for `left` rows that the tree does not show.
pub(crate) fn left_out(left: usize) -> Option<String> {
    (left > 0).then(|| format!("{left} more"))
}

/// The sample's names: a plant's lines, its services, and one name a person
/// bound over the plant's own to try something.
pub(crate) fn sample() -> Bound {
    let name = |path: &str, target, by: &str, request| Name {
        path: path.to_string(),
        target,
        own: false,
        hides_root: false,
        by: by.to_string(),
        request,
    };
    let stream = |s: &str| Target::Stream(s.to_string());
    let workload = |id: &str| Target::Workload(id.to_string());
    let mut names = vec![
        name(
            "/plant/line-4/frames",
            stream("line-4.frames"),
            "lee@getfelix.dev",
            18,
        ),
        name(
            "/plant/line-4/vision",
            workload("line-4-vision"),
            "lee@getfelix.dev",
            19,
        ),
        name(
            "/plant/temperature/alerts",
            stream("alerts.trial"),
            "gabriel@getfelix.dev",
            23,
        ),
        name(
            "/plant/temperature/latest",
            Target::Entry {
                cache: "latest".to_string(),
                key: "boiler-2".to_string(),
            },
            "priya@getfelix.dev",
            14,
        ),
        name(
            "/plant/temperature/readings",
            stream("sensors.temp"),
            "priya@getfelix.dev",
            12,
        ),
        name(
            "/svc/billing",
            workload("billing-fold"),
            "sam@getfelix.dev",
            7,
        ),
        name(
            "/svc/orders",
            workload("orders-fold"),
            "sam@getfelix.dev",
            6,
        ),
    ];
    if let Some(trial) = names.iter_mut().find(|n| n.path.ends_with("/alerts")) {
        trial.own = true;
        trial.hides_root = true;
    }
    Bound { runs: true, names }
}

// What a cluster's name service holds, from the reader.
#[cfg(all(feature = "desktop", unix))]
pub(crate) mod read;

#[cfg(test)]
mod tests;
