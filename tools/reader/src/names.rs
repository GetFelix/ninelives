//! The name service's tree as a client reads it (names.md, "Resolution"), and
//! what a path names in it for one principal. fx and mission control both read
//! names here, so a page and `fx ls` show the same tree.
//!
//! Until NineLives ships a felixd with views, a client reads the tree from
//! the `names` workload's latest snapshot rendering and folds the `entry`
//! outputs written after it, from `wl.names.out`. A snapshot with no
//! rendering, or no snapshot at all, means folding every `entry` output from
//! the start of the stream, which the program keeps untrimmed for that.
//!
//! The paths, keys and fold are the program's own (`nl-names`), so a client
//! reads the tree by the rules the program writes it by. Reading needs only what
//! `fx at` reads: `cache_get` on `workloads` and reads of the workload's
//! snapshot and output streams (I1).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use felixd_core::names;
use felixd_core::output::{self, Record as OutRecord};
use felixd_core::snapshot::{self, Record as SnapRecord};
use nl_names::{ENTRY, ROOT_VIEW, entry_key, split_key};

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError};

pub use nl_names::{BUILT_IN, Entry, Target, Tree, own_view};

/// The workload that keeps the tree, in every namespace (names.md).
pub const WORKLOAD: &str = "names";

/// The paths that map to a stream with no read (docs/components/fx.md,
/// "Paths").
pub const STREAMS: [&str; 3] = ["proc", "stream", "sys"];

/// The computed directory of machines, felixd's own and no plugin's.
pub const NODE: &str = "node";

/// Snapshot stream records read at a time, newest first, looking for the
/// latest snapshot. As `fx at` looks for one record.
const LOOK_BACK: u64 = 16;

/// Output stream offsets read at a time while folding.
const FOLD_PAGE: u64 = 4_096;

/// Whether `top`, a path's first segment, is one of #505's computed paths,
/// which no name shadows. Those built are [`NODE`], the directories of
/// [`crate::resources::KINDS`], `vol` ([`crate::volumes`]), `lib` and `app`.
pub fn computed(top: &str) -> bool {
    BUILT_IN.contains(&top) && !STREAMS.contains(&top)
}

/// The tree, and where it was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    pub tree: Tree,
    /// The snapshot whose rendering the tree started from: its offset on
    /// `wl.names.snap` and the last request it holds. `None` when every
    /// `entry` output was folded from the start of `wl.names.out`.
    pub snapshot: Option<(u64, u64)>,
    /// Why no snapshot's rendering was used, when one was not.
    pub unrendered: Option<Unrendered>,
    /// The `entry` outputs folded after the start.
    pub folded: u64,
    /// `wl.names.out`'s next offset when it was read: the tree holds every
    /// change written below it.
    pub through: u64,
}

/// Why the tree was folded from the start of `wl.names.out`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unrendered {
    /// `names` has written no snapshot yet.
    NoSnapshot,
    /// Its latest snapshot, at this offset, has no rendering beside it.
    NoRendering(u64),
}

/// Why the tree could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unread {
    /// Felix would not give a record: which stream or entry, and why.
    Read { what: String, error: ReadError },
    /// Outputs the tree needs, from `from` on, are trimmed up to `oldest`.
    Trimmed { oldest: u64, from: u64 },
    /// What Felix gave is not what the program writes.
    Records(String),
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, error) = match self {
            Unread::Records(why) => return f.write_str(why),
            Unread::Trimmed { oldest, from } => {
                return write!(
                    f,
                    "{} no longer holds records below offset {oldest}, and the tree needs them \
                     from {from}: no snapshot of {WORKLOAD} has a rendering after them",
                    names::output_stream(WORKLOAD)
                );
            }
            Unread::Read { what, error } => (what, error),
        };
        match error {
            ReadError::Trimmed { oldest } => {
                write!(f, "{what} no longer holds records below offset {oldest}")
            }
            ReadError::NotWritten => write!(f, "{what} has no record there yet"),
            ReadError::NoStream => write!(f, "Felix knows no stream {what}"),
            ReadError::Unassigned => {
                write!(
                    f,
                    "Felix knows no stream {what}, or it was made a moment ago"
                )
            }
            ReadError::NotReady(why) | ReadError::Refused(why) | ReadError::Failed(why) => {
                write!(f, "reading {what}: {why}")
            }
        }
    }
}

impl std::error::Error for Unread {}

fn unread(stream: &StreamRef, error: ReadError) -> Unread {
    Unread::Read {
        what: stream.name.clone(),
        error,
    }
}

/// What reading the tree found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Names {
    /// No workload `names` in the `workloads` cache: the name service does
    /// not run in this namespace.
    NotRunning,
    Read(Read),
}

/// Reads the tree, as names.md's "The tree, as outputs and a cache" says a
/// client resolves until the `views` cache is used.
pub async fn read<L: Log>(log: &L) -> Result<Names, Unread> {
    if !runs(log).await? {
        return Ok(Names::NotRunning);
    }
    first(log).await.map(Names::Read)
}

/// Reads the tree again. What `before` read is kept, and only the outputs
/// written since are folded, so a page that follows the tree does not read a
/// snapshot of megabytes each time. It reads anew when it has to: the outputs
/// it is missing are trimmed, or the stream ends before where it had read.
pub async fn again<L: Log>(log: &L, before: Read) -> Result<Names, Unread> {
    if !runs(log).await? {
        return Ok(Names::NotRunning);
    }
    let mut read = before;
    let after = read.snapshot.map(|(_, input)| input);
    match fold(log, &mut read.tree, read.through, after).await {
        Ok((_, through)) if through < read.through => {}
        Ok((folded, through)) => {
            read.folded = read.folded.saturating_add(folded);
            read.through = through;
            return Ok(Names::Read(read));
        }
        Err(Unread::Trimmed { .. }) => {}
        Err(error) => return Err(error),
    }
    first(log).await.map(Names::Read)
}

/// Whether this namespace has a workload `names`.
async fn runs<L: Log>(log: &L) -> Result<bool, Unread> {
    let spec = log.cache_get(names::WORKLOADS, WORKLOAD).await;
    let what = format!("{}/{WORKLOAD}", names::WORKLOADS);
    Ok(spec
        .map_err(|error| Unread::Read { what, error })?
        .is_some())
}

/// Reads the tree with nothing read before.
async fn first<L: Log>(log: &L) -> Result<Read, Unread> {
    let latest = latest_snapshot(log).await?;
    let (mut tree, start, snapshot, unrendered) = match latest {
        Some(Latest {
            offset,
            input,
            output_tail,
            rendering: Some(text),
        }) => {
            let tree = Tree::decode(text.as_bytes()).map_err(|e| {
                Unread::Records(format!(
                    "the rendering of the snapshot at {}:{offset} is no tree: {e}",
                    names::snapshot_stream(WORKLOAD)
                ))
            })?;
            (tree, output_tail, Some((offset, input)), None)
        }
        Some(Latest { offset, .. }) => (
            Tree::default(),
            0,
            None,
            Some(Unrendered::NoRendering(offset)),
        ),
        None => (Tree::default(), 0, None, Some(Unrendered::NoSnapshot)),
    };
    let after = snapshot.map(|(_, input)| input);
    let (folded, through) = fold(log, &mut tree, start, after).await?;
    Ok(Read {
        tree,
        snapshot,
        unrendered,
        folded,
        through,
    })
}

/// The latest snapshot on `wl.names.snap`, and the rendering written right
/// after it, by the owner that wrote it, of the same input. As felixd's own
/// `felixd at` finds one.
#[derive(Debug)]
struct Latest {
    offset: u64,
    input: u64,
    output_tail: u64,
    rendering: Option<String>,
}

/// Reads the snapshot stream back from its tail for the latest snapshot.
async fn latest_snapshot<L: Log>(log: &L) -> Result<Option<Latest>, Unread> {
    let stream = StreamRef::named(&names::snapshot_stream(WORKLOAD));
    let mut end = tail(log, &stream).await?;
    let mut floor = 0;
    // The rendering read just before (after, on the stream): its offset,
    // input, writer and text.
    let mut after: Option<(u64, u64, u64, String)> = None;
    while end > floor {
        let from = end.saturating_sub(LOOK_BACK).max(floor);
        let page = match walk::read(log, &stream, from, end).await {
            Ok(page) => page,
            Err(ReadError::Trimmed { oldest }) if oldest > from => {
                floor = oldest;
                continue;
            }
            Err(error) => return Err(unread(&stream, error)),
        };
        for record in page.iter().rev() {
            let decoded = snapshot::decode(&record.payload).map_err(|e| {
                Unread::Records(format!(
                    "the record at {}:{} does not decode: {e}",
                    stream.name, record.offset
                ))
            })?;
            let next = after.take();
            if let SnapRecord::Rendering {
                epoch,
                input_offset,
                text,
            } = decoded
            {
                after = Some((record.offset, input_offset, epoch, text.to_owned()));
                continue;
            }
            let Some(taken) = decoded.taken() else {
                continue;
            };
            let input = taken.header.input_offset;
            let rendering = next.and_then(|(at, rendered, epoch, text)| {
                (Some(at) == record.offset.checked_add(1)
                    && rendered == input
                    && epoch == taken.epoch)
                    .then_some(text)
            });
            return Ok(Some(Latest {
                offset: record.offset,
                input,
                output_tail: taken.header.output_tail,
                rendering,
            }));
        }
        end = from;
    }
    Ok(None)
}

/// Folds the `entry` outputs on `wl.names.out` from offset `start` to its
/// tail into `tree`, passing over those of requests at or below `after`,
/// which the rendering already holds. Returns how many it folded and the
/// tail it read to.
async fn fold<L: Log>(
    log: &L,
    tree: &mut Tree,
    start: u64,
    after: Option<u64>,
) -> Result<(u64, u64), Unread> {
    let stream = StreamRef::named(&names::output_stream(WORKLOAD));
    let end = tail(log, &stream).await?;
    let mut folded: u64 = 0;
    let mut from = start;
    while from < end {
        let to = end.min(from.saturating_add(FOLD_PAGE));
        let page = walk::read(log, &stream, from, to)
            .await
            .map_err(|error| match error {
                ReadError::Trimmed { oldest } => Unread::Trimmed { oldest, from },
                error => unread(&stream, error),
            })?;
        for record in page {
            let at = || format!("{}:{}", stream.name, record.offset);
            let decoded = output::decode(&record.payload).map_err(|e| {
                Unread::Records(format!("the record at {} does not decode: {e}", at()))
            })?;
            let OutRecord::Output(written, addressed) = decoded else {
                continue;
            };
            if addressed.name != ENTRY
                || after.is_some_and(|input| written.header.input_offset <= input)
            {
                continue;
            }
            let key = addressed
                .key
                .and_then(|key| std::str::from_utf8(key).ok())
                .ok_or_else(|| {
                    Unread::Records(format!("the entry at {} has no key of the tree", at()))
                })?;
            tree.apply(key, addressed.payload)
                .map_err(|e| Unread::Records(format!("the entry at {}: {e}", at())))?;
            folded = folded.saturating_add(1);
        }
        from = to;
    }
    Ok((folded, end))
}

/// The offset the next record of `stream` will have. A stream just created, or
/// whose leader is moving, is refused for a moment. One still refused after
/// that is an error and never taken to be empty, since the tree would lack its
/// records.
async fn tail<L: Log>(log: &L, stream: &StreamRef) -> Result<u64, Unread> {
    walk::served(|| log.tail(stream))
        .await
        .map_err(|error| unread(stream, error))
}

/// Which view a name was found in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The principal's own view.
    Own,
    Root,
}

impl Seen {
    pub fn word(self) -> &'static str {
        match self {
            Seen::Own => "own",
            Seen::Root => "root",
        }
    }
}

/// A name, resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    pub seen: Seen,
    pub entry: Entry,
    /// The root view binds the same path, which the own view shadows.
    pub shadows_root: bool,
}

/// Resolves name `path` in view `own` (`u:<segment>`, the principal's) and
/// then the root view (names.md, "Resolution", step 2). `None` when neither
/// binds it. The built-ins are the caller's, before any read (step 1).
pub fn resolve(tree: &Tree, own: Option<&str>, path: &str) -> Option<Bound> {
    let root = tree.get(&entry_key(ROOT_VIEW, path));
    if let Some(entry) = own.and_then(|view| tree.get(&entry_key(view, path))) {
        return Some(Bound {
            seen: Seen::Own,
            entry: entry.clone(),
            shadows_root: root.is_some(),
        });
    }
    root.map(|entry| Bound {
        seen: Seen::Root,
        entry: entry.clone(),
        shadows_root: false,
    })
}

/// Every name `own`'s principal sees, by path: each one bound in its view or
/// the root view, as [`resolve`] finds it.
pub fn seen(tree: &Tree, own: Option<&str>) -> BTreeMap<String, Bound> {
    let paths: BTreeSet<&str> = tree
        .entries()
        .filter_map(|(key, _)| split_key(key))
        .filter(|(view, path)| {
            let top = path.trim_start_matches('/').split('/').next();
            (*view == ROOT_VIEW || Some(*view) == own)
                && !top.is_some_and(|t| BUILT_IN.contains(&t))
        })
        .map(|(_, path)| path)
        .collect();
    paths
        .into_iter()
        .filter_map(|path| Some((path.to_owned(), resolve(tree, own, path)?)))
        .collect()
}

/// One line of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// A name bound directly in the directory.
    Name { name: String, bound: Bound },
    /// A directory: names are bound under it.
    Dir { name: String },
    /// One of the paths of [`STREAMS`], at `/`.
    BuiltIn { name: String },
    /// One of #505's computed paths, at `/`.
    Computed { name: String },
}

impl Item {
    pub fn name(&self) -> &str {
        match self {
            Item::Name { name, .. }
            | Item::Dir { name }
            | Item::BuiltIn { name }
            | Item::Computed { name } => name,
        }
    }
}

/// The names directly in directory `dir` (`/` or a path ending in `/`), in
/// view `own` and the root view, the own view's shadowing the root's, and
/// the directories under it; at `/`, the built-ins too. Sorted by name, a
/// name before a directory of the same name. A path under a built-in is
/// never listed from the tree (N1).
pub fn list(tree: &Tree, own: Option<&str>, dir: &str) -> Vec<Item> {
    #[derive(Default)]
    struct Found {
        own: Option<Entry>,
        root: Option<Entry>,
        dir: bool,
    }
    let mut found: BTreeMap<&str, Found> = BTreeMap::new();
    for (key, entry) in tree.entries() {
        let Some((view, path)) = split_key(key) else {
            continue;
        };
        let mine = Some(view) == own;
        if view != ROOT_VIEW && !mine {
            continue;
        }
        let Some(rest) = path.strip_prefix(dir) else {
            continue;
        };
        let (child, deeper) = match rest.split_once('/') {
            Some((child, _)) => (child, true),
            None => (rest, false),
        };
        if child.is_empty() || (dir == "/" && BUILT_IN.contains(&child)) {
            continue;
        }
        let slot = found.entry(child).or_default();
        if deeper {
            slot.dir = true;
        } else if mine {
            slot.own = Some(entry.clone());
        } else {
            slot.root = Some(entry.clone());
        }
    }
    let mut items = Vec::new();
    for (name, f) in found {
        let shadows_root = f.own.is_some() && f.root.is_some();
        let bound = match (f.own, f.root) {
            (Some(entry), _) => Some((Seen::Own, entry)),
            (None, Some(entry)) => Some((Seen::Root, entry)),
            (None, None) => None,
        };
        if let Some((seen, entry)) = bound {
            items.push(Item::Name {
                name: name.to_owned(),
                bound: Bound {
                    seen,
                    entry,
                    shadows_root,
                },
            });
        }
        if f.dir {
            items.push(Item::Dir {
                name: name.to_owned(),
            });
        }
    }
    if dir == "/" {
        for top in BUILT_IN {
            let name = top.to_owned();
            items.push(if computed(top) {
                Item::Computed { name }
            } else {
                Item::BuiltIn { name }
            });
        }
        items.sort_by(|a, b| a.name().cmp(b.name()));
    }
    items
}

/// The principal a Felix token names: its `sub` claim, which is the
/// principal the broker records for what the token's holder publishes.
/// Unverified: it only picks which view to read, and every view is readable
/// by the tenant (names.md, "Open questions"). `None` for a token that is
/// not a JWT with a string `sub`.
pub fn principal(token: &str) -> Option<String> {
    use base64::Engine;
    let mut parts = token.trim().split('.');
    let (_header, payload, _signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&claims).ok()?;
    match claims.get("sub") {
        Some(serde_json::Value::String(sub)) if !sub.is_empty() => Some(sub.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
