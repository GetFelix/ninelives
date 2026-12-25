//! The tree: every view's names, keyed as the `entry` outputs are,
//! `<view>:<path>` (names.md, "The tree, as outputs and a cache").

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::path::{check_name, principal_of, segment_of};
use crate::target::Target;

/// The most names in all views together (N8), so a full tree's rendering
/// stays under felixd's 4 MiB limit for one.
pub const MAX_NAMES: usize = 3_072;
/// The most names in one view (N8): a third of the tree.
pub const MAX_VIEW: usize = 1_024;
/// The most bytes of one entry, its key and its payload together (N8).
pub const MAX_ENTRY: usize = 1_024;

/// The root view, as keys name it.
pub const ROOT_VIEW: &str = "root";

/// The view of `principal`'s own names, as keys name it: `u:` and the
/// principal written as a segment. `None` for a principal whose segment is
/// no segment, which has no view of its own.
pub fn own_view(principal: &str) -> Option<String> {
    segment_of(principal).map(|segment| format!("u:{segment}"))
}

/// The key of path `path` in view `view`: `<view>:<path>`.
pub fn entry_key(view: &str, path: &str) -> String {
    format!("{view}:{path}")
}

/// A key split back into its view and its path. Neither a segment nor a path
/// holds `:`, so a key splits one way only. `None` for a key that is
/// neither `root:<path>` nor `u:<segment>:<path>`, with a segment that
/// decodes as a principal and a path that is a name's. So a client that
/// shows the names of a tree shows only bytes a path may hold, whoever wrote
/// the outputs it folded.
pub fn split_key(key: &str) -> Option<(&str, &str)> {
    let (view, path) = if let Some(path) = key.strip_prefix("root:") {
        (ROOT_VIEW, path)
    } else {
        let (segment, path) = key.strip_prefix("u:")?.split_once(':')?;
        principal_of(segment)?;
        let view = key.get(..key.len().checked_sub(path.len())?.checked_sub(1)?)?;
        (view, path)
    };
    check_name(path).ok()?;
    Some((view, path))
}

/// The format of the rendering and of the snapshot, which are the same JSON.
const FORMAT: u32 = 1;

/// One name's binding: the payload of its `entry` output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub target: Target,
    /// Who bound it, as the broker recorded the request's publisher.
    pub bound_by: String,
    /// The `sys.names.in` offset of the request that bound it.
    pub request: u64,
}

impl Entry {
    /// The `entry` output's payload.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

/// The names of every view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    entries: BTreeMap<String, Entry>,
}

/// The tree as JSON: what `inspect` returns, which felixd writes beside each
/// snapshot of a spec with `render`, and the snapshot's own bytes. Each value
/// in `entries` is the payload of the latest `entry` output under its key, so
/// folding the outputs gives it back (N6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rendering {
    pub format: u32,
    pub entries: BTreeMap<String, Entry>,
}

impl Tree {
    /// The entry under `key`.
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.get(key)
    }

    /// How many names all views hold.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many names view `view` (`root` or `u:<segment>`) holds. No
    /// segment holds `:`, so `<view>:` is a prefix of its keys and no other's.
    pub fn view_len(&self, view: &str) -> usize {
        let prefix = format!("{view}:");
        self.entries
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .count()
    }

    /// The names of every view, by key, in key order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.entries
            .iter()
            .map(|(key, entry)| (key.as_str(), entry))
    }

    /// Folds one `entry` output into the tree, as felixd's views fold them:
    /// an empty payload deletes the key, any other is the name's entry
    /// (N6). A key that does not split into a view and a path, or a payload
    /// that is no entry, is refused and changes nothing.
    pub fn apply(&mut self, key: &str, payload: &[u8]) -> Result<(), String> {
        if split_key(key).is_none() {
            return Err(format!(
                "{key:?} is not a key of the tree: root:<path> or u:<segment>:<path>"
            ));
        }
        if payload.is_empty() {
            self.unbind(key);
            return Ok(());
        }
        let entry: Entry = serde_json::from_slice(payload)
            .map_err(|e| format!("the entry of {key:?} does not decode: {e}"))?;
        self.bind(key.to_owned(), entry);
        Ok(())
    }

    pub(crate) fn bind(&mut self, key: String, entry: Entry) {
        self.entries.insert(key, entry);
    }

    pub(crate) fn unbind(&mut self, key: &str) {
        self.entries.remove(key);
    }

    /// The rendering, which is also the snapshot.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&RenderingRef {
            format: FORMAT,
            entries: &self.entries,
        })
    }

    /// The tree a snapshot or rendering holds.
    pub fn decode(bytes: &[u8]) -> Result<Tree, String> {
        let rendering: Rendering = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if rendering.format != FORMAT {
            return Err(format!(
                "the tree is of format {}, not {FORMAT}",
                rendering.format
            ));
        }
        Ok(Tree {
            entries: rendering.entries,
        })
    }
}

#[derive(Serialize)]
struct RenderingRef<'a> {
    format: u32,
    entries: &'a BTreeMap<String, Entry>,
}

#[cfg(test)]
mod tests;
