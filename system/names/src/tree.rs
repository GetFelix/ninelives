//! The tree: every view's names, keyed as the `entry` outputs are,
//! `<view>:<path>` (names.md, "The tree, as outputs and a cache").

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::target::Target;

/// The most names in all views together (N8), so a full tree's rendering
/// stays under felixd's 4 MiB limit for one.
pub const MAX_NAMES: usize = 3_072;
/// The most names in one view (N8): a third of the tree.
pub const MAX_VIEW: usize = 1_024;
/// The most bytes of one entry, its key and its payload together (N8).
pub const MAX_ENTRY: usize = 1_024;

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
