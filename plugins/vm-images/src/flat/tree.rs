//! The image's file tree, built by applying its layers in order with their
//! whiteouts (the OCI image spec's "Applying Changesets"). Files' bytes go
//! to a spill file the caller gives; the tree keeps where each one is.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom, Write};

use super::FlatError;
use super::tar::{Entry, Kind, Reader, TarError};

/// Most names an image may hold, files and directories together.
pub(crate) const MAX_NODES: usize = 4 << 20;
/// The longest name EROFS takes.
pub(crate) const MAX_NAME: usize = 255;

pub(crate) type Index = usize;

#[derive(Debug, Clone)]
pub(crate) enum Body {
    Dir(BTreeMap<Vec<u8>, Index>),
    /// Where its bytes are in the spill file.
    File {
        at: u64,
        len: u64,
    },
    Symlink(Vec<u8>),
    Fifo,
}

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) body: Body,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: u64,
}

pub(crate) struct Tree<S> {
    /// Every node made; those no name reaches any more stay, unwritten.
    pub(crate) nodes: Vec<Node>,
    pub(crate) spill: S,
    spill_len: u64,
    /// Files that had capabilities, which are not carried over: each path,
    /// and the node a layer put there.
    capabilities: BTreeMap<Vec<Vec<u8>>, Index>,
}

pub(crate) const ROOT: Index = 0;

impl<S> Tree<S> {
    pub(crate) fn node(&self, i: Index) -> Option<&Node> {
        self.nodes.get(i)
    }
}

impl<S: Read + Write + Seek> Tree<S> {
    pub(crate) fn new(mut spill: S) -> io::Result<Self> {
        spill.seek(SeekFrom::Start(0))?;
        Ok(Self {
            nodes: vec![dir(0o755, 0, 0, 0)],
            spill,
            spill_len: 0,
            capabilities: BTreeMap::new(),
        })
    }

    /// Applies one layer, its uncompressed tar stream read to the end.
    pub(crate) fn apply<R: Read>(&mut self, layer: R) -> Result<R, FlatError> {
        let mut reader = Reader::new(layer);
        // Paths this layer made: a whiteout or an opaque directory takes
        // away only what the layers below it made.
        let mut made: BTreeSet<Vec<Vec<u8>>> = BTreeSet::new();
        while let Some(entry) = reader.next()? {
            let parts = components(&entry.path)?;
            let Some((last, parent)) = parts.split_last() else {
                // The root itself: its own metadata, if it is a directory.
                if entry.kind != Kind::Dir {
                    return Err(FlatError::Path(entry.path));
                }
                self.set_meta(ROOT, &entry);
                continue;
            };
            let dir = self.parent(parent, &mut made, &entry.path)?;
            if last.as_slice() == b".wh..wh..opq" {
                self.hide(dir, &mut parent.to_vec(), None, &made)?;
                continue;
            }
            if let Some(hidden) = last.strip_prefix(b".wh.") {
                self.hide(dir, &mut parent.to_vec(), Some(hidden), &made)?;
                continue;
            }
            let mut path = parent.to_vec();
            path.push(last.clone());
            match entry.kind {
                Kind::Dir => {
                    let existing = self.children(dir)?.get(last.as_slice()).copied();
                    match existing.and_then(|i| self.nodes.get(i).map(|n| (i, n))) {
                        Some((i, n)) if matches!(n.body, Body::Dir(_)) => self.set_meta(i, &entry),
                        _ => {
                            let i = self.push(dir_from(&entry))?;
                            self.children_mut(dir)?.insert(last.clone(), i);
                        }
                    }
                }
                Kind::File => {
                    let at = self.spill_len;
                    let spill = &mut self.spill;
                    let mut len = 0u64;
                    reader.data(&mut |piece| {
                        spill.write_all(piece)?;
                        len = len.saturating_add(piece.len() as u64);
                        Ok(())
                    })?;
                    self.spill_len = self.spill_len.saturating_add(len);
                    let i = self.push(Node {
                        body: Body::File { at, len },
                        ..meta(&entry)
                    })?;
                    if entry.capabilities {
                        self.capabilities.insert(path.clone(), i);
                    }
                    self.children_mut(dir)?.insert(last.clone(), i);
                }
                Kind::Symlink => {
                    let i = self.push(Node {
                        body: Body::Symlink(entry.link.clone()),
                        ..meta(&entry)
                    })?;
                    self.children_mut(dir)?.insert(last.clone(), i);
                }
                Kind::Fifo => {
                    let i = self.push(Node {
                        body: Body::Fifo,
                        ..meta(&entry)
                    })?;
                    self.children_mut(dir)?.insert(last.clone(), i);
                }
                Kind::HardLink => {
                    let target = components(&entry.link)?;
                    let i = self
                        .lookup(&target)
                        .ok_or_else(|| FlatError::Link(entry.path.clone()))?;
                    if matches!(
                        self.nodes.get(i).map(|n| &n.body),
                        Some(Body::Dir(_)) | None
                    ) {
                        return Err(FlatError::Link(entry.path));
                    }
                    self.children_mut(dir)?.insert(last.clone(), i);
                }
                Kind::Char | Kind::Block => return Err(FlatError::Device(entry.path)),
            }
            made.insert(path);
        }
        Ok(reader.drain()?)
    }

    /// The directory a path's parent names, made where missing. A name on
    /// the way that is not a directory (a symlink above all) is refused,
    /// since following it could leave the root.
    fn parent(
        &mut self,
        parent: &[Vec<u8>],
        made: &mut BTreeSet<Vec<Vec<u8>>>,
        whole: &[u8],
    ) -> Result<Index, FlatError> {
        let mut at = ROOT;
        for (depth, part) in parent.iter().enumerate() {
            let next = self.children(at)?.get(part.as_slice()).copied();
            at = match next {
                Some(i) if matches!(self.nodes.get(i).map(|n| &n.body), Some(Body::Dir(_))) => i,
                Some(_) => return Err(FlatError::Path(whole.to_vec())),
                None => {
                    let i = self.push(dir(0o755, 0, 0, 0))?;
                    self.children_mut(at)?.insert(part.clone(), i);
                    made.insert(parent.get(..=depth).unwrap_or(&[]).to_vec());
                    i
                }
            };
        }
        Ok(at)
    }

    /// Takes away what lower layers made in the directory `dir` at `path`,
    /// or of its entry `only`. What this layer made stays wherever it is
    /// below, whichever came first in the archive, with the directories that
    /// lead to it.
    fn hide(
        &mut self,
        dir: Index,
        path: &mut Vec<Vec<u8>>,
        only: Option<&[u8]>,
        made: &BTreeSet<Vec<Vec<u8>>>,
    ) -> Result<(), FlatError> {
        let children: Vec<(Vec<u8>, Index)> = self
            .children(dir)?
            .iter()
            .filter(|(name, _)| only.is_none_or(|only| only == name.as_slice()))
            .map(|(name, i)| (name.clone(), *i))
            .collect();
        for (name, i) in children {
            path.push(name.clone());
            let holds = match self.node(i).map(|n| &n.body) {
                Some(Body::Dir(_)) => {
                    self.hide(i, path, None, made)?;
                    !self.children(i)?.is_empty()
                }
                _ => false,
            };
            if !holds && !made.contains(path) {
                self.children_mut(dir)?.remove(&name);
            }
            path.pop();
        }
        Ok(())
    }

    /// The files of the finished tree that had capabilities.
    pub(crate) fn capable(&self) -> Vec<Vec<u8>> {
        self.capabilities
            .iter()
            .filter(|(path, i)| self.lookup(path) == Some(**i))
            .map(|(path, _)| join(path))
            .collect()
    }

    fn lookup(&self, parts: &[Vec<u8>]) -> Option<Index> {
        let mut at = ROOT;
        for part in parts {
            match &self.nodes.get(at)?.body {
                Body::Dir(c) => at = *c.get(part.as_slice())?,
                _ => return None,
            }
        }
        Some(at)
    }

    fn children(&self, i: Index) -> Result<&BTreeMap<Vec<u8>, Index>, FlatError> {
        match self.nodes.get(i).map(|n| &n.body) {
            Some(Body::Dir(c)) => Ok(c),
            _ => Err(FlatError::Internal),
        }
    }

    fn children_mut(&mut self, i: Index) -> Result<&mut BTreeMap<Vec<u8>, Index>, FlatError> {
        match self.nodes.get_mut(i).map(|n| &mut n.body) {
            Some(Body::Dir(c)) => Ok(c),
            _ => Err(FlatError::Internal),
        }
    }

    fn push(&mut self, node: Node) -> Result<Index, FlatError> {
        if self.nodes.len() >= MAX_NODES {
            return Err(FlatError::TooMany);
        }
        self.nodes.push(node);
        Ok(self.nodes.len().saturating_sub(1))
    }

    fn set_meta(&mut self, i: Index, e: &Entry) {
        if let Some(n) = self.nodes.get_mut(i) {
            n.mode = e.mode;
            n.uid = e.uid;
            n.gid = e.gid;
            n.mtime = e.mtime;
        }
    }

    /// A file's bytes, from the spill file, in pieces.
    pub(crate) fn read_file(
        &mut self,
        at: u64,
        len: u64,
        out: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.spill.seek(SeekFrom::Start(at))?;
        let mut left = len;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
            let piece = buf
                .get_mut(..want)
                .ok_or_else(|| io::Error::other("buffer"))?;
            self.spill.read_exact(piece)?;
            out(piece)?;
            left = left.saturating_sub(want as u64);
        }
        // Back to the end, for the next layer's files.
        self.spill.seek(SeekFrom::Start(self.spill_len))?;
        Ok(())
    }
}

fn dir(mode: u32, uid: u32, gid: u32, mtime: u64) -> Node {
    Node {
        body: Body::Dir(BTreeMap::new()),
        mode,
        uid,
        gid,
        mtime,
    }
}

fn dir_from(e: &Entry) -> Node {
    dir(e.mode, e.uid, e.gid, e.mtime)
}

fn meta(e: &Entry) -> Node {
    Node {
        body: Body::Fifo,
        mode: e.mode,
        uid: e.uid,
        gid: e.gid,
        mtime: e.mtime,
    }
}

fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Vec::new();
    for part in parts {
        p.push(b'/');
        p.extend_from_slice(part);
    }
    p
}

/// A tar path as names under the root: leading `/` and `./` and empty or
/// `.` names dropped. A `..` anywhere is refused, as is a name EROFS can't
/// hold.
pub(crate) fn components(path: &[u8]) -> Result<Vec<Vec<u8>>, FlatError> {
    let mut out = Vec::new();
    for part in path.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return Err(FlatError::Path(path.to_vec())),
            p if p.len() > MAX_NAME || p.contains(&0) => {
                return Err(FlatError::Path(path.to_vec()));
            }
            p => out.push(p.to_vec()),
        }
    }
    Ok(out)
}

impl From<TarError> for FlatError {
    fn from(e: TarError) -> Self {
        Self::Tar(e)
    }
}
