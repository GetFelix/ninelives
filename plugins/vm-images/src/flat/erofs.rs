//! Writes the tree as an uncompressed EROFS file system (the kernel's
//! `Documentation/filesystems/erofs.rst`, on-disk format of
//! `fs/erofs/erofs_fs.h`), the same bytes from the same tree on any
//! computer: 4 KiB blocks, one extended inode per file, every file's data
//! in whole blocks of its own (`FLAT_PLAIN`), entries in name order, no
//! extended attributes, no volume id, no build time and no checksum.
//!
//! Layout: block 0 holds the superblock at 1024; the inodes follow it,
//! 64 bytes each, in the order a depth-first walk in name order meets
//! them, the root first (nid 36, as mkfs.erofs puts it); then each inode's
//! data in the same order, from the first block after the inodes.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, Write};

use super::FlatError;
use super::tree::{Body, Index, ROOT, Tree};

pub(crate) const BLOCK: u64 = 4096;
const SUPER_OFFSET: u64 = 1024;
const SUPER_SIZE: u64 = 128;
const INODE_SIZE: u64 = 64;
const MAGIC: u32 = 0xE0F5_E1E2;
/// Extended inode, data layout 0 (`EROFS_INODE_FLAT_PLAIN`).
const FORMAT_EXTENDED_PLAIN: u16 = 1;
const DIRENT_SIZE: u64 = 12;

const S_IFIFO: u32 = 0o010_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
const FT_FIFO: u8 = 5;
const FT_SYMLINK: u8 = 7;

/// One inode as written, in walk order.
struct Slot {
    node: Index,
    /// The directory a directory's `..` names.
    parent: Index,
    nlink: u32,
    size: u64,
    blocks: u64,
    first: u64,
}

/// The file system's length, and its bytes written to `out`.
pub(crate) fn write<S: Read + Write + Seek>(
    tree: &mut Tree<S>,
    out: &mut dyn Write,
) -> Result<u64, FlatError> {
    // The walk: each node once, the first time a name reaches it; links
    // counted for every name.
    let mut order: Vec<Index> = Vec::new();
    let mut slot_of: BTreeMap<Index, usize> = BTreeMap::new();
    let mut names: BTreeMap<Index, u32> = BTreeMap::new();
    let mut parents: BTreeMap<Index, Index> = BTreeMap::new();
    let mut stack: Vec<(Index, Index)> = vec![(ROOT, ROOT)];
    while let Some((i, parent)) = stack.pop() {
        let count = names.entry(i).or_insert(0);
        *count = count.saturating_add(1);
        if slot_of.contains_key(&i) {
            continue;
        }
        slot_of.insert(i, order.len());
        order.push(i);
        parents.insert(i, parent);
        if let Some(Body::Dir(children)) = tree.node(i).map(|n| &n.body) {
            // Pushed in reverse, so they come off in name order.
            for (_, &c) in children.iter().rev() {
                stack.push((c, i));
            }
        }
    }
    let inodes = order.len() as u64;
    let meta_end = SUPER_OFFSET
        .checked_add(SUPER_SIZE)
        .and_then(|o| {
            inodes
                .checked_mul(INODE_SIZE)
                .and_then(|n| o.checked_add(n))
        })
        .ok_or(FlatError::TooLarge)?;
    let mut next_block = meta_end.div_ceil(BLOCK);

    // Sizes and places.
    let mut slots: Vec<Slot> = Vec::with_capacity(order.len());
    for &i in &order {
        let node = tree.node(i).ok_or(FlatError::Internal)?;
        let parent = parents.get(&i).copied().unwrap_or(ROOT);
        let (size, nlink) = match &node.body {
            Body::Dir(children) => {
                let subdirs = children
                    .values()
                    .filter(|c| matches!(tree.node(**c).map(|n| &n.body), Some(Body::Dir(_))))
                    .count();
                let dirents = dir_blocks(children, &slot_of, tree)?;
                let size = dirents
                    .len()
                    .checked_sub(1)
                    .map(|full| (full as u64).saturating_mul(BLOCK))
                    .unwrap_or(0)
                    .saturating_add(dirents.last().map(|b| b.used).unwrap_or(0));
                (
                    size,
                    u32::try_from(subdirs.saturating_add(2)).map_err(|_| FlatError::TooMany)?,
                )
            }
            Body::File { len, .. } => (*len, names.get(&i).copied().unwrap_or(1)),
            Body::Symlink(target) => (target.len() as u64, names.get(&i).copied().unwrap_or(1)),
            Body::Fifo => (0, names.get(&i).copied().unwrap_or(1)),
        };
        let blocks = size.div_ceil(BLOCK);
        let first = if blocks == 0 { 0 } else { next_block };
        next_block = next_block.checked_add(blocks).ok_or(FlatError::TooLarge)?;
        slots.push(Slot {
            node: i,
            parent,
            nlink,
            size,
            blocks,
            first,
        });
    }
    let total_blocks = next_block;
    let length = total_blocks.checked_mul(BLOCK).ok_or(FlatError::TooLarge)?;
    if u32::try_from(total_blocks).is_err() || length > crate::MAX_LENGTH {
        return Err(FlatError::TooLarge);
    }

    let mut w = Counted { out, at: 0 };
    // Block 0 up to the superblock, then the superblock.
    w.zeros(SUPER_OFFSET)?;
    w.put(&superblock(inodes, total_blocks))?;
    for (n, slot) in slots.iter().enumerate() {
        let node = tree.node(slot.node).ok_or(FlatError::Internal)?;
        w.put(&inode(n, slot, node))?;
    }
    w.zeros(total_pad(w.at))?;
    for slot in &slots {
        let first_at = slot.first.saturating_mul(BLOCK);
        if slot.blocks > 0 && w.at != first_at {
            return Err(FlatError::Internal);
        }
        let body = tree
            .node(slot.node)
            .ok_or(FlatError::Internal)?
            .body
            .clone();
        match body {
            Body::Dir(children) => {
                let own = slot_of
                    .get(&slot.node)
                    .copied()
                    .ok_or(FlatError::Internal)?;
                let up = slot_of
                    .get(&slot.parent)
                    .copied()
                    .ok_or(FlatError::Internal)?;
                for b in dir_blocks_with_dots(&children, &slot_of, own, up, tree)? {
                    w.put(&b)?;
                }
            }
            Body::File { at, len } => {
                tree.read_file(at, len, &mut |piece| w.put(piece))?;
                w.zeros(total_pad(w.at))?;
            }
            Body::Symlink(target) => {
                w.put(&target)?;
                w.zeros(total_pad(w.at))?;
            }
            Body::Fifo => {}
        }
    }
    if w.at != length {
        return Err(FlatError::Internal);
    }
    Ok(length)
}

fn total_pad(at: u64) -> u64 {
    let r = at.checked_rem(BLOCK).unwrap_or(0);
    if r == 0 { 0 } else { BLOCK.saturating_sub(r) }
}

/// A slot's nid: its offset from the start (meta_blkaddr 0) in 32 bytes.
fn nid(slot: usize) -> u64 {
    (SUPER_OFFSET + SUPER_SIZE).saturating_add((slot as u64).saturating_mul(INODE_SIZE)) / 32
}

fn superblock(inodes: u64, blocks: u64) -> [u8; SUPER_SIZE as usize] {
    let mut sb = [0u8; SUPER_SIZE as usize];
    put(&mut sb, 0, &MAGIC.to_le_bytes());
    // checksum (4) and feature_compat (8) stay 0: no checksum, no
    // compact-inode times.
    put(&mut sb, 12, &[12]); // blkszbits: 4 KiB
    // sb_extslots (13) 0.
    put(
        &mut sb,
        14,
        &u16::try_from(nid(0)).unwrap_or(36).to_le_bytes(),
    ); // root_nid
    put(&mut sb, 16, &inodes.to_le_bytes()); // inos
    // build_time (24) and build_time_nsec (32) 0.
    put(
        &mut sb,
        36,
        &u32::try_from(blocks).unwrap_or(0).to_le_bytes(),
    );
    // meta_blkaddr (40) 0, xattr_blkaddr (44) 0, uuid (48) and
    // volume_name (64) zeros, feature_incompat (80) 0.
    sb
}

fn inode(n: usize, slot: &Slot, node: &super::tree::Node) -> [u8; INODE_SIZE as usize] {
    let kind = match node.body {
        Body::Dir(_) => S_IFDIR,
        Body::File { .. } => S_IFREG,
        Body::Symlink(_) => S_IFLNK,
        Body::Fifo => S_IFIFO,
    };
    let mode = u16::try_from(kind | (node.mode & 0o7777)).unwrap_or(0);
    let mut b = [0u8; INODE_SIZE as usize];
    put(&mut b, 0, &FORMAT_EXTENDED_PLAIN.to_le_bytes());
    // i_xattr_icount (2) 0.
    put(&mut b, 4, &mode.to_le_bytes());
    put(&mut b, 8, &slot.size.to_le_bytes());
    put(
        &mut b,
        16,
        &u32::try_from(slot.first).unwrap_or(0).to_le_bytes(),
    ); // i_raw_blkaddr
    put(&mut b, 20, &u32::try_from(n).unwrap_or(0).to_le_bytes()); // i_ino
    put(&mut b, 24, &node.uid.to_le_bytes());
    put(&mut b, 28, &node.gid.to_le_bytes());
    put(&mut b, 32, &node.mtime.to_le_bytes());
    // i_mtime_nsec (40) 0.
    put(&mut b, 44, &slot.nlink.to_le_bytes());
    b
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
        dst.copy_from_slice(bytes);
    }
}

/// One directory block's entries, for sizing: how many bytes it uses.
struct DirBlock {
    used: u64,
}

fn dir_blocks<S>(
    children: &BTreeMap<Vec<u8>, Index>,
    slot_of: &BTreeMap<Index, usize>,
    tree: &Tree<S>,
) -> Result<Vec<DirBlock>, FlatError> {
    let entries = entries(children, slot_of, 0, 0, tree)?;
    Ok(pack(&entries)
        .into_iter()
        .map(|range| DirBlock {
            used: range
                .iter()
                .map(|(name, _, _)| DIRENT_SIZE.saturating_add(name.len() as u64))
                .sum(),
        })
        .collect())
}

type Dirent = (Vec<u8>, u64, u8);

/// Every entry, `.` and `..` among them, in name order.
fn entries<S>(
    children: &BTreeMap<Vec<u8>, Index>,
    slot_of: &BTreeMap<Index, usize>,
    own: usize,
    up: usize,
    tree: &Tree<S>,
) -> Result<Vec<Dirent>, FlatError> {
    let mut all: BTreeMap<Vec<u8>, (u64, u8)> = BTreeMap::new();
    all.insert(b".".to_vec(), (nid(own), FT_DIR));
    all.insert(b"..".to_vec(), (nid(up), FT_DIR));
    for (name, &c) in children {
        let slot = slot_of.get(&c).copied().ok_or(FlatError::Internal)?;
        let ft = match tree.node(c).map(|n| &n.body) {
            Some(Body::Dir(_)) => FT_DIR,
            Some(Body::File { .. }) => FT_REG,
            Some(Body::Symlink(_)) => FT_SYMLINK,
            Some(Body::Fifo) => FT_FIFO,
            None => 0,
        };
        all.insert(name.clone(), (nid(slot), ft));
    }
    Ok(all.into_iter().map(|(n, (nid, ft))| (n, nid, ft)).collect())
}

/// Entries in blocks: as many as fit in each, in order.
fn pack(entries: &[Dirent]) -> Vec<Vec<Dirent>> {
    let mut blocks: Vec<Vec<Dirent>> = Vec::new();
    let mut current: Vec<Dirent> = Vec::new();
    let mut used = 0u64;
    for e in entries {
        let need = DIRENT_SIZE.saturating_add(e.0.len() as u64);
        if used.saturating_add(need) > BLOCK && !current.is_empty() {
            blocks.push(std::mem::take(&mut current));
            used = 0;
        }
        current.push(e.clone());
        used = used.saturating_add(need);
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    blocks
}

/// A directory's data: each block its dirents then their names, the last
/// block cut where its names end.
fn dir_blocks_with_dots<S>(
    children: &BTreeMap<Vec<u8>, Index>,
    slot_of: &BTreeMap<Index, usize>,
    own: usize,
    up: usize,
    tree: &Tree<S>,
) -> Result<Vec<Vec<u8>>, FlatError> {
    let all = entries(children, slot_of, own, up, tree)?;
    let packed = pack(&all);
    let last = packed.len().saturating_sub(1);
    let mut out = Vec::with_capacity(packed.len());
    for (k, block) in packed.iter().enumerate() {
        let mut b = Vec::with_capacity(BLOCK as usize);
        let mut nameoff = (block.len() as u64).saturating_mul(DIRENT_SIZE);
        for (name, nid, ft) in block {
            b.extend_from_slice(&nid.to_le_bytes());
            b.extend_from_slice(
                &u16::try_from(nameoff)
                    .map_err(|_| FlatError::Internal)?
                    .to_le_bytes(),
            );
            b.push(*ft);
            b.push(0);
            nameoff = nameoff.saturating_add(name.len() as u64);
        }
        for (name, _, _) in block {
            b.extend_from_slice(name);
        }
        if k != last {
            b.resize(BLOCK as usize, 0);
        } else {
            let pad = total_pad(b.len() as u64);
            b.resize(b.len().saturating_add(usize::try_from(pad).unwrap_or(0)), 0);
        }
        out.push(b);
    }
    Ok(out)
}

struct Counted<'a> {
    out: &'a mut dyn Write,
    at: u64,
}

impl Counted<'_> {
    fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.write_all(bytes)?;
        self.at = self.at.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn zeros(&mut self, n: u64) -> io::Result<()> {
        let zero = [0u8; 4096];
        let mut left = n;
        while left > 0 {
            let k = left.min(zero.len() as u64);
            self.put(zero.get(..usize::try_from(k).unwrap_or(0)).unwrap_or(&[]))?;
            left = left.saturating_sub(k);
        }
        Ok(())
    }
}
