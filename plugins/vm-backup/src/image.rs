//! Fetching a VM image into a descriptor by a signed link (vm-images.md,
//! "Fetching onto a machine"): `nl-backup`'s `image-fetch` step. It reads
//! the encrypted object 8 blocks at a time, opens each block with the
//! image's key, which checks it, and writes it at its place, so absent
//! blocks stay holes; a range with a block that does not open is read once
//! more. The object's parts are checked as they end, and the image's
//! SHA-256 over every block, holes as zeros, last. The link names this
//! machine's own bucket endpoint, or it is refused before anything is sent.

#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::time::Instant;

use nl_vm_images::blocks::{
    BLOCK, ImageCheck, ImageKey, TAG, block_len, object_offset, open_block,
};
use nl_vm_images::parts::{Fetch, Refused};
use nl_vm_images::record::Record;

use crate::https::{self, Tls, TransportError};
use crate::s3::{Endpoint, Method, Request};

/// Why a fetch failed.
#[derive(Debug)]
pub enum ImageError {
    /// The link is not one for this endpoint's bucket, or not a link.
    Link,
    Transport(TransportError),
    /// The store answered a range with something else than its bytes.
    Answer(u16),
    /// The bytes are not the record's.
    Refused(Refused),
    /// Writing the descriptor.
    Write(io::Error),
    /// The deadline passed.
    Deadline,
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link => f.write_str("the link is not one for this machine's bucket"),
            Self::Transport(e) => write!(f, "the bucket: {e}"),
            Self::Answer(status) => write!(f, "the bucket answered {status} to a range"),
            Self::Refused(e) => write!(f, "the image: {e}"),
            Self::Write(e) => write!(f, "writing the image: {e}"),
            Self::Deadline => f.write_str("the deadline passed"),
        }
    }
}

impl std::error::Error for ImageError {}

/// The path and query a link names, as sent: only for `endpoint`'s own
/// host and bucket, all printable ASCII, no fragment.
pub fn link_target(link: &str, endpoint: &Endpoint) -> Result<String, ImageError> {
    let rest = link.strip_prefix("https://").ok_or(ImageError::Link)?;
    let rest = rest
        .strip_prefix(&endpoint.host_header())
        .ok_or(ImageError::Link)?;
    let bucket = format!("/{}/", endpoint.bucket);
    if !rest.starts_with(&bucket)
        || !rest.bytes().all(|b| b.is_ascii_graphic())
        || rest.contains('#')
        || !rest.contains("X-Amz-Signature=")
    {
        return Err(ImageError::Link);
    }
    Ok(rest.to_owned())
}

/// One ranged GET: the bytes from `start` to `end`, exclusive.
pub trait Ranges {
    fn get(&self, start: u64, end: u64, until: Instant) -> Result<Vec<u8>, ImageError>;
}

/// [`Ranges`] over the bucket, by a signed link.
pub struct Linked<'a> {
    pub tls: &'a Tls,
    pub endpoint: &'a Endpoint,
    /// From [`link_target`].
    pub target: String,
}

impl Ranges for Linked<'_> {
    fn get(&self, start: u64, end: u64, until: Instant) -> Result<Vec<u8>, ImageError> {
        let last = end.checked_sub(1).ok_or(ImageError::Link)?;
        let request = Request {
            method: Method::Get,
            path: self.target.clone(),
            query: Vec::new(),
            headers: vec![
                ("host".to_owned(), self.endpoint.host_header()),
                ("range".to_owned(), format!("bytes={start}-{last}")),
            ],
            payload_sha256: String::new(),
            length: 0,
        };
        let want = usize::try_from(end.saturating_sub(start)).map_err(|_| ImageError::Link)?;
        let response = https::send(self.tls, self.endpoint, &request, &[], want, until)
            .map_err(ImageError::Transport)?;
        if response.status != 206 || response.body.len() != want {
            return Err(ImageError::Answer(response.status));
        }
        Ok(response.body)
    }
}

/// What a fetch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fetched {
    /// Bytes read from the bucket, ranges read again included.
    pub read: u64,
    /// Bytes written: the present blocks.
    pub written: u64,
    /// Ranges read a second time, for a block that did not open.
    pub again: u64,
}

/// Blocks asked for in one GET.
pub const RANGE_BLOCKS: usize = 8;

fn sealed_len(record: &Record, i: u64) -> u64 {
    block_len(record.length, i).saturating_add(TAG)
}

/// Opens each block of a range, or says which did not.
fn open_range(
    record: &Record,
    key: &ImageKey,
    group: &[u64],
    bytes: &[u8],
) -> Result<Vec<Vec<u8>>, u64> {
    let base = group
        .first()
        .map_or(0, |i| object_offset(&record.present, *i));
    let mut out = Vec::with_capacity(group.len());
    for i in group {
        let at = object_offset(&record.present, *i).saturating_sub(base);
        let end = at.saturating_add(sealed_len(record, *i));
        let sealed = usize::try_from(at)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(a, e)| bytes.get(a..e))
            .ok_or(*i)?;
        out.push(open_block(key, &record.id, *i, sealed).map_err(|_| *i)?);
    }
    Ok(out)
}

/// Fetches the image `record` describes, with its `key`, into `out`, a
/// file of its length (storage-local made it sparse), before `until`. Every
/// block is opened, which checks it; a range with a block that does not
/// open is read once more. The object's parts and then the image's
/// SHA-256 are checked too.
pub fn fetch(
    ranges: &impl Ranges,
    record: &Record,
    key: &ImageKey,
    out: &File,
    until: Instant,
) -> Result<Fetched, ImageError> {
    let mut parts = Fetch::new(&record.object);
    let mut image = ImageCheck::new(record.length);
    let mut done = Fetched {
        read: 0,
        written: 0,
        again: 0,
    };
    let blocks = record.present.blocks();
    let mut i = 0u64;
    while i < blocks {
        if Instant::now() >= until {
            return Err(ImageError::Deadline);
        }
        // The next present blocks, back to back in the object, and the
        // absent ones between them.
        let mut group = Vec::with_capacity(RANGE_BLOCKS);
        let mut j = i;
        while j < blocks && group.len() < RANGE_BLOCKS {
            if record.present.has(j) {
                group.push(j);
            }
            j = j.saturating_add(1);
        }
        let opened = match (group.first(), group.last()) {
            (Some(first), Some(last)) => {
                let start = object_offset(&record.present, *first);
                let end =
                    object_offset(&record.present, *last).saturating_add(sealed_len(record, *last));
                let mut bytes = ranges.get(start, end, until)?;
                done.read = done.read.saturating_add(bytes.len() as u64);
                let opened = match open_range(record, key, &group, &bytes) {
                    Ok(o) => o,
                    Err(_) => {
                        done.again = done.again.saturating_add(1);
                        bytes = ranges.get(start, end, until)?;
                        done.read = done.read.saturating_add(bytes.len() as u64);
                        open_range(record, key, &group, &bytes)
                            .map_err(|b| ImageError::Refused(Refused::Block(b)))?
                    }
                };
                parts.next(&bytes).map_err(ImageError::Refused)?;
                opened
            }
            _ => Vec::new(),
        };
        let mut opened = opened.into_iter();
        for b in i..j {
            if record.present.has(b) {
                let plain = opened
                    .next()
                    .ok_or(ImageError::Refused(Refused::Block(b)))?;
                out.write_all_at(&plain, b.saturating_mul(BLOCK))
                    .map_err(ImageError::Write)?;
                done.written = done.written.saturating_add(plain.len() as u64);
                image.block(Some(&plain));
            } else {
                image.block(None);
            }
        }
        i = j;
    }
    parts.finish().map_err(ImageError::Refused)?;
    if !image.finish(&record.id) {
        return Err(ImageError::Refused(Refused::Checksum));
    }
    out.sync_all().map_err(ImageError::Write)?;
    Ok(done)
}
