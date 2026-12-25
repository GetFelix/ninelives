//! Fetching a VM image into a descriptor by a signed link (vm-images.md,
//! "Fetching onto a machine"): `nl-backup`'s `image-fetch` step. It reads
//! the object in 8 MiB ranges, writes each one that holds data at its
//! offset, so a sparse image stays sparse, and checks every part against
//! the record as it ends; a part that does not match is read once more.
//! The whole is checked against the id last. The link names this machine's
//! own bucket endpoint, or it is refused before anything is sent.

#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::time::Instant;

use nl_vm_images::parts::{Fetch, Parts, Refused};

use crate::https::{self, Tls, TransportError};
use crate::s3::{Endpoint, Method, Request};

/// How much one GET asks for.
pub const RANGE: u64 = 8 << 20;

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
    /// Bytes read from the bucket, parts read again included.
    pub read: u64,
    /// Bytes written: the ranges that hold data.
    pub written: u64,
    /// Parts read a second time.
    pub again: u64,
}

/// Fetches the image `record` describes into `out`, a file of its length
/// (storage-local made it sparse), before `until`.
pub fn fetch(
    ranges: &impl Ranges,
    record: &Parts,
    out: &File,
    until: Instant,
) -> Result<Fetched, ImageError> {
    let mut check = Fetch::new(record);
    let mut done = Fetched {
        read: 0,
        written: 0,
        again: 0,
    };
    let mut again_part = None;
    while check.at() < record.length {
        if Instant::now() >= until {
            return Err(ImageError::Deadline);
        }
        let start = check.at();
        let end = start.saturating_add(RANGE).min(record.length);
        let bytes = ranges.get(start, end, until)?;
        done.read = done.read.saturating_add(bytes.len() as u64);
        match check.next(&bytes) {
            Ok(()) => {}
            Err(Refused::Part(n)) if again_part != Some(n) => {
                again_part = Some(n);
                done.again = done.again.saturating_add(1);
                check.rewind();
                // What was written of the part is written again.
                continue;
            }
            Err(e) => return Err(ImageError::Refused(e)),
        }
        // A part read again is written whole, zeros too: its first read
        // may have left other bytes there.
        let again = again_part.is_some_and(|n| Some(n) == start.checked_div(record.part));
        if again || bytes.iter().any(|b| *b != 0) {
            out.write_all_at(&bytes, start).map_err(ImageError::Write)?;
            done.written = done.written.saturating_add(bytes.len() as u64);
        }
    }
    check.finish().map_err(ImageError::Refused)?;
    out.sync_all().map_err(ImageError::Write)?;
    Ok(done)
}
