//! Sending an image to the bucket by `nl-links`'s signed links: the part of
//! `fx image upload` that reads the raw image and talks to the store
//! (vm-images.md, "fx"). fx reads the image three times: once for its id
//! and present blocks ([`nl_vm_images::blocks::scan`]), once for the
//! encrypted object's part checksums ([`object_parts`]), which go in the
//! record, and once more, part by part, to send them ([`send_batch`]).
//! Encryption is the same each time, since a block's nonce is its index, so
//! the bytes sent are the ones the record's checksums are of.
//!
//! An upload that stopped starts again from its record: each batch first
//! lists the parts the store holds, and sends only those it does not hold
//! with the record's checksum.

#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt as _;
use std::time::Instant;

use nl_vm_images::ImageId;
use nl_vm_images::blocks::{BLOCK, ImageCheck, ImageKey, Present, TAG, block_len, seal_block};
use nl_vm_images::links::{Granted, Link, PARTS_PER_ANSWER};
use nl_vm_images::parts::{PART, Parts};
use nl_vm_images::record::{base64, unbase64};

use ring::digest::{SHA256, digest};

use crate::https::{self, Tls, TransportError};
use crate::image::link_target;
use crate::s3::{Endpoint, Method, Request};

/// Parts sent at once: four parts of 256 MiB in memory.
pub const AT_ONCE: usize = 4;

/// The longest answer the store's XML is read from: a ListParts page of
/// 1000 parts is well under it.
const MAX_ANSWER: usize = 1 << 20;

/// Why an upload stopped.
#[derive(Debug)]
pub enum UploadError {
    /// The image file changed between reads: its bytes are not the id.
    Changed,
    /// A link that is not for this endpoint and bucket, or an answer from
    /// `nl-links` without the links a batch needs.
    Link,
    /// The store answered with this status.
    Answer(u16),
    /// The store's answer did not read.
    Body(&'static str),
    /// The store holds a part with another checksum than the record's.
    Held(u32),
    Transport(TransportError),
    Io(io::Error),
}

impl fmt::Display for UploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed => f.write_str("the image changed while it was read"),
            Self::Link => f.write_str("a link that is not for this bucket"),
            Self::Answer(status) => write!(f, "the bucket answered {status}"),
            Self::Body(what) => write!(f, "the bucket's answer: {what}"),
            Self::Held(n) => write!(f, "the bucket holds part {n} with other bytes"),
            Self::Transport(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for UploadError {}

impl From<io::Error> for UploadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The raw image as fx reads it for the object, with what the first read
/// found.
pub struct Image<'a> {
    pub file: &'a File,
    pub id: ImageId,
    pub length: u64,
    pub key: &'a ImageKey,
    /// The object's part size: [`PART`], but for tests.
    part: u64,
    /// The present blocks' indexes, in order: the k-th stored block of the
    /// object is block `stored[k]` of the image.
    stored: Vec<u64>,
}

const STORED: u64 = BLOCK + TAG;

impl<'a> Image<'a> {
    pub fn new(
        file: &'a File,
        id: ImageId,
        length: u64,
        present: &Present,
        key: &'a ImageKey,
    ) -> Self {
        let stored = (0..present.blocks()).filter(|&i| present.has(i)).collect();
        Self {
            file,
            id,
            length,
            key,
            part: PART,
            stored,
        }
    }

    /// The same image cut into parts of `part` bytes: for tests, which
    /// cannot send parts of 256 MiB.
    pub fn with_part(mut self, part: u64) -> Self {
        self.part = part.max(1);
        self
    }

    /// The object's length.
    pub fn object_len(&self) -> u64 {
        let Some(&last) = self.stored.last() else {
            return 0;
        };
        let k = u64::try_from(self.stored.len()).unwrap_or(u64::MAX);
        k.saturating_sub(1)
            .saturating_mul(STORED)
            .saturating_add(block_len(self.length, last))
            .saturating_add(TAG)
    }

    fn plain(&self, i: u64) -> io::Result<Vec<u8>> {
        let len = usize::try_from(block_len(self.length, i)).map_err(io::Error::other)?;
        let mut buf = vec![0u8; len];
        self.file.read_exact_at(&mut buf, i.saturating_mul(BLOCK))?;
        Ok(buf)
    }

    fn sealed(&self, k: u64) -> io::Result<Vec<u8>> {
        let i = *self
            .stored
            .get(usize::try_from(k).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("past the object"))?;
        seal_block(self.key, &self.id, i, &self.plain(i)?)
            .map_err(|_| io::Error::other("sealing a block"))
    }

    /// The object's bytes from `start` to `end`, exclusive.
    pub fn object_range(&self, start: u64, end: u64) -> io::Result<Vec<u8>> {
        if start >= end || end > self.object_len() {
            return Err(io::Error::other("a range past the object"));
        }
        let first = start / STORED;
        let last = end.saturating_sub(1) / STORED;
        let mut buf = Vec::new();
        for k in first..=last {
            buf.extend_from_slice(&self.sealed(k)?);
        }
        let base = first.saturating_mul(STORED);
        let from = usize::try_from(start.saturating_sub(base)).map_err(io::Error::other)?;
        let to = usize::try_from(end.saturating_sub(base)).map_err(io::Error::other)?;
        if to > buf.len() {
            return Err(io::Error::other("a range past the object"));
        }
        // Cut in place: a part is 256 MiB, and four are held at once.
        buf.truncate(to);
        buf.drain(..from);
        Ok(buf)
    }

    /// Part `n` (from 0) of the object.
    pub fn part(&self, n: u32) -> io::Result<Vec<u8>> {
        let start = u64::from(n).saturating_mul(self.part);
        let end = start.saturating_add(self.part).min(self.object_len());
        self.object_range(start, end)
    }
}

/// The object as a stream, for [`Parts::of`], checking as it goes that the
/// image is still the one the id names.
struct Sealed<'a, 'b> {
    image: &'b Image<'a>,
    k: u64,
    check: ImageCheck,
    next_block: u64,
    buf: Vec<u8>,
    at: usize,
}

impl Read for Sealed<'_, '_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.buf.len() {
            let Some(&i) = self
                .image
                .stored
                .get(usize::try_from(self.k).unwrap_or(usize::MAX))
            else {
                return Ok(0);
            };
            // Absent blocks before this one count as zeros.
            while self.next_block < i {
                self.check.block(None);
                self.next_block = self.next_block.saturating_add(1);
            }
            let plain = self.image.plain(i)?;
            self.check.block(Some(&plain));
            self.next_block = i.saturating_add(1);
            self.buf = seal_block(self.image.key, &self.image.id, i, &plain)
                .map_err(|_| io::Error::other("sealing a block"))?;
            self.at = 0;
            self.k = self.k.saturating_add(1);
        }
        let rest = self.buf.get(self.at..).unwrap_or_default();
        let n = rest.len().min(out.len());
        out.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(rest.get(..n).unwrap_or_default());
        self.at = self.at.saturating_add(n);
        Ok(n)
    }
}

/// The encrypted object's part checksums, for the record. Fails if the
/// file's bytes are no longer the image the id names.
pub fn object_parts(image: &Image<'_>) -> Result<Parts, UploadError> {
    let mut sealed = Sealed {
        image,
        k: 0,
        check: ImageCheck::new(image.length),
        next_block: 0,
        buf: Vec::new(),
        at: 0,
    };
    let parts = Parts::of_with_part(&mut sealed, image.part)?;
    let blocks = image.length.div_ceil(BLOCK);
    while sealed.next_block < blocks {
        sealed.check.block(None);
        sealed.next_block = sealed.next_block.saturating_add(1);
    }
    if !sealed.check.finish(&image.id) {
        return Err(UploadError::Changed);
    }
    Ok(parts)
}

/// A part the store holds, from ListParts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// From 1, as S3 counts.
    pub number: u32,
    pub etag: String,
    pub sha256: Option<[u8; 32]>,
}

/// What the store does for an upload.
pub trait Bucket: Sync {
    /// CreateMultipartUpload: the upload's id.
    fn create(&self, link: &Link) -> Result<String, UploadError>;
    /// UploadPart, with the part's checksum header: the part's ETag.
    fn put(&self, link: &Link, sha256: &[u8; 32], body: &[u8]) -> Result<String, UploadError>;
    /// ListParts: the parts held, one page.
    fn list(&self, link: &Link) -> Result<Vec<Held>, UploadError>;
    /// CompleteMultipartUpload.
    fn complete(&self, link: &Link, body: &[u8]) -> Result<(), UploadError>;
}

/// Sends the parts of one batch the store does not hold yet, [`AT_ONCE`]
/// at a time, and records each part's ETag in `etags` (by part, from 0).
/// `batch` is `nl-links`'s answer to `upload` from part `first`: its part
/// links, then the list link, then the complete link. A part the store
/// holds with another checksum than the record's is an error: the upload
/// was of other bytes and is aborted, not mended. `sent` hears how many parts
/// there are after each few.
pub fn send_batch(
    bucket: &dyn Bucket,
    image: &Image<'_>,
    parts: &Parts,
    batch: &Granted,
    first: u32,
    etags: &mut [Option<String>],
    sent: &mut dyn FnMut(usize),
) -> Result<(), UploadError> {
    let total = u32::try_from(parts.parts.len()).map_err(|_| UploadError::Link)?;
    let end = first.saturating_add(PARTS_PER_ANSWER).min(total);
    let count = usize::try_from(end.saturating_sub(first)).map_err(|_| UploadError::Link)?;
    if batch.links.len() != count.saturating_add(2) {
        return Err(UploadError::Link);
    }
    let (puts, rest) = batch.links.split_at(count);
    let list = rest.first().ok_or(UploadError::Link)?;
    for held in bucket.list(list)? {
        let Some(n) = held
            .number
            .checked_sub(1)
            .filter(|n| (first..end).contains(n))
        else {
            continue;
        };
        let want = parts
            .parts
            .get(usize::try_from(n).unwrap_or(usize::MAX))
            .ok_or(UploadError::Link)?;
        if held.sha256.as_ref() != Some(want) {
            return Err(UploadError::Held(held.number));
        }
        if let Some(slot) = etags.get_mut(usize::try_from(n).unwrap_or(usize::MAX)) {
            *slot = Some(held.etag);
        }
    }
    let todo: Vec<u32> = (first..end)
        .filter(|&n| {
            etags
                .get(usize::try_from(n).unwrap_or(usize::MAX))
                .is_some_and(Option::is_none)
        })
        .collect();
    for group in todo.chunks(AT_ONCE) {
        let done: Vec<Result<(u32, String), UploadError>> = std::thread::scope(|s| {
            let handles: Vec<_> = group
                .iter()
                .map(|&n| {
                    s.spawn(move || {
                        let i = usize::try_from(n.saturating_sub(first)).unwrap_or(usize::MAX);
                        let link = puts.get(i).ok_or(UploadError::Link)?;
                        let sum = parts
                            .parts
                            .get(usize::try_from(n).unwrap_or(usize::MAX))
                            .ok_or(UploadError::Link)?;
                        let body = image.part(n)?;
                        // Bytes that are not the record's never leave: a block
                        // sealed twice with different contents would share its
                        // nonce.
                        if digest(&SHA256, &body).as_ref() != sum {
                            return Err(UploadError::Changed);
                        }
                        Ok((n, bucket.put(link, sum, &body)?))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(Err(UploadError::Body("a send stopped"))))
                .collect()
        });
        for r in done {
            let (n, etag) = r?;
            if let Some(slot) = etags.get_mut(usize::try_from(n).unwrap_or(usize::MAX)) {
                *slot = Some(etag);
            }
        }
        sent(etags.iter().filter(|e| e.is_some()).count());
    }
    Ok(())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// CompleteMultipartUpload's body: every part with its ETag and checksum,
/// or `None` while a part has no ETag yet.
pub fn complete_body(parts: &Parts, etags: &[Option<String>]) -> Option<Vec<u8>> {
    if etags.len() != parts.parts.len() {
        return None;
    }
    let mut out = String::from("<CompleteMultipartUpload>");
    for (n, (etag, sum)) in etags.iter().zip(&parts.parts).enumerate() {
        let etag = etag.as_ref()?;
        out.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag><ChecksumSHA256>{}</ChecksumSHA256></Part>",
            n.saturating_add(1),
            escape(etag),
            base64(sum)
        ));
    }
    out.push_str("</CompleteMultipartUpload>");
    Some(out.into_bytes())
}

/// What is inside the first `<name>…</name>`, with the five named entities
/// decoded.
fn element(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)?.saturating_add(open.len());
    let rest = xml.get(start..)?;
    let text = rest.get(..rest.find(&close)?)?;
    if text.contains('<') {
        return None;
    }
    Some(
        text.replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// CreateMultipartUpload's answer: the upload's id.
pub fn parse_create(body: &[u8]) -> Result<String, UploadError> {
    let xml = std::str::from_utf8(body).map_err(|_| UploadError::Body("not UTF-8"))?;
    if !xml.contains("<InitiateMultipartUploadResult") {
        return Err(UploadError::Body("not an InitiateMultipartUploadResult"));
    }
    element(xml, "UploadId")
        .filter(|id| !id.is_empty() && id.len() <= 1024)
        .ok_or(UploadError::Body("no UploadId"))
}

/// A ListParts page: each part's number, ETag and checksum.
pub fn parse_parts(body: &[u8]) -> Result<Vec<Held>, UploadError> {
    let xml = std::str::from_utf8(body).map_err(|_| UploadError::Body("not UTF-8"))?;
    if !xml.contains("<ListPartsResult") {
        return Err(UploadError::Body("not a ListPartsResult"));
    }
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find("<Part>") {
        let after = rest.get(at.saturating_add(6)..).unwrap_or_default();
        let end = after
            .find("</Part>")
            .ok_or(UploadError::Body("unclosed Part"))?;
        let part = after.get(..end).unwrap_or_default();
        let number = element(part, "PartNumber")
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|&n| n >= 1)
            .ok_or(UploadError::Body("a part's number"))?;
        let etag = element(part, "ETag").ok_or(UploadError::Body("a part's ETag"))?;
        let sha256 = element(part, "ChecksumSHA256")
            .and_then(|b| unbase64(&b))
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        out.push(Held {
            number,
            etag,
            sha256,
        });
        rest = after.get(end.saturating_add(7)..).unwrap_or_default();
    }
    Ok(out)
}

/// Deletes the object, or gives up the upload, that `link` is for. One that
/// is gone already is as well.
pub fn delete(
    tls: &Tls,
    endpoint: &Endpoint,
    link: &Link,
    until: Instant,
) -> Result<(), UploadError> {
    let at = Linked {
        tls,
        endpoint,
        until,
    };
    match at.send(link, Method::Delete, Vec::new(), &[]) {
        Err(UploadError::Answer(204 | 404)) => Ok(()),
        other => other.map(drop),
    }
}

/// [`Bucket`] over HTTPS, for links that name `endpoint`.
pub struct Linked<'a> {
    pub tls: &'a Tls,
    pub endpoint: &'a Endpoint,
    pub until: Instant,
}

impl Linked<'_> {
    fn send(
        &self,
        link: &Link,
        method: Method,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<Vec<u8>, UploadError> {
        if link.method != method.as_str() {
            return Err(UploadError::Link);
        }
        let target = link_target(&link.url, self.endpoint).map_err(|_| UploadError::Link)?;
        let mut all = vec![("host".to_owned(), self.endpoint.host_header())];
        all.extend(headers);
        let request = Request {
            method,
            path: target,
            query: Vec::new(),
            headers: all,
            payload_sha256: String::new(),
            length: body.len(),
        };
        let response = https::send(
            self.tls,
            self.endpoint,
            &request,
            body,
            MAX_ANSWER,
            self.until,
        )
        .map_err(UploadError::Transport)?;
        if response.status != 200 {
            return Err(UploadError::Answer(response.status));
        }
        Ok(response.body)
    }
}

impl Bucket for Linked<'_> {
    fn create(&self, link: &Link) -> Result<String, UploadError> {
        let body = self.send(
            link,
            Method::Post,
            vec![("x-amz-checksum-algorithm".to_owned(), "SHA256".to_owned())],
            &[],
        )?;
        parse_create(&body)
    }

    fn put(&self, link: &Link, sha256: &[u8; 32], body: &[u8]) -> Result<String, UploadError> {
        if link.method != "PUT" {
            return Err(UploadError::Link);
        }
        let target = link_target(&link.url, self.endpoint).map_err(|_| UploadError::Link)?;
        let request = Request {
            method: Method::Put,
            path: target,
            query: Vec::new(),
            headers: vec![
                ("host".to_owned(), self.endpoint.host_header()),
                ("x-amz-checksum-sha256".to_owned(), base64(sha256)),
            ],
            payload_sha256: String::new(),
            length: body.len(),
        };
        let response = https::send(
            self.tls,
            self.endpoint,
            &request,
            body,
            MAX_ANSWER,
            self.until,
        )
        .map_err(UploadError::Transport)?;
        if response.status != 200 {
            return Err(UploadError::Answer(response.status));
        }
        response
            .header("etag")
            .map(str::to_owned)
            .ok_or(UploadError::Body("no ETag"))
    }

    fn list(&self, link: &Link) -> Result<Vec<Held>, UploadError> {
        parse_parts(&self.send(link, Method::Get, Vec::new(), &[])?)
    }

    fn complete(&self, link: &Link, body: &[u8]) -> Result<(), UploadError> {
        let answer = self.send(link, Method::Post, Vec::new(), body)?;
        // A complete can answer 200 with an error in its body.
        let xml = std::str::from_utf8(&answer).map_err(|_| UploadError::Body("not UTF-8"))?;
        if xml.contains("<CompleteMultipartUploadResult") {
            Ok(())
        } else {
            Err(UploadError::Body("not a CompleteMultipartUploadResult"))
        }
    }
}
