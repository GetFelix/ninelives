//! The frames between the holder and the keeper of a volume's other copy.
//!
//! A session is for one volume. The holder sends `Hello` with its epoch and
//! a session number, then frames, each answered in order. Every frame has a
//! fixed limit, and one that reaches past the volume's length ends the
//! session: the keeper never grows a file because a peer said so.
//!
//! On the wire a frame is a one-byte kind, a big-endian `u32` body length,
//! and the body. The body's length is checked against the kind's limit
//! before any of it is read.

/// The most bytes one write carries. QEMU's NBD client splits larger
/// requests at the size the server offers, and this is what it is offered.
pub const MAX_WRITE: u32 = 4 << 20;
/// The region the two copies are compared and noted in.
pub const REGION: u64 = 64 << 10;
/// The most regions one hash frame asks for.
pub const MAX_HASH_REGIONS: u32 = 1024;
/// Bytes of a region's digest.
pub const DIGEST: usize = 32;
/// The longest volume id.
pub const MAX_VOLUME_ID: usize = 64;
/// The longest copy id, in hex.
pub const MAX_COPY_ID: usize = 64;

const HEADER: usize = 5;
// Each kind's longest body.
const HELLO_MAX: u32 = 18 + MAX_VOLUME_ID as u32 + MAX_COPY_ID as u32;
const WRITE_MAX: u32 = 8 + MAX_WRITE;
const DIGESTS_MAX: u32 = MAX_HASH_REGIONS * DIGEST as u32;
/// The longest answer body: the digests', or a read's data.
pub const MAX_ANSWER: u32 = if DIGESTS_MAX > MAX_WRITE {
    DIGESTS_MAX
} else {
    MAX_WRITE
};

/// A frame from the holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Opens the session: this volume, at this epoch, this session of it.
    /// The copy is the keeper's, by its id in the record: a machine whose
    /// disk was replaced has a new file under a new id, and must not pass
    /// for the copy it lost.
    Hello {
        volume: String,
        copy: String,
        epoch: u64,
        session: u64,
    },
    Write {
        offset: u64,
        data: Vec<u8>,
    },
    /// At most `MAX_WRITE` bytes, as a write: the zeros are written out,
    /// and the answer has the same 3 s.
    Zero {
        offset: u64,
        length: u64,
    },
    Flush,
    /// The digest of each region from `first`, `count` of them.
    Hash {
        first: u64,
        count: u32,
    },
    /// Bytes of the keeper's copy, for a read that failed on the holder's
    /// own disk while the keeper's copy is current.
    Read {
        offset: u64,
        length: u32,
    },
}

/// The keeper's answer to one frame, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Done,
    /// The write or flush failed on the keeper's disk. The copy is not used
    /// again (V11).
    Failed,
    /// The keeper has seen a higher epoch, or a later session: the asker is
    /// no longer the holder, or this session was replaced.
    Fenced {
        epoch: u64,
        session: u64,
    },
    Digests(Vec<[u8; DIGEST]>),
    /// The answer to a hello: the session is open, and this is the keeper's
    /// process, random per start of the service. A holder whose connection
    /// broke opens a new session; the same process means only the
    /// connection was lost and nothing the keeper answered was lost with it.
    Welcome {
        process: u64,
    },
    /// The bytes a read asked for.
    Data(Vec<u8>),
}

/// Why bytes are not a frame. Every one ends the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bad {
    /// Fewer bytes than the header or the body says: read more.
    Short,
    Kind(u8),
    /// A body longer than its kind allows.
    TooLong {
        kind: u8,
        length: u32,
    },
    /// The body doesn't parse as its kind.
    Body(u8),
    /// The frame reaches past the volume's length.
    PastEnd,
}

const HELLO: u8 = 1;
const WRITE: u8 = 2;
const ZERO: u8 = 3;
const FLUSH: u8 = 4;
const HASH: u8 = 5;
const READ: u8 = 6;

const A_DONE: u8 = 1;
const A_FAILED: u8 = 2;
const A_FENCED: u8 = 3;
const A_DIGESTS: u8 = 4;
const A_WELCOME: u8 = 5;
const A_DATA: u8 = 6;

fn limit(kind: u8) -> Option<u32> {
    match kind {
        HELLO => Some(HELLO_MAX),
        WRITE => Some(WRITE_MAX),
        ZERO => Some(16),
        FLUSH => Some(0),
        HASH => Some(12),
        READ => Some(12),
        _ => None,
    }
}

fn put(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(body);
}

impl Frame {
    /// The frame's bytes. A write longer than `MAX_WRITE` or a volume id
    /// longer than `MAX_VOLUME_ID` is the caller's bug; `decode` refuses it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Frame::Hello {
                volume,
                copy,
                epoch,
                session,
            } => {
                let mut body = Vec::new();
                body.extend_from_slice(&epoch.to_be_bytes());
                body.extend_from_slice(&session.to_be_bytes());
                body.push(u8::try_from(volume.len()).unwrap_or(u8::MAX));
                body.extend_from_slice(volume.as_bytes());
                body.push(u8::try_from(copy.len()).unwrap_or(u8::MAX));
                body.extend_from_slice(copy.as_bytes());
                put(&mut out, HELLO, &body);
            }
            Frame::Write { offset, data } => {
                let mut body = offset.to_be_bytes().to_vec();
                body.extend_from_slice(data);
                put(&mut out, WRITE, &body);
            }
            Frame::Zero { offset, length } => {
                let mut body = offset.to_be_bytes().to_vec();
                body.extend_from_slice(&length.to_be_bytes());
                put(&mut out, ZERO, &body);
            }
            Frame::Flush => put(&mut out, FLUSH, &[]),
            Frame::Hash { first, count } => {
                let mut body = first.to_be_bytes().to_vec();
                body.extend_from_slice(&count.to_be_bytes());
                put(&mut out, HASH, &body);
            }
            Frame::Read { offset, length } => {
                let mut body = offset.to_be_bytes().to_vec();
                body.extend_from_slice(&length.to_be_bytes());
                put(&mut out, READ, &body);
            }
        }
        out
    }

    /// One frame from the front of `bytes`, and how many bytes it took.
    /// `length` is the volume's, once the session has said which volume.
    pub fn decode(bytes: &[u8], length: Option<u64>) -> Result<(Frame, usize), Bad> {
        let (kind, body, used) = split(bytes, limit)?;
        let frame = match kind {
            HELLO => {
                let epoch = u64_at(body, 0).ok_or(Bad::Body(kind))?;
                let session = u64_at(body, 8).ok_or(Bad::Body(kind))?;
                let n = usize::from(*body.get(16).ok_or(Bad::Body(kind))?);
                let name_end = n.checked_add(17).ok_or(Bad::Body(kind))?;
                let name = body.get(17..name_end).ok_or(Bad::Body(kind))?;
                let c = usize::from(*body.get(name_end).ok_or(Bad::Body(kind))?);
                let copy_start = name_end.checked_add(1).ok_or(Bad::Body(kind))?;
                let copy = body.get(copy_start..).ok_or(Bad::Body(kind))?;
                if n == 0 || n > MAX_VOLUME_ID || c == 0 || copy.len() != c || c > MAX_COPY_ID {
                    return Err(Bad::Body(kind));
                }
                let volume = std::str::from_utf8(name).map_err(|_| Bad::Body(kind))?;
                if !volume
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || !copy.iter().all(u8::is_ascii_hexdigit)
                {
                    return Err(Bad::Body(kind));
                }
                Frame::Hello {
                    volume: volume.to_owned(),
                    copy: String::from_utf8_lossy(copy).into_owned(),
                    epoch,
                    session,
                }
            }
            WRITE => {
                let offset = u64_at(body, 0).ok_or(Bad::Body(kind))?;
                let data = body.get(8..).ok_or(Bad::Body(kind))?.to_vec();
                within(offset, data.len() as u64, length)?;
                Frame::Write { offset, data }
            }
            ZERO => {
                let offset = u64_at(body, 0).ok_or(Bad::Body(kind))?;
                let n = u64_at(body, 8).ok_or(Bad::Body(kind))?;
                if body.len() != 16 {
                    return Err(Bad::Body(kind));
                }
                within(offset, n, length)?;
                if n > u64::from(MAX_WRITE) {
                    return Err(Bad::Body(kind));
                }
                Frame::Zero { offset, length: n }
            }
            FLUSH => Frame::Flush,
            HASH => {
                let first = u64_at(body, 0).ok_or(Bad::Body(kind))?;
                let count = u32_at(body, 8).ok_or(Bad::Body(kind))?;
                if body.len() != 12 || count == 0 || count > MAX_HASH_REGIONS {
                    return Err(Bad::Body(kind));
                }
                let start = first.checked_mul(REGION).ok_or(Bad::PastEnd)?;
                within(start, 1, length)?;
                Frame::Hash { first, count }
            }
            READ => {
                let offset = u64_at(body, 0).ok_or(Bad::Body(kind))?;
                let n = u32_at(body, 8).ok_or(Bad::Body(kind))?;
                if body.len() != 12 || n == 0 || n > MAX_WRITE {
                    return Err(Bad::Body(kind));
                }
                within(offset, u64::from(n), length)?;
                Frame::Read { offset, length: n }
            }
            other => return Err(Bad::Kind(other)),
        };
        // Every frame but the hello needs the session's volume first.
        if length.is_none() && !matches!(frame, Frame::Hello { .. }) {
            return Err(Bad::Body(kind));
        }
        Ok((frame, used))
    }
}

impl Answer {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Answer::Done => put(&mut out, A_DONE, &[]),
            Answer::Failed => put(&mut out, A_FAILED, &[]),
            Answer::Fenced { epoch, session } => {
                let mut body = epoch.to_be_bytes().to_vec();
                body.extend_from_slice(&session.to_be_bytes());
                put(&mut out, A_FENCED, &body);
            }
            Answer::Welcome { process } => put(&mut out, A_WELCOME, &process.to_be_bytes()),
            Answer::Data(data) => put(&mut out, A_DATA, data),
            Answer::Digests(digests) => {
                let body: Vec<u8> = digests.iter().flatten().copied().collect();
                put(&mut out, A_DIGESTS, &body);
            }
        }
        out
    }

    /// One answer from the front of `bytes`, and how many bytes it took.
    pub fn decode(bytes: &[u8]) -> Result<(Answer, usize), Bad> {
        let (kind, body, used) = split(bytes, |kind| match kind {
            A_DONE | A_FAILED => Some(0),
            A_FENCED => Some(16),
            A_WELCOME => Some(8),
            A_DATA => Some(MAX_WRITE),
            A_DIGESTS => Some(DIGESTS_MAX),
            _ => None,
        })?;
        let answer = match kind {
            A_DONE => Answer::Done,
            A_FAILED => Answer::Failed,
            A_FENCED => Answer::Fenced {
                epoch: u64_at(body, 0).ok_or(Bad::Body(kind))?,
                session: u64_at(body, 8).ok_or(Bad::Body(kind))?,
            },
            A_DATA => Answer::Data(body.to_vec()),
            A_WELCOME => {
                if body.len() != 8 {
                    return Err(Bad::Body(kind));
                }
                Answer::Welcome {
                    process: u64_at(body, 0).ok_or(Bad::Body(kind))?,
                }
            }
            A_DIGESTS => {
                if body.is_empty() || body.len() % DIGEST != 0 {
                    return Err(Bad::Body(kind));
                }
                Answer::Digests(body.as_chunks::<DIGEST>().0.to_vec())
            }
            other => return Err(Bad::Kind(other)),
        };
        Ok((answer, used))
    }
}

/// The bytes of a frame's body, from its five-byte header, so a reader
/// reads no more than the kind allows.
pub fn body_length(header: &[u8]) -> Result<usize, Bad> {
    let kind = *header.first().ok_or(Bad::Short)?;
    let max = limit(kind).ok_or(Bad::Kind(kind))?;
    let length = u32_at(header, 1).ok_or(Bad::Short)?;
    if length > max {
        return Err(Bad::TooLong { kind, length });
    }
    usize::try_from(length).map_err(|_| Bad::TooLong { kind, length })
}

/// The bytes of a frame's header.
pub const HEADER_BYTES: usize = HEADER;

/// The kind, the body and the bytes used, once the header's length has been
/// checked against the kind's limit.
fn split(bytes: &[u8], limit: impl Fn(u8) -> Option<u32>) -> Result<(u8, &[u8], usize), Bad> {
    let kind = *bytes.first().ok_or(Bad::Short)?;
    let max = limit(kind).ok_or(Bad::Kind(kind))?;
    let length = u32_at(bytes, 1).ok_or(Bad::Short)?;
    if length > max {
        return Err(Bad::TooLong { kind, length });
    }
    let end =
        HEADER.checked_add(usize::try_from(length).map_err(|_| Bad::TooLong { kind, length })?);
    let end = end.ok_or(Bad::TooLong { kind, length })?;
    let body = bytes.get(HEADER..end).ok_or(Bad::Short)?;
    Ok((kind, body, end))
}

fn within(offset: u64, n: u64, length: Option<u64>) -> Result<(), Bad> {
    let end = offset.checked_add(n).ok_or(Bad::PastEnd)?;
    match length {
        Some(length) if end > length => Err(Bad::PastEnd),
        _ => Ok(()),
    }
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_be_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_be_bytes(bytes.get(at..end)?.try_into().ok()?))
}

#[cfg(test)]
mod tests;
