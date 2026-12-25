//! A bounded tar reader for container layers: ustar, pax and GNU headers,
//! as Docker, BuildKit and the registries' tools write them. It reads only
//! what flattening needs, refuses kinds it does not know, and never trusts
//! a number it has not checked against its limits.

#[cfg(test)]
mod tests;

use std::fmt;
use std::io::{self, Read};

const BLOCK: usize = 512;
/// The longest path or link target taken, from any header.
pub(crate) const MAX_PATH: usize = 4096;
/// The largest pax header block.
const MAX_PAX: u64 = 1 << 20;

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    HardLink,
    Symlink,
    Char,
    Block,
    Dir,
    Fifo,
}

/// One entry's header, with the pax and GNU long names applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) path: Vec<u8>,
    pub(crate) kind: Kind,
    /// Permission bits, set-id and sticky included.
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// Whole seconds since the epoch.
    pub(crate) mtime: u64,
    pub(crate) link: Vec<u8>,
    /// The bytes of a file's data that follow the header.
    pub(crate) size: u64,
    /// The entry had file capabilities (`security.capability`), which
    /// flattening does not carry over.
    pub(crate) capabilities: bool,
}

#[derive(Debug)]
pub enum TarError {
    /// A header whose checksum, numbers or names do not hold.
    Header(&'static str),
    /// A kind of entry flattening does not take (sparse files, volume
    /// headers and the like), by its type byte.
    Kind(u8),
    /// The archive ended inside an entry.
    Short,
    Io(io::Error),
}

impl fmt::Display for TarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(why) => write!(f, "tar header: {why}"),
            Self::Kind(t) => write!(f, "tar entry of type {:?} is not taken", char::from(*t)),
            Self::Short => f.write_str("the tar archive ends inside an entry"),
            Self::Io(e) => write!(f, "reading the layer: {e}"),
        }
    }
}

impl From<io::Error> for TarError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Values a pax or GNU header gives the next entry.
#[derive(Default)]
struct Pending {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u64>,
    capabilities: bool,
}

pub(crate) struct Reader<R> {
    r: R,
    /// Data bytes of the current entry not yet read, and its padding.
    left: u64,
    pad: u64,
    done: bool,
}

impl<R: Read> Reader<R> {
    pub(crate) fn new(r: R) -> Self {
        Self {
            r,
            left: 0,
            pad: 0,
            done: false,
        }
    }

    /// The next entry, or `None` at the archive's end. Whatever is left of
    /// the entry before is skipped.
    pub(crate) fn next(&mut self) -> Result<Option<Entry>, TarError> {
        self.skip()?;
        if self.done {
            return Ok(None);
        }
        let mut pending = Pending::default();
        loop {
            let mut h = [0u8; BLOCK];
            if !self.block(&mut h)? {
                // An archive that stops at a block boundary with no end
                // marker, as some tools leave it.
                return self.end(pending);
            }
            if h.iter().all(|b| *b == 0) {
                return self.end(pending);
            }
            check_sum(&h)?;
            let flag = h.get(156).copied().unwrap_or(0);
            let header_size = number(field(&h, 124, 12)?)?;
            let size = match flag {
                b'x' | b'g' | b'L' | b'K' => header_size,
                _ => pending.size.unwrap_or(header_size),
            };
            match flag {
                b'x' | b'g' => {
                    let body = self.body(size, MAX_PAX)?;
                    // A global header's values would apply to every
                    // entry after it; nothing that builds layers writes
                    // one that matters here, so its values are not taken.
                    if flag == b'x' {
                        pax(&body, &mut pending)?;
                    }
                }
                b'L' => pending.path = Some(name(&self.body(size, MAX_PATH as u64)?)),
                b'K' => pending.link = Some(name(&self.body(size, MAX_PATH as u64)?)),
                _ => return self.entry(&h, flag, size, pending).map(Some),
            }
        }
    }

    fn end(&mut self, pending: Pending) -> Result<Option<Entry>, TarError> {
        if pending.path.is_some() || pending.link.is_some() || pending.size.is_some() {
            return Err(TarError::Short);
        }
        self.done = true;
        Ok(None)
    }

    fn entry(
        &mut self,
        h: &[u8; BLOCK],
        flag: u8,
        size: u64,
        pending: Pending,
    ) -> Result<Entry, TarError> {
        let kind = match flag {
            b'0' | 0 | b'7' => Kind::File,
            b'1' => Kind::HardLink,
            b'2' => Kind::Symlink,
            b'3' => Kind::Char,
            b'4' => Kind::Block,
            b'5' => Kind::Dir,
            b'6' => Kind::Fifo,
            other => return Err(TarError::Kind(other)),
        };
        let ustar = field(h, 257, 6)? == b"ustar\0";
        let path = match pending.path {
            Some(p) => p,
            None => {
                let base = name(field(h, 0, 100)?);
                let prefix = if ustar {
                    name(field(h, 345, 155)?)
                } else {
                    Vec::new()
                };
                if prefix.is_empty() {
                    base
                } else {
                    let mut p = prefix;
                    p.push(b'/');
                    p.extend_from_slice(&base);
                    p
                }
            }
        };
        let link = pending
            .link
            .unwrap_or_else(|| name(field(h, 157, 100).unwrap_or(&[])));
        if path.len() > MAX_PATH || link.len() > MAX_PATH {
            return Err(TarError::Header("a name is too long"));
        }
        let mode = u32::try_from(number(field(h, 100, 8)?)? & 0o7777)
            .map_err(|_| TarError::Header("mode"))?;
        let uid = match pending.uid {
            Some(u) => u,
            None => {
                u32::try_from(number(field(h, 108, 8)?)?).map_err(|_| TarError::Header("uid"))?
            }
        };
        let gid = match pending.gid {
            Some(g) => g,
            None => {
                u32::try_from(number(field(h, 116, 8)?)?).map_err(|_| TarError::Header("gid"))?
            }
        };
        let mtime = match pending.mtime {
            Some(t) => t,
            None => number(field(h, 136, 12)?)?,
        };
        // Only a file carries data. Every other kind is a header alone,
        // whatever its size field says, as Go's archive/tar (which Docker and
        // BuildKit write with) reads it.
        let data = match kind {
            Kind::File => size,
            _ => 0,
        };
        self.left = data;
        self.pad = padding(data);
        Ok(Entry {
            path,
            kind,
            mode,
            uid,
            gid,
            mtime,
            link,
            size: data,
            capabilities: pending.capabilities,
        })
    }

    /// The current file's data, all of it: `out` is called with each piece
    /// in order.
    pub(crate) fn data(
        &mut self,
        out: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<(), TarError> {
        let mut buf = vec![0u8; 64 * 1024];
        while self.left > 0 {
            let want = usize::try_from(self.left.min(buf.len() as u64)).unwrap_or(buf.len());
            let piece = buf.get_mut(..want).ok_or(TarError::Short)?;
            self.r.read_exact(piece).map_err(short)?;
            out(piece)?;
            self.left = self.left.saturating_sub(want as u64);
        }
        Ok(())
    }

    /// Reads to the end of the stream, so a hash over it covers every byte.
    pub(crate) fn drain(mut self) -> Result<R, TarError> {
        self.skip()?;
        io::copy(&mut self.r, &mut io::sink())?;
        Ok(self.r)
    }

    fn skip(&mut self) -> Result<(), TarError> {
        let n = self.left.checked_add(self.pad).ok_or(TarError::Short)?;
        let got = io::copy(&mut (&mut self.r).take(n), &mut io::sink())?;
        if got != n {
            return Err(TarError::Short);
        }
        self.left = 0;
        self.pad = 0;
        Ok(())
    }

    /// A header block, or `false` at a clean end of the stream.
    fn block(&mut self, h: &mut [u8; BLOCK]) -> Result<bool, TarError> {
        let mut got = 0usize;
        while got < BLOCK {
            let rest = h.get_mut(got..).ok_or(TarError::Short)?;
            match self.r.read(rest) {
                Ok(0) if got == 0 => return Ok(false),
                Ok(0) => return Err(TarError::Short),
                Ok(n) => got = got.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(true)
    }

    fn body(&mut self, size: u64, max: u64) -> Result<Vec<u8>, TarError> {
        if size > max {
            return Err(TarError::Header("an extended header is too long"));
        }
        let mut body = vec![0u8; usize::try_from(size).map_err(|_| TarError::Header("size"))?];
        self.r.read_exact(&mut body).map_err(short)?;
        let pad = padding(size);
        let got = io::copy(&mut (&mut self.r).take(pad), &mut io::sink())?;
        if got != pad {
            return Err(TarError::Short);
        }
        Ok(body)
    }
}

fn short(e: io::Error) -> TarError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        TarError::Short
    } else {
        TarError::Io(e)
    }
}

fn padding(size: u64) -> u64 {
    let r = size.checked_rem(BLOCK as u64).unwrap_or(0);
    if r == 0 {
        0
    } else {
        (BLOCK as u64).saturating_sub(r)
    }
}

fn field(h: &[u8], at: usize, len: usize) -> Result<&[u8], TarError> {
    h.get(at..at.saturating_add(len))
        .ok_or(TarError::Header("short"))
}

/// A name field: up to its first NUL.
fn name(f: &[u8]) -> Vec<u8> {
    let end = f.iter().position(|b| *b == 0).unwrap_or(f.len());
    f.get(..end).unwrap_or(&[]).to_vec()
}

/// An octal number, spaces and NULs around it, or GNU's base-256 form for
/// numbers that do not fit (first byte's top bit set, positive only).
fn number(f: &[u8]) -> Result<u64, TarError> {
    if let Some((&first, rest)) = f.split_first()
        && first & 0x80 != 0
    {
        if first & 0x40 != 0 {
            return Err(TarError::Header("a negative number"));
        }
        let mut n = u64::from(first & 0x3f);
        for b in rest {
            n = n
                .checked_mul(256)
                .and_then(|n| n.checked_add(u64::from(*b)))
                .ok_or(TarError::Header("a number too large"))?;
        }
        return Ok(n);
    }
    let mut n = 0u64;
    let mut seen = false;
    let mut ended = false;
    for b in f {
        match b {
            b'0'..=b'7' if !ended => {
                seen = true;
                n = n
                    .checked_mul(8)
                    .and_then(|n| n.checked_add(u64::from(b.saturating_sub(b'0'))))
                    .ok_or(TarError::Header("a number too large"))?;
            }
            b' ' | 0 => ended = seen,
            _ => return Err(TarError::Header("a number that is not octal")),
        }
    }
    Ok(n)
}

fn check_sum(h: &[u8; BLOCK]) -> Result<(), TarError> {
    let want = number(field(h, 148, 8)?)?;
    let mut unsigned = 0u64;
    let mut signed = 0i64;
    for (i, b) in h.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { *b };
        unsigned = unsigned.saturating_add(u64::from(b));
        signed = signed.saturating_add(i64::from(b as i8));
    }
    if want == unsigned || i64::try_from(want).is_ok_and(|w| w == signed) {
        Ok(())
    } else {
        Err(TarError::Header("checksum"))
    }
}

/// pax records, `<length> <key>=<value>\n` each.
fn pax(mut body: &[u8], p: &mut Pending) -> Result<(), TarError> {
    while !body.is_empty() {
        let space = body
            .iter()
            .position(|b| *b == b' ')
            .ok_or(TarError::Header("pax record"))?;
        let len_text = std::str::from_utf8(body.get(..space).unwrap_or(&[]))
            .map_err(|_| TarError::Header("pax record"))?;
        let len: usize = len_text
            .parse()
            .map_err(|_| TarError::Header("pax record"))?;
        let record = body.get(..len).ok_or(TarError::Header("pax record"))?;
        body = body.get(len..).unwrap_or(&[]);
        let kv = record
            .get(space.saturating_add(1)..len.saturating_sub(1))
            .ok_or(TarError::Header("pax record"))?;
        if record.last() != Some(&b'\n') {
            return Err(TarError::Header("pax record"));
        }
        let eq = kv
            .iter()
            .position(|b| *b == b'=')
            .ok_or(TarError::Header("pax record"))?;
        let key = kv.get(..eq).unwrap_or(&[]);
        let value = kv.get(eq.saturating_add(1)..).unwrap_or(&[]);
        match key {
            b"path" => p.path = Some(value.to_vec()),
            b"linkpath" => p.link = Some(value.to_vec()),
            b"size" => p.size = Some(decimal(value)?),
            b"uid" => {
                p.uid = Some(u32::try_from(decimal(value)?).map_err(|_| TarError::Header("uid"))?)
            }
            b"gid" => {
                p.gid = Some(u32::try_from(decimal(value)?).map_err(|_| TarError::Header("gid"))?)
            }
            b"mtime" => {
                // Seconds, maybe with a fraction, which is dropped.
                let whole = value.split(|b| *b == b'.').next().unwrap_or(&[]);
                p.mtime = Some(decimal(whole)?);
            }
            b"SCHILY.xattr.security.capability" => p.capabilities = true,
            // Its data is a map and the parts that are not zeros.
            _ if key.starts_with(b"GNU.sparse.") => return Err(TarError::Kind(b'S')),
            _ => {}
        }
    }
    Ok(())
}

fn decimal(v: &[u8]) -> Result<u64, TarError> {
    std::str::from_utf8(v)
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or(TarError::Header("a pax number"))
}
