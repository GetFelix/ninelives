//! The bytes of what this crate keeps, signs and seals: each field with its
//! length before it, so that two different things never have the same bytes.
//! A record is read back only if writing it again gives the same.

/// The longest record.
pub(crate) const MAX: usize = 128 << 10;

/// Why bytes aren't a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unreadable")
    }
}

#[derive(Default)]
pub(crate) struct Out(Vec<u8>);

impl Out {
    /// A record of this kind, in its first format.
    pub(crate) fn new(kind: &str) -> Out {
        let mut out = Out::default();
        out.text(kind).u8(1);
        out
    }

    pub(crate) fn u8(&mut self, n: u8) -> &mut Out {
        self.0.push(n);
        self
    }

    pub(crate) fn u32(&mut self, n: u32) -> &mut Out {
        self.0.extend(n.to_be_bytes());
        self
    }

    pub(crate) fn u64(&mut self, n: u64) -> &mut Out {
        self.0.extend(n.to_be_bytes());
        self
    }

    pub(crate) fn fixed(&mut self, bytes: &[u8]) -> &mut Out {
        self.0.extend_from_slice(bytes);
        self
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Out {
        // Nothing here is near 4 GiB: every reader refuses more than `MAX`.
        self.u32(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        self.fixed(bytes)
    }

    pub(crate) fn text(&mut self, text: &str) -> &mut Out {
        self.bytes(text.as_bytes())
    }

    pub(crate) fn done(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

pub(crate) struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    pub(crate) fn new(raw: &'a [u8], kind: &str) -> Result<In<'a>, Unreadable> {
        match raw.len() <= MAX {
            true => In::long(raw, kind),
            false => Err(Unreadable),
        }
    }

    /// A record of this machine's own, of any length.
    pub(crate) fn long(raw: &'a [u8], kind: &str) -> Result<In<'a>, Unreadable> {
        let mut read = In(raw);
        match (read.text()? == kind, read.u8()?) {
            (true, 1) => Ok(read),
            _ => Err(Unreadable),
        }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Unreadable> {
        let (taken, rest) = self.0.split_at_checked(n).ok_or(Unreadable)?;
        self.0 = rest;
        Ok(taken)
    }

    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Unreadable> {
        self.take(N)?.try_into().map_err(|_| Unreadable)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Unreadable> {
        Ok(u8::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Unreadable> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Unreadable> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Unreadable> {
        let n = usize::try_from(self.u32()?).map_err(|_| Unreadable)?;
        self.take(n)
    }

    pub(crate) fn text(&mut self) -> Result<&'a str, Unreadable> {
        std::str::from_utf8(self.bytes()?).map_err(|_| Unreadable)
    }

    /// 0 or 1.
    pub(crate) fn flag(&mut self) -> Result<bool, Unreadable> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Unreadable),
        }
    }

    /// `min` to `max` of something.
    pub(crate) fn list<T>(
        &mut self,
        (min, max): (u32, u32),
        mut item: impl FnMut(&mut In<'a>) -> Result<T, Unreadable>,
    ) -> Result<Vec<T>, Unreadable> {
        let n = self.u32()?;
        if !(min..=max).contains(&n) {
            return Err(Unreadable);
        }
        (0..n).map(|_| item(self)).collect()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn end(self) -> Result<(), Unreadable> {
        match self.0 {
            [] => Ok(()),
            _ => Err(Unreadable),
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Lowercase only, so that a hash is written in one way.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: &u8| match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a')?.checked_add(10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let pair = |[a, b]: &[u8; 2]| digit(a)?.checked_mul(16)?.checked_add(digit(b)?);
    match rest {
        [] => pairs.iter().map(pair).collect(),
        _ => None,
    }
}
