//! Numbers in network order, read and written with every length checked.

use crate::Fail;

/// What is left to read of a message.
#[derive(Debug, Clone, Copy)]
pub struct In<'a>(pub &'a [u8]);

/// The box sent something that isn't what the protocol says.
pub fn garbled(what: &str) -> Fail {
    Fail::Away(format!("it answered what isn't {what}"))
}

impl<'a> In<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Fail> {
        let (head, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| garbled("a whole message"))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Fail> {
        self.take(N)?
            .try_into()
            .map_err(|_| garbled("a whole message"))
    }

    pub fn u8(&mut self) -> Result<u8, Fail> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub fn u16(&mut self) -> Result<u16, Fail> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, Fail> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, Fail> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// XDR's bytes with their length before them, filled up to 4.
    pub fn opaque(&mut self, most: usize) -> Result<&'a [u8], Fail> {
        let n = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        if n > most {
            return Err(garbled("within its length"));
        }
        let data = self.take(n)?;
        self.take(filling(n))?;
        Ok(data)
    }
}

/// How many bytes fill `n` up to a multiple of 4.
pub fn filling(n: usize) -> usize {
    n.wrapping_neg() & 3
}

/// A message being written.
#[derive(Debug, Clone, Default)]
pub struct Out(pub Vec<u8>);

impl Out {
    #[must_use]
    pub fn u32(mut self, n: u32) -> Self {
        self.0.extend_from_slice(&n.to_be_bytes());
        self
    }

    #[must_use]
    pub fn u64(mut self, n: u64) -> Self {
        self.0.extend_from_slice(&n.to_be_bytes());
        self
    }

    #[must_use]
    pub fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }

    #[must_use]
    pub fn opaque(self, b: &[u8]) -> Self {
        let n = u32::try_from(b.len()).unwrap_or(u32::MAX);
        let mut out = self.u32(n).bytes(b);
        let filled = out.0.len().saturating_add(filling(b.len()));
        out.0.resize(filled, 0);
        out
    }
}
