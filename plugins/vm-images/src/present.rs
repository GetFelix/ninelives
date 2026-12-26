//! Which of an image's blocks hold data, and where each is in the object
//! (vm-images.md, "Encryption"). It needs no cryptography, so the workload that
//! keeps the records has it too.

use std::fmt;

/// A block of the image: 1 MiB.
pub const BLOCK: u64 = 1 << 20;
/// What sealing adds to a block.
pub const TAG: u64 = 16;

/// Which blocks of an image hold data: one bit each, block 0 the low bit of
/// byte 0.
#[derive(Clone, PartialEq, Eq)]
pub struct Present {
    bits: Vec<u8>,
    blocks: u64,
    /// How many present blocks come before each 64-block word, so a
    /// block's place in the object is found without a pass.
    before: Vec<u64>,
}

impl fmt::Debug for Present {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Present({} of {} blocks)", self.count(), self.blocks)
    }
}

impl Present {
    /// From the bits, for an image of `length` bytes. Bits past the last
    /// block must be clear.
    pub fn from_bits(bits: Vec<u8>, length: u64) -> Option<Self> {
        let blocks = length.div_ceil(BLOCK);
        if bits.len() as u64 != blocks.div_ceil(8) {
            return None;
        }
        let spare = blocks % 8;
        if spare != 0 && bits.last().is_some_and(|b| b >> spare != 0) {
            return None;
        }
        let mut before = Vec::with_capacity(bits.len().div_ceil(8));
        let mut n = 0u64;
        for word in bits.chunks(8) {
            before.push(n);
            n = n.saturating_add(word.iter().map(|b| u64::from(b.count_ones())).sum::<u64>());
        }
        Some(Self {
            bits,
            blocks,
            before,
        })
    }

    pub fn bits(&self) -> &[u8] {
        &self.bits
    }

    /// The image's blocks, present or not.
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// Whether block `i` holds data.
    pub fn has(&self, i: u64) -> bool {
        usize::try_from(i / 8)
            .ok()
            .and_then(|byte| self.bits.get(byte))
            .is_some_and(|b| b >> (i % 8) & 1 == 1)
    }

    /// How many blocks are present.
    pub fn count(&self) -> u64 {
        self.bits.iter().map(|b| u64::from(b.count_ones())).sum()
    }

    /// How many present blocks come before block `i`.
    pub fn rank(&self, i: u64) -> u64 {
        let word = i / 64;
        let base = usize::try_from(word)
            .ok()
            .and_then(|w| self.before.get(w))
            .copied()
            .unwrap_or_else(|| self.count());
        let from = word.saturating_mul(64);
        base.saturating_add((from..i).filter(|b| self.has(*b)).count() as u64)
    }
}

/// The length of block `i` of an image of `length` bytes.
pub fn block_len(length: u64, i: u64) -> u64 {
    let start = i.saturating_mul(BLOCK);
    length.saturating_sub(start).min(BLOCK)
}

/// Where each present block's sealed bytes start in the object, and its
/// length there; and the object's length.
pub fn object_len(length: u64, present: &Present) -> u64 {
    let blocks = present.blocks();
    let last_present = blocks.checked_sub(1).is_some_and(|l| present.has(l));
    let whole = if last_present {
        present.count().saturating_sub(1)
    } else {
        present.count()
    };
    let mut n = whole.saturating_mul(BLOCK + TAG);
    if last_present {
        n = n
            .saturating_add(block_len(length, blocks.saturating_sub(1)))
            .saturating_add(TAG);
    }
    n
}

/// Where block `i`'s sealed bytes start in the object.
pub fn object_offset(present: &Present, i: u64) -> u64 {
    present.rank(i).saturating_mul(BLOCK + TAG)
}
