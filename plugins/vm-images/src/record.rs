//! What a fetch needs of an image's record, as text on a descriptor for
//! `nl-backup`'s `image-fetch`: the id, the image's length, which blocks are
//! present (base64), and the object's parts.

#[cfg(test)]
mod tests;

use crate::parts::{PART, Parts};
use crate::present::{Present, object_len};
use crate::{Entry, ImageId};

/// An image's id, length and blocks, and its object's parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: ImageId,
    pub length: u64,
    pub present: Present,
    pub object: Parts,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, with padding.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for (k, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if k <= chunk.len() {
                let six = usize::try_from(n >> shift & 63).unwrap_or(0);
                out.push(char::from(B64.get(six).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The six bits that a character of base64 stands for. A lookup, since a
/// workload that reads an image's record may compute only so much.
fn six(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => c.checked_sub(b'A'),
        b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26),
        b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// [`base64`] read back; refused unless canonical.
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let t = text.as_bytes();
    let (quads, rest) = t.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(quads.len().saturating_mul(3));
    for (q, quad) in quads.iter().enumerate() {
        let last = q.checked_add(1) == Some(quads.len());
        let pad = quad.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let keep = 4usize.saturating_sub(pad);
        let mut n = 0u32;
        for (k, c) in quad.iter().enumerate() {
            let v = if k >= keep { 0 } else { u32::from(six(*c)?) };
            n = n << 6 | v;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(bytes.get(1..keep)?);
    }
    (base64(&out) == text).then_some(out)
}

impl Entry {
    /// What a fetch needs of it.
    pub fn record(&self) -> Record {
        let length = object_len(self.length, &self.present);
        Record {
            id: self.id,
            length: self.length,
            present: self.present.clone(),
            object: Parts {
                length,
                part: PART,
                parts: self.parts.clone(),
            },
        }
    }
}

impl Record {
    /// The object's parts fit the image's present blocks.
    pub fn check(&self) -> bool {
        self.object.check() && self.object.length == object_len(self.length, &self.present)
    }

    pub fn to_text(&self) -> String {
        format!(
            "id {}\nlength {}\npresent {}\n{}",
            self.id,
            self.length,
            base64(self.present.bits()),
            self.object.to_text()
        )
    }

    pub fn from_text(text: &str) -> Option<Self> {
        let mut it = text.splitn(4, '\n');
        let mut field = |name: &str| it.next()?.strip_prefix(name)?.strip_prefix(' ');
        let id = ImageId::parse(field("id")?)?;
        let length: u64 = field("length")?.parse().ok()?;
        let present = Present::from_bits(unbase64(field("present")?)?, length)?;
        let object = Parts::from_text(it.next()?)?;
        let r = Self {
            id,
            length,
            present,
            object,
        };
        r.check().then_some(r)
    }
}
