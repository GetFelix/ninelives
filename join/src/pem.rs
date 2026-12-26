//! PEM, the text form of the files step 9 writes (RFC 7468's strict form):
//! `-----BEGIN <label>-----`, the DER in standard base64 with padding, 64
//! characters a line, `-----END <label>-----`, every line ending in `\n`.
//! Felix reads certificates and PKCS#8 keys in this form.
//!
//! Only one form is read back: [`decode`] takes exactly what [`push`]
//! writes, so a file the join did not write in full does not pass.

use zeroize::Zeroizing;

/// The label of a certificate.
pub const CERTIFICATE: &str = "CERTIFICATE";
/// The label of a PKCS#8 private key.
pub const PRIVATE_KEY: &str = "PRIVATE KEY";

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const LINE: usize = 64;

/// Room for one block of `len` bytes of DER: its base64, a newline per
/// line, and the two boundary lines. Generous, never short, so a key's
/// buffer never grows and leaves a copy behind.
#[must_use]
pub fn capacity(len: usize) -> usize {
    len.saturating_mul(2).saturating_add(96)
}

/// Appends one block holding `der`.
pub fn push(out: &mut Vec<u8>, label: &str, der: &[u8]) {
    boundary(out, "BEGIN", label);
    base64(out, der);
    boundary(out, "END", label);
}

/// Appends `bytes` in standard base64 with padding, 64 characters a line,
/// every line ending in `\n`: a block's body.
pub fn base64(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut column = 0usize;
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 4];
        for (slot, byte) in group.iter_mut().skip(1).zip(chunk) {
            *slot = *byte;
        }
        let n = u32::from_be_bytes(group);
        let chars = [n.wrapping_shr(18), n.wrapping_shr(12), n.wrapping_shr(6), n];
        // One input byte gives two characters, two give three.
        let used = match chunk.len() {
            1 => 2,
            2 => 3,
            _ => 4,
        };
        for (i, c) in chars.into_iter().enumerate() {
            if column == LINE {
                out.push(b'\n');
                column = 0;
            }
            let symbol = if i < used {
                ALPHABET
                    .get(usize::try_from(c & 63).unwrap_or(0))
                    .copied()
                    .unwrap_or(b'A')
            } else {
                b'='
            };
            out.push(symbol);
            column = column.saturating_add(1);
        }
    }
    if column > 0 {
        out.push(b'\n');
    }
}

/// The DER of a file that holds exactly one block with `label`, written
/// as [`push`] writes it. Zeroed when dropped, since a key is read this way.
#[must_use]
pub fn decode(label: &str, text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut begin = Vec::new();
    boundary(&mut begin, "BEGIN", label);
    let mut end = Vec::new();
    boundary(&mut end, "END", label);
    let body = text
        .strip_prefix(begin.as_slice())?
        .strip_suffix(end.as_slice())?;

    let mut der = Zeroizing::new(Vec::with_capacity(body.len()));
    let mut bits = 0u32;
    let mut held = 0u32;
    for &c in body.iter().filter(|&&c| c != b'\n') {
        if c == b'=' {
            break;
        }
        let value = u32::try_from(ALPHABET.iter().position(|&a| a == c)?).ok()?;
        bits = bits.wrapping_shl(6) | value;
        held = held.saturating_add(6);
        if held >= 8 {
            held = held.saturating_sub(8);
            der.push(u8::try_from(bits.wrapping_shr(held) & 0xff).ok()?);
        }
    }
    // One form only: the text must be what `push` writes for this DER,
    // which also rules out stray characters, bad padding and long lines.
    let mut again = Zeroizing::new(Vec::with_capacity(capacity(der.len())));
    push(&mut again, label, &der);
    (again.as_slice() == text).then_some(der)
}

/// The DER of each block in a file of one or more blocks with `label`,
/// each written as [`push`] writes it and nothing between them: a chain,
/// leaf first. `None` for an empty file or anything else.
#[must_use]
pub fn decode_all(label: &str, text: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut end = Vec::new();
    boundary(&mut end, "END", label);
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let at = rest.windows(end.len()).position(|w| w == end.as_slice())?;
        let (block, after) = rest.split_at(at.checked_add(end.len())?);
        out.push(decode(label, block)?.to_vec());
        rest = after;
    }
    (!out.is_empty()).then_some(out)
}

fn boundary(out: &mut Vec<u8>, which: &str, label: &str) {
    out.extend_from_slice(b"-----");
    out.extend_from_slice(which.as_bytes());
    out.push(b' ');
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
}

#[cfg(test)]
mod tests;
