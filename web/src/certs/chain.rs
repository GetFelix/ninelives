//! A certificate and those above it, as the authority sent them, checked
//! before a browser ever sees them.

use ninelives_join::der::{self, Cert, EKU_SERVER, San};

use super::Error;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";
/// The authorities send two or three.
const MAX_CERTIFICATES: usize = 6;

/// What is told about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// Seconds since the Unix epoch.
    pub not_before: u64,
    pub not_after: u64,
}

/// The certificates in PEM text, in their order.
pub fn read(pem: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let bad = Error::Certificate("it isn't a chain in PEM");
    let mut rest = std::str::from_utf8(pem).map_err(|_| bad.clone())?.trim();
    let mut certificates = Vec::new();
    while !rest.is_empty() {
        let block = rest.strip_prefix(BEGIN).ok_or(bad.clone())?;
        let (text, after) = block.split_once(END).ok_or(bad.clone())?;
        certificates.push(base64(text).ok_or(bad.clone())?);
        rest = after.trim_start();
        if certificates.len() > MAX_CERTIFICATES {
            return Err(Error::Certificate("its chain is too long"));
        }
    }
    if certificates.is_empty() {
        return Err(bad);
    }
    Ok(certificates)
}

/// Whether a chain can serve `host` with the key of `spki` at `now`: the first
/// is for that name alone, for that key, for a server and valid now, and each
/// one is signed under the name of the next. The signatures themselves are the
/// browser's to check, against roots this machine doesn't choose.
pub fn check(chain: &[Vec<u8>], host: &str, spki: &[u8], now: u64) -> Result<Facts, Error> {
    let no = |what| Err(Error::Certificate(what));
    let chain: Result<Vec<Cert<'_>>, _> = chain.iter().map(|c| der::parse(c)).collect();
    let Ok(chain) = chain else {
        return no("one of its chain can't be read");
    };
    let Some(leaf) = chain.first() else {
        return no("there is none");
    };
    if leaf.spki != spki {
        return no("it is for another key");
    }
    if der::sans(leaf) != Ok(vec![San::Dns(host.as_bytes())]) {
        return no("it is for another name");
    }
    let server = leaf.ekus.as_ref().is_none_or(|e| e.contains(&EKU_SERVER));
    if leaf.ca == Some(true) || !server {
        return no("it isn't one for a server");
    }
    if now < leaf.not_before {
        return no("it isn't valid yet: is the clock right?");
    }
    if now >= leaf.not_after {
        return no("it is no longer valid");
    }
    let linked = chain
        .iter()
        .zip(chain.iter().skip(1))
        .all(|(below, above)| below.issuer == above.subject && above.ca == Some(true));
    if !linked {
        return no("its chain has a gap");
    }
    Ok(Facts {
        not_before: leaf.not_before,
        not_after: leaf.not_after,
    })
}

/// Standard base64 with padding, over any number of lines.
pub(super) fn base64(text: &str) -> Option<Vec<u8>> {
    let text: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let padding = text.iter().rev().take_while(|&&b| b == b'=').count();
    let letters = text.get(..text.len().checked_sub(padding)?)?;
    if !text.len().is_multiple_of(4) || padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(letters.len());
    for group in letters.chunks(4) {
        let mut bits = 0u32;
        for i in 0..4 {
            let value = match group.get(i) {
                Some(b @ b'A'..=b'Z') => b.checked_sub(b'A')?,
                Some(b @ b'a'..=b'z') => b.checked_sub(b'a')?.checked_add(26)?,
                Some(b @ b'0'..=b'9') => b.checked_sub(b'0')?.checked_add(52)?,
                Some(b'+') => 62,
                Some(b'/') => 63,
                Some(_) => return None,
                None => 0,
            };
            bits = bits.checked_mul(64)?.checked_add(u32::from(value))?;
        }
        let [_, bytes @ ..] = bits.to_be_bytes();
        out.extend_from_slice(bytes.get(..group.len().checked_sub(1)?)?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_is_read_from_its_text() {
        let one = |body: &str| format!("{BEGIN}\n{body}\n{END}\n");
        let two = format!("\n{}\r\n\n{}", one("aGVsbG8h"), one("aGVs\nbG8="));
        assert_eq!(
            read(two.as_bytes()),
            Ok(vec![b"hello!".to_vec(), b"hello".to_vec()])
        );
        for bad in [
            String::new(),
            "x".into(),
            one("aGVsbG8"),
            one("a==="),
            one("aGV*"),
            one("aG=s"),
            format!("{BEGIN}\naGVs"),
            format!("{}x", one("aGVs")),
            "-----BEGIN PRIVATE KEY-----\naGVs\n-----END PRIVATE KEY-----".into(),
            one("aGVs").repeat(MAX_CERTIFICATES + 1),
        ] {
            assert!(read(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }
}
