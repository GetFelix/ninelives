//! Paths, segments and principals written as segments (names.md, "Paths").

/// The longest path, in bytes.
pub(crate) const MAX_PATH: usize = 255;
/// The most segments in a path.
pub(crate) const MAX_SEGMENTS: usize = 16;
/// The longest segment, in bytes.
pub(crate) const MAX_SEGMENT: usize = 64;

/// Top-level segments no one can bind, in any view. `proc`, `stream` and
/// `sys` are fx's computed paths; `vm`, `vol`, `net`, `node`, `app`, `lib`
/// and `web` are the computed paths #505/#548 add, reserved before the first
/// name is stored so none is ever shadowed (N1).
pub const BUILT_IN: [&str; 10] = [
    "proc", "stream", "sys", "vm", "vol", "net", "node", "app", "lib", "web",
];

/// The top-level segment of principals' own subtrees, `/u/<principal>/...`.
pub(crate) const USERS: &str = "u";

/// A path a request names, checked: `/` and 1 to 16 segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path<'a> {
    pub(crate) text: &'a str,
    pub(crate) segments: Vec<&'a str>,
}

impl<'a> Path<'a> {
    /// Checks `text` as a name's path. A trailing `/` names a directory,
    /// and no directory is bound (decided 2026-12-23).
    pub(crate) fn parse(text: &'a str) -> Result<Path<'a>, String> {
        if text.len() > MAX_PATH {
            return Err(format!(
                "a path is at most {MAX_PATH} bytes, not {}",
                text.len()
            ));
        }
        let Some(rest) = text.strip_prefix('/') else {
            return Err("a path starts with /".to_owned());
        };
        if rest.is_empty() || rest.ends_with('/') {
            return Err("a name is a path to a name, not a directory: no trailing /".to_owned());
        }
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() > MAX_SEGMENTS {
            return Err(format!(
                "a path has 1 to {MAX_SEGMENTS} segments, not {}",
                segments.len()
            ));
        }
        if let Some(bad) = segments.iter().find(|s| !valid_segment(s)) {
            return Err(format!(
                "segment {bad:?} is not 1 to {MAX_SEGMENT} bytes of a-z, 0-9, '-', '_' and '.', or is . or .."
            ));
        }
        Ok(Path { text, segments })
    }

    /// The first segment.
    pub(crate) fn top(&self) -> &'a str {
        self.segments.first().copied().unwrap_or_default()
    }
}

/// Checks `text` as the path of a name, as a request's path is checked:
/// `/` and 1 to 16 segments, at most 255 bytes, no trailing `/`.
pub fn check_name(text: &str) -> Result<(), String> {
    Path::parse(text).map(|_| ())
}

/// Checks `text` as a directory: `/`, or a name's path and a trailing `/`.
pub fn check_dir(text: &str) -> Result<(), String> {
    if text == "/" {
        return Ok(());
    }
    let Some(name) = text.strip_suffix('/') else {
        return Err("a directory is / or a path that ends with /".to_owned());
    };
    check_name(name)
}

/// Whether `segment` is a path segment: 1 to 64 bytes of `a-z`, `0-9`, `-`,
/// `_` and `.`, and not `.` or `..`.
pub(crate) fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_SEGMENT
        && segment != "."
        && segment != ".."
        && segment.bytes().all(|b| literal(b) || b == b'_')
}

/// A byte a principal's segment writes as itself.
fn literal(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// `principal` written as a segment: each byte of `a-z`, `0-9`, `-` and `.`
/// as itself, every other byte, `_` included, as `_` and two lowercase hex
/// digits. `None` when that is no segment (empty, longer than 64 bytes, `.`
/// or `..`): such a principal has no `/u/` subtree and no view of its own.
pub fn segment_of(principal: &str) -> Option<String> {
    let mut out = String::with_capacity(principal.len());
    for b in principal.bytes() {
        if literal(b) {
            out.push(char::from(b));
        } else {
            out.push('_');
            out.push(char::from(hex_digit(b >> 4)));
            out.push(char::from(hex_digit(b & 0x0f)));
        }
    }
    valid_segment(&out).then_some(out)
}

fn hex_digit(nibble: u8) -> u8 {
    HEX.get(usize::from(nibble)).copied().unwrap_or(b'0')
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => digit.checked_sub(b'a').and_then(|d| d.checked_add(10)),
        _ => None,
    }
}

/// The principal `segment` writes, the inverse of [`segment_of`]. `None` for
/// a segment that does not decode: a `_` not followed by two lowercase hex
/// digits, an escape of a byte that is written as itself (which would let
/// two segments name one principal), or bytes that are not UTF-8.
pub fn principal_of(segment: &str) -> Option<String> {
    if !valid_segment(segment) {
        return None;
    }
    let mut bytes = Vec::with_capacity(segment.len());
    let mut rest = segment.bytes();
    while let Some(b) = rest.next() {
        if b != b'_' {
            bytes.push(b);
            continue;
        }
        let high = hex_value(rest.next()?)?;
        let low = hex_value(rest.next()?)?;
        let byte = (high << 4) | low;
        if literal(byte) {
            return None;
        }
        bytes.push(byte);
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests;
