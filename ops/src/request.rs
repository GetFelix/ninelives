//! A `sys.nodeops` request as text (nl-ops.md, "Interfaces"): seven lines in
//! a fixed order, canonical, at most [`MAX_LEN`] bytes.

use std::fmt;

/// The longest record `nl-ops` reads; a longer one is ignored unread (O4).
pub const MAX_LEN: usize = 1024;

/// The record's first line.
pub const SCHEMA: &str = "ninelives:node/op@1";

/// The longest node id, as the join checks it.
const MAX_NODE_ID: usize = 63;

/// The longest `by`.
const MAX_BY: usize = 256;

/// What a request asks for. Only these two are `nl-ops`'s; the stream's
/// other kinds are the BMC or hypervisor driver's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Reboot,
    PowerOff,
}

impl Kind {
    /// The record's spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Reboot => "reboot",
            Kind::PowerOff => "poweroff",
        }
    }

    /// The byte the init's request FIFO takes for it (init.md, "Signals and
    /// stop requests"). O5: these two and no other.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Kind::Reboot => b'r',
            Kind::PowerOff => b'p',
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "reboot" => Some(Kind::Reboot),
            "poweroff" => Some(Kind::PowerOff),
            _ => None,
        }
    }
}

/// A kernel boot id, as `/proc/sys/kernel/random/boot_id` prints it: 36
/// lowercase characters, hex with dashes at 8, 13, 18 and 23.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BootId(String);

impl BootId {
    /// Checks `s` and keeps it; `None` for any other spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let ok = s.len() == 36
            && s.bytes().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => c == b'-',
                _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
            });
        ok.then(|| Self(s.to_owned()))
    }

    /// The boot id from the kernel's file, which ends in a newline.
    #[must_use]
    pub fn from_proc(text: &str) -> Option<Self> {
        Self::parse(text.strip_suffix('\n')?)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A request id: 32 lowercase hex digits.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestId(String);

impl RequestId {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let ok = s.len() == 32
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        ok.then(|| Self(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub kind: Kind,
    /// The node id it is for.
    pub machine: String,
    /// The boot it is for.
    pub boot: BootId,
    /// Unix seconds after which it is not acted on.
    pub deadline: u64,
    pub request: RequestId,
    /// Who sent it. Shown in the log, never relied on.
    pub by: String,
}

/// Why a record is not a request `nl-ops` acts on. Every one means the
/// record is ignored (O4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParseError {
    /// Over [`MAX_LEN`] bytes.
    TooLong,
    /// Not the seven lines in order, or a field's value is not one of its
    /// spellings.
    Malformed,
    /// Well formed, but another kind (the driver's `power` or `reimage`).
    OtherKind,
    /// Parses, but does not encode back to the same bytes.
    NotCanonical,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ParseError::TooLong => "record over 1 KiB",
            ParseError::Malformed => "not a ninelives:node/op@1 record",
            ParseError::OtherKind => "a kind nl-ops does not act on",
            ParseError::NotCanonical => "record not in its canonical form",
        })
    }
}

/// A node id as the join checks it: one lowercase label.
#[must_use]
pub fn valid_node_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=MAX_NODE_ID).contains(&b.len())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
}

fn valid_by(by: &str) -> bool {
    (1..=MAX_BY).contains(&by.len()) && by.bytes().all(|c| (b' '..=b'~').contains(&c))
}

/// A decimal with no sign and no leading zero, as the record writes one.
fn parse_u64(s: &str) -> Option<u64> {
    if !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

impl Request {
    /// The record's text.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{SCHEMA}\nkind {}\nmachine {}\nboot {}\ndeadline {}\nrequest {}\nby {}\n",
            self.kind.as_str(),
            self.machine,
            self.boot.as_str(),
            self.deadline,
            self.request.as_str(),
            self.by,
        )
    }

    /// Reads one record, and only what [`Request::encode`] writes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() > MAX_LEN {
            return Err(ParseError::TooLong);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ParseError::Malformed)?;
        let body = text.strip_suffix('\n').ok_or(ParseError::Malformed)?;
        let mut lines = body.split('\n');
        if lines.next() != Some(SCHEMA) {
            return Err(ParseError::Malformed);
        }
        let mut field = |key: &str| -> Result<&str, ParseError> {
            lines
                .next()
                .and_then(|line| line.split_once(' '))
                .filter(|(k, _)| *k == key)
                .map(|(_, v)| v)
                .ok_or(ParseError::Malformed)
        };
        let kind = field("kind")?;
        let machine = field("machine")?;
        let boot = field("boot")?;
        let deadline = field("deadline")?;
        let request = field("request")?;
        let by = field("by")?;
        if lines.next().is_some() {
            return Err(ParseError::Malformed);
        }
        let well_formed_kind = !kind.is_empty() && kind.bytes().all(|c| c.is_ascii_lowercase());
        if !well_formed_kind {
            return Err(ParseError::Malformed);
        }
        let parsed = Self {
            kind: Kind::parse(kind).ok_or(ParseError::OtherKind)?,
            machine: Some(machine)
                .filter(|m| valid_node_id(m))
                .ok_or(ParseError::Malformed)?
                .to_owned(),
            boot: BootId::parse(boot).ok_or(ParseError::Malformed)?,
            deadline: parse_u64(deadline).ok_or(ParseError::Malformed)?,
            request: RequestId::parse(request).ok_or(ParseError::Malformed)?,
            by: Some(by)
                .filter(|b| valid_by(b))
                .ok_or(ParseError::Malformed)?
                .to_owned(),
        };
        if parsed.encode().as_bytes() != bytes {
            return Err(ParseError::NotCanonical);
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests;
