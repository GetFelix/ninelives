//! A volume's record: the fence epoch it last saw, its committed length,
//! whether it was deleted, and the keys of its recent steps. Plain lines, so
//! a person can read one on the machine, parsed strictly.

use std::collections::VecDeque;
use std::fmt;

use crate::id::Key;

/// How many step keys a record keeps. A step whose key has dropped out is
/// checked against the record's state instead, and every action is
/// idempotent against that state, so the window only saves work.
pub const MAX_KEYS: usize = 64;

/// One volume's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The highest fence epoch a step on this volume carried.
    pub epoch: u64,
    /// The volume's committed length in bytes; 0 once deleted.
    pub length: u64,
    /// Deleted volumes keep their record, so a late step on the id is refused.
    pub deleted: bool,
    /// Recent step keys, oldest first.
    pub keys: VecDeque<Key>,
}

/// Why a record did not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordError(pub String);

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "volume record: {}", self.0)
    }
}

impl std::error::Error for RecordError {}

impl Record {
    /// Adds a key, dropping the oldest past [`MAX_KEYS`].
    pub fn remember(&mut self, key: Key) {
        if self.keys.contains(&key) {
            return;
        }
        self.keys.push_back(key);
        while self.keys.len() > MAX_KEYS {
            self.keys.pop_front();
        }
    }

    /// The record's text.
    pub fn encode(&self) -> String {
        let mut s = format!(
            "epoch {}\nlength {}\ndeleted {}\n",
            self.epoch,
            self.length,
            if self.deleted { "yes" } else { "no" }
        );
        for k in &self.keys {
            s.push_str("key ");
            s.push_str(&k.hex());
            s.push('\n');
        }
        s
    }

    /// Parses what [`Record::encode`] wrote, and nothing else.
    pub fn decode(text: &str) -> Result<Self, RecordError> {
        let bad = |what: &str| RecordError(what.to_owned());
        let mut lines = text.lines();
        let mut field = |name: &str| -> Result<&str, RecordError> {
            let line = lines
                .next()
                .ok_or_else(|| bad(&format!("missing {name}")))?;
            line.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix(' '))
                .ok_or_else(|| bad(&format!("expected {name}")))
        };
        let epoch = field("epoch")?
            .parse()
            .map_err(|_| bad("epoch is not a number"))?;
        let length = field("length")?
            .parse()
            .map_err(|_| bad("length is not a number"))?;
        let deleted = match field("deleted")? {
            "yes" => true,
            "no" => false,
            _ => return Err(bad("deleted is not yes or no")),
        };
        let mut keys = VecDeque::new();
        for line in lines {
            let hex = line
                .strip_prefix("key ")
                .ok_or_else(|| bad("expected key"))?;
            keys.push_back(Key::from_hex(hex).map_err(|e| bad(&format!("key: {e}")))?);
        }
        if keys.len() > MAX_KEYS {
            return Err(bad("too many keys"));
        }
        if deleted && length != 0 {
            return Err(bad("a deleted volume with a length"));
        }
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(bad("no final newline"));
        }
        let record = Self {
            epoch,
            length,
            deleted,
            keys,
        };
        // One text for one record: no `+5`, `05` or carriage returns.
        if record.encode() != text {
            return Err(bad("not as the store writes it"));
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests;
