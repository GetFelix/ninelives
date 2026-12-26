//! A volume's record: the fence epoch it last saw, its committed length,
//! whether it was deleted, and the keys of its recent steps. Plain lines, so
//! a person can read one on the machine, parsed strictly.

use std::collections::VecDeque;
use std::fmt;

use crate::id::{Key, VolumeId};

/// How many step keys a record keeps. A step whose key has dropped out is
/// checked against the record's state instead, and every action is
/// idempotent against that state, so the window only saves work.
pub const MAX_KEYS: usize = 64;

/// How many snapshots one volume may keep. Each is a whole copy (0021), so
/// the capacity bounds them long before this does.
pub const MAX_SNAPSHOTS: usize = 16;

/// The mark of a copy made for a try (0035): the volume is promised no room
/// and may be deleted for it. Set when the volume is made and never later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfTry {
    /// The copy the volume is a part of, which ends whole.
    pub copy: VolumeId,
    /// When it ends by itself, in seconds since 1970.
    pub ends: u64,
    /// Ended: the file was emptied to give its room back, or is about to be.
    /// Nobody opens it any more, and all that is left is to delete it.
    pub ended: bool,
}

/// One volume's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The highest fence epoch a step on this volume carried.
    pub epoch: u64,
    /// The volume's committed length in bytes; 0 once deleted.
    pub length: u64,
    /// Deleted volumes keep their record, so a late step on the id is refused.
    pub deleted: bool,
    /// The VM the volume belongs to: it is handed to that VM's QEMU only
    /// (storage-local.md, L2). None until the first VM has a volume that was
    /// made from a snapshot, and until then nobody is handed it.
    pub owner: Option<VolumeId>,
    /// Set on a volume of a copy made for a try.
    pub of_try: Option<OfTry>,
    /// The highest epoch an attach or a detach carried, 0 if none ever did.
    /// Either below it is refused (L3).
    pub attach: u64,
    /// The VM's desired version the volume was last attached for, given back
    /// to a driver that asks what is attached.
    pub version: u64,
    /// Attached at `attach` and not closed since.
    pub attached: bool,
    /// The volume's snapshots, oldest first: each name and the length the
    /// volume had when it was taken. None once deleted.
    pub snapshots: Vec<(VolumeId, u64)>,
    /// The snapshot a roll back is putting in the volume's place. Written
    /// before the file is replaced and cleared after, so while it is set the
    /// file may be the old one or the snapshot, and nobody opens it.
    pub rolling: Option<VolumeId>,
    /// The number of the last roll back that was finished, 0 if none ever was.
    /// Each has a higher one than the last, so one that is asked for again, long
    /// after its key has dropped out, isn't done twice.
    pub rolled: u64,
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
        if let Some(owner) = &self.owner {
            s.push_str(&format!("owner {owner}\n"));
        }
        if let Some(t) = &self.of_try {
            s.push_str(&format!(
                "try {} {} {}\n",
                t.copy,
                t.ends,
                if t.ended { "ended" } else { "runs" }
            ));
        }
        if self.attach > 0 || self.attached {
            s.push_str(&format!(
                "attach {} {} {}\n",
                self.attach,
                self.version,
                if self.attached { "yes" } else { "no" }
            ));
        }
        if self.rolled > 0 {
            s.push_str(&format!("rolled {}\n", self.rolled));
        }
        for (name, length) in &self.snapshots {
            s.push_str(&format!("snapshot {name} {length}\n"));
        }
        if let Some(name) = &self.rolling {
            s.push_str(&format!("rolling {name}\n"));
        }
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
        let mut snapshots: Vec<(VolumeId, u64)> = Vec::new();
        let mut rolling = None;
        let mut keys = VecDeque::new();
        let mut owner = None;
        let mut of_try = None;
        let mut attach = None;
        let mut rolled = None;
        for line in lines {
            let later =
                rolled.is_some() || !snapshots.is_empty() || rolling.is_some() || !keys.is_empty();
            if let Some(name) = line.strip_prefix("owner ") {
                if owner.is_some() || of_try.is_some() || attach.is_some() || later {
                    return Err(bad("a second or late owner"));
                }
                owner = Some(VolumeId::new(name).map_err(|e| bad(&format!("owner: {e}")))?);
                continue;
            }
            if let Some(rest) = line.strip_prefix("try ") {
                if of_try.is_some() || attach.is_some() || later {
                    return Err(bad("a second or late try"));
                }
                let mut fields = rest.splitn(3, ' ');
                let (Some(copy), Some(ends), Some(now)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err(bad("expected a try's copy, end and state"));
                };
                of_try = Some(OfTry {
                    copy: VolumeId::new(copy).map_err(|e| bad(&format!("try: {e}")))?,
                    ends: ends
                        .parse()
                        .map_err(|_| bad("a try's end is not a number"))?,
                    ended: match now {
                        "ended" => true,
                        "runs" => false,
                        _ => return Err(bad("a try is not runs or ended")),
                    },
                });
                continue;
            }
            if let Some(rest) = line.strip_prefix("attach ") {
                if attach.is_some() || later {
                    return Err(bad("a second or late attach"));
                }
                let mut fields = rest.splitn(3, ' ');
                let (Some(epoch), Some(version), Some(now)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err(bad("expected attach epoch, version and yes or no"));
                };
                let epoch: u64 = epoch
                    .parse()
                    .map_err(|_| bad("attach epoch is not a number"))?;
                let version: u64 = version
                    .parse()
                    .map_err(|_| bad("attach version is not a number"))?;
                let now = match now {
                    "yes" => true,
                    "no" => false,
                    _ => return Err(bad("attached is not yes or no")),
                };
                attach = Some((epoch, version, now));
                continue;
            }
            if let Some(number) = line.strip_prefix("rolled ") {
                if later {
                    return Err(bad("a second or late rolled"));
                }
                let number = number.parse().map_err(|_| bad("rolled is not a number"))?;
                rolled = Some(number);
                continue;
            }
            if let Some(name) = line.strip_prefix("rolling ") {
                if rolling.is_some() || !keys.is_empty() {
                    return Err(bad("a second or late rolling"));
                }
                let name = VolumeId::new(name).map_err(|e| bad(&format!("rolling: {e}")))?;
                if !snapshots.iter().any(|(n, _)| *n == name) {
                    return Err(bad("rolling to a snapshot not listed"));
                }
                rolling = Some(name);
                continue;
            }
            if let Some(rest) = line.strip_prefix("snapshot ") {
                if rolling.is_some() || !keys.is_empty() {
                    return Err(bad("a snapshot after rolling or the keys"));
                }
                let (name, length) = rest
                    .split_once(' ')
                    .ok_or_else(|| bad("expected snapshot name and length"))?;
                let name = VolumeId::new(name).map_err(|e| bad(&format!("snapshot: {e}")))?;
                let length = length
                    .parse()
                    .map_err(|_| bad("snapshot length is not a number"))?;
                if snapshots.iter().any(|(n, _)| *n == name) {
                    return Err(bad("a snapshot listed twice"));
                }
                snapshots.push((name, length));
                continue;
            }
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
        if snapshots.len() > MAX_SNAPSHOTS {
            return Err(bad("too many snapshots"));
        }
        if deleted && !snapshots.is_empty() {
            return Err(bad("a deleted volume with snapshots"));
        }
        if of_try.is_some() && !snapshots.is_empty() {
            return Err(bad("a try with snapshots"));
        }
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(bad("no final newline"));
        }
        let (attach, version, attached) = attach.unwrap_or((0, 0, false));
        let record = Self {
            epoch,
            length,
            deleted,
            owner,
            of_try,
            attach,
            version,
            attached,
            snapshots,
            rolling,
            rolled: rolled.unwrap_or(0),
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
