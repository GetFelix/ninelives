//! A VM's description, as admission last granted it, and the volumes its
//! disks are (volumes-and-networks.md, "Attaching").
//!
//! What a VM has is in its description, whole: the body of the latest
//! granted `ninelives:vm/create@1` or `vm/reconfigure@1` about it that
//! `vm-placement` did not refuse. A grant is admission's word only:
//! `vm-placement` may still refuse it (`attached`, `no_room_on`, `exists`,
//! …), and then the VM is as it was, so a refused grant is passed over, and
//! one it has not answered yet leaves the description unknown. Its answers
//! are on `wl.vm-placement.out` under `answers`, keyed by the decision's
//! offset (vm-placement.md, "Outputs").
//!
//! Attaching and detaching send the description again, changed, as a
//! `reconfigure` with `if` set to the latest granted request about the VM,
//! refused or not, so admission refuses it as `changed_since` when someone
//! changed the VM in between. Admission and `vm-placement` run in `system`
//! (0019), so both are read there.
//!
//! A reconfigure names every disk the VM keeps by its volume. A disk the
//! description makes new has the name `vm-placement` gave it, which is in
//! its record of the volume: the volume whose id is `v<hex>-d<i>`, from the
//! offset of the decision and the disk's place in the list
//! (vm-placement.md, "Outputs").
//!
//! felixd-core at the release this crate pins knows no `granted` decision,
//! so decisions are read as JSON, as [`crate::apps`] reads them.

use felixd_core::{names, output};
use serde_json::{Map, Value};

use crate::path::StreamRef;
use crate::volumes::Volumes;
use crate::walk::{self, Log, ReadError, Rec};

/// The types that set a VM's description.
pub const CREATE: &str = "ninelives:vm/create@1";
pub const RECONFIGURE: &str = "ninelives:vm/reconfigure@1";
/// The type that deletes it.
pub const DELETE: &str = "ninelives:vm/delete@1";

/// How many of admission's latest records a look reads back over, and of
/// `vm-placement`'s. A VM last changed further back is not found; the look
/// says so.
pub const SCAN: u64 = 65_536;

/// The controller that carries out a VM's requests and answers them.
const PLACEMENT: &str = "vm-placement";

/// The name of the output it answers under.
const ANSWERS: &str = "answers";

/// Records read at a time.
const PAGE: u64 = 256;

/// A VM's description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Described {
    /// The body of the create or reconfigure, whole.
    pub body: Value,
    /// That decision's offset on `wl.admission.out`.
    pub decision: u64,
    /// The `request` of the latest granted decision about the VM, of any
    /// type, also one `vm-placement` refused: what a change of it names as
    /// `if`, so that one granted since is caught.
    pub seen: u64,
}

/// What a look for a VM's description found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    There(Described),
    /// Its latest granted decision deletes it, at this offset.
    Deleted {
        decision: u64,
    },
    /// No granted decision about it, from the stream's first record.
    Never,
    /// None from this offset on, and nothing before is read: the look read
    /// back [`SCAN`] records, or Felix had trimmed the rest.
    Unread {
        from: u64,
    },
    /// `vm-placement` has not answered the grant at this offset yet, so what
    /// the VM has is not known.
    Unanswered {
        decision: u64,
    },
    /// `vm-placement`'s answer to the grant at this offset is further back
    /// than its records were read.
    AnswerUnread {
        decision: u64,
    },
}

/// A granted decision about a VM, read.
struct Granted {
    kind: String,
    request: u64,
    body: Value,
}

/// The granted decision about `key` of `resource` (`vm` for
/// `ninelives:vm/*`) that `record` holds, if it holds one.
fn granted(record: &Rec, resource: &str, key: &str) -> Option<Granted> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    if addressed.name != "out" {
        return None;
    }
    let value: Value = serde_json::from_slice(addressed.payload).ok()?;
    if value.get("format")?.as_u64()? != 1 || value.get("outcome")?.as_str()? != "granted" {
        return None;
    }
    let kind = value.get("type")?.as_str()?;
    let of = kind.strip_prefix("ninelives:")?.split_once('/')?.0;
    if of != resource || value.get("key")?.as_str()? != key {
        return None;
    }
    Some(Granted {
        kind: kind.to_owned(),
        request: value.get("request")?.as_u64()?,
        body: value.get("body").cloned().unwrap_or(Value::Null),
    })
}

/// What a look back over admission's decisions came to.
enum Scanned<T> {
    Hit(T),
    Never,
    Unread { from: u64 },
}

/// Reads admission's decisions in `control` back from the end, and gives
/// each granted one about `key` of `resource`, with its offset, to `hit`,
/// latest first, until `hit` has an answer or fails.
async fn scan<C: Log, T>(
    control: &C,
    resource: &str,
    key: &str,
    mut hit: impl AsyncFnMut(Granted, u64) -> Result<Option<T>, ReadError>,
) -> Result<Scanned<T>, ReadError> {
    let stream = StreamRef::named(&names::output_stream(names::ADMISSION));
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok(Scanned::Never);
    };
    let floor = tail.saturating_sub(SCAN);
    let mut hi = tail;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let (records, trimmed) = match walk::read(control, &stream, lo, hi).await {
            Ok(records) => (records, None),
            Err(ReadError::Trimmed { oldest }) if oldest >= hi => {
                return Ok(Scanned::Unread { from: oldest });
            }
            Err(ReadError::Trimmed { oldest }) if oldest > lo => {
                let records = walk::read(control, &stream, oldest, hi).await?;
                (records, Some(oldest))
            }
            Err(e) => return Err(e),
        };
        for record in records.iter().rev() {
            let Some(granted) = granted(record, resource, key) else {
                continue;
            };
            if let Some(found) = hit(granted, record.offset).await? {
                return Ok(Scanned::Hit(found));
            }
        }
        if let Some(oldest) = trimmed {
            return Ok(Scanned::Unread { from: oldest });
        }
        hi = lo;
    }
    if floor > 0 {
        return Ok(Scanned::Unread { from: floor });
    }
    Ok(Scanned::Never)
}

/// VM `vm`'s description, read back from the end of admission's decisions in
/// `control`, the namespace admission and `vm-placement` run in.
pub async fn described<C: Log>(control: &C, vm: &str) -> Result<Found, ReadError> {
    let mut seen = None;
    let mut answers = Answers::default();
    let scanned = scan(control, "vm", vm, async |granted, offset| {
        let seen = *seen.get_or_insert(granted.request);
        if !matches!(granted.kind.as_str(), CREATE | RECONFIGURE | DELETE) {
            return Ok(None);
        }
        let found = match answers.of(control, offset).await? {
            // The VM is as it was before it: look further back.
            Answered::Refused => return Ok(None),
            Answered::Not => Found::Unanswered { decision: offset },
            Answered::Unread => Found::AnswerUnread { decision: offset },
            // What is granted about the name after a delete that was
            // carried out is refused by vm-placement, as there is no VM.
            Answered::Carried if granted.kind == DELETE => Found::Deleted { decision: offset },
            Answered::Carried => Found::There(Described {
                body: granted.body,
                decision: offset,
                seen,
            }),
        };
        Ok(Some(found))
    })
    .await?;
    Ok(match scanned {
        Scanned::Hit(found) => found,
        Scanned::Never => Found::Never,
        Scanned::Unread { from } => Found::Unread { from },
    })
}

/// The `request` of the latest granted decision about `key` of `resource`,
/// such as `network`: what a change of it names as `if`. `None` when there
/// is none in admission's last [`SCAN`] records.
pub async fn seen<C: Log>(
    control: &C,
    resource: &str,
    key: &str,
) -> Result<Option<u64>, ReadError> {
    let scanned = scan(control, resource, key, async |granted, _| {
        Ok(Some(granted.request))
    })
    .await?;
    Ok(match scanned {
        Scanned::Hit(request) => Some(request),
        Scanned::Never | Scanned::Unread { .. } => None,
    })
}

/// What `vm-placement` answered to a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answered {
    /// It carried it out, or began to.
    Carried,
    Refused,
    /// Not yet.
    Not,
    /// Its answer is further back than was read.
    Unread,
}

/// `vm-placement`'s answers, read back from the end of its output stream as
/// far as a look needs.
///
/// It answers each decision when it steps it, in the decisions' order, so
/// the first answers to two decisions are in their order too. Only a
/// delete's `deleted` and a copy's answers come later, once a machine said
/// so. So once a first answer to an earlier decision is read, nothing older
/// answers a later one.
#[derive(Default)]
struct Answers {
    /// Where its stream ends, once looked at: `None` inside when it has no
    /// stream.
    tail: Option<Option<u64>>,
    /// Records from here on are read.
    lo: Option<u64>,
    /// Whether everything that will be read is.
    done: bool,
    /// Whether what was not read was trimmed or too far back.
    cut: bool,
    /// Whether any answer to a decision was a refusal, by its offset.
    seen: std::collections::BTreeMap<u64, bool>,
    /// The earliest decision a first answer read was to.
    earliest: Option<u64>,
}

impl Answers {
    /// What `vm-placement` answered to the decision at `decision`.
    async fn of<C: Log>(&mut self, control: &C, decision: u64) -> Result<Answered, ReadError> {
        let stream = StreamRef::named(&names::output_stream(PLACEMENT));
        loop {
            if let Some(refused) = self.seen.get(&decision) {
                return Ok(if *refused {
                    Answered::Refused
                } else {
                    Answered::Carried
                });
            }
            // A first answer to an earlier decision is read, so this one's
            // would be after it, and it isn't.
            if self.earliest.is_some_and(|earliest| earliest < decision) {
                return Ok(Answered::Not);
            }
            if self.done {
                return Ok(if self.cut {
                    Answered::Unread
                } else {
                    Answered::Not
                });
            }
            self.page(control, &stream).await?;
        }
    }

    /// Reads the next page back.
    async fn page<C: Log>(&mut self, control: &C, stream: &StreamRef) -> Result<(), ReadError> {
        let tail = match self.tail {
            Some(tail) => tail,
            None => *self.tail.insert(walk::known_tail(control, stream).await?),
        };
        let Some(tail) = tail else {
            self.done = true;
            return Ok(());
        };
        let floor = tail.saturating_sub(SCAN);
        let hi = self.lo.unwrap_or(tail);
        if hi <= floor {
            self.done = true;
            self.cut = floor > 0;
            return Ok(());
        }
        let lo = hi.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, stream, lo, hi).await {
            Ok(records) => records,
            Err(ReadError::Trimmed { oldest }) if oldest >= hi => {
                self.done = true;
                self.cut = true;
                return Ok(());
            }
            Err(ReadError::Trimmed { oldest }) if oldest > lo => {
                let records = walk::read(control, stream, oldest, hi).await?;
                self.done = true;
                self.cut = true;
                records
            }
            Err(e) => return Err(e),
        };
        for record in records.iter().rev() {
            let Some((decision, outcome, first)) = answer(record) else {
                continue;
            };
            let refused = self.seen.entry(decision).or_insert(false);
            *refused |= outcome == "refused";
            if first {
                self.earliest = Some(self.earliest.map_or(decision, |e| e.min(decision)));
            }
        }
        self.lo = Some(lo);
        if lo <= floor && !self.done {
            self.done = true;
            self.cut = floor > 0;
        }
        Ok(())
    }
}

/// The decision an answer of `vm-placement`'s in `record` is to, its
/// outcome, and whether it is the first it gives that decision: anything
/// but a delete's `deleted` or a copy's.
fn answer(record: &Rec) -> Option<(u64, String, bool)> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    if addressed.name != ANSWERS {
        return None;
    }
    let decision = std::str::from_utf8(addressed.key?).ok()?.parse().ok()?;
    let value: Value = serde_json::from_slice(addressed.payload).ok()?;
    if value.get("format")?.as_u64()? != 1 {
        return None;
    }
    let outcome = value.get("outcome")?.as_str()?.to_owned();
    let first = outcome != "deleted" && value.get("copy").is_none();
    Some((decision, outcome, first))
}

/// One of a VM's disks, by its volume, as a reconfigure names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub volume: String,
    pub serial: Option<String>,
    pub boot: bool,
    pub read_only: bool,
}

impl Disk {
    /// The disk as a request's body has it: what is not asked for is left out.
    pub fn json(&self) -> Value {
        let mut fields = Map::new();
        fields.insert("volume".to_owned(), self.volume.as_str().into());
        if let Some(serial) = &self.serial {
            fields.insert("serial".to_owned(), serial.as_str().into());
        }
        if self.boot {
            fields.insert("boot".to_owned(), true.into());
        }
        if self.read_only {
            fields.insert("read_only".to_owned(), true.into());
        }
        Value::Object(fields)
    }
}

/// The disks of `described`, each by its volume: the one it names, or the
/// one `vm-placement` made for it, found in `volumes`. Says which disk has no
/// volume yet, as one whose VM found no room.
pub fn disks(described: &Described, volumes: &Volumes) -> Result<Vec<Disk>, String> {
    let list = described
        .body
        .get("disks")
        .and_then(Value::as_array)
        .ok_or("the description has no list of disks")?;
    let flag = |disk: &Value, field: &str| disk.get(field).and_then(Value::as_bool) == Some(true);
    let mut disks = Vec::with_capacity(list.len());
    for (i, disk) in list.iter().enumerate() {
        let volume = match disk.get("volume").and_then(Value::as_str) {
            Some(volume) => volume.to_owned(),
            None => {
                let id = format!("v{:x}-d{i}", described.decision);
                let made = volumes.volumes.iter().find(|(_, found)| {
                    found
                        .volume
                        .as_ref()
                        .is_ok_and(|v| v.id == id && !v.deleting)
                });
                match made {
                    Some((name, _)) => name.clone(),
                    None => {
                        return Err(format!(
                            "disk {i} of the description at wl.admission.out:{} has no volume \
                             (id {id}) in vm-placement's records: it was not made, or it is \
                             further back than they were read",
                            described.decision
                        ));
                    }
                }
            }
        };
        disks.push(Disk {
            volume,
            serial: disk
                .get("serial")
                .and_then(Value::as_str)
                .map(str::to_owned),
            boot: flag(disk, "boot"),
            read_only: flag(disk, "read_only"),
        });
    }
    Ok(disks)
}

#[cfg(test)]
mod tests;
