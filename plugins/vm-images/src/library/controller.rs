//! The controller: which images there are, and in what state. It reads
//! admission's decisions alone and is given no clock but theirs, so a replay
//! gives the same records.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{body, key, write_entry};
use crate::Entry;
use crate::present::object_len;

/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// What this controller writes for other workloads and for the machines.
pub const LIBRARY: &str = "wl.images.out";
/// The key of an image's state on [`LIBRARY`]: `image/<namespace>/<name>`.
pub const IMAGE: &str = "image/";
/// The key of its entry, which is all that a machine needs to fetch and check
/// it: `entry/<namespace>/<id>`.
pub const ENTRY: &str = "entry/";

pub const CREATE: &str = "ninelives:image/create@1";
pub const FINISH: &str = "ninelives:image/finish@1";
pub const DELETE: &str = "ninelives:image/delete@1";
/// These two are for `nl-links`.
pub const UPLOAD_LINKS: &str = "ninelives:image/upload-links@1";
pub const DELETE_LINK: &str = "ninelives:image/delete-link@1";

/// The largest record read.
const MAX_RECORD: usize = 64 * 1024;
/// The most images in a cluster.
pub const MAX_IMAGES: usize = 4096;
/// How long an upload may take. The bucket's own rule aborts one of that age.
pub const UPLOAD_MS: u64 = 24 * 3600 * 1000;

/// The most uploads that one decision ends.
const MOST_ENDED: usize = 100;

/// What the workload is told about its cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The bytes that a namespace's images may have in the bucket.
    pub quota: u64,
}

impl Settings {
    /// `quota-gib`, 1024 if it isn't given.
    pub fn read<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut gib: u64 = 1024;
        for (name, value) in set {
            match name {
                "quota-gib" => {
                    gib = value
                        .parse()
                        .ok()
                        .filter(|g| (1..=1 << 30).contains(g))
                        .ok_or("quota-gib is not 1 to 1073741824")?;
                }
                _ => return Err(format!("no setting is called {name}")),
            }
        }
        Ok(Self {
            quota: gib.saturating_mul(1 << 30),
        })
    }
}

/// Where a record goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// The records, which felixd keeps as a view: the latest of each key.
    Out,
    /// The answer to each request, for who asked.
    Answers,
}

/// A record to write. Without a value its key is taken out of the view.
#[derive(Debug, Clone, PartialEq)]
pub struct Written {
    pub to: To,
    pub key: String,
    pub value: Option<Value>,
}

/// Why a record isn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// It is passed over, and the log says why.
    Unreadable(&'static str),
    /// The workload's spec has an input that the controller doesn't know.
    Input(String),
}

/// One record that is read.
#[derive(Debug, Clone, Copy)]
pub struct Read<'a> {
    pub stream: &'a str,
    pub offset: u64,
    /// When it was appended.
    pub at_ms: u64,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    /// Its bytes are on their way, by who made the record, as this upload of the
    /// store's.
    Uploading(String),
    Uploaded,
    /// It wasn't finished in [`UPLOAD_MS`].
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Image {
    id: String,
    kind: String,
    length: u64,
    /// What it takes in the bucket.
    bytes: u64,
    owner: String,
    /// The offset of the decision that made it, and when that was.
    made: u64,
    made_ms: u64,
    state: State,
}

impl Image {
    fn record(&self) -> Value {
        let mut value = json!({
            "format": 1, "id": self.id, "kind": self.kind, "length": self.length,
            "bytes": self.bytes, "owner": self.owner, "made": self.made,
        });
        let state = match &self.state {
            State::Uploading(_) => "uploading",
            State::Uploaded => "uploaded",
            State::Incomplete => "refused",
        };
        if let Some(fields) = value.as_object_mut() {
            fields.insert("state".to_owned(), state.into());
            match &self.state {
                State::Uploading(upload) => {
                    fields.insert("upload".to_owned(), upload.as_str().into());
                }
                State::Incomplete => {
                    fields.insert("refused".to_owned(), "incomplete".into());
                }
                State::Uploaded => {}
            }
        }
        value
    }
}

/// Why a request isn't done. Each is final for that request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Body(String),
    Exists,
    /// The namespace has the same bytes under this name.
    HasName(String),
    Quota {
        need: u64,
        free: u64,
    },
    TooMany,
    NoImage,
    /// Only who began an upload ends it.
    NotTheirs,
    /// It isn't being uploaded.
    State,
    /// The image of that name has other bytes.
    Changed,
}

impl Refusal {
    /// What a program compares.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Body(_) => "body",
            Self::Exists => "exists",
            Self::HasName(_) => "has_name",
            Self::Quota { .. } => "quota",
            Self::TooMany => "too_many_images",
            Self::NoImage => "no_image",
            Self::NotTheirs => "not_theirs",
            Self::State => "state",
            Self::Changed => "changed",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body(why) => f.write_str(why),
            Self::Exists => f.write_str("an image of that name exists"),
            Self::HasName(name) => write!(f, "the image is there, and its name is {name}"),
            Self::Quota { need, free } => write!(
                f,
                "it needs {need} bytes, and the namespace's images may take {free} more"
            ),
            Self::TooMany => write!(f, "there are {MAX_IMAGES} images already"),
            Self::NoImage => f.write_str("no image of that name"),
            Self::NotTheirs => f.write_str("another person is uploading it"),
            Self::State => f.write_str("it isn't being uploaded"),
            Self::Changed => f.write_str("the image of that name has another id"),
        }
    }
}

/// The controller's state, as a snapshot has it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Controller {
    /// By `<namespace>/<name>`.
    images: BTreeMap<String, Image>,
    /// Those being uploaded, the oldest first.
    uploads: BTreeSet<(u64, String)>,
}

#[derive(Deserialize)]
struct Decision {
    format: u32,
    request: u64,
    outcome: String,
    requester: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    key: Option<String>,
    #[serde(default)]
    body: Value,
}

/// Who asks for which image, and the record that says so.
#[derive(Clone, Copy)]
struct Asked<'a> {
    path: &'a str,
    ns: &'a str,
    by: &'a str,
    read: Read<'a>,
}

impl Controller {
    /// Takes one record, and gives what it causes, in order.
    pub fn step(&mut self, settings: &Settings, read: Read) -> Result<Vec<Written>, NotTaken> {
        if read.stream != DECISIONS {
            return Err(NotTaken::Input(read.stream.to_owned()));
        }
        if read.payload.len() > MAX_RECORD {
            return Err(NotTaken::Unreadable("it is over 64 KiB"));
        }
        let decision: Decision = serde_json::from_slice(read.payload)
            .ok()
            .filter(|d: &Decision| d.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a decision"))?;
        let kind = decision.kind.as_deref().unwrap_or_default();
        if decision.outcome != "granted" || ![CREATE, FINISH, DELETE].contains(&kind) {
            return Ok(self.late(read.at_ms));
        }
        let (Some(at), Some(by)) = (&decision.key, &decision.requester) else {
            return Err(NotTaken::Unreadable("a request without a key or who asked"));
        };
        let Some((ns, name)) = key(at) else {
            return Err(NotTaken::Unreadable("its key isn't an image's"));
        };
        // Only now: a record that isn't taken changes nothing.
        let mut out = self.late(read.at_ms);
        let path = format!("{ns}/{name}");
        let body = &decision.body;
        let done = match kind {
            CREATE => {
                body::create(name, body)
                    .map_err(Refusal::Body)
                    .and_then(|(entry, upload)| {
                        let asked = Asked {
                            path: &path,
                            ns,
                            by,
                            read,
                        };
                        self.create(settings, &asked, &entry, upload, &mut out)
                    })
            }
            FINISH => body::finish(body)
                .map_err(Refusal::Body)
                .and_then(|id| self.finish(&path, &id.to_string(), by, &mut out)),
            _ => body::delete(body)
                .map_err(Refusal::Body)
                .and_then(|()| self.delete(&path, ns, &mut out)),
        };
        let mut answer = json!({"format": 1, "request": decision.request, "image": path});
        if let Some(said) = answer.as_object_mut() {
            let mut say = |field: &str, value: String| said.insert(field.to_owned(), value.into());
            match done {
                Ok(outcome) => {
                    say("outcome", outcome.to_owned());
                }
                Err(why) => {
                    say("outcome", "refused".to_owned());
                    say("word", why.word().to_owned());
                    say("reason", why.to_string());
                }
            }
        }
        out.push(Written {
            to: To::Answers,
            key: read.offset.to_string(),
            value: Some(answer),
        });
        Ok(out)
    }

    /// Ends uploads that have taken too long by `now_ms`, a hundred at most: a
    /// step may compute only so much, and the next decision ends the rest.
    fn late(&mut self, now_ms: u64) -> Vec<Written> {
        let mut out = Vec::new();
        while let Some((made_ms, path)) = self.uploads.first().cloned() {
            if made_ms.saturating_add(UPLOAD_MS) > now_ms || out.len() >= MOST_ENDED {
                break;
            }
            self.uploads.pop_first();
            if let Some(image) = self.images.get_mut(&path) {
                image.state = State::Incomplete;
                out.push(state_of(&path, Some(image)));
            }
        }
        out
    }

    fn create(
        &mut self,
        settings: &Settings,
        asked: &Asked,
        entry: &Entry,
        upload: String,
        out: &mut Vec<Written>,
    ) -> Result<&'static str, Refusal> {
        let Asked { path, ns, by, read } = *asked;
        let had = self.images.get(path);
        if had.is_some_and(|had| had.state != State::Incomplete) {
            return Err(Refusal::Exists);
        }
        let id = entry.id.to_string();
        let within = format!("{ns}/");
        // The namespace's others.
        let others = || {
            let of_ns = self.images.range(within.clone()..);
            let of_ns = of_ns.map_while(|(k, i)| Some((k.strip_prefix(&within)?, i)));
            of_ns.filter(|(name, _)| *name != entry.name)
        };
        let same = others().find(|(_, i)| i.id == id);
        let given_up = match same {
            Some((name, i)) if i.state != State::Incomplete => {
                return Err(Refusal::HasName(name.to_owned()));
            }
            same => same.map(|(name, _)| format!("{ns}/{name}")),
        };
        if had.is_none() && self.images.len() >= MAX_IMAGES {
            return Err(Refusal::TooMany);
        }
        let bytes = object_len(entry.length, &entry.present);
        let taken = others().fold(0u64, |sum, (_, i)| sum.saturating_add(i.bytes));
        let free = settings.quota.saturating_sub(taken);
        if bytes > free {
            return Err(Refusal::Quota { need: bytes, free });
        }
        // One that wasn't finished gives way, under this name or another.
        if let Some(other) = given_up {
            self.images.remove(&other);
            out.push(state_of(&other, None));
        }
        if let Some(had) = self.images.remove(path)
            && had.id != id
        {
            out.push(entry_of(&format!("{ns}/{}", had.id), None));
        }
        let image = Image {
            id,
            kind: entry.kind.word().to_owned(),
            length: entry.length,
            bytes,
            owner: by.to_owned(),
            made: read.offset,
            made_ms: read.at_ms,
            state: State::Uploading(upload),
        };
        // The entry first: who sees the state finds it.
        out.push(entry_of(
            &format!("{ns}/{}", image.id),
            Some(write_entry(entry)),
        ));
        out.push(state_of(path, Some(&image)));
        self.uploads.insert((read.at_ms, path.to_owned()));
        self.images.insert(path.to_owned(), image);
        Ok("written")
    }

    fn finish(
        &mut self,
        path: &str,
        id: &str,
        by: &str,
        out: &mut Vec<Written>,
    ) -> Result<&'static str, Refusal> {
        let image = self.images.get_mut(path).ok_or(Refusal::NoImage)?;
        if image.id != id {
            return Err(Refusal::Changed);
        }
        if !matches!(image.state, State::Uploading(_)) {
            return Err(Refusal::State);
        }
        if image.owner != by {
            return Err(Refusal::NotTheirs);
        }
        self.uploads.remove(&(image.made_ms, path.to_owned()));
        image.state = State::Uploaded;
        out.push(state_of(path, Some(image)));
        Ok("uploaded")
    }

    fn delete(
        &mut self,
        path: &str,
        ns: &str,
        out: &mut Vec<Written>,
    ) -> Result<&'static str, Refusal> {
        let image = self.images.remove(path).ok_or(Refusal::NoImage)?;
        self.uploads.remove(&(image.made_ms, path.to_owned()));
        out.push(state_of(path, None));
        out.push(entry_of(&format!("{ns}/{}", image.id), None));
        Ok("deleted")
    }

    /// The state for a person: how much of each thing there is.
    pub fn inspect(&self) -> Value {
        json!({"format": 1, "images": self.images.len(), "uploading": self.uploads.len()})
    }
}

fn state_of(path: &str, image: Option<&Image>) -> Written {
    Written {
        to: To::Out,
        key: format!("{IMAGE}{path}"),
        value: image.map(Image::record),
    }
}

fn entry_of(by_id: &str, entry: Option<Value>) -> Written {
    Written {
        to: To::Out,
        key: format!("{ENTRY}{by_id}"),
        value: entry,
    }
}
