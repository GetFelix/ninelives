//! How an image stands, as its record says it: what fx shows and `nl-links`
//! goes by.

use serde::Deserialize;

use crate::{ImageId, Kind};

/// The record `image/<namespace>/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub id: ImageId,
    pub kind: Kind,
    pub length: u64,
    /// What it takes in the bucket.
    pub bytes: u64,
    /// Who uploaded it.
    pub owner: String,
    /// The offset of the decision that made it.
    pub made: u64,
    pub state: State,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Its bytes are on their way, as this upload of the store's.
    Uploading(String),
    Uploaded,
    /// It is given up, with why in a word. The next upload takes its place.
    Refused(String),
}

#[derive(Deserialize)]
struct Record {
    format: u32,
    id: String,
    kind: String,
    length: u64,
    bytes: u64,
    owner: String,
    made: u64,
    state: String,
    upload: Option<String>,
    refused: Option<String>,
}

impl Shown {
    /// `None` for what isn't such a record, or is one of a later form.
    pub fn read(payload: &[u8]) -> Option<Self> {
        let r: Record = serde_json::from_slice(payload).ok()?;
        let state = match r.state.as_str() {
            "uploading" => State::Uploading(r.upload?),
            "uploaded" => State::Uploaded,
            "refused" => State::Refused(r.refused.unwrap_or_default()),
            _ => return None,
        };
        (r.format == 1).then_some(Self {
            id: ImageId::parse(&r.id)?,
            kind: Kind::from_word(&r.kind)?,
            length: r.length,
            bytes: r.bytes,
            owner: r.owner,
            made: r.made,
            state,
        })
    }
}
