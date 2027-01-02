//! An entry as the JSON that clients read, from the log and from this crate's
//! command alike, and read back.

mod render;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::entry::Entry;
use crate::manifest;
use crate::text::hex;

pub use render::{State, json};

/// An entry read from the cluster's view.
#[derive(Clone, Debug, PartialEq)]
pub struct Shown {
    pub entry: Entry,
    /// The sha256 of its manifest, which a request to start it names.
    pub manifest: String,
    pub state: State,
    /// When it was accepted there (RFC 3339, UTC).
    pub since: String,
}

/// Reads a value of the view, for a client that starts what it says. The entry
/// is read from the manifest in it, whose hash has to be right, and not from the
/// fields beside it: those are for a client that only shows them.
///
/// # Errors
///
/// Why it can't be used, for a person.
pub fn read(value: &[u8]) -> Result<Shown, String> {
    let value: Value = serde_json::from_slice(value).map_err(|_| "it is not JSON".to_owned())?;
    let format = value.get("format").and_then(Value::as_i64);
    if format != Some(crate::entry::FORMAT) {
        return Err("it is of a format this build doesn't know".to_owned());
    }
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let of = |key: &str| value.get("manifest")?.get(key)?.as_str();
    let (Some(sha256), Some(manifest)) = (of("sha256"), of("text")) else {
        return Err("it comes without its manifest".to_owned());
    };
    if hex(&Sha256::digest(manifest.as_bytes())) != sha256 {
        return Err("its manifest does not have the hash it says".to_owned());
    }
    let entry = manifest::read(manifest.as_bytes()).map_err(|wrong| {
        let first = wrong.first().map(ToString::to_string).unwrap_or_default();
        format!("this build doesn't take its manifest: {first}")
    })?;
    let (id, version) = (entry.id.to_string(), entry.version.to_string());
    if text("id") != Some(&id) || text("version") != Some(&version) {
        return Err(format!("its manifest is {id} {version}'s"));
    }
    let why = text("why").unwrap_or_default().to_owned();
    let instead = text("replaced-by").map(str::to_owned);
    let state = match text("state") {
        Some("offered") => State::Offered,
        Some("withdrawn") => State::Withdrawn { why, instead },
        Some("blocked") => State::Blocked { why, instead },
        _ => return Err("it is in a state this build doesn't know".to_owned()),
    };
    Ok(Shown {
        entry,
        manifest: sha256.to_owned(),
        state,
        since: text("since").unwrap_or_default().to_owned(),
    })
}
