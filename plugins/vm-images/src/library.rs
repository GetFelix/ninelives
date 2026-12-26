//! The records of the images there are (vm-images.md, "An image's record"):
//! what people ask for through admission, and the controller that keeps the
//! records and says what became of each request. An image's bytes never come
//! near it: it has their checksums, and the image's key wrapped so that only
//! `nl-links` can use it.
//!
//! The felixd workload around it is `system/controllers/images`.

pub mod body;
pub mod controller;
pub mod shown;
#[cfg(test)]
mod tests;

use serde_json::{Map, Value, json};

use crate::present::Present;
use crate::record::{base64, unbase64};
use crate::{Entry, ImageId, Kind, Source, SourceFormat, parts};

/// The workload that keeps the records, and its output for everybody else.
pub const IMAGES: &str = "images";
pub const OUT: &str = "out";

/// The longest body of a request and the longest entry, as JSON. An image's
/// checksums and its list of blocks grow with it: about 110 bytes for each 256
/// MiB, so this is an image of some 100 GiB.
pub const MAX_ENTRY: usize = 48 * 1024;

/// An image's namespace: 1 to 63 of `a-z`, `0-9` and `-`, not starting with `-`.
pub fn namespace_ok(ns: &str) -> bool {
    (1..=63).contains(&ns.len())
        && !ns.starts_with('-')
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The key that a request about `image`, `<namespace>/<name>`, has, and that a
/// grant on it is held on. An id may stand for the name.
pub fn key_of(image: &str) -> String {
    image.replacen('/', "_", 1)
}

/// The namespace and the name in a request's key, `<namespace>_<name>`, neither
/// of which has a `_`. A dot between them would be any character in the pattern
/// of a grant, so that one on all of `team` would reach `team-2` too.
pub fn key(key: &str) -> Option<(&str, &str)> {
    let (ns, name) = key.split_once('_')?;
    (namespace_ok(ns) && crate::name_ok(name)).then_some((ns, name))
}

impl Kind {
    /// As the records have it.
    pub fn word(self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::Iso => "iso",
        }
    }

    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Disk, Self::Iso]
            .into_iter()
            .find(|k| k.word() == word)
    }
}

/// What an entry has beside its name, as a request's body and a record have it.
fn fields(e: &Entry) -> Map<String, Value> {
    let hex = |sum: &[u8; 32]| Value::from(ImageId::from_digest(*sum).to_string());
    let mut out = Map::new();
    let mut put = |name: &str, value: Value| out.insert(name.to_owned(), value);
    put("id", e.id.to_string().into());
    put("kind", e.kind.word().into());
    put("length", e.length.into());
    put("present", base64(e.present.bits()).into());
    put("key", base64(&e.key).into());
    put("part", parts::PART.into());
    put("parts", e.parts.iter().map(hex).collect());
    if let Some(s) = &e.source {
        let SourceFormat::Qcow2 = s.format;
        put(
            "source",
            json!({"format": "qcow2", "sha256": hex(&s.sha256), "length": s.length}),
        );
    }
    out
}

/// The image's entry, whole: the record `entry/<namespace>/<id>`.
pub fn write_entry(e: &Entry) -> Value {
    let mut out = fields(e);
    out.insert("format".to_owned(), 1.into());
    out.insert("name".to_owned(), e.name.as_str().into());
    out.into()
}

/// An entry's record, read and checked.
pub fn read_entry(bytes: &[u8]) -> Result<Entry, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Value::Object(mut map) = value else {
        return Err("not an object".to_owned());
    };
    if map.remove("format") != Some(1.into()) {
        return Err("not format 1".to_owned());
    }
    let Some(Value::String(name)) = map.remove("name") else {
        return Err("no name".to_owned());
    };
    let e = take_entry(&name, &mut map)?;
    Ok(e)
}

/// Takes an entry's fields out of `map`, and checks it.
fn take_entry(name: &str, map: &mut Map<String, Value>) -> Result<Entry, String> {
    fn text(map: &mut Map<String, Value>, field: &str) -> Result<String, String> {
        match map.remove(field) {
            Some(Value::String(s)) => Ok(s),
            _ => Err(format!("{field} is not a text")),
        }
    }
    fn number(map: &mut Map<String, Value>, field: &str) -> Result<u64, String> {
        let n = map.remove(field).as_ref().and_then(Value::as_u64);
        n.ok_or_else(|| format!("{field} is not a whole number"))
    }
    let sum = |text: &str, field: &str| {
        ImageId::parse(text).ok_or_else(|| format!("{field} is not a SHA-256 in lower-case hex"))
    };
    let id = sum(&text(map, "id")?, "id")?;
    let kind = Kind::from_word(&text(map, "kind")?).ok_or("kind is not disk or iso")?;
    let length = number(map, "length")?;
    let bits = unbase64(&text(map, "present")?).ok_or("present is not base64")?;
    let present = Present::from_bits(bits, length).ok_or("present doesn't fit the length")?;
    let key = unbase64(&text(map, "key")?)
        .filter(|k| k.len() == WRAPPED)
        .ok_or("key is not a wrapped key")?;
    if number(map, "part")? != parts::PART {
        return Err(format!("part is not {}", parts::PART));
    }
    let Some(Value::Array(list)) = map.remove("parts") else {
        return Err("parts is not a list".to_owned());
    };
    let parts: Result<Vec<[u8; 32]>, String> = list
        .iter()
        .map(|p| Ok(*sum(p.as_str().unwrap_or_default(), "a part")?.bytes()))
        .collect();
    let source = match map.remove("source") {
        None => None,
        Some(Value::Object(mut s)) => {
            if text(&mut s, "format")? != "qcow2" {
                return Err("source's format is not qcow2".to_owned());
            }
            let source = Source {
                format: SourceFormat::Qcow2,
                sha256: *sum(&text(&mut s, "sha256")?, "source's sha256")?.bytes(),
                length: number(&mut s, "length")?,
            };
            if !s.is_empty() {
                return Err("source has a field that this build doesn't know".to_owned());
            }
            Some(source)
        }
        Some(_) => return Err("source is not an object".to_owned()),
    };
    let e = Entry {
        id,
        name: name.to_owned(),
        kind,
        length,
        present,
        key,
        parts: parts?,
        source,
    };
    e.check().map_err(|e| e.to_string())?;
    Ok(e)
}

/// A wrapped key: its nonce, the key and the tag.
const WRAPPED: usize = 12 + 32 + 16;
