//! A site: the files of an address, from the tar that its decision names by
//! hash.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use sha2::{Digest, Sha256};

use crate::tar::{Kind, Members};

/// The largest tar.
pub const MAX_BYTES: usize = 32 << 20;
pub const MAX_FILES: usize = 2_000;
/// Of a file's path in the site.
pub const MAX_PATH: usize = 512;

/// The files of one address, by path, such as `docs/index.html`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    files: BTreeMap<String, File>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub(crate) bytes: Vec<u8>,
    /// The SHA-256 of the bytes in quotes, as the header has it.
    pub(crate) etag: String,
}

/// Why a tar is no site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Its hash is another one than the decision names.
    Hash,
    /// More than [`MAX_BYTES`], or [`MAX_FILES`].
    TooLarge(&'static str),
    /// It isn't a tar, or not whole: the byte, and what is wrong there.
    Damaged(usize, &'static str),
    /// A file that can't be served, and why.
    File(String, &'static str),
    /// It has no file.
    Empty,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Hash => write!(
                f,
                "the site isn't the one that was asked for: its hash differs"
            ),
            Refused::TooLarge(what) => write!(f, "the site has {what}"),
            Refused::Damaged(at, what) => {
                write!(
                    f,
                    "the site isn't a tar that can be read: {what} (byte {at})"
                )
            }
            Refused::File(path, what) => write!(f, "{path:?} can't be in a site: {what}"),
            Refused::Empty => write!(f, "the site has no files"),
        }
    }
}

impl std::error::Error for Refused {}

impl Site {
    /// The site that `sha256` names, in lower case hex, from the bytes that a
    /// store gave for it. The store isn't trusted: the hash is checked first.
    pub fn fetched(tar: &[u8], sha256: &str) -> Result<Site, Refused> {
        if tar.len() > MAX_BYTES {
            return Err(Refused::TooLarge("more than 32 MiB"));
        }
        if hex(tar) != sha256 {
            return Err(Refused::Hash);
        }
        Site::read(tar)
    }

    /// The files in a tar that isn't compressed. What would be left out is
    /// refused instead, so nobody misses a file, or finds one served that they
    /// didn't mean to put there.
    pub fn read(tar: &[u8]) -> Result<Site, Refused> {
        if tar.len() > MAX_BYTES {
            return Err(Refused::TooLarge("more than 32 MiB"));
        }
        let mut files = BTreeMap::new();
        for member in Members::new(tar) {
            let member = member.map_err(|d| Refused::Damaged(d.at, d.what))?;
            let shown = || {
                let mut shown = String::from_utf8_lossy(&member.path).into_owned();
                shown.truncate(shown.floor_char_boundary(80));
                shown
            };
            match member.kind {
                // It serves files by their whole path, and lists nothing.
                Kind::Directory => continue,
                Kind::Other(_) => {
                    return Err(Refused::File(
                        shown(),
                        "it is a link or a device, not a file",
                    ));
                }
                Kind::File => {}
            }
            let path = path(&member.path).map_err(|what| Refused::File(shown(), what))?;
            if files.len() >= MAX_FILES {
                return Err(Refused::TooLarge("more than 2,000 files"));
            }
            let file = File {
                bytes: member.bytes.to_vec(),
                etag: format!("\"{}\"", hex(member.bytes)),
            };
            if files.insert(path, file).is_some() {
                return Err(Refused::File(shown(), "it is there twice"));
            }
        }
        if files.is_empty() {
            return Err(Refused::Empty);
        }
        Ok(Site { files })
    }

    pub(crate) fn file(&self, path: &str) -> Option<(&str, &File)> {
        let (path, file) = self.files.get_key_value(path)?;
        Some((path, file))
    }

    /// The paths of its files, sorted.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }
}

/// A file's path as a browser will ask for it. `./` in front is how `tar -C
/// site .` writes them.
fn path(raw: &[u8]) -> Result<String, &'static str> {
    let path = std::str::from_utf8(raw).map_err(|_| "its name isn't UTF-8")?;
    let path = path.strip_prefix("./").unwrap_or(path);
    if path.len() > MAX_PATH {
        return Err("its path is longer than 512 bytes");
    }
    if path.chars().any(|c| c.is_control() || c == '\\') {
        return Err("its name has a control character or a backslash");
    }
    for (depth, part) in path.split('/').enumerate() {
        match part {
            "" => return Err("its path has an empty part"),
            "." | ".." => return Err("its path points elsewhere"),
            ".well-known" if depth == 0 => {}
            _ if part.starts_with('.') => return Err("its name starts with a dot"),
            _ => {}
        }
    }
    Ok(path.to_owned())
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        // Writing to a string can't fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}
