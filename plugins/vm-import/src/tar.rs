//! An `.ova`: a tar archive of an export's files.
//!
//! Only its list is read here. A member is found by its name in that list and
//! never by a path, and a name that could be a path is refused.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use crate::ovf::is_file_name;
use crate::printable;

const BLOCK: u64 = 512;
const MAX_MEMBERS: usize = 256;
/// The longest extended header read.
const MAX_EXTENDED: u64 = 64 << 10;

/// Why an archive wasn't read.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// It doesn't begin as a tar archive does.
    NotTar,
    /// It ends before one of its files does.
    Cut,
    /// The header at this place doesn't match its checksum, or makes no sense.
    Header(u64),
    /// A file in it that no export has, and why.
    Member(String, &'static str),
    /// It has more than 256 files.
    Many,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::NotTar => f.write_str("this isn't an ova"),
            Error::Cut => f.write_str("it ends in the middle of a file: it was cut off"),
            Error::Header(at) => write!(f, "the archive is damaged at byte {at}"),
            Error::Member(name, why) => {
                write!(f, "\"{}\" in the archive {why}", printable(name, 80))
            }
            Error::Many => write!(f, "it has more than {MAX_MEMBERS} files"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::Cut,
            _ => Error::Io(e),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub size: u64,
    at: u64,
}

/// An archive, with the list of its files.
#[derive(Debug)]
pub struct Archive<F> {
    from: F,
    members: Vec<Member>,
}

impl<F: Read + Seek> Archive<F> {
    /// Reads the list. It goes from header to header and skips the files.
    pub fn open(mut from: F) -> Result<Self, Error> {
        let end = from.seek(SeekFrom::End(0))?;
        let mut members: Vec<Member> = Vec::new();
        let mut names = BTreeSet::new();
        let mut at: u64 = 0;
        // What an extended header says of the file after it.
        let mut next = Extended::default();
        while at < end {
            from.seek(SeekFrom::Start(at))?;
            let mut header = [0_u8; 512];
            from.read_exact(&mut header)?;
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let bad = if at == 0 {
                Error::NotTar
            } else {
                Error::Header(at)
            };
            let Some(header) = Header::parse(&header) else {
                return Err(bad);
            };
            let is_file = matches!(header.kind, b'0' | 0);
            let size = match (is_file, next.size) {
                (true, Some(size)) => size,
                _ => header.size,
            };
            let start = at.saturating_add(BLOCK);
            let stop = start.checked_add(size).filter(|stop| *stop <= end);
            let stop = stop.ok_or(Error::Cut)?;
            at = stop.checked_next_multiple_of(BLOCK).ok_or(Error::Cut)?;
            match header.kind {
                b'x' | b'L' if size <= MAX_EXTENDED => {
                    let mut raw = Vec::new();
                    from.by_ref().take(size).read_to_end(&mut raw)?;
                    next.read(header.kind, &raw).ok_or(Error::Header(start))?;
                }
                // Holds for all that follow, and says nothing that matters.
                b'g' => {}
                b'0' | 0 => {
                    let name = std::mem::take(&mut next).name.unwrap_or(header.name);
                    let name = name.strip_prefix("./").unwrap_or(&name).to_owned();
                    if !is_file_name(&name) {
                        return Err(Error::Member(
                            name,
                            "isn't the name of a file but a path, which no export has",
                        ));
                    }
                    if !names.insert(name.to_lowercase()) {
                        return Err(Error::Member(name, "is in it twice"));
                    }
                    if members.len() >= MAX_MEMBERS {
                        return Err(Error::Many);
                    }
                    members.push(Member {
                        name,
                        size,
                        at: start,
                    });
                }
                _ => {
                    return Err(Error::Member(
                        header.name,
                        "is a link, a folder or a device, which no export has",
                    ));
                }
            }
        }
        if members.is_empty() {
            return Err(Error::NotTar);
        }
        Ok(Archive { from, members })
    }

    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The file of this name, from its start.
    pub fn read(&mut self, name: &str) -> io::Result<Option<io::Take<&mut F>>> {
        let Some(member) = self.members.iter().find(|m| m.name == name) else {
            return Ok(None);
        };
        self.from.seek(SeekFrom::Start(member.at))?;
        Ok(Some(self.from.by_ref().take(member.size)))
    }
}

struct Header {
    name: String,
    size: u64,
    kind: u8,
}

impl Header {
    fn parse(raw: &[u8; 512]) -> Option<Header> {
        let sum = octal(raw.get(148..156)?)?;
        let is: u64 = raw
            .iter()
            .enumerate()
            .map(|(i, b)| match i {
                148..156 => u64::from(b' '),
                _ => u64::from(*b),
            })
            .sum();
        if sum != is {
            return None;
        }
        let size = raw.get(124..136)?;
        // Eight digits of eight aren't enough for a disk: GNU's way puts the
        // number itself there, with the first bit set.
        let size = match size.split_first()? {
            (0x80, rest) => {
                let (high, low) = rest.split_last_chunk::<8>()?;
                if high.iter().any(|b| *b != 0) {
                    return None;
                }
                u64::from_be_bytes(*low)
            }
            _ => octal(size)?,
        };
        let mut name = text(raw.get(..100)?);
        if raw.get(257..263)? == b"ustar\0" {
            let prefix = text(raw.get(345..500)?);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        Some(Header {
            name,
            size,
            kind: *raw.get(156)?,
        })
    }
}

fn text(raw: &[u8]) -> String {
    let raw = raw.split(|b| *b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(raw).into_owned()
}

fn octal(raw: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(raw).ok()?;
    let digits = digits.trim_matches([' ', '\0']);
    if digits.is_empty() || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    u64::from_str_radix(digits, 8).ok()
}

/// What stands in a header of its own because it doesn't fit.
#[derive(Default)]
struct Extended {
    name: Option<String>,
    size: Option<u64>,
}

impl Extended {
    fn read(&mut self, kind: u8, raw: &[u8]) -> Option<()> {
        if kind == b'L' {
            self.name = Some(text(raw));
            return Some(());
        }
        // `19 size=9663676416\n`, the length counting itself.
        let mut rest = raw;
        while !rest.is_empty() {
            let space = rest.iter().position(|b| *b == b' ')?;
            let len: usize = std::str::from_utf8(rest.get(..space)?).ok()?.parse().ok()?;
            let record = rest.get(space.checked_add(1)?..len.checked_sub(1)?)?;
            if rest.get(len.checked_sub(1)?) != Some(&b'\n') {
                return None;
            }
            let record = String::from_utf8_lossy(record);
            match record.split_once('=')? {
                ("size", size) => self.size = Some(size.parse().ok()?),
                ("path", path) => self.name = Some(path.to_owned()),
                _ => {}
            }
            rest = rest.get(len..)?;
        }
        Some(())
    }
}
