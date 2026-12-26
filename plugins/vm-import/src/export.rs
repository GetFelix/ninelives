//! An export: an `.ovf` and the files that belong to it, in an `.ova` or beside
//! each other in a folder.
//!
//! Each file that is read is held against the manifest, if there is one. A
//! signature over the manifest (`.cert`) isn't checked, since it says who made
//! the export and not whether it is whole.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Seek};

use ring::digest;

use crate::ovf::{self, Ovf, is_file_name};
use crate::plan::Found;
use crate::tar::{self, Archive};
use crate::{disk, printable, vmdk, xml};

/// The longest manifest read.
const MAX_MANIFEST: u64 = 1 << 20;

/// Why an export wasn't read.
#[derive(Debug)]
pub enum Error {
    /// This file couldn't be read.
    Io(String, io::Error),
    Archive(tar::Error),
    /// The archive has several descriptions, or none.
    Descriptions(usize),
    Ovf(ovf::Error),
    /// The manifest has no sum for this file, or a line that makes no sense.
    Manifest(&'static str),
    /// The manifest has no sum of this file.
    Unlisted(String),
    /// This file isn't what the manifest says.
    Sum(String),
    /// This file isn't there.
    Missing(String),
    /// This file has another length than the description says.
    Length(String),
    /// The disk in this file can't be read.
    Disk(String, disk::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = |name: &str| printable(name, 80);
        match self {
            Error::Io(name, e) => write!(f, "{}: {e}", shown(name)),
            Error::Archive(e) => e.fmt(f),
            Error::Descriptions(0) => f.write_str("there is no .ovf in this archive"),
            Error::Descriptions(_) => f.write_str("there are several .ovf in this archive"),
            Error::Ovf(e) => e.fmt(f),
            Error::Manifest(why) => write!(f, "the manifest can't be read: {why}"),
            Error::Unlisted(name) => write!(f, "the manifest has no sum for {}", shown(name)),
            Error::Sum(name) => write!(
                f,
                "{} isn't what the manifest says: it is damaged or was changed",
                shown(name)
            ),
            Error::Missing(name) => write!(f, "{} is missing", shown(name)),
            Error::Length(name) => write!(
                f,
                "{} has another length than the ovf says: it was cut off or changed",
                shown(name)
            ),
            Error::Disk(name, e) => write!(f, "the disk {}: {e}", shown(name)),
        }
    }
}

impl std::error::Error for Error {}

/// The files of an export. A name is always a file's name and never a path.
pub trait Files {
    /// The file and its length, or `None` if there is no such file.
    fn open(&mut self, name: &str) -> io::Result<Option<(Box<dyn Read + '_>, u64)>>;
}

impl<F: Read + Seek> Files for Archive<F> {
    fn open(&mut self, name: &str) -> io::Result<Option<(Box<dyn Read + '_>, u64)>> {
        let file = self.read(name)?;
        Ok(file.map(|file| {
            let size = file.limit();
            (Box::new(file) as Box<dyn Read>, size)
        }))
    }
}

/// An export whose description was read.
pub struct Export<F> {
    files: F,
    manifest: Option<Manifest>,
    pub ovf: Ovf,
}

impl<F: Read + Seek> Export<Archive<F>> {
    /// Reads the description in an `.ova`.
    pub fn open_ova(from: F) -> Result<Self, Error> {
        let archive = Archive::open(from).map_err(Error::Archive)?;
        let is_ovf = |name: &&str| ends_with(name, ".ovf");
        let names = archive.members().iter().map(|m| m.name.as_str());
        let ovfs: Vec<&str> = names.filter(is_ovf).collect();
        let [ovf] = ovfs.as_slice() else {
            return Err(Error::Descriptions(ovfs.len()));
        };
        let ovf = (*ovf).to_owned();
        Export::open(archive, &ovf)
    }
}

impl<F: Files> Export<F> {
    /// Reads the description of this name, and the manifest beside it.
    pub fn open(mut files: F, ovf: &str) -> Result<Self, Error> {
        let stem = ovf.len().checked_sub(4).and_then(|n| ovf.get(..n));
        let manifest = format!("{}.mf", stem.unwrap_or(ovf));
        let manifest = match whole(&mut files, &manifest, MAX_MANIFEST) {
            Ok(Some(raw)) => Some(Manifest::parse(&raw)?),
            Ok(None) => None,
            Err(e) => return Err(e),
        };
        let max = u64::try_from(xml::MAX).unwrap_or(u64::MAX);
        let raw = whole(&mut files, ovf, max)?.ok_or_else(|| Error::Missing(ovf.to_owned()))?;
        if let Some(manifest) = &manifest {
            let mut sum = manifest.start(ovf)?;
            sum.context.update(&raw);
            sum.check(ovf)?;
        }
        let ovf = Ovf::parse(&raw).map_err(Error::Ovf)?;
        Ok(Export {
            files,
            manifest,
            ovf,
        })
    }

    /// Reads every disk to its end. `sink` gets the disk's id with each block
    /// and its place, as [`vmdk::unpack`] says.
    pub fn unpack(
        &mut self,
        mut sink: impl FnMut(&str, u64, &[u8]) -> io::Result<()>,
    ) -> Result<Found, Error> {
        let mut devices = BTreeMap::new();
        for disk in &self.ovf.disks {
            let mut size = disk.size;
            if let Some(name) = &disk.file {
                let file = self.files.open(name);
                let file = file.map_err(|e| Error::Io(name.clone(), e))?;
                let (file, len) = file.ok_or_else(|| Error::Missing(name.clone()))?;
                let said = self.ovf.files.iter().find(|f| f.name == *name);
                if said.and_then(|f| f.size).is_some_and(|said| said != len) {
                    return Err(Error::Length(name.clone()));
                }
                let mut sum = match &self.manifest {
                    Some(manifest) => Some(manifest.start(name)?),
                    None => None,
                };
                let mut file = Summed {
                    file: io::BufReader::with_capacity(1 << 20, file),
                    sum: sum.as_mut(),
                };
                let done = vmdk::unpack(&mut file, |at, block| sink(&disk.id, at, block));
                // A disk that makes no sense may be one that was damaged, and
                // then that is what there is to say.
                if done.is_err() && file.sum.is_some() {
                    let rest = io::copy(&mut file, &mut io::sink());
                    rest.map_err(|e| Error::Io(name.clone(), e))?;
                }
                if let Some(sum) = sum {
                    sum.check(name)?;
                }
                let has = done.map_err(|e| Error::Disk(name.clone(), e))?;
                // Nothing of either is lost.
                size = size.max(has);
            }
            devices.insert(disk.id.clone(), size);
        }
        Ok(Found {
            devices,
            taken: None,
            data: None,
            unchecked: self.manifest.is_none(),
        })
    }
}

fn ends_with(name: &str, end: &str) -> bool {
    let at = name.len().checked_sub(end.len());
    at.and_then(|at| name.get(at..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(end))
}

/// A small file, or `None` if there is none.
fn whole(files: &mut impl Files, name: &str, max: u64) -> Result<Option<Vec<u8>>, Error> {
    let failed = |e| Error::Io(name.to_owned(), e);
    let Some((file, len)) = files.open(name).map_err(failed)? else {
        return Ok(None);
    };
    if len > max {
        return Err(failed(io::Error::other("it is far too long")));
    }
    let mut raw = Vec::new();
    file.take(max).read_to_end(&mut raw).map_err(failed)?;
    Ok(Some(raw))
}

/// The sums of the files, by name.
struct Manifest(BTreeMap<String, (&'static digest::Algorithm, Vec<u8>)>);

impl Manifest {
    /// Lines such as `SHA256(shop.ovf)= 9f3a…`.
    fn parse(raw: &[u8]) -> Result<Manifest, Error> {
        let bad = || Error::Manifest("it has a line that is no sum");
        let text = std::str::from_utf8(raw).map_err(|_| bad())?;
        let mut sums = BTreeMap::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (kind, rest) = line.split_once('(').ok_or_else(bad)?;
            let (name, sum) = rest.rsplit_once(')').ok_or_else(bad)?;
            let sum = sum.trim_start().strip_prefix('=').ok_or_else(bad)?;
            let kind = match kind.trim().to_ascii_uppercase().as_str() {
                "SHA1" => &digest::SHA1_FOR_LEGACY_USE_ONLY,
                "SHA256" => &digest::SHA256,
                "SHA512" => &digest::SHA512,
                _ => return Err(Error::Manifest("it has sums of another kind")),
            };
            let sum = unhex(sum.trim()).ok_or_else(bad)?;
            if sum.len() != kind.output_len() || !is_file_name(name) {
                return Err(bad());
            }
            if sums.insert(name.to_owned(), (kind, sum)).is_some() {
                return Err(Error::Manifest("it has a file twice"));
            }
        }
        Ok(Manifest(sums))
    }

    /// Begins the sum of a file.
    fn start(&self, name: &str) -> Result<Sum, Error> {
        let sum = self.0.get(name);
        let (kind, sum) = sum.ok_or_else(|| Error::Unlisted(name.to_owned()))?;
        Ok(Sum {
            context: digest::Context::new(kind),
            wanted: sum.clone(),
        })
    }
}

struct Sum {
    context: digest::Context,
    wanted: Vec<u8>,
}

impl Sum {
    fn check(self, name: &str) -> Result<(), Error> {
        match self.context.finish().as_ref() == self.wanted {
            true => Ok(()),
            false => Err(Error::Sum(name.to_owned())),
        }
    }
}

/// A file whose bytes go into a sum as they are read.
struct Summed<'a, R> {
    file: R,
    sum: Option<&'a mut Sum>,
}

impl<R: Read> Read for Summed<'_, R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(to)?;
        if let Some(sum) = &mut self.sum {
            sum.context.update(to.get(..n).unwrap_or_default());
        }
        Ok(n)
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let digit = |c: u8| char::from(c).to_digit(16);
    let byte = |[high, low]: &[u8; 2]| {
        let value = digit(*high)?.checked_mul(16)?.checked_add(digit(*low)?)?;
        u8::try_from(value).ok()
    };
    rest.is_empty()
        .then(|| pairs.iter().map(byte).collect())
        .flatten()
}
