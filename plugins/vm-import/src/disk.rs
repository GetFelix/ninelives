//! A disk in a file of its own, as a VM's owner copies it: `--disk scsi0=…`.
//!
//! What a file is comes from its name. A raw disk's first bytes are the
//! guest's to write, so if they decided, a guest could have its disk read as
//! something else.

use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

use crate::{qcow2, vmdk};

/// The pieces that a raw disk is read in.
const PIECE: usize = 64 << 10;

/// What a file holds a disk as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// The disk's own bytes: a file, or a volume such as Proxmox's on LVM.
    Raw,
    Qcow2,
    Vmdk,
}

impl Format {
    /// By the end of the file's name.
    pub fn of(name: &str) -> Format {
        let end = name.rsplit_once('.').map(|(_, end)| end);
        match end.map(str::to_ascii_lowercase).as_deref() {
            Some("qcow2") => Format::Qcow2,
            Some("vmdk") => Format::Vmdk,
            _ => Format::Raw,
        }
    }

    /// Makes one file of it that is read, whatever it is now.
    fn remedy(self) -> &'static str {
        match self {
            Format::Raw | Format::Qcow2 => "qemu-img convert -O qcow2",
            Format::Vmdk => "qemu-img convert -O vmdk -o subformat=streamOptimized",
        }
    }
}

/// Why a disk wasn't read.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// It isn't of this format.
    Not(Format),
    /// It is said to be raw, and begins as this one does.
    Named(Format),
    Empty,
    /// Its end is missing.
    Cut,
    /// It doesn't add up at this byte.
    Damaged(u64),
    /// It has data in other files, or is only the change to another disk.
    Elsewhere(Format, &'static str),
    /// It is of a kind that isn't read.
    Kind(Format, &'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => e.fmt(f),
            Error::Not(Format::Vmdk) => f.write_str("it isn't a vmdk"),
            Error::Not(_) => f.write_str("it isn't a qcow2 file"),
            Error::Named(format) => {
                let end = match format {
                    Format::Vmdk => ".vmdk",
                    _ => ".qcow2",
                };
                write!(
                    f,
                    "it begins as a {end} file does, and its name doesn't say so. If it is one, give it a name that ends in {end}"
                )
            }
            Error::Empty => f.write_str("it is empty"),
            Error::Cut => f.write_str("it ends in the middle: it was cut off"),
            Error::Damaged(at) => write!(f, "it is damaged at byte {at}"),
            Error::Elsewhere(format, what) => write!(
                f,
                "{what}, and other files aren't opened. This makes one file of them, where they all are: {}",
                format.remedy()
            ),
            Error::Kind(format, what) => write!(
                f,
                "{what}, which isn't read. This turns it into one that is: {}",
                format.remedy()
            ),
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

/// Reads a disk to its end. `sink` gets each block that isn't left out as
/// zeros, with its place, each place once. The result is the disk's length.
pub fn unpack(
    format: Format,
    mut from: impl Read + Seek,
    sink: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> Result<u64, Error> {
    match format {
        Format::Raw => raw(from, sink),
        Format::Qcow2 => qcow2::unpack(from, sink),
        Format::Vmdk => {
            from.seek(SeekFrom::Start(0))?;
            vmdk::unpack(from, sink)
        }
    }
}

fn raw(
    mut from: impl Read + Seek,
    mut sink: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> Result<u64, Error> {
    // A volume's length is known by its end alone.
    let size = from.seek(SeekFrom::End(0))?;
    if size == 0 {
        return Err(Error::Empty);
    }
    from.seek(SeekFrom::Start(0))?;
    let mut piece = vec![0; PIECE];
    let mut at: u64 = 0;
    while at < size {
        let n = size.saturating_sub(at);
        let n = usize::try_from(n).map_or(PIECE, |n| n.min(PIECE));
        let piece = piece.get_mut(..n).unwrap_or_default();
        from.read_exact(piece)?;
        if at == 0 {
            if piece.starts_with(qcow2::MAGIC) {
                return Err(Error::Named(Format::Qcow2));
            }
            if piece.starts_with(vmdk::MAGIC) {
                return Err(Error::Named(Format::Vmdk));
            }
        }
        if piece.iter().any(|b| *b != 0) {
            sink(at, piece)?;
        }
        at = at.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok(size)
}
