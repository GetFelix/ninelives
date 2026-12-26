//! The attach socket's messages (storage-local.md, "The attach socket").
//! Both sides are here: the service decodes requests and encodes replies,
//! the VM driver the other way round, and the tests hold them to the same
//! bytes.
//!
//! | Type | From | Body |
//! |---|---|---|
//! | `open` (1) | driver | VM id, volume id (each a `u8` length and bytes), epoch (`u64`), the VM's desired version (`u64`), mode (`u8`: 0 read-write, 1 read-only), direct (`u8`) |
//! | `close` (2) | driver | VM id, epoch (`u64`) |
//! | `opened` (3) | storage-local | length (`u64`); the file as `SCM_RIGHTS` |
//! | `refused` (4) | storage-local | reason (`u8`, [`Reason`]) |
//! | `closed` (5) | storage-local | (empty) |
//! | `list` (6) | driver | a volume id to go on after, or empty for the start |
//! | `attached` (7) | storage-local | count (`u8`, at most [`MAX_LIST`]), then per volume its VM id, volume id, epoch (`u64`) and version (`u64`); then more (`u8`) |
//! | `open-image` (8) | driver | VM id, image id (32 bytes), the image's namespace (an id); answered `opened` with the cached image read-only, or `refused` |
//! | `ready` (9) | driver | a [`Part`] of a copy: VM id, epoch (`u64`), the clones' VM id, the copy's id, when it ends (`u64`, seconds since 1970), count (`u8`, at most [`MAX_CLONES`]), then per volume its id and its clone's; answered `done` once all that takes long is done, or `refused` |
//! | `clone` (10) | driver | the same part, with its VM standing still; answered `done` once the clones are there |
//! | `done` (11) | storage-local | (empty) |
//! | `low` (12) | driver | (empty); answered with the VMs that have to stand still, for want of room |
//! | `stand` (13) | storage-local | count (`u8`, at most [`MAX_STAND`]), then per VM its id |
//! | `snapshot` (14) | driver | [`Snaps`]: VM id, epoch (`u64`), count (`u8`, at most [`MAX_CLONES`]), then per volume its id and its snapshot's; sent with the VM standing still, answered `done` once every snapshot is there, or `refused` |
//!
//! Little-endian; one message per `SOCK_SEQPACKET` datagram of at most
//! [`MAX_MESSAGE`] bytes. A field outside its range, a short message or a
//! byte left over is a layout error.

use std::fmt;

use nl_vm_images::ImageId;

use crate::{MAX_CLONES, Part, Snaps, VolumeId};

/// The largest datagram either side sends or accepts. An `attached` reply
/// at its fullest is 1 + 1 + 16 × (2 × 65 + 16) + 1 bytes.
pub const MAX_MESSAGE: usize = 4096;
/// The most volumes one `attached` reply carries.
pub const MAX_LIST: usize = 16;
/// The most VMs one `stand` reply names. Those over it are told of once the
/// first have gone on or ended.
pub const MAX_STAND: usize = 60;

const OPEN: u8 = 1;
const CLOSE: u8 = 2;
const OPENED: u8 = 3;
const REFUSED: u8 = 4;
const CLOSED: u8 = 5;
const LIST: u8 = 6;
const ATTACHED: u8 = 7;
const OPEN_IMAGE: u8 = 8;
const READY: u8 = 9;
const CLONE: u8 = 10;
const DONE: u8 = 11;
const LOW: u8 = 12;
const STAND: u8 = 13;
const SNAPSHOT: u8 = 14;

/// What the driver asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A volume's file for the VM's QEMU.
    Open(Open),
    /// The VM's volumes are no longer attached from `epoch` on.
    Close { vm: VolumeId, epoch: u64 },
    /// What is attached on this machine, by volume id, after `after`.
    List { after: Option<VolumeId> },
    /// A cached image for the VM's QEMU, read-only (vm-images.md): an ISO,
    /// shared by every VM on the machine that names it.
    OpenImage {
        vm: VolumeId,
        image: ImageId,
        namespace: VolumeId,
    },
    /// Prepare a VM's part of a copy made for a try, while the VM runs
    /// (copies-and-undo.md).
    Ready(Part),
    /// Make its clones, with the VM standing still.
    Clone(Part),
    /// Which copies' VMs have to stand still, for want of room (0035).
    Low,
    /// Snapshots of a running VM's volumes, with the VM standing still.
    Snapshot(Snaps),
}

/// The body of an `open`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub vm: VolumeId,
    pub volume: VolumeId,
    /// The claim's epoch for the VM.
    pub epoch: u64,
    /// The VM's desired version the disk is opened for.
    pub version: u64,
    pub read_only: bool,
    /// `O_DIRECT`, for QEMU's `cache=none`.
    pub direct: bool,
}

/// One volume attached here, in an `attached` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub vm: VolumeId,
    pub volume: VolumeId,
    pub epoch: u64,
    pub version: u64,
}

/// What storage-local answers. An `opened` carries the file beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Opened { length: u64 },
    Refused(Reason),
    Closed,
    Attached { entries: Vec<Entry>, more: bool },
    Done,
    Stand(Vec<VolumeId>),
}

/// Why a request was refused: the order is the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No such volume, or it was deleted.
    NoVolume,
    /// The volume belongs to another VM (L2).
    Owner,
    /// The volume has seen a higher epoch (L3): the driver's `Fenced`.
    Fenced,
    /// A file a QEMU may still write is open (L6), tried again later.
    InUse,
    /// A roll back that did not finish, or a file not at its record's
    /// length (L4).
    NotReady,
    /// The request did not parse, or came with descriptors.
    Layout,
    /// storage-local's own state could not be read or written.
    Failed,
    /// The image is not in this machine's cache: the driver asks for a fetch
    /// and tries again.
    NoImage,
    /// The image is cached, but was not fetched for that namespace.
    ImageNamespace,
    /// The clone is there already, or its id is another volume's.
    Exists,
    /// A volume is in too many pieces to be cloned for a try (0035).
    Pieces,
    /// Too little is free on the machine for a try.
    Room,
    /// The volumes' file system can't clone a file.
    NoClones,
    /// The volume is a try's itself.
    OfTry,
    /// Nobody looks at the room that copies take, so none is made.
    Unwatched,
}

impl Reason {
    const ALL: [Reason; 15] = [
        Reason::NoVolume,
        Reason::Owner,
        Reason::Fenced,
        Reason::InUse,
        Reason::NotReady,
        Reason::Layout,
        Reason::Failed,
        Reason::NoImage,
        Reason::ImageNamespace,
        Reason::Exists,
        Reason::Pieces,
        Reason::Room,
        Reason::NoClones,
        Reason::OfTry,
        Reason::Unwatched,
    ];

    fn from_code(code: u8) -> Option<Reason> {
        Reason::ALL.get(usize::from(code)).copied()
    }

    fn code(self) -> u8 {
        match self {
            Reason::NoVolume => 0,
            Reason::Owner => 1,
            Reason::Fenced => 2,
            Reason::InUse => 3,
            Reason::NotReady => 4,
            Reason::Layout => 5,
            Reason::Failed => 6,
            Reason::NoImage => 7,
            Reason::ImageNamespace => 8,
            Reason::Exists => 9,
            Reason::Pieces => 10,
            Reason::Room => 11,
            Reason::NoClones => 12,
            Reason::OfTry => 13,
            Reason::Unwatched => 14,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reason::NoVolume => "no such volume",
            Reason::Owner => "another VM's volume",
            Reason::Fenced => "fenced by a newer holder",
            Reason::InUse => "a QEMU still has the volume",
            Reason::NotReady => "the volume is not ready",
            Reason::Layout => "the request's layout",
            Reason::Failed => "storage-local could not read or write its state",
            Reason::NoImage => "the image is not on this machine",
            Reason::ImageNamespace => "the image was not fetched for that namespace",
            Reason::Exists => "the clone is there already",
            Reason::Pieces => "a volume is in too many pieces to be copied for a try",
            Reason::Room => "too little is free on the machine for a try",
            Reason::NoClones => "the machine's volumes are on a file system that can't clone",
            Reason::OfTry => "the volume is a try's itself",
            Reason::Unwatched => "nobody looks at the room that copies take",
        })
    }
}

/// A message that does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutError(pub &'static str);

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "attach message: {}", self.0)
    }
}

impl std::error::Error for LayoutError {}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        match self {
            Request::Open(o) => {
                out.push(OPEN);
                put_id(&mut out, &o.vm);
                put_id(&mut out, &o.volume);
                out.extend_from_slice(&o.epoch.to_le_bytes());
                out.extend_from_slice(&o.version.to_le_bytes());
                out.push(u8::from(o.read_only));
                out.push(u8::from(o.direct));
            }
            Request::Close { vm, epoch } => {
                out.push(CLOSE);
                put_id(&mut out, vm);
                out.extend_from_slice(&epoch.to_le_bytes());
            }
            Request::List { after } => {
                out.push(LIST);
                if let Some(after) = after {
                    put_id(&mut out, after);
                }
            }
            Request::OpenImage {
                vm,
                image,
                namespace,
            } => {
                out.push(OPEN_IMAGE);
                put_id(&mut out, vm);
                out.extend_from_slice(image.bytes());
                put_id(&mut out, namespace);
            }
            Request::Ready(part) => put_part(&mut out, READY, part),
            Request::Clone(part) => put_part(&mut out, CLONE, part),
            Request::Low => out.push(LOW),
            Request::Snapshot(snaps) => {
                out.push(SNAPSHOT);
                put_id(&mut out, &snaps.vm);
                out.extend_from_slice(&snaps.epoch.to_le_bytes());
                out.push(u8::try_from(snaps.volumes.len()).unwrap_or(u8::MAX));
                for (volume, name) in snaps.volumes.iter().take(MAX_CLONES) {
                    put_id(&mut out, volume);
                    put_id(&mut out, name);
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Request, LayoutError> {
        let mut r = Reader(bytes);
        let request = match r.u8()? {
            OPEN => Request::Open(Open {
                vm: r.id()?,
                volume: r.id()?,
                epoch: r.u64()?,
                version: r.u64()?,
                read_only: r.flag()?,
                direct: r.flag()?,
            }),
            CLOSE => Request::Close {
                vm: r.id()?,
                epoch: r.u64()?,
            },
            LIST => Request::List {
                after: if r.0.is_empty() { None } else { Some(r.id()?) },
            },
            OPEN_IMAGE => Request::OpenImage {
                vm: r.id()?,
                image: r.image()?,
                namespace: r.id()?,
            },
            READY => Request::Ready(r.part()?),
            CLONE => Request::Clone(r.part()?),
            LOW => Request::Low,
            SNAPSHOT => Request::Snapshot(r.snaps()?),
            _ => return Err(LayoutError("unknown request type")),
        };
        r.end()?;
        Ok(request)
    }
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            Reply::Opened { length } => {
                out.push(OPENED);
                out.extend_from_slice(&length.to_le_bytes());
            }
            Reply::Refused(reason) => {
                out.push(REFUSED);
                out.push(reason.code());
            }
            Reply::Closed => out.push(CLOSED),
            Reply::Attached { entries, more } => {
                out.push(ATTACHED);
                let count = entries.len().min(MAX_LIST);
                out.push(u8::try_from(count).unwrap_or(0));
                for e in entries.iter().take(count) {
                    put_id(&mut out, &e.vm);
                    put_id(&mut out, &e.volume);
                    out.extend_from_slice(&e.epoch.to_le_bytes());
                    out.extend_from_slice(&e.version.to_le_bytes());
                }
                out.push(u8::from(*more || entries.len() > MAX_LIST));
            }
            Reply::Done => out.push(DONE),
            Reply::Stand(vms) => {
                out.push(STAND);
                let count = vms.len().min(MAX_STAND);
                out.push(u8::try_from(count).unwrap_or(0));
                for vm in vms.iter().take(count) {
                    put_id(&mut out, vm);
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Reply, LayoutError> {
        let mut r = Reader(bytes);
        let reply = match r.u8()? {
            OPENED => Reply::Opened { length: r.u64()? },
            REFUSED => {
                Reply::Refused(Reason::from_code(r.u8()?).ok_or(LayoutError("unknown refusal"))?)
            }
            CLOSED => Reply::Closed,
            ATTACHED => {
                let count = usize::from(r.u8()?);
                if count > MAX_LIST {
                    return Err(LayoutError("too many volumes"));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(Entry {
                        vm: r.id()?,
                        volume: r.id()?,
                        epoch: r.u64()?,
                        version: r.u64()?,
                    });
                }
                Reply::Attached {
                    entries,
                    more: r.flag()?,
                }
            }
            DONE => Reply::Done,
            STAND => {
                let count = usize::from(r.u8()?);
                if count > MAX_STAND {
                    return Err(LayoutError("too many VMs"));
                }
                Reply::Stand((0..count).map(|_| r.id()).collect::<Result<_, _>>()?)
            }
            _ => return Err(LayoutError("unknown reply type")),
        };
        r.end()?;
        Ok(reply)
    }
}

fn put_id(out: &mut Vec<u8>, id: &VolumeId) {
    let s = id.as_str().as_bytes();
    // A VolumeId is at most 64 bytes, so its length always fits.
    out.push(u8::try_from(s.len()).unwrap_or(0));
    out.extend_from_slice(s);
}

/// A [`Part`] with more volumes than one may have is cut, and the service then
/// refuses its count of clones: [`crate::Store::ready`] never sees it.
fn put_part(out: &mut Vec<u8>, kind: u8, part: &Part) {
    out.push(kind);
    put_id(out, &part.vm);
    out.extend_from_slice(&part.epoch.to_le_bytes());
    put_id(out, &part.owner);
    put_id(out, &part.copy);
    out.extend_from_slice(&part.ends.to_le_bytes());
    out.push(u8::try_from(part.volumes.len()).unwrap_or(u8::MAX));
    for (from, to) in part.volumes.iter().take(MAX_CLONES) {
        put_id(out, from);
        put_id(out, to);
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], LayoutError> {
        if self.0.len() < n {
            return Err(LayoutError("short message"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, LayoutError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(LayoutError("short message"))
    }

    fn u64(&mut self) -> Result<u64, LayoutError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| LayoutError("short message"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn flag(&mut self) -> Result<bool, LayoutError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LayoutError("a flag that is neither 0 nor 1")),
        }
    }

    fn id(&mut self) -> Result<VolumeId, LayoutError> {
        let n = usize::from(self.u8()?);
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| LayoutError("id not UTF-8"))?;
        VolumeId::new(s).map_err(|_| LayoutError("not a valid id"))
    }

    fn image(&mut self) -> Result<ImageId, LayoutError> {
        let b: [u8; 32] = self
            .take(32)?
            .try_into()
            .map_err(|_| LayoutError("short message"))?;
        Ok(ImageId::from_digest(b))
    }

    fn part(&mut self) -> Result<Part, LayoutError> {
        let (vm, epoch) = (self.id()?, self.u64()?);
        let (owner, copy, ends) = (self.id()?, self.id()?, self.u64()?);
        let count = usize::from(self.u8()?);
        if count == 0 || count > MAX_CLONES {
            return Err(LayoutError("no volume or too many"));
        }
        let mut volumes = Vec::with_capacity(count);
        for _ in 0..count {
            volumes.push((self.id()?, self.id()?));
        }
        Ok(Part {
            vm,
            epoch,
            owner,
            copy,
            ends,
            volumes,
        })
    }

    fn snaps(&mut self) -> Result<Snaps, LayoutError> {
        let (vm, epoch) = (self.id()?, self.u64()?);
        let count = usize::from(self.u8()?);
        if count == 0 || count > MAX_CLONES {
            return Err(LayoutError("no volume or too many"));
        }
        let mut volumes = Vec::with_capacity(count);
        for _ in 0..count {
            volumes.push((self.id()?, self.id()?));
        }
        Ok(Snaps { vm, epoch, volumes })
    }

    fn end(&self) -> Result<(), LayoutError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(LayoutError("bytes left over"))
        }
    }
}
