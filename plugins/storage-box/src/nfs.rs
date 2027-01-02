//! NFS version 3 (RFC 1813), as much of it as raw files for volumes and
//! backups need. A share is found through the box's port mapper and its mount
//! service, then spoken to on one connection. Nothing is mounted here.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::rpc::{Rpc, User};
use crate::wire::{In, Out, garbled};
use crate::{Fail, Remote};

const PORT_MAPPER: (u32, u32) = (100_000, 2);
const MOUNT: (u32, u32) = (100_005, 3);
const NFS: (u32, u32) = (100_003, 3);
const PORT_MAPPER_PORT: u16 = 111;
const NFS_PORT: u16 = 2049;
const TCP: u32 = 6;

const GETPORT: u32 = 3;
const MNT: u32 = 1;

const GETATTR: u32 = 1;
const SETATTR: u32 = 2;
const LOOKUP: u32 = 3;
const READ: u32 = 6;
const WRITE: u32 = 7;
const CREATE: u32 = 8;
const REMOVE: u32 = 12;
const RENAME: u32 = 14;
const FSSTAT: u32 = 18;
const FSINFO: u32 = 19;
const COMMIT: u32 = 21;

/// The most one read or write asks for, however much a box offers.
const MAX_AT_ONCE: u32 = 1 << 20;
/// The least a box may offer: less would be a box that makes us crawl.
const MIN_AT_ONCE: u32 = 4096;
/// How many reads or writes are under way at once within one request.
const UNDER_WAY: usize = 8;
const MAX_HANDLE: usize = 64;
const REGULAR_FILE: u32 = 1;
const AUTH_SYS: u32 = 1;

const UNSTABLE: u32 = 0;
const FILE_SYNC: u32 = 2;
const GUARDED: u32 = 1;

const NO_ENTRY: u32 = 2;
const EXISTS: u32 = 17;

mod folders;
pub use folders::{Found, MAX_ENTRIES};

/// Maximum length of an NFS export path.
pub const MAX_EXPORT_PATH_LEN: usize = 1024;

/// Validates an NFS export path: strict absolute path starting with `/`,
/// no control characters, no whitespace, no `//`, and no `.` or `..` segments.
pub fn validate_export_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_EXPORT_PATH_LEN {
        return Err(format!(
            "NFS export path must be 1 to {MAX_EXPORT_PATH_LEN} bytes and begin with /"
        ));
    }
    if !path.starts_with('/') {
        return Err("NFS export path must be an absolute path starting with /".to_owned());
    }
    if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("NFS export path must not contain whitespace or control characters".to_owned());
    }
    if path.contains("//") {
        return Err("NFS export path must not contain empty path segments (//)".to_owned());
    }
    for segment in path.split('/') {
        if segment == "." || segment == ".." {
            return Err("NFS export path must not contain . or .. traversal segments".to_owned());
        }
    }
    Ok(())
}

/// What the box calls a file or a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle(Vec<u8>);

/// A share, open.
#[derive(Debug)]
pub struct Share {
    rpc: Rpc,
    root: Handle,
    read_most: u32,
    write_most: u32,
}

/// What a status means. 0 is done.
fn failed(status: u32) -> Fail {
    let refused = |why: &str| Fail::Refused(why.to_owned());
    match status {
        1 | 13 => refused("this user may not do that on the share"),
        NO_ENTRY => refused("there is no such file or folder"),
        5 => refused("an error on its own disk"),
        EXISTS => refused("there is such a file already"),
        27 => refused("a file longer than it takes"),
        28 | 69 => Fail::Full,
        30 => refused("the share is read-only"),
        63 => refused("a name longer than it takes"),
        // The handle is of before a restart, or the file is gone: found again
        // by its name, or not.
        70 | 10_001 => Fail::Away("it doesn't know our file any more".to_owned()),
        10_004 => refused("it doesn't do that"),
        10_006 => Fail::Away("a fault of its own".to_owned()),
        10_008 => Fail::Away("it asks us to try later".to_owned()),
        n => refused(&format!("NFS error {n}")),
    }
}

fn done(r: &mut In<'_>) -> Result<(), Fail> {
    match r.u32()? {
        0 => Ok(()),
        status => Err(failed(status)),
    }
}

/// A file's attributes that may be there: its kind and its length.
fn attributes(r: &mut In<'_>) -> Result<Option<(u32, u64)>, Fail> {
    if r.u32()? == 0 {
        return Ok(None);
    }
    let mut a = In(r.take(84)?);
    let kind = a.u32()?;
    a.take(16)?;
    Ok(Some((kind, a.u64()?)))
}

/// What a change did to a file's attributes, which nothing here needs.
fn change(r: &mut In<'_>) -> Result<(), Fail> {
    if r.u32()? != 0 {
        r.take(24)?;
    }
    attributes(r).map(|_| ())
}

fn handle(r: &mut In<'_>) -> Result<Handle, Fail> {
    match r.opaque(MAX_HANDLE)? {
        [] => Err(garbled("a file's handle")),
        h => Ok(Handle(h.to_vec())),
    }
}

/// The attributes a file is made with, or changed to: a mode and a length.
fn set(mode: Option<u32>, length: Option<u64>) -> Out {
    let out = match mode {
        Some(m) => Out::default().u32(1).u32(m),
        None => Out::default().u32(0),
    };
    // No owner and no group: the box gives it the user's own.
    let out = out.u32(0).u32(0);
    let out = match length {
        Some(l) => out.u32(1).u64(l),
        None => out.u32(0),
    };
    // Its times stay the box's.
    out.u32(0).u32(0)
}

/// The port of a program, as the box's port mapper has it.
fn port(address: IpAddr, (program, version): (u32, u32)) -> Result<u16, Fail> {
    let at = SocketAddr::new(address, PORT_MAPPER_PORT);
    let mut mapper = Rpc::connect(at, PORT_MAPPER, User::default())?;
    let args = Out::default().u32(program).u32(version).u32(TCP).u32(0);
    let answer = mapper.call(GETPORT, &args.0)?;
    match u16::try_from(In(&answer).u32()?) {
        Ok(0) => Err(Fail::Refused(
            "it offers no NFS version 3 over TCP".to_owned(),
        )),
        Ok(p) => Ok(p),
        Err(_) => Err(garbled("a port")),
    }
}

impl Share {
    /// Opens the share `path` of the box at `address`, as `user`.
    pub fn open(address: IpAddr, path: &str, user: User) -> Result<Self, Fail> {
        let mount_port = port(address, MOUNT)?;
        // A box behind a filter may leave only NFS' own port open to ask.
        let nfs_port = port(address, NFS).unwrap_or(NFS_PORT);
        Self::open_at(
            SocketAddr::new(address, mount_port),
            SocketAddr::new(address, nfs_port),
            path,
            user,
        )
    }

    /// The same with the ports known.
    pub fn open_at(
        mount: SocketAddr,
        nfs: SocketAddr,
        path: &str,
        user: User,
    ) -> Result<Self, Fail> {
        let mut mounts = Rpc::connect(mount, MOUNT, user)?;
        let answer = mounts.call(MNT, &Out::default().opaque(path.as_bytes()).0)?;
        let mut r = In(&answer);
        match r.u32()? {
            0 => {}
            1 | 13 => {
                return Err(Fail::Refused(format!(
                    "the share {path} isn't open to this machine"
                )));
            }
            2 | 20 => return Err(Fail::Refused(format!("it has no share {path}"))),
            n => return Err(Fail::Refused(format!("mounting {path}: error {n}"))),
        }
        let root = handle(&mut r)?;
        let kinds = r.u32()?;
        let plain = (0..kinds.min(32)).try_fold(kinds == 0, |plain, _| {
            r.u32().map(|kind| plain || kind == AUTH_SYS)
        })?;
        if !plain {
            return Err(Fail::Refused(format!(
                "the share {path} takes only Kerberos sign-ins"
            )));
        }
        let mut share = Self {
            rpc: Rpc::connect(nfs, NFS, user)?,
            root,
            read_most: MIN_AT_ONCE,
            write_most: MIN_AT_ONCE,
        };
        share.sizes()?;
        Ok(share)
    }

    /// Asks what the box reads and writes at once.
    fn sizes(&mut self) -> Result<(), Fail> {
        let answer = self.rpc.call(FSINFO, &of(&self.root).0)?;
        let mut r = In(&answer);
        done_after_attributes(&mut r)?;
        let (read_most, _read_best, _) = (r.u32()?, r.u32()?, r.u32()?);
        let write_most = r.u32()?;
        for (most, what) in [(read_most, "reads"), (write_most, "writes")] {
            if most < MIN_AT_ONCE {
                let why = format!("it {what} only {most} bytes at once");
                return Err(Fail::Refused(why));
            }
        }
        // In whole pages, so that no guest's block is torn between two writes.
        let whole = |most: u32| most.min(MAX_AT_ONCE) & !(MIN_AT_ONCE.wrapping_sub(1));
        (self.read_most, self.write_most) = (whole(read_most), whole(write_most));
        Ok(())
    }

    /// The share's room: all of it, and what this user may still take.
    pub fn room(&mut self) -> Result<(u64, u64), Fail> {
        let answer = self.rpc.call(FSSTAT, &of(&self.root).0)?;
        let mut r = In(&answer);
        done_after_attributes(&mut r)?;
        let (all, _free, ours) = (r.u64()?, r.u64()?, r.u64()?);
        Ok((all, ours))
    }

    /// The file `name` in the share's folder: its handle and its length.
    pub fn find(&mut self, name: &str) -> Result<Option<(Handle, u64)>, Fail> {
        let answer = self.rpc.call(LOOKUP, &self.named(name).0)?;
        let mut r = In(&answer);
        match r.u32()? {
            0 => {}
            NO_ENTRY => return Ok(None),
            status => return Err(failed(status)),
        }
        let file = handle(&mut r)?;
        let (kind, length) = match attributes(&mut r)? {
            Some(a) => a,
            None => self.attributes_of(&file)?,
        };
        if kind != REGULAR_FILE {
            return Err(Fail::Refused(format!("{name} there is no plain file")));
        }
        Ok(Some((file, length)))
    }

    fn attributes_of(&mut self, file: &Handle) -> Result<(u32, u64), Fail> {
        let answer = self.rpc.call(GETATTR, &of(file).0)?;
        let mut r = In(&answer);
        done(&mut r)?;
        // Always there in this answer, without the word that says so.
        let present = Out::default().u32(1).bytes(r.0);
        attributes(&mut In(&present.0))?.ok_or_else(|| garbled("a file's attributes"))
    }

    /// Makes the file `name`, which must not be there, `length` bytes long and
    /// empty. One that was made and never got its length is taken over.
    pub fn make(&mut self, name: &str, length: u64) -> Result<Handle, Fail> {
        let args = self.named(name).u32(GUARDED);
        let args = args.bytes(&set(Some(0o600), None).0);
        let answer = self.rpc.call(CREATE, &args.0)?;
        let mut r = In(&answer);
        match r.u32()? {
            0 | EXISTS => {}
            status => return Err(failed(status)),
        }
        // The handle may be left out of the answer, so it is asked for.
        match self.find(name)? {
            Some((file, 0)) => {
                self.lengthen(&file, length)?;
                Ok(file)
            }
            Some((file, l)) if l == length => Ok(file),
            Some(_) => Err(failed(EXISTS)),
            None => Err(Fail::Away("the file it made isn't there".to_owned())),
        }
    }

    /// Makes a file `length` bytes long. What is new reads as zeros.
    pub fn lengthen(&mut self, file: &Handle, length: u64) -> Result<(), Fail> {
        let args = of(file).bytes(&set(None, Some(length)).0).u32(0);
        let answer = self.rpc.call(SETATTR, &args.0)?;
        done(&mut In(&answer))
    }

    /// Deletes the file `name`. One that is gone already is fine.
    pub fn remove(&mut self, name: &str) -> Result<(), Fail> {
        let answer = self.rpc.call(REMOVE, &self.named(name).0)?;
        match In(&answer).u32()? {
            0 | NO_ENTRY => Ok(()),
            status => Err(failed(status)),
        }
    }

    /// Gives the file `from` the name `to`, in place of what has it.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Fail> {
        let args = self.named(from).bytes(&self.named(to).0);
        let answer = self.rpc.call(RENAME, &args.0)?;
        done(&mut In(&answer))
    }
}

/// Sidecar file name that stores the highest fencing epoch for volume `name`.
pub fn epoch_file(name: &str) -> String {
    format!("{name}.epoch")
}

/// How often an open fenced NFS volume re-checks its sidecar epoch during
/// writes (it is always re-checked on every flush and every reconnect).
const FENCE_CHECK_EVERY: Duration = Duration::from_secs(2);
const MAX_EPOCH_BYTES: u64 = 64;

#[derive(Debug)]
struct NfsFence {
    epoch_name: String,
    epoch: u64,
    checked: Instant,
}

impl Share {
    /// Reads the current fencing epoch from `epoch_name`, if present.
    pub fn read_epoch(&mut self, epoch_name: &str) -> Result<Option<u64>, Fail> {
        let Some((file, len)) = self.find(epoch_name)? else {
            return Ok(None);
        };
        if len == 0 || len > MAX_EPOCH_BYTES {
            return Err(garbled("an epoch file"));
        }
        let wanted = u32::try_from(len).unwrap_or(u32::MAX);
        let args = of(&file).u64(0).u32(wanted);
        let answer = self.rpc.call(READ, &args.0)?;
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
        let n = has_read(&answer, &mut buf)?;
        let text = std::str::from_utf8(buf.get(..n).unwrap_or_default())
            .map_err(|_| garbled("an epoch file"))?;
        let epoch = text
            .trim()
            .parse::<u64>()
            .map_err(|_| garbled("an epoch file"))?;
        Ok(Some(epoch))
    }

    /// Creates a small durable file `name` with `data` using `FILE_SYNC`.
    fn write_small(&mut self, name: &str, data: &[u8]) -> Result<(), Fail> {
        let _ = self.remove(name);
        let args = self.named(name).u32(GUARDED);
        let args = args.bytes(&set(Some(0o600), None).0);
        let answer = self.rpc.call(CREATE, &args.0)?;
        done(&mut In(&answer))?;
        let (file, _) = self
            .find(name)?
            .ok_or_else(|| Fail::Away("the epoch file it made isn't there".to_owned()))?;
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let args = of(&file).u64(0).u32(length).u32(FILE_SYNC).opaque(data);
        let answer = self.rpc.call(WRITE, &args.0)?;
        let (written, _, _) = has_written(&answer, data.len())?;
        if written != data.len() {
            return Err(Fail::Away("a short write to an epoch file".to_owned()));
        }
        Ok(())
    }

    /// Acquires monotonic fencing epoch `epoch` for volume `name` via atomic
    /// sidecar rename of `<name>.epoch`. Refuses with [`Fail::Fenced`] if a
    /// strictly higher epoch already holds the volume.
    pub fn fence_epoch(&mut self, name: &str, epoch: u64) -> Result<(), Fail> {
        if epoch == 0 {
            return Err(Fail::Refused("fencing epoch must be non-zero".to_owned()));
        }
        let epoch_name = epoch_file(name);
        if let Some(current) = self.read_epoch(&epoch_name)? {
            if current > epoch {
                return Err(Fail::Fenced(format!(
                    "epoch {current} already holds {name} (ours is {epoch})"
                )));
            }
            if current == epoch {
                return Ok(());
            }
        }
        let tmp = format!("{epoch_name}.tmp.{epoch}");
        let payload = format!("{epoch}\n");
        self.write_small(&tmp, payload.as_bytes())?;
        if let Err(e) = self.rename(&tmp, &epoch_name) {
            let _ = self.remove(&tmp);
            return Err(e);
        }
        // Re-read after rename to catch a concurrent race with a higher epoch.
        if let Some(current) = self.read_epoch(&epoch_name)?
            && current > epoch
        {
            return Err(Fail::Fenced(format!(
                "epoch {current} took {name} ahead of {epoch}"
            )));
        }
        Ok(())
    }

    /// The file `name` as a volume of `length` bytes, fenced at `epoch`.
    pub fn open_fenced(mut self, name: &str, length: u64, epoch: u64) -> Result<File, Fail> {
        self.fence_epoch(name, epoch)?;
        let mut file = self.volume(name, length)?;
        file.fence = Some(NfsFence {
            epoch_name: epoch_file(name),
            epoch,
            checked: Instant::now(),
        });
        Ok(file)
    }

    /// The file `name` as a volume of `length` bytes.
    pub fn volume(mut self, name: &str, length: u64) -> Result<File, Fail> {
        let (file, is) = (self.find(name)?)
            .ok_or_else(|| Fail::Refused(format!("the volume's file {name} is gone from it")))?;
        if is < length {
            let why = format!("the volume's file {name} is {is} bytes there, not {length}");
            return Err(Fail::Refused(why));
        }
        Ok(File {
            share: self,
            file,
            run: None,
            // What a run of the service before this one wrote.
            unflushed: true,
            fence: None,
        })
    }

    fn named(&self, name: &str) -> Out {
        of(&self.root).opaque(name.as_bytes())
    }
}

/// A file or folder as the first thing a call names.
fn of(file: &Handle) -> Out {
    Out::default().opaque(&file.0)
}

fn done_after_attributes(r: &mut In<'_>) -> Result<(), Fail> {
    let status = r.u32()?;
    attributes(r)?;
    if status == 0 {
        Ok(())
    } else {
        Err(failed(status))
    }
}

/// A volume that is a file on a share.
#[derive(Debug)]
pub struct File {
    share: Share,
    file: Handle,
    /// What the box calls its present run, since the first write that wasn't
    /// flushed. Another one means that it restarted, and may have lost those.
    run: Option<u64>,
    unflushed: bool,
    fence: Option<NfsFence>,
}

impl File {
    /// The share, for the file's own name and length.
    pub fn share(&mut self) -> &mut Share {
        &mut self.share
    }

    /// Verifies that no higher epoch has taken over this volume.
    fn check_fence(&mut self, force: bool) -> Result<(), Fail> {
        let Some((epoch_name, epoch)) = self.fence.as_ref().and_then(|f| {
            (force || f.checked.elapsed() >= FENCE_CHECK_EVERY)
                .then(|| (f.epoch_name.clone(), f.epoch))
        }) else {
            return Ok(());
        };
        let current = self.share.read_epoch(&epoch_name)?;
        if let Some(f) = self.fence.as_mut() {
            f.checked = Instant::now();
        }
        if let Some(current) = current
            && current > epoch
        {
            return Err(Fail::Fenced(format!(
                "epoch {current} took over from {epoch}"
            )));
        }
        Ok(())
    }

    /// Holds a run the box names against the one before.
    fn same_run(&mut self, run: u64) -> Result<(), Fail> {
        if *self.run.get_or_insert(run) == run {
            return Ok(());
        }
        self.run = None;
        self.unflushed = false;
        Err(Fail::Forgot)
    }

    /// One answer to one of the calls in `sent`, and what the call was for.
    fn answer<T>(&mut self, sent: &mut Vec<(u32, T)>) -> Result<(T, Vec<u8>), Fail> {
        let (xid, answer) = self.share.rpc.receive()?;
        let at = sent.iter().position(|(x, _)| *x == xid);
        let at = at.ok_or_else(|| garbled("the answer to a call of ours"))?;
        Ok((sent.swap_remove(at).1, answer))
    }

    fn ask_read(&mut self, offset: u64, length: u32) -> Result<u32, Fail> {
        let args = of(&self.file).u64(offset).u32(length);
        self.share.rpc.send(READ, &args.0)
    }

    fn ask_write(&mut self, offset: u64, data: &[u8]) -> Result<u32, Fail> {
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let args = of(&self.file).u64(offset).u32(length).u32(UNSTABLE);
        self.share.rpc.send(WRITE, &args.opaque(data).0)
    }
}

/// How many bytes a read's answer has, copied into `to`.
fn has_read(answer: &[u8], to: &mut [u8]) -> Result<usize, Fail> {
    let mut r = In(answer);
    done_after_attributes(&mut r)?;
    let (_count, _end) = (r.u32()?, r.u32()?);
    let data = r.opaque(to.len())?;
    if data.is_empty() {
        let why = "the volume's file is shorter there than it was".to_owned();
        return Err(Fail::Refused(why));
    }
    if let Some(to) = to.get_mut(..data.len()) {
        to.copy_from_slice(data);
    }
    Ok(data.len())
}

/// How many bytes a write's answer says were written, whether they are safe
/// already, and the box's run.
fn has_written(answer: &[u8], asked: usize) -> Result<(usize, bool, u64), Fail> {
    let mut r = In(answer);
    let status = r.u32()?;
    change(&mut r)?;
    if status != 0 {
        return Err(failed(status));
    }
    let count = usize::try_from(r.u32()?).unwrap_or(usize::MAX);
    if count == 0 || count > asked {
        return Err(garbled("a write of ours"));
    }
    Ok((count, r.u32()? == FILE_SYNC, r.u64()?))
}

fn after(offset: u64, n: usize) -> u64 {
    offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX))
}

impl Remote for File {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
        let most = usize::try_from(self.share.read_most).unwrap_or(usize::MAX);
        let mut left: Vec<(u64, &mut [u8])> = Vec::new();
        let mut at = offset;
        for part in data.chunks_mut(most) {
            let next = after(at, part.len());
            left.push((at, part));
            at = next;
        }
        left.reverse();
        let mut sent: Vec<(u32, (u64, &mut [u8]))> = Vec::new();
        while !(left.is_empty() && sent.is_empty()) {
            while sent.len() < UNDER_WAY
                && let Some((at, part)) = left.pop()
            {
                let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
                sent.push((self.ask_read(at, length)?, (at, part)));
            }
            let ((at, part), answer) = self.answer(&mut sent)?;
            let n = has_read(&answer, part)?;
            // The rest of a read that was cut short.
            let rest = part.get_mut(n..).unwrap_or_default();
            if !rest.is_empty() {
                left.push((after(at, n), rest));
            }
        }
        Ok(())
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
        self.check_fence(false)?;
        let most = usize::try_from(self.share.write_most).unwrap_or(usize::MAX);
        let mut left: Vec<(u64, &[u8])> = Vec::new();
        let mut at = offset;
        for part in data.chunks(most) {
            left.push((at, part));
            at = after(at, part.len());
        }
        left.reverse();
        let mut sent: Vec<(u32, (u64, &[u8]))> = Vec::new();
        // A box that restarted part way: every answer is still read, so that
        // the connection can be used again.
        let mut kept = Ok(());
        while !(left.is_empty() && sent.is_empty()) {
            while sent.len() < UNDER_WAY
                && let Some((at, part)) = left.pop()
            {
                sent.push((self.ask_write(at, part)?, (at, part)));
            }
            let ((at, part), answer) = self.answer(&mut sent)?;
            let (n, safe, run) = has_written(&answer, part.len())?;
            if !safe {
                self.unflushed = true;
                kept = kept.and(self.same_run(run));
            }
            let rest = part.get(n..).unwrap_or_default();
            if !rest.is_empty() {
                left.push((after(at, n), rest));
            }
        }
        kept
    }

    fn flush(&mut self) -> Result<(), Fail> {
        self.check_fence(true)?;
        if !self.unflushed {
            return Ok(());
        }
        // From 0, 0 bytes: the whole file.
        let args = of(&self.file).u64(0).u32(0);
        let answer = self.share.rpc.call(COMMIT, &args.0)?;
        let mut r = In(&answer);
        let status = r.u32()?;
        change(&mut r)?;
        if status != 0 {
            return Err(failed(status));
        }
        let run = r.u64()?;
        self.same_run(run)?;
        (self.run, self.unflushed) = (None, false);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
