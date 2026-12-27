//! Folders and whole small files on a share, for a backup repository (row 25):
//! a folder made or found, a file written whole and then given its name, a
//! name given only if nothing has it, a folder's entries, and the box's own
//! clock. A volume's file needs none of this.

use super::{
    COMMIT, CREATE, EXISTS, GETATTR, GUARDED, Handle, LOOKUP, NO_ENTRY, READ, REGULAR_FILE, REMOVE,
    RENAME, SETATTR, Share, UNSTABLE, WRITE, after, change, done, done_after_attributes, failed,
    handle, has_read, has_written, of, set,
};
use crate::Fail;
use crate::wire::{In, Out, garbled};

const MKDIR: u32 = 9;
const LINK: u32 = 15;
const READDIRPLUS: u32 = 17;
const FOLDER: u32 = 2;
/// The longest name a folder's entry may have.
const MAX_NAME: usize = 255;
/// What one READDIRPLUS answer may hold: well under an RPC answer's limit.
const LIST_ANSWER: u32 = 256 << 10;
/// The most entries a folder may have here, so that a box that never says
/// it is done can't fill the memory.
pub const MAX_ENTRIES: usize = 4 << 20;
/// Changes a time to the box's own now (`time_how` 1).
const SERVER_TIME: u32 = 1;

/// A file or folder that a folder has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub handle: Handle,
    pub folder: bool,
    pub length: u64,
    /// When it was last written, seconds since 1970 by the box's clock.
    pub modified: i64,
}

/// Its kind, length and time of change from a whole `fattr3`.
fn full(attributes: &[u8]) -> Result<(u32, u64, i64), Fail> {
    let mut a = In(attributes);
    let kind = a.u32()?;
    a.take(16)?;
    let length = a.u64()?;
    // used, rdev, fsid, fileid and the access time.
    a.take(40)?;
    let modified = i64::from(a.u32()?);
    Ok((kind, length, modified))
}

/// Attributes that may be there.
fn maybe(r: &mut In<'_>) -> Result<Option<(u32, u64, i64)>, Fail> {
    if r.u32()? == 0 {
        return Ok(None);
    }
    full(r.take(84)?).map(Some)
}

/// A handle that may be there.
fn maybe_handle(r: &mut In<'_>) -> Result<Option<Handle>, Fail> {
    if r.u32()? == 0 {
        return Ok(None);
    }
    handle(r).map(Some)
}

fn name_ok(name: &str) -> Result<(), Fail> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || name == "."
        || name == ".."
        || name.contains(['/', '\0'])
    {
        return Err(Fail::Refused(format!("{name:?} is no name for a file")));
    }
    Ok(())
}

impl Share {
    /// The share's own folder.
    pub fn root(&self) -> Handle {
        self.root.clone()
    }

    fn in_folder(folder: &Handle, name: &str) -> Result<Out, Fail> {
        name_ok(name)?;
        Ok(of(folder).opaque(name.as_bytes()))
    }

    fn found(
        &mut self,
        handle: Handle,
        attributes: Option<(u32, u64, i64)>,
    ) -> Result<Found, Fail> {
        let (kind, length, modified) = match attributes {
            Some(a) => a,
            None => self.attributes_full(&handle)?,
        };
        Ok(Found {
            handle,
            folder: kind == FOLDER,
            length,
            modified,
        })
    }

    fn attributes_full(&mut self, file: &Handle) -> Result<(u32, u64, i64), Fail> {
        let answer = self.rpc.call(GETATTR, &of(file).0)?;
        let mut r = In(&answer);
        done(&mut r)?;
        full(r.take(84)?)
    }

    /// What `folder` has as `name`, a file or a folder.
    pub fn look(&mut self, folder: &Handle, name: &str) -> Result<Option<Found>, Fail> {
        let answer = self.rpc.call(LOOKUP, &Self::in_folder(folder, name)?.0)?;
        let mut r = In(&answer);
        match r.u32()? {
            0 => {}
            NO_ENTRY => return Ok(None),
            status => return Err(failed(status)),
        }
        let file = handle(&mut r)?;
        let attributes = maybe(&mut r)?;
        self.found(file, attributes).map(Some)
    }

    /// The folder `name` in `folder`, made if it isn't there.
    pub fn folder(&mut self, folder: &Handle, name: &str) -> Result<Handle, Fail> {
        let args = Self::in_folder(folder, name)?.bytes(&set(Some(0o700), None).0);
        let answer = self.rpc.call(MKDIR, &args.0)?;
        let mut r = In(&answer);
        match r.u32()? {
            0 => {
                if let Some(made) = maybe_handle(&mut r)? {
                    return Ok(made);
                }
            }
            EXISTS => {}
            status => return Err(failed(status)),
        }
        match self.look(folder, name)? {
            Some(f) if f.folder => Ok(f.handle),
            Some(_) => Err(Fail::Refused(format!(
                "{name} there is a file, not a folder"
            ))),
            None => Err(Fail::Away("the folder it made isn't there".to_owned())),
        }
    }

    /// Makes the empty file `name` in `folder`, which nothing may have yet.
    pub fn new_file(&mut self, folder: &Handle, name: &str) -> Result<Handle, Fail> {
        let args = Self::in_folder(folder, name)?.u32(GUARDED);
        let args = args.bytes(&set(Some(0o600), None).0);
        let answer = self.rpc.call(CREATE, &args.0)?;
        let mut r = In(&answer);
        match r.u32()? {
            0 => {}
            status => return Err(failed(status)),
        }
        if let Some(made) = maybe_handle(&mut r)? {
            return Ok(made);
        }
        match self.look(folder, name)? {
            Some(f) if !f.folder => Ok(f.handle),
            _ => Err(Fail::Away("the file it made isn't there".to_owned())),
        }
    }

    /// Writes `data` into `file` from its start and has the box keep it. A
    /// box that restarted on the way is [`Fail::Forgot`]: write it all again.
    pub fn write_all(&mut self, file: &Handle, data: &[u8]) -> Result<(), Fail> {
        let most = usize::try_from(self.write_most).unwrap_or(usize::MAX);
        let mut run = None;
        let mut same = |now: u64| match run.get_or_insert(now) {
            was if *was == now => Ok(()),
            _ => Err(Fail::Forgot),
        };
        let mut at = 0u64;
        let mut left = data;
        while !left.is_empty() {
            let part = left.get(..most.min(left.len())).unwrap_or(left);
            let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
            let args = of(file).u64(at).u32(length).u32(UNSTABLE).opaque(part);
            let answer = self.rpc.call(WRITE, &args.0)?;
            let (n, _, now) = has_written(&answer, part.len())?;
            same(now)?;
            left = left.get(n..).unwrap_or_default();
            at = after(at, n);
        }
        let answer = self.rpc.call(COMMIT, &of(file).u64(0).u32(0).0)?;
        let mut r = In(&answer);
        let status = r.u32()?;
        change(&mut r)?;
        if status != 0 {
            return Err(failed(status));
        }
        same(r.u64()?)
    }

    /// The whole of `file`, which is `length` bytes long.
    pub fn read_all(&mut self, file: &Handle, length: u64) -> Result<Vec<u8>, Fail> {
        let length = usize::try_from(length).map_err(|_| garbled("a length we can hold"))?;
        let mut data = vec![0u8; length];
        let most = usize::try_from(self.read_most).unwrap_or(usize::MAX);
        let mut at = 0usize;
        while at < length {
            let ask = most.min(length.saturating_sub(at));
            let ask32 = u32::try_from(ask).unwrap_or(u32::MAX);
            let offset = u64::try_from(at).unwrap_or(u64::MAX);
            let answer = self.rpc.call(READ, &of(file).u64(offset).u32(ask32).0)?;
            let to = data.get_mut(at..at.saturating_add(ask)).unwrap_or_default();
            let n = has_read(&answer, to)?;
            at = at.saturating_add(n);
        }
        Ok(data)
    }

    /// Gives `file` the name `name` in `folder` too, if nothing has it:
    /// `false` if something does.
    pub fn link(&mut self, file: &Handle, folder: &Handle, name: &str) -> Result<bool, Fail> {
        let args = of(file).bytes(&Self::in_folder(folder, name)?.0);
        let answer = self.rpc.call(LINK, &args.0)?;
        match In(&answer).u32()? {
            0 => Ok(true),
            EXISTS => Ok(false),
            status => Err(failed(status)),
        }
    }

    /// Moves `from` in `from_folder` to `to` in `to_folder`, in place of what
    /// has that name.
    pub fn move_to(
        &mut self,
        from_folder: &Handle,
        from: &str,
        to_folder: &Handle,
        to: &str,
    ) -> Result<(), Fail> {
        let args = Self::in_folder(from_folder, from)?.bytes(&Self::in_folder(to_folder, to)?.0);
        let answer = self.rpc.call(RENAME, &args.0)?;
        done(&mut In(&answer))
    }

    /// Deletes the file `name` in `folder`. One that is gone already is fine.
    pub fn remove_from(&mut self, folder: &Handle, name: &str) -> Result<(), Fail> {
        let answer = self.rpc.call(REMOVE, &Self::in_folder(folder, name)?.0)?;
        match In(&answer).u32()? {
            0 | NO_ENTRY => Ok(()),
            status => Err(failed(status)),
        }
    }

    /// What `folder` has, but `.` and `..`, in the box's order.
    pub fn entries(&mut self, folder: &Handle) -> Result<Vec<(String, Found)>, Fail> {
        let mut all = Vec::new();
        let (mut cookie, mut verifier) = (0u64, [0u8; 8]);
        loop {
            let args = of(folder)
                .u64(cookie)
                .bytes(&verifier)
                .u32(LIST_ANSWER / 4)
                .u32(LIST_ANSWER);
            let answer = self.rpc.call(READDIRPLUS, &args.0)?;
            let mut r = In(&answer);
            done_after_attributes(&mut r)?;
            verifier.copy_from_slice(r.take(8)?);
            let mut any = false;
            while r.u32()? == 1 {
                any = true;
                let _id = r.u64()?;
                let name = r.opaque(MAX_NAME)?;
                cookie = r.u64()?;
                let attributes = maybe(&mut r)?;
                let file = maybe_handle(&mut r)?;
                let name = std::str::from_utf8(name).map_err(|_| garbled("a name"))?;
                if name == "." || name == ".." {
                    continue;
                }
                let file = match file {
                    Some(f) => f,
                    None => match self.look(folder, name)? {
                        Some(f) => {
                            all.push((name.to_owned(), f));
                            continue;
                        }
                        // Gone since.
                        None => continue,
                    },
                };
                let found = self.found(file, attributes)?;
                all.push((name.to_owned(), found));
                if all.len() > MAX_ENTRIES {
                    return Err(Fail::Refused("a folder with too many files".to_owned()));
                }
            }
            if r.u32()? == 1 {
                return Ok(all);
            }
            if !any {
                return Err(garbled("a folder's next entries"));
            }
        }
    }

    /// The box's clock now, by marking `file` as changed by it.
    pub fn clock(&mut self, file: &Handle) -> Result<i64, Fail> {
        // No mode, owner, group, length or access time; the box's own now
        // as the time of change; no guard.
        let set = Out::default()
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(SERVER_TIME)
            .u32(0);
        let answer = self.rpc.call(SETATTR, &of(file).bytes(&set.0).0)?;
        let mut r = In(&answer);
        let status = r.u32()?;
        change(&mut r)?;
        if status != 0 {
            return Err(failed(status));
        }
        let (kind, _, modified) = self.attributes_full(file)?;
        if kind != REGULAR_FILE {
            return Err(Fail::Refused(
                "the clock's file isn't a plain file".to_owned(),
            ));
        }
        Ok(modified)
    }
}
