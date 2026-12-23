//! Emptying a slot's directory on `reset` (0017), apart from the rest of
//! the slot's launcher so the tests can run it.

use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawDir, openat, unlinkat};
use rustix::io::Errno;

/// Everything below `dir`, the slot's directory, removed; `dir` itself
/// stays. Never follows a link, and never recurses: it walks down one
/// directory at a time, holding one fd and the names on the way down,
/// and back up through `..`, which nothing can move meanwhile, since only
/// this launcher has the slot's uid once `run/` is empty. Each directory is
/// made `0700` before it is read, so a child cannot keep its slot out of use
/// with a mode-000 directory, and no depth is too deep.
pub(crate) fn empty(dir: &str) -> Result<(), Errno> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::chmod(dir, Mode::RWXU)?;
    let mut at = rustix::fs::open(dir, dir_flags, Mode::empty())?;
    let mut down: Vec<std::ffi::CString> = Vec::new();
    loop {
        match first_entry(&at)? {
            Some((name, true)) => {
                rustix::fs::chmodat(&at, name.as_c_str(), Mode::RWXU, AtFlags::empty())?;
                at = openat(&at, name.as_c_str(), dir_flags, Mode::empty())?;
                down.push(name);
            }
            Some((name, false)) => unlinkat(&at, name.as_c_str(), AtFlags::empty())?,
            None => {
                let Some(name) = down.pop() else {
                    return Ok(());
                };
                at = openat(&at, c"..", dir_flags, Mode::empty())?;
                unlinkat(&at, name.as_c_str(), AtFlags::REMOVEDIR)?;
            }
        }
    }
}

/// The first entry of `dir` but `.` and `..`, and whether it is a
/// directory, read from the start.
fn first_entry(dir: &OwnedFd) -> Result<Option<(std::ffi::CString, bool)>, Errno> {
    rustix::fs::seek(dir, rustix::fs::SeekFrom::Start(0))?;
    let mut buf = [MaybeUninit::uninit(); 4096];
    let mut entries = RawDir::new(dir, &mut buf);
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let is_dir = match entry.file_type() {
            FileType::Directory => true,
            FileType::Unknown => {
                let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                FileType::from_raw_mode(st.st_mode) == FileType::Directory
            }
            _ => false,
        };
        return Ok(Some((name.to_owned(), is_dir)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
