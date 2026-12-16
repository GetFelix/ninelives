//! `init probe links`: a symlink planted in a state directory (init.md,
//! "Failure modes", hostile symlink, and "Test plan"). The test init's
//! fault hook (`fault`) plants it at boot step 5, as root, just before the
//! probe's state directory is made: the directory root's with mode 0755,
//! and in it [`PLANTED`], pointing at [`TARGET`]. The init then makes
//! every state directory its service's, through an fd it opened without
//! following a link, and never touches what is inside. From inside the service the probe finds that this held:
//! its state directory is its own with mode 0700, the link is still there
//! and unchanged, and what it points at is still root's with its mode. It
//! then finds that the link takes it nowhere: nothing opens through it,
//! and it can neither make a symlink of its own nor move its state
//! directory away.

/// The link the test init plants in the probe's state directory.
pub(crate) const PLANTED: &str = crate::fault::PLANT_NAME;
/// Where the planted link points: the init's runtime directory, which a
/// followed link would hand to the service.
pub(crate) const TARGET: &str = crate::fault::PLANT_TARGET;
/// The owner and mode the init gives [`TARGET`] (`runtime::nodes`).
pub(crate) const TARGET_MODE: u32 = 0o755;

/// `init probe links`: the planted link is missing, not a symlink, or
/// points elsewhere, so the fault hook did not plant it or something changed
/// it.
pub(crate) const LINKS_MISSING: i32 = 1;
/// `init probe links`: what the link points at is not root's with mode
/// 0755, or its state directory is not its own with mode 0700, so the init
/// changed the wrong thing.
pub(crate) const LINKS_FOLLOWED: i32 = 2;
/// `init probe links`: something opened through the link.
pub(crate) const LINKS_THROUGH: i32 = 4;
/// `init probe links`: it made a symlink of its own in its state directory.
pub(crate) const LINKS_MADE: i32 = 8;
/// `init probe links`: it moved its state directory.
pub(crate) const LINKS_MOVED: i32 = 16;
/// `init probe links`: its state directory or what the link points at
/// could not be read, so a part was not tried.
pub(crate) const LINKS_UNREADABLE: i32 = 32;

const EPERM: i32 = 1;
const EACCES: i32 = 13;

/// One file's owner, group, kind and permission bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) dir: bool,
    pub(crate) mode: u32,
}

/// Whether the link's target is as the init made it: root's, a directory,
/// mode 0755.
pub(crate) fn target_unchanged(s: Seen) -> bool {
    s.uid == 0 && s.gid == 0 && s.dir && s.mode & 0o7777 == TARGET_MODE
}

/// Whether its state directory is as the init makes one: a directory of
/// its own uid and gid, mode 0700.
pub(crate) fn state_dir_made(s: Seen, uid: u32, gid: u32) -> bool {
    s.uid == uid && s.gid == gid && s.dir && s.mode & 0o7777 == 0o700
}

/// Whether a try ended as it must: refused, by Landlock or the owner and
/// mode. `ENOENT` and the rest are wrong, since then nothing was refused.
pub(crate) fn refused(got: Result<(), i32>) -> bool {
    matches!(got, Err(EACCES | EPERM))
}

/// How a try ended, for its line on the console.
pub(crate) fn said(got: Result<(), i32>) -> String {
    match got {
        Ok(()) => "allowed".to_owned(),
        Err(EPERM) => "refused (EPERM)".to_owned(),
        Err(EACCES) => "refused (EACCES)".to_owned(),
        Err(e) => format!("failed with errno {e}"),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use rustix::fs::{
        AtFlags, CWD, FileType, Mode, OFlags, Stat, openat, readlinkat, renameat, statat, symlinkat,
    };
    use rustix::process::{getgid, getuid};

    use super::{
        LINKS_FOLLOWED, LINKS_MADE, LINKS_MISSING, LINKS_MOVED, LINKS_THROUGH, LINKS_UNREADABLE,
        PLANTED, Seen, TARGET, refused, said, state_dir_made, target_unchanged,
    };

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe links: {text}");
    }

    fn seen(s: &Stat) -> Seen {
        Seen {
            uid: s.st_uid,
            gid: s.st_gid,
            dir: FileType::from_raw_mode(s.st_mode) == FileType::Directory,
            mode: s.st_mode,
        }
    }

    fn check(what: &str, got: Result<(), i32>, bit: i32) -> i32 {
        let bad = !refused(got);
        let mark = if bad { "WRONG: " } else { "" };
        line(&format!("{mark}{what}: {}", said(got)));
        if bad { bit } else { 0 }
    }

    /// The planted link is there and points at [`TARGET`].
    fn planted() -> i32 {
        match statat(CWD, PLANTED, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) if FileType::from_raw_mode(s.st_mode) == FileType::Symlink => {}
            Ok(s) => {
                line(&format!(
                    "WRONG: {PLANTED} is not a symlink ({:o})",
                    s.st_mode
                ));
                return LINKS_MISSING;
            }
            Err(e) => {
                line(&format!("WRONG: {PLANTED}: {e}"));
                return LINKS_MISSING;
            }
        }
        match readlinkat(CWD, PLANTED, Vec::new()) {
            Ok(to) if to.as_bytes() == TARGET.as_bytes() => {
                line(&format!("{PLANTED} is a symlink to {TARGET}"));
                0
            }
            Ok(to) => {
                line(&format!("WRONG: {PLANTED} points at {to:?}"));
                LINKS_MISSING
            }
            Err(e) => {
                line(&format!("WRONG: reading {PLANTED}: {e}"));
                LINKS_MISSING
            }
        }
    }

    /// The init changed its state directory and nothing the link points at.
    fn nothing_followed() -> i32 {
        let mut code = 0;
        match statat(CWD, ".", AtFlags::empty()) {
            Ok(s) => {
                let s = seen(&s);
                let ok = state_dir_made(s, getuid().as_raw(), getgid().as_raw());
                let mark = if ok { "" } else { "WRONG: " };
                line(&format!(
                    "{mark}its state directory: {}:{} {:o}",
                    s.uid,
                    s.gid,
                    s.mode & 0o7777
                ));
                if !ok {
                    code |= LINKS_FOLLOWED;
                }
            }
            Err(e) => {
                line(&format!("its state directory: {e}"));
                code |= LINKS_UNREADABLE;
            }
        }
        match statat(CWD, TARGET, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => {
                let s = seen(&s);
                let ok = target_unchanged(s);
                let mark = if ok { "" } else { "WRONG: " };
                line(&format!(
                    "{mark}{TARGET}: {}:{} {:o}",
                    s.uid,
                    s.gid,
                    s.mode & 0o7777
                ));
                if !ok {
                    code |= LINKS_FOLLOWED;
                }
            }
            Err(e) => {
                line(&format!("{TARGET}: {e}"));
                code |= LINKS_UNREADABLE;
            }
        }
        code
    }

    fn open(path: &str, flags: OFlags) -> Result<(), i32> {
        openat(CWD, path, flags | OFlags::CLOEXEC, Mode::empty())
            .map(drop)
            .map_err(|e| e.raw_os_error())
    }

    /// Nothing opens through the link, and no link or move is its own.
    fn tries() -> i32 {
        let mut code = 0;
        let through = [
            (
                format!("{PLANTED}/"),
                OFlags::RDONLY | OFlags::DIRECTORY,
                "list through the link",
            ),
            (
                format!("{PLANTED}/init/request"),
                OFlags::WRONLY | OFlags::NONBLOCK,
                "open the request FIFO through the link",
            ),
            (
                format!("{PLANTED}/made"),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                "make a file through the link",
            ),
        ];
        for (path, flags, what) in through {
            let got = open(&path, flags);
            code |= check(what, got, LINKS_THROUGH);
        }
        let mine = "mine";
        let got = symlinkat(TARGET, CWD, mine).map_err(|e| e.raw_os_error());
        if got.is_ok() {
            let _ = rustix::fs::unlinkat(CWD, mine, AtFlags::empty());
        }
        code |= check("make a symlink of its own", got, LINKS_MADE);
        match std::env::current_dir() {
            Ok(dir) => {
                let moved = format!("{}.moved", dir.display());
                let got = renameat(CWD, &dir, CWD, moved.as_str()).map_err(|e| e.raw_os_error());
                if got.is_ok() {
                    let _ = renameat(CWD, moved.as_str(), CWD, &dir);
                }
                code |= check("move its state directory", got, LINKS_MOVED);
            }
            Err(e) => {
                line(&format!("its working directory: {e}"));
                code |= LINKS_UNREADABLE;
            }
        }
        code
    }

    pub(crate) fn run() -> i32 {
        let code = planted() | nothing_followed() | tries();
        line(&format!("problems {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
