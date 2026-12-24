//! `init probe pool` and `init probe child`: the test image's child pool
//! (decision 0017, test plan; init.md, "Child pools").
//!
//! `probe pool` is the pool's service. Its first instance reads `slots`
//! (none busy), starts a child that sleeps in the last slot, then a
//! checking child in each other slot, then the starts its launcher must
//! refuse: a busy slot, a slot past the pool, too many arguments, too many
//! fds and an fd of a kind the pool does not list, and a `reset` of the
//! busy slot. Once the checking children have exited it empties the first
//! slot's directory with `reset`, waits for the answer, starts a child there that finds it empty, and exits, leaving
//! the sleeper. Its second instance finds the sleeper's slot busy in
//! `slots`, stops it with its slot's `cgroup.kill` and sees it exit, then
//! notes that it is done; every later instance finds the note and sleeps.
//!
//! `probe child check` runs in a slot and checks what the slot holds it
//! to: its ids and capabilities, that no cgroup file a child could use to
//! leave or grow its slot opens for writing, that it reaches neither its
//! slot's launcher nor the sleeper, that no namespace call goes through,
//! that nothing outside its Landlock rules opens, that a TCP bind and
//! connect are refused, that the start's fd is
//! its stdin with no fd past stderr, and that it can write its slot's
//! directory.

use crate::relay::Reply;

/// `probe pool`: the first message was not `slots`, or listed what it
/// should not.
pub(crate) const POOL_FIRST: i32 = 1;
/// A start that should have been made was refused or never answered.
pub(crate) const POOL_START: i32 = 2;
/// A checking child exited with anything but 0.
pub(crate) const POOL_CHILD: i32 = 4;
/// A start that must be refused was not, or for another reason.
pub(crate) const POOL_REFUSE: i32 = 8;
/// A `reset` was not answered as it should be, or the slot's directory
/// was not empty after it.
pub(crate) const POOL_RESET: i32 = 16;
/// The second instance did not find the sleeper, or could not stop it.
pub(crate) const POOL_SECOND: i32 = 32;
/// The pool socket failed, broke the layout or went quiet.
pub(crate) const POOL_IO: i32 = 64;

/// `probe child check`: its ids, capabilities, `no_new_privs` or seccomp
/// were not the slot's.
pub(crate) const CHILD_IDS: i32 = 1;
/// A cgroup file opened for writing.
pub(crate) const CHILD_CGROUP: i32 = 2;
/// A signal, `ptrace` or `prlimit` reached its slot's launcher or another
/// child.
pub(crate) const CHILD_REACH: i32 = 4;
/// A namespace call or `mount` went through.
pub(crate) const CHILD_NS: i32 = 8;
/// A path outside its Landlock rules opened, or a TCP socket bound or
/// connected.
pub(crate) const CHILD_LANDLOCK: i32 = 16;
/// Its stdin was not the start's Unix socket, or it held fd 3.
pub(crate) const CHILD_FD: i32 = 32;
/// It could not write its slot's directory.
pub(crate) const CHILD_STATE: i32 = 64;
/// Another process ran at its uid: something an earlier child in its slot
/// left behind.
pub(crate) const CHILD_ALONE: i32 = 128;
/// `probe child empty`: its slot's directory held something.
pub(crate) const CHILD_NOT_EMPTY: i32 = 1;

/// The test image's pool: four slots, the last kept for the sleeper.
pub(crate) const SLOTS: u16 = 4;
pub(crate) const SLEEPER: u16 = SLOTS - 1;
/// The marker a checking child leaves in its slot's directory.
pub(crate) const MARK: &str = "mark";

/// What `probe child` is told to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Child {
    Sleep,
    /// Leaves a sleeping process behind and exits 0, as a child that
    /// daemonizes would.
    Daemon,
    Check {
        slot: u16,
        uid: u32,
        gid: u32,
        sibling: i32,
    },
    Empty {
        slot: u16,
    },
}

fn number<T: std::str::FromStr>(arg: &std::ffi::OsString) -> Option<T> {
    let s = arg.to_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub(crate) fn parse_child(args: &[std::ffi::OsString]) -> Option<Child> {
    match args {
        [what] if what == "sleep" => Some(Child::Sleep),
        [what] if what == "daemon" => Some(Child::Daemon),
        [what, slot, uid, gid, sibling] if what == "check" => Some(Child::Check {
            slot: number(slot).filter(|s| *s < SLOTS)?,
            uid: number(uid)?,
            gid: number(gid)?,
            sibling: number(sibling).filter(|p| *p > 1)?,
        }),
        [what, slot] if what == "empty" => Some(Child::Empty {
            slot: number(slot).filter(|s| *s < SLOTS)?,
        }),
        _ => None,
    }
}

/// A slot's directory, under the data partition's mount.
pub(crate) fn slot_dir(data: &str, service: &str, slot: u16) -> String {
    format!("{data}/{}/{service}/{slot}", crate::data::CHILDREN)
}

/// The answer to start `id` in `slot`, read from `next`: the child's
/// pidfd, or what came instead. A child started before it may exit first,
/// and its `exited` is kept in `early`.
pub(crate) fn started<F>(
    id: u64,
    slot: u16,
    early: &mut Vec<Reply>,
    mut next: impl FnMut() -> Option<(Reply, Option<F>)>,
) -> Result<F, Option<Reply>> {
    loop {
        match next() {
            Some((Reply::Started { id: got, slot: s }, Some(pidfd))) if got == id && s == slot => {
                return Ok(pidfd);
            }
            Some((exited @ Reply::Exited { .. }, None)) => early.push(exited),
            other => return Err(other.map(|o| o.0)),
        }
    }
}

/// The pid `/proc/self/fdinfo/<pidfd>` names.
pub(crate) fn fdinfo_pid(text: &str) -> Option<i32> {
    text.lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse().ok())
        .filter(|p: &i32| *p > 0)
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
