//! A service's launcher before it waits for its first `start` (init.md,
//! "Launchers", steps 1 to 10): the order of its steps, the ids and
//! capabilities it ends with, and what the kernel must show afterwards. Pure;
//! `linux` makes the system calls.
//!
//! PID 1 forks one launcher per service, as root, before its own drop. Each
//! launcher then drops to its service's uid and gid at once, keeping only the
//! service's `ambient` capabilities, so no process outside the boot can start
//! anything under another uid (PID 1 never holds `CAP_SETUID`).

#![cfg_attr(not(test), allow(dead_code))]

use crate::config::Service;
use crate::config::pool::{MAX_POOL_UID, MIN_POOL_UID, Pool};
use crate::machine::Failure;
use crate::privilege::State;

/// `NOROOT` and `NO_SETUID_FIXUP`, each with its lock (init.md, step 4).
/// `NO_CAP_AMBIENT_RAISE` stays clear: a service with capabilities gets them
/// through the ambient set, which its child raises before `execve`.
pub(crate) const SECUREBITS: u32 = 0b1111;

/// The capabilities `init check` lets a service hold, by name and number.
/// Anything else is refused here too, so a launcher never trusts the check
/// alone with a capability.
const CAPABILITIES: [(&str, u8); 4] = [
    ("CAP_NET_ADMIN", 12),
    ("CAP_NET_RAW", 13),
    ("CAP_SYS_TIME", 25),
    ("CAP_BPF", 39),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// `close_range` on everything but the socket and the service's pipe
    /// write ends.
    CloseFds,
    /// `/dev/null`, the service's `run/` group and its own
    /// `oom_score_adj`, the only files it opens.
    OpenFiles,
    /// -1000 while still uid 0, which also sets its minimum to -1000, so it
    /// can write -1000 again after each `clone3` without a capability.
    OomScore,
    /// Set and lock [`SECUREBITS`].
    Securebits,
    /// Cut the bounding set to the service's capabilities.
    BoundingSet,
    Groups,
    Gid,
    Uid,
    /// Permitted and inheritable the service's capabilities, effective empty.
    Capabilities,
    Dumpable,
    NoNewPrivs,
    /// Build the service's Landlock ruleset and load its seccomp program
    /// into memory, so no start opens a path.
    BuildSandbox,
    /// Apply its own Landlock ruleset and seccomp filter: the service's,
    /// widened only by what starting it takes.
    OwnSandbox,
}

impl Step {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Step::CloseFds => "launcher: close_range",
            Step::OpenFiles => "launcher: open",
            Step::OomScore => "launcher: oom_score_adj",
            Step::Securebits => "launcher: securebits",
            Step::BoundingSet => "launcher: bounding set",
            Step::Groups => "launcher: setgroups",
            Step::Gid => "launcher: setresgid",
            Step::Uid => "launcher: setresuid",
            Step::Capabilities => "launcher: capset",
            Step::Dumpable => "launcher: dumpable",
            Step::NoNewPrivs => "launcher: no_new_privs",
            Step::BuildSandbox => "launcher: build sandbox",
            Step::OwnSandbox => "launcher: own sandbox",
        }
    }
}

/// Up to and including the drop, in init.md's order. The fds go first so
/// nothing PID 1 opened survives into a process at the service's uid. The
/// OOM score is set while still uid 0. The securebits and the bounding set
/// need `CAP_SETPCAP`, the id changes `CAP_SETUID` and `CAP_SETGID`, and
/// `capset` comes after them because with `NO_SETUID_FIXUP` the uid change
/// leaves the sets for it to narrow.
pub(crate) const DROP: [Step; 11] = [
    Step::CloseFds,
    Step::OpenFiles,
    Step::OomScore,
    Step::Securebits,
    Step::BoundingSet,
    Step::Groups,
    Step::Gid,
    Step::Uid,
    Step::Capabilities,
    Step::Dumpable,
    Step::NoNewPrivs,
];

/// After the kernel has confirmed the drop. Building comes before applying
/// because the launcher's own Landlock domain would stop it opening the
/// service's files.
pub(crate) const SANDBOX: [Step; 2] = [Step::BuildSandbox, Step::OwnSandbox];

/// What a launcher becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ids {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// The service's `groups`, sorted, then zeros ([`crate::privilege::group_ids`]).
    pub(crate) groups: crate::privilege::GroupIds,
    /// How many of `groups` are its.
    pub(crate) ngroups: usize,
    /// The service's `ambient` list as a capability mask.
    pub(crate) capabilities: u64,
}

/// The ids for a service's launcher. Refuses uid or gid 0 and any
/// capability outside [`CAPABILITIES`], whatever `init check` said: a
/// launcher is the one process that changes uid, so it checks for itself.
pub(crate) fn ids(service: &Service) -> Result<Ids, &'static str> {
    if service.uid == 0 || service.gid == 0 {
        return Err("launcher: uid or gid 0");
    }
    let mut capabilities = 0u64;
    for name in &service.ambient {
        let (_, bit) = CAPABILITIES
            .iter()
            .find(|(known, _)| known == name)
            .ok_or("launcher: unknown capability")?;
        capabilities |= 1u64 << bit;
    }
    // As `init check` holds them: few, none root's, and none twice.
    let mut groups = service.groups.clone();
    groups.sort_unstable();
    groups.dedup();
    if groups.len() != service.groups.len()
        || groups.len() > crate::privilege::MAX_GROUPS
        || groups.contains(&0)
    {
        return Err("launcher: groups");
    }
    Ok(Ids {
        uid: service.uid,
        gid: service.gid,
        ngroups: groups.len(),
        groups: crate::privilege::group_ids(groups),
        capabilities,
    })
}

/// The ids for slot `slot` of a pool's launcher (0017): the slot's uid and
/// the pool's group, and no capability. Refuses a slot outside the pool and
/// a uid outside the pool range, whatever `init check` said.
pub(crate) fn slot_ids(pool: &Pool, slot: u32) -> Result<Ids, &'static str> {
    if slot >= pool.count || pool.gid == 0 {
        return Err("launcher: slot");
    }
    let uid = pool
        .first_uid
        .checked_add(slot)
        .filter(|uid| (MIN_POOL_UID..=MAX_POOL_UID).contains(uid))
        .ok_or("launcher: slot")?;
    Ok(Ids {
        uid,
        gid: pool.gid,
        groups: [0; crate::privilege::MAX_GROUPS],
        ngroups: 0,
        capabilities: 0,
    })
}

/// What is wrong with the launcher's state after the drop, if anything, as
/// the step name. As with PID 1's own drop, success from every call is not
/// enough: the kernel has to show it.
pub(crate) fn check(ids: Ids, state: &State) -> Result<(), &'static str> {
    if state.uid != [ids.uid; 3] {
        return Err("launcher: verify uid");
    }
    if state.gid != [ids.gid; 3] {
        return Err("launcher: verify gid");
    }
    if state.fsuid != ids.uid || state.fsgid != ids.gid {
        return Err("launcher: verify fsuid");
    }
    if state.groups != ids.ngroups || state.group_ids != ids.groups {
        return Err("launcher: verify groups");
    }
    if state.permitted != ids.capabilities {
        return Err("launcher: verify permitted");
    }
    if state.inheritable != ids.capabilities {
        return Err("launcher: verify inheritable");
    }
    if state.effective != 0 {
        return Err("launcher: verify effective");
    }
    if state.ambient != 0 {
        return Err("launcher: verify ambient");
    }
    if state.bounding != ids.capabilities {
        return Err("launcher: verify bounding");
    }
    if state.securebits != SECUREBITS {
        return Err("launcher: verify securebits");
    }
    if !state.no_new_privs {
        return Err("launcher: verify no_new_privs");
    }
    if state.dumpable {
        return Err("launcher: verify dumpable");
    }
    Ok(())
}

pub(crate) trait LauncherOps {
    fn apply(&mut self, step: Step, ids: Ids) -> Result<(), i32>;
    fn read_back(&mut self) -> Result<State, i32>;
}

/// Every step name [`ids`] and [`set_up`] can fail with, and the launcher's
/// own move into its group, which comes before them. A launcher reports a
/// failure to PID 1 as its index here, one byte, and PID 1 takes the name
/// from the same list, so nothing the launcher sends becomes text PID 1
/// records.
pub(crate) const FAILURES: [&str; 30] = [
    "launcher: uid or gid 0",
    "launcher: unknown capability",
    "launcher: cgroup",
    "launcher: close_range",
    "launcher: open",
    "launcher: oom_score_adj",
    "launcher: securebits",
    "launcher: bounding set",
    "launcher: setgroups",
    "launcher: setresgid",
    "launcher: setresuid",
    "launcher: capset",
    "launcher: dumpable",
    "launcher: no_new_privs",
    "launcher: read back",
    "launcher: verify uid",
    "launcher: verify gid",
    "launcher: verify fsuid",
    "launcher: verify groups",
    "launcher: verify permitted",
    "launcher: verify inheritable",
    "launcher: verify effective",
    "launcher: verify ambient",
    "launcher: verify bounding",
    "launcher: verify securebits",
    "launcher: verify no_new_privs",
    "launcher: verify dumpable",
    "launcher: build sandbox",
    "launcher: own sandbox",
    "launcher: slot",
];

/// The index of `step` in [`FAILURES`].
pub(crate) fn failure_code(step: &str) -> Option<u8> {
    FAILURES
        .iter()
        .position(|known| *known == step)
        .and_then(|i| u8::try_from(i).ok())
}

/// The drop, up to the kernel's confirmation: everything a launcher does
/// before its sandbox. The first failing step, or a state the kernel does
/// not confirm, stops it.
pub(crate) fn drop_privilege(ops: &mut impl LauncherOps, ids: Ids) -> Result<State, Failure> {
    for step in DROP {
        ops.apply(step, ids).map_err(|errno| Failure {
            step: step.name(),
            errno,
        })?;
    }
    let state = ops.read_back().map_err(|errno| Failure {
        step: "launcher: read back",
        errno,
    })?;
    // EPERM: the kernel disagrees with what was asked for.
    check(ids, &state).map_err(|step| Failure { step, errno: 1 })?;
    Ok(state)
}

/// Runs the launcher's steps up to its wait for `start`, all before it
/// reports `up`, so a missing path or a program too long is a launcher
/// failure recorded at boot, not a crash loop at the first start. The
/// first failing step, or a drop the kernel does not confirm, stops it: a
/// launcher that is not exactly its service's uid with exactly its
/// capabilities, inside its sandbox, must start nothing.
pub(crate) fn set_up(ops: &mut impl LauncherOps, ids: Ids) -> Result<State, Failure> {
    let state = drop_privilege(ops, ids)?;
    for step in SANDBOX {
        ops.apply(step, ids).map_err(|errno| Failure {
            step: step.name(),
            errno,
        })?;
    }
    Ok(state)
}

/// The ranges `close_range` closes to keep exactly the fds in `kept`: the
/// socket and the output pipe, and for the join's launcher the config
/// partition on fd 3.
pub(crate) fn gaps(kept: &[u32]) -> Vec<(u32, u32)> {
    let mut kept = kept.to_vec();
    kept.sort_unstable();
    kept.dedup();
    let mut gaps = Vec::with_capacity(kept.len().saturating_add(1));
    // The first fd not yet known to be kept or closed; `None` once
    // `u32::MAX` itself is kept.
    let mut next = Some(0u32);
    for fd in kept {
        if let (Some(first), Some(last)) = (next, fd.checked_sub(1))
            && first <= last
        {
            gaps.push((first, last));
        }
        next = fd.checked_add(1);
    }
    if let Some(first) = next {
        gaps.push((first, u32::MAX));
    }
    gaps
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
