//! The inspector's check of the cgroup tree's owners against the init's
//! plan for it (init.md, "cgroups"): every group the plan makes and every
//! file in one is root's, but for the `cgroup.procs` and `cgroup.kill`
//! files the plan gives to a service's or the init's uid; every group
//! belongs to root's group; nothing is writable by its group or others;
//! and there is no group the plan does not make. Pure, so it is unit
//! tested here; the reads are in `inspect`.

use crate::cgroups::Step;

/// One path in the tree, relative to the cgroup mount, as `lstat` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) path: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
    pub(crate) dir: bool,
}

/// What is wrong with these entries against the plan, one line each. The
/// entries are each group the plan makes and everything directly in it.
pub(crate) fn owner_problems(plan: &[Step], entries: &[Entry]) -> Vec<String> {
    let groups: Vec<&str> = plan
        .iter()
        .filter_map(|s| match s {
            Step::Mkdir(g) => Some(g.as_str()),
            _ => None,
        })
        .collect();
    let owned: Vec<(String, u32)> = plan
        .iter()
        .filter_map(|s| match s {
            Step::Own { group, file, uid } => Some((crate::cgroups::path(group, file), *uid)),
            _ => None,
        })
        .collect();
    let find = |p: &str| entries.iter().find(|e| e.path == p);
    let mut out = Vec::new();
    for g in &groups {
        if !find(g).is_some_and(|e| e.dir) {
            out.push(format!("{g}: the group is missing"));
        }
    }
    for (path, _) in &owned {
        if find(path).is_none() {
            out.push(format!("{path}: missing"));
        }
    }
    for e in entries {
        if e.dir && !groups.contains(&e.path.as_str()) {
            out.push(format!("{}: a group the init did not make", e.path));
            continue;
        }
        let want = owned
            .iter()
            .find(|(p, _)| *p == e.path)
            .map_or(0, |(_, uid)| *uid);
        if e.uid != want {
            out.push(format!("{}: owner {}, not {want}", e.path, e.uid));
        }
        if e.gid != 0 {
            out.push(format!("{}: group {}, not 0", e.path, e.gid));
        }
        if e.mode & 0o022 != 0 {
            out.push(format!(
                "{}: mode {:o} is writable by its group or others",
                e.path,
                e.mode & 0o7777
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests;
