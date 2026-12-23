//! The cgroup tree (init.md, "cgroups" and "Boot, as root" step 6): every
//! group, limit, owner and the init's own move, as steps in the order the
//! kernel needs them. Pure; `boot_plan` runs them as root, before the drop.
//!
//! The steps the boot takes outside this list: enabling iocost on the
//! root's disk, which needs the disk's device number, before the limits.

use crate::config::pool::Pool;
use crate::config::{Cgroup, Memory, Service};

/// Under the cgroup2 mount; every path below is relative to it.
pub(crate) const MOUNT: &str = "/sys/fs/cgroup";
/// The tree's top. Everything NineLives runs is under it.
pub(crate) const TOP: &str = "ninelives";
/// The group PID 1 moves itself into.
pub(crate) const INIT: &str = "ninelives/init";

/// Controllers every inner group passes down.
const INNER: &str = "+cpu +memory +io +pids";
/// A service group's own: `memory` for `memory.oom.group` on `run/`, `pids`
/// so `pids.max` covers both leaves. Enabling any controller forbids
/// processes in the service group itself.
const SERVICE: &str = "+memory +pids";
/// A service group with a child pool (decision 0017), and the pool's
/// `children/`: every controller, so a slot's `cpu.max` and `io.max` exist
/// for the service to set.
const POOL: &str = "+cpu +memory +io +pids";
/// A slot's own, as a service group's: `run/` gets `memory.oom.group`.
const SLOT: &str = "+memory +pids";
/// The limit files of a slot that its service sets before each start,
/// within the pool's ceiling.
pub(crate) const SLOT_LIMITS: [&str; 4] = ["memory.max", "cpu.max", "io.max", "pids.max"];

/// A pool's group under its service's, and slot `i`'s under that.
pub(crate) fn children(service: &str) -> String {
    format!("{}/children", group(service))
}

pub(crate) fn slot(service: &str, i: u32) -> String {
    format!("{}/{i}", children(service))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Create the group, root-owned.
    Mkdir(String),
    /// Write `value` to `file` in the group (`""` is the cgroup root).
    Write {
        group: String,
        file: &'static str,
        value: String,
    },
    /// Give `file` in the group to this uid; its group stays root's.
    Own {
        group: String,
        file: &'static str,
        uid: u32,
    },
}

/// Where a service's group sits: `felix-<x>` under `felix/` as `<x>`,
/// `felixd` on its own under the top, every other service under `system/`.
/// Names are unique and `felix`, `system` and `init` are reserved, so no
/// two services share a group and none takes an inner group's name.
pub(crate) fn group(name: &str) -> String {
    if name == "felixd" {
        format!("{TOP}/felixd")
    } else if let Some(part) = name.strip_prefix("felix-") {
        format!("{TOP}/felix/{part}")
    } else {
        format!("{TOP}/system/{name}")
    }
}

/// The steps for these services, with `init_uid` owning what PID 1 writes
/// after the drop. In order: every group exists before its children, every
/// controller is enabled in a parent before a child's file uses it, and the
/// init moves itself last, once nothing in the tree can fail any more for
/// want of a group.
pub(crate) fn plan(services: &[&Service], init_uid: u32) -> Vec<Step> {
    let mut steps = Vec::new();
    let write = |steps: &mut Vec<Step>, group: &str, file: &'static str, value: String| {
        steps.push(Step::Write {
            group: group.to_owned(),
            file,
            value,
        });
    };

    write(&mut steps, "", "cgroup.subtree_control", INNER.to_owned());
    steps.push(Step::Mkdir(TOP.to_owned()));
    write(&mut steps, TOP, "cgroup.subtree_control", INNER.to_owned());
    steps.push(Step::Mkdir(INIT.to_owned()));

    // The inner groups that have a service in them, in a fixed order.
    let parents: Vec<String> = ["system", "felix"]
        .iter()
        .map(|p| format!("{TOP}/{p}"))
        .filter(|p| services.iter().any(|s| parent(&group(&s.name)) == p))
        .collect();
    for p in &parents {
        steps.push(Step::Mkdir(p.clone()));
        write(&mut steps, p, "cgroup.subtree_control", INNER.to_owned());
    }

    let own = |steps: &mut Vec<Step>, group: &str, file: &'static str, uid: u32| {
        steps.push(Step::Own {
            group: group.to_owned(),
            file,
            uid,
        });
    };
    for s in services {
        let g = group(&s.name);
        let c = &s.cgroup;
        let launcher = format!("{g}/launcher");
        let run = format!("{g}/run");
        steps.push(Step::Mkdir(g.clone()));
        write(&mut steps, &g, "cpu.weight", c.cpu_weight.to_string());
        write(
            &mut steps,
            &g,
            "io.weight",
            format!("default {}", c.io_weight),
        );
        write(&mut steps, &g, "memory.min", show(c.memory_min));
        write(&mut steps, &g, "memory.low", show(c.memory_low));
        match &s.children {
            None => {
                write(&mut steps, &g, "memory.max", show(c.memory_max));
                write(&mut steps, &g, "pids.max", c.pids_max.to_string());
                write(&mut steps, &g, "cgroup.subtree_control", SERVICE.to_owned());
                steps.push(Step::Mkdir(launcher.clone()));
                steps.push(Step::Mkdir(run.clone()));
            }
            // The service's own limits move to `run/`, and its group
            // carries them plus the pool's ceiling, so the pool never eats
            // into the service's share (0017, "Cgroups").
            Some(pool) => {
                let ceiling = &pool.ceiling;
                write(
                    &mut steps,
                    &g,
                    "memory.max",
                    show(add(c.memory_max, Memory::Bytes(ceiling.memory_max))),
                );
                write(
                    &mut steps,
                    &g,
                    "pids.max",
                    c.pids_max.saturating_add(ceiling.pids_max).to_string(),
                );
                write(&mut steps, &g, "cgroup.subtree_control", POOL.to_owned());
                steps.push(Step::Mkdir(launcher.clone()));
                steps.push(Step::Mkdir(run.clone()));
                write(&mut steps, &run, "memory.min", show(c.memory_min));
                write(&mut steps, &run, "memory.low", show(c.memory_low));
                write(&mut steps, &run, "memory.max", show(c.memory_max));
                write(&mut steps, &run, "pids.max", c.pids_max.to_string());
            }
        }
        // An OOM kill takes the whole service, so the init sees it exit.
        write(&mut steps, &run, "memory.oom.group", "1".to_owned());
        // CLONE_INTO_CGROUP from launcher/ to run/ needs the destination's
        // and the common ancestor's cgroup.procs.
        own(&mut steps, &g, "cgroup.procs", s.uid);
        own(&mut steps, &run, "cgroup.procs", s.uid);
        own(&mut steps, &launcher, "cgroup.procs", init_uid);
        own(&mut steps, &run, "cgroup.kill", init_uid);
        own(&mut steps, &g, "cgroup.kill", init_uid);
        if let Some(pool) = &s.children {
            pool_steps(&mut steps, s, pool, init_uid);
        }
    }

    // A child's protection is only as large as every ancestor's, so each
    // inner group gets the sum of its children's.
    let mut inner = parents;
    inner.insert(0, TOP.to_owned());
    for p in &inner {
        let children: Vec<&Cgroup> = services
            .iter()
            .filter(|s| group(&s.name).starts_with(&format!("{p}/")))
            .map(|s| &s.cgroup)
            .collect();
        let sum =
            |f: fn(&Cgroup) -> Memory| children.iter().map(|c| f(c)).fold(Memory::Bytes(0), add);
        write(&mut steps, p, "memory.min", show(sum(|c| c.memory_min)));
        write(&mut steps, p, "memory.low", show(sum(|c| c.memory_low)));
    }

    // Writing 0 moves the writer.
    write(&mut steps, INIT, "cgroup.procs", "0".to_owned());
    steps
}

/// A pool's tree under its service's group (0017, "Cgroups"): `children/`
/// with the ceiling in limit files that stay root's, and one group per slot
/// whose limit files are the service's to set and whose `launcher/` and
/// `run/` hold the slot's launcher and its child. Nothing here is made after
/// the drop.
fn pool_steps(steps: &mut Vec<Step>, s: &Service, pool: &Pool, init_uid: u32) {
    let write = |steps: &mut Vec<Step>, group: &str, file: &'static str, value: String| {
        steps.push(Step::Write {
            group: group.to_owned(),
            file,
            value,
        });
    };
    let own = |steps: &mut Vec<Step>, group: &str, file: &'static str, uid: u32| {
        steps.push(Step::Own {
            group: group.to_owned(),
            file,
            uid,
        });
    };
    let children = children(&s.name);
    let ceiling = &pool.ceiling;
    steps.push(Step::Mkdir(children.clone()));
    write(
        steps,
        &children,
        "cpu.weight",
        ceiling.cpu_weight.to_string(),
    );
    write(
        steps,
        &children,
        "memory.max",
        ceiling.memory_max.to_string(),
    );
    write(steps, &children, "pids.max", ceiling.pids_max.to_string());
    write(steps, &children, "cgroup.subtree_control", POOL.to_owned());
    for (i, uid) in (0..pool.count).zip(pool.uids()) {
        // Within MAX_POOL_UID, checked by `init check`.
        let uid = u32::try_from(uid).unwrap_or(u32::MAX);
        let slot = slot(&s.name, i);
        let launcher = format!("{slot}/launcher");
        let run = format!("{slot}/run");
        steps.push(Step::Mkdir(slot.clone()));
        write(steps, &slot, "cgroup.subtree_control", SLOT.to_owned());
        steps.push(Step::Mkdir(launcher.clone()));
        steps.push(Step::Mkdir(run.clone()));
        // An OOM kill takes the child and nothing else, and its launcher
        // reports the exit.
        write(steps, &run, "memory.oom.group", "1".to_owned());
        // Delegation one level down: the service sets the slot's limits,
        // and `children/` holds every slot under the ceiling whatever it
        // writes.
        for file in SLOT_LIMITS {
            own(steps, &slot, file, s.uid);
        }
        // The slot's launcher clones its child into run/ (the destination's
        // and the common ancestor's procs); PID 1 places the launcher; the
        // service stops a child with run/'s kill.
        own(steps, &slot, "cgroup.procs", uid);
        own(steps, &run, "cgroup.procs", uid);
        own(steps, &launcher, "cgroup.procs", init_uid);
        own(steps, &run, "cgroup.kill", s.uid);
    }
}

/// A file in a group, relative to [`MOUNT`] (`""` is the root).
pub(crate) fn path(group: &str, file: &str) -> String {
    if group.is_empty() {
        file.to_owned()
    } else {
        format!("{group}/{file}")
    }
}

fn parent(group: &str) -> &str {
    group.rsplit_once('/').map_or("", |(p, _)| p)
}

fn add(a: Memory, b: Memory) -> Memory {
    match (a, b) {
        (Memory::Bytes(a), Memory::Bytes(b)) => a.checked_add(b).map_or(Memory::Max, Memory::Bytes),
        _ => Memory::Max,
    }
}

/// As cgroup v2 takes it.
fn show(m: Memory) -> String {
    match m {
        Memory::Bytes(n) => n.to_string(),
        Memory::Max => "max".to_owned(),
    }
}

#[cfg(test)]
mod tests;
