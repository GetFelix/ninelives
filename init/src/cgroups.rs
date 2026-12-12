//! The cgroup tree (init.md, "cgroups" and "Boot, as root" step 6): every
//! group, limit, owner and the init's own move, as steps in the order the
//! kernel needs them. Pure; `boot_plan` runs them as root, before the drop.
//!
//! The steps the boot takes outside this list: enabling iocost on the
//! root's disk, which needs the disk's device number, before the limits.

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

    for s in services {
        let g = group(&s.name);
        let c = &s.cgroup;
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
        write(&mut steps, &g, "memory.max", show(c.memory_max));
        write(&mut steps, &g, "pids.max", c.pids_max.to_string());
        write(&mut steps, &g, "cgroup.subtree_control", SERVICE.to_owned());
        let launcher = format!("{g}/launcher");
        let run = format!("{g}/run");
        steps.push(Step::Mkdir(launcher.clone()));
        steps.push(Step::Mkdir(run.clone()));
        // An OOM kill takes the whole service, so the init sees it exit.
        write(&mut steps, &run, "memory.oom.group", "1".to_owned());
        // CLONE_INTO_CGROUP from launcher/ to run/ needs the destination's
        // and the common ancestor's cgroup.procs.
        let own = |steps: &mut Vec<Step>, group: &str, file: &'static str, uid: u32| {
            steps.push(Step::Own {
                group: group.to_owned(),
                file,
                uid,
            });
        };
        own(&mut steps, &g, "cgroup.procs", s.uid);
        own(&mut steps, &run, "cgroup.procs", s.uid);
        own(&mut steps, &launcher, "cgroup.procs", init_uid);
        own(&mut steps, &run, "cgroup.kill", init_uid);
        own(&mut steps, &g, "cgroup.kill", init_uid);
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
