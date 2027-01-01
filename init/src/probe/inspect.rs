//! The inspector's checks on the live machine ([`super::Probe::Inspect`]).
//! The parsing is in the parent module, where it is unit tested; this part
//! only reads `/proc` and walks the writable mounts.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::owners::{Entry, owner_problems};
use super::process::{Kind, Service, expected, oom_problem, process_problems};
use super::{
    INSPECT_KERNEL, INSPECT_LAUNCHER_OOM, INSPECT_NO_LAUNCHERS, INSPECT_PROC_SYS, INSPECT_PROCESS,
    INSPECT_UNREADABLE, INSPECT_WRITABLE, INSPECT_ZOMBIE, in_run_leaf, kernel,
    launcher_oom_problem, lingering, mounts, root_writable, stat_state_ppid,
};
use crate::cgroups::Step;

/// How long the zombie watch runs, and how often it looks: well over
/// [`super::ZOMBIE_MS`], at a tenth of it.
const WATCH: Duration = Duration::from_secs(2);
const EVERY: Duration = Duration::from_millis(10);
/// How often a launcher's `oom_score_adj` is read, [`EVERY`] apart, before it
/// counts as wrong: a second, far over what a `clone3` takes even under
/// emulation.
const OOM_READS: usize = 100;
/// The most paths the walk looks at, so a full data partition cannot keep
/// it going. Reaching it counts as unreadable: the walk was not finished.
const MAX_ENTRIES: usize = 200_000;
/// The most offending paths printed.
const SHOW: usize = 20;

#[allow(clippy::print_stdout)]
pub(super) fn run(strict_cpu: bool) -> i32 {
    let mut code = 0;
    match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(info) => {
            let (writable, proc_sys_ro) = mounts(&info);
            if !proc_sys_ro {
                println!("init probe inspect: /proc/sys is not mounted read-only");
                code |= INSPECT_PROC_SYS;
            }
            for m in &writable {
                code |= walk(Path::new(m));
            }
        }
        Err(e) => {
            println!("init probe inspect: reading /proc/self/mountinfo: {e}");
            code |= INSPECT_UNREADABLE;
        }
    }
    code | kernel_state(strict_cpu) | children() | processes() | cgroup_owners()
}

/// The kernel state the kernel design fixes ([`super::kernel`]), the
/// booted config included: [`INSPECT_KERNEL`] for any problem. When
/// `strict_cpu` is true (hardened/cloud/bare-metal targets, S17, #61), any
/// `Vulnerable` entry or missing x86_64 microcode also returns
/// [`INSPECT_KERNEL`]; on QEMU (`strict_cpu = false`) the CPU vulnerability
/// report is printed and fails only an unreadable directory
/// ([`INSPECT_UNREADABLE`]).
#[allow(clippy::print_stdout)]
fn kernel_state(strict_cpu: bool) -> i32 {
    let mut problems = Vec::new();
    match std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(v) if v.trim() == "3" => {}
        other => problems.push(format!("ptrace_scope {other:?}, not 3")),
    }
    match crate::sys::lsm_list_modules() {
        Ok(ids) => problems.extend(kernel::lsm_problem(&ids)),
        Err(e) => problems.push(format!("lsm_list_modules: {e}")),
    }
    let abi = crate::sys::landlock_abi().map_err(|e| e.raw_os_error().unwrap_or(0));
    problems.extend(kernel::landlock_problem(abi));
    let core = std::fs::File::open("/proc/sys/kernel/core_pattern")
        .map(drop)
        .map_err(|e| e.raw_os_error().unwrap_or(0));
    problems.extend(kernel::core_pattern_problem(core));
    match (
        std::fs::read("/proc/config.gz"),
        std::fs::read(kernel::REVIEWED_CONFIG),
    ) {
        (Ok(gz), Ok(reviewed)) => problems.extend(kernel::config_problem(&gz, &reviewed)),
        (Err(e), _) => problems.push(format!("reading /proc/config.gz: {e}")),
        (_, Err(e)) => problems.push(format!("reading {}: {e}", kernel::REVIEWED_CONFIG)),
    }
    match std::fs::read_to_string(kernel::REVIEWED_SYSCTLS).map(|t| kernel::sysctl_list(&t)) {
        Ok(Ok(list)) => {
            let mut private = 0_u32;
            for (path, want) in &list {
                let read = std::fs::read_to_string(path).map_err(|e| e.kind());
                let root_only =
                    std::fs::metadata(path).is_ok_and(|m| kernel::root_only(m.uid(), m.mode()));
                if root_only && read.is_err() {
                    private = private.saturating_add(1);
                }
                problems.extend(kernel::sysctl_value_problem(
                    path,
                    want,
                    read.as_deref().map_err(|e| *e),
                    root_only,
                ));
            }
            println!(
                "init probe inspect: {} policy sysctls, {private} readable by root alone",
                list.len()
            );
        }
        Ok(Err(e)) => problems.push(format!("{}: {e}", kernel::REVIEWED_SYSCTLS)),
        Err(e) => problems.push(format!("reading {}: {e}", kernel::REVIEWED_SYSCTLS)),
    }
    problems.extend(lockdown());
    let mut code = 0;
    for p in &problems {
        println!("init probe inspect: {p}");
        code = INSPECT_KERNEL;
    }
    code | vulnerabilities(strict_cpu)
}

/// K1: none of the ways to read kernel memory is there, and the kernel is
/// in lockdown confidentiality mode, which the test image cannot read from
/// securityfs since it mounts none (kernel.md, "Tests"). Where the kernel
/// has perf events, lockdown is asked through `perf_event_open`
/// ([`kernel::perf_attr`]); the console line lockdown prints when it
/// refuses is boot_image.py's half of the check.
fn lockdown() -> Vec<String> {
    let mut problems: Vec<String> = kernel::LOCKDOWN_ABSENT
        .iter()
        .filter_map(|path| {
            let lookup = std::fs::symlink_metadata(path)
                .map(drop)
                .map_err(|e| e.raw_os_error().unwrap_or(0));
            kernel::absent_problem(path, lookup)
        })
        .collect();
    let open = |regs_intr| {
        crate::sys::perf_event_open_self(&kernel::perf_attr(regs_intr))
            .map(drop)
            .map_err(|e| e.raw_os_error().unwrap_or(0))
    };
    let plain = open(false);
    let regs_intr = open(true);
    problems.extend(kernel::lockdown_perf_problem(
        cfg!(target_arch = "x86_64"),
        plain,
        regs_intr,
    ));
    problems
}

/// Prints one line for each file of the CPU vulnerability report (K11, S17),
/// and a count of those that say `Vulnerable`. On hardened targets
/// (`strict_cpu = true`), returns [`INSPECT_KERNEL`] if any file reports
/// `Vulnerable` or missing microcode, or if `/proc/cpuinfo` lacks a valid
/// microcode revision on x86_64.
#[allow(clippy::print_stdout)]
fn vulnerabilities(strict_cpu: bool) -> i32 {
    const DIR: &str = "/sys/devices/system/cpu/vulnerabilities";
    let files = match kernel::read_vulnerabilities(Path::new(DIR)) {
        Ok(f) => f,
        Err(e) => {
            println!("init probe inspect: {e}");
            return INSPECT_UNREADABLE;
        }
    };
    let (lines, vulnerable) = kernel::vulnerability_report(&files);
    for line in &lines {
        println!("init probe inspect: {line}");
    }
    if !strict_cpu {
        println!(
            "init probe inspect: cpu vulnerabilities: {} reported, {vulnerable} vulnerable (reported only on qemu)",
            lines.len()
        );
        return 0;
    }
    println!(
        "init probe inspect: cpu vulnerabilities: {} reported, {vulnerable} vulnerable (strict)",
        lines.len()
    );
    let mut problems = kernel::vulnerability_problems(&files);
    match std::fs::read_to_string("/proc/cpuinfo") {
        Ok(info) => {
            problems.extend(kernel::microcode_problem(
                cfg!(target_arch = "x86_64"),
                &info,
            ));
        }
        Err(e) if cfg!(target_arch = "x86_64") => {
            problems.push(format!("reading /proc/cpuinfo: {e}"));
        }
        Err(_) => {}
    }
    if problems.is_empty() {
        0
    } else {
        for p in &problems {
            println!("init probe inspect: S17 failure: {p}");
        }
        INSPECT_KERNEL
    }
}

/// The inspector's config, as the init reads it.
fn config() -> Result<crate::config::Config, String> {
    std::fs::read(crate::boot::CONFIG)
        .map_err(|e| e.to_string())
        .and_then(|b| crate::config::load(&b).map_err(|p| format!("{p:?}")))
}

/// Reads every group the init's plan makes, and everything directly in
/// one, with `lstat`, and checks them against the plan
/// ([`owner_problems`]): [`INSPECT_WRITABLE`] for any problem.
#[allow(clippy::print_stdout)]
fn cgroup_owners() -> i32 {
    let config = match config() {
        Ok(c) => c,
        Err(e) => {
            println!("init probe inspect: reading {}: {e}", crate::boot::CONFIG);
            return INSPECT_UNREADABLE;
        }
    };
    let services: Vec<&crate::config::Service> = config.services.iter().collect();
    let plan = crate::cgroups::plan(&services, config.machine.init_uid);
    let mount = Path::new(crate::cgroups::MOUNT);
    let lstat = |rel: &str| {
        std::fs::symlink_metadata(mount.join(rel)).map(|m| Entry {
            path: rel.to_owned(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            dir: m.is_dir(),
        })
    };
    let mut entries = Vec::new();
    let mut code = 0;
    for step in &plan {
        let Step::Mkdir(group) = step else {
            continue;
        };
        let Ok(dir) = lstat(group) else {
            continue;
        };
        entries.push(dir);
        let names = match std::fs::read_dir(mount.join(group)) {
            Ok(names) => names,
            Err(e) => {
                println!("init probe inspect: reading {group}: {e}");
                code |= INSPECT_UNREADABLE;
                continue;
            }
        };
        for name in names.flatten() {
            let Some(name) = name.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let rel = crate::cgroups::path(group, &name);
            // A child group is read as a group of its own.
            match lstat(&rel) {
                Ok(e) if e.dir && plan.contains(&Step::Mkdir(rel.clone())) => {}
                Ok(e) => entries.push(e),
                Err(err) => {
                    println!("init probe inspect: {rel}: {err}");
                    code |= INSPECT_UNREADABLE;
                }
            }
        }
    }
    let problems = owner_problems(&plan, &entries);
    for p in problems.iter().take(SHOW) {
        println!("init probe inspect: cgroup {p}");
    }
    if !problems.is_empty() {
        code |= INSPECT_WRITABLE;
    }
    println!(
        "init probe inspect: {} cgroup paths checked, {} problems",
        entries.len(),
        problems.len()
    );
    code
}

/// Checks every process in `/proc` against what its cgroup's service
/// should be ([`process_problems`], [`oom_problem`]), PID 1 and the
/// launchers included.
/// Kernel threads (pid 2 and its children) are in no group and are left
/// out; so is a process that exits or becomes a zombie while it is read.
#[allow(clippy::print_stdout)]
fn processes() -> i32 {
    let config = match config() {
        Ok(c) => c,
        Err(e) => {
            println!("init probe inspect: reading {}: {e}", crate::boot::CONFIG);
            return INSPECT_UNREADABLE;
        }
    };
    let mut services = Vec::new();
    for s in &config.services {
        match crate::launcher::ids(s) {
            Ok(ids) => services.push(Service {
                group: crate::cgroups::group(&s.name),
                uid: ids.uid,
                gid: ids.gid,
                groups: ids.groups,
                caps: ids.capabilities,
                oom: s.oom_score_adj,
            }),
            Err(e) => {
                println!("init probe inspect: service {}: {e}", s.name);
                return INSPECT_UNREADABLE;
            }
        }
        // Each slot of a pool (0017): its launcher and its child at the
        // slot's uid and the pool's group, with nothing held.
        if let Some(pool) = &s.children {
            for slot in 0..pool.count {
                match crate::launcher::slot_ids(pool, slot) {
                    Ok(ids) => services.push(Service {
                        group: crate::cgroups::slot(&s.name, slot),
                        uid: ids.uid,
                        gid: ids.gid,
                        groups: ids.groups,
                        caps: 0,
                        oom: pool.oom_score_adj,
                    }),
                    Err(e) => {
                        println!("init probe inspect: service {} slot {slot}: {e}", s.name);
                        return INSPECT_UNREADABLE;
                    }
                }
            }
        }
    }
    let pid1 = (
        crate::privilege::INIT_UID,
        crate::privilege::INIT_GID,
        crate::privilege::KEPT,
    );
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(e) => {
            println!("init probe inspect: reading /proc: {e}");
            return INSPECT_UNREADABLE;
        }
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    let (mut code, mut checked, mut bad, mut seen_pid1) = (0, 0_usize, 0_usize, false);
    for pid in pids {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some((state, ppid)) = stat_state_ppid(&stat) else {
            continue;
        };
        if pid == 2 || ppid == 2 || state == 'Z' {
            continue;
        }
        let (Ok(cgroup), Ok(status)) = (
            std::fs::read_to_string(format!("/proc/{pid}/cgroup")),
            std::fs::read_to_string(format!("/proc/{pid}/status")),
        ) else {
            continue;
        };
        // Gone, or a zombie, since the stat read.
        if cgroup.trim().is_empty() || !status.contains("\nUid:") {
            continue;
        }
        checked = checked.saturating_add(1);
        let problems = match expected(&cgroup, &services, pid1) {
            Some(e) => {
                seen_pid1 |= pid == 1 && e.kind == Kind::Pid1;
                let mut problems = process_problems(&status, e);
                match std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")) {
                    // Gone since the status read.
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    oom => problems.extend(oom_problem(oom.as_deref().ok(), e)),
                }
                problems
            }
            None => vec![format!("in no service's cgroup: {:?}", cgroup.trim())],
        };
        if !problems.is_empty() {
            code |= INSPECT_PROCESS;
            if bad < SHOW {
                println!("init probe inspect: pid {pid}: {}", problems.join("; "));
            }
            bad = bad.saturating_add(1);
        }
    }
    if !seen_pid1 {
        println!("init probe inspect: PID 1 was not checked in ninelives/init");
        code |= INSPECT_PROCESS;
    }
    println!(
        "init probe inspect: {checked} processes checked, {bad} not as their service should be"
    );
    code
}

/// Watches PID 1's children: none stays a zombie, and every live one
/// outside a service's `run/` leaf, a launcher, has `oom_score_adj` -1000
/// between starts.
#[allow(clippy::print_stdout)]
fn children() -> i32 {
    let mut code = 0;
    let start = Instant::now();
    let mut samples = Vec::new();
    let mut launchers = BTreeSet::new();
    while start.elapsed() < WATCH {
        match children_of_pid1() {
            Ok(kids) => {
                let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                samples.push((
                    ms,
                    kids.iter().filter(|k| k.zombie).map(|k| k.pid).collect(),
                ));
                launchers.extend(
                    kids.iter()
                        .filter(|k| !k.zombie && !k.service)
                        .map(|k| k.pid),
                );
            }
            Err(e) => {
                println!("init probe inspect: reading /proc: {e}");
                return code | INSPECT_UNREADABLE;
            }
        }
        std::thread::sleep(EVERY);
    }
    let late = lingering(&samples);
    if !late.is_empty() {
        println!("init probe inspect: children of PID 1 left unreaped: {late:?}");
        code |= INSPECT_ZOMBIE;
    }
    if launchers.is_empty() {
        println!("init probe inspect: no launcher is visible among PID 1's children");
        code |= INSPECT_NO_LAUNCHERS;
    }
    for pid in &launchers {
        let problem = launcher_oom_problem(
            OOM_READS,
            || std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")),
            || std::thread::sleep(EVERY),
        );
        if let Some(problem) = problem {
            println!("init probe inspect: launcher {pid} oom_score_adj {problem}");
            code |= INSPECT_LAUNCHER_OOM;
        }
    }
    println!(
        "init probe inspect: {} launchers, {} samples",
        launchers.len(),
        samples.len()
    );
    code
}

/// One child of PID 1.
struct Kid {
    pid: u32,
    zombie: bool,
    /// In a service's `run/` leaf: a service's main process, not a launcher.
    service: bool,
}

/// Every child of PID 1 now.
fn children_of_pid1() -> std::io::Result<Vec<Kid>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that exited between the listing and the read is gone.
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some((state, 1)) = stat_state_ppid(&stat) {
            // A zombie's cgroup file is empty, and one that exited since
            // the stat read is gone: neither is taken for a service.
            let service = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .is_ok_and(|c| in_run_leaf(&c));
            out.push(Kid {
                pid,
                zombie: state == 'Z',
                service,
            });
        }
    }
    Ok(out)
}

/// Walks one writable mount without leaving it or following links, and
/// returns [`INSPECT_WRITABLE`] for any root-owned path its group or
/// others can write, a sticky directory aside ([`root_writable`]). A
/// directory this service cannot read belongs to another service's uid and
/// is skipped, and counted.
#[allow(clippy::print_stdout)]
fn walk(mount: &Path) -> i32 {
    let dev = match std::fs::symlink_metadata(mount) {
        Ok(m) => m.dev(),
        Err(e) => {
            println!("init probe inspect: {}: {e}", mount.display());
            return INSPECT_UNREADABLE;
        }
    };
    let mut code = 0;
    let (mut seen, mut bad, mut skipped) = (0_usize, 0_usize, 0_usize);
    let mut todo: Vec<PathBuf> = vec![mount.to_path_buf()];
    while let Some(path) = todo.pop() {
        seen = seen.saturating_add(1);
        if seen > MAX_ENTRIES {
            println!(
                "init probe inspect: {}: stopped after {MAX_ENTRIES} paths",
                mount.display()
            );
            code |= INSPECT_UNREADABLE;
            break;
        }
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if md.dev() != dev {
            continue;
        }
        if root_writable(
            md.uid(),
            md.mode() & 0o7777,
            md.file_type().is_symlink(),
            md.is_dir(),
        ) {
            if bad < SHOW {
                println!(
                    "init probe inspect: root-owned and writable: {} mode {:o}",
                    path.display(),
                    md.mode() & 0o7777
                );
            }
            bad = bad.saturating_add(1);
            code |= INSPECT_WRITABLE;
        }
        if md.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(entries) => todo.extend(entries.flatten().map(|e| e.path())),
                Err(_) => skipped = skipped.saturating_add(1),
            }
        }
    }
    println!(
        "init probe inspect: {}: {seen} paths, {bad} root-owned and writable, {skipped} directories unreadable",
        mount.display()
    );
    code
}
