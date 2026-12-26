//! A service's child pool (decision 0017; init.md, "Child pools"): the
//! `[service.children]` table, and the checks `init check` runs on it.
//!
//! A pool is a fixed number of slots, each a uid from a range the service
//! owns, with one program and one profile for every child. This is the
//! config and its checks; nothing starts a child yet.

use std::collections::{BTreeMap, BTreeSet};

use toml::Table;

use super::{
    CGROUP_ROOT, Fields, Kind, Landlock, MAX_ID, MAX_NOFILE, Memory, Problems, Service, UNSAFE_ENV,
    check_path, overlaps, parse_env, parse_landlock, parse_memory, parse_rlimits, parse_size,
    under, valid_env_name,
};

/// The most slots a pool may have: the most children its service can run
/// at once, each with an idle launcher of its own.
pub(crate) const MAX_SLOTS: u32 = 256;
/// The lowest uid a pool may use. Every named user is at most
/// [`MAX_ID`], so a range here can hold none of them, and 65534 (`nobody`)
/// and 65535 (-1 as a 16-bit id) lie below it.
pub(crate) const MIN_POOL_UID: u32 = 65_536;
/// The highest uid a pool may use: below 2^31, clear of -1 to
/// `setresuid` and of ids that read as negative where an `int` holds them.
pub(crate) const MAX_POOL_UID: u32 = 0x7fff_ffff;
/// The most fds one start may pass, and so the most kinds a pool may list.
pub(crate) const MAX_FDS: usize = 16;
/// The most arguments a pool may allow one child.
pub(crate) const MAX_ARGS: u32 = 512;

const POOL_KEYS: [&str; 13] = [
    "uids",
    "gid",
    "exec",
    "args_max",
    "env",
    "fds",
    "seccomp",
    "landlock",
    "rlimits",
    "oom_score_adj",
    "ceiling",
    "state_quota",
    "group_devices",
];

/// What a start may pass as an fd, checked with `fstat` against the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FdKind {
    /// A block device: a VM's disk.
    Block,
    /// A character device with this major and minor.
    Char { major: u32, minor: u32 },
    /// A Unix socket.
    Unix,
    /// A tap from `/dev/net/tun`.
    Tun,
    /// A regular file: a VM's disk or UEFI variable store on the data
    /// partition (0021), which a service opens in its own directory.
    File,
}

/// The pool's share of its service's cgroup, held in root-owned files on
/// `children/` that nothing after the drop can raise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ceiling {
    pub(crate) memory_max: u64,
    pub(crate) cpu_weight: u16,
    pub(crate) pids_max: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pool {
    /// The first uid of the range; slot `i` runs as `first_uid + i`.
    pub(crate) first_uid: u32,
    /// The number of slots.
    pub(crate) count: u32,
    pub(crate) gid: u32,
    /// The one program every child runs.
    pub(crate) exec: String,
    pub(crate) args_max: u32,
    /// Fixed; nothing of the service's environment reaches a child.
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) fds: Vec<FdKind>,
    pub(crate) seccomp: String,
    pub(crate) landlock: Landlock,
    pub(crate) rlimits: BTreeMap<String, u64>,
    pub(crate) oom_score_adj: i16,
    pub(crate) ceiling: Ceiling,
    /// When set, each slot gets `$DATA/children/<service>/<slot>/`, owned by
    /// its uid, as its own ext4 project with this quota in bytes.
    pub(crate) state_quota: Option<u64>,
    /// `group_devices = ["/dev/kvm"]`: devices PID 1 gives the pool's gid,
    /// 0660, so each child opens them itself (`devices`).
    pub(crate) group_devices: Vec<String>,
}

impl Pool {
    /// The uids of the slots, first to last.
    pub(crate) fn uids(&self) -> std::ops::Range<u64> {
        let first = u64::from(self.first_uid);
        // Two u32s: the sum cannot overflow a u64.
        first..first.saturating_add(u64::from(self.count))
    }
}

pub(super) fn parse(t: &Table, at: &str, p: &mut Problems) -> Option<Pool> {
    let f = Fields::new(t, at, &POOL_KEYS, p);
    let (first_uid, count) = match f.table("uids", true, p) {
        Some(u) => {
            let r = Fields::new(u, f.at("uids"), &["first", "count"], p);
            (r.int("first", true, p), r.int("count", true, p))
        }
        None => (None, None),
    };
    let gid = f.int("gid", true, p);
    let exec = f.string("exec", true, p);
    let args_max = f.int("args_max", true, p);
    let env = parse_env(&f, p);
    let fds = f
        .strings("fds", false, p)
        .map(|kinds| parse_fds(&kinds, &f.at("fds"), p))
        .unwrap_or_default();
    let seccomp = f.string("seccomp", true, p);
    let landlock = f
        .table("landlock", true, p)
        .map(|l| parse_landlock(l, &f.at("landlock"), p));
    let rlimits = parse_rlimits(&f, p);
    let oom_score_adj = f.int("oom_score_adj", false, p).unwrap_or(0);
    let ceiling = f
        .table("ceiling", true, p)
        .and_then(|c| parse_ceiling(c, &f.at("ceiling"), p));
    let state_quota = f
        .string("state_quota", false, p)
        .and_then(|q| parse_size(&q, &f.at("state_quota"), p));
    let group_devices = f.strings("group_devices", false, p).unwrap_or_default();
    Some(Pool {
        first_uid: first_uid?,
        count: count?,
        gid: gid?,
        exec: exec?,
        args_max: args_max?,
        env,
        fds,
        seccomp: seccomp?,
        landlock: landlock?,
        rlimits,
        oom_score_adj,
        ceiling: ceiling?,
        state_quota,
        group_devices,
    })
}

/// `"block"`, `"char 10:232"`, `"unix"`, `"tun"` or `"file"`, each listed once.
fn parse_fds(kinds: &[String], at: &str, p: &mut Problems) -> Vec<FdKind> {
    let mut out = Vec::with_capacity(kinds.len());
    for k in kinds {
        let kind = match k.as_str() {
            "block" => Some(FdKind::Block),
            "unix" => Some(FdKind::Unix),
            "tun" => Some(FdKind::Tun),
            "file" => Some(FdKind::File),
            other => other.strip_prefix("char ").and_then(parse_dev),
        };
        match kind {
            Some(kind) if out.contains(&kind) => p.add(at, format!("`{k}` is listed twice")),
            Some(kind) => out.push(kind),
            None => p.add(
                at,
                format!("`{k}` is not block, unix, tun, file or `char MAJOR:MINOR`"),
            ),
        }
    }
    out
}

/// `MAJOR:MINOR` in decimal, as `/proc/devices` and `ls -l` show them.
fn parse_dev(s: &str) -> Option<FdKind> {
    let (major, minor) = s.split_once(':')?;
    let number = |d: &str| {
        (!d.is_empty() && d.len() <= 7 && d.bytes().all(|b| b.is_ascii_digit()))
            .then(|| d.parse::<u32>().ok())
            .flatten()
    };
    Some(FdKind::Char {
        major: number(major)?,
        minor: number(minor)?,
    })
}

fn parse_ceiling(t: &Table, at: &str, p: &mut Problems) -> Option<Ceiling> {
    let f = Fields::new(t, at, &["memory_max", "cpu_weight", "pids_max"], p);
    // A ceiling of `max` is no ceiling: the pool could take the machine.
    let memory_max = f
        .string("memory_max", true, p)
        .and_then(|s| parse_memory(&s, &f.at("memory_max"), p))
        .and_then(|m| match m {
            Memory::Bytes(b) => Some(b),
            Memory::Max => {
                p.add(&f.at("memory_max"), "must be a size, not `max`");
                None
            }
        });
    let cpu_weight = f.int("cpu_weight", true, p);
    let pids_max = f.int("pids_max", true, p);
    Some(Ceiling {
        memory_max: memory_max?,
        cpu_weight: cpu_weight?,
        pids_max: pids_max?,
    })
}

// ---------------------------------------------------------------- checks

/// The pool on its own, against its service.
pub(super) fn check(s: &Service, pool: &Pool, at: &str, p: &mut Problems) {
    let at = format!("{at}.children");
    let at = at.as_str();

    // A child outlives a restart of its service, and the service picks it
    // up again; a `once` step has nothing to come back to.
    if s.kind != Kind::LongRunning {
        p.add(at, "a pool is only for a long-running service");
    }
    // A pool's service sets its slots' limits and stops their children; a
    // service with a capability holding that too is more than 0017 grants.
    if !s.ambient.is_empty() {
        p.add(at, "a pool is refused on a service with capabilities");
    }
    if s.console {
        p.add(at, "a pool is refused on the console's shell");
    }

    if !(1..=MAX_SLOTS).contains(&pool.count) {
        p.add(at, format!("`uids.count` must be 1 to {MAX_SLOTS}"));
    }
    let last =
        u64::from(pool.first_uid).saturating_add(u64::from(pool.count.max(1).saturating_sub(1)));
    if pool.first_uid < MIN_POOL_UID || last > u64::from(MAX_POOL_UID) {
        p.add(
            at,
            format!("`uids` must lie within {MIN_POOL_UID} to {MAX_POOL_UID}"),
        );
    }
    if pool.gid == 0 || pool.gid > MAX_ID {
        p.add(at, format!("`gid` must be 1 to {MAX_ID}"));
    }
    if pool.gid == s.gid {
        p.add(
            at,
            "`gid` is the service's own; children would share its group's files",
        );
    }

    check_path(&pool.exec, &format!("{at}.exec"), p);
    super::check_group_devices(&pool.group_devices, &pool.landlock.devices, at, p);
    check_path(&pool.seccomp, &format!("{at}.seccomp"), p);
    if !(1..=MAX_ARGS).contains(&pool.args_max) {
        p.add(at, format!("`args_max` must be 1 to {MAX_ARGS}"));
    }
    for name in pool.env.keys() {
        if !valid_env_name(name) {
            p.add(at, format!("`{name}` is not an environment variable name"));
        }
        if name.starts_with("LD_") || UNSAFE_ENV.contains(&name.as_str()) {
            p.add(
                at,
                format!("`{name}` changes how programs load and is refused"),
            );
        }
    }
    if pool.fds.len() > MAX_FDS {
        p.add(at, format!("`fds` lists more than {MAX_FDS} kinds"));
    }

    check_landlock(&pool.landlock, at, p);

    if pool.rlimits.get("core").is_some_and(|&v| v != 0) {
        p.add(at, "`rlimits.core` must be 0");
    }
    if pool.rlimits.get("nofile").is_some_and(|&v| v > MAX_NOFILE) {
        p.add(at, "`rlimits.nofile` must be at most 1048576");
    }
    if !(-999..=1000).contains(&pool.oom_score_adj) {
        p.add(at, "`oom_score_adj` must be -999 to 1000");
    }

    let c = &pool.ceiling;
    if c.memory_max == 0 {
        p.add(at, "`ceiling.memory_max` must be above 0");
    }
    if !(1..=10_000).contains(&c.cpu_weight) {
        p.add(at, "`ceiling.cpu_weight` must be 1 to 10000");
    }
    // Each slot's launcher is a task under `children/` too, and each
    // running child at least one more.
    if c.pids_max < pool.count.saturating_mul(2) {
        p.add(
            at,
            "`ceiling.pids_max` must be at least twice the number of slots: each slot's launcher counts too",
        );
    }

    if pool.state_quota.is_some_and(|q| q < crate::data::MIN_QUOTA) {
        p.add(at, "`state_quota` must be at least 1M");
    }
}

/// Paths as a service's, and none at, under or above the cgroup tree in
/// any list: a child's moves out of its slot are stopped by ownership
/// above it, and its Landlock domain keeps it from even trying.
fn check_landlock(l: &Landlock, at: &str, p: &mut Problems) {
    let lists = [
        ("read", &l.read),
        ("execute", &l.execute),
        ("write", &l.write),
        ("devices", &l.devices),
    ];
    for (list, paths) in lists {
        for path in paths {
            check_path(path, &format!("{at}.landlock.{list}"), p);
            if overlaps(path, CGROUP_ROOT) {
                p.add(
                    at,
                    format!("Landlock {list} rule `{path}` is at, under or above {CGROUP_ROOT}"),
                );
            }
        }
    }
    for path in &l.write {
        if overlaps(path, "/proc") {
            p.add(
                at,
                format!("Landlock write rule `{path}` is at, under or above /proc"),
            );
        }
    }
    for path in &l.devices {
        if !under(path, "/dev") || path == "/dev" {
            p.add(
                at,
                format!("Landlock device `{path}` is not a file under /dev"),
            );
        }
    }
}

/// Across the config: no two pools share a uid or a group, and no pool's
/// group is a service's or one of the init's fixed groups.
pub(super) fn check_all(services: &[Service], fixed_gids: &[u32], p: &mut Problems) {
    let mut ranges: Vec<(u64, u64, &str)> = Vec::new();
    let mut gids: BTreeSet<u32> = fixed_gids.iter().copied().collect();
    gids.extend(services.iter().map(|s| s.gid));
    let mut pool_gids = BTreeSet::new();
    for s in services {
        let Some(pool) = &s.children else {
            continue;
        };
        let at = format!("service {}.children", s.name);
        let uids = pool.uids();
        for (start, end, other) in &ranges {
            if uids.start < *end && *start < uids.end {
                p.add(&at, format!("`uids` overlap {other}'s pool"));
            }
        }
        ranges.push((uids.start, uids.end, &s.name));
        if gids.contains(&pool.gid) {
            p.add(
                &at,
                format!(
                    "`gid` {} is a service's or the init's group, not one of its own",
                    pool.gid
                ),
            );
        }
        if !pool_gids.insert(pool.gid) {
            p.add(&at, format!("`gid` {} is another pool's too", pool.gid));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
