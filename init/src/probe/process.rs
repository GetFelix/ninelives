//! The inspector's check of one process against what its cgroup says it
//! should be (I3, I17, S6, S24). Pure, so it is unit tested here; the walk
//! over `/proc` is in `inspect`.

/// Which process a cgroup holds, and so what it should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `ninelives/init`: PID 1, after its drop.
    Pid1,
    /// A service's `launcher/` leaf.
    Launcher,
    /// A service's `run/` leaf: its main process and everything it forked,
    /// or a child of the launcher between `clone3` and `execve`.
    Service,
}

/// What a process should be: its uid and gid, the capabilities its
/// service holds (`ambient`, or PID 1's kept ones), its `oom_score_adj`
/// when the process check reads it, and [`Kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Expected {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// Its supplementary groups (`groups`, as `launcher::ids` has them):
    /// none for PID 1 and a pool's slots.
    pub(crate) groups: crate::privilege::GroupIds,
    pub(crate) caps: u64,
    pub(crate) oom: Option<i16>,
    pub(crate) kind: Kind,
}

/// One service as the inspector expects to find it: its cgroup group
/// (`cgroups::group`), its uid, gid and `ambient` capabilities
/// (`launcher::ids`), and its configured `oom_score_adj`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Service {
    pub(crate) group: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) groups: crate::privilege::GroupIds,
    pub(crate) caps: u64,
    pub(crate) oom: i16,
}

/// What `/proc/<pid>/cgroup` says the process should be. `services` is
/// each service as [`Service`] has it, and `pid1` PID 1's ids and kept
/// capabilities. None when the process is in no group
/// the init made, which no process but a kernel thread may be.
pub(crate) fn expected(
    cgroup: &str,
    services: &[Service],
    pid1: (u32, u32, u64),
) -> Option<Expected> {
    let path = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))?
        .trim_end()
        .strip_prefix('/')?;
    if path == format!("{}/init", crate::cgroups::TOP) {
        let (uid, gid, caps) = pid1;
        return Some(Expected {
            uid,
            gid,
            groups: [0; crate::privilege::MAX_GROUPS],
            caps,
            oom: None,
            kind: Kind::Pid1,
        });
    }
    services.iter().find_map(|s| {
        let (kind, oom) = match path.strip_prefix(s.group.as_str())?.strip_prefix('/')? {
            "launcher" => (Kind::Launcher, None),
            "run" => (Kind::Service, Some(s.oom)),
            _ => return None,
        };
        Some(Expected {
            uid: s.uid,
            gid: s.gid,
            groups: s.groups,
            caps: s.caps,
            oom,
            kind,
        })
    })
}

/// How one capability set must compare with the service's.
#[derive(Clone, Copy)]
enum Rule {
    Exactly,
    Within,
    Zero,
}

/// What `/proc/<pid>/status` shows that is not what `e` says the process
/// should be, one line for each, empty when all holds. Every uid and gid,
/// the service's supplementary groups and no other, `no_new_privs` and a seccomp filter, for every
/// kind. The capabilities by kind: PID 1 holds its kept ones permitted and
/// bounding, effective only while it uses one, nothing inheritable or
/// ambient (I17). A launcher holds its service's permitted, inheritable and
/// bounding, nothing effective or ambient (`launcher::check`). A service's
/// process holds its service's bounding set and at most those in the
/// others: it may drop what it holds, never gain (I3, S6). A field that is
/// missing or unreadable counts as wrong.
pub(crate) fn process_problems(status: &str, e: Expected) -> Vec<String> {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    let mut out = Vec::new();
    for (key, want) in [("Uid", e.uid), ("Gid", e.gid)] {
        let v = field(key).unwrap_or("");
        let ids: Vec<&str> = v.split_whitespace().collect();
        if ids.len() != 4 || !ids.iter().all(|i| i.parse() == Ok(want)) {
            out.push(format!("{key} {v:?}, not {want} throughout"));
        }
    }
    // The kernel lists them sorted; compared as a set all the same.
    let groups = field("Groups").and_then(|v| {
        let ids: Option<Vec<u32>> = v.split_whitespace().map(|g| g.parse().ok()).collect();
        ids.filter(|ids| ids.len() <= crate::privilege::MAX_GROUPS)
    });
    if groups.map(crate::privilege::group_ids) != Some(e.groups) {
        out.push(format!(
            "Groups {:?}, not {:?}",
            field("Groups"),
            e.groups.iter().filter(|g| **g != 0).collect::<Vec<_>>()
        ));
    }
    for (key, want) in [("NoNewPrivs", "1"), ("Seccomp", "2")] {
        if field(key) != Some(want) {
            out.push(format!("{key} {:?}, not {want}", field(key)));
        }
    }
    use Rule::{Exactly, Within, Zero};
    let rules = match e.kind {
        Kind::Pid1 => [Exactly, Within, Zero, Zero, Exactly],
        Kind::Launcher => [Exactly, Zero, Exactly, Zero, Exactly],
        Kind::Service => [Within, Within, Within, Within, Exactly],
    };
    let keys = ["CapPrm", "CapEff", "CapInh", "CapAmb", "CapBnd"];
    for (key, rule) in keys.into_iter().zip(rules) {
        let v = field(key).and_then(|v| u64::from_str_radix(v, 16).ok());
        let ok = v.is_some_and(|v| match rule {
            Exactly => v == e.caps,
            Within => v & !e.caps == 0,
            Zero => v == 0,
        });
        if !ok {
            let want = match rule {
                Exactly => format!("exactly {:016x}", e.caps),
                Within => format!("within {:016x}", e.caps),
                Zero => "0".to_string(),
            };
            out.push(format!("{key} {:?}, not {want}", field(key)));
        }
    }
    out
}

/// What `/proc/<pid>/oom_score_adj` shows that is not what `e` says, or
/// None when it holds. A service's process must show its service's
/// `oom_score_adj`: the launcher writes it before each `clone3`, so the
/// process and all it forks inherit it, and only Landlock keeps a service
/// from setting its own to -1000 (init.md, "The OOM score"). PID 1, which
/// the OOM killer never picks, is not checked, and neither is a launcher
/// here: its score is the service's for the moment around each `clone3`,
/// and the inspector's watch of PID 1's children checks it at -1000
/// between starts. `None` for `text` is a file that could not be read.
pub(crate) fn oom_problem(text: Option<&str>, e: Expected) -> Option<String> {
    let want = e.oom?;
    let got = text.and_then(|t| t.trim().parse::<i16>().ok());
    (got != Some(want)).then(|| format!("oom_score_adj {:?}, not {want}", text.map(str::trim)))
}

#[cfg(test)]
mod tests;
