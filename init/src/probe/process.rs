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
/// service holds (`ambient`, or PID 1's kept ones), and [`Kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Expected {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) caps: u64,
    pub(crate) kind: Kind,
}

/// What `/proc/<pid>/cgroup` says the process should be. `services` is each
/// service's cgroup group (`cgroups::group`) and expected ids and
/// capabilities, and `pid1` PID 1's. None when the process is in no group
/// the init made, which no process but a kernel thread may be.
pub(crate) fn expected(
    cgroup: &str,
    services: &[(String, u32, u32, u64)],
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
            caps,
            kind: Kind::Pid1,
        });
    }
    services.iter().find_map(|(group, uid, gid, caps)| {
        let kind = match path.strip_prefix(group.as_str())?.strip_prefix('/')? {
            "launcher" => Kind::Launcher,
            "run" => Kind::Service,
            _ => return None,
        };
        Some(Expected {
            uid: *uid,
            gid: *gid,
            caps: *caps,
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
/// no supplementary groups, `no_new_privs` and a seccomp filter, for every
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
    if field("Groups") != Some("") {
        out.push(format!("Groups {:?}, not none", field("Groups")));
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

#[cfg(test)]
mod tests;
