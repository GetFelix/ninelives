//! The inspector's checks on kernel state the kernel design fixes
//! (kernel.md, "Invariants"): Yama's `ptrace_scope` is 3 (K7), the LSMs
//! that run are exactly capability, landlock, lockdown and yama with
//! Landlock at ABI 6 or later (K8), and there is no `core_pattern`, since
//! the kernel is built without core dumps (K13). The CPU vulnerability
//! report (K11) is read and printed, never failed on: qemu's CPU is not a
//! machine NineLives ships on, so the failing check is the cloud boot test
//! (M5). Pure, so it is unit tested here; the reads are in `inspect`.

/// The LSM ids of `include/uapi/linux/lsm.h`.
pub(crate) const LSM_ID_CAPABILITY: u64 = 100;
pub(crate) const LSM_ID_YAMA: u64 = 105;
pub(crate) const LSM_ID_LOCKDOWN: u64 = 108;
pub(crate) const LSM_ID_LANDLOCK: u64 = 110;

/// The LSMs that run (K8, `CONFIG_LSM` in `kernel/policy.toml`, with
/// capability, which is always first).
pub(crate) const LSMS: [u64; 4] = [
    LSM_ID_CAPABILITY,
    LSM_ID_LANDLOCK,
    LSM_ID_LOCKDOWN,
    LSM_ID_YAMA,
];

/// The oldest Landlock ABI the sandbox's rules need (K8).
pub(crate) const MIN_LANDLOCK_ABI: u32 = 6;

/// The name `lsm.h` gives an id, for the inspector's lines.
pub(crate) fn lsm_name(id: u64) -> &'static str {
    match id {
        100 => "capability",
        101 => "selinux",
        102 => "smack",
        103 => "tomoyo",
        104 => "apparmor",
        105 => "yama",
        106 => "loadpin",
        107 => "safesetid",
        108 => "lockdown",
        109 => "bpf",
        110 => "landlock",
        111 => "ima",
        112 => "evm",
        113 => "ipe",
        _ => "unknown",
    }
}

/// What is wrong with the LSMs that run, compared as a set, since their
/// order changes no outcome; `None` if they are [`LSMS`].
pub(crate) fn lsm_problem(ids: &[u64]) -> Option<String> {
    let mut got: Vec<u64> = ids.to_vec();
    got.sort_unstable();
    let mut want = LSMS.to_vec();
    want.sort_unstable();
    if got == want {
        return None;
    }
    let extra: Vec<String> = ids
        .iter()
        .filter(|i| !LSMS.contains(i))
        .map(|&i| format!("{} ({i})", lsm_name(i)))
        .collect();
    let missing: Vec<&str> = LSMS
        .iter()
        .filter(|i| !ids.contains(i))
        .map(|&i| lsm_name(i))
        .collect();
    let mut unique = got.clone();
    unique.dedup();
    let repeated = unique.len() != got.len();
    Some(format!(
        "LSMs {:?}: extra [{}], missing [{}]{}",
        ids.iter().map(|&i| lsm_name(i)).collect::<Vec<_>>(),
        extra.join(", "),
        missing.join(", "),
        if repeated { ", one listed twice" } else { "" }
    ))
}

/// What is wrong with the Landlock ABI the kernel reports, or the errno it
/// gave instead; `None` at [`MIN_LANDLOCK_ABI`] or later.
pub(crate) fn landlock_problem(abi: Result<u32, i32>) -> Option<String> {
    match abi {
        Ok(v) if v >= MIN_LANDLOCK_ABI => None,
        Ok(v) => Some(format!("Landlock ABI {v}, not {MIN_LANDLOCK_ABI} or later")),
        Err(e) => Some(format!("Landlock ABI not readable: errno {e}")),
    }
}

/// What is wrong with what opening `/proc/sys/kernel/core_pattern` gave:
/// only `ENOENT` holds, since a kernel without `CONFIG_COREDUMP` has no
/// such file (K13). Any other errno means the file exists or the read
/// failed for another reason, and either fails the check.
pub(crate) fn core_pattern_problem(open: Result<(), i32>) -> Option<String> {
    match open {
        Err(libc::ENOENT) => None,
        Ok(()) => Some("/proc/sys/kernel/core_pattern exists".to_owned()),
        Err(e) => Some(format!(
            "/proc/sys/kernel/core_pattern: errno {e}, not ENOENT"
        )),
    }
}

/// One line for each file of `/sys/devices/system/cpu/vulnerabilities`,
/// sorted by name, and how many of them start with `Vulnerable`, which the
/// cloud boot test will fail on (K11). A file's text is cut at its first
/// line and at 200 bytes, since it comes from the kernel but is printed.
pub(crate) fn vulnerability_report(files: &[(String, String)]) -> (Vec<String>, usize) {
    let mut sorted: Vec<&(String, String)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut vulnerable: usize = 0;
    let lines = sorted
        .into_iter()
        .map(|(name, text)| {
            let first = text.lines().next().unwrap_or("").trim();
            let shown: String = first.chars().take(200).collect();
            if shown.starts_with("Vulnerable") {
                vulnerable = vulnerable.saturating_add(1);
            }
            format!("cpu vulnerability {name}: {shown}")
        })
        .collect();
    (lines, vulnerable)
}

#[cfg(test)]
mod tests;
