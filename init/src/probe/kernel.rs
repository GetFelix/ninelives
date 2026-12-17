//! The inspector's checks on kernel state the kernel design fixes
//! (kernel.md, "Invariants"): the booted config is the reviewed one (K4),
//! Yama's `ptrace_scope` is 3 (K7), the LSMs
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

/// Where the test image keeps the reviewed config,
/// `kernel/resolved/qemu-<arch>.config` (K4); `image_common.py` writes it
/// there, and a unit test keeps the two paths equal.
pub(crate) const REVIEWED_CONFIG: &str = "/usr/lib/ninelives/test/kernel.config";

/// The CRC-32 of `zlib` and gzip's trailer (IEEE 802.3, reflected).
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let low = crc & 1;
            crc = (crc >> 1) ^ (0xEDB8_8320 & low.wrapping_neg());
        }
    }
    !crc
}

/// The CRC-32 and length (mod 2^32) of what a one-member gzip file holds,
/// from its trailer, after checking its header says deflate.
pub(crate) fn gzip_trailer(gz: &[u8]) -> Result<(u32, u32), String> {
    // A 10-byte header, at least an empty deflate block, and the trailer.
    if gz.len() < 20 {
        return Err(format!("{} bytes, too short for gzip", gz.len()));
    }
    if gz.get(..3) != Some(&[0x1f, 0x8b, 8][..]) {
        return Err("no gzip deflate header".to_owned());
    }
    let tail = gz.len().saturating_sub(8);
    let word = |at: usize| -> Option<u32> {
        let b: [u8; 4] = gz.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    };
    match (word(tail), word(tail.saturating_add(4))) {
        (Some(crc), Some(size)) => Ok((crc, size)),
        _ => Err("no gzip trailer".to_owned()),
    }
}

/// What is wrong with the booted config, `/proc/config.gz`, against the
/// reviewed one (K4); `None` if the CRC-32 and length its gzip trailer
/// records are the reviewed file's.
///
/// Decided: the trailer, not the inflated text, is compared. The init has
/// no inflate, the kernel writes `config.gz` from the `.config` it was
/// built with, and the threat is a kernel built from some other config, not
/// one forged to collide; a CRC-32 and a length together tell two configs
/// apart unless someone made them alike on purpose, and whoever can do that
/// builds the kernel anyway.
pub(crate) fn config_problem(gz: &[u8], reviewed: &[u8]) -> Option<String> {
    let (crc, size) = match gzip_trailer(gz) {
        Ok(t) => t,
        Err(e) => return Some(format!("/proc/config.gz: {e}")),
    };
    let want = (
        crc32(reviewed),
        u32::try_from(reviewed.len() & 0xFFFF_FFFF).unwrap_or(0),
    );
    (want != (crc, size)).then(|| {
        format!(
            "/proc/config.gz holds crc32 {crc:08x}, {size} bytes; the reviewed config ({REVIEWED_CONFIG}) is crc32 {:08x}, {} bytes",
            want.0, want.1
        )
    })
}

/// Where the test image keeps `kernel/policy.toml`'s sysctls for its
/// architecture, one `name = value` line each (K6); `image_common.py`
/// writes it there, and a unit test keeps the two paths equal.
pub(crate) const REVIEWED_SYSCTLS: &str = "/usr/lib/ninelives/test/sysctl.conf";

/// The sysctls a `name = value` file lists, each with the `/proc/sys` path
/// its dotted name stands for. A name must be dotted lowercase words and a
/// value a number, as `image_common.py` writes them, so no line can name a
/// path outside `/proc/sys`; an empty list is refused too, since the policy
/// always sets some.
pub(crate) fn sysctl_list(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once(" = ") else {
            return Err(format!("{line:?} is not name = value"));
        };
        let word = |w: &str| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !name.contains('.') || !name.split('.').all(word) {
            return Err(format!("{name:?} is not a dotted sysctl name"));
        }
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{name}'s value {value:?} is not a number"));
        }
        out.push((
            format!("/proc/sys/{}", name.replace('.', "/")),
            value.to_owned(),
        ));
    }
    if out.is_empty() {
        return Err(format!("{REVIEWED_SYSCTLS} lists no sysctl"));
    }
    Ok(out)
}

/// Whether a `/proc/sys` file's owner and mode keep it from every reader
/// but root: owned by uid 0, with no read bit for its group or others.
/// `net.core.bpf_jit_harden` is such a file (0600).
pub(crate) fn root_only(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o044 == 0
}

/// What is wrong with one sysctl as read back from `path` (K6); `None` if
/// it holds `want`, whatever whitespace the kernel puts around it, or if
/// the read was refused and the file is [`root_only`]. No service can read
/// such a file, so the check for it is the console's: the kernel prints an
/// error for a command-line sysctl it could not set, which fails the boot
/// test, and K5 needs the word on the command line.
pub(crate) fn sysctl_value_problem(
    path: &str,
    want: &str,
    read: Result<&str, std::io::ErrorKind>,
    root_only: bool,
) -> Option<String> {
    match read {
        Ok(got) if got.trim() == want => None,
        Err(std::io::ErrorKind::PermissionDenied) if root_only => None,
        Ok(got) => Some(format!("{path} reads {:?}, not {want}", got.trim())),
        Err(e) => Some(format!("{path}: {e}, not {want}")),
    }
}

#[cfg(test)]
mod tests;
