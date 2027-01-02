//! Minimal Linux-only `unsafe` syscall wrappers for `nl-trust`'s self-sandbox
//! (decision 0005): `PR_SET_NO_NEW_PRIVS`, Landlock ruleset creation/enforcement,
//! and seccomp-BPF filter installation.
//!
//! Every other module in `nl-trust` denies `unsafe_code`.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::sandbox::SockFilter;

/// `struct landlock_ruleset_attr` (Linux ABI 6).
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr`, packed as in `<linux/landlock.h>`.
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// `struct sock_fprog` for `seccomp(SECCOMP_SET_MODE_FILTER, ...)`.
#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

const _: () = {
    assert!(size_of::<LandlockRulesetAttr>() == 24);
    assert!(size_of::<LandlockPathBeneathAttr>() == 12);
    assert!(size_of::<SockFilter>() == 8);
    assert!(align_of::<SockFilter>() == align_of::<u32>());
};

const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;

/// Sets `PR_SET_NO_NEW_PRIVS` on the calling thread (required before applying
/// Landlock or seccomp without `CAP_SYS_ADMIN`).
///
/// # Errors
///
/// The kernel error from `prctl`.
pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes only integer arguments (1, 0, 0, 0)
    // and dereferences no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries the running kernel's Landlock ABI version.
///
/// # Errors
///
/// `ENOSYS` or `EOPNOTSUPP` when Landlock is unavailable or disabled.
pub fn landlock_abi() -> io::Result<u32> {
    // SAFETY: With `LANDLOCK_CREATE_RULESET_VERSION`, the kernel ignores the
    // attribute pointer when null and size is 0.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    u32::try_from(rc).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// Creates a Landlock ruleset descriptor adapted to `abi` (`>= 1`).
///
/// # Errors
///
/// Kernel error from `landlock_create_ruleset`.
pub fn landlock_ruleset(abi: u32, fs: u64, net: u64, scoped: u64) -> io::Result<OwnedFd> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: fs,
        handled_access_net: if abi >= 4 { net } else { 0 },
        scoped: if abi >= 6 { scoped } else { 0 },
    };
    let attr_size: usize = if abi >= 6 {
        24
    } else if abi >= 4 {
        16
    } else {
        8
    };
    // SAFETY: `attr` is initialized and at least `attr_size` bytes long
    // (checked against `size_of::<LandlockRulesetAttr>() == 24` above).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            attr_size,
            0u32,
        )
    };
    let fd = RawFd::try_from(rc).map_err(|_| io::Error::last_os_error())?;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created ruleset descriptor returned by the kernel
    // with no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Adds a `LANDLOCK_RULE_PATH_BENEATH` rule granting `access` under `parent`
/// to `ruleset`.
///
/// # Errors
///
/// Kernel error from `landlock_add_rule`.
pub fn landlock_add_path(ruleset: impl AsFd, access: u64, parent: impl AsFd) -> io::Result<()> {
    let attr = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: parent.as_fd().as_raw_fd(),
    };
    // SAFETY: `attr` is an initialized 12-byte packed `landlock_path_beneath_attr`,
    // and both file descriptors remain borrowed for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_fd().as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Enforces `ruleset` on the calling thread (`landlock_restrict_self`).
///
/// # Errors
///
/// Kernel error from `landlock_restrict_self`.
pub fn landlock_restrict_self(ruleset: impl AsFd) -> io::Result<()> {
    // SAFETY: `landlock_restrict_self` takes only a borrowed fd and flags (0).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset.as_fd().as_raw_fd(),
            0u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Installs a classic BPF seccomp filter on the calling thread.
///
/// # Errors
///
/// `EINVAL` if `program` is empty/too long, or the kernel error from `seccomp`.
pub fn seccomp_filter(program: &[SockFilter]) -> io::Result<()> {
    if program.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let len = libc::c_ushort::try_from(program.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fprog = SockFprog {
        len,
        filter: program.as_ptr(),
    };
    // SAFETY: `fprog` points to `program`'s valid contiguous `SockFilter` array
    // of length `len`, and both outlive the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            &raw const fprog,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
