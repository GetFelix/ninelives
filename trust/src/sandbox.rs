//! Landlock + seccomp-BPF self-sandbox for `nl-trust`
//! (`docs/components/trust-updater.md`, #107).
//!
//! `nl-trust` is a single-purpose, zero-network trust updater:
//!
//! - **Landlock**: restricts filesystem access to read+write+symlink-swap under
//!   `--trust-dir` (plus optional read+remove under `--inbox-dir` and read-only
//!   on an input `--bundle`), handles all TCP bind/connect rights with zero
//!   allowed ports, and enables ABI 6 signal and abstract Unix socket scopes.
//! - **seccomp-BPF**: validates the syscall architecture and allows only the
//!   minimal filesystem, memory, clock, randomness, and process-exit syscalls
//!   `nl-trust` needs. Every networking (`socket`, `socketpair`, `connect`,
//!   `bind`, `listen`, `accept`, `sendto`, `recvfrom`), process-spawn
//!   (`execve`, `fork`, `clone`), and privilege/mount (`ptrace`, `mount`)
//!   syscall is rejected with `EPERM`.

use std::fmt;
use std::io;
use std::path::PathBuf;

// `LANDLOCK_ACCESS_FS_*` constants matching `<linux/landlock.h>` and `init/src/sandbox.rs`.
const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_BLOCK: u64 = 1 << 11;
const MAKE_SYM: u64 = 1 << 12;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;

/// Landlock rights for reading a regular file or directory.
pub const ACCESS_READ: u64 = READ_FILE | READ_DIR;

/// Landlock rights on an inbox directory: read and remove files only (never
/// create, write, or plant symlinks).
pub const ACCESS_INBOX: u64 = READ_FILE | READ_DIR | REMOVE_FILE;

/// Landlock rights on `$DATA/trust/`: read, create/write/truncate regular files
/// and generation directories, rename (`REFER`), remove old generations, and
/// atomically swap the `current` symlink (`MAKE_SYM`). Never execute or create
/// devices/sockets/FIFOs.
pub const ACCESS_TRUST_WRITE: u64 = READ_FILE
    | READ_DIR
    | WRITE_FILE
    | TRUNCATE
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SYM
    | REMOVE_DIR
    | REMOVE_FILE
    | REFER;

/// Rights valid on a non-directory file rule.
pub const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

/// Landlock ABI 4 network rights (both handled with zero allowed ports -> zero TCP).
pub const HANDLED_NET: u64 = (1 << 0) | (1 << 1);

/// Landlock ABI 6 scopes (abstract Unix sockets + cross-domain signals).
pub const HANDLED_SCOPES: u64 = (1 << 0) | (1 << 1);

/// Computes the handled filesystem bitmask supported by Landlock `abi`.
#[must_use]
pub const fn handled_fs_for_abi(abi: u32) -> u64 {
    let v1 = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM;
    let mut mask = v1;
    if abi >= 2 {
        mask |= REFER;
    }
    if abi >= 3 {
        mask |= TRUNCATE;
    }
    if abi >= 5 {
        mask |= IOCTL_DEV;
    }
    mask
}

/// Classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    /// Opcode.
    pub code: u16,
    /// Jump-if-true offset.
    pub jt: u8,
    /// Jump-if-false offset.
    pub jf: u8,
    /// Immediate operand.
    pub k: u32,
}

// BPF instruction constants (`<linux/filter.h>`, `<linux/seccomp.h>`).
const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

/// `SECCOMP_RET_ALLOW`.
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// `SECCOMP_RET_ERRNO | EPERM` (1).
pub const SECCOMP_RET_EPERM: u32 = 0x0005_0001;
/// `SECCOMP_RET_KILL_PROCESS` (for wrong syscall architecture).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

// Offsets inside `struct seccomp_data`.
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

/// `AUDIT_ARCH_X86_64`.
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
/// `AUDIT_ARCH_AARCH64`.
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

/// Expected `AUDIT_ARCH_*` for the compilation target.
#[cfg(target_arch = "x86_64")]
pub const TARGET_AUDIT_ARCH: u32 = AUDIT_ARCH_X86_64;

/// Expected `AUDIT_ARCH_*` for the compilation target.
#[cfg(target_arch = "aarch64")]
pub const TARGET_AUDIT_ARCH: u32 = AUDIT_ARCH_AARCH64;

/// Minimal syscall allowlist for `nl-trust` on Linux: zero `socket`,
/// `connect`, `bind`, `listen`, `accept`, `execve`, `ptrace`, or `mount`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn allowed_syscalls() -> Vec<u32> {
    let mut nrs: Vec<i64> = vec![
        // File & directory operations confined by Landlock + openat2(RESOLVE_BENEATH).
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_close,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_fchmod,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_syncfs,
        libc::SYS_mkdirat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_symlinkat,
        libc::SYS_readlinkat,
        libc::SYS_unlinkat,
        libc::SYS_getdents64,
        libc::SYS_lseek,
        libc::SYS_fcntl,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        // Memory allocation.
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_mremap,
        // Time, sleep, and randomness (ring/getrandom).
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_restart_syscall,
        libc::SYS_getrandom,
        // Runtime / signals / process exit.
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_tgkill,
        libc::SYS_prlimit64,
        libc::SYS_rseq,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_futex,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        nrs.extend([
            libc::SYS_open,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
        ]);
    }
    let mut out: Vec<u32> = nrs
        .into_iter()
        .filter_map(|n| u32::try_from(n).ok())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Builds a classic BPF seccomp filter for `arch` allowing only `syscalls`
/// and denying every other syscall with `SECCOMP_RET_EPERM`.
#[must_use]
pub fn build_seccomp_filter(arch: u32, syscalls: &[u32]) -> Vec<SockFilter> {
    let mut insns = Vec::with_capacity(syscalls.len().saturating_add(6));
    // Load arch, kill process on architecture mismatch.
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_ARCH_OFFSET,
    });
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: arch,
    });
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // Load syscall number.
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_NR_OFFSET,
    });
    // For each allowed syscall: jump to allow if equal, else continue.
    // Layout after this loop: [DENY, ALLOW].
    let total = syscalls.len();
    for (idx, &nr) in syscalls.iter().enumerate() {
        let remaining = total.saturating_sub(idx).saturating_sub(1);
        // Distance to ALLOW is `remaining + 1` (skip remaining checks + DENY).
        let to_allow = remaining.saturating_add(1);
        if let Ok(jt) = u8::try_from(to_allow) {
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt,
                jf: 0,
                k: nr,
            });
        } else {
            // Fallback for very long lists: check and return inline.
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
        }
    }
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_EPERM,
    });
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    insns
}

/// Pure BPF evaluator for unit-testing [`build_seccomp_filter`] against any
/// `(arch, syscall_nr)` pair without installing the filter in the test process.
#[must_use]
pub fn eval_filter(program: &[SockFilter], arch: u32, nr: u32) -> Option<u32> {
    let mut pc = 0usize;
    let mut acc = 0u32;
    let mut steps = 0usize;
    while let Some(insn) = program.get(pc) {
        steps = steps.saturating_add(1);
        if steps > program.len().saturating_add(1) {
            return None;
        }
        match insn.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                acc = match insn.k {
                    SECCOMP_DATA_NR_OFFSET => nr,
                    SECCOMP_DATA_ARCH_OFFSET => arch,
                    _ => return None,
                };
                pc = pc.checked_add(1)?;
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let jump = if acc == insn.k { insn.jt } else { insn.jf };
                pc = pc.checked_add(1)?.checked_add(usize::from(jump))?;
            }
            c if c == (BPF_RET | BPF_K) => return Some(insn.k),
            _ => return None,
        }
    }
    None
}

/// Sandbox policy for one invocation of `nl-trust`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Trust directory granted read/write/symlink rights.
    pub trust_dir: PathBuf,
    /// Optional inbox directory granted read + unlink rights only.
    pub inbox_dir: Option<PathBuf>,
    /// Additional paths granted read-only access (e.g. `--bundle` file).
    pub read_paths: Vec<PathBuf>,
    /// If true, fail closed when the host kernel lacks Landlock support.
    pub require_landlock: bool,
}

/// Summary of what the sandbox enforced on this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReport {
    /// Landlock ABI version enforced, or `None` if unavailable on kernel and
    /// `require_landlock` was false.
    pub landlock_abi: Option<u32>,
    /// Number of BPF instructions loaded into seccomp.
    pub seccomp_insns: usize,
}

/// Errors returned while applying the sandbox.
#[derive(Debug)]
pub enum SandboxError {
    /// Failed to set `PR_SET_NO_NEW_PRIVS`.
    NoNewPrivs(io::Error),
    /// Landlock setup or enforcement failed.
    Landlock(io::Error),
    /// Seccomp filter installation failed.
    Seccomp(io::Error),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNewPrivs(e) => write!(f, "PR_SET_NO_NEW_PRIVS failed: {e}"),
            Self::Landlock(e) => write!(f, "Landlock sandbox failed: {e}"),
            Self::Seccomp(e) => write!(f, "seccomp filter failed: {e}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Applies Landlock filesystem/network confinement and the no-socket
/// seccomp-BPF filter to the current thread.
///
/// # Errors
///
/// [`SandboxError`] if `no_new_privs`, Landlock (when available or required),
/// or seccomp installation fails.
#[cfg(target_os = "linux")]
pub fn apply(policy: &Policy) -> Result<SandboxReport, SandboxError> {
    use rustix::fs::{FileType, Mode, OFlags};

    use crate::sys;

    sys::set_no_new_privs().map_err(SandboxError::NoNewPrivs)?;

    let landlock_abi = match sys::landlock_abi() {
        Ok(abi) if abi >= 1 => {
            let handled_fs = handled_fs_for_abi(abi);
            let ruleset = sys::landlock_ruleset(abi, handled_fs, HANDLED_NET, HANDLED_SCOPES)
                .map_err(SandboxError::Landlock)?;

            let add_path = |path: &PathBuf, access: u64| -> Result<(), SandboxError> {
                let fd = rustix::fs::open(
                    path,
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| SandboxError::Landlock(e.into()))?;
                let stat = rustix::fs::fstat(&fd).map_err(|e| SandboxError::Landlock(e.into()))?;
                let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
                let effective = if is_dir {
                    access & handled_fs
                } else {
                    access & FILE_RIGHTS & handled_fs
                };
                sys::landlock_add_path(&ruleset, effective, &fd).map_err(SandboxError::Landlock)?;
                Ok(())
            };

            add_path(&policy.trust_dir, ACCESS_TRUST_WRITE)?;
            if let Some(inbox) = &policy.inbox_dir
                && inbox.exists()
            {
                add_path(inbox, ACCESS_INBOX)?;
            }
            for read_path in &policy.read_paths {
                add_path(read_path, ACCESS_READ)?;
            }
            sys::landlock_restrict_self(&ruleset).map_err(SandboxError::Landlock)?;
            Some(abi)
        }
        Ok(_) | Err(_) if !policy.require_landlock => None,
        Err(e) => return Err(SandboxError::Landlock(e)),
        Ok(_) => {
            return Err(SandboxError::Landlock(io::Error::from(
                io::ErrorKind::Unsupported,
            )));
        }
    };

    let program = build_seccomp_filter(TARGET_AUDIT_ARCH, &allowed_syscalls());
    let seccomp_insns = program.len();
    sys::seccomp_filter(&program).map_err(SandboxError::Seccomp)?;

    Ok(SandboxReport {
        landlock_abi,
        seccomp_insns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_filter_allows_file_ops_and_blocks_network_and_exec() {
        let allowed = allowed_syscalls();
        let program = build_seccomp_filter(TARGET_AUDIT_ARCH, &allowed);

        // Every allowlisted syscall returns SECCOMP_RET_ALLOW.
        for &nr in &allowed {
            assert_eq!(
                eval_filter(&program, TARGET_AUDIT_ARCH, nr),
                Some(SECCOMP_RET_ALLOW),
                "syscall {nr} should be allowed"
            );
        }

        // Network, exec, mount, and ptrace syscalls MUST be denied with EPERM!
        let forbidden: &[i64] = &[
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_clone,
            libc::SYS_setuid,
            libc::SYS_setgid,
        ];
        for &nr in forbidden {
            let nr_u32 = u32::try_from(nr).unwrap();
            assert_eq!(
                eval_filter(&program, TARGET_AUDIT_ARCH, nr_u32),
                Some(SECCOMP_RET_EPERM),
                "forbidden syscall {nr} must be rejected with EPERM"
            );
        }

        // Foreign architecture MUST trigger KILL_PROCESS.
        let other_arch = if TARGET_AUDIT_ARCH == AUDIT_ARCH_X86_64 {
            AUDIT_ARCH_AARCH64
        } else {
            AUDIT_ARCH_X86_64
        };
        assert_eq!(
            eval_filter(&program, other_arch, u32::try_from(libc::SYS_read).unwrap()),
            Some(SECCOMP_RET_KILL_PROCESS)
        );
    }

    #[test]
    fn landlock_bitmasks_cover_expected_rights_without_exec_or_devices() {
        assert_eq!(ACCESS_TRUST_WRITE & EXECUTE, 0);
        assert_eq!(ACCESS_TRUST_WRITE & MAKE_CHAR, 0);
        assert_eq!(ACCESS_TRUST_WRITE & MAKE_BLOCK, 0);
        assert_eq!(ACCESS_TRUST_WRITE & MAKE_SOCK, 0);
        assert_ne!(ACCESS_TRUST_WRITE & MAKE_SYM, 0);
        assert_ne!(ACCESS_TRUST_WRITE & REFER, 0);

        // Inbox can only read and unlink; cannot write, create, or symlink.
        assert_eq!(ACCESS_INBOX & WRITE_FILE, 0);
        assert_eq!(ACCESS_INBOX & MAKE_REG, 0);
        assert_eq!(ACCESS_INBOX & MAKE_SYM, 0);
        assert_ne!(ACCESS_INBOX & REMOVE_FILE, 0);

        // ABI progression strictly grows handled_fs bitmask.
        assert!(handled_fs_for_abi(1) < handled_fs_for_abi(2));
        assert!(handled_fs_for_abi(2) < handled_fs_for_abi(3));
        assert!(handled_fs_for_abi(3) < handled_fs_for_abi(5));
        assert_eq!(handled_fs_for_abi(5), handled_fs_for_abi(6));
    }
}
