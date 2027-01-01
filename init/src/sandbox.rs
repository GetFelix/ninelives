//! A service's sandbox as its launcher builds it once, at fork (init.md,
//! "Launchers", step 8): the Landlock rules made from the config's
//! `landlock` lists, and the checks on its compiled seccomp program before
//! it is kept in memory. Pure; `linux` makes the system calls.
//!
//! Each list grants a fixed set of rights, and every right the kernel's
//! Landlock ABI 6 knows is handled, so anything not granted by a rule is
//! denied. A directory rule covers everything below it; a rule on a file
//! may only carry the rights that apply to files. TCP `bind` and `connect`
//! are handled too, and allowed only on the ports the service lists.

#![cfg_attr(not(test), allow(dead_code))]

use crate::config::{Landlock, METADATA_PORT, NTS_KE_PORT, Port, Proto, Service};

/// The Landlock ABI the launcher needs: 6 (Linux 6.12) adds the signal and
/// abstract unix socket scopes, without which a service could signal its
/// launcher or connect to another domain's abstract socket. An older
/// kernel is refused, never sandboxed with less.
pub(crate) const MIN_ABI: u32 = 6;

// `LANDLOCK_ACCESS_FS_*` from <linux/landlock.h>.
pub(crate) const EXECUTE: u64 = 1 << 0;
pub(crate) const WRITE_FILE: u64 = 1 << 1;
pub(crate) const READ_FILE: u64 = 1 << 2;
pub(crate) const READ_DIR: u64 = 1 << 3;
pub(crate) const REMOVE_DIR: u64 = 1 << 4;
pub(crate) const REMOVE_FILE: u64 = 1 << 5;
pub(crate) const MAKE_CHAR: u64 = 1 << 6;
pub(crate) const MAKE_DIR: u64 = 1 << 7;
pub(crate) const MAKE_REG: u64 = 1 << 8;
pub(crate) const MAKE_SOCK: u64 = 1 << 9;
pub(crate) const MAKE_FIFO: u64 = 1 << 10;
pub(crate) const MAKE_BLOCK: u64 = 1 << 11;
pub(crate) const MAKE_SYM: u64 = 1 << 12;
pub(crate) const REFER: u64 = 1 << 13;
pub(crate) const TRUNCATE: u64 = 1 << 14;
pub(crate) const IOCTL_DEV: u64 = 1 << 15;

/// Every filesystem right of ABI 6, all handled, so each is denied unless
/// a rule grants it.
pub(crate) const HANDLED_FS: u64 = (IOCTL_DEV << 1) - 1;

/// The rights a rule on a file, not a directory, may carry.
pub(crate) const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

// `LANDLOCK_SCOPE_*`: neither a signal nor an abstract unix socket
// connection leaves the domain.
pub(crate) const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub(crate) const SCOPE_SIGNAL: u64 = 1 << 1;
pub(crate) const SCOPED: u64 = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;

/// `read`: read files and list directories.
const READ: u64 = READ_FILE | READ_DIR;
/// `execute`: run and read, so the loader can open what it maps.
const RUN: u64 = READ | EXECUTE;
/// `write`: read, and make, change, rename and remove regular files,
/// directories, sockets and FIFOs. Never devices or symlinks: a service has
/// no `CAP_MKNOD`, and a symlink it planted in its own directory could only
/// mislead whoever reads there next.
const WRITE: u64 = READ
    | WRITE_FILE
    | TRUNCATE
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | REFER;
/// What a `write` rule grants, for a rule the init adds itself: a slot's
/// own directory (0017).
pub(crate) const WRITE_DIR: u64 = WRITE;
/// `devices`: read, write and ioctl the listed device files, nothing else.
const DEVICE: u64 = READ_FILE | WRITE_FILE | IOCTL_DEV;

/// `LANDLOCK_ACCESS_NET_BIND_TCP` and `LANDLOCK_ACCESS_NET_CONNECT_TCP`
/// (ABI 4): every service's ruleset handles both, so a TCP `bind` or
/// `connect` goes through only on a port its config lists (#272). Landlock
/// has no UDP rights; UDP rests on the packet filter alone.
pub(crate) const BIND_TCP: u64 = 1 << 0;
pub(crate) const CONNECT_TCP: u64 = 1 << 1;
pub(crate) const HANDLED_NET: u64 = BIND_TCP | CONNECT_TCP;

/// The TCP ports a service may bind and connect to, each once, in port
/// order: `listen` and `listen_local` bind, `connect` and `connect_local`
/// connect, and
/// `metadata` connects to [`METADATA_PORT`]. Landlock checks the port and
/// not the address, so the packet filter still decides where a connection
/// may go and who may reach a listener.
pub(crate) fn ports(service: &Service) -> Vec<(u16, u64)> {
    let mut out: std::collections::BTreeMap<u16, u64> = std::collections::BTreeMap::new();
    let tcp = |p: &&Port| p.proto == Proto::Tcp;
    for p in service
        .listen
        .iter()
        .chain(&service.listen_local)
        .filter(tcp)
    {
        *out.entry(p.number).or_default() |= BIND_TCP;
    }
    for p in service
        .connect
        .iter()
        .chain(&service.connect_local)
        .filter(tcp)
    {
        *out.entry(p.number).or_default() |= CONNECT_TCP;
    }
    if service.metadata {
        *out.entry(METADATA_PORT.number).or_default() |= CONNECT_TCP;
    }
    if service.nts {
        *out.entry(NTS_KE_PORT.number).or_default() |= CONNECT_TCP;
    }
    out.into_iter().collect()
}

/// One rule: a path and the rights it grants beneath it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule<'a> {
    pub(crate) path: &'a str,
    pub(crate) access: u64,
    /// `devices` paths must be files: a directory there would grant every
    /// device below it.
    pub(crate) file_only: bool,
}

impl Rule<'_> {
    /// The rights to add for the opened path: on a file only those that
    /// apply to files, which the kernel requires.
    pub(crate) fn access_for(&self, is_dir: bool) -> u64 {
        if is_dir {
            self.access
        } else {
            self.access & FILE_RIGHTS
        }
    }

    /// Whether the launcher does without this rule when nothing is at its
    /// path: for the TPM's device, which a machine with no TPM does not
    /// have and whose services say so themselves (attested-join.md, "How the
    /// join reaches the TPM"), and for a write rule on a restart FIFO, which
    /// step 5 may have failed to make: its renewal helper then only cannot
    /// ask for the restart, and says so. Leaving a rule out only takes
    /// access away, so a device or FIFO that turned up later would still be
    /// refused.
    pub(crate) fn may_be_absent(&self) -> bool {
        let restart_fifo = self
            .path
            .strip_prefix("/run/")
            .and_then(|p| p.strip_prefix(crate::runtime::INIT_DIR))
            .and_then(|p| p.strip_prefix('/'))
            .is_some_and(|name| {
                name.starts_with(crate::runtime::RESTART_PREFIX) && !name.contains('/')
            });
        (self.access == DEVICE && self.path == crate::tpm::DEVICE)
            || (self.access == WRITE && restart_fifo)
    }
}

/// The service's rules, one per path in the order first listed, a path in
/// several lists getting the union of their rights.
pub(crate) fn rules(landlock: &Landlock) -> Vec<Rule<'_>> {
    let lists = [
        (&landlock.read, READ),
        (&landlock.execute, RUN),
        (&landlock.write, WRITE),
        (&landlock.devices, DEVICE),
    ];
    let mut out: Vec<Rule<'_>> = Vec::new();
    for (paths, access) in lists {
        let file_only = access == DEVICE;
        for path in paths {
            match out.iter_mut().find(|r| r.path == path.as_str()) {
                Some(rule) => {
                    rule.access |= access;
                    rule.file_only |= file_only;
                }
                None => out.push(Rule {
                    path: path.as_str(),
                    access,
                    file_only,
                }),
            }
        }
    }
    out
}

/// The path to open for a rule, relative to `/`, or `None` if it is not a
/// plain absolute path. `init check` refuses those already; the launcher
/// checks again, as it does its ids. `/` itself is `"."`.
pub(crate) fn relative(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(".");
    }
    if rest
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return None;
    }
    Some(rest)
}

/// Bytes per classic BPF instruction (`struct sock_filter`).
pub(crate) const INSN_BYTES: usize = 8;
/// `BPF_MAXINSNS`: the kernel refuses a longer filter.
pub(crate) const MAX_INSNS: usize = 4096;

/// The number of instructions in a compiled seccomp program of `len`
/// bytes, or `None` if it cannot be one: empty, longer than the kernel
/// takes, or not whole instructions. Checked before the file is read, so a
/// wrong file costs no memory.
pub(crate) fn program_insns(len: u64) -> Option<usize> {
    let len = usize::try_from(len).ok()?;
    let insns = len.checked_div(INSN_BYTES)?;
    (len.checked_rem(INSN_BYTES) == Some(0) && (1..=MAX_INSNS).contains(&insns)).then_some(insns)
}

/// One classic BPF instruction, laid out as `struct sock_filter`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

/// A compiled program's bytes as instructions, in the machine's byte
/// order, as the image build writes them. `None` unless the bytes are whole
/// instructions.
pub(crate) fn instructions(bytes: &[u8]) -> Option<Vec<Insn>> {
    if bytes.len().checked_rem(INSN_BYTES) != Some(0) {
        return None;
    }
    let (chunks, _) = bytes.as_chunks::<INSN_BYTES>();
    Some(
        chunks
            .iter()
            .map(|&[c0, c1, jt, jf, k0, k1, k2, k3]| Insn {
                code: u16::from_ne_bytes([c0, c1]),
                jt,
                jf,
                k: u32::from_ne_bytes([k0, k1, k2, k3]),
            })
            .collect(),
    )
}

/// A program as the bytes the image build writes: [`instructions`]
/// reversed.
pub(crate) fn bytes(program: &[Insn]) -> Vec<u8> {
    program
        .iter()
        .flat_map(|i| {
            let [c0, c1] = i.code.to_ne_bytes();
            let [k0, k1, k2, k3] = i.k.to_ne_bytes();
            [c0, c1, i.jt, i.jf, k0, k1, k2, k3]
        })
        .collect()
}

#[cfg(target_endian = "big")]
compile_error!("the launcher's filter reads the low half of an argument at its own offset");

// Classic BPF opcodes and the fields of `struct seccomp_data`.
const LD_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const RET: u16 = 0x06; // BPF_RET | BPF_K
const NR: u32 = 0;
const ARCH: u32 = 4;
/// The low and high halves of the first argument, little-endian.
const ARG0_LOW: u32 = 16;
const ARG0_HIGH: u32 = 20;
pub(crate) const RET_ALLOW: u32 = 0x7fff_0000;

/// `AUDIT_ARCH_*` for the machine the init is built for.
#[cfg(target_arch = "x86_64")]
pub(crate) const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
pub(crate) const AUDIT_ARCH: u32 = 0xc000_00b7;

/// What starting a service takes beyond the service's own profile
/// (init.md, "Launchers", step 9): the launcher's loop, then its child up
/// to `execve`. `prlimit64` is allowed only on pid 0, below.
pub(crate) fn start_calls() -> [libc::c_long; 22] {
    [
        // The launcher's loop.
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_pipe2,
        libc::SYS_clone3,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_exit_group,
        // Its child.
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigaction,
        libc::SYS_setsid,
        libc::SYS_dup3,
        libc::SYS_close_range,
        libc::SYS_chdir,
        libc::SYS_prctl,
        libc::SYS_capset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_seccomp,
        libc::SYS_execve,
    ]
}

/// The instructions in front of the launcher's own filter: allow
/// [`start_calls`] and `prlimit64` on pid 0, and send every other call, or
/// another architecture, on to whatever follows. The image build writes it
/// (`init filters`, `filters.rs`) and the launcher puts the service's
/// program after it ([`stack`]). Filters stack and the most restrictive
/// answer wins, so the launcher can do what a start takes, and the
/// service, which runs under both filters, ends with exactly its own.
pub(crate) fn launcher_prefix() -> Option<Vec<Insn>> {
    prefix_for(&start_calls())
}

/// What a pool's service's launcher takes beyond [`start_calls`] (0017):
/// waiting on its service's pool socket and its slots' sockets, a new
/// pool socket for each start, and `fstat` and `SO_DOMAIN` to check the
/// kind of each fd a start passes.
fn pool_calls() -> Vec<libc::c_long> {
    let mut calls = vec![
        libc::SYS_ppoll,
        libc::SYS_socketpair,
        libc::SYS_getsockopt,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_fcntl,
    ];
    #[cfg(target_arch = "x86_64")]
    calls.push(libc::SYS_poll);
    calls
}

/// What a slot's launcher takes beyond [`pool_calls`]: reaping its child
/// through the pidfd, and emptying its slot's directory on `reset`.
fn slot_calls() -> Vec<libc::c_long> {
    let mut calls = pool_calls();
    calls.extend([
        libc::SYS_waitid,
        libc::SYS_getdents64,
        libc::SYS_openat,
        libc::SYS_unlinkat,
        libc::SYS_lseek,
        // Making each directory 0700 before it is emptied, and reading its
        // slot's `run/cgroup.events`.
        libc::SYS_fchmodat,
        libc::SYS_pread64,
    ]);
    calls
}

/// Every call `pool-launcher.bpf` tests by number: a launcher's and
/// [`pool_calls`].
pub(crate) fn pool_launcher_calls() -> Vec<libc::c_long> {
    let mut calls = start_calls().to_vec();
    calls.extend(pool_calls());
    calls
}

/// Every call `slot-launcher.bpf` tests by number: a launcher's and
/// [`slot_calls`].
pub(crate) fn slot_launcher_calls() -> Vec<libc::c_long> {
    let mut calls = start_calls().to_vec();
    calls.extend(slot_calls());
    calls
}

/// The prefix of a pool service's launcher's own filter: a launcher's,
/// with [`pool_calls`].
pub(crate) fn pool_launcher_prefix() -> Option<Vec<Insn>> {
    prefix_for(&pool_launcher_calls())
}

/// The prefix of a slot's launcher's own filter, in front of the pool's
/// program: a launcher's, with [`slot_calls`].
pub(crate) fn slot_launcher_prefix() -> Option<Vec<Insn>> {
    prefix_for(&slot_launcher_calls())
}

fn prefix_for(calls: &[libc::c_long]) -> Option<Vec<Insn>> {
    // ld arch, jeq arch, ret deny, ld nr, one jeq per call, then the
    // prlimit64 check (jeq nr, ld low, jeq 0, ld high, jeq 0), then ret
    // allow. Another architecture is denied here: the service's program
    // after it starts from the call's number and checks no architecture.
    let allow = calls.len().checked_add(9)?;
    let ld = |k| Insn {
        code: LD_ABS,
        jt: 0,
        jf: 0,
        k,
    };
    // A jeq at `at` that goes on to the next instruction when equal, or
    // to the allow when `to_allow`, and past the prefix otherwise.
    let jeq = |at: usize, k: u32, to_allow: bool| -> Option<Insn> {
        let jt = if to_allow {
            u8::try_from(allow.checked_sub(at)?.checked_sub(1)?).ok()?
        } else {
            0
        };
        let jf = if to_allow {
            0
        } else {
            u8::try_from(allow.checked_sub(at)?).ok()?
        };
        Some(Insn {
            code: JEQ,
            jt,
            jf,
            k,
        })
    };
    let nr = |call: libc::c_long| u32::try_from(call).ok();
    let mut out = Vec::with_capacity(allow.checked_add(1)?);
    out.push(ld(ARCH));
    out.push(Insn {
        code: JEQ,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH,
    });
    out.push(Insn {
        code: RET,
        jt: 0,
        jf: 0,
        k: crate::own_filter::DENY,
    });
    out.push(ld(NR));
    for &call in calls {
        out.push(jeq(out.len(), nr(call)?, true)?);
    }
    out.push(jeq(out.len(), nr(libc::SYS_prlimit64)?, false)?);
    out.push(ld(ARG0_LOW));
    out.push(jeq(out.len(), 0, false)?);
    out.push(ld(ARG0_HIGH));
    out.push(jeq(out.len(), 0, false)?);
    out.push(Insn {
        code: RET,
        jt: 0,
        jf: 0,
        k: RET_ALLOW,
    });
    Some(out)
}

/// A prefix the image build wrote, then a service's program unchanged:
/// how the launcher makes its own filter and its child's. `None` if the
/// program is empty or the two are longer than [`MAX_INSNS`], so the
/// service's program must leave room for the longer prefix.
pub(crate) fn stack(prefix: &[Insn], service: &[Insn]) -> Option<Vec<Insn>> {
    if service.is_empty() || prefix.len().checked_add(service.len())? > MAX_INSNS {
        return None;
    }
    let mut out = Vec::with_capacity(prefix.len().saturating_add(service.len()));
    out.extend_from_slice(prefix);
    out.extend_from_slice(service);
    Some(out)
}

/// The launcher's own filter for `service`, as a launcher stacks it from
/// the file the image build wrote.
#[cfg(test)]
pub(crate) fn launcher_program(service: &[Insn]) -> Option<Vec<Insn>> {
    stack(&launcher_prefix()?, service)
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
