//! The filters the image build compiles (init.md, "Filters compiled at
//! build time"): PID 1's own seccomp filter, the two prefixes a launcher
//! stacks in front of its service's program, and the packet filter for
//! each scope this config can boot into. `init filters` writes them into
//! the image at [`DIR`], where the inventory lists each with its digest.
//! PID 1, each launcher and the firewall service read them back, check
//! them and load them; none of them compiles a filter.
//!
//! The compilers (`own_filter::program`, `sandbox::launcher_prefix`,
//! `service_filter::prefix`, and `firewall::compile` with `encode`) are
//! reached only from [`compile`], for `init filters`, and from
//! `init firewall print`, for review. Both run in the image build and in
//! CI, never as PID 1 or in a launcher.

use crate::config::{ALL_ROLES, Config};
use crate::firewall::{self, Scope};
use crate::own_filter::{self, DENY};
use crate::sandbox::{self, Insn, MAX_INSNS, RET_ALLOW};
use crate::service_filter;

/// Where the image holds the compiled filters.
pub(crate) const DIR: &str = "/usr/lib/ninelives/filters";
/// PID 1's own filter, a whole program.
pub(crate) const OWN: &str = "own.bpf";
/// The prefix of every launcher's own filter.
pub(crate) const LAUNCHER: &str = "launcher.bpf";
/// The prefix of every service's filter: the rules each service keeps.
pub(crate) const SERVICE: &str = "service.bpf";
/// The prefix of the launcher of a service with a child pool (0017), written
/// only for a config that has one.
pub(crate) const POOL_LAUNCHER: &str = "pool-launcher.bpf";
/// The prefix of a slot's launcher's own filter, in front of its pool's
/// program; written only for a config with a pool.
pub(crate) const SLOT_LAUNCHER: &str = "slot-launcher.bpf";

/// The packet filter's file for `scope`: one nfnetlink batch.
pub(crate) fn firewall_file(scope: Scope) -> String {
    format!("firewall-{}.batch", scope.word())
}

/// Where a program's jumps may land.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    /// A filter on its own: every jump lands inside it and its last
    /// instruction returns, so every path ends in a return.
    Whole,
    /// A prefix: a jump may also land just past its end, on the first
    /// instruction of the program stacked after it, and its last
    /// instruction may fall through to it.
    Prefix,
}

// The classic BPF instructions the compilers write.
const LD_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JA: u16 = 0x05; // BPF_JMP | BPF_JA
const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JSET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const RET: u16 = 0x06; // BPF_RET | BPF_K
/// `seccomp_data.arch`.
const ARCH: u32 = 4;
/// `sizeof(struct seccomp_data)`.
const DATA_BYTES: u32 = 64;

/// Whether `program` is one the init's compilers could have written: only
/// the instructions they use, word loads from inside `struct seccomp_data`,
/// jumps that land where `shape` allows, and returns that allow, or deny
/// with `EKEYREJECTED`, and nothing else: never a kill, a trap, a trace or
/// another errno. What a filter allows is the image build's to review;
/// this keeps a wrong file from jumping past its end into the middle of
/// the program stacked on it, or from ending a call some other way.
pub(crate) fn check(program: &[Insn], shape: Shape) -> bool {
    if program.is_empty() || program.len() > MAX_INSNS {
        return false;
    }
    // The furthest a jump may land.
    let furthest = match shape {
        Shape::Whole => program.len().saturating_sub(1),
        Shape::Prefix => program.len(),
    };
    let lands = |at: usize, by: usize| {
        at.checked_add(1)
            .and_then(|next| next.checked_add(by))
            .is_some_and(|to| to <= furthest)
    };
    let ends = shape == Shape::Prefix || program.last().is_some_and(|i| i.code == RET);
    ends && program.iter().enumerate().all(|(at, i)| match i.code {
        LD_ABS => i.jt == 0 && i.jf == 0 && i.k < DATA_BYTES && i.k.is_multiple_of(4),
        JEQ | JSET => lands(at, i.jt.into()) && lands(at, i.jf.into()),
        JA => i.jt == 0 && i.jf == 0 && usize::try_from(i.k).is_ok_and(|k| lands(at, k)),
        RET => i.jt == 0 && i.jf == 0 && (i.k == RET_ALLOW || i.k == DENY),
        _ => false,
    })
}

/// Which program a file must be, for [`check_as`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Program {
    /// `own.bpf`, PID 1's own filter.
    Own,
    /// `launcher.bpf`, the launcher's prefix.
    Launcher,
    /// `service.bpf`, the service prefix.
    Service,
    /// `pool-launcher.bpf`, the prefix of a pool service's launcher.
    PoolLauncher,
    /// `slot-launcher.bpf`, the prefix of a slot's launcher.
    SlotLauncher,
}

impl Program {
    fn shape(self) -> Shape {
        match self {
            Program::Own => Shape::Whole,
            Program::Launcher
            | Program::Service
            | Program::PoolLauncher
            | Program::SlotLauncher => Shape::Prefix,
        }
    }

    /// The calls its compiler tests by number, each of which the file must
    /// test too: what tells one program from another, and a whole one from
    /// a cut one.
    fn calls(self) -> Vec<libc::c_long> {
        match self {
            Program::Own => own_filter::calls().into_iter().map(|(nr, _)| nr).collect(),
            Program::Launcher => with_prlimit(sandbox::start_calls().to_vec()),
            Program::PoolLauncher => with_prlimit(sandbox::pool_launcher_calls()),
            Program::SlotLauncher => with_prlimit(sandbox::slot_launcher_calls()),
            Program::Service => service_filter::rules()
                .into_iter()
                .map(|(nr, _)| nr)
                .collect(),
        }
    }

    /// The calls the file must not test: a slot's launcher's prefix tests
    /// all a pool service's launcher's does and more, and that one all a
    /// launcher's does, so the calls alone would take a wider prefix in a
    /// narrower one's place.
    fn never(self) -> Vec<libc::c_long> {
        match self {
            Program::Launcher | Program::PoolLauncher => {
                let own = self.calls();
                let mut wider = sandbox::slot_launcher_calls();
                wider.retain(|nr| !own.contains(nr));
                wider
            }
            Program::Own | Program::Service | Program::SlotLauncher => Vec::new(),
        }
    }
}

/// A launcher's prefix also tests `prlimit64`, which it allows on pid 0.
fn with_prlimit(mut calls: Vec<libc::c_long>) -> Vec<libc::c_long> {
    calls.push(libc::SYS_prlimit64);
    calls
}

/// [`check`] for the shape `which` has, and what its compiler always
/// writes (#370): the architecture loaded and tested first, with another
/// one going to a deny inside the program; a whole program ending in the
/// deny; and every call its compiler names tested by number, and none
/// that only a wider launcher's prefix tests. A file cut short, a lone
/// allow, or one program in another's place fails.
pub(crate) fn check_as(program: &[Insn], which: Program) -> bool {
    if !check(program, which.shape()) {
        return false;
    }
    let (Some(load), Some(test)) = (program.first(), program.get(1)) else {
        return false;
    };
    let other_arch = usize::from(test.jf).checked_add(2);
    let arch_first = load.code == LD_ABS
        && load.k == ARCH
        && test.code == JEQ
        && test.k == sandbox::AUDIT_ARCH
        && other_arch
            .and_then(|at| program.get(at))
            .is_some_and(|i| i.code == RET && i.k == DENY);
    let ends = match which.shape() {
        Shape::Whole => program.last().is_some_and(|i| i.code == RET && i.k == DENY),
        Shape::Prefix => true,
    };
    let tested = |nr: libc::c_long| {
        u32::try_from(nr).is_ok_and(|nr| program.iter().skip(2).any(|i| i.code == JEQ && i.k == nr))
    };
    arch_first
        && ends
        && which.calls().into_iter().all(tested)
        && !which.never().into_iter().any(tested)
}

/// The scopes PID 1 can pass the firewall service on a machine with this
/// config (`phase0::scope`): the fixed role alone where the config fixes
/// one, else first boot and each role the join can write.
pub(crate) fn scopes(config: &Config) -> Vec<Scope> {
    match config.machine.role {
        Some(role) => vec![Scope::Role(role)],
        None => std::iter::once(Scope::FirstBoot)
            .chain(ALL_ROLES.map(Scope::Role))
            .collect(),
    }
}

/// Every file `init filters` writes for `config`, by name, in this order:
/// PID 1's filter, the launcher's prefix, the service prefix, the two pool
/// prefixes if a service has a pool, then the packet filter for each of
/// [`scopes`]. `None` only if a compiler
/// failed, which the tests rule out.
pub(crate) fn compile(config: &Config) -> Option<Vec<(String, Vec<u8>)>> {
    let mut out = vec![
        (OWN.to_owned(), sandbox::bytes(&own_filter::program()?)),
        (
            LAUNCHER.to_owned(),
            sandbox::bytes(&sandbox::launcher_prefix()?),
        ),
        (
            SERVICE.to_owned(),
            sandbox::bytes(&service_filter::prefix()?),
        ),
    ];
    if config.services.iter().any(|s| s.children.is_some()) {
        out.push((
            POOL_LAUNCHER.to_owned(),
            sandbox::bytes(&sandbox::pool_launcher_prefix()?),
        ));
        out.push((
            SLOT_LAUNCHER.to_owned(),
            sandbox::bytes(&sandbox::slot_launcher_prefix()?),
        ));
    }
    for scope in scopes(config) {
        let batch = firewall::encode(&firewall::compile(config, scope), 1).ok()?;
        out.push((firewall_file(scope), batch.bytes));
    }
    Some(out)
}

#[cfg(test)]
mod tests;
