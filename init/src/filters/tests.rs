// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::config::tests::{VALID, fixed_issuer};
use crate::config::{self, Role};
use crate::sandbox::instructions;

fn load(text: &str) -> Config {
    config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"))
}

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

#[test]
fn init_filters_writes_the_three_programs_then_a_batch_per_scope() {
    let files = compile(&load(VALID)).unwrap();
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "own.bpf",
            "launcher.bpf",
            "service.bpf",
            "firewall-first-boot.batch",
            "firewall-core.batch",
            "firewall-storage.batch",
            "firewall-worker.batch",
        ]
    );
}

#[test]
fn a_fixed_role_gets_its_own_scope_alone() {
    let c = load(&fixed_issuer());
    assert_eq!(scopes(&c), [Scope::Role(Role::Issuer)]);
    let files = compile(&c).unwrap();
    assert_eq!(files.last().unwrap().0, "firewall-issuer.batch");
    assert_eq!(files.len(), 4);
}

/// What the image holds is what the compilers make, byte for byte, and
/// each program passes the check its loader makes.
#[test]
fn every_file_reads_back_as_its_loader_reads_it() {
    let c = load(VALID);
    let files = compile(&c).unwrap();
    let program = |name: &str| {
        let (_, bytes) = files.iter().find(|(n, _)| n == name).unwrap();
        instructions(bytes).unwrap()
    };
    let own = program(OWN);
    assert_eq!(own, own_filter::program().unwrap());
    assert!(check(&own, Shape::Whole));
    let launcher = program(LAUNCHER);
    assert_eq!(launcher, sandbox::launcher_prefix().unwrap());
    assert!(check(&launcher, Shape::Prefix));
    let service = program(SERVICE);
    assert_eq!(service, service_filter::prefix().unwrap());
    assert!(check(&service, Shape::Prefix));
    for scope in scopes(&c) {
        let (_, bytes) = files
            .iter()
            .find(|(n, _)| *n == firewall_file(scope))
            .unwrap();
        let want = firewall::encode(&firewall::compile(&c, scope), 1).unwrap();
        assert_eq!(firewall::read_batch(bytes), Some(want), "{scope:?}");
    }
}

/// The prefixes are not whole filters: each lets some call fall through
/// to the program stacked after it.
#[test]
fn a_prefix_is_not_a_whole_filter() {
    assert!(!check(&sandbox::launcher_prefix().unwrap(), Shape::Whole));
    assert!(!check(&service_filter::prefix().unwrap(), Shape::Whole));
}

#[test]
fn bytes_and_instructions_are_inverses() {
    let own = own_filter::program().unwrap();
    let bytes = sandbox::bytes(&own);
    assert_eq!(bytes.len(), own.len() * sandbox::INSN_BYTES);
    assert_eq!(instructions(&bytes).unwrap(), own);
}

#[test]
fn the_check_takes_only_what_the_compilers_write() {
    let allow = insn(RET, 0, 0, RET_ALLOW);
    let deny = insn(RET, 0, 0, DENY);
    let whole = |p: &[Insn]| check(p, Shape::Whole);
    let prefix = |p: &[Insn]| check(p, Shape::Prefix);
    assert!(whole(&[allow]));
    assert!(whole(&[deny]));
    assert!(!whole(&[]));
    assert!(!prefix(&[]));
    assert!(whole(&vec![deny; MAX_INSNS]));
    assert!(!whole(&vec![deny; MAX_INSNS + 1]));
    // Every other return: a kill, a trap, a trace, a log, another errno,
    // the accumulator.
    for k in [0, 0x0003_0000, 0x7ff0_0000, 0x7ffc_0000, 0x0005_0000 | 1] {
        assert!(!whole(&[insn(RET, 0, 0, k)]), "{k:#x}");
    }
    assert!(!whole(&[insn(0x16, 0, 0, 0)]), "ret a");
    // Instructions the compilers never write: ld half-word, ld ind, alu,
    // jgt, tax, misc.
    for code in [0x28, 0x40, 0x04, 0x25, 0x07, 0x87] {
        assert!(!whole(&[insn(code, 0, 0, 0), deny]), "{code:#x}");
    }
    // Loads: whole words inside struct seccomp_data.
    assert!(whole(&[insn(LD_ABS, 0, 0, 60), deny]));
    assert!(!whole(&[insn(LD_ABS, 0, 0, 64), deny]));
    assert!(!whole(&[insn(LD_ABS, 0, 0, 2), deny]));
    assert!(!whole(&[insn(LD_ABS, 1, 0, 0), deny]));
    // A whole filter ends in a return and never jumps past it.
    assert!(!whole(&[insn(LD_ABS, 0, 0, 0)]));
    assert!(whole(&[insn(JEQ, 0, 1, 7), allow, deny]));
    assert!(!whole(&[insn(JEQ, 0, 2, 7), allow, deny]));
    assert!(whole(&[insn(JSET, 1, 0, 7), allow, deny]));
    assert!(!whole(&[insn(JSET, 2, 0, 7), allow, deny]));
    assert!(whole(&[insn(JA, 0, 0, 1), allow, deny]));
    assert!(!whole(&[insn(JA, 0, 0, 2), allow, deny]));
    assert!(!whole(&[insn(JA, 0, 0, u32::MAX), allow, deny]));
    assert!(!whole(&[insn(JA, 1, 0, 0), allow, deny]));
    // A prefix may land just past its end, on what is stacked after it,
    // and no further.
    assert!(prefix(&[insn(JEQ, 0, 2, 7), allow, deny]));
    assert!(!prefix(&[insn(JEQ, 0, 3, 7), allow, deny]));
    assert!(prefix(&[insn(JA, 0, 0, 2), allow, deny]));
    assert!(!prefix(&[insn(JA, 0, 0, 3), allow, deny]));
    assert!(prefix(&[insn(LD_ABS, 0, 0, 0)]));
}

/// A launcher stacks the files exactly as the compilers stacked the
/// programs before.
#[test]
fn stacking_the_files_makes_the_launchers_filters() {
    let service = [insn(LD_ABS, 0, 0, 0), insn(RET, 0, 0, RET_ALLOW)];
    let files = compile(&load(VALID)).unwrap();
    let file =
        |name: &str| instructions(&files.iter().find(|(n, _)| n == name).unwrap().1).unwrap();
    assert_eq!(
        sandbox::stack(&file(LAUNCHER), &service),
        sandbox::launcher_program(&service)
    );
    assert_eq!(
        sandbox::stack(&file(SERVICE), &service),
        service_filter::service_program(&service)
    );
}

#[test]
fn a_config_with_a_pool_gets_the_two_pool_prefixes() {
    use crate::config::pool::tests::{POOL, with_pool};
    let c = load(&with_pool(POOL));
    let files = compile(&c).unwrap();
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names[..5],
        [
            "own.bpf",
            "launcher.bpf",
            "service.bpf",
            "pool-launcher.bpf",
            "slot-launcher.bpf"
        ]
    );
    let program = |name: &str| {
        let (_, bytes) = files.iter().find(|(n, _)| n == name).unwrap();
        instructions(bytes).unwrap()
    };
    let pool = program(POOL_LAUNCHER);
    assert_eq!(pool, sandbox::pool_launcher_prefix().unwrap());
    assert!(check_as(&pool, Program::PoolLauncher));
    assert!(!check(&pool, Shape::Whole));
    let slot = program(SLOT_LAUNCHER);
    assert_eq!(slot, sandbox::slot_launcher_prefix().unwrap());
    assert!(check_as(&slot, Program::SlotLauncher));
    assert!(!check(&slot, Shape::Whole));
}

/// Each launcher's prefix tests every call the narrower one before it
/// does, so a wider one must be refused for what it adds.
#[test]
fn no_launchers_prefix_passes_as_another() {
    let prefixes = [
        (Program::Launcher, sandbox::launcher_prefix().unwrap()),
        (
            Program::PoolLauncher,
            sandbox::pool_launcher_prefix().unwrap(),
        ),
        (
            Program::SlotLauncher,
            sandbox::slot_launcher_prefix().unwrap(),
        ),
        (Program::Service, service_filter::prefix().unwrap()),
    ];
    for (which, _) in &prefixes {
        for (other, prefix) in &prefixes {
            assert_eq!(
                check_as(prefix, *which),
                which == other,
                "{other:?} as {which:?}"
            );
        }
    }
}

/// What the compilers write passes as itself, and nothing the review of
/// #365 and #366 named passes in its place (#370).
#[test]
fn each_file_must_be_the_program_its_loader_expects() {
    let own = own_filter::program().unwrap();
    let launcher = sandbox::launcher_prefix().unwrap();
    let service = service_filter::prefix().unwrap();
    assert!(check_as(&own, Program::Own));
    assert!(check_as(&launcher, Program::Launcher));
    assert!(check_as(&service, Program::Service));
    // One in another's place.
    assert!(!check_as(&launcher, Program::Service));
    assert!(!check_as(&service, Program::Launcher));
    assert!(!check_as(&service, Program::Own));
    // Cut short: the first 8 bytes, one instruction, and all but the last.
    assert!(!check_as(&service[..1], Program::Service));
    assert!(!check_as(&service[..service.len() - 1], Program::Service));
    assert!(!check_as(&own[..own.len() - 1], Program::Own));
    // A lone allow as PID 1's filter, and as either prefix.
    let allow = [insn(0x06, 0, 0, RET_ALLOW)];
    for which in [
        Program::Own,
        Program::Launcher,
        Program::Service,
        Program::PoolLauncher,
        Program::SlotLauncher,
    ] {
        assert!(!check_as(&allow, which), "{which:?}");
    }
    // The architecture check in place but leading to an allow, and an
    // architecture test that is not first.
    let mut lax = own.clone();
    lax[2] = insn(0x06, 0, 0, RET_ALLOW);
    assert!(!check_as(&lax, Program::Own));
    let mut late = vec![insn(0x20, 0, 0, 0)];
    late.extend_from_slice(&own);
    assert!(!check_as(&late, Program::Own));
}
