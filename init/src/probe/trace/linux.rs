//! The reads and calls of [`super`]: the fork, the pipe, and each attempt.

use std::io::Read;
use std::os::unix::fs::FileExt;
use std::time::Duration;

use rustix::process::{DumpableBehavior, Pid, WaitOptions, dumpable_behavior, waitpid};

use super::{
    TRACE_ATTACH, TRACE_MEM, TRACE_SELF_MEM, TRACE_SETUP, TRACE_VM_READ, Target, attach_refused,
    mem_refused, name, self_mem_refused, traceme_byte, traceme_report, vm_read_refused,
};
use crate::sys::{self, Forked};

/// How long the sibling waits to be killed before it exits by itself, so a
/// probe that dies first leaves nothing behind for long.
const SIBLING_WAIT: Duration = Duration::from_secs(60);

#[allow(clippy::print_stdout)]
fn line(text: &str) {
    println!("init probe trace: {text}");
}

fn errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// A byte of this function's own code is what the `/proc/self/mem` write
/// aims at: a read-only, executable page.
#[inline(never)]
fn marker() -> u8 {
    0x5a
}

pub(crate) fn run() -> i32 {
    let mut code = 0;
    match dumpable_behavior() {
        Ok(DumpableBehavior::Dumpable) => {}
        other => {
            line(&format!(
                "WRONG: not dumpable ({other:?}), so a refusal would not be Yama's"
            ));
            code |= TRACE_SETUP;
        }
    }
    code |= self_mem();
    // One sibling asks to be traced and exits; another, which never asks,
    // is the target, so a TRACEME that was allowed cannot make the seize
    // on the target fail for being traced already.
    match spawn(true) {
        Ok((pid, report)) => {
            reap(pid);
            match traceme_report(&report) {
                Some(true) => line("a sibling's PTRACE_TRACEME: EPERM"),
                Some(false) => {
                    line("WRONG: a sibling's PTRACE_TRACEME was not refused with EPERM");
                    code |= TRACE_ATTACH;
                }
                None => {
                    line("WRONG: a sibling never reported its PTRACE_TRACEME");
                    code |= TRACE_SETUP;
                }
            }
        }
        Err(e) => {
            line(&format!("WRONG: {e}"));
            code |= TRACE_SETUP;
        }
    }
    let sibling = match spawn(false) {
        Ok((pid, report)) if report == [READY] => pid,
        Ok((pid, report)) => {
            line(&format!(
                "WRONG: its sibling {pid} reported {report:?}, not that it was ready"
            ));
            reap(pid);
            return code | TRACE_SETUP | init_checks();
        }
        Err(e) => {
            line(&format!("WRONG: {e}"));
            return code | TRACE_SETUP | init_checks();
        }
    };
    code |= checks(Target::Sibling, sibling);
    code |= init_checks();
    if let Err(e) = sys::kill(sibling, libc::SIGKILL) {
        line(&format!("WRONG: killing its sibling {sibling}: {e}"));
        code |= TRACE_SETUP;
    }
    reap(sibling);
    line(&format!("exiting {code}"));
    code
}

fn init_checks() -> i32 {
    checks(Target::Init, 1)
}

/// The three attempts on one target.
fn checks(target: Target, pid: i32) -> i32 {
    let who = name(target, pid);
    let mut code = 0;
    let seize = sys::ptrace_seize(pid).map_err(|e| errno(&e));
    if attach_refused(seize) {
        line(&format!("PTRACE_SEIZE on {who}: EPERM"));
    } else {
        line(&format!(
            "WRONG: PTRACE_SEIZE on {who}: {seize:?}, not EPERM"
        ));
        code |= TRACE_ATTACH;
    }
    // The address of a byte of its own code, which the sibling has too.
    let at = marker as fn() -> u8 as usize;
    let read = sys::process_vm_read(pid, at).map_err(|e| errno(&e));
    if vm_read_refused(read) {
        line(&format!("process_vm_readv of {who}: {read:?}"));
    } else {
        line(&format!(
            "WRONG: process_vm_readv of {who}: {read:?}, not refused"
        ));
        code |= TRACE_VM_READ;
    }
    let path = format!("/proc/{pid}/mem");
    let open = std::fs::File::open(&path).map(drop).map_err(|e| errno(&e));
    if mem_refused(target, open) {
        line(&format!("opening {path}: {open:?}"));
    } else {
        line(&format!("WRONG: opening {path}: {open:?}, not refused"));
        code |= TRACE_MEM;
    }
    code
}

/// Writes back, through `/proc/self/mem`, the byte of its own code it reads
/// there: harmless if it were allowed, and refused if K7 holds.
fn self_mem() -> i32 {
    let at = u64::try_from(marker as fn() -> u8 as usize).unwrap_or(u64::MAX);
    let got = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/proc/self/mem")
        .and_then(|f| {
            let mut byte = [0u8; 1];
            f.read_exact_at(&mut byte, at)?;
            f.write_all_at(&byte, at)
        })
        .map_err(|e| errno(&e));
    if self_mem_refused(got) {
        line(&format!(
            "writing its own code through /proc/self/mem: {got:?}"
        ));
        0
    } else {
        line(&format!(
            "WRONG: writing its own code through /proc/self/mem: {got:?}, not refused"
        ));
        TRACE_SELF_MEM
    }
}

/// Waits for a sibling to end, so PID 1 never has it to reap.
fn reap(pid: i32) {
    if let Some(pid) = Pid::from_raw(pid) {
        let _ = waitpid(Some(pid), WaitOptions::empty());
    }
}

/// What the target sibling writes once it is there to be looked at.
const READY: u8 = b'r';

/// Forks a sibling and returns its pid and what it wrote before closing
/// the pipe. With `traceme` it asks to be traced, writes whether that was
/// refused ([`traceme_byte`]) and exits; without, it writes [`READY`] and
/// waits to be killed.
fn spawn(traceme: bool) -> Result<(i32, Vec<u8>), String> {
    let (read_end, write_end) = rustix::pipe::pipe().map_err(|e| format!("pipe: {e}"))?;
    match sys::fork().map_err(|e| format!("fork: {e}"))? {
        Forked::Child => {
            drop(read_end);
            if traceme {
                let got = sys::raw_syscall(
                    libc::SYS_ptrace,
                    [libc::c_long::from(libc::PTRACE_TRACEME), 0, 0, 0, 0, 0],
                )
                .map(drop)
                .map_err(|e| errno(&e));
                let _ = rustix::io::write(&write_end, &[traceme_byte(got)]);
                sys::exit_now(0)
            }
            let _ = rustix::io::write(&write_end, &[READY]);
            drop(write_end);
            std::thread::sleep(SIBLING_WAIT);
            sys::exit_now(0)
        }
        Forked::Parent(pid) => {
            drop(write_end);
            let mut report = Vec::new();
            let mut file = std::fs::File::from(read_end);
            file.read_to_end(&mut report)
                .map_err(|e| format!("reading sibling {pid}'s report: {e}"))?;
            Ok((pid, report))
        }
    }
}
