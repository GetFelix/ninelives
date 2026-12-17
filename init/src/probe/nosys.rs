//! `init probe nosys`: the calls the kernel design compiles out answer
//! `ENOSYS` from inside a service whose seccomp program allows every call,
//! so the refusal is the kernel's and not a filter's (kernel.md, K2 and K3).
//! K2: `init_module`, `finit_module`, `kexec_load` and `kexec_file_load`,
//! and no `/proc/modules`. K3: `io_uring_setup`, `bpf`, `userfaultfd`,
//! `add_key`, `keyctl`, `msgget`, `shmget`, `semget`, `mq_open`, `kcmp`,
//! `name_to_handle_at`, and on x86_64 `modify_ldt`, `iopl`, `ioperm` and
//! `uselib`, on aarch64 `perf_event_open`; no `net`, `ipc`, `uts`, `time`
//! or `user` under `/proc/self/ns`, and no `/dev/userfaultfd`.
//!
//! Every call gets integers and null pointers that would make it fail or do
//! nothing if it were there: no `IPC_CREAT` or `O_CREAT`, an unknown
//! command, a bad fd, and the service holds no capability. So a kernel
//! that has one answers with another errno, or a harmless success, and the
//! probe reports it instead of changing anything. aarch64 has no
//! `modify_ldt`, `iopl`, `ioperm` or `uselib` to call; x86_64 builds
//! `perf_event_open` on purpose (kernel.md).

/// `init probe nosys`: a call did not fail with `ENOSYS`.
pub(crate) const NOSYS_CALL: i32 = 1;
/// `init probe nosys`: `/proc/modules`, one of the namespaces or
/// `/dev/userfaultfd` exists.
pub(crate) const NOSYS_PATH: i32 = 2;
/// `init probe nosys`: a path could not be looked up for a reason other
/// than its absence.
pub(crate) const NOSYS_UNREADABLE: i32 = 4;

/// The namespaces K3 says the kernel does not build, as `/proc/self/ns`
/// would name them.
pub(crate) const NAMESPACES: [&str; 5] = ["net", "ipc", "uts", "time", "user"];

/// The paths that must not exist.
pub(crate) fn paths() -> Vec<String> {
    let mut paths = vec!["/proc/modules".to_owned()];
    paths.extend(NAMESPACES.iter().map(|n| format!("/proc/self/ns/{n}")));
    paths.push("/dev/userfaultfd".to_owned());
    paths
}

/// A call to make: its name, its number on this architecture and its
/// arguments, integers and null pointers only.
pub(crate) struct Call {
    pub(crate) name: &'static str,
    pub(crate) nr: libc::c_long,
    pub(crate) args: [libc::c_long; 6],
}

/// A System V IPC key no service uses: the calls never pass `IPC_CREAT`,
/// so a kernel with System V IPC answers `ENOENT`.
const IPC_KEY: libc::c_long = 0x4e4c_4b33;

/// K2's and K3's calls for this architecture.
pub(crate) fn calls() -> Vec<Call> {
    let call = |name, nr, args| Call { name, nr, args };
    // Null for a pointer, -1 for an fd, a command no kernel has.
    let none = [0; 6];
    let mut calls = vec![
        call("init_module", libc::SYS_init_module, none),
        call("finit_module", libc::SYS_finit_module, [-1, 0, 0, 0, 0, 0]),
        call("kexec_load", libc::SYS_kexec_load, none),
        call(
            "kexec_file_load",
            libc::SYS_kexec_file_load,
            [-1, -1, 0, 0, 0, 0],
        ),
        call("io_uring_setup", libc::SYS_io_uring_setup, none),
        call("bpf", libc::SYS_bpf, [-1, 0, 0, 0, 0, 0]),
        call("userfaultfd", libc::SYS_userfaultfd, none),
        call("add_key", libc::SYS_add_key, none),
        call("keyctl", libc::SYS_keyctl, [-1, 0, 0, 0, 0, 0]),
        call("msgget", libc::SYS_msgget, [IPC_KEY, 0, 0, 0, 0, 0]),
        call("shmget", libc::SYS_shmget, [IPC_KEY, 0, 0, 0, 0, 0]),
        call("semget", libc::SYS_semget, [IPC_KEY, 0, 0, 0, 0, 0]),
        call("mq_open", libc::SYS_mq_open, none),
        call("kcmp", libc::SYS_kcmp, [0, 0, -1, 0, 0, 0]),
        call(
            "name_to_handle_at",
            libc::SYS_name_to_handle_at,
            [-1, 0, 0, 0, 0, 0],
        ),
    ];
    #[cfg(target_arch = "x86_64")]
    calls.extend([
        // Function 0 reads the LDT into a null buffer of size 0.
        call("modify_ldt", libc::SYS_modify_ldt, none),
        // Level 0 is the level it runs at.
        call("iopl", libc::SYS_iopl, none),
        // Zero ports from 0, turned off.
        call("ioperm", libc::SYS_ioperm, none),
        call("uselib", libc::SYS_uselib, none),
    ]);
    #[cfg(target_arch = "aarch64")]
    calls.push(call(
        "perf_event_open",
        libc::SYS_perf_event_open,
        [0, 0, -1, -1, 0, 0],
    ));
    calls
}

/// Why a call's result breaks K2 or K3, or None when it was `ENOSYS`.
/// `Ok` is what it returned, `Err` its errno.
pub(crate) fn call_problem(name: &str, result: Result<libc::c_long, i32>) -> Option<String> {
    match result {
        Err(libc::ENOSYS) => None,
        Err(errno) => Some(format!(
            "{name} failed with errno {errno}, not ENOSYS: the kernel has it"
        )),
        Ok(rc) => Some(format!(
            "{name} returned {rc}, not ENOSYS: the kernel has it"
        )),
    }
}

/// The bit for one path's lookup: `Ok` if it exists, `Err` its errno.
pub(crate) fn path_problem(result: Result<(), i32>) -> i32 {
    match result {
        Err(libc::ENOENT) => 0,
        Ok(()) => NOSYS_PATH,
        Err(_) => NOSYS_UNREADABLE,
    }
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use super::{NOSYS_CALL, call_problem, calls, path_problem, paths};

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe nosys: {text}");
    }

    pub(crate) fn run() -> i32 {
        let mut code = 0;
        for call in calls() {
            let result = crate::sys::raw_syscall(call.nr, call.args)
                .map_err(|e| e.raw_os_error().unwrap_or(0));
            match call_problem(call.name, result) {
                None => line(&format!("{}: ENOSYS", call.name)),
                Some(why) => {
                    line(&format!("WRONG: {why}"));
                    code |= NOSYS_CALL;
                }
            }
        }
        for path in paths() {
            let found = std::fs::symlink_metadata(&path)
                .map(|_| ())
                .map_err(|e| e.raw_os_error().unwrap_or(0));
            let bit = path_problem(found);
            match found {
                Err(libc::ENOENT) => line(&format!("{path}: absent")),
                Ok(()) => line(&format!("WRONG: {path} exists")),
                Err(errno) => line(&format!("WRONG: looking up {path}: errno {errno}")),
            }
            code |= bit;
        }
        line(&format!("exiting {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
