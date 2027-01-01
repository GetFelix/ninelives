//! `init probe refused`: a real kernel refusing a call under a real
//! profile (#370). The test image runs it under `figures.bpf`, the program
//! the image build compiles from `images/seccomp/figures.toml`, behind the
//! launcher's service prefix. Calls that profile leaves out must fail with
//! `EKEYREJECTED`, the errno every filter denies with (#85), and one it
//! allows must go through, so the refusals are the profile's and not a
//! program that denies everything.
//!
//! Every call gets integers and null pointers only: if one went through,
//! it would fail for another reason or do nothing, and the probe reports
//! it.

/// A call the profile leaves out did not fail with `EKEYREJECTED`.
pub(crate) const REFUSED_PASSED: i32 = 1;
/// The call the profile allows failed.
pub(crate) const REFUSED_ALLOWED: i32 = 2;

/// `socket`'s `AF_UNIX`, `AF_INET` and `SOCK_STREAM`, `SOCK_DGRAM`, and
/// `unshare`'s `CLONE_NEWNS`.
const AF_UNIX: libc::c_long = 1;
const AF_INET: libc::c_long = 2;
const SOCK_STREAM: libc::c_long = 1;
const SOCK_DGRAM: libc::c_long = 2;
const CLONE_NEWNS: libc::c_long = 0x0002_0000;

/// A call to make: its name, its number and its arguments.
pub(crate) struct Call {
    pub(crate) name: &'static str,
    pub(crate) nr: libc::c_long,
    pub(crate) args: [libc::c_long; 6],
}

/// What `figures.toml` leaves out: a Unix socket (it allows `AF_INET` and
/// `AF_INET6` only), `mount`, `unshare`, and `listen`. `nl-figures` lists no
/// TCP port to listen on, and the image build keeps `listen` out of the profile
/// of every such service: a `listen` on a socket that was never bound takes
/// a free port, which Landlock's bind right does not cover (#272).
pub(crate) fn refused() -> [Call; 4] {
    [
        Call {
            name: "socket(AF_UNIX)",
            nr: libc::SYS_socket,
            args: [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
        },
        Call {
            name: "mount",
            nr: libc::SYS_mount,
            args: [0; 6],
        },
        Call {
            name: "unshare(CLONE_NEWNS)",
            nr: libc::SYS_unshare,
            args: [CLONE_NEWNS, 0, 0, 0, 0, 0],
        },
        // On fd 0, `/dev/null`: had it gone through, it would fail with
        // `ENOTSOCK`, which the probe reports.
        Call {
            name: "listen",
            nr: libc::SYS_listen,
            args: [0, 1, 0, 0, 0, 0],
        },
    ]
}

/// What it allows: a UDP socket.
pub(crate) fn allowed() -> Call {
    Call {
        name: "socket(AF_INET, SOCK_DGRAM)",
        nr: libc::SYS_socket,
        args: [AF_INET, SOCK_DGRAM, 0, 0, 0, 0],
    }
}

/// Why a refused call's result is wrong, if it is.
pub(crate) fn refused_problem(name: &str, result: Result<libc::c_long, i32>) -> Option<String> {
    match result {
        Err(libc::EKEYREJECTED) => None,
        Err(errno) => Some(format!(
            "{name} failed with errno {errno}, not EKEYREJECTED"
        )),
        Ok(rc) => Some(format!("{name} returned {rc}")),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use super::{REFUSED_ALLOWED, REFUSED_PASSED, allowed, refused, refused_problem};

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe refused: {text}");
    }

    fn call(c: &super::Call) -> Result<libc::c_long, i32> {
        crate::sys::raw_syscall(c.nr, c.args).map_err(|e| e.raw_os_error().unwrap_or(0))
    }

    pub(crate) fn run() -> i32 {
        let mut code = 0;
        for c in refused() {
            match refused_problem(c.name, call(&c)) {
                None => line(&format!("{}: EKEYREJECTED", c.name)),
                Some(why) => {
                    line(&format!("WRONG: {why}"));
                    code |= REFUSED_PASSED;
                }
            }
        }
        let c = allowed();
        match call(&c) {
            Ok(_) => line(&format!("{}: allowed", c.name)),
            Err(errno) => {
                line(&format!("WRONG: {} failed with errno {errno}", c.name));
                code |= REFUSED_ALLOWED;
            }
        }
        line(&format!("exiting {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
