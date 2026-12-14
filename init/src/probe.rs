//! `init probe`, built only into the test image's init (the `test-image`
//! feature; image.md, "Variants"). The test image's services run it to
//! give the qemu tests a service that behaves in one known way
//! (init.md, "Test plan"): one that exits at once with a given code, and
//! one that never takes `SIGTERM`. A production init has no `probe` and
//! answers it with the usage line, as it does any other unknown command;
//! the image check holds each variant to that.
//!
//! The probe is a service like any other, so it starts with what its
//! launcher left it and asks for nothing.

/// What the probe was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Exit at once with this status, 0 to 255.
    Exit(u8),
    /// Block every signal that can be blocked, so `SIGTERM` stays pending
    /// and only `SIGKILL` ends it, then sleep until killed.
    Deaf,
}

pub(crate) const USAGE: &str = "init probe exit <0-255> | init probe deaf";

/// The probe the arguments after `probe` ask for, or None for anything
/// else, which is a usage error.
pub(crate) fn parse(args: &[std::ffi::OsString]) -> Option<Probe> {
    match args {
        [what, code] if what == "exit" => {
            let code = code.to_str()?;
            // Digits only: no sign, no space, no leading `+`.
            if code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            code.parse().ok().map(Probe::Exit)
        }
        [what] if what == "deaf" => Some(Probe::Deaf),
        _ => None,
    }
}

/// Runs the probe and returns the exit status, or never returns for
/// `deaf` unless blocking the signals fails (status 1).
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub(crate) fn run(probe: Probe) -> i32 {
    match probe {
        Probe::Exit(code) => {
            println!("init probe: exiting with {code}");
            i32::from(code)
        }
        Probe::Deaf => {
            if let Err(e) = crate::sys::block_all_signals() {
                eprintln!("init probe: cannot block signals: {e}");
                return 1;
            }
            println!("init probe: every signal blocked, waiting for SIGKILL");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }
}

#[cfg(test)]
mod tests;
