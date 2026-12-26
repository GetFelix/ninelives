//! `nl-backup`: one backup step per run (vm-backup.md, "Services and
//! steps"), or `serve`, which does them for a service on the same machine as
//! they are asked for. The step and its outcome are [`nl_vm_backup::service`]'s
//! and [`nl_vm_backup::run`]'s; this takes the inherited descriptors.
//!
//! Exit status: 0 done, 1 the step failed (the bucket, a disk, a chunk,
//! the deadline), 2 the command line, config or a secret was refused and
//! nothing was sent.

#![deny(unsafe_code)]

#[cfg(all(feature = "host", target_os = "linux"))]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(all(feature = "host", target_os = "linux")))]
fn main() -> std::process::ExitCode {
    use std::io::Write as _;
    let _ = writeln!(
        std::io::stderr(),
        "nl-backup: built without the host feature, or not for Linux"
    );
    std::process::ExitCode::from(2)
}

#[cfg(all(feature = "host", target_os = "linux"))]
mod linux {
    use std::io::{self, Write as _};
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::sync::mpsc::{Sender, channel};

    use nl_vm_backup::serve::{self, AT_ONCE, Service, listen};
    use nl_vm_backup::service::{Command, StepError, USAGE, UsageError};
    use nl_vm_backup::{run, sys};

    fn step(args: Vec<String>) -> Result<Vec<String>, StepError> {
        let command = Command::parse(args)?;
        // The descriptors first: nothing else is opened before they are
        // owned (sys::take's contract).
        let mut fds: Vec<(i32, OwnedFd)> = Vec::new();
        for fd in command.descriptors() {
            let owned =
                sys::take(fd).map_err(|e| UsageError::Args(format!("descriptor {fd}: {e}")))?;
            fds.push((fd, owned));
        }
        run::step(&command, |n| {
            fds.iter()
                .position(|(fd, _)| *fd == n)
                .map(|i| fds.swap_remove(i).1)
                .ok_or_else(|| UsageError::Args(format!("descriptor {n} not taken")))
        })
    }

    /// Says that its thread has ended, whatever it ended by.
    struct Ends(Sender<()>);

    impl Drop for Ends {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// Runs until one of the threads that serve ends. The init starts it again.
    fn serve(args: Vec<String>) -> Result<(), String> {
        let args = serve::Args::parse(args).map_err(|e| e.to_string())?;
        let service = Arc::new(Service {
            listener: listen(Path::new(&args.socket))
                .map_err(|e| format!("{}: {e}", args.socket))?,
            peer: args.peer,
            config: args.config,
        });
        let (ends, ended) = channel();
        for _ in 0..AT_ONCE {
            let (service, ends) = (service.clone(), Ends(ends.clone()));
            std::thread::spawn(move || {
                let _ends = ends;
                let why = service.run();
                let _ = writeln!(io::stderr(), "nl-backup: the socket: {why}");
            });
        }
        let _ = ended.recv();
        Ok(())
    }

    pub(crate) fn main() -> ExitCode {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        if matches!(args.first().map(String::as_str), Some("--help" | "-h")) {
            let _ = writeln!(io::stdout(), "{USAGE}");
            return ExitCode::SUCCESS;
        }
        if args.first().is_some_and(|arg| arg == "serve") {
            args.remove(0);
            return match serve(args) {
                Ok(()) => ExitCode::FAILURE,
                Err(why) => {
                    let _ = writeln!(io::stderr(), "nl-backup: {why}");
                    ExitCode::from(2)
                }
            };
        }
        match step(args) {
            Ok(lines) => {
                let mut out = io::stdout().lock();
                for line in lines {
                    if writeln!(out, "{line}").is_err() {
                        // The caller reads the outcome from here; a step
                        // it cannot read is not one it can count as done.
                        return ExitCode::from(1);
                    }
                }
                if out.flush().is_err() {
                    return ExitCode::from(1);
                }
                ExitCode::SUCCESS
            }
            Err(why) => {
                let usage = match &why {
                    StepError::Usage(_) => format!("\n{USAGE}"),
                    StepError::Repo(_) | StepError::Image(_) => String::new(),
                };
                let _ = writeln!(io::stderr(), "nl-backup: {why}{usage}");
                ExitCode::from(serve::status(&why))
            }
        }
    }
}
