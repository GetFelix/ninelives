//! `nl-join`: runs the first-boot join once and exits 0, 75 or 78
//! (docs/components/join.md, "Exit status").
//!
//! `nl-join --data PATH [--join-env NAME[,NAME...]]`, started by the init as
//! the image's `first_boot` service with the config partition on fd 3. Its
//! output, one line per event, goes to stderr.
#![deny(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    ExitCode::from(linux::main().code())
}

/// The join runs only on Linux; elsewhere the binary stops for good.
#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(ninelives_join::state::Exit::Permanent.code())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use ninelives_join::attest::Tpm;
    use ninelives_join::clock::{self, ClockWait};
    use ninelives_join::config::JoinConfig;
    use ninelives_join::data::DataDir;
    use ninelives_join::run::{self, Args, BUILD_TIME, Machine};
    use ninelives_join::state::{Exit, Reason, Stop, classify};
    use ninelives_join::sys::{self, ConfigFd};
    use ninelives_join::tls::{self, Session};
    use ninelives_join::tpm::command::Device;

    /// This machine.
    struct System {
        started: Instant,
        /// fd 3, taken before anything else is opened, so no other file
        /// can land on the number when the init passed none.
        config: Option<io::Result<ConfigFd>>,
        /// `--data`, where the init copied the firmware's event log.
        data: Option<std::path::PathBuf>,
    }

    impl Machine for System {
        type Device = ConfigFd;
        type Channel = Session<TcpStream>;

        fn config_partition(&mut self) -> io::Result<ConfigFd> {
            self.config.take().unwrap_or_else(|| {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "fd 3 was already taken",
                ))
            })
        }

        fn clock(&self) -> Result<(), ClockWait> {
            let state = sys::clock_state().map_err(|_| ClockWait::Unreadable)?;
            clock::ready(state, sys::realtime(), BUILD_TIME)
        }

        fn now(&self) -> Duration {
            // Only a clock set before 1970 since the check reads as None;
            // the issuer cross-check then fails, as for any moved clock.
            sys::realtime().unwrap_or(Duration::ZERO)
        }

        fn elapsed(&self) -> Duration {
            self.started.elapsed()
        }

        fn connect(&mut self, config: &JoinConfig) -> Result<Session<TcpStream>, Stop> {
            // The config reader holds the name to DNS labels, so this does
            // not fail; if it did, the config is what is wrong.
            let tls = tls::client_config(config.issuer_name(), *config.issuer_root())
                .map_err(|_| Stop::Permanent(Reason::ConfigInvalid))?;
            tls::connect(
                config.issuer_addresses(),
                Arc::new(tls),
                config.issuer_name(),
            )
        }

        fn wait(&mut self, delay: Duration) {
            std::thread::sleep(delay);
        }

        fn say(&mut self, line: &str) {
            say(line);
        }

        fn tpm(&mut self) -> Option<Box<dyn ninelives_join::attest::Attester>> {
            // No TPM, or none this join may open (the init gives it the
            // join's group on a first boot, and Landlock): the join is
            // version 1, and a token with an EK pin is refused with an alert
            // at the issuer.
            let device = match Device::open(std::path::Path::new(TPM)) {
                Ok(device) => device,
                Err(e) => {
                    // Said, since such a machine's token may be refused
                    // for it.
                    if e.kind() != io::ErrorKind::NotFound {
                        say(&format!("joining without attestation: {TPM}: {e}"));
                    }
                    return None;
                }
            };
            let log = self.data.as_ref()?.join(ninelives_join::attest::EVENT_LOG);
            Some(Box::new(Tpm::new(device, log)))
        }
    }

    /// The kernel's TPM resource manager (attested-join.md, "The TPM code").
    const TPM: &str = "/dev/tpmrm0";

    fn say(line: &str) {
        // Nothing else to do if the output pipe is gone.
        let _ = writeln!(io::stderr().lock(), "nl-join: {line}");
    }

    pub(super) fn main() -> Exit {
        // First of all: fd 3 (join.md, "Reading it without root").
        let mut machine = System {
            started: Instant::now(),
            config: Some(ConfigFd::take()),
            data: None,
        };
        // A wrong argument is an image that `init check` should have
        // refused: stop for good. `join/failed` is not written, since
        // `--data` is what may be wrong.
        let args = match Args::parse(std::env::args_os().skip(1)) {
            Ok(args) => args,
            Err(e) => {
                say(&format!("refused its arguments: {e}"));
                return Exit::Permanent;
            }
        };
        let data = match DataDir::open(&args.data) {
            Ok(data) => data,
            Err(e) => {
                say(&format!("cannot open the data partition: {e}"));
                return match classify(&e) {
                    Stop::Retry => Exit::Retry,
                    Stop::Permanent(_) | Stop::Failed => Exit::Permanent,
                };
            }
        };
        machine.data = Some(args.data.clone());
        let join_env: Vec<&str> = args.join_env.iter().map(String::as_str).collect();
        run::run(&data, &mut machine, &join_env)
    }
}
