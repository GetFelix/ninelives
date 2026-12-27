//! `nl-form`: makes the cluster tenant through this core machine's own
//! control plane, once (formation.md, "The cluster tenant"; the logic is
//! [`ninelives_join::formation`]).
//!
//! `nl-form --data PATH`, a `once` service on the core role after the
//! control plane, at a uid of its own, with `FELIX_AUTH_TENANT`,
//! `FELIX_BOOTSTRAP_TOKEN`, `FELIX_RAFT_INITIAL_CLUSTER_STATE` and
//! `NINELIVES_BOOTSTRAP_LISTENER` from the join. It connects to
//! `127.0.0.1:9095` only. Once the tenant exists it writes or removes
//! `form/bootstrap-off`, the record that the control plane may start
//! without its bootstrap listener. Its output, one line per event, goes to
//! stderr. It exits 0 once the tenant exists or there is
//! nothing to form, 75 to be started again, and 78 for bad arguments or
//! anything a retry cannot change.
#![deny(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    ExitCode::from(linux::main().code())
}

/// `nl-form` runs only on Linux; elsewhere it stops for good.
#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(ninelives_join::state::Exit::Permanent.code())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Read, Write};
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use ninelives_join::data::DataDir;
    use ninelives_join::felixtoken;
    use ninelives_join::formation::{
        self, BOOTSTRAP, CONNECT_TIMEOUT, IO_TIMEOUT, Machine, Settings,
    };
    use ninelives_join::state::Exit;

    fn say(line: &str) {
        let _ = writeln!(io::stderr().lock(), "nl-form: {line}");
    }

    struct System {
        started: Instant,
    }

    impl Machine for System {
        fn call(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
            let mut tcp = TcpStream::connect_timeout(&BOOTSTRAP, CONNECT_TIMEOUT)?;
            tcp.set_read_timeout(Some(IO_TIMEOUT))?;
            tcp.set_write_timeout(Some(IO_TIMEOUT))?;
            tcp.write_all(request)?;
            tcp.flush()?;
            let limit = felixtoken::TOKEN_MAX.saturating_mul(2);
            let mut answer = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = tcp.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                answer.extend_from_slice(buf.get(..n).unwrap_or_default());
                if answer.len() > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the answer is too long",
                    ));
                }
                if felixtoken::answer_whole(&answer) {
                    break;
                }
            }
            Ok(answer)
        }

        fn wait(&mut self, delay: Duration) {
            std::thread::sleep(delay);
        }

        fn elapsed(&self) -> Duration {
            self.started.elapsed()
        }

        fn say(&mut self, line: &str) {
            say(line);
        }
    }

    fn parse(mut args: impl Iterator<Item = String>) -> Option<PathBuf> {
        match (args.next().as_deref(), args.next(), args.next()) {
            (Some("--data"), Some(data), None) => Some(PathBuf::from(data)),
            _ => None,
        }
    }

    pub(super) fn main() -> Exit {
        let mut machine = System {
            started: Instant::now(),
        };
        // A wrong argument is an image that `init check` should have
        // refused: stop for good.
        let Some(path) = parse(std::env::args().skip(1)) else {
            say("usage: nl-form --data PATH");
            return Exit::Permanent;
        };
        let settings = match Settings::from_env(|name| std::env::var(name).ok()) {
            Ok(s) => s,
            Err(e) => {
                say(&e);
                return Exit::Permanent;
            }
        };
        let data = match DataDir::open(&path) {
            Ok(d) => d,
            Err(e) => {
                say(&format!("{}: {e}", path.display()));
                return Exit::Retry;
            }
        };
        formation::run(&data, &settings, &mut machine)
    }
}
