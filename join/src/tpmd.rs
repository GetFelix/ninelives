//! `nl-tpm`: signs renewals with the machine's cluster key for the renewal
//! helpers, and nothing else (attested-join.md, "Who opens the TPM"; the
//! logic is [`ninelives_join::tpmsign`]).
//!
//! `nl-tpm --data PATH --callers UID[,UID...]`, a long-running service on
//! core machines. Its output, one line per event, goes to stderr. It exits
//! 64 for bad arguments, and 1 when the key or the socket cannot be set up
//! or the TPM stops signing. When the join left no cluster key (the machine
//! joined without attestation, so nothing will ask) it waits without a
//! socket until it is stopped: the init starts a long-running service that
//! exits again, whatever its status, and would report it as crash-looping.
#![deny(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::main()
}

/// `nl-tpm` runs only on Linux.
#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(1)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use ninelives_join::data::DataDir;
    use ninelives_join::state::Data;
    use ninelives_join::tpm::command::Device;
    use ninelives_join::tpmsign::{self, Gate, Refusal, Signer};
    use ring::rand::{SecureRandom, SystemRandom};

    fn say(line: &str) {
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "nl-tpm: {line}");
    }

    pub(super) fn main() -> ExitCode {
        let args = match tpmsign::parse_args(std::env::args().skip(1)) {
            Ok(args) => args,
            Err(e) => {
                say(&e);
                return ExitCode::from(64);
            }
        };
        let data = match DataDir::open(Path::new(&args.data)) {
            Ok(d) => d,
            Err(e) => {
                say(&format!("{}: {e}", args.data));
                return ExitCode::from(1);
            }
        };
        match data.exists(tpmsign::KEY_FILE) {
            Ok(true) => {}
            Ok(false) => {
                say("no cluster key: this machine joined without attestation");
                loop {
                    std::thread::park();
                }
            }
            Err(e) => {
                say(&format!("{}: {e}", tpmsign::KEY_FILE));
                return ExitCode::from(1);
            }
        }
        let file = match data.read(tpmsign::KEY_FILE, tpmsign::KEY_FILE_LIMIT) {
            Ok(f) => f,
            Err(e) => {
                say(&format!("{}: {e}", tpmsign::KEY_FILE));
                return ExitCode::from(1);
            }
        };
        let device = match Device::open(Path::new(Device::PATH)) {
            Ok(d) => d,
            Err(e) => {
                say(&format!("{}: {e}", Device::PATH));
                return ExitCode::from(1);
            }
        };
        let mut nonce = [0u8; 16];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            say("no randomness for the TPM session");
            return ExitCode::from(1);
        }
        let mut key = match tpmsign::load(device, &file, &nonce) {
            Ok(k) => k,
            Err(e) => {
                say(&format!("loading the cluster key: {e}"));
                return ExitCode::from(1);
            }
        };
        let listener = match listen() {
            Ok(l) => l,
            Err(e) => {
                say(&format!("{}: {e}", tpmsign::SOCKET));
                return ExitCode::from(1);
            }
        };
        say(&format!(
            "signing renewals for uids {:?} on {}",
            args.callers,
            tpmsign::SOCKET
        ));
        serve(&listener, &mut Gate::new(args.callers), &mut key)
    }

    /// Binds the socket, replacing one an earlier run left, and lets
    /// anyone connect: the caller's uid decides.
    fn listen() -> io::Result<UnixListener> {
        match std::fs::symlink_metadata(tpmsign::SOCKET) {
            Ok(m) if m.file_type().is_socket() => std::fs::remove_file(tpmsign::SOCKET)?,
            Ok(_) => return Err(io::Error::other("there, and not a socket")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(tpmsign::SOCKET)?;
        std::fs::set_permissions(
            tpmsign::SOCKET,
            std::fs::Permissions::from_mode(tpmsign::SOCKET_MODE),
        )?;
        Ok(listener)
    }

    fn serve(listener: &UnixListener, gate: &mut Gate, key: &mut impl Signer) -> ExitCode {
        let start = Instant::now();
        // One refusal line a second at most, so a looping caller cannot
        // fill the service's output.
        let mut said: Option<Duration> = None;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let now = start.elapsed();
            let Some((why, tpm_failed)) = one(&mut stream, now, gate, key) else {
                continue;
            };
            if tpm_failed {
                // Started again by the init, which loads the key afresh.
                say(&format!("refused: {why}; stopping"));
                return ExitCode::from(1);
            }
            if said.is_none_or(|t| now.saturating_sub(t) >= tpmsign::MIN_INTERVAL) {
                say(&format!("refused: {why}"));
                said = Some(now);
            }
        }
        ExitCode::from(1)
    }

    /// One connection: one request, one answer. Answers why it was refused,
    /// and whether the TPM failed. A caller that is no renewal helper is
    /// refused before it is read from: connections are answered one at a
    /// time, and reading from anyone would let anyone hold the rest up.
    fn one(
        stream: &mut UnixStream,
        now: Duration,
        gate: &mut Gate,
        key: &mut impl Signer,
    ) -> Option<(String, bool)> {
        let _ = stream.set_write_timeout(Some(tpmsign::READ_TIMEOUT));
        let uid = match rustix::net::sockopt::socket_peercred(&*stream) {
            Ok(cred) => cred.uid.as_raw(),
            Err(e) => return Some((format!("no peer credentials: {e}"), false)),
        };
        if !gate.knows(uid) {
            let _ = stream.set_nonblocking(true);
            let _ = stream.write_all(&tpmsign::REFUSED);
            return Some((format!("uid {uid}: {}", Refusal::Caller), false));
        }
        let asked = Instant::now();
        let got = tpmsign::read_request(
            stream,
            || tpmsign::READ_TIMEOUT.checked_sub(asked.elapsed()),
            |s, time| s.set_read_timeout(Some(time)),
        )
        .unwrap_or_default();
        let (out, why) = tpmsign::answer(&got, uid, now, gate, key);
        let _ = stream.write_all(&out);
        why.map(|w| (format!("uid {uid}: {w}"), w == Refusal::Tpm))
    }
}
