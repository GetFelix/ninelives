//! `nl-people`: the People CA's service on the issuer machine
//! (docs/components/sign-in.md, "`nl-people`").
//!
//! - `nl-people provision --data PATH`, with its provisioning partition on
//!   fd 3, runs one provisioning step: exit 0 once `$DATA/people/config`
//!   exists, 75 while it waits for the ceremony's answer (the block is in
//!   `$DATA/people/block`), 78 when the partition is refused. Without fd 3
//!   and already provisioned, it exits 0.
//! - `nl-people serve --data PATH [--listen ADDR]` serves Certify and the
//!   roster's Admin commands on port 7444 until it must stop.
//!
//! Both exit 75 for what a restart may clear, such as an unsynchronized
//! clock or a disk error, and 78 for what it cannot.
#![deny(unsafe_code)]

use std::process::ExitCode;

/// A restart may help.
const TEMPORARY: u8 = 75;
/// A restart cannot help.
const PERMANENT: u8 = 78;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    ExitCode::from(linux::main())
}

/// `nl-people` runs only on Linux; elsewhere the binary stops for good.
#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(PERMANENT)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use ninelives_issuer::people::install::{self, CONFIG, InstallError, Step};
    use ninelives_issuer::people::serve::{self, Done, Log, Shared};
    use ninelives_issuer::serve::{Clock, SystemClock};
    use ninelives_join::data::DataDir;
    use ninelives_join::sys::ConfigFd;
    use ring::rand::SystemRandom;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::{PERMANENT, TEMPORARY};

    /// The port sign-in.md fixes.
    const DEFAULT_LISTEN: &str = "[::]:7444";

    pub(super) enum Command {
        Provision,
        Serve,
    }

    pub(super) struct Args {
        command: Command,
        data: PathBuf,
        listen: SocketAddr,
    }

    /// Reads the arguments after the program name.
    pub(super) fn parse(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
        let command = match it.next().as_deref() {
            Some("provision") => Command::Provision,
            Some("serve") => Command::Serve,
            _ => return Err("usage: nl-people provision|serve --data PATH [--listen ADDR]".into()),
        };
        let mut data = None;
        let mut listen = DEFAULT_LISTEN.to_owned();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--data" => data = it.next(),
                "--listen" if matches!(command, Command::Serve) => {
                    listen = it.next().ok_or("--listen needs an address")?;
                }
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(Args {
            command,
            data: PathBuf::from(data.ok_or("--data PATH is required")?),
            listen: listen
                .parse()
                .map_err(|_| format!("bad --listen {listen}"))?,
        })
    }

    fn say(line: &str) {
        let _ = writeln!(io::stderr(), "nl-people: {line}");
    }

    fn fail(what: &str, code: u8, e: impl std::fmt::Display) -> u8 {
        say(&format!("{what}: {e}"));
        code
    }

    pub(super) fn main() -> u8 {
        let args = match parse(std::env::args().skip(1)) {
            Ok(a) => a,
            Err(e) => {
                say(&e);
                return PERMANENT;
            }
        };
        let code = match args.command {
            Command::Provision => provision(&args.data),
            Command::Serve => serve(&args),
        };
        match code {
            Ok(code) | Err(code) => code,
        }
    }

    fn now() -> Result<u64, u8> {
        SystemClock
            .now()
            .ok_or_else(|| fail("clock", TEMPORARY, "not synchronized yet"))
    }

    /// One provisioning step over the partition on fd 3.
    fn provision(root: &Path) -> Result<u8, u8> {
        let device = match ConfigFd::take() {
            Ok(device) => device,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return if root.join(CONFIG).try_exists().unwrap_or(false) {
                    Ok(0)
                } else {
                    Err(fail("provisioning partition", PERMANENT, e))
                };
            }
            Err(e) => return Err(fail("provisioning partition", PERMANENT, e)),
        };
        let data = DataDir::open(root).map_err(|e| fail("$DATA", TEMPORARY, e))?;
        let now = now()? / 1000;
        match install::step(&device, &data, &SystemRandom::new(), now) {
            Ok(Step::Provisioned) => {
                say("provisioned");
                Ok(0)
            }
            Ok(Step::Waiting(block)) => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(block.text().as_bytes());
                let _ = out.flush();
                say("waiting for the provisioning answer");
                Ok(TEMPORARY)
            }
            Err(e @ (InstallError::Io(_) | InstallError::Partition(_))) => {
                Err(fail("provisioning", TEMPORARY, e))
            }
            Err(e) => Err(fail("provisioning", PERMANENT, e)),
        }
    }

    fn serve(args: &Args) -> Result<u8, u8> {
        // The clock first: nothing is signed or checked without it.
        now()?;
        let data = DataDir::open(&args.data).map_err(|e| fail("$DATA", TEMPORARY, e))?;
        let loaded = install::load(&data).map_err(|e| match e {
            InstallError::Io(_) => fail("nl-people files", TEMPORARY, e),
            _ => fail("nl-people files", PERMANENT, e),
        })?;
        let chain = loaded
            .server_chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(loaded.server_key.to_vec()));
        let tls_config = serve::server_config(chain, key).map_err(|e| fail("TLS", PERMANENT, e))?;
        let shared = Shared::new(
            loaded.config.cluster(),
            loaded.roster,
            loaded.idps,
            loaded.ca,
            Box::new(data),
            Box::new(SystemClock),
            Box::new(SystemRandom::new()),
        );
        let listener = TcpListener::bind(args.listen).map_err(|e| fail("listen", TEMPORARY, e))?;
        say(&format!("serving on {}", args.listen));
        // A person's row holds their principal, the issuer, the serial and
        // the expiry, and not where they connected from (sign-in.md,
        // Registry); every other row names its source.
        let log: Arc<Log> = Arc::new(|peer, done| match done {
            Done::Person { .. } => say(&format!("{done:?}")),
            _ => say(&format!("{peer}: {done:?}")),
        });
        let stop = serve::run(Arc::new(shared), listener, Arc::new(tls_config), log)
            .map_err(|e| fail("accept loop", TEMPORARY, e))?;
        say(&format!("stopped: {stop}"));
        Ok(PERMANENT)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::parse;

    fn words(s: &str) -> impl Iterator<Item = String> + '_ {
        s.split_whitespace().map(str::to_owned)
    }

    #[test]
    fn arguments_take_a_command_and_data_and_listen_only_for_serve() {
        assert!(parse(words("provision --data /d")).is_ok());
        assert!(parse(words("serve --data /d --listen 127.0.0.1:7444")).is_ok());
        assert!(parse(words("serve --data /d --listen nowhere")).is_err());
        assert!(parse(words("provision --data /d --listen 127.0.0.1:1")).is_err());
        assert!(parse(words("provision")).is_err());
        assert!(parse(words("--data /d")).is_err());
        assert!(parse(words("")).is_err());
    }
}
