//! `nl-issuer`: the issuer machine's program (docs/components/issuer.md).
//!
//! - `nl-issuer provision --data PATH`, started by the init with the config
//!   partition on fd 3, runs one provisioning step: exit 0 once the
//!   registry exists, 75 while it waits for the ceremony's answer (the
//!   block is in `$DATA/issuer/block` for the init to show), 78 when the
//!   partition is refused. Once the registry exists the init passes no
//!   fd 3, and provisioning exits 0 without one.
//! - `nl-issuer serve --data PATH [--listen ADDR]` serves joins, renewals,
//!   assertions, fetches and Admin on its port until a `Stop`.
//!
//! Both exit 75 for what a restart may clear, such as an unsynchronized
//! clock or a disk error, and 78 (`failed`, no restart) for what it cannot.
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

/// The issuer runs only on Linux; elsewhere the binary stops for good.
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

    use ninelives_issuer::admin::Maker;
    use ninelives_issuer::assertion::{Assertions, Key, Names};
    use ninelives_issuer::install::{self, InstallError, REGISTRY, Step};
    use ninelives_issuer::join::Policy;
    use ninelives_issuer::registry::{FileDisk, Registry};
    use ninelives_issuer::rotation::DataKeys;
    use ninelives_issuer::serve::tls::{self, Log};
    use ninelives_issuer::serve::{Clock, Shared, SystemClock};
    use ninelives_join::data::DataDir;
    use ninelives_join::sys::ConfigFd;
    use ring::rand::SystemRandom;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::{PERMANENT, TEMPORARY};

    /// The port issuer.md fixes.
    const DEFAULT_LISTEN: &str = "[::]:7443";

    pub(super) enum Command {
        Provision,
        Serve,
    }

    pub(super) struct Args {
        command: Command,
        data: PathBuf,
        listen: SocketAddr,
        ek_ca: Option<PathBuf>,
    }

    /// Reads the arguments after the program name.
    pub(super) fn parse(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
        let command = match it.next().as_deref() {
            Some("provision") => Command::Provision,
            Some("serve") => Command::Serve,
            _ => {
                return Err(
                    "usage: nl-issuer provision|serve --data PATH [--listen ADDR] [--ek-ca PATH]"
                        .into(),
                );
            }
        };
        let mut data = None;
        let mut listen = DEFAULT_LISTEN.to_owned();
        let mut ek_ca = None;
        while let Some(a) = it.next() {
            match a.as_str() {
                "--data" => data = it.next(),
                "--listen" if matches!(command, Command::Serve) => {
                    listen = it.next().ok_or("--listen needs an address")?;
                }
                "--ek-ca" if matches!(command, Command::Serve) => {
                    ek_ca = Some(PathBuf::from(it.next().ok_or("--ek-ca needs a path")?));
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
            ek_ca,
        })
    }

    fn say(line: &str) {
        let _ = writeln!(io::stderr(), "nl-issuer: {line}");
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

    /// Now in milliseconds, or exit 75 while the clock is unsynchronized:
    /// provisioning checks certificate dates, and the registry's times are
    /// real.
    fn now() -> Result<u64, u8> {
        SystemClock
            .now()
            .ok_or_else(|| fail("clock", TEMPORARY, "not synchronized yet"))
    }

    /// One provisioning step over the partition on fd 3.
    fn provision(root: &Path) -> Result<u8, u8> {
        // fd 3 first, before anything else is opened. Once the registry
        // exists the init passes none (init.md, "The config partition for a
        // service"), and provisioning is done: serve starts after this.
        let device = match ConfigFd::take() {
            Ok(device) => device,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return if root.join(REGISTRY).try_exists().unwrap_or(false) {
                    Ok(0)
                } else {
                    Err(fail("config partition", PERMANENT, e))
                };
            }
            Err(e) => return Err(fail("config partition", PERMANENT, e)),
        };
        let data = DataDir::open(root).map_err(|e| fail("$DATA", TEMPORARY, e))?;
        let now = now()? / 1000;
        let new = root.join("issuer/registry.new");
        let done = root.join(REGISTRY);
        let step = install::step(
            &device,
            &data,
            &SystemRandom::new(),
            now,
            || {
                // A registry from an attempt cut short is never used.
                match std::fs::remove_file(&new) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                FileDisk::create(&new)
            },
            || {
                std::fs::rename(&new, &done)?;
                std::fs::File::open(root.join("issuer"))?.sync_all()
            },
        );
        match step {
            Ok(Step::Provisioned) => {
                say("provisioned");
                Ok(0)
            }
            Ok(Step::Waiting(block)) => {
                // The init shows $DATA/issuer/block; this copy is for the
                // service's output file.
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

    /// Says what failed and returns the exit code for it.
    fn fail(what: &str, code: u8, e: impl std::fmt::Display) -> u8 {
        say(&format!("{what}: {e}"));
        code
    }

    fn serve(args: &Args) -> Result<u8, u8> {
        let data = DataDir::open(&args.data).map_err(|e| fail("$DATA", TEMPORARY, e))?;
        let now = now()?;
        let disk = FileDisk::open(&args.data.join(REGISTRY))
            .map_err(|e| fail("registry", TEMPORARY, e))?;
        let (registry, opened) =
            Registry::open(disk, now).map_err(|e| fail("registry", PERMANENT, e))?;
        if opened.torn {
            say("registry: a torn last entry was cut off");
        }
        let start = registry
            .state()
            .start()
            .cloned()
            .ok_or_else(|| fail("registry", PERMANENT, "no Start entry"))?;
        // The intermediates' keys stay with the CAs, which an operator's
        // Intermediate changes while the issuer serves.
        let store = DataKeys(data);
        let loaded = install::load(&store.0, &store, registry.state()).map_err(|e| match e {
            InstallError::Io(_) => fail("issuer files", TEMPORARY, e),
            _ => fail("issuer files", PERMANENT, e),
        })?;
        let rng = SystemRandom::new();
        let mut keys = loaded
            .assertion_keys
            .iter()
            .map(|k| Key::from_pkcs8(k, &rng))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| fail("assertion key", PERMANENT, e))?
            .into_iter();
        let active = keys
            .next()
            .ok_or_else(|| fail("assertion key", PERMANENT, "none in config"))?;
        let names = Names::new(&start.issuer, &start.control_plane)
            .map_err(|e| fail("names", PERMANENT, e))?;
        let assertions = Assertions::new(names, active, keys.next());
        let config = &loaded.config;
        let mut policy = Policy::new(!config.development, config.broker_port, config.env.clone())
            .map_err(|e| fail("config", PERMANENT, e))?
            .with_core_workloads(config.core_workloads)
            .with_lease_keys(loaded.lease_keys.clone());
        if let Some(ek_ca_path) = &args.ek_ca {
            let pem_bytes = std::fs::read(ek_ca_path).map_err(|e| fail("EK CA", PERMANENT, e))?;
            let roots = ninelives_issuer::ekca::load_pem_roots(&pem_bytes)
                .map_err(|e| fail("EK CA", PERMANENT, e))?;
            policy = policy.with_ek_cas(roots);
        }
        let maker =
            Maker::new(config.addresses.clone()).map_err(|e| fail("config", PERMANENT, e))?;
        let chain = loaded
            .server_chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(loaded.server_key.to_vec()));
        let roots: Vec<CertificateDer<'static>> = loaded
            .client_roots
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let tls_config =
            tls::server_config(chain, key, &roots).map_err(|e| fail("TLS", PERMANENT, e))?;
        let shared = Shared::new(
            registry,
            assertions,
            loaded.cas,
            Box::new(store),
            policy,
            Box::new(SystemClock),
            Box::new(SystemRandom::new()),
            maker,
        )
        .map_err(|e| fail("assertion key", PERMANENT, e))?;
        let shared = match &loaded.log_key {
            Some(k) => shared.with_log_key(
                ring::signature::EcdsaKeyPair::from_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    k,
                    &rng,
                )
                .map_err(|e| fail("log key", PERMANENT, e))?,
            ),
            None => {
                say("no log key in Start: Log is refused");
                shared
            }
        };
        let listener = TcpListener::bind(args.listen).map_err(|e| fail("listen", TEMPORARY, e))?;
        say(&format!("serving on {}", args.listen));
        let log: Arc<Log> = Arc::new(|peer, done| say(&format!("{peer}: {done:?}")));
        let stop = tls::run(Arc::new(shared), listener, Arc::new(tls_config), log)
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
        assert!(parse(words("serve --data /d --listen 127.0.0.1:7443")).is_ok());
        assert!(parse(words("serve --data /d --ek-ca /etc/ek-ca.pem")).is_ok());
        assert!(parse(words("provision --data /d --ek-ca /etc/ek-ca.pem")).is_err());
        assert!(parse(words("serve --data /d --ek-ca")).is_err());
        assert!(parse(words("serve --data /d --listen nowhere")).is_err());
        assert!(parse(words("provision --data /d --listen 127.0.0.1:1")).is_err());
        assert!(parse(words("provision")).is_err());
        assert!(parse(words("--data /d")).is_err());
        assert!(parse(words("")).is_err());
    }
}
