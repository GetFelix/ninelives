//! `nl-renew`: keeps one service's certificates renewed (renew.md; the
//! logic is [`ninelives_join::renewal`]).
//!
//! `nl-renew <service> --data PATH`, a long-running service at that
//! service's uid, with `NINELIVES_ISSUERS` and `NINELIVES_ISSUER_NAME` from
//! the join. Its output, one line per event, goes to stderr. It exits 64
//! for bad arguments or a missing issuer address, and otherwise runs until
//! stopped.
#![deny(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::main()
}

/// `nl-renew` runs only on Linux.
#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(1)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, Write};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use ninelives_join::answer::{ISSUER_NAME_ENV, ISSUERS_ENV};
    use ninelives_join::data::DataDir;
    use ninelives_join::renewal::{
        self, Attempt, RETRY_SLOW, RETRY_SOON, RenewSession, Service, TpmSocket,
    };
    use ninelives_join::tls;
    use ring::rand::{SecureRandom, SystemRandom};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    /// `nl-tpm`'s socket (attested-join.md, "Its socket").
    const TPM_SOCKET: &str = "/run/ninelives/tpm/sign";
    /// The most one sleep lasts, so a clock that jumps is noticed.
    const MAX_SLEEP: Duration = Duration::from_secs(600);

    fn say(service: Service, line: &str) {
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "nl-renew {}: {line}", service.name());
    }

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn sleep(d: Duration) {
        std::thread::sleep(d.min(MAX_SLEEP));
    }

    struct Args {
        service: Service,
        data: PathBuf,
    }

    fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
        let name = args.next().ok_or("the service is missing")?;
        let service = Service::from_name(&name).ok_or(format!("`{name}` is not a service"))?;
        match (args.next().as_deref(), args.next(), args.next()) {
            (Some("--data"), Some(data), None) => Ok(Args {
                service,
                data: PathBuf::from(data),
            }),
            _ => Err("usage: nl-renew <service> --data PATH".to_owned()),
        }
    }

    fn issuers() -> Result<(Vec<SocketAddr>, String), String> {
        let list = std::env::var(ISSUERS_ENV).map_err(|_| format!("{ISSUERS_ENV} is not set"))?;
        let addresses = list
            .split(',')
            .map(str::parse)
            .collect::<Result<Vec<SocketAddr>, _>>()
            .map_err(|_| format!("{ISSUERS_ENV} is not a list of addresses"))?;
        let name =
            std::env::var(ISSUER_NAME_ENV).map_err(|_| format!("{ISSUER_NAME_ENV} is not set"))?;
        Ok((addresses, name))
    }

    pub(super) fn main() -> ExitCode {
        let args = match parse(std::env::args().skip(1)) {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(io::stderr(), "nl-renew: {e}");
                return ExitCode::from(64);
            }
        };
        let service = args.service;
        let (addresses, issuer_name) = match issuers() {
            Ok(i) => i,
            Err(e) => {
                say(service, &e);
                return ExitCode::from(64);
            }
        };
        let data = match DataDir::open(&args.data) {
            Ok(d) => d,
            Err(e) => {
                say(service, &format!("{}: {e}", args.data.display()));
                return ExitCode::from(1);
            }
        };
        // Up to an hour, picked once per start (0008).
        let mut b = [0u8; 2];
        let jitter = if SystemRandom::new().fill(&mut b).is_ok() {
            Duration::from_secs(u64::from(u16::from_be_bytes(b)) % 3600)
        } else {
            Duration::ZERO
        };
        let mut tpm = TpmSocket {
            path: Path::new(TPM_SOCKET).to_path_buf(),
        };
        loop {
            match renewal::resume(&data, service) {
                Ok(true) => say(service, "installed the renewal saved before a stop"),
                Ok(false) => {}
                Err(e) => {
                    say(service, &format!("finishing a saved renewal: {e}"));
                    sleep(RETRY_SLOW);
                    continue;
                }
            }
            let (current, keys) = match renewal::read_current(&data, service) {
                Ok(c) => c,
                Err(e) => {
                    say(service, &format!("reading the installed certificates: {e}"));
                    sleep(RETRY_SLOW);
                    continue;
                }
            };
            let now = unix_now();
            if renewal::expired(&current, service, now) {
                // Nothing can renew it any more (0008: no grace).
                say(
                    service,
                    "the certificates have expired; the machine must rejoin",
                );
                sleep(RETRY_SLOW);
                continue;
            }
            let due = renewal::due(&current, jitter);
            if now < due {
                sleep(Duration::from_secs(due.saturating_sub(now)));
                continue;
            }
            let wait = match connect_and_renew(
                &data,
                service,
                &addresses,
                &issuer_name,
                &current,
                &keys,
                &mut tpm,
            ) {
                Ok(Attempt::Renewed) => {
                    say(service, "renewed");
                    Duration::ZERO
                }
                Ok(Attempt::Retry(d)) => d,
                Ok(Attempt::Refused(why)) => {
                    say(service, &format!("refused: {why}"));
                    RETRY_SLOW
                }
                Err(e) => {
                    say(service, &e);
                    RETRY_SLOW
                }
            };
            sleep(wait);
        }
    }

    fn connect_and_renew(
        data: &DataDir,
        service: Service,
        addresses: &[SocketAddr],
        issuer_name: &str,
        current: &[renewal::Current],
        keys: &ninelives_join::keys::KeySet,
        tpm: &mut TpmSocket,
    ) -> Result<Attempt, String> {
        let pin = renewal::issuer_pin(data).map_err(|e| format!("the issuer root: {e}"))?;
        let (leaf, pkcs8) =
            renewal::identity(current, keys, service).map_err(|e| format!("{e}"))?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
        let config = tls::client_config_as(issuer_name, pin, CertificateDer::from(leaf), key)
            .map_err(|_| "the client certificate is not one TLS can use".to_owned())?;
        let Ok(session) = tls::connect(addresses, Arc::new(config), issuer_name) else {
            return Ok(Attempt::Retry(RETRY_SOON));
        };
        let mut conn = RenewSession(session);
        renewal::attempt(data, service, &mut conn, tpm).map_err(|e| format!("{e}"))
    }
}
