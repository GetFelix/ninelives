//! `nl-renew`: keeps one service's certificates renewed (renew.md; the
//! logic is [`ninelives_join::renewal`]).
//!
//! `nl-renew <service> --data PATH`, a long-running service at that
//! service's uid, with `NINELIVES_ISSUERS`, `NINELIVES_ISSUER_NAME` and
//! `NINELIVES_ATTESTED` from the join. Its output, one line per event, goes to stderr. It exits 64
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
    use std::thread::sleep;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use ninelives_join::answer::{ATTESTED_ENV, ISSUER_NAME_ENV, ISSUERS_ENV};
    use ninelives_join::data::DataDir;
    use ninelives_join::felixtoken::{self, Asserted, ControlPlane, TokenService, Watch};
    use ninelives_join::renewal::{
        self, Attempt, RETRY_SLOW, RETRY_SOON, RenewSession, Service, TpmSocket,
    };
    use ninelives_join::tls;
    use ring::rand::{SecureRandom, SystemRandom};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    /// `nl-tpm`'s socket (attested-join.md, "Its socket").
    const TPM_SOCKET: &str = "/run/ninelives/tpm/sign";
    /// The most one sleep until a renewal is due lasts, so a clock that
    /// jumps is noticed. The waits between attempts are slept whole.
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

    /// Whether the machine joined with attestation, so its renewals carry
    /// the cluster key's signature.
    fn attested() -> Result<bool, String> {
        match std::env::var(ATTESTED_ENV).as_deref() {
            Ok("1") => Ok(true),
            Ok("0") => Ok(false),
            _ => Err(format!("{ATTESTED_ENV} is not 0 or 1")),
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
        let (addresses, issuer_name, attested) =
            match issuers().and_then(|(a, n)| Ok((a, n, attested()?))) {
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
        // The broker's and felixd's Felix tokens (felix-tokens.md), beside
        // the certificates, in a thread of their own so neither waits on
        // the other.
        if let Some(token_service) = TokenService::from_name(service.name()) {
            match token_settings() {
                Ok((control_plane, tenant)) => {
                    let path = args.data.clone();
                    let (addresses, issuer_name) = (addresses.clone(), issuer_name.clone());
                    std::thread::spawn(move || {
                        tokens(
                            &path,
                            service,
                            token_service,
                            &addresses,
                            &issuer_name,
                            &control_plane,
                            &tenant,
                        );
                    });
                }
                Err(e) => say(service, &format!("no Felix tokens: {e}")),
            }
        }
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
        let mut said_clock = false;
        loop {
            // Neither the schedule nor the check of the issuer's
            // certificate means anything on an unsynchronized clock.
            if !ninelives_join::sys::clock_state().is_ok_and(|s| s.synchronized) {
                if !said_clock {
                    say(service, "waiting for the clock to be synchronized");
                    said_clock = true;
                }
                sleep(Duration::from_secs(60));
                continue;
            }
            said_clock = false;
            match renewal::resume(&data, service, Duration::from_secs(unix_now())) {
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
            // Expired: the issuer renews it only in a break-glass window
            // (0008), so keep trying once an hour after saying so.
            let expired = renewal::expired(&current, service, now);
            if expired {
                say(service, "the certificate it connects with has expired");
            }
            let due = renewal::due(&current, jitter);
            if !expired && now < due {
                sleep(Duration::from_secs(due.saturating_sub(now)).min(MAX_SLEEP));
                continue;
            }
            let wait = match connect_and_renew(
                &data,
                service,
                &addresses,
                &issuer_name,
                &current,
                &keys,
                attested.then_some(&mut tpm),
            ) {
                Ok(Attempt::Renewed) => {
                    say(service, "renewed");
                    Duration::ZERO
                }
                Ok(Attempt::Retry(d)) if expired => d.max(RETRY_SLOW),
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
        tpm: Option<&mut TpmSocket>,
    ) -> Result<Attempt, String> {
        let pins = renewal::issuer_pins(data).map_err(|e| format!("the issuer root: {e}"))?;
        let (chain, pkcs8) =
            renewal::identity(current, keys, service).map_err(|e| format!("{e}"))?;
        // While the issuer's root is being rotated there are two, and its
        // certificate chains to one of them.
        for pin in pins {
            let chain = chain.iter().cloned().map(CertificateDer::from).collect();
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
            let config = tls::client_config_with_chain(issuer_name, pin, chain, key)
                .map_err(|_| "the client certificate is not one TLS can use".to_owned())?;
            let Ok(session) = tls::connect(addresses, Arc::new(config), issuer_name) else {
                continue;
            };
            let mut conn = RenewSession(session);
            let tpm = tpm.map(|t| t as &mut dyn renewal::Tpm);
            return renewal::attempt(data, service, &mut conn, tpm).map_err(|e| format!("{e}"));
        }
        Ok(Attempt::Retry(RETRY_SOON))
    }

    /// The control plane and the tenant, from the join's values.
    fn token_settings() -> Result<(ControlPlane, String), String> {
        let url = std::env::var(felixtoken::CONTROLPLANE_URL_ENV)
            .map_err(|_| format!("{} is not set", felixtoken::CONTROLPLANE_URL_ENV))?;
        let control_plane = felixtoken::control_plane(&url).map_err(|e| e.to_string())?;
        let tenant = std::env::var(felixtoken::TENANT_ENV)
            .map_err(|_| format!("{} is not set", felixtoken::TENANT_ENV))?;
        Ok((control_plane, tenant))
    }

    /// Keeps the service's Felix token chain alive: checks it every minute
    /// and, when it is dead, exchanges a new assertion for a new chain
    /// (felix-tokens.md, "When it exchanges" and "One exchange").
    fn tokens(
        path: &Path,
        service: Service,
        token_service: TokenService,
        addresses: &[SocketAddr],
        issuer_name: &str,
        control_plane: &ControlPlane,
        tenant: &str,
    ) {
        let data = match DataDir::open(path) {
            Ok(d) => d,
            Err(e) => {
                say(
                    service,
                    &format!("no Felix tokens: {}: {e}", path.display()),
                );
                return;
            }
        };
        let mut watch = Watch::default();
        let mut failures = 0u32;
        loop {
            if !ninelives_join::sys::clock_state().is_ok_and(|s| s.synchronized) {
                sleep(felixtoken::CHECK_EVERY);
                continue;
            }
            let now = Duration::from_secs(unix_now());
            match felixtoken::dead(&data, token_service, &mut watch, now) {
                Ok(false) => {
                    failures = 0;
                    sleep(felixtoken::CHECK_EVERY);
                    continue;
                }
                Ok(true) => {}
                Err(e) => {
                    say(service, &format!("reading the Felix tokens: {e}"));
                    sleep(felixtoken::backoff(failures));
                    failures = failures.saturating_add(1);
                    continue;
                }
            }
            let wait = match exchange(
                &data,
                service,
                token_service,
                addresses,
                issuer_name,
                control_plane,
                tenant,
            ) {
                Ok(()) => {
                    say(service, "exchanged an assertion for new Felix tokens");
                    failures = 0;
                    watch = Watch::default();
                    felixtoken::CHECK_EVERY
                }
                Err((wait, why)) => {
                    say(service, &why);
                    let wait = wait.unwrap_or_else(|| felixtoken::backoff(failures));
                    failures = failures.saturating_add(1);
                    wait
                }
            };
            sleep(wait);
        }
    }

    /// One exchange: the tenant's keys, Assert, the exchange and the
    /// writes. A failure says how long to wait, when the issuer said, and
    /// why.
    fn exchange(
        data: &DataDir,
        service: Service,
        token_service: TokenService,
        addresses: &[SocketAddr],
        issuer_name: &str,
        control_plane: &ControlPlane,
        tenant: &str,
    ) -> Result<(), (Option<Duration>, String)> {
        let fail = |why: String| (None, why);
        let (current, keys) = renewal::read_current(data, service)
            .map_err(|e| fail(format!("reading the installed certificates: {e}")))?;
        let (chain, pkcs8) = renewal::identity_of(&current, &keys, token_service.presents())
            .map_err(|e| fail(format!("{e}")))?;
        let roots =
            renewal::cluster_roots(data).map_err(|e| fail(format!("the cluster root: {e}")))?;
        let config = tls::control_plane_config(
            &roots,
            chain.iter().cloned().map(CertificateDer::from).collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec())),
        )
        .map_err(|_| {
            fail("the client certificate or the cluster root is not one TLS can use".to_owned())
        })?;
        let config = Arc::new(config);
        // 1. Is the tenant there? Not yet: no assertion is spent.
        let request = felixtoken::jwks_request(&control_plane.host, tenant)
            .map_err(|e| fail(e.to_string()))?;
        let answer = http(control_plane, &config, &request).map_err(fail)?;
        felixtoken::tenant_ready(&answer)
            .map_err(|e| fail(format!("waiting for the cluster tenant: {e}")))?;
        // 2. Assert, with the same certificate.
        let assertion = assert(data, addresses, issuer_name, &chain, &pkcs8)
            .map_err(|(d, why)| (Some(d), why))?;
        // 3. Exchange.
        let request =
            felixtoken::exchange_request(&control_plane.host, tenant, &assertion, token_service)
                .map_err(|e| fail(e.to_string()))?;
        let answer = http(control_plane, &config, &request).map_err(fail)?;
        let tokens = felixtoken::exchange_answer(&answer).map_err(|e| fail(e.to_string()))?;
        // 4. Write.
        felixtoken::save(data, token_service, &tokens).map_err(|e| fail(e.to_string()))
    }

    fn assert(
        data: &DataDir,
        addresses: &[SocketAddr],
        issuer_name: &str,
        chain: &[Vec<u8>],
        pkcs8: &[u8],
    ) -> Result<Vec<u8>, (Duration, String)> {
        let pins = renewal::issuer_pins(data)
            .map_err(|e| (felixtoken::CHECK_EVERY, format!("the issuer root: {e}")))?;
        for pin in pins {
            let config = tls::client_config_with_chain(
                issuer_name,
                pin,
                chain.iter().cloned().map(CertificateDer::from).collect(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec())),
            )
            .map_err(|_| {
                (
                    RETRY_SLOW,
                    "the client certificate is not one TLS can use".to_owned(),
                )
            })?;
            let Ok(session) = tls::connect(addresses, Arc::new(config), issuer_name) else {
                continue;
            };
            return match felixtoken::assert(&mut RenewSession(session)) {
                Asserted::Assertion(jwt) => Ok(jwt),
                Asserted::Retry(d) => {
                    Err((d, "the issuer asked to wait before an assertion".to_owned()))
                }
                Asserted::Refused(why) => Err((RETRY_SLOW, format!("assertion refused: {why}"))),
            };
        }
        Err((RETRY_SOON, "no issuer answered".to_owned()))
    }

    /// One request to the control plane over TLS, its answer read whole: up
    /// to the end of the connection or the length its head gives.
    fn http(
        control_plane: &ControlPlane,
        config: &Arc<rustls::ClientConfig>,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let unreachable = || format!("the control plane at {} did not answer", control_plane.host);
        let tcp =
            std::net::TcpStream::connect_timeout(&control_plane.address, tls::CONNECT_TIMEOUT)
                .map_err(|_| unreachable())?;
        tcp.set_read_timeout(Some(tls::IO_TIMEOUT))
            .map_err(|_| unreachable())?;
        tcp.set_write_timeout(Some(tls::IO_TIMEOUT))
            .map_err(|_| unreachable())?;
        let name = rustls::pki_types::ServerName::try_from(control_plane.server_name.clone())
            .map_err(|_| unreachable())?;
        let conn =
            rustls::ClientConnection::new(Arc::clone(config), name).map_err(|_| unreachable())?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream
            .write_all(request)
            .and_then(|()| stream.flush())
            .map_err(|e| format!("the control plane at {}: {e}", control_plane.host))?;
        let limit = felixtoken::TOKEN_MAX.saturating_mul(2);
        let mut answer = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    answer.extend_from_slice(buf.get(..n).unwrap_or_default());
                    if answer.len() > limit {
                        return Err("the control plane's answer is too long".to_owned());
                    }
                    if felixtoken::answer_whole(&answer) {
                        break;
                    }
                }
                // Without a close_notify: the length in the head still
                // says whether the body is whole.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("the control plane at {}: {e}", control_plane.host)),
            }
        }
        Ok(answer)
    }
}
