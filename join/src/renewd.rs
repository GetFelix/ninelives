//! `nl-renew`: keeps one service's certificates renewed (renew.md; the
//! logic is [`ninelives_join::renewal`]).
//!
//! `nl-renew <service> --data PATH [--restart FIFO]`, a long-running
//! service at that service's uid, with `NINELIVES_ISSUERS`,
//! `NINELIVES_ISSUER_NAME` and `NINELIVES_ATTESTED` from the join. With
//! `--restart` it writes a byte to the init's restart FIFO for the service
//! after each renewal it installs, for a service that reads a certificate
//! only at start (renew.md, "The service's restart"). For `broker` and
//! `felixd` it also keeps the service's Felix token chain alive
//! (felix-tokens.md), with `FELIX_CONTROLPLANE_URL` and
//! `FELIX_AUTH_TENANT`; without them it says so once and renews
//! certificates only. Both schedules run in one thread. Its
//! output, one line per event, goes to stderr. It exits 64 for bad arguments
//! or a missing issuer address, and otherwise runs until stopped.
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
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use ninelives_join::answer::{ATTESTED_ENV, ISSUER_NAME_ENV, ISSUERS_ENV};
    use ninelives_join::brokers;
    use ninelives_join::data::DataDir;
    use ninelives_join::felixtoken::{
        self, Asserted, ControlPlane, Due, Need, TokenService, Waits, Watch,
    };
    use ninelives_join::renewal::{
        self, Attempt, RETRY_SLOW, RETRY_SOON, RenewSession, Service, TpmSocket,
    };
    use ninelives_join::restart::{self, Asked};
    use ninelives_join::tls;
    use ring::rand::{SecureRandom, SystemRandom};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zeroize::Zeroizing;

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
        /// The init's restart FIFO for the service, if it has one.
        restart: Option<PathBuf>,
    }

    fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
        let usage = || "usage: nl-renew <service> --data PATH [--restart FIFO]".to_owned();
        let name = args.next().ok_or("the service is missing")?;
        let service = Service::from_name(&name).ok_or(format!("`{name}` is not a service"))?;
        let data = match (args.next().as_deref(), args.next()) {
            (Some("--data"), Some(data)) => PathBuf::from(data),
            _ => return Err(usage()),
        };
        let restart = match (args.next().as_deref(), args.next(), args.next()) {
            (None, None, None) => None,
            (Some("--restart"), Some(fifo), None) if fifo.starts_with('/') => {
                Some(PathBuf::from(fifo))
            }
            _ => return Err(usage()),
        };
        Ok(Args {
            service,
            data,
            restart,
        })
    }

    /// Asks the init to restart the service, so it loads the certificates
    /// just installed. Said either way; nothing here waits or retries.
    fn ask_restart(service: Service, fifo: Option<&Path>) {
        let Some(fifo) = fifo else { return };
        match restart::ask(fifo) {
            Asked::Asked => say(service, "asked the init to restart the service"),
            Asked::Waiting => say(service, "a restart request is already waiting"),
            Asked::NoReader => say(
                service,
                "the init does not read the restart FIFO: the service loads the new certificates at its next start",
            ),
            Asked::Failed(e) => say(
                service,
                &format!(
                    "asking for a restart at {}: {e}; the service loads the new certificates at its next start",
                    fifo.display()
                ),
            ),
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
        // The service's Felix tokens (felix-tokens.md), checked
        // in the same loop as the certificates: one thread, so the seccomp
        // profile needs no thread calls.
        let mut tokens: Vec<_> = TokenService::from_name(service.name()).collect();
        let mut tokens = match token_settings() {
            Ok((control_plane, tenant)) => tokens
                .drain(..)
                .map(|service| TokenLoop::new(service, &control_plane, &tenant))
                .collect(),
            Err(e) => {
                if !tokens.is_empty() {
                    say(service, &format!("no Felix tokens: {e}"));
                }
                Vec::new()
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
        let mut said_clock = false;
        // What is due next is kept on a clock that no time server moves.
        let started = Instant::now();
        let up = || started.elapsed().as_secs();
        let mut certificates_due = Due::default();
        let mut brokers_due = Due::default();
        let mut said_brokers = None;
        loop {
            // Neither the schedule nor the check of the issuer's
            // certificate means anything on an unsynchronized clock, and a
            // token's `exp` is read against it too.
            if !ninelives_join::sys::clock_state().is_ok_and(|s| s.synchronized) {
                if !said_clock {
                    say(service, "waiting for the clock to be synchronized");
                    said_clock = true;
                }
                sleep(Duration::from_secs(60));
                continue;
            }
            said_clock = false;
            let issuer = Issuer {
                addresses: &addresses,
                name: &issuer_name,
            };
            for t in tokens.iter_mut().filter(|t| t.due.is(up())) {
                let wait = t.step(&data, service, &issuer, unix_now());
                t.due.after(up(), wait);
            }
            if certificates_due.is(up()) {
                let wait = certificates(
                    &data,
                    service,
                    &issuer,
                    jitter,
                    attested,
                    &mut tpm,
                    args.restart.as_deref(),
                );
                certificates_due.after(up(), wait);
            }
            if brokers::starts_from_them(service) && brokers_due.is(up()) {
                let got = ask_brokers(&data, service, &issuer);
                if said_brokers != Some(got) {
                    say_brokers(service, got);
                    said_brokers = Some(got);
                }
                brokers_due.after(up(), got.wait());
            }
            let now = up();
            let wait = certificates_due.wait(now);
            let wait = if brokers::starts_from_them(service) {
                wait.min(brokers_due.wait(now))
            } else {
                wait
            };
            let wait = tokens.iter().fold(wait, |w, t| w.min(t.due.wait(now)));
            sleep(wait);
        }
    }

    /// Asks the issuer for the storage brokers, with the certificate the
    /// service holds (renew.md, "The brokers").
    fn ask_brokers(data: &DataDir, service: Service, issuer: &Issuer<'_>) -> brokers::Got {
        let session = || {
            let (current, keys) = renewal::read_current(data, service).ok()?;
            let (chain, pkcs8) = renewal::identity(&current, &keys, service).ok()?;
            renewal::issuer_pins(data)
                .ok()?
                .into_iter()
                .find_map(|pin| {
                    let chain = chain.iter().cloned().map(CertificateDer::from).collect();
                    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
                    let config =
                        tls::client_config_with_chain(issuer.name, pin, chain, key).ok()?;
                    tls::connect(issuer.addresses, Arc::new(config), issuer.name).ok()
                })
        };
        // What keeps a certificate from being read or used, the certificates'
        // own schedule says.
        session().map_or(brokers::Got::Nothing, |session| {
            brokers::ask(data, service, &mut RenewSession(session))
        })
    }

    fn say_brokers(service: Service, got: brokers::Got) {
        use brokers::Got;
        match got {
            Got::Written => say(service, "the storage brokers have changed"),
            Got::NoneYet(_) => say(service, "no storage broker yet"),
            Got::Refused => say(service, "the issuer gives no storage brokers"),
            Got::Disk(e) => say(service, &format!("keeping the storage brokers: {e}")),
            Got::Same | Got::Nothing => {}
        }
    }

    /// The issuer as a renewal and an assertion reach it.
    struct Issuer<'a> {
        addresses: &'a [SocketAddr],
        name: &'a str,
    }

    /// One pass of the certificate schedule: renews when due, asks for the
    /// service's restart after an install where it has a restart FIFO, and
    /// returns how long to wait before the next pass.
    fn certificates(
        data: &DataDir,
        service: Service,
        issuer: &Issuer<'_>,
        jitter: Duration,
        attested: bool,
        tpm: &mut TpmSocket,
        restart: Option<&Path>,
    ) -> Duration {
        match renewal::resume(data, service, Duration::from_secs(unix_now())) {
            Ok(true) => {
                say(service, "installed the renewal saved before a stop");
                ask_restart(service, restart);
            }
            Ok(false) => {}
            Err(e) => {
                say(service, &format!("finishing a saved renewal: {e}"));
                return RETRY_SLOW;
            }
        }
        let (current, keys) = match renewal::read_current(data, service) {
            Ok(c) => c,
            Err(e) => {
                say(service, &format!("reading the installed certificates: {e}"));
                return RETRY_SLOW;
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
            return Duration::from_secs(due.saturating_sub(now)).min(MAX_SLEEP);
        }
        match connect_and_renew(
            data,
            service,
            issuer.addresses,
            issuer.name,
            &current,
            &keys,
            attested.then_some(tpm),
        ) {
            Ok(Attempt::Renewed) => {
                say(service, "renewed");
                ask_restart(service, restart);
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

    /// The service's Felix token chain (felix-tokens.md, "When it
    /// exchanges"): checked every minute, replaced when it is dead.
    struct TokenLoop {
        service: TokenService,
        control_plane: ControlPlane,
        tenant: String,
        watch: Watch,
        waits: Waits,
        due: Due,
        /// A new chain that no refresh has worked with yet.
        unproven: bool,
        /// The last failure said, so one that lasts is said once.
        said: String,
    }

    impl TokenLoop {
        fn new(service: TokenService, control_plane: &ControlPlane, tenant: &str) -> TokenLoop {
            TokenLoop {
                service,
                control_plane: control_plane.clone(),
                tenant: tenant.to_owned(),
                watch: Watch::default(),
                waits: Waits::default(),
                due: Due::default(),
                unproven: false,
                said: String::new(),
            }
        }

        /// One check, and an exchange if the chain is dead; returns how long
        /// until the next check.
        fn step(
            &mut self,
            data: &DataDir,
            service: Service,
            issuer: &Issuer<'_>,
            now: u64,
        ) -> Duration {
            match felixtoken::need(
                data,
                self.service,
                &mut self.watch,
                Duration::from_secs(now),
            ) {
                Ok(Need::Nothing) => {
                    self.waits.done();
                    self.said.clear();
                    return felixtoken::CHECK_EVERY;
                }
                Ok(Need::Refresh(token)) => {
                    match refresh(
                        data,
                        service,
                        self.service,
                        &self.control_plane,
                        &self.tenant,
                        &token,
                    ) {
                        Ok(()) => {
                            self.unproven = false;
                            self.waits.done();
                            self.said.clear();
                            return felixtoken::CHECK_EVERY;
                        }
                        // Not even once: a new chain at once would be refused
                        // the same way, and each costs an assertion.
                        Err((true, why)) if self.unproven => {
                            self.unproven = false;
                            return self.failed(service, None, why);
                        }
                        Err((true, why)) => say(service, &why),
                        // It costs the issuer nothing to try again, and the
                        // service has only minutes left.
                        Err((false, why)) => {
                            return self.failed(service, Some(felixtoken::CHECK_EVERY), why);
                        }
                    }
                }
                Ok(Need::Exchange) => {}
                Err(e) => {
                    return self.failed(service, None, format!("reading the Felix tokens: {e}"));
                }
            }
            match exchange(
                data,
                service,
                self.service,
                issuer.addresses,
                issuer.name,
                &self.control_plane,
                &self.tenant,
            ) {
                Ok(()) => {
                    say(service, "exchanged an assertion for new Felix tokens");
                    self.watch = Watch::default();
                    if !self.service.refreshes_itself() {
                        // This token is good for as long as the assertion was,
                        // a minute or two, so refresh it into a full one now.
                        self.unproven = true;
                        return Duration::ZERO;
                    }
                    self.waits.done();
                    self.said.clear();
                    felixtoken::CHECK_EVERY
                }
                Err((wait, why)) => self.failed(service, wait, why),
            }
        }

        /// Says why, once while it stays the same, and returns the wait.
        fn failed(&mut self, service: Service, wait: Option<Duration>, why: String) -> Duration {
            if why != self.said {
                say(service, &why);
                self.said = why;
            }
            self.waits.failed(wait)
        }
    }

    /// What a service's helper shows the issuer and the control plane.
    struct Presents {
        chain: Vec<Vec<u8>>,
        pkcs8: Zeroizing<Vec<u8>>,
        /// For the control plane.
        config: Arc<rustls::ClientConfig>,
    }

    fn presents(
        data: &DataDir,
        service: Service,
        token_service: TokenService,
    ) -> Result<Presents, String> {
        let (current, keys) = renewal::read_current(data, service)
            .map_err(|e| format!("reading the installed certificates: {e}"))?;
        let (chain, pkcs8) = renewal::identity_of(&current, &keys, token_service.presents())
            .map_err(|e| format!("{e}"))?;
        let roots = renewal::cluster_roots(data).map_err(|e| format!("the cluster root: {e}"))?;
        let config = tls::control_plane_config(
            &roots,
            chain.iter().cloned().map(CertificateDer::from).collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec())),
        )
        .map_err(|_| {
            "the client certificate or the cluster root is not one TLS can use".to_owned()
        })?;
        Ok(Presents {
            chain,
            pkcs8,
            config: Arc::new(config),
        })
    }

    /// Spends the refresh token for a new pair and writes it. A failure says
    /// whether the chain has ended, and why.
    fn refresh(
        data: &DataDir,
        service: Service,
        token_service: TokenService,
        control_plane: &ControlPlane,
        tenant: &str,
        token: &[u8],
    ) -> Result<(), (bool, String)> {
        let again = |why: String| (false, why);
        let felix = |e: felixtoken::Error| (e.ends_the_chain(), format!("refreshing: {e}"));
        let config = presents(data, service, token_service)
            .map_err(again)?
            .config;
        let request =
            felixtoken::refresh_request(&control_plane.host, tenant, token, token_service)
                .map_err(felix)?;
        let answer = http(control_plane, &config, &request).map_err(again)?;
        let tokens = felixtoken::exchange_answer(&answer).map_err(felix)?;
        felixtoken::save(data, token_service, &tokens).map_err(felix)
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
        let Presents {
            chain,
            pkcs8,
            config,
        } = presents(data, service, token_service).map_err(fail)?;
        // 1. Is the tenant there? Not yet: no assertion is spent, and it is
        // looked for again at the next check, so a machine that waited long
        // for its cluster to form still starts within a minute of it.
        let request = felixtoken::jwks_request(&control_plane.host, tenant)
            .map_err(|e| fail(e.to_string()))?;
        http(control_plane, &config, &request)
            .and_then(|answer| felixtoken::tenant_ready(&answer).map_err(|e| e.to_string()))
            .map_err(|e| {
                (
                    Some(felixtoken::CHECK_EVERY),
                    format!("waiting for the cluster tenant: {e}"),
                )
            })?;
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
        // The certificates wait behind this, so the whole of it has an end.
        let tcp = tls::Until::connect(&control_plane.address, tls::IO_TIMEOUT)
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
