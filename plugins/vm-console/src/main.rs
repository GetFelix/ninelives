//! `nl-vm-console`, the VM console proxy service (docs/components/vm-console.md,
//! #332): connects a compute machine's `nl-vm-driver` console socket to Felix
//! session streams (`plg.vm.console.<vm>.in`, `plg.vm.console.<vm>.out`, and
//! `plg.vm.console.sessions`) with no listening network port of its own.
//!
//! Exit 2 is a usage error, 1 a runtime failure the init restarts it after;
//! `SIGTERM` exits 0 cleanly.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use felix_client::{
    Client, ClientConfig, ClientIdentity, ReconnectPolicy, Seed, TokenFuture, TokenProvider,
    quic_client_config, quic_client_config_with_identity, root_store_from_pem_file,
};
use nl_vm_console::control::ControlPlane;
use nl_vm_console::driver::SOCKET;
use nl_vm_console::felix::FelixBus;
use nl_vm_console::service::{Driver, POLL, Service};
use nl_vm_console::session::unclosed;

/// Default Felix namespace for VM console streams (docs/components/formation.md).
const DEFAULT_NAMESPACE: &str = "system-consoles";

/// A token file holds one JWT, of a few KiB at most.
const MAX_TOKEN: usize = 64 << 10;

/// Retry backoff bounds when connecting to Felix on boot.
const INITIAL_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);

const USAGE: &str = "\
usage: nl-vm-console --driver <socket> [--machine <id>] [--namespace <ns>] [--poll-secs <n>]

Environment:
  FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE,
  FELIX_CA_FILE, FELIX_CLIENT_CERT_FILE, FELIX_CLIENT_KEY_FILE,
  FELIX_CONTROLPLANE_URL, FELIX_CONTROL_TOKEN_FILE,
  FELIX_NAMESPACE (default: system-consoles), FELIXD_NODE_ID / FELIX_NODE_ID (fallback for --machine)";

/// Parsed CLI configuration for `nl-vm-console`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    driver: PathBuf,
    machine: String,
    namespace: String,
    poll: Duration,
}

/// Felix connection parameters from the service's environment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FelixConfig {
    brokers: Vec<Seed>,
    server_name: String,
    tenant: String,
    token_file: PathBuf,
    ca_file: PathBuf,
    identity: Option<(PathBuf, PathBuf)>,
}

impl Args {
    fn parse(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let env = |key: &str| env(key).filter(|v| !v.is_empty());
        let mut iter = args.into_iter();
        let mut driver: Option<PathBuf> = None;
        let mut machine: Option<String> = None;
        let mut namespace: Option<String> = None;
        let mut poll = POLL;

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--driver" => {
                    let value = iter
                        .next()
                        .filter(|v| !v.is_empty())
                        .ok_or("--driver requires a socket path")?;
                    driver = Some(PathBuf::from(value));
                }
                "--machine" => {
                    let value = iter
                        .next()
                        .filter(|v| !v.is_empty())
                        .ok_or("--machine requires a machine id")?;
                    machine = Some(value);
                }
                "--namespace" => {
                    let value = iter
                        .next()
                        .filter(|v| !v.is_empty())
                        .ok_or("--namespace requires a namespace name")?;
                    namespace = Some(value);
                }
                "--poll-secs" => {
                    let raw = iter.next().ok_or("--poll-secs requires a number")?;
                    let secs = raw
                        .parse::<u64>()
                        .ok()
                        .filter(|&s| (1..=300).contains(&s))
                        .ok_or("--poll-secs must be between 1 and 300")?;
                    poll = Duration::from_secs(secs);
                }
                "-h" | "--help" => return Err(String::new()),
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        let driver = driver.unwrap_or_else(|| PathBuf::from(SOCKET));
        let machine = machine
            .or_else(|| env("FELIXD_NODE_ID"))
            .or_else(|| env("FELIX_NODE_ID"))
            .ok_or("--machine, FELIXD_NODE_ID, or FELIX_NODE_ID is required")?;
        let namespace = namespace
            .or_else(|| env("FELIX_NAMESPACE"))
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned());

        Ok(Self {
            driver,
            machine,
            namespace,
            poll,
        })
    }
}

impl FelixConfig {
    fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let env = |key: &str| env(key).filter(|v| !v.is_empty());
        let must = |key: &str| env(key).ok_or_else(|| format!("{key} is not set"));
        let brokers_raw = must("FELIX_BROKERS")?;
        let brokers = brokers_raw
            .split(',')
            .map(|b| b.trim().parse::<Seed>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("FELIX_BROKERS: {e}"))?;
        if brokers.is_empty() {
            return Err("FELIX_BROKERS is empty".to_owned());
        }
        let cert = env("FELIX_CLIENT_CERT_FILE").map(PathBuf::from);
        let key = env("FELIX_CLIENT_KEY_FILE").map(PathBuf::from);
        let identity = match (cert, key) {
            (Some(cert), Some(key)) => Some((cert, key)),
            (None, None) => None,
            _ => {
                return Err(
                    "FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE need each other".to_owned(),
                );
            }
        };
        Ok(Self {
            brokers,
            server_name: must("FELIX_SERVER_NAME")?,
            tenant: must("FELIX_AUTH_TENANT")?,
            token_file: PathBuf::from(must("FELIX_AUTH_TOKEN_FILE")?),
            ca_file: PathBuf::from(must("FELIX_CA_FILE")?),
            identity,
        })
    }

    async fn connect(&self) -> Result<Client> {
        let roots = root_store_from_pem_file(&self.ca_file)
            .with_context(|| format!("{}", self.ca_file.display()))?;
        let roots = Some(Arc::new(roots));
        let quic = match &self.identity {
            Some((cert, key)) => {
                let identity = ClientIdentity::from_pem_files(cert, key)
                    .map_err(|_| anyhow::anyhow!("{} and its key can't be used", cert.display()))?;
                quic_client_config_with_identity(roots, identity, true)?
            }
            None => quic_client_config(roots, true)?,
        };
        let config = ClientConfig {
            auth_tenant_id: Some(self.tenant.clone()),
            token_provider: Some(Arc::new(TokenFile(self.token_file.clone()))),
            // Console `in` events must carry Felix's stamped publisher principal.
            publishers: true,
            ..ClientConfig::optimized_defaults(quic)
        };
        Client::connect_seeds(
            &self.brokers,
            &self.server_name,
            config,
            ReconnectPolicy::default(),
        )
        .await
        .context("connect to Felix")
    }
}

/// Token file re-read whenever Felix asks for a fresh token.
struct TokenFile(PathBuf);

impl TokenProvider for TokenFile {
    fn token(&self) -> TokenFuture<'_> {
        let token = read_token(&self.0);
        Box::pin(async move { token })
    }
}

fn read_token(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?;
    if meta.len() > MAX_TOKEN as u64 {
        bail!("{} is larger than {MAX_TOKEN} bytes", path.display());
    }
    let raw = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{} is empty", path.display());
    }
    Ok(trimmed.to_owned())
}

fn now_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn log(message: &str) {
    let _ = writeln!(std::io::stderr(), "nl-vm-console: {message}");
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let env = |key: &str| std::env::var(key).ok();
    let args = match Args::parse(std::env::args().skip(1), env) {
        Ok(args) => args,
        Err(why) => {
            if !why.is_empty() {
                log(&why);
            }
            let _ = writeln!(std::io::stderr(), "{USAGE}");
            return ExitCode::from(2);
        }
    };
    let felix = match FelixConfig::from_env(env) {
        Ok(felix) => felix,
        Err(why) => {
            log(&why);
            let _ = writeln!(std::io::stderr(), "{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(sig) => sig,
        Err(e) => {
            log(&format!("SIGTERM handler: {e}"));
            return ExitCode::FAILURE;
        }
    };

    // Wait for Felix and the service's token file on initial boot.
    let mut retry = INITIAL_RETRY;
    let client = loop {
        tokio::select! {
            _ = term.recv() => return ExitCode::SUCCESS,
            res = felix.connect() => match res {
                Ok(client) => break Arc::new(client),
                Err(why) => {
                    log(&format!("connect failed, retrying in {}s: {why:#}", retry.as_secs()));
                    tokio::select! {
                        _ = term.recv() => return ExitCode::SUCCESS,
                        _ = tokio::time::sleep(retry) => {}
                    }
                    retry = retry.saturating_mul(2).min(MAX_RETRY);
                }
            }
        }
    };

    let control = ControlPlane::from_env(
        env,
        &felix.tenant,
        &felix.token_file,
        &felix.ca_file,
        felix.identity.clone(),
    );
    let bus = Arc::new(FelixBus {
        client,
        tenant: felix.tenant,
        namespace: args.namespace.clone(),
        control,
    });
    if let Err(why) = bus.ensure_sessions().await {
        log(&format!("ensure sessions stream: {why:#}"));
    }
    let consoles = Arc::new(Driver(args.driver.clone()));
    let (mut service, rx) =
        Service::new(Arc::clone(&bus), consoles, &args.machine, Box::new(now_ms));

    // Close any sessions left open by an earlier proxy run on this machine.
    match bus.sessions().await {
        Ok(records) => {
            let left = unclosed(&args.machine, records.iter().map(Vec::as_slice));
            if !left.is_empty() {
                log(&format!("closing {} unclosed prior session(s)", left.len()));
                service.restart(&left).await;
            }
        }
        Err(why) => {
            // The sessions stream may not exist yet on a fresh cluster.
            log(&format!("sessions stream not read on startup: {why:#}"));
        }
    }

    log(&format!(
        "serving machine {} in namespace {} via {}",
        args.machine,
        args.namespace,
        args.driver.display()
    ));

    tokio::select! {
        _ = term.recv() => {
            log("received SIGTERM, shutting down");
            ExitCode::SUCCESS
        }
        _ = service.run(rx, args.poll) => ExitCode::SUCCESS,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use super::*;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn args_parse_flags_and_defaults() {
        let env = env_map(&[("FELIX_NODE_ID", "compute-1")]);
        let args = Args::parse(Vec::<String>::new(), &env).unwrap();
        assert_eq!(args.driver, PathBuf::from(SOCKET));
        assert_eq!(args.machine, "compute-1");
        assert_eq!(args.namespace, "system-consoles");
        assert_eq!(args.poll, POLL);

        let args = Args::parse(
            [
                "--driver",
                "/run/vm-driver/console.sock",
                "--machine",
                "compute-2",
                "--namespace",
                "custom-ns",
                "--poll-secs",
                "10",
            ]
            .into_iter()
            .map(str::to_owned),
            &env,
        )
        .unwrap();
        assert_eq!(args.driver, PathBuf::from("/run/vm-driver/console.sock"));
        assert_eq!(args.machine, "compute-2");
        assert_eq!(args.namespace, "custom-ns");
        assert_eq!(args.poll, Duration::from_secs(10));
    }

    #[test]
    fn args_reject_missing_machine_and_bad_flags() {
        let empty = env_map(&[]);
        assert!(Args::parse(Vec::<String>::new(), &empty).is_err());
        assert!(
            Args::parse(
                ["--machine", "m1", "--poll-secs", "0"]
                    .into_iter()
                    .map(str::to_owned),
                &empty,
            )
            .is_err()
        );
        assert!(
            Args::parse(
                ["--machine", "m1", "--bogus"]
                    .into_iter()
                    .map(str::to_owned),
                &empty,
            )
            .is_err()
        );
    }

    #[test]
    fn felix_config_requires_env_and_paired_mtls() {
        let base = env_map(&[
            ("FELIX_BROKERS", "10.0.0.1:7000,10.0.0.2:7000"),
            ("FELIX_SERVER_NAME", "felix.internal"),
            ("FELIX_AUTH_TENANT", "home"),
            ("FELIX_AUTH_TOKEN_FILE", "/run/token.jwt"),
            ("FELIX_CA_FILE", "/etc/ca.pem"),
        ]);
        let cfg = FelixConfig::from_env(&base).unwrap();
        assert_eq!(cfg.brokers.len(), 2);
        assert_eq!(cfg.tenant, "home");
        assert_eq!(cfg.identity, None);

        let with_mtls = env_map(&[
            ("FELIX_BROKERS", "10.0.0.1:7000"),
            ("FELIX_SERVER_NAME", "felix.internal"),
            ("FELIX_AUTH_TENANT", "home"),
            ("FELIX_AUTH_TOKEN_FILE", "/run/token.jwt"),
            ("FELIX_CA_FILE", "/etc/ca.pem"),
            ("FELIX_CLIENT_CERT_FILE", "/etc/client.pem"),
            ("FELIX_CLIENT_KEY_FILE", "/etc/client.key"),
        ]);
        let cfg = FelixConfig::from_env(&with_mtls).unwrap();
        assert_eq!(
            cfg.identity,
            Some((
                PathBuf::from("/etc/client.pem"),
                PathBuf::from("/etc/client.key")
            ))
        );

        let half_mtls = env_map(&[
            ("FELIX_BROKERS", "10.0.0.1:7000"),
            ("FELIX_SERVER_NAME", "felix.internal"),
            ("FELIX_AUTH_TENANT", "home"),
            ("FELIX_AUTH_TOKEN_FILE", "/run/token.jwt"),
            ("FELIX_CA_FILE", "/etc/ca.pem"),
            ("FELIX_CLIENT_CERT_FILE", "/etc/client.pem"),
        ]);
        assert!(FelixConfig::from_env(&half_mtls).is_err());
    }
}
