//! The `nl-vm-console` program around [`crate::service`]: its flags and
//! environment, and its start (vm-console.md, "The session streams": on
//! start, the sessions an earlier proxy on this machine left open are closed
//! as `restart` before any new one is served).
//!
//! It runs on a compute machine as its own user, with no capabilities, and
//! reaches two things: Felix, as its own principal, and the VM driver's
//! console socket, which answers only its uid. The binary (`main.rs`, with
//! the `felix` feature) makes the connection; everything else is here, so
//! the tests run it against fake Felix streams and a fake QEMU.

#[cfg(test)]
mod tests;

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::service::{Bus, Consoles, Service};
use crate::session::{self, MAX_PRINCIPAL};

pub const USAGE: &str = "usage: nl-vm-console [--socket PATH] [--namespace NS]
--socket is the VM driver's console socket (/run/ninelives/vm-driver/console);
--namespace the one the session streams are in (system-consoles).
From the environment: FELIXD_NODE_ID, and FELIX_BROKERS, FELIX_SERVER_NAME,
FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE, FELIX_CA_FILE, FELIX_CONTROLPLANE_URL
and FELIX_CONTROLPLANE_TOKEN_FILE (FELIX_CLIENT_CERT_FILE and
FELIX_CLIENT_KEY_FILE together, if given).";

/// How long the start waits before it reads the session records again.
pub const AGAIN: Duration = Duration::from_secs(5);

/// The flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// The VM driver's console socket.
    pub socket: PathBuf,
    /// Where `plg.vm.console.*` are.
    pub namespace: String,
}

impl Args {
    /// Each flag once, with a value; nothing else.
    pub fn parse(argv: &[String]) -> Result<Args, String> {
        let mut socket: Option<PathBuf> = None;
        let mut namespace: Option<String> = None;
        let mut args = argv.iter();
        while let Some(flag) = args.next() {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            let slot_taken = match flag.as_str() {
                "--socket" => socket.replace(PathBuf::from(value)).is_some(),
                "--namespace" => namespace.replace(value.clone()).is_some(),
                _ => return Err(format!("unknown flag {flag:?}")),
            };
            if slot_taken {
                return Err(format!("{flag} given twice"));
            }
        }
        let namespace = namespace.unwrap_or_else(|| session::NAMESPACE.to_owned());
        if !name_ok(&namespace) {
            return Err(format!("--namespace {namespace:?}: not a namespace"));
        }
        let socket = socket.unwrap_or_else(|| PathBuf::from(crate::driver::SOCKET));
        if !socket.is_absolute() {
            return Err("--socket is an absolute path".to_owned());
        }
        Ok(Args { socket, namespace })
    }
}

/// A Felix name: 1 to 128 of letters, digits, `-`, `_` and `.`, a letter
/// or digit first.
fn name_ok(name: &str) -> bool {
    name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// How to reach Felix, and which machine this is, from the environment the
/// join writes and the service's own credential files (felix-tokens.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `FELIXD_NODE_ID`: the machine, as each session record names it.
    pub machine: String,
    /// `FELIX_BROKERS`, split at commas.
    pub brokers: Vec<String>,
    pub server_name: String,
    pub tenant: String,
    pub token_file: PathBuf,
    pub ca_file: PathBuf,
    /// The client certificate and its key.
    pub identity: Option<(PathBuf, PathBuf)>,
    /// `FELIX_CONTROLPLANE_URL`'s host and port, where the VMs' streams are made.
    pub control_plane: (String, u16),
    /// The control plane's token. The brokers' is another one.
    pub control_token_file: PathBuf,
}

/// The host and port of `https://<host>:<port>`.
fn control_plane(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let (host, port) = rest.strip_suffix('/').unwrap_or(rest).rsplit_once(':')?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.strip_suffix(']')?,
        None => host,
    };
    let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':');
    if host.is_empty() || !host.bytes().all(fits) {
        return None;
    }
    Some((host.to_owned(), port.parse().ok()?))
}

impl Settings {
    /// From the environment `env` gives; an empty value is no value.
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Settings, String> {
        let env = |key: &str| env(key).filter(|v| !v.is_empty());
        let must = |key: &str| env(key).ok_or(format!("{key} is not set"));
        let machine = must("FELIXD_NODE_ID")?;
        // A record carries the machine with a one-byte length, and a client
        // reads it as text.
        // It is a part of its streams' names too.
        if machine.len() > MAX_PRINCIPAL || !name_ok(&machine) || machine.contains('.') {
            return Err("FELIXD_NODE_ID is not a machine's name".to_owned());
        }
        let brokers: Vec<String> = must("FELIX_BROKERS")?
            .split(',')
            .map(|b| b.trim().to_owned())
            .collect();
        if brokers.iter().any(String::is_empty) {
            return Err("FELIX_BROKERS has an empty address".to_owned());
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
        let control_plane = control_plane(&must("FELIX_CONTROLPLANE_URL")?)
            .ok_or("FELIX_CONTROLPLANE_URL is not https://<host>:<port>")?;
        Ok(Settings {
            control_plane,
            control_token_file: must("FELIX_CONTROLPLANE_TOKEN_FILE")?.into(),
            machine,
            brokers,
            server_name: must("FELIX_SERVER_NAME")?,
            tenant: must("FELIX_AUTH_TENANT")?,
            token_file: must("FELIX_AUTH_TOKEN_FILE")?.into(),
            ca_file: must("FELIX_CA_FILE")?.into(),
            identity,
        })
    }
}

/// The session records written so far, read by a starting proxy.
pub trait History: Send + Sync + 'static {
    /// Every record that the machine's `sessions` stream still has, oldest
    /// first.
    fn sessions(&self) -> impl Future<Output = Result<Vec<Vec<u8>>, String>> + Send;
}

/// Serves until the service's events end: reads the session records until
/// they read, closes what this machine's last proxy left open, then runs
/// the service, asking the driver for its VMs every `poll`.
pub async fn serve<B, C>(
    bus: Arc<B>,
    consoles: Arc<C>,
    machine: &str,
    clock: Box<dyn Fn() -> u64 + Send>,
    poll: Duration,
    say: impl Fn(&str),
) where
    B: Bus + History,
    C: Consoles,
{
    // No session is served before the old ones are closed: a close record
    // after a new open of the same id would read as the new one's.
    let records = loop {
        match bus.sessions().await {
            Ok(records) => break records,
            Err(why) => {
                let stream = session::sessions_stream(machine);
                say(&format!("reading {stream}: {why}; trying again"));
                tokio::time::sleep(AGAIN).await;
            }
        }
    };
    let unclosed = session::unclosed(machine, records.iter().map(Vec::as_slice));
    let (mut service, events) = Service::new(bus, consoles, machine, clock);
    service.restart(&unclosed).await;
    say(&format!(
        "closed {} sessions an earlier start left open; serving",
        unclosed.len()
    ));
    service.run(events, poll).await;
}
