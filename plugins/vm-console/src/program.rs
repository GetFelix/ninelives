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
--namespace the one the session streams are in (system).
Consoles are off unless NINELIVES_VM_CONSOLES is on, the cluster's setting the
join hands each compute machine; off, it serves nothing and reaches nothing.
On, from the environment: FELIXD_NODE_ID, and FELIX_BROKERS, FELIX_SERVER_NAME,
FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE
(FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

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
}

impl Settings {
    /// From the environment `env` gives; an empty value is no value.
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Settings, String> {
        let env = |key: &str| env(key).filter(|v| !v.is_empty());
        let must = |key: &str| env(key).ok_or(format!("{key} is not set"));
        let machine = must("FELIXD_NODE_ID")?;
        // A record carries the machine with a one-byte length, and a client
        // reads it as text.
        if machine.len() > MAX_PRINCIPAL || machine.chars().any(char::is_control) {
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
        Ok(Settings {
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

pub use crate::SWITCH;

/// Whether this machine serves consoles, and how it reaches Felix if so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// Consoles are off in this cluster: serve nothing, reach nothing.
    Off,
    /// Consoles are on: serve them with these settings.
    On(Settings),
}

impl Start {
    /// Off when [`SWITCH`] is missing, empty or `off`; on only when it is
    /// exactly `on`, and then Felix's settings must read. Any other value
    /// is refused, so a mistyped setting never turns consoles on.
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Result<Start, String> {
        match env(SWITCH).as_deref() {
            None | Some("" | "off") => Ok(Start::Off),
            Some("on") => Settings::from_env(env).map(Start::On),
            Some(_) => Err(format!("{SWITCH} is on or off")),
        }
    }
}

/// The session records written so far, read by a starting proxy.
pub trait History: Send + Sync + 'static {
    /// Every record on `plg.vm.console.sessions`, oldest first.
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
                say(&format!(
                    "reading {}: {why}; trying again",
                    session::SESSIONS
                ));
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
