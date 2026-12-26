//! What the service is started with: the environment that felixd's service has
//! too, and arguments for the socket.

use std::path::PathBuf;
use std::time::Duration;

use ninelives_reader::conn::{Conn, broker};

pub const USAGE: &str = "\
usage: nl-apps --socket PATH --agent-uid UID [--machines NAMESPACE]

  --socket PATH     where felixd's agent reaches it. The agent is started with
                    --executor-service ninelives:app/ask@0.1.0=PATH and
                    --executor-service ninelives:app/look@0.1.0=PATH
  --agent-uid UID   the agent's user. Nobody else is answered
  --machines NAMESPACE
                    where each machine's agent is a node, and its drivers say
                    how its VMs do; `default` if not given

From the environment: FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT,
FELIX_AUTH_TOKEN_FILE, FELIX_CA_FILE, FELIX_CLIENT_CERT_FILE and
FELIX_CLIENT_KEY_FILE as felixd has them. FELIX_NAMESPACE is the namespace that
admission and apps run in, `system` if not given.";

/// One call to Felix takes no longer.
const WITHIN: Duration = Duration::from_secs(8);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub socket: PathBuf,
    pub agent: u32,
    /// The namespace that every machine's agent is a node of.
    pub machines: String,
    pub felix: Conn,
}

impl Config {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let (mut socket, mut agent, mut machines) = (None, None, None);
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--socket" => socket = Some(value()?.into()),
                "--agent-uid" => {
                    let uid = value()?;
                    agent = Some(uid.parse().map_err(|_| format!("{uid} is not a user id"))?);
                }
                "--machines" => machines = Some(value()?),
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        let env = |key: &str| env(key).filter(|value| !value.is_empty());
        let must = |key: &str| env(key).ok_or(format!("{key} is not set"));
        let brokers = must("FELIX_BROKERS")?;
        let brokers = brokers.split(',').map(|b| broker(b.trim()));
        let cert = env("FELIX_CLIENT_CERT_FILE").map(PathBuf::from);
        let key = env("FELIX_CLIENT_KEY_FILE").map(PathBuf::from);
        Ok(Config {
            socket: socket.ok_or("--socket is not given")?,
            agent: agent.ok_or("--agent-uid is not given")?,
            machines: machines.unwrap_or_else(|| "default".to_owned()),
            felix: Conn {
                brokers: brokers.collect::<Result<_, _>>()?,
                server_name: must("FELIX_SERVER_NAME")?,
                tenant: must("FELIX_AUTH_TENANT")?,
                namespace: env("FELIX_NAMESPACE").unwrap_or_else(|| "system".to_owned()),
                token_file: must("FELIX_AUTH_TOKEN_FILE")?.into(),
                ca_file: must("FELIX_CA_FILE")?.into(),
                identity: match (cert, key) {
                    (Some(cert), Some(key)) => Some((cert, key)),
                    (None, None) => None,
                    _ => {
                        let why =
                            "FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE need each other";
                        return Err(why.to_owned());
                    }
                },
                timeout: WITHIN,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(key: &str) -> Option<String> {
        let value = match key {
            "FELIX_BROKERS" => "10.0.0.1:7443, felix.example:7443",
            "FELIX_SERVER_NAME" => "felix.example",
            "FELIX_AUTH_TENANT" => "t",
            "FELIX_AUTH_TOKEN_FILE" => "/run/token",
            "FELIX_CA_FILE" => "/run/ca.pem",
            _ => return None,
        };
        Some(value.to_owned())
    }

    fn args(all: &str) -> Vec<String> {
        all.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn it_needs_a_socket_a_user_and_how_to_reach_felix() {
        let whole = args("--socket /run/apps.sock --agent-uid 990");
        let config = Config::from(whole.clone(), env).unwrap();
        assert_eq!((config.agent, config.felix.brokers.len()), (990, 2));
        assert_eq!(config.felix.namespace, "system");
        assert_eq!(config.machines, "default");
        let other = args("--socket /run/apps.sock --agent-uid 990 --machines lab");
        assert_eq!(Config::from(other, env).unwrap().machines, "lab");
        for bad in [
            "",
            "--socket /run/apps.sock",
            "--agent-uid 990",
            "--socket /run/apps.sock --agent-uid root",
            "--socket",
            "--port 1",
        ] {
            assert!(Config::from(args(bad), env).is_err(), "{bad}");
        }
        let without = |gone: &'static str| move |key: &str| env(key).filter(|_| key != gone);
        for gone in ["FELIX_BROKERS", "FELIX_AUTH_TOKEN_FILE", "FELIX_CA_FILE"] {
            let why = Config::from(whole.clone(), without(gone)).unwrap_err();
            assert_eq!(why, format!("{gone} is not set"));
        }
        let half = |key: &str| match key {
            "FELIX_CLIENT_CERT_FILE" => Some("/run/cert.pem".to_owned()),
            key => env(key),
        };
        assert!(Config::from(whole, half).is_err());
    }
}
