//! What the service is started with: the environment that felixd's service has
//! too, and where its files are.

use std::net::SocketAddr;
use std::path::PathBuf;

use nl_machine_felix::{ENVIRONMENT, Felix, incarnation};

pub fn usage() -> String {
    format!(
        "\
usage: nl-credentials --incarnation ID --certificates DIR --trust DIR --state DIR

  --incarnation ID    which joining of the cluster the machine is by, as its
                      certificates name it: 32 hex digits
  --certificates DIR  core.pem and core.key, which it signs with, and
                      control.jwt, its token for the control plane
  --trust DIR         the roots: cluster.pem, client-ca.pem, credentials.pem
  --state DIR         its own, for the book and the sealing key

From the environment: FELIXD_NODE_ID, the machine's name, NINELIVES_ISSUER_NAME,
FELIX_CONTROLPLANE_URL, https and an IP address, and {ENVIRONMENT}."
    )
}

#[derive(Debug)]
pub struct Config {
    pub node: String,
    pub incarnation: [u8; 16],
    pub issuer: String,
    pub control: SocketAddr,
    pub certificates: PathBuf,
    pub trust: PathBuf,
    pub state: PathBuf,
    pub felix: Felix,
}

impl Config {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let (mut id, mut certificates, mut trust, mut state) = (None, None, None, None);
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--incarnation" => id = Some(bytes(&incarnation(value()?)?)),
                "--certificates" => certificates = Some(PathBuf::from(value()?)),
                "--trust" => trust = Some(PathBuf::from(value()?)),
                "--state" => state = Some(PathBuf::from(value()?)),
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        let must = |key: &str| {
            let value = env(key).filter(|value| !value.is_empty());
            value.ok_or(format!("{key} is not set"))
        };
        let url = must("FELIX_CONTROLPLANE_URL")?;
        let control = url.strip_prefix("https://");
        let control = control.map(|rest| rest.strip_suffix('/').unwrap_or(rest));
        Ok(Config {
            node: must("FELIXD_NODE_ID")?,
            incarnation: id.ok_or("--incarnation is not given")?,
            issuer: must("NINELIVES_ISSUER_NAME")?,
            control: control
                .and_then(|address| address.parse().ok())
                .ok_or("FELIX_CONTROLPLANE_URL is not https://<address>:<port>")?,
            certificates: certificates.ok_or("--certificates is not given")?,
            trust: trust.ok_or("--trust is not given")?,
            state: state.ok_or("--state is not given")?,
            felix: Felix::from(env)?,
        })
    }
}

/// Of 32 hex digits.
fn bytes(hex: &str) -> [u8; 16] {
    u128::from_str_radix(hex, 16)
        .unwrap_or_default()
        .to_be_bytes()
}

#[cfg(test)]
mod tests;
