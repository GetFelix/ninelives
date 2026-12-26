//! What the service is started with: the environment that felixd's service has
//! too, and what the image knows of the machine.

use std::path::PathBuf;

use nl_machine_felix::{ENVIRONMENT, Felix, incarnation};
use nl_tunnel_list::is_name;

/// Where the image puts net-bridge's socket.
const SOCKET: &str = "/run/ninelives/net-bridge/taps";

pub fn usage() -> String {
    format!(
        "\
usage: nl-tunnel --incarnation ID [--net-bridge SOCKET]

  --incarnation ID     which joining of the cluster the machine is by, as its
                       certificates name it: 32 hex digits
  --net-bridge SOCKET  net-bridge's socket, {SOCKET} if not given

From the environment: FELIXD_NODE_ID, the machine's name, and {ENVIRONMENT}."
    )
}

#[derive(Debug)]
pub struct Config {
    pub machine: String,
    pub incarnation: String,
    pub net_bridge: PathBuf,
    pub felix: Felix,
}

impl Config {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let mut id = None;
        let mut net_bridge = PathBuf::from(SOCKET);
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--incarnation" => id = Some(incarnation(value()?)?),
                "--net-bridge" => net_bridge = value()?.into(),
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        let machine = env("FELIXD_NODE_ID").unwrap_or_default();
        if !is_name(&machine) {
            return Err("FELIXD_NODE_ID is not a machine's name".to_owned());
        }
        Ok(Config {
            machine,
            incarnation: id.ok_or("--incarnation is not given")?,
            net_bridge,
            felix: Felix::from(env)?,
        })
    }
}

#[cfg(test)]
mod tests;
