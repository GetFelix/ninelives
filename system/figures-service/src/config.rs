//! What the service is started with: the environment that felixd's service has
//! too, and arguments for the places on the machine.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use nl_machine_felix::{Felix, incarnation};

use crate::machine::Places;
use crate::services::Service;

pub const USAGE: &str = "\
usage: nl-figures [--print] [--data DIR] [--slots DIR]
                  [--port SERVICE=ADDR]...

  --data DIR            the data partition, whose size is reported
  --slots DIR           the control group that holds one group for each VM slot
  --port SERVICE=ADDR   a metrics port on loopback, of broker, controlplane,
                        felixd, felixd-system or vm-driver
  --print               write each report to standard output, and none to Felix

From the environment: FELIXD_NODE_ID, the machine's name,
NINELIVES_INCARNATION, which joining of the cluster it is by, and FELIX_BROKERS,
FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE, FELIX_CA_FILE,
FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE as felixd has them.
FELIX_NAMESPACE is the namespace that inputs.figures is in, `system` if not given.
NL_FIGURES_PORTS lists more ports, as SERVICE=ADDR separated by spaces: an image
gives one program the ports of each role so.";

#[derive(Debug)]
pub struct Config {
    pub machine: String,
    /// Empty with `--print` if none was given.
    pub incarnation: String,
    pub places: Places,
    pub ports: BTreeMap<Service, SocketAddr>,
    /// `None` with `--print`.
    pub felix: Option<Felix>,
}

impl Config {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let mut places = Places::default();
        let mut ports = BTreeMap::new();
        let mut print = false;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--data" => places.data = Some(value()?.into()),
                "--slots" => places.slots = Some(value()?.into()),
                "--port" => {
                    let (service, addr) = port(&value()?)?;
                    if ports.insert(service, addr).is_some() {
                        return Err(format!("two ports for {}", service.name()));
                    }
                }
                "--print" => print = true,
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        for one in env(PORTS).unwrap_or_default().split_whitespace() {
            let (service, addr) = port(one)?;
            if ports.insert(service, addr).is_some() {
                return Err(format!("two ports for {}", service.name()));
            }
        }
        Ok(Config {
            machine: env("FELIXD_NODE_ID")
                .filter(|name| !name.is_empty())
                .ok_or("FELIXD_NODE_ID is not set")?,
            // Without it nobody takes its reports (F1).
            incarnation: match incarnation(&env) {
                Err(_) if print => String::new(),
                id => id?,
            },
            places,
            ports,
            felix: if print { None } else { Some(Felix::from(env)?) },
        })
    }
}

/// More ports than `--port` gives, by the environment: a role variant in init's
/// config runs its service's `exec` and differs from it only there.
const PORTS: &str = "NL_FIGURES_PORTS";

/// `broker=127.0.0.1:9100`. An address off the machine is refused: the service
/// connects to nothing there but Felix (S18).
fn port(arg: &str) -> Result<(Service, SocketAddr), String> {
    let (name, addr) = arg
        .split_once('=')
        .ok_or("--port is written SERVICE=ADDR".to_owned())?;
    let service = Service::named(name).ok_or(format!("no service is called {name}"))?;
    let addr: SocketAddr = addr.parse().map_err(|e| format!("{addr}: {e}"))?;
    match addr.ip().is_loopback() {
        true => Ok((service, addr)),
        false => Err(format!("{addr} is not on loopback")),
    }
}

#[cfg(test)]
mod tests;
