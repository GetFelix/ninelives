//! What `nl-storage-box` is started with: its flags, which the image's
//! `init.toml` gives, and the machine's name and incarnation from the
//! environment the join writes, as the other drivers have them.
//!
//! ```text
//! nl-storage-box --state DIR --vm-driver UID [--attach SOCKET] [--disks DIR]
//!                [--namespace NS] [--trust DIR]
//! ```

use std::path::PathBuf;

pub const USAGE: &str = "usage: nl-storage-box --state DIR --vm-driver UID [--attach SOCKET] [--disks DIR] [--namespace NS] [--trust DIR]
--trust: DIR/credentials.pem is the root of the core machines, which are asked for the boxes' passwords.
From the environment: FELIXD_NODE_ID, NINELIVES_INCARNATION, and FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

/// Where the machine's felixd agent is a node (0019's tenant namespace).
pub const NAMESPACE: &str = "default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub state: PathBuf,
    /// Who is answered on the attach socket: the VM driver, or the relay in
    /// front of this service.
    pub vm_driver: u32,
    pub attach: PathBuf,
    pub disks: PathBuf,
    pub namespace: String,
    /// Where the clusters' roots are, for who answers with a password.
    pub trust: Option<PathBuf>,
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        const FLAGS: [&str; 6] = [
            "--state",
            "--vm-driver",
            "--attach",
            "--disks",
            "--namespace",
            "--trust",
        ];
        let mut seen: Vec<(&str, &str)> = Vec::new();
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(format!("{flag} needs a value"))?;
            let name = FLAGS.iter().find(|f| **f == flag.as_str());
            let name = name.ok_or(format!("{flag}: not a flag"))?;
            if seen.iter().any(|(n, _)| n == name) {
                return Err(format!("{flag} given twice"));
            }
            seen.push((name, value.as_str()));
        }
        let get = |name: &str| seen.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let path = |name: &str, default: Option<&str>| {
            let v = get(name).or(default).ok_or(format!("{name} is needed"))?;
            let p = PathBuf::from(v);
            if p.is_absolute() {
                Ok(p)
            } else {
                Err(format!("{name} {v}: an absolute path"))
            }
        };
        let vm_driver = get("--vm-driver").ok_or("--vm-driver is needed")?;
        let vm_driver =
            (vm_driver.parse()).map_err(|_| format!("--vm-driver {vm_driver}: a uid"))?;
        let namespace = get("--namespace").unwrap_or(NAMESPACE).to_owned();
        let ok = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
        if namespace.is_empty() || namespace.len() > 128 || !namespace.bytes().all(ok) {
            return Err(format!("--namespace {namespace}: not a namespace"));
        }
        Ok(Self {
            state: path("--state", None)?,
            vm_driver,
            attach: path("--attach", Some(crate::disks::ATTACH))?,
            disks: path("--disks", Some(crate::disks::DISKS))?,
            namespace,
            trust: get("--trust").map(|_| path("--trust", None)).transpose()?,
        })
    }
}

#[cfg(test)]
mod tests;
