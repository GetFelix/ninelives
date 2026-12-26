//! What `nl-web` is set up with: one JSON file. Which addresses are open is
//! not in it: admission's decisions say.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// Where to listen, such as `0.0.0.0:443`.
    pub(crate) listen: String,
    /// Where `nl-web-certs` keeps a certificate and its key for each host
    /// name, `<host>.pem`, which this service's group can read.
    pub(crate) certificates: PathBuf,
    /// Sites' tars, each `<hex of its sha256>.tar`, checked before use.
    pub(crate) sites: PathBuf,
    pub(crate) felix: Felix,
}

/// The gateway's connection to Felix, with its own token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Felix {
    /// `host:port` of each broker to start from.
    pub(crate) brokers: Vec<String>,
    pub(crate) server_name: String,
    pub(crate) ca_file: PathBuf,
    pub(crate) token_file: PathBuf,
    pub(crate) tenant: String,
    /// The namespace the apps' programs are in.
    pub(crate) namespace: String,
    /// The system namespace, where admission writes its decisions.
    pub(crate) system: String,
    /// The gateway's principal as the broker records it, under which its
    /// answers are kept.
    pub(crate) principal: String,
}

impl Config {
    pub(crate) fn read(path: &Path) -> Result<Config> {
        let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&text).with_context(|| format!("{} isn't a config", path.display()))
    }
}
