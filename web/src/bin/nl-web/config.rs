//! What `nl-web` is set up with: one JSON file.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use nl_web::call::{Address, BODY, BY_S, MOST_BODY, Route};
use nl_web::host;
use nl_web::site::Site;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// Where to listen, such as `0.0.0.0:443`.
    pub(crate) listen: String,
    pub(crate) host: String,
    #[serde(default)]
    pub(crate) calls: Vec<Call>,
    /// Headers passed on beside the ones every call has.
    #[serde(default)]
    pub(crate) headers: Vec<String>,
    #[serde(default)]
    pub(crate) by_s: Option<u64>,
    #[serde(default)]
    pub(crate) body_kib: Option<u64>,
    /// A site's tar, whose files are served where no call is.
    #[serde(default)]
    pub(crate) site: Option<PathBuf>,
    /// The certificate, those above it, and its key, in PEM.
    pub(crate) certificate: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) felix: Felix,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Call {
    pub(crate) path: String,
    pub(crate) to: String,
    pub(crate) what: String,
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
    pub(crate) namespace: String,
    /// The gateway's principal as the broker records it, under which its
    /// answers are kept.
    pub(crate) principal: String,
}

impl Config {
    pub(crate) fn read(path: &Path) -> Result<Config> {
        let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&text).with_context(|| format!("{} isn't a config", path.display()))
    }

    pub(crate) fn address(&self) -> Result<Address> {
        ensure!(host::valid(&self.host), "{} isn't a host name", self.host);
        let mut calls = Vec::new();
        for call in &self.calls {
            let fits = call.path == "/" || (call.path.starts_with('/') && call.path.ends_with('/'));
            ensure!(fits, "a call's path begins and ends with /: {}", call.path);
            ensure!(
                !call.to.is_empty()
                    && call
                        .to
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "{} isn't a workload's id",
                call.to
            );
            calls.push(Route {
                path: call.path.clone(),
                to: call.to.clone(),
                what: call.what.clone(),
            });
        }
        let body = self.body_kib.map_or(BODY, |k| k.saturating_mul(1024));
        ensure!(
            body <= MOST_BODY,
            "a body is at most {} KiB",
            MOST_BODY / 1024
        );
        let by_s = self.by_s.unwrap_or(BY_S);
        ensure!((1..=BY_S).contains(&by_s), "by_s is 1 to {BY_S}");
        for name in &self.headers {
            ensure!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{name} isn't a header name in lower case"
            );
        }
        Ok(Address {
            host: self.host.clone(),
            calls,
            headers: self.headers.clone(),
            by_s,
            body,
        })
    }

    pub(crate) fn site(&self) -> Result<Option<Site>> {
        let Some(path) = &self.site else {
            return Ok(None);
        };
        let tar = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        match Site::read(&tar) {
            Ok(site) => Ok(Some(site)),
            Err(why) => bail!("{} isn't a site: {why:?}", path.display()),
        }
    }

    pub(crate) fn tls(&self) -> Result<rustls::ServerConfig> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&self.certificate)
            .with_context(|| format!("reading {}", self.certificate.display()))?
            .collect::<Result<_, _>>()
            .with_context(|| format!("{} isn't PEM", self.certificate.display()))?;
        ensure!(
            !chain.is_empty(),
            "{} holds no certificate",
            self.certificate.display()
        );
        let key = PrivateKeyDer::from_pem_file(&self.key)
            .with_context(|| format!("{} holds no key", self.key.display()))?;
        // ring, as the join: the provider rustls means for ring is the one
        // the join and the issuer use.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .context("the certificate and its key")?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}
