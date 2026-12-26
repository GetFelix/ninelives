//! The control plane on this machine, for the tenant's rules, over mutual TLS.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use felixd_core::revocations::{Assignment, Grant};
use nl_machine_felix::Felix;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::de::DeserializeOwned;

use crate::config::Config;
use crate::files::{certificates, private_key};
use crate::rules::Rules;

/// For each read and write. The control plane is on this machine.
const WITHIN: Duration = Duration::from_secs(5);
/// Rules of a very large tenant.
const MAX_ANSWER: usize = 32 << 20;

#[derive(Debug, Clone)]
pub struct Control {
    address: SocketAddr,
    node: String,
    tenant: String,
    namespace: String,
    roots: PathBuf,
    identity: Option<(PathBuf, PathBuf)>,
    token: PathBuf,
}

impl Control {
    pub fn new(config: &Config) -> Control {
        let Felix {
            tenant,
            namespace,
            identity,
            ..
        } = &config.felix;
        Control {
            address: config.control,
            node: config.node.clone(),
            tenant: tenant.clone(),
            namespace: namespace.clone(),
            roots: config.trust.join("cluster.pem"),
            identity: identity.clone(),
            token: config.certificates.join("control.jwt"),
        }
    }

    /// The rules as they are now. Assignments are read after the rules, so
    /// one that was given together with a new role is not missed.
    pub async fn rules(&self) -> Result<Rules> {
        let asked = self.clone();
        let read = tokio::task::spawn_blocking(move || {
            let tls = asked.tls()?;
            let grants: Vec<Grant> = asked.get(&tls, "policies")?;
            let assignments: Vec<Assignment> = asked.get(&tls, "groupings")?;
            let rules = Rules::new(&asked.tenant, &asked.namespace, &grants, &assignments);
            // Neither one that was taken out nor one that sees only a part of
            // the rules may go by them.
            let is_core = rules.cores().contains(&asked.node);
            ensure!(is_core, "its rules don't name {} as core", asked.node);
            Ok(rules)
        });
        let rules = read.await?;
        rules.with_context(|| format!("the control plane at {}", self.address))
    }

    /// Reads the files again, since the certificate is a day's.
    fn tls(&self) -> Result<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        for root in certificates(&self.roots)? {
            roots.add(root)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots);
        let config = match &self.identity {
            Some((cert, key)) => {
                config.with_client_auth_cert(certificates(cert)?, private_key(key)?.into())?
            }
            None => config.with_no_client_auth(),
        };
        Ok(Arc::new(config))
    }

    fn get<T: DeserializeOwned>(&self, tls: &Arc<ClientConfig>, what: &str) -> Result<T> {
        let token = read_token(&self.token)?;
        let request = format!(
            "GET /v1/tenants/{}/rbac/{what} HTTP/1.1\r\nHost: {}\r\n\
             Authorization: Bearer {token}\r\nAccept: application/json\r\n\
             Connection: close\r\n\r\n",
            self.tenant, self.address
        );
        let tcp = TcpStream::connect_timeout(&self.address, WITHIN)?;
        tcp.set_read_timeout(Some(WITHIN))?;
        tcp.set_write_timeout(Some(WITHIN))?;
        let name = ServerName::from(self.address.ip());
        let mut stream = StreamOwned::new(ClientConnection::new(Arc::clone(tls), name)?, tcp);
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let mut answer = Vec::new();
        let most = u64::try_from(MAX_ANSWER)?;
        match (&mut stream).take(most).read_to_end(&mut answer) {
            // The length in its head says whether it is whole.
            Err(why) if why.kind() != ErrorKind::UnexpectedEof => return Err(why.into()),
            _ => {}
        }
        stream.conn.send_close_notify();
        let _ = stream.flush();
        serde_json::from_slice(body(&answer)?).with_context(|| format!("its {what}"))
    }
}

fn read_token(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let token = text.trim();
    // It goes into the head of a request.
    let fits = !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic());
    if !fits {
        bail!("{} holds no token", path.display());
    }
    Ok(token.to_owned())
}

/// The body of a whole answer that says yes.
fn body(answer: &[u8]) -> Result<&[u8]> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, rest) = end
        .and_then(|end| answer.split_at_checked(end))
        .context("its answer has no end to the head")?;
    let head = std::str::from_utf8(head).context("the head of its answer")?;
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|line| line.split(' ').nth(1));
    let body = rest.get(4..).unwrap_or_default();
    if status != Some("200") {
        bail!("it answered {}", status.unwrap_or("nothing"));
    }
    let length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, length)| length.trim().parse::<usize>().ok());
    if length != Some(body.len()) {
        bail!("its answer was cut off");
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
