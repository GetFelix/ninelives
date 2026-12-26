//! The control plane, where the proxy makes the streams of its machine's VMs
//! (vm-console.md, "Who makes the streams"). It may make streams in the
//! consoles' namespace and do nothing else: not read, change or delete one.
//!
//! One HTTPS/1.1 request per connection, TLS 1.3, the server checked against
//! the cluster's root, the proxy's certificate and its control plane token.
//! Each is read again for each request: the token lives for minutes.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nl_driver_host::felix::tls::ClientCert;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::program::Settings;

/// For the connection, and for each read and write.
const WITHIN: Duration = Duration::from_secs(10);

/// The most of an answer that is read. It is the stream as it was made.
const MAX_ANSWER: u64 = 64 << 10;

/// A stream as a VM's `in` and `out` are: in memory, since a console is for
/// whoever looks at it now.
fn body(stream: &str) -> String {
    format!(
        r#"{{"stream":"{stream}","kind":"Stream","shards":1,"replication_factor":1,"retention":{{"max_age_seconds":null,"max_size_bytes":null}},"consistency":"Leader","delivery":"AtLeastOnce","durable":false}}"#
    )
}

/// Makes streams in one namespace. Its calls block.
pub(crate) struct Streams {
    host: String,
    port: u16,
    path: String,
    ca_file: PathBuf,
    identity: Option<(PathBuf, PathBuf)>,
    token_file: PathBuf,
}

impl Streams {
    pub(crate) fn new(settings: &Settings, namespace: &str) -> Self {
        let (host, port) = settings.control_plane.clone();
        Self {
            host,
            port,
            path: format!(
                "/v1/tenants/{}/namespaces/{namespace}/streams",
                settings.tenant
            ),
            ca_file: settings.ca_file.clone(),
            identity: settings.identity.clone(),
            token_file: settings.control_token_file.clone(),
        }
    }

    /// Makes `stream`, or finds it as it would have made it.
    pub(crate) fn make(&self, stream: &str) -> Result<(), String> {
        let answer = self
            .post(&body(stream))
            .map_err(|e| format!("making {stream} at the control plane: {e:#}"))?;
        match status(&answer) {
            Some(200 | 201) => Ok(()),
            Some(409) => Err(format!("{stream} is there, but not as a console's stream")),
            Some(code @ (401 | 403)) => Err(format!(
                "the control plane refused to make {stream} ({code}): it takes stream.create \
                 over the namespace"
            )),
            Some(code) => Err(format!(
                "the control plane answered {code} to making {stream}"
            )),
            None => Err(format!(
                "the control plane's answer to making {stream} is not HTTP"
            )),
        }
    }

    fn request(&self, token: &str, body: &str) -> String {
        let host = match self.host.contains(':') {
            true => format!("[{}]", self.host),
            false => self.host.clone(),
        };
        format!(
            "POST {} HTTP/1.1\r\nHost: {host}:{}\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            self.path,
            self.port,
            body.len()
        )
    }

    fn post(&self, body: &str) -> anyhow::Result<Vec<u8>> {
        let request = self.request(&read_token(&self.token_file)?, body);
        let tcp = self.connect()?;
        tcp.set_read_timeout(Some(WITHIN))?;
        tcp.set_write_timeout(Some(WITHIN))?;
        let name = match self.host.parse::<IpAddr>() {
            Ok(ip) => ServerName::from(ip),
            Err(_) => ServerName::try_from(self.host.clone())?,
        };
        let client = ClientConnection::new(self.tls()?, name)?;
        let mut stream = StreamOwned::new(client, tcp);
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let mut answer = Vec::new();
        match (&mut stream).take(MAX_ANSWER).read_to_end(&mut answer) {
            // A server that closes without a close_notify has still answered.
            Err(why) if why.kind() != ErrorKind::UnexpectedEof => Err(why.into()),
            _ => Ok(answer),
        }
    }

    /// The first of the host's addresses that answers.
    fn connect(&self) -> anyhow::Result<TcpStream> {
        let mut last = anyhow::anyhow!("{} has no address", self.host);
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, WITHIN) {
                Ok(tcp) => return Ok(tcp),
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }

    fn tls(&self) -> anyhow::Result<Arc<ClientConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(felix_client::root_store_from_pem_file(&self.ca_file)?);
        Ok(Arc::new(match &self.identity {
            Some((cert, key)) => {
                let cert = ClientCert::from_files(cert, key)?;
                config.with_client_cert_resolver(Arc::new(cert))
            }
            None => config.with_no_client_auth(),
        }))
    }
}

/// The one token in `path`, trimmed. It goes into the head of a request.
fn read_token(path: &Path) -> anyhow::Result<String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let token = text.trim();
    anyhow::ensure!(
        !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
        "{} holds no token",
        path.display()
    );
    Ok(token.to_owned())
}

/// The status of an HTTP/1.1 answer.
fn status(answer: &[u8]) -> Option<u16> {
    let line = answer.split(|b| *b == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    line.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
}

#[cfg(test)]
mod tests;
