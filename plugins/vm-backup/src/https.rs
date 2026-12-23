//! The S3 transport: one HTTPS connection per request, verified against
//! the CA certificates the machine's config names (vm-backup.md, S18).
//!
//! A connection per request keeps it simple; a backup's requests are 4 MiB
//! chunks, so the handshake is a small part of each. Every read and write
//! has a timeout, and an answer's body is bounded by the caller.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::http::{self, Response};
use crate::s3::{Endpoint, Method, Request};

/// How long a connect may take, to each address.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one read or write may wait.
pub const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a request got no answer.
#[derive(Debug)]
pub enum TransportError {
    /// The CA file held no certificate, or one rustls refused.
    Roots,
    /// The host is not a DNS name or address TLS takes.
    Name,
    /// No address of the host accepted a connection.
    Connect(std::io::Error),
    /// The handshake, a read or a write failed, a timeout included.
    Io(std::io::Error),
    /// The connection ended before a whole response.
    Cut,
    /// The bytes are not a response.
    Http(http::HttpError),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Roots => f.write_str("no usable CA certificate"),
            Self::Name => f.write_str("host is not a TLS server name"),
            Self::Connect(e) => write!(f, "connect: {e}"),
            Self::Io(e) => write!(f, "TLS: {e}"),
            Self::Cut => f.write_str("connection ended before the whole response"),
            Self::Http(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// TLS settings for one endpoint: rustls on ring, TLS 1.2 and 1.3, the CA
/// certificates given and no others.
#[derive(Clone)]
pub struct Tls {
    config: Arc<ClientConfig>,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls").finish_non_exhaustive()
    }
}

impl Tls {
    /// From a PEM file's bytes: every `CERTIFICATE` in it is a root. A file
    /// with none, or with one rustls refuses, is refused whole.
    pub fn from_pem(pem: &[u8]) -> Result<Self, TransportError> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|_| TransportError::Roots)?;
            roots.add(cert).map_err(|_| TransportError::Roots)?;
        }
        if roots.is_empty() {
            return Err(TransportError::Roots);
        }
        // rustls marks ring's provider deprecated because ring has no
        // post-quantum key exchange. Classical key exchange is enough here:
        // chunks and manifests are sealed with the repository key before
        // they reach this connection, so a recording broken later shows
        // object names, sizes and an S3 signature, which expires in
        // minutes, and never a disk's bytes. aws-lc-rs would bring a
        // second crypto library and a C build, as in the join.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| TransportError::Roots)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

fn addresses(endpoint: &Endpoint) -> Result<Vec<SocketAddr>, TransportError> {
    let host = endpoint.host.trim_start_matches('[').trim_end_matches(']');
    let port = endpoint.port.unwrap_or(443);
    (host, port)
        .to_socket_addrs()
        .map(Iterator::collect)
        .map_err(TransportError::Connect)
}

/// Sends a signed `request` with `body` and reads the whole response, its
/// body at most `max_body` bytes.
pub fn send(
    tls: &Tls,
    endpoint: &Endpoint,
    request: &Request,
    body: &[u8],
    max_body: usize,
) -> Result<Response, TransportError> {
    let host = endpoint.host.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_owned()).map_err(|_| TransportError::Name)?;
    let mut last = None;
    let mut tcp = None;
    for address in addresses(endpoint)? {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        TransportError::Connect(
            last.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound)),
        )
    })?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| tcp.set_write_timeout(Some(IO_TIMEOUT)))
        .and_then(|()| tcp.set_nodelay(true))
        .map_err(TransportError::Io)?;
    let conn = ClientConnection::new(Arc::clone(&tls.config), name)
        .map_err(|e| TransportError::Io(std::io::Error::other(e)))?;
    let mut stream = StreamOwned::new(conn, tcp);
    stream
        .write_all(request.http_head().as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(TransportError::Io)?;

    let no_body = request.method == Method::Head;
    let mut buf = Vec::new();
    let mut piece = vec![0u8; 64 * 1024];
    loop {
        if let Some(response) =
            http::parse(&buf, no_body, max_body).map_err(TransportError::Http)?
        {
            return Ok(response);
        }
        let n = match stream.read(&mut piece) {
            Ok(0) => return Err(TransportError::Cut),
            Ok(n) => n,
            // A peer that closes without close_notify: the response was
            // not whole, or the parse above would have returned it.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(TransportError::Cut);
            }
            Err(e) => return Err(TransportError::Io(e)),
        };
        buf.extend_from_slice(piece.get(..n).unwrap_or_default());
    }
}
