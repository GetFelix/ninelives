//! The S3 transport: one HTTPS connection per request, verified against
//! the CA certificates the machine's config names (vm-backup.md, S18).
//!
//! A connection per request keeps it simple; a backup's requests are 4 MiB
//! chunks, so the handshake is a small part of each. An image comes over one
//! ([`open`]), since its link may expire before the last of its bytes. The caller gives the
//! time a request must be over by, and the most bytes its answer's body may
//! have.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::http::{self, Response};
use crate::s3::{Endpoint, Method, Request};

/// How long a connect may take, to each address.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one read or write may wait, inside the request's deadline.
pub const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Why a request got no answer.
#[derive(Debug)]
pub enum TransportError {
    /// The CA file held no certificate, or one rustls refused.
    Roots,
    /// The host is not a DNS name or address TLS takes.
    Name,
    /// No address of the host accepted a connection.
    Connect(io::Error),
    /// The handshake, a read or a write failed, a timeout included.
    Io(io::Error),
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
        Self::add(&mut roots, pem)?;
        if roots.is_empty() {
            return Err(TransportError::Roots);
        }
        Self::trusting(roots)
    }

    /// The public certificate authorities, and with them those in `pem`.
    #[cfg(feature = "host")]
    pub fn public_and(pem: &[u8]) -> Result<Self, TransportError> {
        let public = webpki_roots::TLS_SERVER_ROOTS.iter().cloned();
        let mut roots = RootCertStore::from_iter(public);
        Self::add(&mut roots, pem)?;
        Self::trusting(roots)
    }

    fn add(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), TransportError> {
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|_| TransportError::Roots)?;
            roots.add(cert).map_err(|_| TransportError::Roots)?;
        }
        Ok(())
    }

    fn trusting(roots: RootCertStore) -> Result<Self, TransportError> {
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

/// A connection whose every read and write ends by `until`. The timeouts
/// alone would let a store that takes or sends a byte a minute hold a
/// request open for as long as it likes, past the deadline of the backup or
/// collection it belongs to (vm-backup.md, B7).
struct Timed {
    tcp: TcpStream,
    until: Instant,
}

/// What is left until `until`, at most `most`, or `TimedOut`.
fn left(until: Instant, most: Duration) -> io::Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(left.min(most))
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let wait = left(self.until, IO_TIMEOUT)?;
        self.tcp.set_read_timeout(Some(wait))?;
        self.tcp.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let wait = left(self.until, IO_TIMEOUT)?;
        self.tcp.set_write_timeout(Some(wait))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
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
/// body at most `max_body` bytes, all before `until`. Looking the host up
/// comes on top, bounded by the resolver's own timeouts.
///
/// An error does not say the request had no effect: the store may have
/// acted on it and its answer been lost. Nor does a failed write say why: a
/// store that refuses a request and closes before it has the whole body
/// resets the connection, and its answer goes with it.
pub fn send(
    tls: &Tls,
    endpoint: &Endpoint,
    request: &Request,
    body: &[u8],
    max_body: usize,
    until: Instant,
) -> Result<Response, TransportError> {
    let mut stream = ask(tls, endpoint, request, body, until)?;
    read_response(&mut stream, request, max_body)
}

type Stream = StreamOwned<ClientConnection, Timed>;

/// Connects and sends the request.
fn ask(
    tls: &Tls,
    endpoint: &Endpoint,
    request: &Request,
    body: &[u8],
    until: Instant,
) -> Result<Stream, TransportError> {
    let host = endpoint.host.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_owned()).map_err(|_| TransportError::Name)?;
    let mut last = None;
    let mut tcp = None;
    for address in addresses(endpoint)? {
        let wait = left(until, CONNECT_TIMEOUT).map_err(TransportError::Connect)?;
        match TcpStream::connect_timeout(&address, wait) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        TransportError::Connect(last.unwrap_or_else(|| io::Error::from(io::ErrorKind::NotFound)))
    })?;
    tcp.set_nodelay(true).map_err(TransportError::Io)?;
    let conn = ClientConnection::new(Arc::clone(&tls.config), name)
        .map_err(|e| TransportError::Io(io::Error::other(e)))?;
    let mut stream = StreamOwned::new(conn, Timed { tcp, until });
    stream
        .write_all(request.http_head().as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(TransportError::Io)?;
    Ok(stream)
}

/// A response whose body is read as it comes, for one too long to hold.
pub struct Reading {
    pub status: u16,
    /// How much of the body is still to come.
    left: u64,
    /// What came with the head.
    first: io::Cursor<Vec<u8>>,
    stream: Stream,
}

/// Sends a signed `request` without a body and reads the head of its answer,
/// whose body is the caller's to read before `until`. It has to say how long
/// it is.
pub fn open(
    tls: &Tls,
    endpoint: &Endpoint,
    request: &Request,
    until: Instant,
) -> Result<Reading, TransportError> {
    let mut stream = ask(tls, endpoint, request, &[], until)?;
    let mut buf = Vec::new();
    let mut piece = vec![0u8; 64 * 1024];
    let ((status, headers), at) = loop {
        if let Some(head) = http::head(&buf).map_err(TransportError::Http)? {
            break head;
        }
        let n = more(&mut stream, &mut piece)?;
        buf.extend_from_slice(piece.get(..n).unwrap_or_default());
    };
    let coded = headers.iter().any(|(k, _)| k == "transfer-encoding");
    let mut lengths = headers.iter().filter(|(k, _)| k == "content-length");
    let left = match (lengths.next(), lengths.next()) {
        (Some((_, n)), None) if !coded && n.bytes().all(|b| b.is_ascii_digit()) => n.parse().ok(),
        _ => None,
    };
    Ok(Reading {
        status,
        left: left.ok_or(TransportError::Http(http::HttpError::Framing))?,
        first: io::Cursor::new(buf.split_off(at.min(buf.len()))),
        stream,
    })
}

impl Reading {
    /// The next `n` bytes of the body.
    pub fn next(&mut self, n: usize) -> Result<Vec<u8>, TransportError> {
        self.left = u64::try_from(n)
            .ok()
            .and_then(|n| self.left.checked_sub(n))
            .ok_or(TransportError::Cut)?;
        let mut out = vec![0; n];
        let mut body = Read::by_ref(&mut self.first).chain(&mut self.stream);
        match body.read_exact(&mut out) {
            Ok(()) => Ok(out),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(TransportError::Cut),
            Err(e) => Err(TransportError::Io(e)),
        }
    }
}

fn read_response(
    stream: &mut impl Read,
    request: &Request,
    max_body: usize,
) -> Result<Response, TransportError> {
    let no_body = request.method == Method::Head;
    let most = http::max_response(max_body);
    let mut buf = Vec::new();
    let mut piece = vec![0u8; 64 * 1024];
    loop {
        if let Some(response) =
            http::parse(&buf, no_body, max_body).map_err(TransportError::Http)?
        {
            return Ok(response);
        }
        if buf.len() > most {
            return Err(TransportError::Http(http::HttpError::BodyTooLong));
        }
        let n = more(stream, &mut piece)?;
        buf.extend_from_slice(piece.get(..n).unwrap_or_default());
    }
}

/// Reads on, where the response isn't whole yet.
fn more(stream: &mut impl Read, piece: &mut [u8]) -> Result<usize, TransportError> {
    match stream.read(piece) {
        Ok(0) => Err(TransportError::Cut),
        Ok(n) => Ok(n),
        // A peer that closes without close_notify.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(TransportError::Cut),
        Err(e) => Err(TransportError::Io(e)),
    }
}
