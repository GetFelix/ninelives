//! `nl-web`: the open addresses on the web, pieces 1 and 2 of the gateway
//! (#548): no sign-in (`anyone`), a certificate per host name from
//! `nl-web-certs`' directory, files from a site's tar, and calls to programs
//! on the log with their answers. Which addresses are open, admission's
//! decisions say (`ninelives:web/open@1` and `web/close@1`).
//!
//! `nl-web <config.json>`.
#![deny(unsafe_code)]

mod certificates;
mod config;
mod felix;
mod follow;

use std::io;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use nl_web::certs::kept::Kept;
use nl_web::serve::Gateway;
use rustls::ServerConnection;

/// Connections at once. Past it a new one is closed at once.
const CONNECTIONS: usize = 1024;

/// How long a connection may send nothing, or a browser may take to read.
const IDLE: Duration = Duration::from_secs(10);

/// What the service has to say, on its standard error, which the machine's
/// journal keeps.
#[allow(clippy::print_stderr)]
pub(crate) fn say(what: &str) {
    eprintln!("nl-web: {what}");
}

fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .context("usage: nl-web <config.json>")?;
    let config = config::Config::read(std::path::Path::new(&path))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("a runtime for the Felix client")?;
    let log = felix::Felix::connect(&runtime, &config.felix)?;
    let log: &'static felix::Felix = Box::leak(Box::new(log));
    let gateway: &'static Gateway<'static, felix::Felix> = Box::leak(Box::new(Gateway::new(log)));
    let sites = config.sites.clone();
    std::thread::spawn(move || follow::follow(log, gateway, &sites));
    let tls = Arc::new(tls(config.certificates.clone(), gateway)?);
    let listener = TcpListener::bind(&config.listen)
        .with_context(|| format!("listening on {}", config.listen))?;
    let open: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if open.fetch_add(1, Ordering::AcqRel) >= CONNECTIONS {
            open.fetch_sub(1, Ordering::AcqRel);
            drop(stream);
            continue;
        }
        let tls = Arc::clone(&tls);
        std::thread::spawn(move || {
            let _ = connection(gateway, tls, stream);
            open.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}

/// TLS 1.3 and 1.2 with the certificate of the name asked for.
fn tls(
    directory: std::path::PathBuf,
    gateway: &'static Gateway<'static, felix::Felix>,
) -> Result<rustls::ServerConfig> {
    // ring, as the join: the provider rustls means for ring is the one the
    // join and the issuer use.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certificates =
        certificates::Certificates::new(Kept::at(directory), Arc::clone(&provider), |host| {
            gateway.is_open(host)
        });
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(certificates));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn connection(
    gateway: &Gateway<'_, felix::Felix>,
    tls: Arc<rustls::ServerConfig>,
    stream: TcpStream,
) -> io::Result<()> {
    stream.set_read_timeout(Some(IDLE))?;
    stream.set_write_timeout(Some(IDLE))?;
    let client = stream.peer_addr()?.ip();
    let server = ServerConnection::new(tls).map_err(io::Error::other)?;
    let mut tls = rustls::StreamOwned::new(server, stream);
    gateway.serve(&mut tls, client)?;
    tls.conn.send_close_notify();
    let _ = tls.conn.complete_io(&mut tls.sock);
    Ok(())
}
