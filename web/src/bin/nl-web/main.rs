//! `nl-web`: one open address on the web, piece 1 of the gateway (#548): no
//! sign-in (`anyone`), a certificate from a file, files from a site's tar,
//! and calls to programs on the log with their answers.
//!
//! `nl-web <config.json>`. The certificate is read once at start; renewal
//! (`nl-web-certs`) and more addresses come with later pieces.
#![deny(unsafe_code)]

mod config;
mod felix;

use std::io;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use nl_web::serve::Gateway;
use rustls::ServerConnection;

/// Connections at once. Past it a new one is closed at once.
const CONNECTIONS: usize = 1024;

/// How long a connection may send nothing, or a browser may take to read.
const IDLE: Duration = Duration::from_secs(10);

fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .context("usage: nl-web <config.json>")?;
    let config = config::Config::read(std::path::Path::new(&path))?;
    let tls = Arc::new(config.tls()?);
    let site = config.site()?;
    let address = config.address()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("a runtime for the Felix client")?;
    let log = felix::Felix::connect(&runtime, &config.felix)?;
    let log: &'static felix::Felix = Box::leak(Box::new(log));
    let gateway: &'static Gateway<'static, felix::Felix> =
        Box::leak(Box::new(Gateway::new(address, site, log)));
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
