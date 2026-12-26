//! The client certificate a service presents to the brokers, read again on
//! each handshake. felix-client takes only a fixed identity, read once, and
//! the certificates last a day and are renewed at half that ([renew.md]): a
//! driver or the
//! guest DHCP responder that ran longer reconnected with an expired one and
//! was refused until the init restarted it. So the QUIC config is built here,
//! as felixd's agent builds its own (crates/agent/src/tls.rs), with a
//! resolver that reads the files again.
//!
//! A read that fails, or finds a key that does not match the certificate (a
//! renewal caught between its two writes), keeps the last good pair and is
//! tried again at the next handshake. A connection that is open keeps the
//! certificate it was opened with, and no TLS session made with an older
//! certificate is resumed: a resumed handshake shows the broker none.
//!
//! [renew.md]: ../../../../docs/components/renew.md

#[cfg(test)]
mod tests;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, ensure};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, ResolvesClientCert, Resumption,
    Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, RootCertStore, SignatureScheme};

/// A certificate and key, read from PEM files and read again on use.
/// `Debug` names the files and nothing in them.
#[derive(Clone)]
pub struct ClientCert(Arc<Files>);

struct Files {
    cert: PathBuf,
    key: PathBuf,
    last: Mutex<Arc<Loaded>>,
}

/// One good read of the pair.
struct Loaded {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    certified: Arc<CertifiedKey>,
}

impl ClientCert {
    /// The chain in `cert` and the key in `key`. Both must be readable now,
    /// and the key must be the first certificate's.
    pub fn from_files(cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Result<ClientCert> {
        let (cert, key) = (cert.into(), key.into());
        let (cert_pem, key_pem) = read_pair(&cert, &key)?;
        let loaded = load(&cert, &key, cert_pem, key_pem)?;
        Ok(ClientCert(Arc::new(Files {
            cert,
            key,
            last: Mutex::new(Arc::new(loaded)),
        })))
    }

    /// The pair to present now: the files as they are, or the last good pair
    /// if they can't be read or don't match.
    fn current(&self) -> Arc<Loaded> {
        let files = &*self.0;
        let mut last = files.last.lock().unwrap_or_else(|e| e.into_inner());
        let read = read_pair(&files.cert, &files.key).and_then(|(cert_pem, key_pem)| {
            if cert_pem == last.cert_pem && key_pem == last.key_pem {
                return Ok(None);
            }
            load(&files.cert, &files.key, cert_pem, key_pem).map(Some)
        });
        match read {
            Ok(None) => {}
            Ok(Some(loaded)) => {
                tracing::info!(cert = %files.cert.display(), "the certificate changed; presenting the new one");
                *last = Arc::new(loaded);
            }
            // The files and the failure, never what is in them.
            Err(e) => tracing::warn!(
                cert = %files.cert.display(),
                key = %files.key.display(),
                "the certificate wasn't read; keeping the last one: {e:#}"
            ),
        }
        last.clone()
    }
}

impl fmt::Debug for ClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCert")
            .field("cert", &self.0.cert)
            .field("key", &self.0.key)
            .finish()
    }
}

impl ResolvesClientCert for ClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        // Whatever the broker hints, as rustls does with a fixed certificate:
        // its refusal says more than none sent.
        Some(self.current().certified.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

fn read_pair(cert: &Path, key: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let cert_pem = std::fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
    let key_pem = std::fs::read(key).with_context(|| format!("read {}", key.display()))?;
    Ok((cert_pem, key_pem))
}

fn load(cert: &Path, key: &Path, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Result<Loaded> {
    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("read certificates from {}", cert.display()))?;
    ensure!(
        !chain.is_empty(),
        "{} holds no certificates",
        cert.display()
    );
    // Without the reason, which may quote the file: it is the key.
    let private = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| anyhow::anyhow!("{} holds no private key that reads", key.display()))?;
    let certified = CertifiedKey::from_der(chain, private, &provider()).map_err(|_| {
        anyhow::anyhow!(
            "the key in {} isn't the certificate's in {}",
            key.display(),
            cert.display()
        )
    })?;
    Ok(Loaded {
        cert_pem,
        key_pem,
        certified: Arc::new(certified),
    })
}

/// The provider felix-client builds its TLS with.
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// felix-client's broker config, TLS 1.3 on its provider, early data and the
/// `felix/1` ALPN, trusting `roots` alone and presenting `cert`.
pub fn broker_quic_config(roots: RootCertStore, cert: &ClientCert) -> Result<quinn::ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS 1.3")?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(cert.clone()));
    tls.resumption = Resumption::store(Arc::new(Tickets::new(cert.clone())));
    tls.enable_early_data = true;
    tls.alpn_protocols = vec![felix_wire::CLIENT_ALPN.to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).context("QUIC client TLS config")?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

/// As many sessions as rustls keeps by default.
const SESSIONS: usize = 256;

/// The TLS sessions that may be resumed, kept only while the certificate
/// they were made with is still the one on disk.
struct Tickets {
    cert: ClientCert,
    held: Mutex<Held>,
}

struct Held {
    made_with: Arc<Loaded>,
    sessions: Arc<ClientSessionMemoryCache>,
}

impl Tickets {
    fn new(cert: ClientCert) -> Tickets {
        let made_with = cert.current();
        Tickets {
            cert,
            held: Mutex::new(Held {
                made_with,
                sessions: Arc::new(ClientSessionMemoryCache::new(SESSIONS)),
            }),
        }
    }

    /// The sessions as they are, with no look at the files.
    fn sessions(&self) -> Arc<ClientSessionMemoryCache> {
        let held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        held.sessions.clone()
    }

    /// The sessions, dropped first if the certificate on disk changed since
    /// they were made.
    fn sessions_for_current(&self) -> Arc<ClientSessionMemoryCache> {
        let now = self.cert.current();
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if !Arc::ptr_eq(&held.made_with, &now) {
            *held = Held {
                made_with: now,
                sessions: Arc::new(ClientSessionMemoryCache::new(SESSIONS)),
            };
        }
        held.sessions.clone()
    }
}

impl fmt::Debug for Tickets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tickets").field("cert", &self.cert).finish()
    }
}

impl ClientSessionStore for Tickets {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.sessions().set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.sessions().kx_hint(server_name)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.sessions().set_tls12_session(server_name, value);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        // Only TLS 1.3 is offered; checked all the same.
        self.sessions_for_current().tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.sessions().remove_tls12_session(server_name);
    }

    /// Stored with no look: a ticket from a handshake made before a renewal
    /// lands in sessions that the next take drops.
    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.sessions().insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.sessions_for_current().take_tls13_ticket(server_name)
    }
}
