//! The certificate a browser gets: the one `nl-web-certs` keeps for the name
//! it asked for, and only for a name that is open now. A name with none, or
//! whose certificate no longer passes, gets no TLS at all.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nl_web::certs::kept::Kept;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// How long a certificate read from disk is used before it is read again, so
/// a renewal is taken up without a restart.
const FRESH: Duration = Duration::from_secs(60);

pub(crate) struct Certificates {
    kept: Kept,
    provider: Arc<CryptoProvider>,
    is_open: Box<dyn Fn(&str) -> bool + Send + Sync>,
    read: Mutex<HashMap<String, (Arc<CertifiedKey>, Instant)>>,
}

impl fmt::Debug for Certificates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificates").finish_non_exhaustive()
    }
}

impl Certificates {
    pub(crate) fn new(
        kept: Kept,
        provider: Arc<CryptoProvider>,
        is_open: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Certificates {
        Certificates {
            kept,
            provider,
            is_open: Box::new(is_open),
            read: Mutex::new(HashMap::new()),
        }
    }

    fn load(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (certificate, _) = self.kept.get(host, now).ok()??;
        let chain = certificate
            .chain
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let pkcs8 = PrivatePkcs8KeyDer::from(certificate.key.pkcs8().to_vec());
        let key = self
            .provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(pkcs8))
            .ok()?;
        Some(Arc::new(CertifiedKey::new(chain, key)))
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?;
        if !(self.is_open)(host) {
            return None;
        }
        let mut read = self.read.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((key, at)) = read.get(host)
            && at.elapsed() < FRESH
        {
            return Some(Arc::clone(key));
        }
        // Read outside nothing else: one file, under the lock, so a burst of
        // handshakes for a new name reads it once.
        match self.load(host) {
            Some(key) => {
                read.insert(host.to_owned(), (Arc::clone(&key), Instant::now()));
                Some(key)
            }
            None => {
                read.remove(host);
                None
            }
        }
    }
}
