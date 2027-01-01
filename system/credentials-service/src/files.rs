//! What is on the disk: the certificates and roots that others put there, and
//! the book and the sealing key, which are this service's own.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use nl_credentials::cert::{Root, Signer};
use nl_credentials::sealed::SealingKey;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use crate::config::Config;
use crate::desk::Roots;

const BOOK: &str = "book";
const SEALING_KEY: &str = "sealing.key";

pub struct Files {
    certificates: PathBuf,
    trust: PathBuf,
    state: PathBuf,
    initial_book: Option<PathBuf>,
}

/// The certificate that this machine signs with, and the roots. The files'
/// bytes say whether they are still the same.
pub struct Identity {
    pub signer: Signer,
    pub roots: Roots,
    pub raw: Vec<Vec<u8>>,
}

impl Files {
    pub fn new(config: &Config) -> Files {
        Files {
            certificates: config.certificates.clone(),
            trust: config.trust.clone(),
            state: config.state.clone(),
            initial_book: config.initial_book.clone(),
        }
    }

    pub fn identity(&self) -> Result<Identity> {
        let cluster = certificates(&self.trust.join("cluster.pem"))?;
        let credentials = certificates(&self.trust.join("credentials.pem"))?;
        // Those that clients of the brokers chain to: the cluster's root, and
        // the People root if this cluster has one (join.md).
        let mut people = certificates(&self.trust.join("client-ca.pem"))?;
        people.retain(|cert| !cluster.contains(cert));
        let chain = certificates(&self.certificates.join("core.pem"))?;
        let key = private_key(&self.certificates.join("core.key"))?;
        let raw = [&cluster, &credentials, &people, &chain];
        let raw = raw.into_iter().flatten().map(|cert| cert.to_vec());
        let root = |certs: &[CertificateDer<'_>]| {
            let root = Root::new(certs.iter().map(|cert| cert.as_ref()));
            root.context("a root can't be used")
        };
        let signer = Signer::new(
            key.secret_pkcs8_der(),
            chain.iter().map(|cert| cert.to_vec()).collect(),
        );
        Ok(Identity {
            roots: Roots {
                people: root(&people)?,
                credentials: root(&credentials)?,
                machines: root(&cluster)?,
            },
            raw: raw.collect(),
            signer: signer.context("core.key can't be used")?,
        })
    }

    /// The key that values are sealed to for this machine, made at its first
    /// start.
    pub fn sealing_key(&self) -> Result<SealingKey> {
        let path = self.state.join(SEALING_KEY);
        let kept = read(&path)?.as_deref().and_then(SealingKey::from_bytes);
        if let Some(key) = kept {
            return Ok(key);
        }
        let key = SealingKey::generate().context("a new sealing key")?;
        self.write(SEALING_KEY, &key.to_bytes())?;
        Ok(key)
    }

    pub fn book(&self) -> Result<Option<Vec<u8>>> {
        read(&self.state.join(BOOK))
    }

    /// The operator-signed initial book given via `--initial-book`, if any.
    pub fn initial_book(&self) -> Result<Option<Vec<u8>>> {
        match &self.initial_book {
            Some(path) => std::fs::read(path)
                .map(Some)
                .with_context(|| format!("read {}", path.display())),
            None => Ok(None),
        }
    }

    /// Is on the disk when this returns.
    pub fn keep_book(&self, raw: &[u8]) -> Result<()> {
        self.write(BOOK, raw)
    }

    fn write(&self, name: &str, raw: &[u8]) -> Result<()> {
        let (path, new) = (
            self.state.join(name),
            self.state.join(format!("{name}.new")),
        );
        let written = || -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true).mode(0o600);
            let mut file = options.open(&new)?;
            file.write_all(raw)?;
            file.sync_all()?;
            std::fs::rename(&new, &path)?;
            File::open(&self.state)?.sync_all()
        };
        written().with_context(|| format!("write {}", path.display()))
    }
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(why) if why.kind() == ErrorKind::NotFound => Ok(None),
        Err(why) => Err(why).with_context(|| format!("read {}", path.display())),
    }
}

/// All of a file's certificates, at least one.
pub fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path).and_then(Iterator::collect::<Result<_, _>>);
    let certs: Vec<_> = certs.with_context(|| format!("read {}", path.display()))?;
    if certs.is_empty() {
        bail!("{} holds no certificate", path.display());
    }
    Ok(certs)
}

/// Without the reason, which may quote the file.
pub fn private_key(path: &Path) -> Result<PrivatePkcs8KeyDer<'static>> {
    let key = PrivatePkcs8KeyDer::from_pem_file(path);
    key.map_err(|_| anyhow::anyhow!("{} holds no key that can be used", path.display()))
}
