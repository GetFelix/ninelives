//! Keys and certificates on the machine's disk, in one directory:
//!
//! - `account-<hash of the directory's address>.key`, one for each authority;
//! - `<host>.pem`, a certificate, those above it and its key, in one file, so
//!   that a reader never has a certificate with another one's key.
//!
//! A file is replaced whole: written beside, synced, renamed, and the rename
//! synced. `nl-web` reads them through its group and can't write.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use ninelives_join::pem;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::chain::{self, Facts};
use super::key::Key;
use super::{Error, shown};
use crate::host;

#[derive(Debug, Clone)]
pub struct Kept {
    at: PathBuf,
}

/// A certificate with its key.
#[derive(Debug)]
pub struct Certificate {
    pub chain: Vec<Vec<u8>>,
    pub key: Key,
}

impl Kept {
    pub fn at(directory: impl Into<PathBuf>) -> Kept {
        Kept {
            at: directory.into(),
        }
    }

    /// This machine's key with an authority, made and kept the first time.
    pub fn account(&self, directory: &str) -> Result<Key, Error> {
        let mut name = String::from("account-");
        for byte in Sha256::digest(directory).iter().take(8) {
            name.push_str(&format!("{byte:02x}"));
        }
        name.push_str(".key");
        match self.read(&name)? {
            Some(bytes) => key(&bytes),
            None => {
                let key = Key::make()?;
                let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(key.pkcs8().len())));
                pem::push(&mut text, pem::PRIVATE_KEY, key.pkcs8());
                // The certificate files' reader has no use for it.
                self.write(&name, &text, 0o600)?;
                Ok(key)
            }
        }
    }

    pub fn put(&self, host: &str, certificate: &Certificate) -> Result<(), Error> {
        let name = file(host)?;
        let key = certificate.key.pkcs8().len();
        let certificates = certificate.chain.iter().map(Vec::len);
        let room = certificates.chain([key]).map(pem::capacity).sum();
        let mut text = Zeroizing::new(Vec::with_capacity(room));
        for one in &certificate.chain {
            pem::push(&mut text, pem::CERTIFICATE, one);
        }
        pem::push(&mut text, pem::PRIVATE_KEY, certificate.key.pkcs8());
        self.write(&name, &text, 0o640)
    }

    /// The certificate for `host`, checked again as when it came, or `None` if
    /// there is none. One that no longer passes is an error, and the caller
    /// gets a new one.
    pub fn get(&self, host: &str, now: u64) -> Result<Option<(Certificate, Facts)>, Error> {
        let Some(text) = self.read(&file(host)?)? else {
            return Ok(None);
        };
        let at = text
            .windows(KEY.len())
            .position(|w| w == KEY)
            .ok_or(Error::Certificate("its file has no key"))?;
        let (certificates, private) = text.split_at_checked(at).unwrap_or_default();
        let certificate = Certificate {
            chain: chain::read(certificates)?,
            key: key(private)?,
        };
        let facts = chain::check(&certificate.chain, host, &certificate.key.spki(), now)?;
        Ok(Some((certificate, facts)))
    }

    /// Forgets the certificate and key of an address that was closed.
    pub fn remove(&self, host: &str) -> Result<(), Error> {
        match fs::remove_file(self.at.join(file(host)?)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(disk(&e)),
            _ => Ok(()),
        }
    }

    fn read(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        match fs::read(self.at.join(name)) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(disk(&e)),
        }
    }

    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> Result<(), Error> {
        let beside = self.at.join(format!(".{name}.new"));
        let written = || -> io::Result<()> {
            // Left from a crash, perhaps with another mode.
            match fs::remove_file(&beside) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&beside)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&beside, self.at.join(name))?;
            File::open(&self.at)?.sync_all()
        };
        written().map_err(|e| disk(&e))
    }
}

const KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----";
const KEY_END: &[u8] = b"-----END PRIVATE KEY-----";

fn key(text: &[u8]) -> Result<Key, Error> {
    let body = text
        .trim_ascii()
        .strip_prefix(KEY)
        .and_then(|rest| rest.strip_suffix(KEY_END))
        .and_then(|body| std::str::from_utf8(body).ok())
        .and_then(chain::base64)
        .map(Zeroizing::new)
        .ok_or(Error::Machine("a kept key can't be read".into()))?;
    Key::from_pkcs8(&body)
}

fn file(host: &str) -> Result<String, Error> {
    if !host::valid(host) {
        return Err(Error::Machine(format!("{} is no host name", shown(host))));
    }
    Ok(format!("{host}.pem"))
}

fn disk(error: &io::Error) -> Error {
    Error::Machine(format!("the certificates' directory: {error}"))
}
