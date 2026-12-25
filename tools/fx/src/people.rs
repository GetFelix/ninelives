//! An operator's client certificate from `nl-people` (sign-in.md,
//! "Operators' certificates"; fx.md, "`fx cluster`").
//!
//! Felix's control plane and brokers take an operator's exchange, refresh
//! and calls only over a client certificate issued to their principal,
//! `op/<name>` under the cluster issuer. `nl-people`, beside the issuer,
//! signs one for the operator's own listed key on Certify: fx connects with
//! the operator's self-signed certificate, the one Admin takes, and gets a
//! certificate for that same key, for one hour.
//!
//! fx keeps it beside the tokens as `operator.pem` (the leaf, then the
//! People intermediate), 0600, and asks for a new one when the one it holds
//! has less than [`crate::tokens::MARGIN`] left, as it does for tokens.
//! Removing an operator removes them at `nl-people` too.
//!
//! A person reaches it too, with no client certificate, for Person
//! ([`PersonTls`]): an ID token from a trusted identity provider and a
//! request for their device key, answered with a People certificate for
//! their principal, 12 hours ([`crate::login`]).

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;

use ninelives_join::pem;
use ninelives_join::tls;
use ninelives_join::wire::admin::{Answer, Command};
use ninelives_join::wire::{Message, Person, Refusal};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::issuer::IssuerConn;
use crate::render::escape;
use crate::tokens::{MARGIN, Store};

/// `nl-people`'s port (sign-in.md).
pub(crate) const PORT: u16 = 7444;
/// The file fx keeps the certificate in, in the tenant's token directory.
pub(crate) const FILE: &str = "operator.pem";

/// The name on `nl-people`'s server certificate, under the issuer root.
pub(crate) fn server_name(issuer: &str) -> String {
    format!("people.{issuer}")
}

/// `nl-people`'s addresses when `--people` is not given: each issuer
/// address's host, at [`PORT`].
pub(crate) fn default_addresses(issuer: &[String]) -> Vec<String> {
    issuer
        .iter()
        .filter_map(|a| a.rsplit_once(':').map(|(host, _)| format!("{host}:{PORT}")))
        .collect()
}

/// A certificate and the intermediate it chains to, both DER.
pub(crate) type Chain = (Vec<u8>, Vec<u8>);

/// `nl-people`, as far as fx goes.
pub(crate) trait People {
    /// Certify: the leaf and the intermediate.
    fn certify(&mut self) -> Result<Chain, String>;
    /// One Admin command, as the issuer takes it.
    fn ask(&mut self, command: &Command) -> Result<Answer, String>;
}

/// `nl-people` over TLS, one connection per request, checked against the
/// issuer root for `people.<issuer>` exactly as the issuer is checked for
/// its own name, with the operator's self-signed certificate.
pub(crate) struct Tls {
    addresses: Vec<SocketAddr>,
    name: String,
    config: Arc<rustls::ClientConfig>,
}

impl Tls {
    /// Reads the operator's files and resolves `nl-people`'s addresses.
    pub(crate) fn new(conn: &IssuerConn) -> Result<Tls, String> {
        ninelives_reader::conn::check_private(&conn.key_file)?;
        let cert = crate::issuer::pem_file(&conn.cert_file, pem::CERTIFICATE)?;
        let key = crate::issuer::pem_file(&conn.key_file, pem::PRIVATE_KEY)?;
        let name = server_name(&conn.name);
        let config = tls::client_config_as(
            &name,
            conn.root,
            CertificateDer::from(cert.to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .map_err(|_| {
            "the operator certificate and key are not a P-256 pair, or the issuer name is not a DNS name"
                .to_owned()
        })?;
        let mut addresses = Vec::new();
        for text in &conn.people {
            let found = text
                .to_socket_addrs()
                .map_err(|e| format!("{}: {e}", escape(text.as_bytes())))?;
            addresses.extend(found);
        }
        if addresses.is_empty() {
            return Err("the nl-people addresses resolve to nothing".to_owned());
        }
        Ok(Tls {
            addresses,
            name,
            config: Arc::new(config),
        })
    }

    fn send(&self, message: &Message) -> Result<Message, String> {
        let mut session = tls::connect(&self.addresses, Arc::clone(&self.config), &self.name)
            .map_err(|_| {
                "could not reach nl-people, or it is not the one the issuer root pin names"
                    .to_owned()
            })?;
        session
            .send(message)
            .map_err(|_| "the connection to nl-people failed".to_owned())?;
        session
            .receive()
            .map_err(|_| "the connection to nl-people failed".to_owned())
    }
}

impl People for Tls {
    fn certify(&mut self) -> Result<Chain, String> {
        certified(self.send(&Message::Certify)?)
    }

    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        match self.send(&Message::Admin(command.clone()))? {
            Message::AdminAnswer(answer) => Ok(answer),
            Message::Refused(refusal) => Err(format!(
                "nl-people refused the connection ({refusal:?}): is this operator on its list?"
            )),
            _ => Err("nl-people answered out of turn".to_owned()),
        }
    }
}

/// `nl-people` for a person: Person, one connection, no client
/// certificate. Tests use a fake.
pub(crate) trait PersonCa {
    /// The leaf and the intermediate for `person`'s request.
    fn person(&mut self, person: Person) -> Result<Chain, String>;
}

/// `nl-people` over TLS with no client certificate, checked against the
/// issuer root for `people.<issuer>`, as an operator's connection is.
pub(crate) struct PersonTls {
    addresses: Vec<SocketAddr>,
    name: String,
    config: Arc<rustls::ClientConfig>,
}

impl PersonTls {
    /// Resolves `people`'s addresses for the issuer `issuer` and its root's
    /// pin.
    pub(crate) fn new(
        issuer: &str,
        root: [u8; 32],
        people: &[String],
    ) -> Result<PersonTls, String> {
        let name = server_name(issuer);
        let config = tls::client_config(&name, root)
            .map_err(|_| "the issuer name is not a DNS name".to_owned())?;
        let mut addresses = Vec::new();
        for text in people {
            let found = text
                .to_socket_addrs()
                .map_err(|e| format!("{}: {e}", escape(text.as_bytes())))?;
            addresses.extend(found);
        }
        if addresses.is_empty() {
            return Err("the nl-people addresses resolve to nothing".to_owned());
        }
        Ok(PersonTls {
            addresses,
            name,
            config: Arc::new(config),
        })
    }
}

impl PersonCa for PersonTls {
    fn person(&mut self, person: Person) -> Result<Chain, String> {
        let mut session = tls::connect(&self.addresses, Arc::clone(&self.config), &self.name)
            .map_err(|_| {
                "could not reach nl-people, or it is not the one the issuer root pin names"
                    .to_owned()
            })?;
        session
            .send(&Message::Person(Box::new(person)))
            .map_err(|_| "the connection to nl-people failed".to_owned())?;
        let answer = session
            .receive()
            .map_err(|_| "the connection to nl-people failed".to_owned())?;
        person_certified(answer)
    }
}

/// The certificate in `nl-people`'s answer to Person, or why there is none.
pub(crate) fn person_certified(message: Message) -> Result<Chain, String> {
    match message {
        Message::Certified {
            leaf, intermediate, ..
        } => Ok((leaf, intermediate)),
        Message::NotCertified(reason) => Err(format!("nl-people certified nothing: {reason}")),
        Message::Refused(Refusal::Retry(wait)) => Err(format!(
            "nl-people asks to wait {} s: a person gets 30 certificates an hour, and a source \
             10 failures a minute",
            wait.as_secs()
        )),
        Message::Refused(_) => Err("nl-people refused the request".to_owned()),
        _ => Err("nl-people answered out of turn".to_owned()),
    }
}

/// The certificate in `nl-people`'s answer to Certify, or why there is none.
pub(crate) fn certified(message: Message) -> Result<Chain, String> {
    match message {
        Message::Certified {
            leaf, intermediate, ..
        } => Ok((leaf, intermediate)),
        Message::Refused(Refusal::Retry(wait)) => Err(format!(
            "nl-people asks to wait {} s: an operator gets 30 certificates an hour",
            wait.as_secs()
        )),
        Message::Refused(Refusal::TokenRefused) => Err(
            "nl-people refused: this key is not on its operator list, the operator was removed, \
             or the list has run out"
                .to_owned(),
        ),
        Message::Refused(_) => Err("nl-people refused the request".to_owned()),
        _ => Err("nl-people answered out of turn".to_owned()),
    }
}

/// What [`ensure`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// The certificate on disk is good for [`MARGIN`] more.
    Held,
    /// A new one from `nl-people`.
    Certified,
}

/// The certificate's file, good for at least [`MARGIN`] past `now`, for
/// the key whose SubjectPublicKeyInfo is `spki`: the one on disk if it
/// is, else a new one from `people`, checked and written whole.
///
/// # Errors
///
/// `nl-people` refused or could not be reached, or answered a certificate
/// that is not for this key, or not good for long enough.
pub(crate) fn ensure(
    store: &Store,
    people: &mut dyn People,
    spki: &[u8],
    now: u64,
) -> Result<(PathBuf, Got), String> {
    let path = store.file_path(FILE);
    let good = |leaf: &[u8]| {
        ninelives_join::der::parse(leaf).is_ok_and(|c| {
            c.spki == spki && c.not_before <= now && c.not_after >= now.saturating_add(MARGIN)
        })
    };
    if let Some(text) = store.read_file(&path)?
        && let Some(chain) = pem::decode_all(pem::CERTIFICATE, &text)
        && let [leaf, _] = chain.as_slice()
        && good(leaf)
    {
        return Ok((path, Got::Held));
    }
    let (leaf, intermediate) = people.certify()?;
    let parsed = ninelives_join::der::parse(&leaf)
        .map_err(|_| "nl-people's certificate does not read".to_owned())?;
    if parsed.spki != spki {
        return Err("nl-people's certificate is for another key than the operator's".to_owned());
    }
    if !good(&leaf) {
        return Err(
            "nl-people's certificate is not good for 10 minutes from now: is this computer's \
             clock right?"
                .to_owned(),
        );
    }
    let mut text = Vec::new();
    pem::push(&mut text, pem::CERTIFICATE, &leaf);
    pem::push(&mut text, pem::CERTIFICATE, &intermediate);
    store.write_file(&path, &text)?;
    Ok((path, Got::Certified))
}

/// The operator's key's SubjectPublicKeyInfo, from their certificate.
pub(crate) fn operator_spki(conn: &IssuerConn) -> Result<Vec<u8>, String> {
    let cert = crate::issuer::pem_file(&conn.cert_file, pem::CERTIFICATE)?;
    let parsed = ninelives_join::der::parse(&cert).map_err(|_| {
        format!(
            "{} does not read as a certificate",
            conn.cert_file.display()
        )
    })?;
    Ok(parsed.spki.to_vec())
}

#[cfg(test)]
mod tests;
