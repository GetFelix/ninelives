//! `nl-people`'s port, 7444 (sign-in.md, "`nl-people`"): TLS 1.3, one
//! request per connection, as the issuer's.
//!
//! | First message | Client certificate | Answer |
//! |---|---|---|
//! | Certify | A listed operator's lone self-signed one | Certified, or `token_refused` |
//! | Admin: Operators, Remove operator | A listed operator's, as for Certify | AdminAnswer, or `token_refused` |
//! | Anything else | | `bad_request` |
//!
//! Person and the identity provider registry's Admin commands are not
//! served yet; [`super::idtoken`] holds Person's checks.
//!
//! The handshake takes no client certificate but a lone self-signed P-256
//! one, and does not look at the roster: the request does, under its lock,
//! so a removal takes effect on the next connection.

use std::io;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ninelives_join::wire::admin::{Answer, Command, Outcome};
use ninelives_join::wire::{Message, Refusal};
use ring::rand::SecureRandom;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};

use super::cert::{self, Grant, OPERATOR_LIFETIME};
use super::certify::{self, Counts, Why};
use super::install;
use super::roster::{Cluster, Roster};
use crate::cert::{CaKey, SignError, fresh_serial};
use crate::serve::tls::{TlsLink, accept, self_signed_p256};
use crate::serve::{Clock, FIRST_MESSAGE, Got, Limits, Link, MAX_CONNECTIONS, Source};

/// How long a client waits before asking again after a `retry`.
pub const RETRY: Duration = Duration::from_secs(30);

/// Why `nl-people` stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// A lock was poisoned: only a test's, since a panic aborts.
    Lock,
    /// A certificate read back was not the one meant: never send it, stop.
    Check,
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Lock => "a lock was poisoned",
            Self::Check => "a signed certificate was not the one meant",
        })
    }
}

/// What came of one connection, for the log line.
#[derive(Debug, PartialEq, Eq)]
pub enum Done {
    /// A certificate went out.
    Certified {
        /// The operator.
        name: String,
        /// Their principal id.
        principal: String,
        /// The serial, hex.
        serial: String,
        /// Its `notAfter`, seconds.
        not_after: u64,
    },
    /// Certify was refused.
    Refused(Why),
    /// An Admin command was answered for a listed operator.
    Admin {
        /// The operator who sent it.
        operator: String,
        /// The command's code.
        command: u8,
        /// What came of it.
        outcome: Outcome,
    },
    /// An Admin from a certificate that is not a listed operator's.
    AdminRefused,
    /// A disk write failed: `retry`.
    Disk,
    /// The clock is not synchronized: `retry`.
    Unsynchronized,
    /// The source has failed too often: `retry`.
    Limited,
    /// The first message did not read, or is not one served here.
    BadRequest,
    /// The intermediate is not valid now: nothing to sign with.
    Expired,
    /// The connection ended early.
    Dropped(io::ErrorKind),
}

impl Done {
    /// Whether this counts against the source, as a failed attempt does at
    /// the issuer: a refusal of the client's own, not a wait.
    #[must_use]
    pub fn failed(&self) -> bool {
        matches!(
            self,
            Done::Refused(
                Why::NoCertificate
                    | Why::NotOperatorCertificate
                    | Why::NotListed
                    | Why::ListExpired
            ) | Done::AdminRefused
                | Done::BadRequest
        )
    }
}

/// Everything a connection reads and changes.
pub struct Shared {
    cluster: Cluster,
    roster: Mutex<Roster>,
    ca: CaKey,
    data: Box<dyn ninelives_join::state::Data + Send + Sync>,
    limits: Mutex<Limits>,
    counts: Mutex<Counts>,
    clock: Box<dyn Clock>,
    rng: Box<dyn SecureRandom + Send + Sync>,
}

impl Shared {
    /// What [`handle`] answers from.
    #[must_use]
    pub fn new(
        cluster: Cluster,
        roster: Roster,
        ca: CaKey,
        data: Box<dyn ninelives_join::state::Data + Send + Sync>,
        clock: Box<dyn Clock>,
        rng: Box<dyn SecureRandom + Send + Sync>,
    ) -> Self {
        Self {
            cluster,
            roster: Mutex::new(roster),
            ca,
            data,
            limits: Mutex::new(Limits::default()),
            counts: Mutex::new(Counts::default()),
            clock,
            rng,
        }
    }

    fn roster(&self) -> Result<MutexGuard<'_, Roster>, Stop> {
        self.roster.lock().map_err(|_| Stop::Lock)
    }

    fn limits(&self) -> Result<MutexGuard<'_, Limits>, Stop> {
        self.limits.lock().map_err(|_| Stop::Lock)
    }
}

fn send(link: &mut impl Link, message: &Message, done: Done) -> Done {
    match link.send(message) {
        Ok(()) => done,
        Err(e) => Done::Dropped(e.kind()),
    }
}

fn refuse(link: &mut impl Link, refusal: Refusal, done: Done) -> Done {
    send(link, &Message::Refused(refusal), done)
}

/// Runs one connection over `link`: its first message, its answer.
///
/// # Errors
///
/// [`Stop`]: `nl-people` must stop.
pub fn handle(shared: &Shared, link: &mut impl Link) -> Result<Done, Stop> {
    let source = Source::of(link.peer());
    let got = match link.receive(FIRST_MESSAGE) {
        Ok(got) => got,
        Err(e) => return Ok(Done::Dropped(e.kind())),
    };
    if !shared.limits()?.allowed(source, Instant::now()) {
        return Ok(refuse(link, Refusal::Retry(RETRY), Done::Limited));
    }
    let client = link.client_certificate().map(<[u8]>::to_vec);
    let done = match (shared.clock.now(), got) {
        (None, _) => refuse(link, Refusal::Retry(RETRY), Done::Unsynchronized),
        (Some(now), Got::Message(Message::Certify)) => {
            certify(shared, link, client.as_deref(), now)?
        }
        (Some(now), Got::Message(Message::Admin(command))) => {
            admin(shared, link, client.as_deref(), &command, now)?
        }
        (Some(_), Got::Message(_) | Got::Unreadable) => {
            refuse(link, Refusal::BadRequest, Done::BadRequest)
        }
    };
    if done.failed() {
        shared.limits()?.failed(source, Instant::now());
    }
    Ok(done)
}

fn certify(
    shared: &Shared,
    link: &mut impl Link,
    client: Option<&[u8]>,
    now_ms: u64,
) -> Result<Done, Stop> {
    // A removal on another connection is either before this check or after
    // it, whole. After it, the certificate still goes out: it is one the
    // operator could have had a moment earlier, and lasts an hour.
    let who = {
        let roster = shared.roster()?;
        certify::operator(&roster, &shared.cluster.issuer, client, now_ms)
    };
    let who = match who {
        Ok(who) => who,
        Err(why) => return Ok(refuse(link, Refusal::TokenRefused, Done::Refused(why))),
    };
    if let Err(why) = shared
        .counts
        .lock()
        .map_err(|_| Stop::Lock)?
        .take(&who.principal, now_ms)
    {
        return Ok(refuse(link, Refusal::Retry(RETRY), Done::Refused(why)));
    }
    let Ok(serial) = fresh_serial(shared.rng.as_ref()) else {
        return Ok(refuse(link, Refusal::Retry(RETRY), Done::Disk));
    };
    let now = now_ms / 1000;
    let grant = Grant {
        principal: who.principal.clone(),
        spki: who.spki,
        serial,
        now,
        lifetime: OPERATOR_LIFETIME,
    };
    let leaf = match cert::sign(&grant, &shared.ca, shared.rng.as_ref()) {
        Ok(leaf) => leaf,
        Err(SignError::Check) => return Err(Stop::Check),
        Err(SignError::Expired) => return Ok(refuse(link, Refusal::Retry(RETRY), Done::Expired)),
        Err(SignError::Values | SignError::Sign) => {
            return Ok(refuse(link, Refusal::Retry(RETRY), Done::Disk));
        }
    };
    let not_after = cert::window(now, OPERATOR_LIFETIME, &shared.ca)
        .map(|(_, until)| until)
        .unwrap_or_default();
    let message = Message::Certified {
        leaf,
        intermediate: shared.ca.intermediate().to_vec(),
        time: Duration::from_millis(now_ms),
    };
    Ok(send(
        link,
        &message,
        Done::Certified {
            name: who.name,
            principal: who.principal,
            serial: crate::cert::hex(&serial),
            not_after,
        },
    ))
}

fn admin(
    shared: &Shared,
    link: &mut impl Link,
    client: Option<&[u8]>,
    command: &Command,
    now_ms: u64,
) -> Result<Done, Stop> {
    let mut roster = shared.roster()?;
    // The sender, as Certify finds them, except that a list that has run
    // out still lets its operators send the next one.
    let sender = match certify::operator(&roster, &shared.cluster.issuer, client, now_ms) {
        Ok(who) => who.name,
        Err(Why::ListExpired) if matches!(command, Command::Operators { .. }) => {
            match expired_sender(&roster, client) {
                Some(name) => name,
                None => return Ok(refuse(link, Refusal::TokenRefused, Done::AdminRefused)),
            }
        }
        Err(_) => return Ok(refuse(link, Refusal::TokenRefused, Done::AdminRefused)),
    };
    let (next, outcome) = match command {
        Command::Operators { list } => match roster.replaced(&shared.cluster, list, now_ms) {
            Ok(next) => (Some(next), Outcome::Done),
            Err(_) => (None, Outcome::Refused),
        },
        Command::RemoveOperator { name } => {
            if *name == sender {
                (None, Outcome::Refused)
            } else {
                match roster.without(name, &sender) {
                    Ok(next) => (Some(next), Outcome::Done),
                    Err(_) => (None, Outcome::NotFound),
                }
            }
        }
        _ => return Ok(refuse(link, Refusal::BadRequest, Done::BadRequest)),
    };
    if let Some(next) = next {
        // Written before it counts, and before the answer says done.
        if install::save_roster(shared.data.as_ref(), &next).is_err() {
            return Ok(refuse(link, Refusal::Retry(RETRY), Done::Disk));
        }
        *roster = next;
    }
    drop(roster);
    Ok(send(
        link,
        &Message::AdminAnswer(Answer::bare(outcome)),
        Done::Admin {
            operator: sender,
            command: command.code(),
            outcome,
        },
    ))
}

/// The listed, unremoved operator who presented `client`, whatever the
/// list's expiry.
fn expired_sender(roster: &Roster, client: Option<&[u8]>) -> Option<String> {
    let client = client?;
    if !self_signed_p256(client) {
        return None;
    }
    let cert = ninelives_join::der::parse(client).ok()?;
    roster
        .name(&crate::state::key_hash(cert.spki))
        .map(str::to_owned)
}

/// The server's TLS settings: TLS 1.3 only, ring, no resumption and no
/// early data, presenting `chain` (the server leaf, then the issuer root).
/// A client certificate is optional, and taken only if it is one lone
/// self-signed P-256 certificate, as an operator's is: `nl-people` trusts
/// no CA for its clients.
///
/// # Errors
///
/// The chain or the key is not usable.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    // As the issuer's: ring's provider, classical key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(OperatorsOnly {
        schemes: provider.signature_verification_algorithms,
    });
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(config)
}

/// Takes no client certificate but a lone self-signed P-256 one, whose
/// signature its own key made; its dates are not read, as the issuer's
/// Admin does not read an operator's. The roster is read by the request.
#[derive(Debug)]
struct OperatorsOnly {
    schemes: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for OperatorsOnly {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if intermediates.is_empty() && self_signed_p256(end_entity) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Never reached: only TLS 1.3 is offered.
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.schemes)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.supported_schemes()
    }
}

/// The log line's writer.
pub type Log = dyn Fn(IpAddr, &Done) + Send + Sync;

struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts connections on `listener`, one thread each, at most
/// [`MAX_CONNECTIONS`] at once, until a connection stops `nl-people`.
///
/// # Errors
///
/// The accept thread could not be started.
pub fn run(
    shared: Arc<Shared>,
    listener: TcpListener,
    config: Arc<ServerConfig>,
    log: Arc<Log>,
) -> io::Result<Stop> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let open = Arc::new(AtomicUsize::new(0));
    let accepting = thread::Builder::new()
        .name("nl-people accept".into())
        .spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else {
                    thread::sleep(Duration::from_millis(100));
                    continue;
                };
                if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    open.fetch_sub(1, Ordering::SeqCst);
                    drop(sock);
                    continue;
                }
                let guard = Open(open.clone());
                let shared = shared.clone();
                let config = config.clone();
                let log = log.clone();
                let stop_tx = stop_tx.clone();
                let spawned =
                    thread::Builder::new()
                        .name("nl-people conn".into())
                        .spawn(move || {
                            let _guard = guard;
                            if let Err(stop) = connection(&shared, sock, config, &*log) {
                                let _ = stop_tx.send(stop);
                            }
                        });
                drop(spawned);
            }
        });
    drop(accepting?);
    Ok(stop_rx.recv().unwrap_or(Stop::Lock))
}

fn connection(
    shared: &Shared,
    sock: TcpStream,
    config: Arc<ServerConfig>,
    log: &Log,
) -> Result<(), Stop> {
    let peer = sock.peer_addr().map(|a| a.ip());
    let mut link: TlsLink = match accept(sock, config) {
        Ok(link) => link,
        Err(e) => {
            if let Ok(peer) = peer {
                log(peer, &Done::Dropped(e.kind()));
            }
            return Ok(());
        }
    };
    let done = handle(shared, &mut link)?;
    log(link.peer(), &done);
    link.close();
    Ok(())
}

#[cfg(test)]
mod tests;
