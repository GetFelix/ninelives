//! The issuer's port: one request per connection, checks 1 to 3 of the
//! join, the rate limits and the time limits (issuer.md, "The
//! connection"; join.md, "What the issuer checks before it signs").
//!
//! [`handle`] runs one connection over a [`Link`], so it is tested without
//! sockets; [`tls`] is the real link, rustls over TCP, and the accept loop.
//! A connection without a client certificate is a Join. One with a
//! certificate may Renew, Assert or Fetch; Admin gets `bad_request` until
//! it is served.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use ninelives_join::wire::{Message, Refusal};
use ring::rand::SecureRandom;

use crate::admin;
use crate::assertion::{self, Assertions, UnknownKey};
use crate::cert::Cas;
use crate::fetch;
use crate::join::{self, Answer, Endorsed, Joins, Note, Policy, RETRY, Request, Stop};
use crate::registry::{Disk, Registry};
use crate::renew::{self, Renewals};
use crate::rotation::Keys;
use crate::seed::SeedKey;

pub mod tls;

/// The issuer's port (issuer.md, "Where it runs").
pub const PORT: u16 = 7443;
/// How long a connection may take to send its first message after the
/// handshake.
pub const FIRST_MESSAGE: Duration = Duration::from_secs(10);
/// How long any other read, or any write, may block.
pub const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// Connections open at once; more are closed after accept.
pub const MAX_CONNECTIONS: usize = 256;
/// Joins in flight at once (join check 2).
pub const MAX_IN_FLIGHT: usize = 64;
/// Failed attempts a source may make in [`FAILURE_WINDOW`] (join check 2).
pub const MAX_FAILURES: usize = 10;
/// The window [`MAX_FAILURES`] counts over.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// The issuer's clock.
pub trait Clock: Send + Sync {
    /// Milliseconds since the epoch, or `None` while the kernel says the
    /// clock is unsynchronized or it cannot be read (join check 3).
    fn now(&self) -> Option<u64>;
}

/// The kernel's clock: `STA_UNSYNC` from a read-only `adjtimex`, then
/// `CLOCK_REALTIME`, as the join reads them.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

#[cfg(target_os = "linux")]
impl Clock for SystemClock {
    fn now(&self) -> Option<u64> {
        let state = ninelives_join::sys::clock_state().ok()?;
        if !state.synchronized {
            return None;
        }
        u64::try_from(ninelives_join::sys::realtime()?.as_millis()).ok()
    }
}

/// Who a failed attempt is counted against: the address, or for IPv6 its
/// /64, since one machine is usually given a whole /64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Source(IpAddr);

impl Source {
    /// The source `peer` counts as.
    #[must_use]
    pub fn of(peer: IpAddr) -> Self {
        match peer.to_canonical() {
            IpAddr::V6(v6) => {
                let bits = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
                Source(IpAddr::V6(bits.into()))
            }
            v4 => Source(v4),
        }
    }
}

/// Join check 2's counters, kept in memory: a restart starts them afresh.
#[derive(Debug, Default)]
pub struct Limits {
    failures: HashMap<Source, VecDeque<Instant>>,
    in_flight: usize,
}

impl Limits {
    /// Admits a join from `source` and counts it in flight, unless the
    /// source has failed [`MAX_FAILURES`] times in the window or
    /// [`MAX_IN_FLIGHT`] joins are already in flight.
    pub fn admit(&mut self, source: Source, now: Instant) -> bool {
        self.forget(now);
        let failed = self.failures.get(&source).map_or(0, VecDeque::len);
        if failed >= MAX_FAILURES || self.in_flight >= MAX_IN_FLIGHT {
            return false;
        }
        self.in_flight = self.in_flight.saturating_add(1);
        true
    }

    /// Whether `source` may make a request with a client certificate: it
    /// has not failed [`MAX_FAILURES`] times in the window. Such requests
    /// are not joins, so they are not counted in flight.
    pub fn allowed(&mut self, source: Source, now: Instant) -> bool {
        self.forget(now);
        self.failures.get(&source).map_or(0, VecDeque::len) < MAX_FAILURES
    }

    /// A join admitted by [`Limits::admit`] has ended.
    pub fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// `source` made a failed attempt.
    pub fn failed(&mut self, source: Source, now: Instant) {
        let times = self.failures.entry(source).or_default();
        times.push_back(now);
        while times.len() > MAX_FAILURES {
            times.pop_front();
        }
    }

    /// Joins in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    fn forget(&mut self, now: Instant) {
        self.failures.retain(|_, times| {
            while times
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= FAILURE_WINDOW)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
    }
}

/// One message read off a connection.
#[derive(Debug)]
pub enum Got {
    /// A message that read.
    Message(Message),
    /// A frame that did not read: an empty or oversized frame, or a
    /// message the join's reader refuses (any type the issuer does not
    /// serve yet among them).
    Unreadable,
}

/// One accepted connection, after its handshake.
pub trait Link {
    /// The address it came from.
    fn peer(&self) -> IpAddr;

    /// The client certificate it presented, which rustls checked chains to
    /// the cluster, internal, Raft or storage root and is valid now.
    fn client_certificate(&self) -> Option<&[u8]>;

    /// Its exporter output (label `EXPORTER-ninelives-join`, empty
    /// context), which a Proof signs.
    fn exporter(&self) -> [u8; 32];

    /// Its exporter output (label `EXPORTER-ninelives-renew`, empty
    /// context), which a Renew's signatures sign.
    fn renew_exporter(&self) -> [u8; 32];

    /// Sends one message as one frame.
    ///
    /// # Errors
    ///
    /// The connection failed or timed out.
    fn send(&mut self, message: &Message) -> io::Result<()>;

    /// Reads one frame, giving up after `limit`.
    ///
    /// # Errors
    ///
    /// The connection ended, failed or ran out of time: there is no one to
    /// answer.
    fn receive(&mut self, limit: Duration) -> io::Result<Got>;
}

/// Why a connection was answered without reaching the join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turned {
    /// The clock is unsynchronized (check 3): `retry`.
    Unsynchronized,
    /// Over a rate limit (check 2): `retry`.
    Limited,
    /// A frame that did not read: `bad_request`.
    Unreadable,
    /// A message that was not the one expected next, a Join with a client
    /// certificate among them (check 1): `bad_request`.
    OutOfTurn,
    /// Any other first message on a certified connection: `bad_request`.
    NotServed,
}

/// How a connection ended, for the issuer's log line.
#[derive(Debug)]
pub enum Done {
    /// The join answered it.
    Join(Note),
    /// A renewal answered it.
    Renew(renew::Note),
    /// An assertion answered it.
    Assert(assertion::Note),
    /// A Fetch answered it.
    Fetch(fetch::Note),
    /// An Admin answered it.
    Admin(admin::Note),
    /// It was refused before the join.
    Turned(Turned),
    /// It ended with no answer, or the answer could not be sent.
    Dropped(io::ErrorKind),
}

impl Done {
    /// Whether this counts as a failed attempt against its source: a
    /// refusal for good or a request that did not read. A `retry` is not
    /// the client's failure.
    #[must_use]
    pub fn failed(&self) -> bool {
        match self {
            Done::Join(Note::Refused(why)) => !matches!(join::refusal(*why), Refusal::Retry(_)),
            Done::Renew(renew::Note::Refused(why)) => {
                !matches!(renew::refusal(*why), Refusal::Retry(_))
            }
            // Running out of assertions is a wait, not a failure.
            Done::Assert(assertion::Note::Refused(why)) => *why != assertion::Why::Limit,
            // Waiting for a broker isn't one either, nor an old client that
            // asks for a peer token.
            Done::Fetch(fetch::Note::Refused(why)) => {
                matches!(why, fetch::Why::Certificate(_))
            }
            // A disk that failed is a wait, not the operator's failure.
            Done::Admin(admin::Note::Refused(why)) => *why != admin::Why::Disk,
            Done::Turned(Turned::Unreadable | Turned::OutOfTurn) => true,
            Done::Join(_)
            | Done::Renew(_)
            | Done::Assert(_)
            | Done::Fetch(_)
            | Done::Admin(_)
            | Done::Turned(_)
            | Done::Dropped(_) => false,
        }
    }
}

/// Everything the connections share.
pub struct Shared<D: Disk> {
    registry: Mutex<Registry<D>>,
    limits: Mutex<Limits>,
    assertions: Mutex<Assertions>,
    cas: RwLock<Cas>,
    keys: Box<dyn Keys>,
    policy: Policy,
    clock: Box<dyn Clock>,
    rng: Box<dyn SecureRandom + Send + Sync>,
    maker: admin::Maker,
    log: Option<ring::signature::EcdsaKeyPair>,
}

impl<D: Disk> Shared<D> {
    /// The issuer's state for its connections.
    ///
    /// # Errors
    ///
    /// The key the registry last made active is not in `assertions`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: Registry<D>,
        assertions: Assertions,
        cas: Cas,
        keys: Box<dyn Keys>,
        policy: Policy,
        clock: Box<dyn Clock>,
        rng: Box<dyn SecureRandom + Send + Sync>,
        maker: admin::Maker,
    ) -> Result<Self, UnknownKey> {
        let mut assertions = assertions;
        // An operator's Activate key outlives a restart: sign with the key
        // the registry last made active, which the config must still hold.
        if let Some(kid) = registry.state().active_key() {
            assertions.activate(kid)?;
        }
        Ok(Self {
            registry: Mutex::new(registry),
            limits: Mutex::new(Limits::default()),
            assertions: Mutex::new(assertions),
            cas: RwLock::new(cas),
            keys,
            policy,
            clock,
            rng,
            maker,
            log: None,
        })
    }

    /// Signs Log answers with `key`, the log key Start names
    /// (security-log.md). Without one, Log is refused.
    #[must_use]
    pub fn with_log_key(mut self, key: ring::signature::EcdsaKeyPair) -> Self {
        self.log = Some(key);
        self
    }

    /// The registry, for a reader such as a test or the admin commands.
    ///
    /// # Errors
    ///
    /// A thread holding it failed: [`Stop::Registry`].
    pub fn registry(&self) -> Result<MutexGuard<'_, Registry<D>>, Stop> {
        // A panic aborts the issuer, so a poisoned lock is only a test's.
        self.registry.lock().map_err(|_| Stop::Registry)
    }

    /// The CAs, read. Taken after the registry, as everywhere.
    fn cas(&self) -> Result<RwLockReadGuard<'_, Cas>, Stop> {
        self.cas.read().map_err(|_| Stop::Registry)
    }

    fn limits(&self) -> Result<MutexGuard<'_, Limits>, Stop> {
        self.limits.lock().map_err(|_| Stop::Registry)
    }

    /// Runs the join over the registry, holding it for one step only, so a
    /// slow machine between its Join and its Proof holds no lock.
    fn with_joins<T>(
        &self,
        step: impl FnOnce(&mut Joins<'_, D>) -> Result<T, Stop>,
    ) -> Result<T, Stop> {
        let mut registry = self.registry()?;
        let cas = self.cas()?;
        // The assertion keys a founding member's seed carries, read now,
        // since an operator's Activate key can swap them. The locks are
        // taken in the usual order: registry, CAs, then the keys.
        let keys: Vec<SeedKey> = {
            let assertions = self.assertions.lock().map_err(|_| Stop::Registry)?;
            std::iter::once(assertions.active())
                .chain(assertions.standby())
                .filter_map(|k| {
                    Some(SeedKey {
                        kid: k.kid(),
                        spki: k.spki()?,
                    })
                })
                .collect()
        };
        let mut joins = Joins {
            registry: &mut registry,
            cas: &cas,
            policy: &self.policy,
            keys: &keys,
            rng: &*self.rng,
        };
        step(&mut joins)
    }

    /// Runs a renewal over the registry.
    fn with_renewals<T>(
        &self,
        step: impl FnOnce(&mut Renewals<'_, D>) -> Result<T, Stop>,
    ) -> Result<T, Stop> {
        let mut registry = self.registry()?;
        let cas = self.cas()?;
        let mut renewals = Renewals {
            registry: &mut registry,
            cas: &cas,
            cluster: self.policy.cluster_id(),
            rng: &*self.rng,
        };
        step(&mut renewals)
    }

    /// Answers an Assert from `client` at `now`. The registry is locked
    /// first, as everywhere, then the counts.
    fn assert(&self, client: &[u8], now: u64) -> Result<(Message, assertion::Note), Stop> {
        let mut registry = self.registry()?;
        let cas = self.cas()?;
        let mut assertions = self.assertions.lock().map_err(|_| Stop::Registry)?;
        assertions.assert(&mut registry, &cas, &*self.rng, client, now)
    }
}

/// Answers one connection.
///
/// # Errors
///
/// A [`Stop`] from the join: the issuer must exit 78.
pub fn handle<D: Disk>(shared: &Shared<D>, link: &mut impl Link) -> Result<Done, Stop> {
    if let Some(client) = link.client_certificate().map(<[u8]>::to_vec) {
        return certified(shared, link, &client);
    }
    let source = Source::of(link.peer());
    // Check 2 before check 3, as the join's list orders them.
    if !shared.limits()?.admit(source, Instant::now()) {
        return Ok(turn(link, Refusal::Retry(RETRY), Turned::Limited));
    }
    let done = joining(shared, link);
    let mut limits = shared.limits()?;
    limits.release();
    if let Ok(done) = &done
        && done.failed()
    {
        limits.failed(source, Instant::now());
    }
    done
}

/// A connection with a client certificate: one request, after the rate
/// limit and check 3.
fn certified<D: Disk>(
    shared: &Shared<D>,
    link: &mut impl Link,
    client: &[u8],
) -> Result<Done, Stop> {
    let source = Source::of(link.peer());
    let got = match link.receive(FIRST_MESSAGE) {
        Ok(got) => got,
        Err(e) => return Ok(Done::Dropped(e.kind())),
    };
    if !shared.limits()?.allowed(source, Instant::now()) {
        return Ok(turn(link, Refusal::Retry(RETRY), Turned::Limited));
    }
    let done = match (shared.clock.now(), got) {
        (None, _) => turn(link, Refusal::Retry(RETRY), Turned::Unsynchronized),
        (Some(_), Got::Unreadable) => turn(link, Refusal::BadRequest, Turned::Unreadable),
        (
            Some(now),
            Got::Message(Message::Renew {
                entries,
                tpm_signature,
            }),
        ) => {
            let req = renew::Request {
                now,
                exporter: link.renew_exporter(),
            };
            let (message, note) = shared
                .with_renewals(|r| r.renew(client, &entries, tpm_signature.as_deref(), &req))?;
            match link.send(&message) {
                Ok(()) => Done::Renew(note),
                Err(e) => Done::Dropped(e.kind()),
            }
        }
        (Some(now), Got::Message(Message::Assert)) => {
            let (message, note) = shared.assert(client, now)?;
            match link.send(&message) {
                Ok(()) => Done::Assert(note),
                Err(e) => Done::Dropped(e.kind()),
            }
        }
        (Some(now), Got::Message(Message::Fetch(what))) => {
            let (message, note) = {
                let mut registry = shared.registry()?;
                let cas = shared.cas()?;
                fetch::fetch(&mut registry, &cas, &shared.policy, client, what, now)?
            };
            match link.send(&message) {
                Ok(()) => Done::Fetch(note),
                Err(e) => Done::Dropped(e.kind()),
            }
        }
        (Some(now), Got::Message(Message::Admin(command))) => {
            let (message, note) = {
                let mut registry = shared.registry()?;
                admin::admin(
                    &mut registry,
                    admin::Tools {
                        maker: &shared.maker,
                        rng: shared.rng.as_ref(),
                        cas: &shared.cas,
                        keys: shared.keys.as_ref(),
                        assertions: &shared.assertions,
                        log: shared.log.as_ref(),
                        env: shared.policy.env(),
                    },
                    client,
                    &command,
                    now,
                )?
            };
            match link.send(&message) {
                Ok(()) => Done::Admin(note),
                Err(e) => Done::Dropped(e.kind()),
            }
        }
        // Check 1: a Join never carries a certificate.
        (Some(_), Got::Message(Message::Join { .. })) => {
            turn(link, Refusal::BadRequest, Turned::OutOfTurn)
        }
        (Some(_), Got::Message(_)) => turn(link, Refusal::BadRequest, Turned::NotServed),
    };
    if done.failed() {
        shared.limits()?.failed(source, Instant::now());
    }
    Ok(done)
}

/// A joining machine's connection: Hello, Join, Challenge, Proof, answer;
/// for an attested join, an Endorse and an Activate before the Proof
/// (attested-join.md).
fn joining<D: Disk>(shared: &Shared<D>, link: &mut impl Link) -> Result<Done, Stop> {
    let Some(now) = shared.clock.now() else {
        return Ok(turn(link, Refusal::Retry(RETRY), Turned::Unsynchronized));
    };
    if let Err(e) = link.send(&Message::Hello {
        time: Duration::from_millis(now),
    }) {
        return Ok(Done::Dropped(e.kind()));
    }
    let (version, token_id, secret) = match link.receive(FIRST_MESSAGE) {
        Ok(Got::Message(Message::Join {
            version,
            token_id,
            secret,
        })) => (version, token_id, secret),
        Ok(Got::Message(_)) => return Ok(turn(link, Refusal::BadRequest, Turned::OutOfTurn)),
        Ok(Got::Unreadable) => return Ok(turn(link, Refusal::BadRequest, Turned::Unreadable)),
        Err(e) => return Ok(Done::Dropped(e.kind())),
    };
    let Some(req) = request(shared, link) else {
        return Ok(turn(link, Refusal::Retry(RETRY), Turned::Unsynchronized));
    };
    let challenged =
        match shared.with_joins(|j| j.join(&token_id, secret.expose(), &req, version))? {
            Answer::Close(message, note) => return Ok(answer(link, &message, note)),
            Answer::Challenge(challenged, message) => {
                if let Err(e) = link.send(&message) {
                    return Ok(Done::Dropped(e.kind()));
                }
                challenged
            }
        };
    let mut challenged = challenged;
    if challenged.attest() {
        let (ek, ak, ek_certificate) = match link.receive(IO_TIMEOUT) {
            Ok(Got::Message(Message::Endorse {
                ek,
                ak,
                ek_certificate,
            })) => (ek, ak, ek_certificate),
            Ok(Got::Message(_)) => return Ok(turn(link, Refusal::BadRequest, Turned::OutOfTurn)),
            Ok(Got::Unreadable) => return Ok(turn(link, Refusal::BadRequest, Turned::Unreadable)),
            Err(e) => return Ok(Done::Dropped(e.kind())),
        };
        let Some(req) = request(shared, link) else {
            return Ok(turn(link, Refusal::Retry(RETRY), Turned::Unsynchronized));
        };
        match shared
            .with_joins(|j| j.endorse(&mut challenged, &ek, &ak, ek_certificate.as_deref(), &req))?
        {
            Endorsed::Close(message, note) => return Ok(answer(link, &message, note)),
            Endorsed::Activate(message) => {
                if let Err(e) = link.send(&message) {
                    return Ok(Done::Dropped(e.kind()));
                }
            }
        }
    }
    let (entries, attested) = match link.receive(IO_TIMEOUT) {
        // Evidence comes exactly when it was asked for; the join's checks
        // refuse a Proof with it after a Challenge without it, and the other
        // way round.
        Ok(Got::Message(Message::Proof { entries, attested })) => (entries, attested),
        Ok(Got::Message(_)) => return Ok(turn(link, Refusal::BadRequest, Turned::OutOfTurn)),
        Ok(Got::Unreadable) => return Ok(turn(link, Refusal::BadRequest, Turned::Unreadable)),
        Err(e) => return Ok(Done::Dropped(e.kind())),
    };
    // Check 3 again: the clock may have lost its sync since the Join.
    let Some(req) = request(shared, link) else {
        return Ok(turn(link, Refusal::Retry(RETRY), Turned::Unsynchronized));
    };
    let (message, note) =
        shared.with_joins(|j| j.proof(&challenged, &entries, attested.as_deref(), &req))?;
    Ok(answer(link, &message, note))
}

fn request<D: Disk>(shared: &Shared<D>, link: &impl Link) -> Option<Request> {
    Some(Request {
        now: shared.clock.now()?,
        peer: link.peer(),
        exporter: link.exporter(),
    })
}

fn answer(link: &mut impl Link, message: &Message, note: Note) -> Done {
    match link.send(message) {
        Ok(()) => Done::Join(note),
        Err(e) => Done::Dropped(e.kind()),
    }
}

fn turn(link: &mut impl Link, refusal: Refusal, why: Turned) -> Done {
    match link.send(&Message::Refused(refusal)) {
        Ok(()) => Done::Turned(why),
        Err(e) => Done::Dropped(e.kind()),
    }
}

#[cfg(test)]
mod tests;
