//! `nl-renew`'s Felix token half (felix-tokens.md): when a
//! service's token chain is dead, the requests that check the tenant and
//! exchange an issuer assertion, reading Felix's answer, and writing the two
//! token files. The connections are the binary's.
//!
//! Everything that touches the disk goes through [`Data`], so it runs
//! against a fake disk in the tests. Nothing here verifies a token: `exp` is
//! read only to time the helper's own action.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use crate::answer::kinds_for;
use crate::exchange::Channel;
use crate::state::{CREDENTIALS, Data, MODE_CREDENTIAL, Role};
use crate::wire::{Kind, Message, Refusal};

/// The control plane's API URL (`FELIX_CONTROLPLANE_URL`).
pub const CONTROLPLANE_URL_ENV: &str = "FELIX_CONTROLPLANE_URL";
/// The cluster tenant (`FELIX_AUTH_TENANT`).
pub const TENANT_ENV: &str = "FELIX_AUTH_TENANT";

/// How often the helper checks the chain (felix-tokens.md, "When it
/// exchanges").
pub const CHECK_EVERY: Duration = Duration::from_secs(60);

/// How long before its `exp` the helper refreshes a token of a service that
/// doesn't refresh its own: a third of the 900 seconds Felix gives one, so
/// there is time for several tries.
pub const REFRESH_BEFORE: Duration = Duration::from_secs(300);

/// How long past its `exp` a token must be, with its refresh file unchanged
/// all that time, before the helper calls the chain dead (felix-tokens.md,
/// "When it exchanges").
pub const DEAD_AFTER: Duration = Duration::from_secs(600);

/// The most a token file, or Felix's answer body, may be.
pub const TOKEN_MAX: usize = 16 * 1024;

/// The most an answer's head may be.
const HEAD_MAX: usize = 8 * 1024;

/// How deep a JSON value may nest before it is refused.
const DEPTH_MAX: usize = 8;

/// The role whose rules say which machines are core and which have left, for
/// `nl-credentials` (credentials.md, "Which machines are core"). It has no
/// members, so its rules allow nothing to anyone.
pub const MACHINES_ROLE: &str = "role:ninelives.machines";
/// The action of its rules.
pub const MACHINES_ACTION: &str = "stream.publish";

/// What a machine is, by a rule of [`MACHINES_ROLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineIs {
    /// One of the control plane's own members.
    Core,
    /// Taken out of the cluster, for good. A node's id isn't used twice.
    Gone,
}

impl MachineIs {
    /// The object of the rule that says so of `node`. It is written as a grant
    /// to ask for something is (admission.md), in the system programs'
    /// namespace (0019).
    #[must_use]
    pub fn object(self, tenant: &str, node: &str) -> String {
        let is = match self {
            Self::Core => "core",
            Self::Gone => "left",
        };
        format!("stream:{tenant}/system.sys/ask.machine.{is}={node}")
    }
}

/// A service whose Felix tokens a helper looks after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenService {
    /// The broker's node credential.
    Broker,
    /// felixd's broker token.
    Felixd,
    /// The broker token of what keeps credentials (0034).
    Credentials,
    /// The same service's token for the control plane, where it reads the
    /// tenant's rules.
    CredentialsControl,
    /// The broker token of what reports a machine's figures.
    Figures,
    /// The broker token of what keeps the tunnel's peers.
    Tunnel,
    /// The broker token of the driver of a machine's VMs.
    VmQemu,
    /// The broker token of the driver of a machine's disks for VMs.
    StorageLocal,
    /// The broker token of what answers VMs' DHCP.
    GuestDhcp,
    /// The broker token of felixd for the system programs (0019).
    FelixdSystem,
    /// The control plane token of the same felixd: whichever core machine
    /// runs admission makes the streams of what it accepts.
    FelixdSystemControlPlane,
    /// The broker token of what hands VMs' consoles over.
    VmConsole,
    /// The same service's token for the control plane, where it makes the
    /// streams of a VM's console.
    VmConsoleControl,
    /// The broker token of what signs links to the images' bucket.
    Links,
    /// The broker token of what does the steps of an app's update.
    Apps,
    /// The broker token of what keeps VM disks' copies.
    StorageReplicated,
    /// The broker token of what opens volumes on storage boxes.
    StorageBox,
    /// The broker token of what owns app VMs' guest channels (app-runner.md).
    VmGuest,
    /// The same service's token for the control plane, where it makes per-VM
    /// `plg.vm.app.<vm>.{state,log}` streams.
    VmGuestControl,
}

impl TokenService {
    /// Every one of them.
    pub const ALL: [Self; 19] = [
        Self::Felixd,
        Self::Broker,
        Self::Credentials,
        Self::CredentialsControl,
        Self::Figures,
        Self::Tunnel,
        Self::VmQemu,
        Self::StorageLocal,
        Self::GuestDhcp,
        Self::FelixdSystem,
        Self::FelixdSystemControlPlane,
        Self::VmConsole,
        Self::VmConsoleControl,
        Self::Links,
        Self::Apps,
        Self::StorageReplicated,
        Self::StorageBox,
        Self::VmGuest,
        Self::VmGuestControl,
    ];

    /// Those that a machine of `role` may hold tokens for, whether or not its
    /// image runs them.
    pub fn of(role: Role) -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .filter(move |s| kinds_for(role).contains(&s.presents()))
    }

    /// The Felix tokens of the service named on the command line: none, one, or
    /// two, since a refresh token is for one audience and `credentials`,
    /// `felixd-system`, `vm-console` and `vm-guest` reach both.
    pub fn from_name(name: &str) -> impl Iterator<Item = Self> {
        Self::ALL.into_iter().filter(move |s| s.dir() == name)
    }

    /// Its credential directory.
    #[must_use]
    pub fn dir(self) -> &'static str {
        match self {
            Self::Broker => "broker",
            Self::Felixd => "felixd",
            Self::Credentials | Self::CredentialsControl => "credentials",
            Self::Figures => "figures",
            Self::Tunnel => "tunnel",
            Self::VmQemu => "vm-qemu",
            Self::StorageLocal => "storage-local",
            Self::GuestDhcp => "guest-dhcp",
            Self::FelixdSystem | Self::FelixdSystemControlPlane => "felixd-system",
            Self::VmConsole | Self::VmConsoleControl => "vm-console",
            Self::Links => "links",
            Self::Apps => "apps",
            Self::StorageReplicated => "storage-replicated",
            Self::StorageBox => "storage-box",
            Self::VmGuest | Self::VmGuestControl => "vm-guest",
        }
    }

    /// The access token's file name in its directory.
    #[must_use]
    pub fn token_file(self) -> &'static str {
        match self {
            Self::Broker => "node.jwt",
            Self::FelixdSystemControlPlane => "controlplane.jwt",
            Self::CredentialsControl | Self::VmConsoleControl | Self::VmGuestControl => {
                "control.jwt"
            }
            _ => "token.jwt",
        }
    }

    /// The refresh token's file name in its directory.
    #[must_use]
    pub fn refresh_file(self) -> &'static str {
        match self {
            Self::Broker => "node-refresh.jwt",
            Self::FelixdSystemControlPlane => "controlplane-refresh.jwt",
            Self::CredentialsControl | Self::VmConsoleControl | Self::VmGuestControl => {
                "control-refresh.jwt"
            }
            _ => "refresh.jwt",
        }
    }

    /// The audience it exchanges for.
    #[must_use]
    pub fn audience(self) -> &'static str {
        match self {
            Self::Broker
            | Self::CredentialsControl
            | Self::FelixdSystemControlPlane
            | Self::VmConsoleControl
            | Self::VmGuestControl => "felix-controlplane",
            _ => "felix-broker",
        }
    }

    /// The certificate it presents to the issuer and the control plane:
    /// the one its `felix:principal:` name is on.
    #[must_use]
    pub fn presents(self) -> Kind {
        match self {
            Self::Broker => Kind::BrokerControlPlaneClient,
            Self::Felixd => Kind::FelixdClient,
            Self::Credentials | Self::CredentialsControl => Kind::CredentialsClient,
            Self::Figures => Kind::FiguresClient,
            Self::Tunnel => Kind::TunnelClient,
            Self::VmQemu => Kind::VmQemuClient,
            Self::StorageLocal => Kind::StorageLocalClient,
            Self::GuestDhcp => Kind::GuestDhcpClient,
            Self::FelixdSystem | Self::FelixdSystemControlPlane => Kind::FelixdSystemClient,
            Self::VmConsole | Self::VmConsoleControl => Kind::VmConsoleClient,
            Self::Links => Kind::LinksClient,
            Self::Apps => Kind::AppsClient,
            Self::StorageReplicated => Kind::StorageReplicatedClient,
            Self::StorageBox => Kind::StorageBoxClient,
            Self::VmGuest | Self::VmGuestControl => Kind::VmGuestClient,
        }
    }

    /// Whether the service refreshes its own tokens once it has a pair. The
    /// helper refreshes for the others, which only read the token file: one
    /// of the two does, since a refresh token is spent by its first use.
    #[must_use]
    pub fn refreshes_itself(self) -> bool {
        matches!(self, Self::Broker | Self::Felixd)
    }

    fn path(self, file: &str) -> String {
        format!("{CREDENTIALS}/{}/{file}", self.dir())
    }
}

/// Why a step was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A file could not be read or written (the path, the error's kind).
    Disk(String, std::io::ErrorKind),
    /// Felix's answer is not an HTTP/1.1 answer this reads.
    BadAnswer(&'static str),
    /// Felix answered with this status; the message is its body's first
    /// line, printable ASCII only.
    Status(u16, String),
    /// A token in the answer is not one this writes.
    BadToken(&'static str),
    /// A tenant, host or assertion is not one this sends.
    BadRequest(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disk(path, kind) => write!(f, "{path}: {kind}"),
            Self::BadAnswer(why) => write!(f, "the control plane's answer does not read: {why}"),
            Self::Status(status, message) => {
                write!(f, "the control plane answered {status}: {message}")
            }
            Self::BadToken(why) => write!(f, "a token in the answer is refused: {why}"),
            Self::BadRequest(why) => write!(f, "nothing sent: {why}"),
        }
    }
}

impl Error {
    /// Whether Felix refused a refresh token for good: it was spent, ran out,
    /// or its chain or principal was revoked. A new chain is the way on.
    #[must_use]
    pub fn ends_the_chain(&self) -> bool {
        matches!(self, Self::Status(400 | 401 | 403, _))
    }
}

/// What the helper last saw of the refresh file, to tell a service that is
/// refreshing from one that has stopped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Watch {
    seen: Option<([u8; 32], Duration)>,
}

impl Watch {
    /// Records the refresh file's digest at `now`, and returns since when it
    /// has been the same.
    pub fn observe(&mut self, digest: [u8; 32], now: Duration) -> Duration {
        match self.seen {
            Some((d, since)) if d == digest => since,
            _ => {
                self.seen = Some((digest, now));
                now
            }
        }
    }
}

/// Whether the service's chain is dead at `now`, the time since the epoch
/// (felix-tokens.md, "When it exchanges"): no token or no refresh file, or
/// a token more than [`DEAD_AFTER`] past its `exp` with a refresh file that
/// has not changed in that time. A token whose `exp` does not read counts
/// as expired at 0, so a garbled file is replaced once the refresh file has
/// been still for [`DEAD_AFTER`].
///
/// # Errors
///
/// A file that exists but cannot be read.
pub fn dead(
    data: &impl Data,
    service: TokenService,
    watch: &mut Watch,
    now: Duration,
) -> Result<bool, Error> {
    let token = read_optional(data, &service.path(service.token_file()))?;
    let refresh = read_optional(data, &service.path(service.refresh_file()))?;
    let (Some(token), Some(refresh)) = (token, refresh) else {
        return Ok(true);
    };
    let since = watch.observe(sha256(&refresh), now);
    let exp = Duration::from_secs(jwt_exp(&token).unwrap_or(0));
    let past = now.saturating_sub(exp) > DEAD_AFTER;
    let still = now.saturating_sub(since) > DEAD_AFTER;
    Ok(past && still)
}

/// What the helper has to do for a service's tokens.
#[derive(PartialEq, Eq)]
pub enum Need {
    /// Nothing: the token is good, or its service sees to it.
    Nothing,
    /// Spend this refresh token for a new pair.
    Refresh(Vec<u8>),
    /// A new chain, from an assertion.
    Exchange,
}

impl fmt::Debug for Need {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Nothing => "Nothing",
            Self::Refresh(_) => "Refresh(..)",
            Self::Exchange => "Exchange",
        })
    }
}

/// What the service's tokens need at `now`, the time since the epoch. For a
/// service that refreshes its own, a new chain once [`dead`]. For the others,
/// a refresh from [`REFRESH_BEFORE`] the token's `exp` on, and a new chain
/// when a file is missing or there is no refresh token in it.
///
/// # Errors
///
/// A file that exists but cannot be read.
pub fn need(
    data: &impl Data,
    service: TokenService,
    watch: &mut Watch,
    now: Duration,
) -> Result<Need, Error> {
    if service.refreshes_itself() {
        return Ok(match dead(data, service, watch, now)? {
            true => Need::Exchange,
            false => Need::Nothing,
        });
    }
    let token = read_optional(data, &service.path(service.token_file()))?;
    let refresh = read_optional(data, &service.path(service.refresh_file()))?;
    let (Some(token), Some(refresh)) = (token, refresh) else {
        return Ok(Need::Exchange);
    };
    let exp = Duration::from_secs(jwt_exp(&token).unwrap_or(0));
    if exp.saturating_sub(now) > REFRESH_BEFORE {
        return Ok(Need::Nothing);
    }
    let refresh = trim(&refresh);
    Ok(match is_refresh(refresh) {
        true => Need::Refresh(refresh.to_vec()),
        false => Need::Exchange,
    })
}

fn read_optional(data: &impl Data, path: &str) -> Result<Option<Vec<u8>>, Error> {
    match data.exists(path) {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(e) => return Err(Error::Disk(path.to_owned(), e.kind())),
    }
    data.read(path, TOKEN_MAX)
        .map(|b| Some(b.to_vec()))
        .map_err(|e| Error::Disk(path.to_owned(), e.kind()))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// The `exp` claim of a JWT, in seconds, read without checking anything
/// else: the payload is base64url, and `exp` a non-negative integer at its
/// top level.
#[must_use]
pub fn jwt_exp(token: &[u8]) -> Option<u64> {
    let token = trim(token);
    let mut parts = token.split(|&b| b == b'.');
    let (_, payload) = (parts.next()?, parts.next()?);
    parts.next()?;
    let json = base64url(payload)?;
    let mut exp = None;
    for (key, value) in flat_object(&json)? {
        if key == b"exp" {
            if exp.is_some() {
                return None;
            }
            exp = match value {
                Value::Number(n) => Some(n),
                _ => return None,
            };
        }
    }
    exp
}

/// The tenant's public keys, which Felix serves without a token
/// (felix-tokens.md, "One exchange", step 1). `host` is the control plane's
/// `host:port`.
///
/// # Errors
///
/// A tenant or host this does not send.
pub fn jwks_request(host: &str, tenant: &str) -> Result<Vec<u8>, Error> {
    check_host(host)?;
    check_tenant(tenant)?;
    Ok(format!(
        "GET /v1/tenants/{tenant}/.well-known/jwks.json HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes())
}

/// The exchange of an issuer assertion for the service's tokens
/// (felix-tokens.md, "One exchange", step 3).
///
/// # Errors
///
/// A tenant, host or assertion this does not send.
pub fn exchange_request(
    host: &str,
    tenant: &str,
    assertion: &[u8],
    service: TokenService,
) -> Result<Vec<u8>, Error> {
    check_host(host)?;
    check_tenant(tenant)?;
    let assertion = trim(assertion);
    if !is_jwt(assertion) {
        return Err(Error::BadRequest("the assertion is not a JWT"));
    }
    let body = format!("{{\"audience\":\"{}\"}}", service.audience());
    let mut request = format!(
        "POST /v1/tenants/{tenant}/token/exchange HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer ",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(assertion);
    request.extend_from_slice(b"\r\n\r\n");
    request.extend_from_slice(body.as_bytes());
    Ok(request)
}

/// The refresh of a pair by its refresh token, whose answer
/// [`exchange_answer`] reads too.
///
/// # Errors
///
/// A tenant, host or refresh token this does not send.
pub fn refresh_request(
    host: &str,
    tenant: &str,
    refresh: &[u8],
    service: TokenService,
) -> Result<Vec<u8>, Error> {
    check_host(host)?;
    check_tenant(tenant)?;
    // Two base64url parts and a dot, so it needs no escape in the JSON.
    if !is_refresh(refresh) {
        return Err(Error::BadRequest("the refresh token is not <id>.<secret>"));
    }
    let mut body = b"{\"refresh_token\":\"".to_vec();
    body.extend_from_slice(refresh);
    body.extend_from_slice(format!("\",\"audience\":\"{}\"}}", service.audience()).as_bytes());
    let mut request = format!(
        "POST /v1/tenants/{tenant}/token/refresh HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    Ok(request)
}

/// The two tokens of an exchange's answer.
#[derive(PartialEq, Eq)]
pub struct Tokens {
    /// The access token, a JWT.
    pub access: Vec<u8>,
    /// The refresh token, `<token id>.<secret>`.
    pub refresh: Vec<u8>,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tokens { .. }")
    }
}

/// Whether the tenant answered with its keys: a 200 means it exists, so an
/// assertion can be used.
///
/// # Errors
///
/// An answer that does not read, or any other status.
pub fn tenant_ready(answer: &[u8]) -> Result<(), Error> {
    let (status, body) = http_answer(answer)?;
    if status == 200 {
        Ok(())
    } else {
        Err(Error::Status(status, first_line(body)))
    }
}

/// The tokens in an exchange's answer.
///
/// # Errors
///
/// An answer that does not read, any status but 200, or tokens this does
/// not write: a missing or repeated field, an access token that is not a
/// JWT, or a refresh token that is not `<id>.<secret>`. An answer with no
/// refresh token is refused, since the service could not keep the chain.
pub fn exchange_answer(answer: &[u8]) -> Result<Tokens, Error> {
    let (status, body) = http_answer(answer)?;
    if status != 200 {
        return Err(Error::Status(status, first_line(body)));
    }
    let fields = flat_object(body).ok_or(Error::BadAnswer("the body is not a JSON object"))?;
    let mut access = None;
    let mut refresh = None;
    for (key, value) in fields {
        let slot = match key.as_slice() {
            b"felix_token" => &mut access,
            b"refresh_token" => &mut refresh,
            _ => continue,
        };
        if slot.is_some() {
            return Err(Error::BadToken("a field is repeated"));
        }
        match value {
            Value::String(s) => *slot = Some(s),
            _ => return Err(Error::BadToken("a token is not a string")),
        }
    }
    let access = access.ok_or(Error::BadToken("no felix_token"))?;
    let refresh = refresh.ok_or(Error::BadToken("no refresh_token"))?;
    if !is_jwt(&access) {
        return Err(Error::BadToken("felix_token is not a JWT"));
    }
    if !is_refresh(&refresh) {
        return Err(Error::BadToken("refresh_token is not <id>.<secret>"));
    }
    Ok(Tokens { access, refresh })
}

/// Writes the tokens: the refresh token first, then the access token, each
/// replaced whole (felix-tokens.md, "One exchange", step 4).
///
/// # Errors
///
/// A write that failed. If the second fails, the service has a new refresh
/// token and an old access token, which it refreshes.
pub fn save(data: &impl Data, service: TokenService, tokens: &Tokens) -> Result<(), Error> {
    for (file, bytes) in [
        (service.refresh_file(), &tokens.refresh),
        (service.token_file(), &tokens.access),
    ] {
        let path = service.path(file);
        data.write(&path, bytes, MODE_CREDENTIAL)
            .map_err(|e| Error::Disk(path.clone(), e.kind()))?;
    }
    Ok(())
}

/// The control plane as the helper reaches it: the address to connect
/// to, the `host:port` for the request, and the name its certificate must
/// carry. Formation gives core machines fixed addresses (formation.md), so
/// the URL names an IP address: `https://<address>:<port>`, IPv6 in
/// brackets. Nothing is looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlPlane {
    /// Where to connect.
    pub address: SocketAddr,
    /// The `Host` header.
    pub host: String,
    /// The name the server certificate must carry: the address.
    pub server_name: String,
}

/// Reads `FELIX_CONTROLPLANE_URL`.
///
/// # Errors
///
/// Anything but `https://`, an IP address, a port and nothing after.
pub fn control_plane(url: &str) -> Result<ControlPlane, Error> {
    let bad = Error::BadRequest("the control plane's URL is not https://<address>:<port>");
    let rest = url.strip_prefix("https://").ok_or(bad.clone())?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let address: SocketAddr = rest.parse().map_err(|_| bad.clone())?;
    if address.port() == 0 {
        return Err(bad);
    }
    Ok(ControlPlane {
        address,
        host: rest.to_owned(),
        server_name: address.ip().to_string(),
    })
}

/// What the issuer answered to Assert.
#[derive(PartialEq, Eq)]
pub enum Asserted {
    /// The assertion, a JWT.
    Assertion(Vec<u8>),
    /// Ask again after this long.
    Retry(Duration),
    /// Refused for good, for now: the reason, for the log.
    Refused(&'static str),
}

impl fmt::Debug for Asserted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Assertion(_) => f.write_str("Assertion(..)"),
            Self::Retry(d) => write!(f, "Retry({d:?})"),
            Self::Refused(why) => write!(f, "Refused({why})"),
        }
    }
}

/// The most a `retry` from the issuer is honoured for.
const RETRY_MAX: Duration = Duration::from_secs(3600);

/// Sends Assert over a connection made with [`TokenService::presents`]'s
/// certificate and reads the answer (issuer.md, "Assertions").
pub fn assert(conn: &mut impl Channel) -> Asserted {
    if conn.send(&Message::Assert).is_err() {
        return Asserted::Retry(CHECK_EVERY);
    }
    match conn.receive() {
        Ok(Message::Assertion { jwt, .. }) if is_jwt(jwt.as_bytes()) => {
            Asserted::Assertion(jwt.into_bytes())
        }
        Ok(Message::Assertion { .. }) => Asserted::Refused("the assertion is not a JWT"),
        Ok(Message::Refused(Refusal::Retry(delay))) => {
            Asserted::Retry(delay.clamp(Duration::from_secs(1), RETRY_MAX))
        }
        Ok(Message::Refused(Refusal::TokenRefused)) => Asserted::Refused("token_refused"),
        Ok(Message::Refused(Refusal::BadRequest)) => Asserted::Refused("bad_request"),
        Ok(_) => Asserted::Refused("a message out of turn"),
        Err(_) => Asserted::Retry(CHECK_EVERY),
    }
}

/// The wait after a failed attempt: doubling from [`CHECK_EVERY`] up to an
/// hour, as a failed renewal's (felix-tokens.md, "Failures").
#[must_use]
pub fn backoff(failures: u32) -> Duration {
    CHECK_EVERY
        .checked_mul(1u32.checked_shl(failures.min(6)).unwrap_or(64))
        .unwrap_or(RETRY_MAX)
        .min(RETRY_MAX)
}

/// When each of a helper's two duties, the certificates and the tokens, is
/// next due, in seconds on the caller's clock. They share one loop, and the wait
/// of one is never cut short by the other's: a refused renewal waits its
/// hour, and the issuer's own `retry` is kept, while the tokens are checked
/// each minute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Due(u64);

impl Due {
    /// Whether it is due at `now`.
    #[must_use]
    pub fn is(self, now: u64) -> bool {
        now >= self.0
    }

    /// Due again `wait` after `now`.
    pub fn after(&mut self, now: u64, wait: Duration) {
        self.0 = now.saturating_add(wait.as_secs());
    }

    /// How long from `now` until it is due.
    #[must_use]
    pub fn wait(self, now: u64) -> Duration {
        Duration::from_secs(self.0.saturating_sub(now))
    }
}

/// The waits between a helper's failed attempts at an exchange
/// (felix-tokens.md, "Failures").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waits {
    failures: u32,
}

impl Waits {
    /// The chain is alive, or a new one is written.
    pub fn done(&mut self) {
        self.failures = 0;
    }

    /// The wait after a failure. `given` is one that says its own: the
    /// issuer's `retry`, or the next check while the cluster has not
    /// formed, which asked nothing of the issuer. It counts as no failure.
    pub fn failed(&mut self, given: Option<Duration>) -> Duration {
        if let Some(wait) = given {
            return wait;
        }
        let wait = backoff(self.failures);
        self.failures = self.failures.saturating_add(1);
        wait
    }
}

fn check_host(host: &str) -> Result<(), Error> {
    let ok = !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    if ok {
        Ok(())
    } else {
        Err(Error::BadRequest("the control plane's host"))
    }
}

/// A tenant's name, as Felix takes one: 1 to 63 of `a-z`, `0-9`, `-` and `_`.
///
/// # Errors
///
/// [`Error::BadRequest`].
pub fn check_tenant(tenant: &str) -> Result<(), Error> {
    let ok = !tenant.is_empty()
        && tenant.len() <= 63
        && tenant
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    if ok {
        Ok(())
    } else {
        Err(Error::BadRequest("the tenant"))
    }
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i.saturating_add(1));
    bytes.get(start..end).unwrap_or_default()
}

fn is_b64url(part: &[u8]) -> bool {
    !part.is_empty()
        && part
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Three base64url parts, at most [`TOKEN_MAX`].
fn is_jwt(token: &[u8]) -> bool {
    token.len() <= TOKEN_MAX
        && token.split(|&b| b == b'.').filter(|p| is_b64url(p)).count() == 3
        && token.iter().filter(|&&b| b == b'.').count() == 2
}

/// Felix's `<token id>.<secret>`: two base64url parts.
fn is_refresh(token: &[u8]) -> bool {
    token.len() <= 1024
        && token.iter().filter(|&&b| b == b'.').count() == 1
        && token.split(|&b| b == b'.').all(is_b64url)
}

fn base64url(text: &[u8]) -> Option<Vec<u8>> {
    let value = |b: u8| -> Option<u32> {
        let v = match b {
            b'A'..=b'Z' => b.wrapping_sub(b'A'),
            b'a'..=b'z' => b.wrapping_sub(b'a').wrapping_add(26),
            b'0'..=b'9' => b.wrapping_sub(b'0').wrapping_add(52),
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        Some(u32::from(v))
    };
    let mut out = Vec::with_capacity(text.len());
    for chunk in text.chunks(4) {
        if chunk.len() == 1 {
            return None;
        }
        let mut n = 0u32;
        for (shift, &b) in [18u32, 12, 6, 0].iter().zip(chunk) {
            n |= value(b)?.checked_shl(*shift)?;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(bytes.get(1..chunk.len())?);
    }
    Some(out)
}

/// Whether `answer` holds a whole HTTP answer: its head and as many body
/// bytes as its `Content-Length` says, so the reader can stop without
/// waiting for the server to close. Anything that does not read counts as
/// whole, so the reader stops and [`exchange_answer`] says why.
#[must_use]
pub fn answer_whole(answer: &[u8]) -> bool {
    match http_answer(answer) {
        Ok(_) => true,
        Err(Error::BadAnswer("no end to the head")) => answer.len() >= HEAD_MAX,
        Err(Error::BadAnswer("the body is not its length")) => {
            // Shorter: wait for more. Longer: whole, and refused.
            answer
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .is_some_and(|end| {
                    let body = answer.len().saturating_sub(end.saturating_add(4));
                    content_length(answer).is_some_and(|length| body > length)
                })
        }
        Err(_) => true,
    }
}

fn content_length(answer: &[u8]) -> Option<usize> {
    let text =
        std::str::from_utf8(answer.get(..answer.windows(4).position(|w| w == b"\r\n\r\n")?)?)
            .ok()?;
    text.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
}

/// The status and the body of an HTTP/1.1 answer with a `Content-Length`.
pub(crate) fn http_answer(answer: &[u8]) -> Result<(u16, &[u8]), Error> {
    let end = answer
        .windows(4)
        .take(HEAD_MAX)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::BadAnswer("no end to the head"))?;
    let head = answer
        .get(..end)
        .ok_or(Error::BadAnswer("no end to the head"))?;
    let head = std::str::from_utf8(head).map_err(|_| Error::BadAnswer("the head is not text"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .filter(|code| code.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|code| code.parse().ok())
        .ok_or(Error::BadAnswer("no status"))?;
    let mut length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(Error::BadAnswer("a header has no colon"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::BadAnswer("a transfer encoding"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(Error::BadAnswer("two lengths"));
            }
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::BadAnswer("a bad length"));
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| Error::BadAnswer("a bad length"))?,
            );
        }
    }
    let length = length.ok_or(Error::BadAnswer("no length"))?;
    if length > TOKEN_MAX {
        return Err(Error::BadAnswer("the body is too long"));
    }
    let body = end
        .checked_add(4)
        .and_then(|start| answer.get(start..))
        .ok_or(Error::BadAnswer("no body"))?;
    if body.len() != length {
        return Err(Error::BadAnswer("the body is not its length"));
    }
    Ok((status, body))
}

pub(crate) fn first_line(body: &[u8]) -> String {
    body.iter()
        .take_while(|&&b| b != b'\n')
        .take(200)
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '?'
            }
        })
        .collect()
}

/// A top-level JSON value, as far as this needs one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Value {
    /// A string with no escapes.
    String(Vec<u8>),
    /// A non-negative integer.
    Number(u64),
    /// Anything else: kept out of the way, never used.
    Other,
}

/// The keys and values of a JSON object, top level only. Strings with
/// escapes are read as [`Value::Other`]; nested values are skipped.
pub(crate) fn flat_object(json: &[u8]) -> Option<Vec<(Vec<u8>, Value)>> {
    let mut p = Parser { s: json, i: 0 };
    p.ws();
    p.expect(b'{')?;
    let mut fields = Vec::new();
    p.ws();
    if p.peek() == Some(b'}') {
        p.step();
    } else {
        loop {
            p.ws();
            let key = match p.string()? {
                (s, false) => s,
                (_, true) => return None,
            };
            p.ws();
            p.expect(b':')?;
            p.ws();
            let value = p.value(0)?;
            fields.push((key, value));
            p.ws();
            match p.next()? {
                b',' => {}
                b'}' => break,
                _ => return None,
            }
        }
    }
    p.ws();
    (p.i == json.len()).then_some(fields)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.step();
        Some(b)
    }

    fn step(&mut self) {
        self.i = self.i.saturating_add(1);
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        (self.next()? == b).then_some(())
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.step();
        }
    }

    /// A string's bytes, and whether it held an escape.
    fn string(&mut self) -> Option<(Vec<u8>, bool)> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        let mut escaped = false;
        loop {
            match self.next()? {
                b'"' => return Some((out, escaped)),
                b'\\' => {
                    escaped = true;
                    self.next()?;
                }
                b if b < 0x20 => return None,
                b => out.push(b),
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > DEPTH_MAX {
            return None;
        }
        match self.peek()? {
            b'"' => Some(match self.string()? {
                (s, false) => Value::String(s),
                (_, true) => Value::Other,
            }),
            b'0'..=b'9' => {
                let start = self.i;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.step();
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                    while matches!(
                        self.peek(),
                        Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                    ) {
                        self.step();
                    }
                    return Some(Value::Other);
                }
                let text = std::str::from_utf8(self.s.get(start..self.i)?).ok()?;
                Some(text.parse().map_or(Value::Other, Value::Number))
            }
            b'-' => {
                self.step();
                while matches!(
                    self.peek(),
                    Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                ) {
                    self.step();
                }
                Some(Value::Other)
            }
            b't' => self.word(b"true"),
            b'f' => self.word(b"false"),
            b'n' => self.word(b"null"),
            open @ (b'[' | b'{') => {
                self.step();
                let close = if open == b'[' { b']' } else { b'}' };
                self.ws();
                if self.peek() == Some(close) {
                    self.step();
                    return Some(Value::Other);
                }
                loop {
                    self.ws();
                    if open == b'{' {
                        self.string()?;
                        self.ws();
                        self.expect(b':')?;
                        self.ws();
                    }
                    self.value(depth.saturating_add(1))?;
                    self.ws();
                    match self.next()? {
                        b',' => {}
                        b if b == close => return Some(Value::Other),
                        _ => return None,
                    }
                }
            }
            _ => None,
        }
    }

    fn word(&mut self, word: &[u8]) -> Option<Value> {
        let end = self.i.checked_add(word.len())?;
        (self.s.get(self.i..end)? == word).then(|| {
            self.i = end;
            Value::Other
        })
    }
}

#[cfg(test)]
mod tests;
