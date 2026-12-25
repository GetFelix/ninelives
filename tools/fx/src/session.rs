//! A signed-in person's Felix session (sign-in.md, "The flow", steps 4 and
//! 5; fx.md, "`fx idp` and `fx login`").
//!
//! 4. **Exchange.** Right after `nl-people` certifies the sign-in's key, `fx
//!    login` presents the ID token at the control plane's
//!    `/v1/tenants/{t}/token/exchange` for the `felix-broker` audience, over
//!    TLS with the person's certificate and its key from the keyring, which
//!    Felix binds the exchange to (S10). The ID token is dropped after it. A
//!    403 "no permissions" is a sign-in Felix grants nothing to yet: the
//!    principal fx prints is what an operator grants to (choice 5).
//! 5. **Session.** The access token and the refresh token are kept in the
//!    kernel's user keyring beside the key, never in a file (I6), each
//!    removed by the kernel when it ends and no later than the certificate.
//!    A command that reaches the brokers as the person takes the token from
//!    there, refreshed over the same certificate when it has less than
//!    [`MARGIN`] left. When Felix refuses the refresh, the session is over
//!    (12 hours, End sessions, or grants gone) and only a new sign-in starts
//!    another: fx holds no ID token to exchange again.
//!
//! The person's certificate is presented to the control plane and the
//! brokers alone, the two places that trust the People root (I7).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ninelives_join::felixtoken::{self, Tokens};
use ninelives_join::pem;
use ninelives_reader::conn::Presents;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::controlplane::{CpConn, Failed, Https};
use crate::login::{FILE, KeyStore, key_name, principal, spki_of};
use crate::render::escape;
use crate::tokens::{Audience, Felix, Got, MARGIN, Store};

/// The one audience a person's session in fx holds: the brokers. fx has no
/// command that calls the control plane's API as a person.
pub(crate) const AUDIENCE: Audience = Audience::Broker;

/// The keyring's name for a token of the sign-in whose key is `key`.
pub(crate) fn token_name(key: &str, audience: Audience, refresh: bool) -> String {
    let kind = if refresh { "refresh" } else { "jwt" };
    format!("{key}:{}.{kind}", audience.word())
}

/// The person's certificate, the People intermediate and the key, as `fx
/// login` keeps them.
pub(crate) struct Identity {
    /// The leaf, then the intermediate, DER.
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) pkcs8: Zeroizing<Vec<u8>>,
    /// The principal id the leaf names.
    pub(crate) principal: String,
    /// The leaf's `notAfter`, seconds.
    pub(crate) not_after: u64,
    /// The keyring's name for the key.
    pub(crate) key: String,
}

impl Identity {
    /// As rustls takes it.
    pub(crate) fn tls(&self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let chain = self
            .chain
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.to_vec()));
        (chain, key)
    }

    /// As the reader takes it, for the brokers.
    fn held(&self) -> ninelives_reader::conn::Identity {
        ninelives_reader::conn::Identity {
            chain: self.chain.clone(),
            key: self.pkcs8.to_vec(),
        }
    }

    /// Seconds from `now` until the certificate ends, at least 1: what the
    /// keyring keeps a token for at most.
    fn left(&self, now: u64) -> u64 {
        self.not_after.saturating_sub(now).max(1)
    }
}

/// Why there is no identity to present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    /// No `person.pem` for the tenant here, or one that does not read.
    NotSignedIn,
    /// The certificate has under [`MARGIN`] left, or has not started.
    Ending,
    /// The key is not in the keyring, or is not the certificate's (a
    /// reboot, a new login session, or its timeout).
    KeyGone,
}

impl Missing {
    pub(crate) fn say(self, tenant: &str) -> String {
        match self {
            Missing::NotSignedIn => format!(
                "nobody is signed in here for tenant {tenant}: give --token-file or \
                 FX_TOKEN_FILE, or sign in with fx login --idp"
            ),
            Missing::Ending => {
                "your sign-in ends within 10 minutes, or has ended: run fx login --idp again"
                    .to_owned()
            }
            Missing::KeyGone => {
                "your sign-in's key is no longer in the kernel keyring (a restart or a new login \
                 session ends it): run fx login --idp again"
                    .to_owned()
            }
        }
    }
}

/// The certificate in `store` and its key in `keys`, if both are there,
/// belong together and are good for [`MARGIN`] more at `now`.
pub(crate) fn load(
    store: &Store,
    keys: &mut dyn KeyStore,
    now: u64,
) -> Result<Result<Identity, Missing>, String> {
    let path = store.file_path(FILE);
    let Some(text) = store.read_file(&path)? else {
        return Ok(Err(Missing::NotSignedIn));
    };
    let Some(chain) = pem::decode_all(pem::CERTIFICATE, &text) else {
        return Ok(Err(Missing::NotSignedIn));
    };
    let [leaf, _] = chain.as_slice() else {
        return Ok(Err(Missing::NotSignedIn));
    };
    let Ok(cert) = ninelives_join::der::parse(leaf) else {
        return Ok(Err(Missing::NotSignedIn));
    };
    let Some(principal) = principal(leaf) else {
        return Ok(Err(Missing::NotSignedIn));
    };
    if cert.not_before > now || cert.not_after < now.saturating_add(MARGIN) {
        return Ok(Err(Missing::Ending));
    }
    let not_after = cert.not_after;
    let spki = cert.spki.to_vec();
    let key = key_name(store);
    let Some(pkcs8) = keys.get(&key)? else {
        return Ok(Err(Missing::KeyGone));
    };
    if spki_of(&pkcs8).map(|s| s.to_vec()) != Some(spki) {
        return Ok(Err(Missing::KeyGone));
    }
    Ok(Ok(Identity {
        chain,
        pkcs8,
        principal,
        not_after,
        key,
    }))
}

/// Whether `who`'s session holds a refresh token, so a command can go on
/// without a sign-in.
pub(crate) fn has_chain(keys: &mut dyn KeyStore, who: &Identity) -> Result<bool, String> {
    Ok(keys.get(&token_name(&who.key, AUDIENCE, true))?.is_some())
}

/// Takes `who`'s tokens out of the keyring: a new sign-in's chain replaces
/// them, and a refused one leaves none behind.
pub(crate) fn forget(keys: &mut dyn KeyStore, key: &str) -> Result<(), String> {
    keys.remove(&token_name(key, AUDIENCE, true))?;
    keys.remove(&token_name(key, AUDIENCE, false))
}

/// How the exchange went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exchanged {
    /// A session: a token for the brokers, refreshed until the certificate
    /// ends.
    Session,
    /// Felix gives this principal and its groups no permission at the
    /// brokers in the tenant: a 403 "no permissions". Nothing is kept.
    NoGrants,
}

/// The exchange of a new sign-in's ID token (step 4). Held under the
/// tenant's lock. The ID token is the caller's to drop.
pub(crate) fn exchange(
    store: &Store,
    keys: &mut dyn KeyStore,
    who: &Identity,
    felix: &mut dyn Felix,
    id_token: &[u8],
    now: u64,
) -> Result<Exchanged, String> {
    let _lock = store.lock()?;
    forget(keys, &who.key)?;
    let answer = felix
        .exchange(id_token, AUDIENCE)
        .map_err(|failed| failed.message)?;
    let tokens = match felixtoken::exchange_answer(&answer) {
        Ok(tokens) => tokens,
        Err(felixtoken::Error::Status(403, said)) if no_permissions(&said) => {
            return Ok(Exchanged::NoGrants);
        }
        Err(e) => return Err(exchange_refused(&e)),
    };
    keep(keys, who, &tokens, now)?;
    // An access token lives no longer than the ID token it came from: one
    // that ends within the margin is refreshed into a full one now.
    if !good(keys, who, now)? {
        refresh(keys, who, felix, now)?;
    }
    Ok(Exchanged::Session)
}

/// A token for the brokers good for [`MARGIN`] more at `now`: the one held,
/// or a refreshed one (step 5). Held under the tenant's lock.
pub(crate) fn ensure(
    store: &Store,
    keys: &mut dyn KeyStore,
    who: &Identity,
    felix: &mut dyn Felix,
    now: u64,
) -> Result<(Zeroizing<String>, Got), String> {
    let _lock = store.lock()?;
    let got = if good(keys, who, now)? {
        Got::Held
    } else {
        refresh(keys, who, felix, now)?;
        Got::Refreshed
    };
    let token = keys
        .get(&token_name(&who.key, AUDIENCE, false))?
        .ok_or("the kernel keyring did not keep the token: run fx login --idp again")?;
    let token = String::from_utf8(token.to_vec())
        .map_err(|_| "the token in the kernel keyring does not read".to_owned())?;
    Ok((Zeroizing::new(token), got))
}

/// Whether the access token held is good for [`MARGIN`] more.
fn good(keys: &mut dyn KeyStore, who: &Identity, now: u64) -> Result<bool, String> {
    Ok(keys
        .get(&token_name(&who.key, AUDIENCE, false))?
        .and_then(|t| felixtoken::jwt_exp(&t))
        .is_some_and(|exp| exp >= now.saturating_add(MARGIN)))
}

/// Keeps `tokens` in the keyring: the refresh token first, as Felix asks,
/// until the certificate ends; then the access token, until it ends. Both
/// must be issued to `who`'s principal.
fn keep(keys: &mut dyn KeyStore, who: &Identity, tokens: &Tokens, now: u64) -> Result<(), String> {
    let access = std::str::from_utf8(&tokens.access).unwrap_or_default();
    if ninelives_reader::names::principal(access).as_deref() != Some(who.principal.as_str()) {
        forget(keys, &who.key)?;
        return Err(
            "Felix answered with a token for another principal than your certificate's; \
             nothing is kept"
                .to_owned(),
        );
    }
    let exp = felixtoken::jwt_exp(&tokens.access)
        .ok_or("Felix answered with a token that has no end; nothing is kept")?;
    let ttl = |until: u64| u32::try_from(until.min(who.not_after).saturating_sub(now).max(1));
    let left = u32::try_from(who.left(now)).unwrap_or(u32::MAX);
    keys.put(&token_name(&who.key, AUDIENCE, true), &tokens.refresh, left)?;
    keys.put(
        &token_name(&who.key, AUDIENCE, false),
        &tokens.access,
        ttl(exp).unwrap_or(left),
    )
}

/// Refreshes with the refresh token held, over `who`'s certificate. Once
/// sent, the refresh token is gone unless a replacement came: one whose
/// answer was lost may be spent, and Felix ends the chain if a spent one
/// comes back. A refusal ends the session.
fn refresh(
    keys: &mut dyn KeyStore,
    who: &Identity,
    felix: &mut dyn Felix,
    now: u64,
) -> Result<(), String> {
    let name = token_name(&who.key, AUDIENCE, true);
    let Some(current) = keys.get(&name)? else {
        return Err(
            "this sign-in has no Felix session (its exchange did not finish, or the session \
             ended): run fx login --idp again"
                .to_owned(),
        );
    };
    let answer = match felix.refresh(&current, AUDIENCE) {
        Ok(answer) => answer,
        Err(Failed {
            sent: false,
            message,
        }) => return Err(message),
        Err(Failed { message, .. }) => {
            forget(keys, &who.key)?;
            return Err(format!(
                "{message}; the refresh token may have been spent, so it is set aside: run fx \
                 login --idp again"
            ));
        }
    };
    match felixtoken::exchange_answer(&answer) {
        Ok(tokens) => keep(keys, who, &tokens, now),
        Err(felixtoken::Error::Status(status @ (401 | 403), said)) => {
            forget(keys, &who.key)?;
            Err(format!(
                "Felix ended your session ({status}: {}): it ran its 12 hours, an operator ended \
                 it, or your grants are gone. Run fx login --idp again",
                escape(said.as_bytes())
            ))
        }
        Err(e) => {
            forget(keys, &who.key)?;
            Err(format!(
                "the refresh was not answered with tokens ({}); the refresh token is set aside: \
                 run fx login --idp again",
                escape(e.to_string().as_bytes())
            ))
        }
    }
}

/// Whether a 403's body is Felix's "no permissions": RBAC gives the
/// principal and its groups nothing for the audience.
fn no_permissions(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(serde_json::Value::as_str)
                .map(|m| m == "no permissions")
        })
        .unwrap_or(false)
}

/// The words for an exchange Felix refused.
fn exchange_refused(e: &felixtoken::Error) -> String {
    let said = escape(e.to_string().as_bytes());
    match e {
        felixtoken::Error::Status(401 | 403, _) => format!(
            "{said}: Felix did not take your ID token for this tenant. The tenant may not trust \
             your identity provider (fx idp add), your principal may have been revoked, or the \
             control plane's clock is off"
        ),
        _ => said,
    }
}

/// Where a person's session is, as a command's settings give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) tenant: String,
    pub(crate) token_dir: PathBuf,
    /// The control plane's `host:port`, where the token is refreshed.
    pub(crate) control_plane: String,
    /// The cluster CA, which the control plane's certificate chains to.
    pub(crate) ca_file: PathBuf,
    pub(crate) timeout: Duration,
}

/// What a command presents as the signed-in person, readied once before it
/// connects ([`Presents::prepare`]).
pub(crate) struct Session {
    pub(crate) settings: Settings,
    ready: Mutex<Option<Ready>>,
}

struct Ready {
    identity: Identity,
    token: Zeroizing<String>,
}

impl Session {
    pub(crate) fn new(settings: Settings) -> Arc<Session> {
        Arc::new(Session {
            settings,
            ready: Mutex::new(None),
        })
    }

    fn with_ready<T>(&self, f: impl FnOnce(&Ready) -> T) -> Result<T, String> {
        let ready = self
            .ready
            .lock()
            .map_err(|_| "the session's lock was poisoned".to_owned())?;
        ready.as_ref().map(f).ok_or_else(|| {
            "the session was not readied before connecting; this is a bug in fx".to_owned()
        })
    }
}

impl Presents for Session {
    fn prepare(&self) -> Result<(), String> {
        let mut ready = self
            .ready
            .lock()
            .map_err(|_| "the session's lock was poisoned".to_owned())?;
        if ready.is_some() {
            return Ok(());
        }
        if let Some(why) = crate::login::unsupported() {
            return Err(why.to_owned());
        }
        let s = &self.settings;
        let store = Store::open(&s.token_dir, &s.tenant)?;
        let keys = &mut crate::login::Kernel;
        let now = crate::tokens::now();
        let identity = load(&store, keys, now)?.map_err(|m| m.say(&s.tenant))?;
        let (chain, key) = identity.tls();
        let mut felix = Https::with_identity(&control_plane(s), chain, key)?;
        let (token, _) = ensure(&store, keys, &identity, &mut felix, now)?;
        *ready = Some(Ready { identity, token });
        Ok(())
    }

    fn identity(&self) -> Result<ninelives_reader::conn::Identity, String> {
        self.with_ready(|r| r.identity.held())
    }

    fn token(&self) -> Result<String, String> {
        self.with_ready(|r| r.token.to_string())
    }
}

/// The control plane, as a session reaches it: no token file and no
/// certificate file, since both are held.
pub(crate) fn control_plane(s: &Settings) -> CpConn {
    CpConn {
        address: s.control_plane.clone(),
        tenant: s.tenant.clone(),
        token_file: None,
        ca_file: s.ca_file.clone(),
        identity: None,
        timeout: s.timeout,
    }
}

#[cfg(test)]
pub(crate) mod tests;
