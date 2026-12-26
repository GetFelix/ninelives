//! Felix assertions on the issuer's side (issuer.md, "Assertions"). An
//! Assert, on a connection whose client certificate is a current
//! `felix:principal:` certificate, gets an ES256 JWT or Refused. So does
//! one from a listed operator's certificate, as on an Admin connection: its
//! assertion names `op/<operator>` in group `operators`, which the cluster
//! tenant makes tenant admin (formation.md, "Operators' Felix access").
//!
//! Assertions are not recorded in the registry. Each is good for 60
//! seconds, and Felix records its `jti` (0009). What the issuer keeps is a
//! count per principal, in memory: 24 in any 24 hours, and an alert on the
//! sixth, since a service with a working refresh chain asks for none.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::Duration;

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::wire::{Kind, MAX_JWT, MAX_RETRY_DELAY, Message, Refusal};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};

use crate::cert::{self, Cas, hex};
use crate::entry::AlertKind;
use crate::join::Stop;
use crate::registry::{Disk, Registry};
use crate::renew::{self, Fail};
use crate::service::Service;
use crate::state::key_hash;

/// The group an operator's assertion carries, which the cluster tenant
/// makes tenant admin (formation.md, "The cluster tenant").
pub const OPERATORS: &str = "operators";

/// The `sub` of an operator's assertion: `op/<name>` (formation.md,
/// "Operators' Felix access"). An operator name is lowercase letters,
/// digits, `.`, `-`, `_` and `@`, so it needs no escaping.
#[must_use]
pub fn operator_subject(name: &str) -> String {
    format!("op/{name}")
}

/// How long an assertion is good for: `exp` is `iat` plus this, in seconds.
pub const LIFETIME: u64 = 60;
/// Assertions one principal may have in any 24 hours.
pub const PER_DAY: usize = 24;
/// The count, within 24 hours, at which an assertion raises an alert.
pub const ALERT_AT: usize = 6;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// What happened, for the issuer's log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// An assertion signed and sent for a machine's service.
    Asserted,
    /// An assertion signed and sent for this operator.
    Operator(String),
    /// Refused, and why.
    Refused(Why),
}

/// Why an assertion was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The client certificate is not one this issuer signed.
    Certificate,
    /// The client certificate is the issuer's but not current: retired, or
    /// an incarnation the node no longer has.
    NotCurrent,
    /// A refused serial, or a revoked node's certificate (alerted).
    Refused,
    /// A superseded serial (alerted): two holders of one certificate.
    Superseded,
    /// The client certificate has run out.
    Expired,
    /// A certificate of a kind that is not a Felix principal: the control
    /// plane's, or a broker's server or internal certificate.
    Kind,
    /// An operator's key that was removed from the list, or a listed one
    /// while the list has run out: it gets no assertion, as it may send no
    /// Admin but the next list.
    Operator,
    /// The principal has had its 24 in 24 hours.
    Limit,
    /// The key could not sign, or the token came out too long: a bug.
    Sign,
}

/// The refusal the wire carries for `why`.
#[must_use]
pub fn refusal(why: Why, retry: Duration) -> Refusal {
    match why {
        Why::Limit => Refusal::Retry(retry),
        _ => Refusal::TokenRefused,
    }
}

/// An assertion key: a P-256 key in PKCS#8, as `assert-<kid>.key` holds.
pub struct Key {
    pair: EcdsaKeyPair,
    kid: [u8; 16],
    id: String,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A key that is not a P-256 key in PKCS#8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a P-256 key in PKCS#8")
    }
}

impl std::error::Error for KeyError {}

/// A key id that names neither of the issuer's assertion keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownKey;

impl fmt::Display for UnknownKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the registry's active assertion key is not in the config")
    }
}

impl std::error::Error for UnknownKey {}

impl Key {
    /// Reads a key.
    ///
    /// # Errors
    ///
    /// Not a P-256 key in PKCS#8.
    pub fn from_pkcs8(der: &[u8], rng: &dyn SecureRandom) -> Result<Self, KeyError> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, rng)
            .map_err(|_| KeyError)?;
        let spki = spki(&pair).ok_or(KeyError)?;
        let digest = Sha256::digest(spki);
        let kid: [u8; 16] = digest
            .get(..16)
            .and_then(|k| k.try_into().ok())
            .ok_or(KeyError)?;
        Ok(Self {
            pair,
            kid,
            id: base64url(&kid),
        })
    }

    /// The key's id, as the JWT header's `kid`: the first 16 bytes of the
    /// SHA-256 of its SubjectPublicKeyInfo, in base64url.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The key's id as bytes, before base64url: what KeyActive and the
    /// Admin wire carry.
    #[must_use]
    pub fn kid(&self) -> [u8; 16] {
        self.kid
    }

    /// The public key as a SubjectPublicKeyInfo.
    #[must_use]
    pub fn spki(&self) -> Option<[u8; SPKI_LEN]> {
        spki(&self.pair)
    }
}

fn spki(pair: &EcdsaKeyPair) -> Option<[u8; SPKI_LEN]> {
    let point = pair.public_key().as_ref();
    let mut out = [0; SPKI_LEN];
    let (prefix, rest) = out.split_at_mut(SPKI_PREFIX.len());
    prefix.copy_from_slice(&SPKI_PREFIX);
    (rest.len() == point.len()).then(|| rest.copy_from_slice(point))?;
    Some(out)
}

/// The names an assertion carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names {
    issuer: String,
    audience: String,
}

/// A name that cannot go in a token as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameError(pub String);

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} cannot go in an assertion", self.0)
    }
}

impl std::error::Error for NameError {}

impl Names {
    /// `issuer` is the cluster's issuer name, the one on `server.pem`;
    /// `audience` the control plane's name from `config`. Both are DNS
    /// names, so each must be visible ASCII with nothing JSON escapes.
    ///
    /// # Errors
    ///
    /// A name that is empty, too long, or has a character outside that.
    pub fn new(issuer: &str, audience: &str) -> Result<Self, NameError> {
        for name in [issuer, audience] {
            let plain = (1..=253).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
            if !plain {
                return Err(NameError(name.to_owned()));
            }
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
        })
    }
}

/// The issuer's side of assertions: its active key, the names, and the
/// counts per principal.
#[derive(Debug)]
pub struct Assertions {
    names: Names,
    active: Key,
    standby: Option<Key>,
    /// Per principal, the times of its assertions in the last 24 hours,
    /// oldest first.
    counts: BTreeMap<String, VecDeque<u64>>,
}

/// The time a principal waits for its oldest assertion to leave the
/// window, in whole seconds, within what the wire carries.
fn wait(oldest: u64, now: u64) -> Duration {
    let ms = oldest.saturating_add(DAY_MS).saturating_sub(now);
    let secs = ms.div_ceil(1000).clamp(1, u64::from(MAX_RETRY_DELAY));
    Duration::from_secs(secs)
}

impl Assertions {
    /// Signs with `active`; `standby` is the config's second key, which
    /// the operator tool exports and an admin command makes active.
    #[must_use]
    pub fn new(names: Names, active: Key, standby: Option<Key>) -> Self {
        Self {
            names,
            active,
            standby,
            counts: BTreeMap::new(),
        }
    }

    /// The key it signs with.
    #[must_use]
    pub fn active(&self) -> &Key {
        &self.active
    }

    /// The second key, if the config names one.
    #[must_use]
    pub fn standby(&self) -> Option<&Key> {
        self.standby.as_ref()
    }

    /// Makes the key `kid` the active one, swapping it with the standby.
    /// `Ok` also if it is active already.
    ///
    /// # Errors
    ///
    /// Neither key has that id.
    pub fn activate(&mut self, kid: &[u8; 16]) -> Result<(), UnknownKey> {
        if self.active.kid == *kid {
            return Ok(());
        }
        match self.standby.take() {
            Some(standby) if standby.kid == *kid => {
                self.standby = Some(std::mem::replace(&mut self.active, standby));
                Ok(())
            }
            other => {
                self.standby = other;
                Err(UnknownKey)
            }
        }
    }

    /// Answers an Assert on a connection that presented `client`, at `now`
    /// in milliseconds.
    ///
    /// # Errors
    ///
    /// The registry is poisoned: stop with exit 78.
    pub fn assert<D: Disk>(
        &mut self,
        registry: &mut Registry<D>,
        cas: &Cas,
        rng: &dyn SecureRandom,
        client: &[u8],
        now: u64,
    ) -> Result<(Message, Note), Stop> {
        match self.attempt(registry, cas, rng, client, now) {
            Ok((message, None)) => Ok((message, Note::Asserted)),
            Ok((message, Some(operator))) => Ok((message, Note::Operator(operator))),
            Err(Refuse::Why(why, retry)) => {
                Ok((Message::Refused(refusal(why, retry)), Note::Refused(why)))
            }
            Err(Refuse::Stop(stop)) => Err(stop),
        }
    }

    fn attempt<D: Disk>(
        &mut self,
        registry: &mut Registry<D>,
        cas: &Cas,
        rng: &dyn SecureRandom,
        client: &[u8],
        now: u64,
    ) -> Result<(Message, Option<String>), Refuse> {
        let (subject, groups, operator) = match operator(registry, client, now) {
            Some(Ok(name)) => (
                operator_subject(&name),
                vec![OPERATORS.to_owned()],
                Some(name),
            ),
            Some(Err(why)) => return Err(why.into()),
            None => {
                let (subject, groups) = Self::service(registry, cas, client, now)?;
                (subject, groups, None)
            }
        };
        let times = self.counts.entry(subject.clone()).or_default();
        while times
            .front()
            .is_some_and(|&t| t.saturating_add(DAY_MS) <= now)
        {
            times.pop_front();
        }
        if times.len() >= PER_DAY {
            let oldest = times.front().copied().unwrap_or(now);
            return Err(Refuse::Why(Why::Limit, wait(oldest, now)));
        }
        let jwt = self.token(rng, &subject, &groups, now)?;
        let times = self.counts.entry(subject.clone()).or_default();
        times.push_back(now);
        if times.len() == ALERT_AT {
            renew::alert(registry, AlertKind::Assertions, subject.into_bytes(), now)?;
        }
        self.forget(now);
        Ok((
            Message::Assertion {
                jwt,
                time: Duration::from_millis(now),
            },
            operator,
        ))
    }

    /// The subject and groups of a machine service's assertion, from its
    /// certificate: current, unrefused, unexpired, of a Felix principal's
    /// kind.
    fn service<D: Disk>(
        registry: &mut Registry<D>,
        cas: &Cas,
        client: &[u8],
        now: u64,
    ) -> Result<(String, Vec<String>), Refuse> {
        let presented = cert::presented(client).ok_or(Why::Certificate)?;
        let who = renew::check_client(
            registry,
            cas,
            client,
            &presented,
            now,
            renew::Expiry::Refuse,
        )?;
        if who.superseded_by.is_some() {
            renew::alert(
                registry,
                AlertKind::SerialSuperseded,
                who.serial.to_vec(),
                now,
            )?;
            return Err(Why::Superseded.into());
        }
        let groups = match who.kind {
            Kind::FelixdClient => vec!["felixd".to_owned()],
            Kind::BrokerControlPlaneClient => {
                vec!["broker".to_owned(), format!("node-{}", who.node)]
            }
            _ => return Err(Why::Kind.into()),
        };
        // The service comes from the certificate's kind, never the request.
        let subject = format!(
            "nl/{}/{}/{}",
            who.node,
            hex(&presented.incarnation),
            Service::of(who.kind).name()
        );
        Ok((subject, groups))
    }

    /// Drops principals with nothing left in the window, so the counts stay
    /// as small as the set of principals asking.
    fn forget(&mut self, now: u64) {
        self.counts.retain(|_, times| {
            times
                .back()
                .is_some_and(|&t| t.saturating_add(DAY_MS) > now)
        });
    }

    /// The signed token.
    fn token(
        &self,
        rng: &dyn SecureRandom,
        subject: &str,
        groups: &[String],
        now: u64,
    ) -> Result<String, Refuse> {
        let mut jti = [0u8; 16];
        rng.fill(&mut jti).map_err(|_| Why::Sign)?;
        let iat = now / 1000;
        let header = format!(
            r#"{{"alg":"ES256","kid":"{}","typ":"JWT"}}"#,
            self.active.id
        );
        let groups = groups
            .iter()
            .map(|g| format!(r#""{g}""#))
            .collect::<Vec<_>>()
            .join(",");
        let claims = format!(
            r#"{{"iss":"{}","sub":"{subject}","aud":"{}","groups":[{groups}],"iat":{iat},"exp":{},"jti":"{}"}}"#,
            self.names.issuer,
            self.names.audience,
            iat.saturating_add(LIFETIME),
            base64url(&jti),
        );
        let input = format!(
            "{}.{}",
            base64url(header.as_bytes()),
            base64url(claims.as_bytes())
        );
        let signature = self
            .active
            .pair
            .sign(rng, input.as_bytes())
            .map_err(|_| Why::Sign)?;
        let jwt = format!("{input}.{}", base64url(signature.as_ref()));
        if jwt.len() > MAX_JWT {
            return Err(Why::Sign.into());
        }
        Ok(jwt)
    }
}

/// Whose operator key `client` holds, read from the registry as Admin
/// reads it: `None` when the key is on no list, so the certificate is a
/// machine's or no one's; the name when the operator is listed and the
/// list is current; [`Why::Operator`] when the key was removed or the list
/// has run out, so a removed operator gets none (formation.md).
fn operator<D: Disk>(
    registry: &Registry<D>,
    client: &[u8],
    now: u64,
) -> Option<Result<String, Why>> {
    let cert = ninelives_join::der::parse(client).ok()?;
    let operators = registry.state().operators()?;
    let key = key_hash(cert.spki);
    operators.list.by_key(&key)?;
    Some(match operators.name(&key) {
        Some(name) if !operators.expired(now) => Ok(name.to_owned()),
        _ => Err(Why::Operator),
    })
}

enum Refuse {
    Why(Why, Duration),
    Stop(Stop),
}

impl From<Why> for Refuse {
    fn from(why: Why) -> Self {
        Refuse::Why(why, Duration::ZERO)
    }
}

impl From<Fail> for Refuse {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::Stop(stop) => Refuse::Stop(stop),
            Fail::Why(why) => Refuse::from(match why {
                renew::Why::Refused => Why::Refused,
                renew::Why::NotCurrent => Why::NotCurrent,
                renew::Why::Expired => Why::Expired,
                renew::Why::Superseded => Why::Superseded,
                _ => Why::Certificate,
            }),
        }
    }
}

/// Base64url with no padding (RFC 7515, section 2).
#[must_use]
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let mut word = [0u8; 4];
        if let Some(head) = word.get_mut(1..=chunk.len()) {
            head.copy_from_slice(chunk);
        }
        let n = u32::from_be_bytes(word);
        // Three bytes make four characters; one or two make two or three.
        for shift in [18u32, 12, 6, 0]
            .into_iter()
            .take(chunk.len().saturating_add(1))
        {
            let index = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            if let Some(&c) = ALPHABET.get(index) {
                out.push(char::from(c));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
