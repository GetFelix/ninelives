//! `nl-people`'s identity provider registry (sign-in.md, "`nl-people`",
//! **Registry**): which providers each tenant's people may sign in with,
//! changed only by an operator's Admin commands, Trust IdP, Keys and
//! Untrust, and read by Person.
//!
//! It is an append-only file, `people/idps`, as the issuer's registry is:
//! each entry a frame (a 4-byte big-endian length, then records) followed
//! by the SHA-256 of the previous entry's 32 bytes and this frame
//! ([`crate::log::seal`]), the first chained from zero. A change appends
//! one entry and the whole file is written again in one rename, so a cut
//! leaves the old file or the new one. Loading replays every entry under
//! the same rules a command meets, so a file that does not read, does not
//! chain, or holds an entry those rules refuse is refused whole, and
//! `nl-people` does not start.
//!
//! An entry's records: tag 1 the change (1 Trust IdP, 2 Keys, 3 Untrust),
//! tag 2 the tenant, tag 3 the issuer, then for Trust IdP tag 4 the client
//! id, tag 5 the key set, tag 6 the lifetime bound and tag 7 the two-factor
//! rule; for Keys tag 5; then for every change tag 8 the operator who sent
//! it and tag 9 the time in milliseconds.

use std::fmt;

use ninelives_join::records;
use ninelives_join::wire::admin::{
    IdpRow, MAX_IDP_KEYS, MAX_IDP_LIFETIME, MAX_IDPS, MAX_KID, Outcome, Row, TrustIdp,
    TwoFactorRule, valid_client_id, valid_idp_issuer, valid_jwks,
};
use ninelives_join::wire::valid_tenant;

use super::idtoken::{self, Provider, TwoFactor};
use crate::entry::Hash;
use crate::log::{GENESIS, seal};

/// The longest registry file read.
pub const MAX_FILE: usize = 4 * 1024 * 1024;

const TRUST: u8 = 1;
const KEYS: u8 = 2;
const UNTRUST: u8 = 3;
const LENGTH_LEN: usize = 4;
const HASH_LEN: usize = 32;
/// The longest entry: a key set and its fields.
const MAX_ENTRY: usize = 64 * 1024;

/// One trusted provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idp {
    /// The tenant whose people it signs in.
    pub tenant: String,
    /// What Person checks a token against.
    pub provider: Provider,
    /// Its key set as the operator sent it, for a repeat to compare with.
    pub jwks: String,
    /// The operator whose command made it as it is.
    pub operator: String,
    /// When, in milliseconds.
    pub time: u64,
}

impl Idp {
    /// Its row for IdPs.
    #[must_use]
    pub fn row(&self) -> Row {
        let max_lifetime = u32::try_from(self.provider.max_lifetime).unwrap_or(MAX_IDP_LIFETIME);
        Row::Idp(Box::new(IdpRow {
            tenant: self.tenant.clone(),
            issuer: self.provider.issuer.clone(),
            client_id: self.provider.client_id.clone(),
            max_lifetime,
            two_factor: to_wire(&self.provider.two_factor),
            keys: self
                .provider
                .keys
                .iter()
                .map(|k| (k.thumbprint(), k.kid().to_owned()))
                .collect(),
            operator: self.operator.clone(),
            time: self.time,
        }))
    }
}

/// A change an operator asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Trust IdP.
    Trust(TrustIdp),
    /// Keys: replace a trusted provider's key set.
    Keys {
        /// The tenant.
        tenant: String,
        /// The issuer.
        issuer: String,
        /// The new key set.
        jwks: String,
    },
    /// Untrust.
    Untrust {
        /// The tenant.
        tenant: String,
        /// The issuer.
        issuer: String,
    },
}

/// Why the file does not load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdpsError {
    /// An entry does not read, or the file ends inside one.
    Unreadable,
    /// An entry's seal is not the chain's.
    Chain,
    /// An entry the rules refuse.
    Refused,
}

impl fmt::Display for IdpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "an entry of people/idps does not read",
            Self::Chain => "people/idps does not chain",
            Self::Refused => "people/idps holds a change its rules refuse",
        })
    }
}

impl std::error::Error for IdpsError {}

/// The registry: the file's bytes, its last seal, and the providers folded
/// from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idps {
    bytes: Vec<u8>,
    head: Hash,
    list: Vec<Idp>,
}

impl Default for Idps {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            head: GENESIS,
            list: Vec::new(),
        }
    }
}

impl Idps {
    /// Reads and replays a registry file, under `cluster_issuer`'s rules.
    ///
    /// # Errors
    ///
    /// [`IdpsError`].
    pub fn read(bytes: &[u8], cluster_issuer: &str) -> Result<Idps, IdpsError> {
        let mut idps = Idps::default();
        let mut rest = bytes;
        while !rest.is_empty() {
            let (length, after) = rest
                .split_first_chunk::<LENGTH_LEN>()
                .ok_or(IdpsError::Unreadable)?;
            let n =
                usize::try_from(u32::from_be_bytes(*length)).map_err(|_| IdpsError::Unreadable)?;
            if n == 0 || n > MAX_ENTRY {
                return Err(IdpsError::Unreadable);
            }
            let (body, after) = after.split_at_checked(n).ok_or(IdpsError::Unreadable)?;
            let (hash, after) = after
                .split_first_chunk::<HASH_LEN>()
                .ok_or(IdpsError::Unreadable)?;
            let frame_len = LENGTH_LEN.checked_add(n).ok_or(IdpsError::Unreadable)?;
            let frame = rest.get(..frame_len).ok_or(IdpsError::Unreadable)?;
            if seal(&idps.head, frame) != *hash {
                return Err(IdpsError::Chain);
            }
            let entry = Entry::decode(body).ok_or(IdpsError::Unreadable)?;
            idps = match idps.apply(&entry.change, cluster_issuer, &entry.operator, entry.time) {
                Ok(Some(next)) => next,
                Ok(None) | Err(_) => return Err(IdpsError::Refused),
            };
            rest = after;
        }
        Ok(idps)
    }

    /// The file's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The provider a tenant trusts as `issuer`.
    #[must_use]
    pub fn find(&self, tenant: &str, issuer: &str) -> Option<&Idp> {
        self.list
            .iter()
            .find(|i| i.tenant == tenant && i.provider.issuer == issuer)
    }

    /// Every provider, in the order they were trusted.
    #[must_use]
    pub fn list(&self) -> &[Idp] {
        &self.list
    }

    /// What `change` from `operator` at `now_ms` makes of the registry:
    /// `Some` with one entry more, or `None` when it already holds (a
    /// Trust IdP repeated as it was, or Keys with the set it has), which is
    /// done with nothing written.
    ///
    /// # Errors
    ///
    /// [`Outcome::NotFound`] for Keys or Untrust of a provider the tenant
    /// does not trust; [`Outcome::Refused`] for anything the rules refuse.
    pub fn apply(
        &self,
        change: &Change,
        cluster_issuer: &str,
        operator: &str,
        now_ms: u64,
    ) -> Result<Option<Idps>, Outcome> {
        let (tenant, issuer) = match change {
            Change::Trust(t) => (&t.tenant, &t.issuer),
            Change::Keys { tenant, issuer, .. } | Change::Untrust { tenant, issuer } => {
                (tenant, issuer)
            }
        };
        if !valid_tenant(tenant) || !valid_idp_issuer(issuer.as_bytes()) {
            return Err(Outcome::Refused);
        }
        let at = self
            .list
            .iter()
            .position(|i| i.tenant == *tenant && i.provider.issuer == *issuer);
        let mut list = self.list.clone();
        match (change, at) {
            (Change::Trust(t), found) => {
                // Person never certifies the cluster issuer's principals:
                // only Certify does, for a listed operator (sign-in.md, I3).
                if t.issuer == cluster_issuer
                    || !valid_client_id(t.client_id.as_bytes())
                    || !(1..=MAX_IDP_LIFETIME).contains(&t.max_lifetime)
                {
                    return Err(Outcome::Refused);
                }
                let keys = provider_keys(&t.jwks)?;
                let idp = Idp {
                    tenant: t.tenant.clone(),
                    provider: Provider {
                        issuer: t.issuer.clone(),
                        client_id: t.client_id.clone(),
                        keys,
                        max_lifetime: u64::from(t.max_lifetime),
                        two_factor: from_wire(&t.two_factor),
                    },
                    jwks: t.jwks.clone(),
                    operator: operator.to_owned(),
                    time: now_ms,
                };
                match found.and_then(|i| self.list.get(i)) {
                    // A repeat, as an operator's run that failed part way
                    // sends: done. Anything else about a trusted provider
                    // changes by Keys, or by Untrust and Trust IdP again.
                    Some(held) if same_trust(held, &idp) => return Ok(None),
                    Some(_) => return Err(Outcome::Refused),
                    None if self.list.len() >= MAX_IDPS => return Err(Outcome::Refused),
                    None => list.push(idp),
                }
            }
            (Change::Keys { jwks, .. }, Some(i)) => {
                let keys = provider_keys(jwks)?;
                let held = list.get_mut(i).ok_or(Outcome::NotFound)?;
                if held.jwks == *jwks {
                    return Ok(None);
                }
                held.provider.keys = keys;
                held.jwks.clone_from(jwks);
                held.operator = operator.to_owned();
                held.time = now_ms;
            }
            (Change::Untrust { .. }, Some(i)) => {
                list.remove(i);
            }
            (Change::Keys { .. } | Change::Untrust { .. }, None) => {
                return Err(Outcome::NotFound);
            }
        }
        let entry = Entry {
            change: change.clone(),
            operator: operator.to_owned(),
            time: now_ms,
        };
        let body = entry.encode().ok_or(Outcome::Refused)?;
        let length = u32::try_from(body.len()).map_err(|_| Outcome::Refused)?;
        let mut frame = length.to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        let head = seal(&self.head, &frame);
        let mut bytes = self.bytes.clone();
        bytes.extend_from_slice(&frame);
        bytes.extend_from_slice(&head);
        if bytes.len() > MAX_FILE {
            return Err(Outcome::Refused);
        }
        Ok(Some(Idps { bytes, head, list }))
    }
}

/// Whether two records of a provider trust the same tokens the same way,
/// whoever sent them and when.
fn same_trust(a: &Idp, b: &Idp) -> bool {
    a.tenant == b.tenant && a.provider == b.provider && a.jwks == b.jwks
}

/// A key set as Person uses it: what [`idtoken::keys`] reads, at most
/// [`MAX_IDP_KEYS`] keys, each `kid` one an IdPs row can carry.
fn provider_keys(jwks: &str) -> Result<Vec<idtoken::Key>, Outcome> {
    if !valid_jwks(jwks.as_bytes()) {
        return Err(Outcome::Refused);
    }
    let keys = idtoken::keys(jwks).map_err(|_| Outcome::Refused)?;
    if keys.len() > MAX_IDP_KEYS
        || keys.iter().any(|k| {
            !(1..=MAX_KID).contains(&k.kid().len())
                || !k.kid().bytes().all(|b| b.is_ascii_graphic())
        })
    {
        return Err(Outcome::Refused);
    }
    Ok(keys)
}

/// The wire's two-factor rule as Person checks it.
#[must_use]
pub fn from_wire(rule: &TwoFactorRule) -> TwoFactor {
    match rule {
        TwoFactorRule::Amr(v) => TwoFactor::Amr(v.clone()),
        TwoFactorRule::Acr(v) => TwoFactor::Acr(v.clone()),
        TwoFactorRule::EnforcedByIdp => TwoFactor::EnforcedByIdp,
    }
}

fn to_wire(rule: &TwoFactor) -> TwoFactorRule {
    match rule {
        TwoFactor::Amr(v) => TwoFactorRule::Amr(v.clone()),
        TwoFactor::Acr(v) => TwoFactorRule::Acr(v.clone()),
        TwoFactor::EnforcedByIdp => TwoFactorRule::EnforcedByIdp,
    }
}

/// One entry of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    change: Change,
    operator: String,
    time: u64,
}

impl Entry {
    fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let push =
            |out: &mut Vec<u8>, tag: u16, content: &[u8]| records::push(out, tag, content).ok();
        match &self.change {
            Change::Trust(t) => {
                push(&mut out, 1, &[TRUST])?;
                push(&mut out, 2, t.tenant.as_bytes())?;
                push(&mut out, 3, t.issuer.as_bytes())?;
                push(&mut out, 4, t.client_id.as_bytes())?;
                push(&mut out, 5, t.jwks.as_bytes())?;
                push(&mut out, 6, &t.max_lifetime.to_be_bytes())?;
                push(&mut out, 7, &t.two_factor.encode().ok()?)?;
            }
            Change::Keys {
                tenant,
                issuer,
                jwks,
            } => {
                push(&mut out, 1, &[KEYS])?;
                push(&mut out, 2, tenant.as_bytes())?;
                push(&mut out, 3, issuer.as_bytes())?;
                push(&mut out, 5, jwks.as_bytes())?;
            }
            Change::Untrust { tenant, issuer } => {
                push(&mut out, 1, &[UNTRUST])?;
                push(&mut out, 2, tenant.as_bytes())?;
                push(&mut out, 3, issuer.as_bytes())?;
            }
        }
        push(&mut out, 8, self.operator.as_bytes())?;
        push(&mut out, 9, &self.time.to_be_bytes())?;
        Some(out)
    }

    fn decode(body: &[u8]) -> Option<Entry> {
        let found = records::split(body, 9, &[]).ok()?;
        let mut fields: [Option<&[u8]>; 10] = [None; 10];
        for r in &found {
            *fields.get_mut(usize::from(r.tag))? = Some(r.content);
        }
        let field = |tag: usize| fields.get(tag).copied().flatten();
        let text = |tag: usize| field(tag).and_then(|b| String::from_utf8(b.to_vec()).ok());
        let present: Vec<usize> = (1..=9).filter(|t| field(*t).is_some()).collect();
        let change = match field(1)? {
            [TRUST] if present == [1, 2, 3, 4, 5, 6, 7, 8, 9] => Change::Trust(TrustIdp {
                tenant: text(2)?,
                issuer: text(3)?,
                client_id: text(4)?,
                jwks: text(5)?,
                max_lifetime: u32::from_be_bytes(field(6)?.try_into().ok()?),
                two_factor: TwoFactorRule::decode(field(7)?).ok()?,
            }),
            [KEYS] if present == [1, 2, 3, 5, 8, 9] => Change::Keys {
                tenant: text(2)?,
                issuer: text(3)?,
                jwks: text(5)?,
            },
            [UNTRUST] if present == [1, 2, 3, 8, 9] => Change::Untrust {
                tenant: text(2)?,
                issuer: text(3)?,
            },
            _ => return None,
        };
        Some(Entry {
            change,
            operator: text(8)?,
            time: u64::from_be_bytes(field(9)?.try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests;
