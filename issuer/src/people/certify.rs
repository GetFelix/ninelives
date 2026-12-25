//! Certify (sign-in.md, "Operators' certificates"): a People CA
//! certificate for a listed operator's own key, for their `op/<name>`
//! principal under the cluster issuer, and nothing else.
//!
//! The request carries nothing. The key is the TLS client certificate's,
//! which the handshake proved the client holds. The name comes from the
//! roster, the issuer's name from provisioning. So the principal is always
//! SHA-256 of `<cluster issuer>|op/<name>` for a name the root-signed list
//! holds, and a listed name follows the operator-name rule, which has no
//! `/`: `op/<name>` is never a machine's subject, `nl/<node>/<incarnation>/<service>`.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use ninelives_join::der as join_der;
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};

use super::roster::Roster;
use crate::cert::principal_id;
use crate::entry::valid_operator;
use crate::state::key_hash;

/// The most certificates one principal gets in [`COUNT_WINDOW_MS`], as
/// Person (sign-in.md).
pub const MAX_PER_HOUR: usize = 30;
/// The window [`MAX_PER_HOUR`] counts over, in milliseconds.
pub const COUNT_WINDOW_MS: u64 = 3600 * 1000;

/// Why a Certify was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No client certificate.
    NoCertificate,
    /// Not one lone self-signed P-256 certificate, as an operator's is.
    NotOperatorCertificate,
    /// The key is on no list, or its operator was removed.
    NotListed,
    /// The list has run out: nothing is certified until the next one.
    ListExpired,
    /// The principal has had [`MAX_PER_HOUR`] in the window: a wait, not a
    /// failure.
    Limit,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoCertificate => "no client certificate",
            Self::NotOperatorCertificate => "not a lone self-signed P-256 certificate",
            Self::NotListed => "the key is not a listed operator's, or they were removed",
            Self::ListExpired => "the operator list has run out",
            Self::Limit => "the hour's certificates for this principal are used",
        })
    }
}

/// Who a Certify is for, once every check passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operator {
    /// The listed name.
    pub name: String,
    /// `op/<name>`.
    pub subject: String,
    /// Felix's principal id of the cluster issuer and [`Operator::subject`].
    pub principal: String,
    /// The key to certify: the client certificate's.
    pub spki: [u8; SPKI_LEN],
}

/// Who presented `client`, if they may have a certificate at `now_ms`: a
/// lone self-signed P-256 certificate whose key the roster lists, not
/// removed, under a list that has not run out. `issuer` is the cluster
/// issuer's name from provisioning.
///
/// # Errors
///
/// [`Why`], never [`Why::Limit`]: that is [`Counts`]'.
pub fn operator(
    roster: &Roster,
    issuer: &str,
    client: Option<&[u8]>,
    now_ms: u64,
) -> Result<Operator, Why> {
    let client = client.ok_or(Why::NoCertificate)?;
    if !crate::serve::tls::self_signed_p256(client) {
        return Err(Why::NotOperatorCertificate);
    }
    let cert = join_der::parse(client).map_err(|_| Why::NotOperatorCertificate)?;
    let spki: [u8; SPKI_LEN] = cert
        .spki
        .try_into()
        .ok()
        .filter(|s: &[u8; SPKI_LEN]| s.starts_with(&SPKI_PREFIX))
        .ok_or(Why::NotOperatorCertificate)?;
    if roster.expired(now_ms) {
        return Err(Why::ListExpired);
    }
    let name = roster.name(&key_hash(&spki)).ok_or(Why::NotListed)?;
    // The list was read under this rule; held again here, since the whole
    // path's safety rests on it.
    if !valid_operator(name) || name.contains('/') {
        return Err(Why::NotListed);
    }
    let subject = crate::assertion::operator_subject(name);
    Ok(Operator {
        name: name.to_owned(),
        principal: principal_id(issuer, &subject),
        subject,
        spki,
    })
}

/// Certificates per principal over the last hour, in memory: a restart
/// starts them afresh, as the issuer's counters do.
#[derive(Debug, Default)]
pub struct Counts(HashMap<String, VecDeque<u64>>);

impl Counts {
    /// Counts one for `principal` at `now_ms`, unless it has had
    /// [`MAX_PER_HOUR`] in the window.
    ///
    /// # Errors
    ///
    /// [`Why::Limit`].
    pub fn take(&mut self, principal: &str, now_ms: u64) -> Result<(), Why> {
        self.0.retain(|_, times| {
            while times
                .front()
                .is_some_and(|t| now_ms.saturating_sub(*t) >= COUNT_WINDOW_MS)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
        let times = self.0.entry(principal.to_owned()).or_default();
        if times.len() >= MAX_PER_HOUR {
            return Err(Why::Limit);
        }
        times.push_back(now_ms);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
