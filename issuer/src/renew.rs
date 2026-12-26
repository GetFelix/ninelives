//! Renewal on the issuer's side (issuer.md, "Renewal" and "Which
//! certificates are current"). A Renew, on a connection whose client
//! certificate is current, gets Renewed or Refused.
//!
//! This is the logic over the registry, with no network in it. The
//! connection layer reads the client certificate and the exporter, runs
//! check 3 and the rate limit, and sends what [`Renewals::renew`] returns.
//! Nothing is signed before the Renewed entry naming its serial is synced
//! (I1).

use std::time::Duration;

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX, renew_message};
use ninelives_join::state::Role;
use ninelives_join::tpm::{self, Public};
use ninelives_join::wire::{IssuedCert, Kind, Message, Refusal, RenewEntry};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use crate::cert::{self, Cas, Leaf, Member, Presented, SignError};
use crate::entry::{AlertKind, Entry, Id, Renewed, RenewedCert};
use crate::join::{RETRY, Stop};
use crate::registry::{CommitError, Disk, Registry};
use crate::service::Service;
use crate::state::{self, Node, Owner, Serial, key_hash};

/// What the connection knows about the request.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// The issuer's time, in milliseconds since the epoch.
    pub now: u64,
    /// The connection's TLS exporter output (label
    /// `EXPORTER-ninelives-renew`, empty context).
    pub exporter: [u8; 32],
}

/// What happened, for the issuer's log line. The wire says only `retry` or
/// `token_refused`; this says which check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// New certificates signed.
    Renewed,
    /// The same certificates signed again for a lost answer.
    Redelivered,
    /// Refused, and why.
    Refused(Why),
}

/// Why a renewal was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The client certificate is not one this issuer signed: it does not
    /// read, its serial or key is not in the registry, or another
    /// intermediate signed it.
    Certificate,
    /// The client certificate is the issuer's but not current: a retired
    /// serial, or an incarnation the node no longer has.
    NotCurrent,
    /// A refused serial, or a revoked node's certificate (alerted).
    Refused,
    /// A superseded serial outside re-delivery (alerted).
    Superseded,
    /// The client certificate, or one being renewed, has run out.
    Expired,
    /// The entries are not exactly the kinds of the client certificate's
    /// service.
    Kinds,
    /// An entry's serial is not the current one for its kind on that node,
    /// or its current key is not the one recorded for it.
    Serial,
    /// A signature that does not verify.
    BadSignature,
    /// Two new keys alike.
    SameKey,
    /// A node joined with attestation sent no signature by its cluster
    /// key, or one that does not verify (alerted).
    Tpm,
    /// A signature by a cluster key from a node that joined without one.
    NotAttested,
    /// A new key the registry has seen before (join check 6).
    KeySeen,
    /// An intermediate not valid now (join check 8).
    Intermediate,
    /// The registry could not be written: a full disk, say.
    Disk,
    /// The registry refused the entry this module made: a mismatch between
    /// these checks and the registry's own, which is a bug.
    Registry(state::Refusal),
    /// A recorded certificate that cannot be signed the same way again.
    Changed,
    /// A Raft member's certificates name the Raft group, and the config
    /// has no `FELIX_RAFT_CLUSTER_ID`: `retry`, once an operator fixes it.
    NoClusterId,
}

/// The refusal the wire carries for `why`: `retry` for what clears by
/// itself, `token_refused` for the rest, since the request read.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Intermediate | Why::Disk | Why::NoClusterId => Refusal::Retry(RETRY),
        Why::NotAttested => Refusal::BadRequest,
        _ => Refusal::TokenRefused,
    }
}

/// The issuer's side of renewals, over its registry and CAs.
pub struct Renewals<'a, D: Disk> {
    /// The registry, which every renewal is written to before it is
    /// answered.
    pub registry: &'a mut Registry<D>,
    /// The three CAs' intermediates and keys.
    pub cas: &'a Cas,
    /// `FELIX_RAFT_CLUSTER_ID` from the config, which a Raft member's
    /// certificates name (formation.md).
    pub cluster: Option<&'a str>,
    /// Randomness for serials and signatures.
    pub rng: &'a dyn SecureRandom,
}

/// The client certificate, checked against the registry.
pub(crate) struct Client {
    pub(crate) node: String,
    pub(crate) kind: Kind,
    pub(crate) serial: Id,
    /// The serial that replaced it, if it is superseded.
    pub(crate) superseded_by: Option<Id>,
    /// It has expired, and was taken only because a break-glass window is
    /// open and its caller allowed that.
    pub(crate) expired: bool,
}

/// Whether a presented certificate may be past its expiry: only for a
/// renewal of current serials while a break-glass window is open (0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expiry {
    /// It must not have expired: Assert, Fetch, and renewal outside a
    /// window.
    Refuse,
    /// A break-glass window is open: renewal may take it past its expiry,
    /// if its serial is current.
    BreakGlass,
}

/// One certificate to sign.
struct ToSign {
    kind: Kind,
    serial: Id,
    spki: [u8; SPKI_LEN],
}

/// Whether `spki` signed `message`.
fn verifies(spki: &[u8; SPKI_LEN], message: &[u8], signature: &[u8]) -> bool {
    spki.strip_prefix(SPKI_PREFIX.as_slice())
        .is_some_and(|point| {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok()
        })
}

/// Both of an entry's signatures, over this connection's exporter.
fn signed(entry: &RenewEntry, exporter: &[u8; 32]) -> bool {
    let message = renew_message(exporter, entry.kind, &entry.serial, &entry.spki);
    verifies(&entry.spki, &message, &entry.new_signature)
        && verifies(&entry.current_spki, &message, &entry.current_signature)
}

fn kind_of(status: Serial) -> Kind {
    match status {
        Serial::Current { kind } | Serial::Superseded { kind, .. } | Serial::Retired { kind } => {
            kind
        }
    }
}

fn distinct_keys(entries: &[RenewEntry]) -> bool {
    entries.iter().enumerate().all(|(i, e)| {
        entries
            .iter()
            .skip(i.saturating_add(1))
            .all(|o| o.spki != e.spki)
    })
}

/// Whether a re-delivery of `cert` is still taken: until the new
/// certificate's half life, as `nl-renew` renews then.
fn within_half_life(cert: &state::Cert, now: u64) -> bool {
    let half = cert.not_after.saturating_sub(cert.signed) / 2;
    now < cert.signed.saturating_add(half)
}

impl<D: Disk> Renewals<'_, D> {
    /// Answers a Renew on a connection that presented `client`: the
    /// renewal checks, then one durable Renewed, then the certificates. A
    /// just-superseded serial renewing to exactly its recorded new keys
    /// gets the same certificates again (re-delivery).
    ///
    /// # Errors
    ///
    /// A signed certificate failed its read-back, or the registry is
    /// poisoned: stop with exit 78.
    pub fn renew(
        &mut self,
        client: &[u8],
        entries: &[RenewEntry],
        tpm_signature: Option<&[u8]>,
        req: &Request,
    ) -> Result<(Message, Note), Stop> {
        match self.attempt(client, entries, tpm_signature, req) {
            Ok(done) => Ok(done),
            Err(Fail::Why(why)) => Ok((Message::Refused(refusal(why)), Note::Refused(why))),
            Err(Fail::Stop(stop)) => Err(stop),
        }
    }

    fn attempt(
        &mut self,
        client: &[u8],
        entries: &[RenewEntry],
        tpm_signature: Option<&[u8]>,
        req: &Request,
    ) -> Result<(Message, Note), Fail> {
        let presented = cert::presented(client).ok_or(Why::Certificate)?;
        let who = self.client(client, &presented, req)?;
        let node = self
            .registry
            .state()
            .node(&who.node)
            .ok_or(Why::Certificate)?
            .clone();
        let kinds: Vec<Kind> = entries.iter().map(|e| e.kind).collect();
        if kinds != Service::of(who.kind).kinds() {
            return Err(Why::Kinds.into());
        }
        // The client's own entry renews the certificate it presented.
        if !entries.iter().any(|e| {
            e.kind == who.kind && e.serial == who.serial && e.current_spki == presented.spki
        }) {
            return Err(Why::Serial.into());
        }
        if !entries.iter().all(|e| signed(e, &req.exporter)) {
            return Err(Why::BadSignature.into());
        }
        if !distinct_keys(entries) {
            return Err(Why::SameKey.into());
        }
        // A node that joined with attestation proves at each renewal that its
        // TPM took part (attested-join.md, "Renewal layouts").
        match (&node.attested, tpm_signature) {
            (None, None) => {}
            (None, Some(_)) => return Err(Why::NotAttested.into()),
            (Some(attested), signature) => {
                let verified = signature.is_some_and(|s| {
                    Public::parse(&attested.cluster_key)
                        .is_ok_and(|key| tpm::check_renew_signature(&key, &req.exporter, s).is_ok())
                });
                if !verified {
                    self.alert(
                        AlertKind::Attestation,
                        who.node.as_bytes().to_vec(),
                        req.now,
                    )?;
                    return Err(Why::Tpm.into());
                }
            }
        }
        match who.superseded_by {
            None => self.fresh(&who, &node, entries, req),
            Some(_) => self.redeliver(&who, &node, entries, req),
        }
    }

    fn client(&mut self, der: &[u8], p: &Presented, req: &Request) -> Result<Client, Fail> {
        let expiry = if self.registry.state().break_glass_open(req.now) {
            Expiry::BreakGlass
        } else {
            Expiry::Refuse
        };
        check_client(self.registry, self.cas, der, p, req.now, expiry)
    }

    /// A renewal of current serials: each must be the node's current one for
    /// its kind, unrefused and unexpired, with its recorded key; the new keys
    /// must be unseen.
    fn fresh(
        &mut self,
        who: &Client,
        node: &Node,
        entries: &[RenewEntry],
        req: &Request,
    ) -> Result<(Message, Note), Fail> {
        for e in entries {
            self.current(who, node, e, req)?;
        }
        let state = self.registry.state();
        if entries
            .iter()
            .any(|e| state.key(&key_hash(&e.spki)).is_some())
        {
            return Err(Why::KeySeen.into());
        }
        // Before anything is written: the new certificates must be ones
        // that can be signed.
        self.member(&who.node, node)?;
        let now = req.now / 1000;
        let mut certs = Vec::with_capacity(entries.len());
        let mut signing = Vec::with_capacity(entries.len());
        for e in entries {
            let serial = cert::fresh_serial(self.rng).map_err(|_| Why::Disk)?;
            let (_, not_after) = cert::validity(e.kind, now, self.cas).map_err(sign_failed)?;
            certs.push(RenewedCert {
                kind: e.kind,
                old: e.serial,
                new: serial,
                key: key_hash(&e.spki),
                not_after: not_after.saturating_mul(1000),
            });
            signing.push(ToSign {
                kind: e.kind,
                serial,
                spki: e.spki,
            });
        }
        self.commit(&Entry::Renewed(Renewed {
            node: who.node.clone(),
            certs,
            time: req.now,
        }))?;
        // Past expiry only under break-glass: every such renewal is
        // alerted, by node (0008).
        let late = node.certs.values().any(|c| {
            entries
                .iter()
                .any(|e| e.serial == c.serial && c.not_after <= req.now)
        });
        if who.expired || late {
            self.alert(AlertKind::BreakGlass, who.node.as_bytes().to_vec(), req.now)?;
        }
        let certs = self.sign(&who.node, node, now, &signing)?;
        Ok((
            Message::Renewed {
                certs,
                time: Duration::from_millis(req.now),
            },
            Note::Renewed,
        ))
    }

    /// One entry of a renewal of current serials.
    fn current(
        &mut self,
        who: &Client,
        node: &Node,
        e: &RenewEntry,
        req: &Request,
    ) -> Result<(), Fail> {
        let alert = {
            let state = self.registry.state();
            match state.serial(&e.serial) {
                Some((owner, Serial::Superseded { kind, .. }))
                    if owner == who.node && kind == e.kind =>
                {
                    Some((AlertKind::SerialSuperseded, Why::Superseded))
                }
                _ if state.refused(&e.serial) => Some((AlertKind::SerialRefused, Why::Refused)),
                _ => None,
            }
        };
        if let Some((kind, why)) = alert {
            self.alert(kind, e.serial.to_vec(), req.now)?;
            return Err(why.into());
        }
        let recorded = node.certs.get(&e.kind).ok_or(Why::Serial)?;
        if recorded.serial != e.serial || recorded.key != key_hash(&e.current_spki) {
            return Err(Why::Serial.into());
        }
        if recorded.not_after <= req.now && !self.registry.state().break_glass_open(req.now) {
            return Err(Why::Expired.into());
        }
        Ok(())
    }

    /// Re-delivery: every serial just superseded, by the current serial
    /// whose key is exactly the entry's new key, before that certificate's
    /// half life. It gets the same certificates again, signed at the same
    /// time, and no new entry. Any other use of a superseded serial raises
    /// `serial-superseded`.
    fn redeliver(
        &mut self,
        who: &Client,
        node: &Node,
        entries: &[RenewEntry],
        req: &Request,
    ) -> Result<(Message, Note), Fail> {
        let Some((signing, since)) = self.redelivery(who, node, entries, req)? else {
            self.alert(AlertKind::SerialSuperseded, who.serial.to_vec(), req.now)?;
            return Err(Why::Superseded.into());
        };
        let certs = self.sign(&who.node, node, since / 1000, &signing)?;
        Ok((
            Message::Renewed {
                certs,
                time: Duration::from_millis(req.now),
            },
            Note::Redelivered,
        ))
    }

    /// What a re-delivery signs, and when the certificates were first
    /// signed; `None` if this is not one.
    fn redelivery(
        &self,
        who: &Client,
        node: &Node,
        entries: &[RenewEntry],
        req: &Request,
    ) -> Result<Option<(Vec<ToSign>, u64)>, Fail> {
        let state = self.registry.state();
        let mut signing = Vec::with_capacity(entries.len());
        let mut at = None;
        for e in entries {
            let by = match state.serial(&e.serial) {
                Some((owner, Serial::Superseded { kind, by }))
                    if owner == who.node && kind == e.kind =>
                {
                    by
                }
                _ => return Ok(None),
            };
            let Some(c) = node.certs.get(&e.kind) else {
                return Ok(None);
            };
            if c.serial != by
                || c.key != key_hash(&e.spki)
                || state.key(&key_hash(&e.current_spki)) != Some(Owner::Cert(e.serial))
                || state.refused(&by)
                || !within_half_life(c, req.now)
                || at.is_some_and(|t| t != c.signed)
            {
                return Ok(None);
            }
            at = Some(c.signed);
            let (_, not_after) =
                cert::validity(e.kind, c.signed / 1000, self.cas).map_err(sign_failed)?;
            if not_after.saturating_mul(1000) != c.not_after {
                return Err(Why::Changed.into());
            }
            signing.push(ToSign {
                kind: e.kind,
                serial: c.serial,
                spki: e.spki,
            });
        }
        Ok(at.map(|since| (signing, since)))
    }

    /// Signs each certificate. Runs only after the entry naming every serial
    /// is synced (I1).
    fn sign(
        &self,
        id: &str,
        node: &Node,
        now: u64,
        signing: &[ToSign],
    ) -> Result<Vec<IssuedCert>, Fail> {
        let start = self
            .registry
            .state()
            .start()
            .ok_or(Why::Registry(state::Refusal::Start))?;
        let member = self.member(id, node)?;
        // The address its certificates keep naming, as its join's did.
        let address = match node.role {
            Role::Core | Role::Storage => self
                .registry
                .state()
                .founder(id)
                .map(|f| f.address)
                .or(node.address),
            Role::Worker => None,
        };
        let mut certs = Vec::with_capacity(signing.len());
        for s in signing {
            let leaf = cert::sign(
                &Leaf {
                    kind: s.kind,
                    role: node.role,
                    node: id,
                    incarnation: node.incarnation,
                    serial: s.serial,
                    spki: s.spki,
                    now,
                    member,
                    address,
                },
                start,
                self.cas,
                self.rng,
            )
            .map_err(sign_failed)?;
            certs.push(IssuedCert {
                kind: s.kind,
                leaf,
                intermediate: self.cas.for_kind(s.kind).intermediate().to_vec(),
            });
        }
        Ok(certs)
    }

    /// A Raft member's number and address, which its certificates keep
    /// naming as its join's did (formation.md); `None` for any
    /// other node, and for a core node that joined before formation.
    fn member(&self, id: &str, node: &Node) -> Result<Option<Member<'_>>, Why> {
        let state = self.registry.state();
        let address = state.founder(id).map(|f| f.address).or(node.address);
        match (state.member(id), address) {
            (Some(number), Some(address)) if node.role == Role::Core => Ok(Some(Member {
                cluster: self.cluster.ok_or(Why::NoClusterId)?,
                number,
                address,
            })),
            _ => Ok(None),
        }
    }

    fn commit(&mut self, entry: &Entry) -> Result<(), Fail> {
        self.registry.commit(entry).map_err(|e| match e {
            CommitError::Poisoned => Fail::Stop(Stop::Registry),
            CommitError::Refused(r) => Fail::Why(Why::Registry(r)),
            CommitError::Io(_) | CommitError::Unwritable(_) => Fail::Why(Why::Disk),
        })
    }

    fn alert(&mut self, kind: AlertKind, subject: Vec<u8>, now: u64) -> Result<(), Fail> {
        alert(self.registry, kind, subject, now)
    }
}

/// Checks a presented client certificate against the registry (issuer.md,
/// "Which certificates are current"). A superseded one passes here, with
/// the serial that replaced it; a refused serial or a revoked node's
/// certificate is alerted and refused.
pub(crate) fn check_client<D: Disk>(
    registry: &mut Registry<D>,
    cas: &Cas,
    der: &[u8],
    p: &Presented,
    now: u64,
    expiry: Expiry,
) -> Result<Client, Fail> {
    let (status, refused, incarnation) = {
        let state = registry.state();
        let (owner, status) = state.serial(&p.serial).ok_or(Why::Certificate)?;
        if owner != p.node
            || state.key(&key_hash(&p.spki)) != Some(Owner::Cert(p.serial))
            || !cas.signed(kind_of(status), der)
        {
            return Err(Why::Certificate.into());
        }
        let node = state.node(owner).ok_or(Why::Certificate)?;
        (
            status,
            state.refused(&p.serial) || node.revoked,
            node.incarnation,
        )
    };
    if refused {
        alert(registry, AlertKind::SerialRefused, p.serial.to_vec(), now)?;
        return Err(Why::Refused.into());
    }
    if incarnation != p.incarnation {
        return Err(Why::NotCurrent.into());
    }
    let expired = p.not_after.saturating_mul(1000) <= now;
    let superseded_by = match status {
        Serial::Current { .. } => None,
        Serial::Superseded { by, .. } => Some(by),
        Serial::Retired { .. } => return Err(Why::NotCurrent.into()),
    };
    // Break-glass renews only the current serial: a superseded one past
    // its expiry has nothing left to re-deliver.
    if expired && (expiry == Expiry::Refuse || superseded_by.is_some()) {
        return Err(Why::Expired.into());
    }
    Ok(Client {
        node: p.node.clone(),
        kind: kind_of(status),
        serial: p.serial,
        superseded_by,
        expired,
    })
}

/// Writes an alert. One that cannot be written is not a reason to answer
/// differently, so only a poisoned registry stops anything.
pub(crate) fn alert<D: Disk>(
    registry: &mut Registry<D>,
    kind: AlertKind,
    subject: Vec<u8>,
    now: u64,
) -> Result<(), Fail> {
    match registry.commit(&Entry::Alert {
        kind,
        subject,
        time: now,
    }) {
        Err(CommitError::Poisoned) => Err(Fail::Stop(Stop::Registry)),
        _ => Ok(()),
    }
}

fn sign_failed(e: SignError) -> Fail {
    match e {
        SignError::Check => Fail::Stop(Stop::Check),
        SignError::Expired | SignError::Values | SignError::Sign => Fail::Why(Why::Intermediate),
    }
}

pub(crate) enum Fail {
    Why(Why),
    Stop(Stop),
}

impl From<Why> for Fail {
    fn from(why: Why) -> Self {
        Fail::Why(why)
    }
}

impl From<Stop> for Fail {
    fn from(stop: Stop) -> Self {
        Fail::Stop(stop)
    }
}

#[cfg(test)]
pub(crate) mod tests;
