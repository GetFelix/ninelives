//! Admin on the issuer's side (issuer.md, "Admin"): an operator's command,
//! on a connection whose client certificate is on the operator list.
//!
//! It serves every command: Make token, List, Alerts, Export keys, Activate
//! key, Intermediate ([`crate::rotation`]), Break glass, the commands that
//! keep the list itself (Operators, Remove operator), and the ones that act
//! on the registry alone: Revoke token, Approve, Revoke node and Refuse
//! serial. Form, and the fixed address Make token takes for a core or
//! storage machine, come from the cluster formation design (formation.md),
//! which also retires
//! Store Raft token: it is refused and writes nothing.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, RwLock};

use ninelives_join::config::{self, ConfigError, JoinConfig, Roots, TokenSecret};
use ninelives_join::der;
use ninelives_join::state::Role;
use ninelives_join::wire::admin::{
    self as wire_admin, Answer, Ca, Command, LogPage, MAX_LIST_ROWS, MAX_LOG_BYTES, Outcome, Page,
    Row, Table, TokenConfig, TokenState,
};
use ninelives_join::wire::{Message, Refusal};
use ring::rand::SecureRandom;
use ring::signature::EcdsaKeyPair;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::assertion::{Assertions, Key};
use crate::cert::Cas;
use crate::entry::{self, Entry, Founder, Hash, Id, OperatorChange, TokenMade};
use crate::join::{RETRY, Stop};
use crate::registry::{CommitError, Disk, Registry};
use crate::rotation::{self, Keys, Plan};
use crate::state::{State, Token, key_hash};

/// What happened, for the issuer's log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// Answered, with the command's code, the operator's name and the
    /// outcome.
    Answered {
        /// The command's code on the wire.
        command: u8,
        /// Who sent it.
        operator: String,
        /// What came of it.
        outcome: Outcome,
    },
    /// Refused before any command ran, and why.
    Refused(Why),
}

/// Why an Admin was refused before its command ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The client certificate does not read, or its key is not a listed
    /// operator's (or was removed): `token_refused`.
    Operator,
    /// The registry could not be written, or the random source failed:
    /// `retry`.
    Disk,
}

/// The default lifetime of a token, in minutes, when Make token gives
/// none: an hour for a core token, whose join may wait for an approval,
/// and 15 minutes for any other.
#[must_use]
pub fn default_lifetime(role: Role) -> u8 {
    match role {
        Role::Core => 60,
        Role::Storage | Role::Worker => 15,
    }
}

/// What Make token writes into a config besides the registry's Start: the
/// addresses machines dial the issuer at.
#[derive(Clone, Debug)]
pub struct Maker {
    addresses: Vec<SocketAddr>,
}

impl Maker {
    /// Keeps `addresses`, in the order machines try them.
    ///
    /// # Errors
    ///
    /// The [`ConfigError`] a join config would give them: none or more than
    /// four, one that is not usable, or one that repeats.
    pub fn new(addresses: Vec<SocketAddr>) -> Result<Self, ConfigError> {
        let roots = Roots {
            issuer: [0; 32],
            cluster: [0; 32],
            internal: [0; 32],
            raft: [0; 32],
            storage: [0; 32],
            credentials: [0; 32],
            people: None,
        };
        let name = "issuer.invalid".to_owned();
        JoinConfig::new(
            [0; 16],
            TokenSecret::new([0; 32]),
            addresses.clone(),
            name,
            roots,
        )?;
        Ok(Self { addresses })
    }
}

/// What the commands use besides the registry: Make token's addresses and
/// random source, the CAs List shows and Intermediate changes, the
/// intermediates' keys, the assertion keys, and the env values List shows. The caller holds the
/// registry's lock, and the CAs' and assertion keys' locks are taken after
/// it, as every other request takes them.
#[derive(Clone, Copy)]
pub struct Tools<'a> {
    /// Make token's addresses.
    pub maker: &'a Maker,
    /// The issuer's random source.
    pub rng: &'a dyn SecureRandom,
    /// The issuing CAs.
    pub cas: &'a RwLock<Cas>,
    /// The intermediates' keys.
    pub keys: &'a dyn Keys,
    /// The assertion keys.
    pub assertions: &'a Mutex<Assertions>,
    /// The log key, when Start names one.
    pub log: Option<&'a EcdsaKeyPair>,
    /// The env values the config gives every machine, names strictly
    /// increasing (`join::Policy::env`).
    pub env: &'a [(String, String)],
}

/// Log (security-log.md): the mirror records after `after`, at most `max`
/// of them and [`MAX_LOG_BYTES`] in all, and the signed head. Refused by an
/// issuer whose Start names no log key, and for an entry that cannot be
/// mirrored; not found for a cursor past the last entry; `None` (retry)
/// when the file does not read or signing fails.
fn log_page<D: Disk>(
    registry: &mut Registry<D>,
    cx: &Context<'_>,
    after: Option<u64>,
    max: u16,
) -> Option<Answer> {
    let (Some(key), Some(issuer)) = (
        cx.tools.log,
        registry.state().start().map(|s| s.issuer.clone()),
    ) else {
        return Some(Answer::bare(Outcome::Refused));
    };
    let entries = registry.entries().ok()?;
    let last = u64::try_from(entries.len()).ok()?.checked_sub(1)?;
    let from = match after {
        None => 0,
        Some(a) if a > last => return Some(Answer::bare(Outcome::NotFound)),
        Some(a) => a.checked_add(1)?,
    };
    let mut records = Vec::new();
    let mut bytes = 0usize;
    let start = usize::try_from(from).ok()?;
    let mut previous = match start.checked_sub(1) {
        None => crate::log::GENESIS,
        Some(i) => entries.get(i)?.1,
    };
    for (index, (entry, hash)) in (from..).zip(entries.iter().skip(start)) {
        if records.len() >= usize::from(max) {
            break;
        }
        let (record, chained) =
            match crate::mirror::record(index, entry, &previous, key, cx.tools.rng) {
                Ok(done) => done,
                // The random source failed: worth a retry.
                Err(crate::mirror::Unmirrorable::Sign) => return None,
                // An entry with no redaction rule, or one that does not
                // encode, never will: say so rather than ask for retries.
                Err(_) => return Some(Answer::bare(Outcome::Refused)),
            };
        if chained != *hash {
            // The file and the chain disagree: nothing is signed for it.
            return Some(Answer::bare(Outcome::Refused));
        }
        // Each record costs its own 4-byte header in the page.
        let cost = record.len().checked_add(4)?;
        if bytes.checked_add(cost)? > MAX_LOG_BYTES {
            if records.is_empty() {
                // A record that fills a page alone never fits: a retry
                // would ask for it forever. The largest entry (an operator
                // list, 16 KiB) is far below the page, so this is a bug.
                return Some(Answer::bare(Outcome::Refused));
            }
            break;
        }
        bytes = bytes.checked_add(cost)?;
        records.push(record);
        previous = chained;
    }
    let head = crate::mirror::Head {
        issuer,
        index: last,
        chain: entries.last()?.1,
        time: cx.now,
    }
    .sign(key, cx.tools.rng)
    .ok()?;
    Some(Answer {
        log: Some(LogPage { head, records }),
        ..Answer::bare(Outcome::Done)
    })
}

/// The refusal the wire carries for `why`.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Operator => Refusal::TokenRefused,
        Why::Disk => Refusal::Retry(RETRY),
    }
}

/// Answers `command` from the operator who presented `client`, at `now`
/// in milliseconds.
///
/// # Errors
///
/// The registry is poisoned: stop with exit 78.
pub fn admin<D: Disk>(
    registry: &mut Registry<D>,
    tools: Tools<'_>,
    client: &[u8],
    command: &Command,
    now: u64,
) -> Result<(Message, Note), Stop> {
    let refused = |why| Ok((Message::Refused(refusal(why)), Note::Refused(why)));
    let Some((operator, expired)) = operator(registry, client, now) else {
        return refused(Why::Operator);
    };
    let answer = if expired && !matches!(command, Command::Operators { .. }) {
        // A list that has run out still lets its operators send the next
        // one, and nothing else.
        Some(Answer::bare(Outcome::Refused))
    } else {
        let context = Context {
            operator: &operator,
            tools,
            now,
        };
        run(registry, &context, command)?
    };
    let Some(answer) = answer else {
        return refused(Why::Disk);
    };
    let note = Note::Answered {
        command: command.code(),
        operator,
        outcome: answer.outcome,
    };
    Ok((Message::AdminAnswer(answer), note))
}

/// Runs `command` for `operator`. Each command checks what it can before it
/// writes, so a missing token, node or serial answers `not found` and a
/// repeat of a revocation answers `done` with nothing written; anything
/// else the registry refuses answers `refused`. `None` is a disk or random
/// source that failed: `retry`.
fn run<D: Disk>(
    registry: &mut Registry<D>,
    cx: &Context<'_>,
    command: &Command,
) -> Result<Option<Answer>, Stop> {
    let (operator, now) = (cx.operator, cx.now);
    let bare = |outcome| Ok(Some(Answer::bare(outcome)));
    if let Command::Log { after, max } = command {
        return Ok(log_page(registry, cx, *after, *max));
    }
    let state = registry.state();
    let entry = match command {
        Command::Operators { list } => Entry::Operators {
            change: OperatorChange::List(list.clone()),
            operator: operator.to_owned(),
            time: now,
        },
        // The registry reads and checks it: one that does not verify, is
        // not this cluster's or has closed is refused there.
        Command::BreakGlass { authorization } => Entry::BreakGlass {
            authorization: authorization.clone(),
            operator: operator.to_owned(),
            time: now,
        },
        Command::RemoveOperator { name } => {
            let listed = state
                .operators()
                .and_then(|o| o.list.by_name(name).map(|_| !o.removed.contains(name)))
                .unwrap_or(false);
            if name == operator {
                return bare(Outcome::Refused);
            }
            if !listed {
                return bare(Outcome::NotFound);
            }
            Entry::Operators {
                change: OperatorChange::Removed(name.clone()),
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::RevokeToken { token } => match state.token(token) {
            None => return bare(Outcome::NotFound),
            Some(t) if t.revoked => return bare(Outcome::Done),
            Some(_) => Entry::TokenRevoked {
                token: *token,
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::Approve { token, fingerprint } => {
            if state.token(token).is_none() {
                return bare(Outcome::NotFound);
            }
            Entry::Approved {
                token: *token,
                fingerprint: *fingerprint,
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::RevokeNode { node } => match state.node(node) {
            None => return bare(Outcome::NotFound),
            Some(n) if n.revoked => return bare(Outcome::Done),
            Some(_) => Entry::NodeRevoked {
                node: node.clone(),
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::RefuseSerial { serial } => {
            if state.serial(serial).is_none() {
                return bare(Outcome::NotFound);
            }
            if state.refused(serial) {
                return bare(Outcome::Done);
            }
            Entry::SerialRefused {
                serial: *serial,
                operator: operator.to_owned(),
                time: now,
            }
        }
        // Retired with Fetch: Raft peers authenticate by certificate, so
        // there is no peer token to keep. Old RaftToken entries still read.
        Command::StoreRaftToken { .. } => return bare(Outcome::Refused),
        Command::MakeToken {
            role,
            node,
            lifetime,
            source,
            ek,
            address,
        } => {
            // Only a core machine attests (attested-join.md). Every
            // machine that runs a broker, core or storage, has a fixed
            // address, which its peers and a storage broker's clients
            // dial, and a worker has none (formation.md).
            if ek.is_some() && *role != Role::Core {
                return bare(Outcome::Refused);
            }
            match (*role, address) {
                (Role::Core | Role::Storage, Some(a))
                    if usable_address(*a) && !state.address_taken(node, *a, now) => {}
                (Role::Worker, None) => {}
                _ => return bare(Outcome::Refused),
            }
            let made = Made {
                role: *role,
                lifetime: *lifetime,
                source: *source,
                ek: *ek,
                address: *address,
            };
            return make_token(registry, cx, node, made);
        }
        Command::Form { nodes } => match founders(state, nodes) {
            Some(members) => Entry::Formed {
                members,
                operator: operator.to_owned(),
                time: now,
            },
            None => return bare(Outcome::Refused),
        },
        Command::AllowImage {
            uki,
            kernel,
            pcr11,
            name,
        } => match state.image(uki) {
            Some(image)
                if image.pcr11 == *pcr11 && image.kernel == *kernel && image.name == *name =>
            {
                return bare(Outcome::Done);
            }
            Some(image) if image.pcr11 != *pcr11 || image.kernel != *kernel => {
                return bare(Outcome::Refused);
            }
            None if state.image_count() >= crate::state::MAX_IMAGES => {
                return bare(Outcome::Refused);
            }
            _ => Entry::ImageAllowed {
                uki: *uki,
                kernel: *kernel,
                pcr11: *pcr11,
                name: name.clone(),
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::RemoveImage { uki } => {
            if state.image(uki).is_none() {
                // Removed already is done; never allowed is not found.
                return bare(if state.image_ever(uki) {
                    Outcome::Done
                } else {
                    Outcome::NotFound
                });
            }
            Entry::ImageRemoved {
                uki: *uki,
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::ExportKeys => {
            let assertions = cx.tools.assertions.lock().map_err(|_| Stop::Registry)?;
            let keys = std::iter::once((assertions.active(), true))
                .chain(assertions.standby().map(|k| (k, false)));
            let rows = keys
                .filter_map(|(key, active)| {
                    Some(Row::Key {
                        key: key.kid(),
                        spki: key.spki()?,
                        active,
                    })
                })
                .collect();
            return Ok(Some(Answer {
                outcome: Outcome::Done,
                config: None,
                page: Some(Page { rows, next: None }),
                log: None,
            }));
        }
        Command::ActivateKey { key } => {
            let mut assertions = cx.tools.assertions.lock().map_err(|_| Stop::Registry)?;
            if assertions.active().kid() == *key {
                return bare(Outcome::Done);
            }
            if assertions.standby().map(Key::kid) != Some(*key) {
                return bare(Outcome::Refused);
            }
            let entry = Entry::KeyActive {
                key: *key,
                operator: operator.to_owned(),
                time: now,
            };
            let outcome = commit(registry, &entry)?;
            if outcome == Some(Outcome::Done) {
                // The registry holds it now, so the swap follows it; the
                // standby was checked above.
                assertions.activate(key).map_err(|_| Stop::Registry)?;
            }
            return Ok(outcome.map(Answer::bare));
        }
        Command::Alerts { after } => {
            return Ok(Some(match alerts(registry, after.as_ref()) {
                Some(page) => Answer {
                    outcome: Outcome::Done,
                    config: None,
                    page: Some(page),
                    log: None,
                },
                None => Answer::bare(Outcome::NotFound),
            }));
        }
        Command::Intermediate { ca, step } => {
            return intermediate(registry, cx, *ca, step);
        }
        // Answered above, before the state is borrowed.
        Command::Log { .. } => return Ok(None),
        Command::List { table, after } => {
            let cas = cx.tools.cas.read().map_err(|_| Stop::Registry)?;
            let page = list(state, &cas, cx.tools.env, *table, after.as_deref());
            return Ok(Some(match page {
                Some(page) => Answer {
                    outcome: Outcome::Done,
                    config: None,
                    page: Some(page),
                    log: None,
                },
                None => Answer::bare(Outcome::Refused),
            }));
        }
    };
    let outcome = commit(registry, &entry)?;
    Ok(outcome.map(Answer::bare))
}

/// What a command runs with besides the registry.
struct Context<'a> {
    operator: &'a str,
    tools: Tools<'a>,
    now: u64,
}

/// Whether a core or storage machine can be reached at `address`: not the
/// unspecified address, not multicast, not IPv4's broadcast, not an IPv6
/// link-local one, which means nothing without the link's name, and not an
/// IPv4 address spelled as IPv6, which would hide that two machines share
/// it. Loopback is allowed, for a one-machine cluster under test.
fn usable_address(address: IpAddr) -> bool {
    let family = match address {
        IpAddr::V4(a) => !a.is_broadcast(),
        IpAddr::V6(a) => !a.is_unicast_link_local() && a.to_ipv4_mapped().is_none(),
    };
    family && !address.is_unspecified() && !address.is_multicast()
}

/// Form's founding set, member 1 first, or `None` when Form is refused:
/// formed already, a core node joined already, or a listed node without
/// an unrevoked core token, or whose tokens disagree on its address. The
/// registry checks the same again when the entry is applied.
fn founders(state: &State, nodes: &[String]) -> Option<Vec<Founder>> {
    if state.formed().is_some() || state.nodes().any(|(_, n)| n.role == Role::Core) {
        return None;
    }
    let members: Vec<Founder> = (1u64..)
        .zip(nodes)
        .map(|(member, node)| {
            Some(Founder {
                node: node.clone(),
                member,
                address: state.founder_address(node)?,
            })
        })
        .collect::<Option<_>>()?;
    entry::valid_founding_set(&members).then_some(members)
}

/// Make token's arguments past the node id.
struct Made {
    role: Role,
    lifetime: Option<u8>,
    source: Option<wire_admin::Source>,
    ek: Option<Hash>,
    address: Option<IpAddr>,
}

/// Make token: a fresh id and secret, the TokenMade that keeps the
/// secret's hash, and the config that carries the secret itself. The node
/// id must be free: never joined, so never revoked either.
fn make_token<D: Disk>(
    registry: &mut Registry<D>,
    cx: &Context<'_>,
    node: &str,
    made: Made,
) -> Result<Option<Answer>, Stop> {
    let Made {
        role,
        lifetime,
        source,
        ek,
        address,
    } = made;
    let refused = Ok(Some(Answer::bare(Outcome::Refused)));
    let state = registry.state();
    let Some(start) = state.start() else {
        return refused;
    };
    if state.node(node).is_some() {
        return refused;
    }
    let mut token = [0u8; 16];
    let mut secret = Zeroizing::new([0u8; 32]);
    if cx.tools.rng.fill(&mut token).is_err() || cx.tools.rng.fill(secret.as_mut_slice()).is_err() {
        return Ok(None);
    }
    let roots = Roots {
        issuer: start.roots.issuer,
        cluster: start.roots.cluster,
        internal: start.roots.internal,
        raft: start.roots.raft,
        storage: start.roots.storage,
        credentials: start.roots.credentials,
        people: start.people_root,
    };
    let made = JoinConfig::new(
        token,
        TokenSecret::new(*secret),
        cx.tools.maker.addresses.clone(),
        start.issuer.clone(),
        roots,
    )
    .and_then(|c| config::encode_unpadded(&c));
    // The Start's name and the maker's addresses both passed the same
    // checks, so this fails only on a config too large for the wire.
    let Ok(Ok(config)) = made.map(TokenConfig::new) else {
        return refused;
    };
    let minutes = lifetime.unwrap_or_else(|| default_lifetime(role));
    let entry = Entry::TokenMade(TokenMade {
        token,
        secret_hash: Sha256::digest(secret.as_slice()).into(),
        role,
        node: node.to_owned(),
        expiry: cx
            .now
            .saturating_add(u64::from(minutes).saturating_mul(60_000)),
        source: source.map(|s| match s {
            wire_admin::Source::V4(addr, len) => entry::Source::V4(addr, len),
            wire_admin::Source::V6(addr, len) => entry::Source::V6(addr, len),
        }),
        operator: cx.operator.to_owned(),
        time: cx.now,
        ek,
        address,
    });
    Ok(commit(registry, &entry)?.map(|outcome| match outcome {
        Outcome::Done => Answer {
            outcome,
            config: Some(config),
            page: None,
            log: None,
        },
        _ => Answer::bare(outcome),
    }))
}

/// Intermediate: one of 0008's steps, planned against the registry's
/// rotation for the CA, written, and only then applied to the CAs.
fn intermediate<D: Disk>(
    registry: &mut Registry<D>,
    cx: &Context<'_>,
    ca: Ca,
    step: &wire_admin::IntermediateStep,
) -> Result<Option<Answer>, Stop> {
    let state = registry.state();
    let Some(start) = state.start().cloned() else {
        return Ok(Some(Answer::bare(Outcome::Refused)));
    };
    let rotation = state.rotations().get(ca).clone();
    let mut cas = cx.tools.cas.write().map_err(|_| Stop::Registry)?;
    let plan = rotation::plan(
        ca,
        step,
        cx.operator,
        &rotation::Tools {
            start: &start,
            rotation: &rotation,
            cas: &cas,
            keys: cx.tools.keys,
            rng: cx.tools.rng,
            now: cx.now,
        },
    );
    match plan {
        Plan::Answer(answer) => Ok(Some(answer)),
        Plan::Retry => Ok(None),
        Plan::Write(entry, pending) => {
            let outcome = commit(registry, &entry)?;
            if outcome == Some(Outcome::Done) {
                rotation::finish(ca, pending, &mut cas, cx.tools.keys);
            }
            Ok(outcome.map(Answer::bare))
        }
    }
}

/// The operator `client` names, and whether the list has run out.
fn operator<D: Disk>(registry: &Registry<D>, client: &[u8], now: u64) -> Option<(String, bool)> {
    let cert = der::parse(client).ok()?;
    let operators = registry.state().operators()?;
    let name = operators.name(&key_hash(cert.spki))?;
    Some((name.to_owned(), operators.expired(now)))
}

/// Writes `entry`. `None` when the disk failed and the operator should
/// retry.
fn commit<D: Disk>(registry: &mut Registry<D>, entry: &Entry) -> Result<Option<Outcome>, Stop> {
    match registry.commit(entry) {
        Ok(()) => Ok(Some(Outcome::Done)),
        Err(CommitError::Refused(_) | CommitError::Unwritable(_)) => Ok(Some(Outcome::Refused)),
        Err(CommitError::Io(_)) => Ok(None),
        Err(CommitError::Poisoned) => Err(Stop::Registry),
    }
}

#[cfg(test)]
mod tests;

/// List: up to [`MAX_LIST_ROWS`] rows of `table` after `after`, and the
/// cursor for the next page if more follow. `None` is a cursor that is not
/// one of the table's keys' shape, which answers `refused`. A cursor need
/// not be a key that exists, so a row removed between pages loses nothing.
/// The env table is the config's, as provisioning set it: what every
/// machine gets, so nothing in it is secret from an operator, and never more
/// than one page.
fn list(
    state: &State,
    cas: &Cas,
    env: &[(String, String)],
    table: Table,
    after: Option<&[u8]>,
) -> Option<Page> {
    // One row past the page says whether another page follows.
    let take = MAX_LIST_ROWS.saturating_add(1);
    let mut rows: Vec<Row> = match table {
        Table::Tokens => {
            let after: Option<Id> = match after {
                Some(after) => Some(after.try_into().ok()?),
                None => None,
            };
            state
                .tokens_after(after.as_ref())
                .take(take)
                .map(|(id, t)| Row::Token {
                    token: *id,
                    role: t.role,
                    node: t.node.clone(),
                    expiry: t.expiry,
                    state: token_state(t),
                })
                .collect()
        }
        Table::Nodes => {
            let after = match after {
                Some(after) => Some(std::str::from_utf8(after).ok()?),
                None => None,
            };
            state
                .nodes_after(after)
                .take(take)
                .map(|(id, n)| Row::Node {
                    node: id.to_owned(),
                    role: n.role,
                    incarnation: n.incarnation,
                    not_after: n.certs.values().map(|c| c.not_after).max().unwrap_or(0),
                    revoked: n.revoked,
                })
                .collect()
        }
        Table::Images => {
            let after: Option<Hash> = match after {
                Some(after) => Some(after.try_into().ok()?),
                None => None,
            };
            state
                .images_after(after.as_ref())
                .take(take)
                .map(|(uki, image)| Row::Image {
                    uki: *uki,
                    kernel: image.kernel,
                    pcr11: image.pcr11,
                    name: image.name.clone(),
                })
                .collect()
        }
        Table::Intermediates => {
            let after = match after {
                Some(&[code]) => code,
                Some(_) => return None,
                None => 0,
            };
            [
                (Ca::Cluster, &cas.cluster),
                (Ca::Internal, &cas.internal),
                (Ca::Raft, &cas.raft),
                (Ca::Storage, &cas.storage),
                (Ca::Credentials, &cas.credentials),
            ]
            .into_iter()
            .filter(|(ca, _)| ca.code() > after)
            .map(|(ca, key)| Row::Intermediate {
                ca,
                fingerprint: Sha256::digest(key.intermediate()).into(),
                not_after: key.not_after().saturating_mul(1000),
            })
            .collect()
        }
        Table::Env => {
            let after = match after {
                Some(after) => Some(std::str::from_utf8(after).ok()?),
                None => None,
            };
            env.iter()
                .filter(|(name, _)| after.is_none_or(|a| name.as_str() > a))
                .take(take)
                .map(|(name, value)| Row::Env {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect()
        }
    };
    let next = if rows.len() > MAX_LIST_ROWS {
        rows.truncate(MAX_LIST_ROWS);
        rows.last().map(Row::key)
    } else {
        None
    };
    Some(Page { rows, next })
}

/// Where a token stands: the first that holds of revoked, blocked, joined,
/// approved, held and open.
fn token_state(token: &Token) -> TokenState {
    if token.revoked {
        TokenState::Revoked
    } else if token.blocked {
        TokenState::Blocked
    } else if token.joined {
        TokenState::Joined
    } else if token.approved.is_some() {
        TokenState::Approved
    } else if token.held.is_some() {
        TokenState::Held
    } else {
        TokenState::Open
    }
}

/// Alerts: up to [`MAX_LIST_ROWS`] alerts after the one `after` names, or
/// from the first, oldest first, and the cursor for the next page if more
/// follow. `None` is a cursor that names no alert: `not found`.
fn alerts<D: Disk>(registry: &Registry<D>, after: Option<&Hash>) -> Option<Page> {
    let raised = registry.alerts_after(after)?;
    let rows: Vec<Row> = raised
        .iter()
        .take(MAX_LIST_ROWS)
        .map(|a| Row::Alert {
            entry: a.entry,
            code: a.kind.code(),
            subject: a.subject.clone(),
            time: a.time,
        })
        .collect();
    let next = (raised.len() > MAX_LIST_ROWS)
        .then(|| rows.last().map(Row::key))
        .flatten();
    Some(Page { rows, next })
}
