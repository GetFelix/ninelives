//! Admin and AdminAnswer (issuer.md, "Admin commands"): an operator's
//! command to the issuer, and the issuer's answer.
//!
//! An Admin message is tag 2, the command's code, then the command's
//! arguments from tag 3 on. An AdminAnswer is tag 2, the outcome, then the
//! command's results from tag 3 on. Both follow every rule of the other
//! messages: each tag once, in order, every length exact, nothing a command
//! does not define.
//!
//! This slice has the commands that write the registry's existing entries,
//! and the two that keep the operator list: Make token to Store Raft token
//! (1 to 6), Operators (13) and Remove operator (14). List, Alerts, Export
//! keys, Activate key, Intermediate and Break glass come with the issuer's
//! side of them; until then their codes read as unknown.
//!
//! What the arguments mean, such as whether a node id is free or an
//! operator list verifies, is the issuer's to check. This module checks
//! only what the layout itself fixes: lengths, ranges and codes.

use std::fmt;

use zeroize::Zeroizing;

use super::{MessageError, exact, role_from_wire, role_wire, valid_node_id};
use crate::records;
use crate::state::Role;

/// The longest token lifetime a Make token may ask for, in minutes (0008).
pub const MAX_LIFETIME_MINUTES: u8 = 60;
/// The longest operator name.
pub const MAX_OPERATOR_NAME: usize = 64;
/// The longest operator list. A list names at most a few dozen operators,
/// each a name and a 32-byte fingerprint, so 16 KiB is far more than enough
/// and still well inside a frame.
pub const MAX_OPERATOR_LIST: usize = 16 * 1024;
/// The longest join config a Make token returns: the config's 16-byte
/// header, its largest body ([`crate::config::MAX_BODY`]) and its 32-byte
/// digest. The operator tool pads it with zeros to the partition's size.
pub const MAX_TOKEN_CONFIG: usize = 16 + crate::config::MAX_BODY + 32;

const MAKE_TOKEN: u8 = 1;
const REVOKE_TOKEN: u8 = 2;
const APPROVE: u8 = 3;
const REVOKE_NODE: u8 = 4;
const REFUSE_SERIAL: u8 = 5;
const STORE_RAFT_TOKEN: u8 = 6;
const OPERATORS: u8 = 13;
const REMOVE_OPERATOR: u8 = 14;

const OUTCOME_DONE: u8 = 1;
const OUTCOME_REFUSED: u8 = 2;
const OUTCOME_NOT_FOUND: u8 = 3;

const FAMILY_V4: u8 = 4;
const FAMILY_V6: u8 = 6;

/// Where a token may be redeemed from: an IPv4 or IPv6 prefix with no host
/// bits set. On the wire it is the family (4 or 6), the address, then the
/// prefix length, the same bytes the registry's TokenMade keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// An IPv4 prefix: address, length 0 to 32.
    V4([u8; 4], u8),
    /// An IPv6 prefix: address, length 0 to 128.
    V6([u8; 16], u8),
}

impl Source {
    /// Whether the prefix length fits the family and no host bit is set.
    #[must_use]
    pub fn valid(self) -> bool {
        match self {
            Source::V4(addr, len) => len <= 32 && no_host_bits(&addr, len),
            Source::V6(addr, len) => len <= 128 && no_host_bits(&addr, len),
        }
    }

    /// The wire and registry bytes: family, address, prefix length.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(18);
        match self {
            Source::V4(addr, len) => {
                out.push(FAMILY_V4);
                out.extend_from_slice(&addr);
                out.push(len);
            }
            Source::V6(addr, len) => {
                out.push(FAMILY_V6);
                out.extend_from_slice(&addr);
                out.push(len);
            }
        }
        out
    }

    /// Reads [`Source::encode`]'s bytes, refusing any that are not
    /// [`Source::valid`].
    #[must_use]
    pub fn decode(content: &[u8]) -> Option<Source> {
        let (family, rest) = content.split_first()?;
        let (len, addr) = rest.split_last()?;
        let source = match *family {
            FAMILY_V4 => Source::V4(addr.try_into().ok()?, *len),
            FAMILY_V6 => Source::V6(addr.try_into().ok()?, *len),
            _ => return None,
        };
        source.valid().then_some(source)
    }
}

fn no_host_bits(addr: &[u8], len: u8) -> bool {
    let mut prefix_left = u32::from(len);
    addr.iter().all(|b| {
        let keep = prefix_left.min(8);
        prefix_left = prefix_left.saturating_sub(8);
        let mask = u8::MAX.checked_shr(keep).unwrap_or(0);
        b & mask == 0
    })
}

/// An operator's command.
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    /// Code 1: make a join token. Tag 3 the role, 1 byte as in Issued;
    /// tag 4 the node id; tag 5, optional, the lifetime in minutes, 1 byte,
    /// `1..=60`; tag 6, optional, the source range as [`Source::encode`].
    MakeToken {
        /// The role it joins as.
        role: Role,
        /// The node id it joins as.
        node: String,
        /// Its lifetime in minutes, if not the issuer's default.
        lifetime: Option<u8>,
        /// Where it may be redeemed from, if limited.
        source: Option<Source>,
    },
    /// Code 2: revoke a token. Tag 3 the token id.
    RevokeToken {
        /// The token id.
        token: [u8; 16],
    },
    /// Code 3: approve a held core join. Tag 3 the token id; tag 4 the
    /// fingerprint the operator read on the machine's console.
    Approve {
        /// The token id.
        token: [u8; 16],
        /// The fingerprint, as the console showed it.
        fingerprint: [u8; 32],
    },
    /// Code 4: revoke a node. Tag 3 the node id.
    RevokeNode {
        /// The node id.
        node: String,
    },
    /// Code 5: refuse a serial. Tag 3 the serial.
    RefuseSerial {
        /// The serial.
        serial: [u8; 16],
    },
    /// Code 6: store the Raft peer token for a core node. Tag 3 the node
    /// id; tag 4 the ciphertext, 1 to [`super::MAX_CIPHERTEXT`] bytes.
    StoreRaftToken {
        /// The node id.
        node: String,
        /// The ciphertext Fetch relays.
        ciphertext: Vec<u8>,
    },
    /// Code 13: a new root-signed operator list. Tag 3 the list, 1 to
    /// [`MAX_OPERATOR_LIST`] bytes, read by the issuer.
    Operators {
        /// The signed list, as the ceremony tool wrote it.
        list: Vec<u8>,
    },
    /// Code 14: remove an operator. Tag 3 the operator's name, 1 to
    /// [`MAX_OPERATOR_NAME`] bytes of visible ASCII.
    RemoveOperator {
        /// The name, as the list has it.
        name: String,
    },
}

impl Command {
    /// The command's code on the wire.
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            Command::MakeToken { .. } => MAKE_TOKEN,
            Command::RevokeToken { .. } => REVOKE_TOKEN,
            Command::Approve { .. } => APPROVE,
            Command::RevokeNode { .. } => REVOKE_NODE,
            Command::RefuseSerial { .. } => REFUSE_SERIAL,
            Command::StoreRaftToken { .. } => STORE_RAFT_TOKEN,
            Command::Operators { .. } => OPERATORS,
            Command::RemoveOperator { .. } => REMOVE_OPERATOR,
        }
    }
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Everything but the ciphertext and the list is short enough to
        // print; those two are printed by length.
        match self {
            Command::MakeToken {
                role,
                node,
                lifetime,
                source,
            } => f
                .debug_struct("MakeToken")
                .field("role", role)
                .field("node", node)
                .field("lifetime", lifetime)
                .field("source", source)
                .finish(),
            Command::RevokeToken { token } => {
                f.debug_struct("RevokeToken").field("token", token).finish()
            }
            Command::Approve { token, fingerprint } => f
                .debug_struct("Approve")
                .field("token", token)
                .field("fingerprint", fingerprint)
                .finish(),
            Command::RevokeNode { node } => {
                f.debug_struct("RevokeNode").field("node", node).finish()
            }
            Command::RefuseSerial { serial } => f
                .debug_struct("RefuseSerial")
                .field("serial", serial)
                .finish(),
            Command::StoreRaftToken { node, ciphertext } => f
                .debug_struct("StoreRaftToken")
                .field("node", node)
                .field("ciphertext_len", &ciphertext.len())
                .finish(),
            Command::Operators { list } => f
                .debug_struct("Operators")
                .field("list_len", &list.len())
                .finish(),
            Command::RemoveOperator { name } => f
                .debug_struct("RemoveOperator")
                .field("name", name)
                .finish(),
        }
    }
}

/// What the issuer did with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// `1`: done.
    Done,
    /// `2`: refused. What the command asked is not allowed, or not now.
    Refused,
    /// `3`: not found. What the command names does not exist.
    NotFound,
}

/// A Make token's join config: the config partition's header, body and
/// digest, holding the token secret. Zeroed when dropped, and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenConfig(Zeroizing<Vec<u8>>);

impl TokenConfig {
    /// Wraps a config, 1 to [`MAX_TOKEN_CONFIG`] bytes.
    ///
    /// # Errors
    ///
    /// [`MessageError::Unencodable`] for any other length.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Result<TokenConfig, MessageError> {
        if (1..=MAX_TOKEN_CONFIG).contains(&bytes.len()) {
            Ok(TokenConfig(bytes))
        } else {
            Err(MessageError::Unencodable)
        }
    }

    /// The bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for TokenConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenConfig({} bytes)", self.0.len())
    }
}

/// The issuer's answer to an Admin message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Tag 2.
    pub outcome: Outcome,
    /// Tag 3, only with [`Outcome::Done`] and only for Make token: the
    /// new token's join config.
    pub config: Option<TokenConfig>,
}

impl Answer {
    /// An answer with no results.
    #[must_use]
    pub fn bare(outcome: Outcome) -> Answer {
        Answer {
            outcome,
            config: None,
        }
    }
}

/// The tags `code`'s arguments may use, or `None` for a code this slice
/// does not read.
fn argument_tags(code: u8) -> Option<&'static [u16]> {
    Some(match code {
        MAKE_TOKEN => &[3, 4, 5, 6],
        REVOKE_TOKEN | REVOKE_NODE | REFUSE_SERIAL | OPERATORS | REMOVE_OPERATOR => &[3],
        APPROVE | STORE_RAFT_TOKEN => &[3, 4],
        _ => return None,
    })
}

pub(super) fn encode_command(body: &mut Vec<u8>, command: &Command) -> Result<(), MessageError> {
    match command {
        Command::MakeToken {
            role,
            node,
            lifetime,
            source,
        } => {
            if !valid_node_id(node) {
                return Err(MessageError::BadNodeId);
            }
            records::push(body, 2, &[MAKE_TOKEN])?;
            records::push(body, 3, &[role_wire(*role)])?;
            records::push(body, 4, node.as_bytes())?;
            if let Some(minutes) = lifetime {
                if !(1..=MAX_LIFETIME_MINUTES).contains(minutes) {
                    return Err(MessageError::BadLifetime(*minutes));
                }
                records::push(body, 5, &[*minutes])?;
            }
            if let Some(source) = source {
                if !source.valid() {
                    return Err(MessageError::BadSource);
                }
                records::push(body, 6, &source.encode())?;
            }
        }
        Command::RevokeToken { token } => {
            records::push(body, 2, &[REVOKE_TOKEN])?;
            records::push(body, 3, token)?;
        }
        Command::Approve { token, fingerprint } => {
            records::push(body, 2, &[APPROVE])?;
            records::push(body, 3, token)?;
            records::push(body, 4, fingerprint)?;
        }
        Command::RevokeNode { node } => {
            if !valid_node_id(node) {
                return Err(MessageError::BadNodeId);
            }
            records::push(body, 2, &[REVOKE_NODE])?;
            records::push(body, 3, node.as_bytes())?;
        }
        Command::RefuseSerial { serial } => {
            records::push(body, 2, &[REFUSE_SERIAL])?;
            records::push(body, 3, serial)?;
        }
        Command::StoreRaftToken { node, ciphertext } => {
            if !valid_node_id(node) {
                return Err(MessageError::BadNodeId);
            }
            if !(1..=super::MAX_CIPHERTEXT).contains(&ciphertext.len()) {
                return Err(MessageError::Unencodable);
            }
            records::push(body, 2, &[STORE_RAFT_TOKEN])?;
            records::push(body, 3, node.as_bytes())?;
            records::push(body, 4, ciphertext)?;
        }
        Command::Operators { list } => {
            if !(1..=MAX_OPERATOR_LIST).contains(&list.len()) {
                return Err(MessageError::Unencodable);
            }
            records::push(body, 2, &[OPERATORS])?;
            records::push(body, 3, list)?;
        }
        Command::RemoveOperator { name } => {
            if !valid_operator_name(name.as_bytes()) {
                return Err(MessageError::BadOperator);
            }
            records::push(body, 2, &[REMOVE_OPERATOR])?;
            records::push(body, 3, name.as_bytes())?;
        }
    }
    Ok(())
}

pub(super) fn encode_answer(body: &mut Vec<u8>, answer: &Answer) -> Result<(), MessageError> {
    let code = match answer.outcome {
        Outcome::Done => OUTCOME_DONE,
        Outcome::Refused => OUTCOME_REFUSED,
        Outcome::NotFound => OUTCOME_NOT_FOUND,
    };
    records::push(body, 2, &[code])?;
    if let Some(config) = &answer.config {
        if answer.outcome != Outcome::Done {
            return Err(MessageError::Unencodable);
        }
        records::push(body, 3, config.expose())?;
    }
    Ok(())
}

/// Reads an Admin message's fields, indexed by tag. Tags past 6 were
/// refused by the caller.
pub(super) fn decode_command(fields: &[Option<&[u8]>]) -> Result<Command, MessageError> {
    let field = |tag: u16| fields.get(usize::from(tag)).copied().flatten();
    let get = |tag: u16| field(tag).ok_or(MessageError::Missing(tag));
    let [code] = exact::<1>(2, get(2)?)?;
    let allowed = argument_tags(code).ok_or(MessageError::BadCommand(code))?;
    if let Some(tag) = (3..=6).find(|t| field(*t).is_some() && !allowed.contains(t)) {
        return Err(MessageError::UnexpectedTag {
            message: super::TYPE_ADMIN,
            tag,
        });
    }
    let node = |tag: u16| -> Result<String, MessageError> {
        let bytes = get(tag)?;
        let node = std::str::from_utf8(bytes).map_err(|_| MessageError::BadNodeId)?;
        if !valid_node_id(node) {
            return Err(MessageError::BadNodeId);
        }
        Ok(node.to_owned())
    };
    Ok(match code {
        MAKE_TOKEN => {
            let [role] = exact::<1>(3, get(3)?)?;
            let lifetime = match field(5) {
                Some(content) => {
                    let [minutes] = exact::<1>(5, content)?;
                    if !(1..=MAX_LIFETIME_MINUTES).contains(&minutes) {
                        return Err(MessageError::BadLifetime(minutes));
                    }
                    Some(minutes)
                }
                None => None,
            };
            let source = match field(6) {
                Some(content) => Some(Source::decode(content).ok_or(MessageError::BadSource)?),
                None => None,
            };
            Command::MakeToken {
                role: role_from_wire(role)?,
                node: node(4)?,
                lifetime,
                source,
            }
        }
        REVOKE_TOKEN => Command::RevokeToken {
            token: exact::<16>(3, get(3)?)?,
        },
        APPROVE => Command::Approve {
            token: exact::<16>(3, get(3)?)?,
            fingerprint: exact::<32>(4, get(4)?)?,
        },
        REVOKE_NODE => Command::RevokeNode { node: node(3)? },
        REFUSE_SERIAL => Command::RefuseSerial {
            serial: exact::<16>(3, get(3)?)?,
        },
        STORE_RAFT_TOKEN => {
            let ciphertext = get(4)?;
            if !(1..=super::MAX_CIPHERTEXT).contains(&ciphertext.len()) {
                return Err(MessageError::WrongLength {
                    tag: 4,
                    length: ciphertext.len(),
                });
            }
            Command::StoreRaftToken {
                node: node(3)?,
                ciphertext: ciphertext.to_vec(),
            }
        }
        OPERATORS => {
            let list = get(3)?;
            if !(1..=MAX_OPERATOR_LIST).contains(&list.len()) {
                return Err(MessageError::WrongLength {
                    tag: 3,
                    length: list.len(),
                });
            }
            Command::Operators {
                list: list.to_vec(),
            }
        }
        _ => {
            // REMOVE_OPERATOR: argument_tags knows no other code.
            let name = get(3)?;
            if !valid_operator_name(name) {
                return Err(MessageError::BadOperator);
            }
            Command::RemoveOperator {
                name: String::from_utf8(name.to_vec()).map_err(|_| MessageError::BadOperator)?,
            }
        }
    })
}

/// Reads an AdminAnswer's fields, indexed by tag. Tags past 3 were refused
/// by the caller.
pub(super) fn decode_answer(fields: &[Option<&[u8]>]) -> Result<Answer, MessageError> {
    let field = |tag: u16| fields.get(usize::from(tag)).copied().flatten();
    let [code] = exact::<1>(2, field(2).ok_or(MessageError::Missing(2))?)?;
    let outcome = match code {
        OUTCOME_DONE => Outcome::Done,
        OUTCOME_REFUSED => Outcome::Refused,
        OUTCOME_NOT_FOUND => Outcome::NotFound,
        other => return Err(MessageError::BadOutcome(other)),
    };
    let config = match field(3) {
        Some(_) if outcome != Outcome::Done => {
            return Err(MessageError::UnexpectedTag {
                message: super::TYPE_ADMIN_ANSWER,
                tag: 3,
            });
        }
        Some(content) => {
            if !(1..=MAX_TOKEN_CONFIG).contains(&content.len()) {
                return Err(MessageError::WrongLength {
                    tag: 3,
                    length: content.len(),
                });
            }
            Some(TokenConfig(Zeroizing::new(content.to_vec())))
        }
        None => None,
    };
    Ok(Answer { outcome, config })
}

/// An operator name as the wire carries it: 1 to [`MAX_OPERATOR_NAME`]
/// bytes of visible ASCII. Which names a list may hold is the issuer's.
fn valid_operator_name(name: &[u8]) -> bool {
    (1..=MAX_OPERATOR_NAME).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
mod tests;
