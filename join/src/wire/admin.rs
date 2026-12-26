//! Admin and AdminAnswer (issuer.md, "Admin commands"): an operator's
//! command to the issuer, and the issuer's answer.
//!
//! An Admin message is tag 2, the command's code, then the command's
//! arguments from tag 3 on. An AdminAnswer is tag 2, the outcome, then the
//! command's results from tag 3 on. Both follow every rule of the other
//! messages: each tag once, in order, every length exact, nothing a command
//! does not define.
//!
//! Every command in the table is here: Make token to Store Raft token (1
//! to 6), List (7), Alerts (8), Export keys (9), Activate key (10),
//! Intermediate (11), Break glass (12), Operators (13), Remove operator
//! (14), Log (15), Allow image (16), Remove image (17) and Form (18), from
//! the cluster formation design (formation.md), and `nl-people`'s identity
//! provider registry: Trust IdP (19), Keys (20), Untrust (21) and IdPs (22)
//! (sign-in.md, "Registry").
//!
//! What the arguments mean, such as whether a node id is free or an
//! operator list verifies, is the issuer's to check. This module checks
//! only what the layout itself fixes: lengths, ranges and codes.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use zeroize::Zeroizing;

use super::{MessageError, exact, role_from_wire, role_wire, valid_node_id, valid_tenant};
use crate::keys::{SPKI_LEN, SPKI_PREFIX};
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
/// The longest break-glass authorization. One is a few fixed fields, the
/// issuer root's key and the issuer's name, about 300 bytes, so 1 KiB is
/// room to spare.
pub const MAX_BREAK_GLASS: usize = 1024;
/// The longest intermediate certificate an Intermediate's prepare step
/// carries. A P-256 CA certificate in the profile 0008 fixes is about 500
/// bytes, so 2 KiB is room to spare.
pub const MAX_INTERMEDIATE: usize = 2048;
/// The longest join config a Make token returns: the config's 16-byte
/// header, its largest body ([`crate::config::MAX_BODY`]) and its 32-byte
/// digest. The operator tool pads it with zeros to the partition's size.
pub const MAX_TOKEN_CONFIG: usize = 16 + crate::config::MAX_BODY + 32;
/// The most rows one List or Alerts answers. The largest row, an alert's
/// with the longest subject, is 125 bytes on the wire, so a full page is
/// about 12 KiB.
pub const MAX_LIST_ROWS: usize = 100;
/// The longest List cursor: the key of the last row read, at most a node id.
pub const MAX_CURSOR: usize = super::MAX_NODE_ID;
/// The most registry entries one Log asks for.
pub const MAX_LOG_ENTRIES: u16 = 100;
/// The most bytes of mirror records one Log answer carries. One record
/// always fits: the longest entry is an operator list, under
/// [`MAX_OPERATOR_LIST`] plus its signature and fields, and a page of 48 KiB
/// leaves the frame room for the head and the rest.
pub const MAX_LOG_BYTES: usize = 48 * 1024;
/// The longest signed head: the issuer's name, an index, a chain hash, a
/// time, a key id and a signature, well under 512 bytes.
pub const MAX_LOG_HEAD: usize = 1024;
/// The longest alert subject: a token id, node id, serial or entry hash.
pub const MAX_ALERT_SUBJECT: usize = 64;

const MAKE_TOKEN: u8 = 1;
const REVOKE_TOKEN: u8 = 2;
const APPROVE: u8 = 3;
const REVOKE_NODE: u8 = 4;
const REFUSE_SERIAL: u8 = 5;
const STORE_RAFT_TOKEN: u8 = 6;
const LIST: u8 = 7;
const ALERTS: u8 = 8;
const EXPORT_KEYS: u8 = 9;
const ACTIVATE_KEY: u8 = 10;
const INTERMEDIATE: u8 = 11;
const BREAK_GLASS: u8 = 12;
const OPERATORS: u8 = 13;
const REMOVE_OPERATOR: u8 = 14;
const LOG: u8 = 15;
const ALLOW_IMAGE: u8 = 16;
const REMOVE_IMAGE: u8 = 17;
const FORM: u8 = 18;
const TRUST_IDP: u8 = 19;
const IDP_KEYS: u8 = 20;
const UNTRUST: u8 = 21;
const IDPS: u8 = 22;

/// The longest identity provider issuer (`iss`): an `https` URL.
pub const MAX_IDP_ISSUER: usize = 255;
/// The longest client id.
pub const MAX_CLIENT_ID: usize = 255;
/// The longest key set a Trust IdP or Keys carries, as JSON. Sixteen RSA
/// keys of 4096 bits are about 12 KiB.
pub const MAX_JWKS: usize = 16 * 1024;
/// The longest token lifetime bound, in seconds: Felix's own limit for
/// `max_token_lifetime_seconds`.
pub const MAX_IDP_LIFETIME: u32 = 86_400;
/// The most values a two-factor rule lists.
pub const MAX_TWO_FACTOR_VALUES: usize = 8;
/// The longest `amr` or `acr` value a rule lists.
pub const MAX_TWO_FACTOR_VALUE: usize = 64;
/// The most keys an IdP row lists: Felix's own bound on an inline set.
pub const MAX_IDP_KEYS: usize = 16;
/// The longest `kid` an IdP row lists.
pub const MAX_KID: usize = 128;
/// The most identity providers `nl-people` trusts, over every tenant, so
/// the IdPs answer is one page in one frame.
pub const MAX_IDPS: usize = 16;

/// What an identity provider asserts about a second factor, and what
/// `nl-people` requires of it (sign-in.md, choice 3). On the wire, records:
/// tag 1 the kind (1 `amr`, 2 `acr`, 3 enforced by the IdP), then tag 2
/// once per value, 1 to [`MAX_TWO_FACTOR_VALUES`] of them for `amr` and
/// `acr` and none for the third.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwoFactorRule {
    /// `amr` holds one of these.
    Amr(Vec<String>),
    /// `acr` is one of these.
    Acr(Vec<String>),
    /// The IdP asserts neither; the operator who sent the command says it
    /// enforces a second factor itself.
    EnforcedByIdp,
}

impl TwoFactorRule {
    /// The rule's bytes, as the wire and `nl-people`'s registry carry them.
    ///
    /// # Errors
    ///
    /// [`MessageError::BadIdp`] for a rule out of its bounds.
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let (kind, values): (u8, &[String]) = match self {
            TwoFactorRule::Amr(v) => (1, v),
            TwoFactorRule::Acr(v) => (2, v),
            TwoFactorRule::EnforcedByIdp => (3, &[]),
        };
        if kind != 3 && !(1..=MAX_TWO_FACTOR_VALUES).contains(&values.len()) {
            return Err(MessageError::BadIdp);
        }
        let mut out = Vec::new();
        records::push(&mut out, 1, &[kind])?;
        for v in values {
            if !valid_two_factor_value(v.as_bytes()) {
                return Err(MessageError::BadIdp);
            }
            records::push(&mut out, 2, v.as_bytes())?;
        }
        Ok(out)
    }

    /// Reads [`TwoFactorRule::encode`]'s bytes.
    ///
    /// # Errors
    ///
    /// [`MessageError::BadIdp`].
    pub fn decode(content: &[u8]) -> Result<TwoFactorRule, MessageError> {
        let found = records::split(content, 2, &[2]).map_err(|_| MessageError::BadIdp)?;
        let Some((first, rest)) = found.split_first() else {
            return Err(MessageError::BadIdp);
        };
        if first.tag != 1 || rest.len() > MAX_TWO_FACTOR_VALUES {
            return Err(MessageError::BadIdp);
        }
        let mut values = Vec::with_capacity(rest.len());
        for r in rest {
            if r.tag != 2 || !valid_two_factor_value(r.content) {
                return Err(MessageError::BadIdp);
            }
            values.push(String::from_utf8(r.content.to_vec()).map_err(|_| MessageError::BadIdp)?);
        }
        match (first.content, values.is_empty()) {
            ([1], false) => Ok(TwoFactorRule::Amr(values)),
            ([2], false) => Ok(TwoFactorRule::Acr(values)),
            ([3], true) => Ok(TwoFactorRule::EnforcedByIdp),
            _ => Err(MessageError::BadIdp),
        }
    }
}

fn valid_two_factor_value(v: &[u8]) -> bool {
    (1..=MAX_TWO_FACTOR_VALUE).contains(&v.len()) && v.iter().all(u8::is_ascii_graphic)
}

/// An identity provider's issuer as the wire carries it: an `https://` URL
/// at most [`MAX_IDP_ISSUER`] bytes long, in RFC 3986's characters and with
/// no fragment, as OpenID Connect has an issuer. Whether it may be trusted
/// (never the cluster issuer) is `nl-people`'s to check.
#[must_use]
pub fn valid_idp_issuer(issuer: &[u8]) -> bool {
    issuer.len() <= MAX_IDP_ISSUER
        && issuer.len() > "https://".len()
        && issuer.starts_with(b"https://")
        && issuer
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=%".contains(b))
}

/// A client id: 1 to [`MAX_CLIENT_ID`] bytes of visible ASCII.
#[must_use]
pub fn valid_client_id(id: &[u8]) -> bool {
    (1..=MAX_CLIENT_ID).contains(&id.len()) && id.iter().all(u8::is_ascii_graphic)
}

/// A key set as the wire carries it: 1 to [`MAX_JWKS`] bytes of JSON text
/// in printable ASCII, spaces and line breaks. What it holds is
/// `nl-people`'s to read.
#[must_use]
pub fn valid_jwks(jwks: &[u8]) -> bool {
    (1..=MAX_JWKS).contains(&jwks.len())
        && jwks
            .iter()
            .all(|b| (0x20..=0x7e).contains(b) || b"\t\n\r".contains(b))
}

/// How many core nodes a founding set may name (formation.md, "The
/// founding set"): Felix's Raft group is 1, 3 or 5 members.
pub const FOUNDING_SIZES: [usize; 3] = [1, 3, 5];
/// The largest founding set, which is also the last tag Form's list uses.
const MAX_FOUNDERS: u16 = 5;

/// Whether `nodes` is a founding set the wire carries: 1, 3 or 5 valid node
/// ids, none twice. Which of them are core nodes with tokens is the
/// issuer's to check.
#[must_use]
pub fn valid_founders(nodes: &[String]) -> bool {
    FOUNDING_SIZES.contains(&nodes.len())
        && nodes.iter().all(|n| valid_node_id(n))
        && nodes
            .iter()
            .enumerate()
            .all(|(i, n)| !nodes.iter().take(i).any(|m| m == n))
}

/// A core or storage machine's fixed address on the wire and in the
/// registry: its 4 or 16 bytes, the length saying which family.
#[must_use]
pub fn address_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Reads [`address_bytes`]'s bytes.
#[must_use]
pub fn address_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(IpAddr::V4(Ipv4Addr::from(v4)));
    }
    <[u8; 16]>::try_from(bytes)
        .ok()
        .map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
}

/// The longest allowed image's name: visible ASCII, as the build's output
/// names it.
pub const MAX_IMAGE_NAME: usize = 64;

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
    /// `1..=60`; tag 6, optional, the source range as [`Source::encode`];
    /// tag 7, optional, the EK's pin (attested-join.md), only for a core
    /// token, which the issuer checks; tag 8, optional, the machine's
    /// fixed address, 4 or 16 bytes (formation.md), which the issuer
    /// requires on a core or storage token and refuses on a worker's.
    MakeToken {
        /// The role it joins as.
        role: Role,
        /// The node id it joins as.
        node: String,
        /// Its lifetime in minutes, if not the issuer's default.
        lifetime: Option<u8>,
        /// Where it may be redeemed from, if limited.
        source: Option<Source>,
        /// The SHA-256 of the machine's EK `TPMT_PUBLIC`, for an attested
        /// core join.
        ek: Option<[u8; 32]>,
        /// A core or storage machine's fixed address, which its Raft
        /// peers, its broker's peers and a storage broker's clients dial.
        address: Option<IpAddr>,
    },
    /// Code 2: revoke a token. Tag 3 the token id.
    RevokeToken {
        /// The token id.
        token: [u8; 16],
    },
    /// Code 3: approve a held core join. Tag 3 the token id; tag 4 the
    /// fingerprint the operator read on the machine's console: the first
    /// 16 bytes of the key set's SHA-256, all the console shows
    /// ([`crate::keys::show_fingerprint`]).
    Approve {
        /// The token id.
        token: [u8; 16],
        /// The fingerprint, as the console showed it.
        fingerprint: [u8; 16],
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
    /// Code 7: a page of one table. Tag 3 the table, 1 byte; tag 4,
    /// optional, the cursor: the key of the last row read, 1 to
    /// [`MAX_CURSOR`] bytes. Without it the page starts at the first row.
    List {
        /// The table.
        table: Table,
        /// Where the last page ended.
        after: Option<Vec<u8>>,
    },
    /// Code 8: the alerts after a cursor. Tag 3, optional, the 32-byte hash
    /// of the last alert's entry read. Without it the page starts at the
    /// first alert.
    Alerts {
        /// The last alert read.
        after: Option<[u8; 32]>,
    },
    /// Code 9: the issuer's assertion public keys, and which is active. No
    /// arguments.
    ExportKeys,
    /// Code 10: make the standby assertion key the active one. Tag 3 the
    /// key's 16-byte id.
    ActivateKey {
        /// The key's id, the `kid` before base64url.
        key: [u8; 16],
    },
    /// Code 11: one step of replacing a CA's intermediate (0008). Tag 3 the
    /// CA, 1 byte as List has it; tag 4 the step, 1 byte as
    /// [`IntermediateStep::code`]; tag 5, only with prepare, the new
    /// intermediate's certificate, 1 to [`MAX_INTERMEDIATE`] bytes, read by
    /// the issuer.
    Intermediate {
        /// The CA.
        ca: Ca,
        /// The step.
        step: IntermediateStep,
    },
    /// Code 12: open a break-glass window with a root-signed
    /// authorization. Tag 3 the authorization, 1 to [`MAX_BREAK_GLASS`]
    /// bytes, read by the issuer.
    BreakGlass {
        /// The signed authorization, as the ceremony tool wrote it.
        authorization: Vec<u8>,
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
    /// Code 16: allow an image for attested joins. Tag 3 the UKI's
    /// Authenticode SHA-256, tag 4 its expected PCR 11, tag 5 its name, 1
    /// to [`MAX_IMAGE_NAME`] bytes of visible ASCII, and tag 6, optional,
    /// the Authenticode SHA-256 of the kernel in its `.linux` section, where
    /// the stub loads it through the firmware, which measures it too.
    AllowImage {
        /// The UKI's Authenticode SHA-256.
        uki: [u8; 32],
        /// The kernel's, when the firmware measures it after the UKI.
        kernel: Option<[u8; 32]>,
        /// PCR 11 after the stub measures it.
        pcr11: [u8; 32],
        /// What the build's output calls it.
        name: String,
    },
    /// Code 17: stop allowing an image. Tag 3 the UKI's hash.
    RemoveImage {
        /// The UKI's Authenticode SHA-256.
        uki: [u8; 32],
    },
    /// Code 18: fix the founding set of the cluster's Raft group
    /// (formation.md). Tag 3 the node ids, in member-number order, as
    /// records from tag 1, one node id each: 1, 3 or 5 of them, none twice.
    Form {
        /// The founding core nodes, member 1 first.
        nodes: Vec<String>,
    },
    /// Code 15: the registry's entries as signed mirror records, and the
    /// signed head (security-log.md). Tag 3, optional, the 8-byte index of
    /// the last entry read; without it the page starts at Start. Tag 4 the
    /// most entries wanted, 1 to [`MAX_LOG_ENTRIES`].
    Log {
        /// The last entry read.
        after: Option<u64>,
        /// The most entries wanted.
        max: u16,
    },
    /// Code 19, `nl-people` only: trust an identity provider for a tenant
    /// (sign-in.md, "Registry"). Tag 3 the tenant, tag 4 the issuer, tag 5
    /// the client id, tag 6 the key set (JSON), tag 7 the longest `exp -
    /// iat` taken, 4 bytes of seconds, 1 to [`MAX_IDP_LIFETIME`], and tag
    /// 8 the two-factor rule ([`TwoFactorRule::encode`]).
    TrustIdp(Box<TrustIdp>),
    /// Code 20, `nl-people` only: replace a trusted provider's key set.
    /// Tag 3 the tenant, tag 4 the issuer, tag 6 the key set.
    IdpKeys {
        /// The tenant.
        tenant: String,
        /// The issuer.
        issuer: String,
        /// The new key set, as JSON.
        jwks: String,
    },
    /// Code 21, `nl-people` only: stop trusting a provider for a tenant.
    /// Tag 3 the tenant, tag 4 the issuer.
    Untrust {
        /// The tenant.
        tenant: String,
        /// The issuer.
        issuer: String,
    },
    /// Code 22, `nl-people` only: every trusted provider, one page of
    /// [`Row::Idp`]. No arguments.
    Idps,
}

/// Trust IdP's arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustIdp {
    /// The tenant whose people it signs in.
    pub tenant: String,
    /// Its `iss`.
    pub issuer: String,
    /// The client id registered for NineLives alone.
    pub client_id: String,
    /// Its signing keys, as JSON.
    pub jwks: String,
    /// The longest `exp - iat` taken, in seconds.
    pub max_lifetime: u32,
    /// Its two-factor rule.
    pub two_factor: TwoFactorRule,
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
            Command::List { .. } => LIST,
            Command::Alerts { .. } => ALERTS,
            Command::ExportKeys => EXPORT_KEYS,
            Command::ActivateKey { .. } => ACTIVATE_KEY,
            Command::Intermediate { .. } => INTERMEDIATE,
            Command::BreakGlass { .. } => BREAK_GLASS,
            Command::Operators { .. } => OPERATORS,
            Command::RemoveOperator { .. } => REMOVE_OPERATOR,
            Command::AllowImage { .. } => ALLOW_IMAGE,
            Command::RemoveImage { .. } => REMOVE_IMAGE,
            Command::Form { .. } => FORM,
            Command::Log { .. } => LOG,
            Command::TrustIdp(_) => TRUST_IDP,
            Command::IdpKeys { .. } => IDP_KEYS,
            Command::Untrust { .. } => UNTRUST,
            Command::Idps => IDPS,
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
                ek,
                address,
            } => f
                .debug_struct("MakeToken")
                .field("role", role)
                .field("node", node)
                .field("lifetime", lifetime)
                .field("source", source)
                .field("ek", ek)
                .field("address", address)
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
            Command::List { table, after } => f
                .debug_struct("List")
                .field("table", table)
                .field("after", after)
                .finish(),
            Command::Alerts { after } => f.debug_struct("Alerts").field("after", after).finish(),
            Command::ExportKeys => f.write_str("ExportKeys"),
            Command::ActivateKey { key } => {
                f.debug_struct("ActivateKey").field("key", key).finish()
            }
            Command::Intermediate { ca, step } => f
                .debug_struct("Intermediate")
                .field("ca", ca)
                .field("step", step)
                .finish(),
            Command::BreakGlass { authorization } => f
                .debug_struct("BreakGlass")
                .field("authorization_len", &authorization.len())
                .finish(),
            Command::Operators { list } => f
                .debug_struct("Operators")
                .field("list_len", &list.len())
                .finish(),
            Command::RemoveOperator { name } => f
                .debug_struct("RemoveOperator")
                .field("name", name)
                .finish(),
            Command::AllowImage {
                uki,
                kernel,
                pcr11,
                name,
            } => f
                .debug_struct("AllowImage")
                .field("uki", uki)
                .field("kernel", kernel)
                .field("pcr11", pcr11)
                .field("name", name)
                .finish(),
            Command::RemoveImage { uki } => {
                f.debug_struct("RemoveImage").field("uki", uki).finish()
            }
            Command::Form { nodes } => f.debug_struct("Form").field("nodes", nodes).finish(),
            Command::Log { after, max } => f
                .debug_struct("Log")
                .field("after", after)
                .field("max", max)
                .finish(),
            Command::TrustIdp(t) => f
                .debug_struct("TrustIdp")
                .field("tenant", &t.tenant)
                .field("issuer", &t.issuer)
                .field("client_id", &t.client_id)
                .field("jwks_len", &t.jwks.len())
                .field("max_lifetime", &t.max_lifetime)
                .field("two_factor", &t.two_factor)
                .finish(),
            Command::IdpKeys {
                tenant,
                issuer,
                jwks,
            } => f
                .debug_struct("IdpKeys")
                .field("tenant", tenant)
                .field("issuer", issuer)
                .field("jwks_len", &jwks.len())
                .finish(),
            Command::Untrust { tenant, issuer } => f
                .debug_struct("Untrust")
                .field("tenant", tenant)
                .field("issuer", issuer)
                .finish(),
            Command::Idps => f.write_str("Idps"),
        }
    }
}

/// A step of replacing an intermediate, in 0008's order.
#[derive(Clone, PartialEq, Eq)]
pub enum IntermediateStep {
    /// `1`: the issuer's next key for the CA, made once and kept until a
    /// prepare uses it. The answer is a page of one [`Row::NextKey`].
    Key,
    /// `2`: install the root-signed certificate for that key, unused.
    Prepare {
        /// The new intermediate's DER.
        certificate: Vec<u8>,
    },
    /// `3`: sign new leaves only under the prepared intermediate.
    Activate,
    /// `4`: delete the superseded intermediate's key.
    Retire,
}

impl IntermediateStep {
    /// The step's byte on the wire.
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            IntermediateStep::Key => 1,
            IntermediateStep::Prepare { .. } => 2,
            IntermediateStep::Activate => 3,
            IntermediateStep::Retire => 4,
        }
    }
}

impl fmt::Debug for IntermediateStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntermediateStep::Key => f.write_str("Key"),
            IntermediateStep::Prepare { certificate } => f
                .debug_struct("Prepare")
                .field("certificate_len", &certificate.len())
                .finish(),
            IntermediateStep::Activate => f.write_str("Activate"),
            IntermediateStep::Retire => f.write_str("Retire"),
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

/// The tables List reads, each in its key's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// `1`: join tokens, by token id.
    Tokens,
    /// `2`: nodes, by node id.
    Nodes,
    /// `3`: the issuing CAs' intermediates, cluster, internal, Raft then
    /// storage.
    Intermediates,
    /// `4`: the images allowed for attested joins, by the UKI's hash. Its
    /// rows are of kind 7, since kind 4 is an alert's.
    Images,
}

impl Table {
    const ALL: [Table; 4] = [
        Table::Tokens,
        Table::Nodes,
        Table::Intermediates,
        Table::Images,
    ];

    fn code(self) -> u8 {
        match self {
            Table::Tokens => 1,
            Table::Nodes => 2,
            Table::Intermediates => 3,
            Table::Images => 4,
        }
    }

    fn from_code(code: u8) -> Option<Table> {
        Table::ALL.into_iter().find(|t| t.code() == code)
    }
}

/// Where a token stands, as List shows it. A token is in the first state
/// that holds, in this order: revoked, blocked, joined, approved, held,
/// open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenState {
    /// `1`: unused; a Join may still redeem it until it expires.
    Open,
    /// `2`: a core redemption waits for an operator's approval.
    Held,
    /// `3`: approved; the held redemption may finish.
    Approved,
    /// `4`: redeemed.
    Joined,
    /// `5`: revoked by an operator.
    Revoked,
    /// `6`: a second key set reached the held redemption.
    Blocked,
}

impl TokenState {
    const ALL: [TokenState; 6] = [
        TokenState::Open,
        TokenState::Held,
        TokenState::Approved,
        TokenState::Joined,
        TokenState::Revoked,
        TokenState::Blocked,
    ];

    fn code(self) -> u8 {
        match self {
            TokenState::Open => 1,
            TokenState::Held => 2,
            TokenState::Approved => 3,
            TokenState::Joined => 4,
            TokenState::Revoked => 5,
            TokenState::Blocked => 6,
        }
    }
}

/// An issuing CA, as List names its intermediate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ca {
    /// `1`: the cluster CA.
    Cluster,
    /// `2`: the internal CA.
    Internal,
    /// `3`: the Raft CA.
    Raft,
    /// `4`: the storage CA (0029).
    Storage,
    /// `5`: the credentials CA (0034).
    Credentials,
}

impl Ca {
    const ALL: [Ca; 5] = [
        Ca::Cluster,
        Ca::Internal,
        Ca::Raft,
        Ca::Storage,
        Ca::Credentials,
    ];

    /// The byte List carries, which is also the intermediates table's key.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Ca::Cluster => 1,
            Ca::Internal => 2,
            Ca::Raft => 3,
            Ca::Storage => 4,
            Ca::Credentials => 5,
        }
    }

    /// The CA [`Ca::code`] names.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Ca> {
        Ca::ALL.into_iter().find(|c| c.code() == code)
    }
}

/// One row of a List page. Its fields are records inside the row, from
/// tag 1, in the order given here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Row {
    /// A join token: id, role, node id, expiry in milliseconds, state.
    Token {
        /// The token id, the table's key.
        token: [u8; 16],
        /// The role it joins as.
        role: Role,
        /// The node id it joins as.
        node: String,
        /// When it stops being redeemable.
        expiry: u64,
        /// Where it stands.
        state: TokenState,
    },
    /// A node: id, role, current incarnation, the latest `notAfter` of its
    /// current certificates, and whether it was revoked (`1`) or not (`0`).
    Node {
        /// The node id, the table's key.
        node: String,
        /// Its role.
        role: Role,
        /// Its current incarnation.
        incarnation: [u8; 16],
        /// When its last current certificate runs out.
        not_after: u64,
        /// Revoked by an operator.
        revoked: bool,
    },
    /// An intermediate: its CA, the SHA-256 of its certificate, its
    /// `notAfter`.
    Intermediate {
        /// The CA, the table's key.
        ca: Ca,
        /// SHA-256 of the intermediate's DER.
        fingerprint: [u8; 32],
        /// When it runs out.
        not_after: u64,
    },
    /// An alert, for Alerts: the hash of its registry entry, its code, its
    /// subject and when it was raised.
    Alert {
        /// The entry's hash, the cursor after it.
        entry: [u8; 32],
        /// The alert's code (issuer.md, "Alerts"), not 0.
        code: u8,
        /// What it is about: 1 to [`MAX_ALERT_SUBJECT`] bytes.
        subject: Vec<u8>,
        /// When.
        time: u64,
    },
    /// An assertion key, for Export keys: its id, its SubjectPublicKeyInfo,
    /// and whether the issuer signs with it (`1`) or not (`0`).
    Key {
        /// The key's id, the `kid` before base64url.
        key: [u8; 16],
        /// Its P-256 SubjectPublicKeyInfo.
        spki: [u8; SPKI_LEN],
        /// The issuer signs with it.
        active: bool,
    },
    /// The next intermediate key for a CA, for an Intermediate's key step:
    /// the CA and the key's SubjectPublicKeyInfo.
    NextKey {
        /// The CA.
        ca: Ca,
        /// Its P-256 SubjectPublicKeyInfo.
        spki: [u8; SPKI_LEN],
    },
    /// An allowed image, for List's images table: the UKI's hash, its
    /// PCR 11, its name and, optionally, its kernel's hash.
    Image {
        /// The UKI's Authenticode SHA-256, the table's key.
        uki: [u8; 32],
        /// The kernel's, when the firmware measures it after the UKI.
        kernel: Option<[u8; 32]>,
        /// Its expected PCR 11.
        pcr11: [u8; 32],
        /// Its name.
        name: String,
    },
    /// A trusted identity provider, for `nl-people`'s IdPs: tenant,
    /// issuer, client id, lifetime bound, two-factor rule, keys (one
    /// record of tag 1 each: the key's RFC 7638 SHA-256 thumbprint, then
    /// its `kid`), the operator who last changed it and when.
    Idp(Box<IdpRow>),
}

/// One trusted identity provider, as IdPs lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdpRow {
    /// The tenant.
    pub tenant: String,
    /// Its `iss`.
    pub issuer: String,
    /// The registered client id.
    pub client_id: String,
    /// The longest `exp - iat` taken, in seconds.
    pub max_lifetime: u32,
    /// Its two-factor rule.
    pub two_factor: TwoFactorRule,
    /// Each key's RFC 7638 thumbprint and `kid`, in the set's order.
    pub keys: Vec<([u8; 32], String)>,
    /// The operator whose command made the row as it is.
    pub operator: String,
    /// When, in milliseconds.
    pub time: u64,
}

/// A page's row kinds, which are their record tags in tag 4: the three List
/// tables' codes, 4 for an alert, 5 for a key and 6 for a next intermediate
/// key.
const ROW_ALERT: u16 = 4;
const ROW_KEY: u16 = 5;
const ROW_NEXT_KEY: u16 = 6;
const ROW_IMAGE: u16 = 7;
const ROW_IDP: u16 = 8;

impl Row {
    fn kind(&self) -> u16 {
        match self {
            Row::Token { .. } => u16::from(Table::Tokens.code()),
            Row::Node { .. } => u16::from(Table::Nodes.code()),
            Row::Intermediate { .. } => u16::from(Table::Intermediates.code()),
            Row::Alert { .. } => ROW_ALERT,
            Row::Key { .. } => ROW_KEY,
            Row::NextKey { .. } => ROW_NEXT_KEY,
            Row::Image { .. } => ROW_IMAGE,
            Row::Idp(_) => ROW_IDP,
        }
    }

    /// The row's key, which is the cursor that continues after it.
    #[must_use]
    pub fn key(&self) -> Vec<u8> {
        match self {
            Row::Token { token, .. } => token.to_vec(),
            Row::Node { node, .. } => node.as_bytes().to_vec(),
            Row::Intermediate { ca, .. } => vec![ca.code()],
            Row::Alert { entry, .. } => entry.to_vec(),
            Row::Key { key, .. } => key.to_vec(),
            Row::NextKey { ca, .. } => vec![ca.code()],
            Row::Image { uki, .. } => uki.to_vec(),
            // One page holds every provider, so no cursor follows one.
            Row::Idp(_) => Vec::new(),
        }
    }

    fn encode(&self) -> Result<Vec<u8>, MessageError> {
        let mut out = Vec::new();
        match self {
            Row::Token {
                token,
                role,
                node,
                expiry,
                state,
            } => {
                if !valid_node_id(node) {
                    return Err(MessageError::BadNodeId);
                }
                records::push(&mut out, 1, token)?;
                records::push(&mut out, 2, &[role_wire(*role)])?;
                records::push(&mut out, 3, node.as_bytes())?;
                records::push(&mut out, 4, &expiry.to_be_bytes())?;
                records::push(&mut out, 5, &[state.code()])?;
            }
            Row::Node {
                node,
                role,
                incarnation,
                not_after,
                revoked,
            } => {
                if !valid_node_id(node) {
                    return Err(MessageError::BadNodeId);
                }
                records::push(&mut out, 1, node.as_bytes())?;
                records::push(&mut out, 2, &[role_wire(*role)])?;
                records::push(&mut out, 3, incarnation)?;
                records::push(&mut out, 4, &not_after.to_be_bytes())?;
                records::push(&mut out, 5, &[u8::from(*revoked)])?;
            }
            Row::Intermediate {
                ca,
                fingerprint,
                not_after,
            } => {
                records::push(&mut out, 1, &[ca.code()])?;
                records::push(&mut out, 2, fingerprint)?;
                records::push(&mut out, 3, &not_after.to_be_bytes())?;
            }
            Row::Alert {
                entry,
                code,
                subject,
                time,
            } => {
                if *code == 0 || !(1..=MAX_ALERT_SUBJECT).contains(&subject.len()) {
                    return Err(MessageError::Unencodable);
                }
                records::push(&mut out, 1, entry)?;
                records::push(&mut out, 2, &[*code])?;
                records::push(&mut out, 3, subject)?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Row::Key { key, spki, active } => {
                if !spki.starts_with(&SPKI_PREFIX) {
                    return Err(MessageError::BadKey);
                }
                records::push(&mut out, 1, key)?;
                records::push(&mut out, 2, spki)?;
                records::push(&mut out, 3, &[u8::from(*active)])?;
            }
            Row::NextKey { ca, spki } => {
                if !spki.starts_with(&SPKI_PREFIX) {
                    return Err(MessageError::BadKey);
                }
                records::push(&mut out, 1, &[ca.code()])?;
                records::push(&mut out, 2, spki)?;
            }
            Row::Image {
                uki,
                kernel,
                pcr11,
                name,
            } => {
                if !valid_image_name(name.as_bytes()) {
                    return Err(MessageError::Unencodable);
                }
                records::push(&mut out, 1, uki)?;
                records::push(&mut out, 2, pcr11)?;
                records::push(&mut out, 3, name.as_bytes())?;
                if let Some(kernel) = kernel {
                    records::push(&mut out, 4, kernel)?;
                }
            }
            Row::Idp(row) => encode_idp_row(&mut out, row)?,
        }
        Ok(out)
    }

    fn decode(kind: u16, content: &[u8]) -> Result<Row, MessageError> {
        let bad = |_| MessageError::BadRow;
        if kind == ROW_IDP {
            return decode_idp_row(content);
        }
        let fields: Vec<&[u8]> = records::split(content, 5, &[])
            .map_err(|_| MessageError::BadRow)?
            .into_iter()
            .enumerate()
            .map(|(i, r)| (usize::from(r.tag) == i.saturating_add(1)).then_some(r.content))
            .collect::<Option<_>>()
            .ok_or(MessageError::BadRow)?;
        let node = |bytes: &[u8]| -> Result<String, MessageError> {
            let node = std::str::from_utf8(bytes).map_err(|_| MessageError::BadRow)?;
            if !valid_node_id(node) {
                return Err(MessageError::BadRow);
            }
            Ok(node.to_owned())
        };
        let role = |bytes: &[u8]| -> Result<Role, MessageError> {
            let [code] = bytes.try_into().map_err(bad)?;
            role_from_wire(code).map_err(|_| MessageError::BadRow)
        };
        let time = |bytes: &[u8]| -> Result<u64, MessageError> {
            Ok(u64::from_be_bytes(bytes.try_into().map_err(bad)?))
        };
        // Kinds 1 to 3 are their tables' codes; the images table's rows
        // are kind 7, and kind 4 is an alert's.
        let table = u8::try_from(kind)
            .ok()
            .and_then(Table::from_code)
            .filter(|t| *t != Table::Images);
        Ok(match (table, fields.as_slice()) {
            (None, [entry, code, subject, at]) if kind == ROW_ALERT => {
                let [code] = (*code).try_into().map_err(bad)?;
                if code == 0 || !(1..=MAX_ALERT_SUBJECT).contains(&subject.len()) {
                    return Err(MessageError::BadRow);
                }
                Row::Alert {
                    entry: (*entry).try_into().map_err(bad)?,
                    code,
                    subject: subject.to_vec(),
                    time: time(at)?,
                }
            }
            (None, [key, spki, active]) if kind == ROW_KEY => {
                let spki: [u8; SPKI_LEN] = (*spki).try_into().map_err(bad)?;
                if !spki.starts_with(&SPKI_PREFIX) {
                    return Err(MessageError::BadRow);
                }
                Row::Key {
                    key: (*key).try_into().map_err(bad)?,
                    spki,
                    active: match active {
                        [0] => false,
                        [1] => true,
                        _ => return Err(MessageError::BadRow),
                    },
                }
            }
            (None, [uki, pcr11, name, kernel @ ..]) if kind == ROW_IMAGE && kernel.len() <= 1 => {
                if !valid_image_name(name) {
                    return Err(MessageError::BadRow);
                }
                Row::Image {
                    uki: (*uki).try_into().map_err(bad)?,
                    kernel: match kernel {
                        [kernel] => Some((*kernel).try_into().map_err(bad)?),
                        _ => None,
                    },
                    pcr11: (*pcr11).try_into().map_err(bad)?,
                    name: String::from_utf8(name.to_vec()).map_err(|_| MessageError::BadRow)?,
                }
            }
            (None, [ca, spki]) if kind == ROW_NEXT_KEY => {
                let [code] = (*ca).try_into().map_err(bad)?;
                let spki: [u8; SPKI_LEN] = (*spki).try_into().map_err(bad)?;
                if !spki.starts_with(&SPKI_PREFIX) {
                    return Err(MessageError::BadRow);
                }
                Row::NextKey {
                    ca: Ca::from_code(code).ok_or(MessageError::BadRow)?,
                    spki,
                }
            }
            (Some(Table::Tokens), [token, r, n, expiry, state]) => {
                let [code] = (*state).try_into().map_err(bad)?;
                Row::Token {
                    token: (*token).try_into().map_err(bad)?,
                    role: role(r)?,
                    node: node(n)?,
                    expiry: time(expiry)?,
                    state: TokenState::ALL
                        .into_iter()
                        .find(|s| s.code() == code)
                        .ok_or(MessageError::BadRow)?,
                }
            }
            (Some(Table::Nodes), [n, r, incarnation, not_after, revoked]) => Row::Node {
                node: node(n)?,
                role: role(r)?,
                incarnation: (*incarnation).try_into().map_err(bad)?,
                not_after: time(not_after)?,
                revoked: match revoked {
                    [0] => false,
                    [1] => true,
                    _ => return Err(MessageError::BadRow),
                },
            },
            (Some(Table::Intermediates), [ca, fingerprint, not_after]) => {
                let [code] = (*ca).try_into().map_err(bad)?;
                Row::Intermediate {
                    ca: Ca::ALL
                        .into_iter()
                        .find(|c| c.code() == code)
                        .ok_or(MessageError::BadRow)?,
                    fingerprint: (*fingerprint).try_into().map_err(bad)?,
                    not_after: time(not_after)?,
                }
            }
            _ => return Err(MessageError::BadRow),
        })
    }
}

fn encode_idp_row(out: &mut Vec<u8>, row: &IdpRow) -> Result<(), MessageError> {
    if !valid_tenant(&row.tenant)
        || !valid_idp_issuer(row.issuer.as_bytes())
        || !valid_client_id(row.client_id.as_bytes())
        || !(1..=MAX_IDP_LIFETIME).contains(&row.max_lifetime)
        || !(1..=MAX_IDP_KEYS).contains(&row.keys.len())
        || !valid_operator_name(row.operator.as_bytes())
    {
        return Err(MessageError::BadIdp);
    }
    let mut keys = Vec::new();
    for (thumbprint, kid) in &row.keys {
        if !valid_kid(kid.as_bytes()) {
            return Err(MessageError::BadIdp);
        }
        let mut key = thumbprint.to_vec();
        key.extend_from_slice(kid.as_bytes());
        records::push(&mut keys, 1, &key)?;
    }
    records::push(out, 1, row.tenant.as_bytes())?;
    records::push(out, 2, row.issuer.as_bytes())?;
    records::push(out, 3, row.client_id.as_bytes())?;
    records::push(out, 4, &row.max_lifetime.to_be_bytes())?;
    records::push(out, 5, &row.two_factor.encode()?)?;
    records::push(out, 6, &keys)?;
    records::push(out, 7, row.operator.as_bytes())?;
    records::push(out, 8, &row.time.to_be_bytes())?;
    Ok(())
}

fn decode_idp_row(content: &[u8]) -> Result<Row, MessageError> {
    let bad = |_| MessageError::BadRow;
    let found = records::split(content, 8, &[]).map_err(|_| MessageError::BadRow)?;
    let [
        tenant,
        issuer,
        client,
        lifetime,
        two_factor,
        keys,
        operator,
        time,
    ] = found.as_slice()
    else {
        return Err(MessageError::BadRow);
    };
    if (1u16..).zip(found.iter()).any(|(want, r)| r.tag != want) {
        return Err(MessageError::BadRow);
    }
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|_| MessageError::BadRow);
    let tenant = text(tenant.content)?;
    let max_lifetime = u32::from_be_bytes(lifetime.content.try_into().map_err(bad)?);
    if !valid_tenant(&tenant)
        || !valid_idp_issuer(issuer.content)
        || !valid_client_id(client.content)
        || !(1..=MAX_IDP_LIFETIME).contains(&max_lifetime)
        || !valid_operator_name(operator.content)
    {
        return Err(MessageError::BadRow);
    }
    let listed = records::split(keys.content, 1, &[1]).map_err(|_| MessageError::BadRow)?;
    if !(1..=MAX_IDP_KEYS).contains(&listed.len()) {
        return Err(MessageError::BadRow);
    }
    let mut out_keys = Vec::with_capacity(listed.len());
    for r in &listed {
        let (thumbprint, kid) = r.content.split_at_checked(32).ok_or(MessageError::BadRow)?;
        if !valid_kid(kid) {
            return Err(MessageError::BadRow);
        }
        out_keys.push((thumbprint.try_into().map_err(bad)?, text(kid)?));
    }
    Ok(Row::Idp(Box::new(IdpRow {
        tenant,
        issuer: text(issuer.content)?,
        client_id: text(client.content)?,
        max_lifetime,
        two_factor: TwoFactorRule::decode(two_factor.content).map_err(|_| MessageError::BadRow)?,
        keys: out_keys,
        operator: text(operator.content)?,
        time: u64::from_be_bytes(time.content.try_into().map_err(bad)?),
    })))
}

fn valid_kid(kid: &[u8]) -> bool {
    (1..=MAX_KID).contains(&kid.len()) && kid.iter().all(u8::is_ascii_graphic)
}

/// A List's or Alerts' results: up to [`MAX_LIST_ROWS`] rows of one kind
/// in key order, and the cursor for the next page if there is more. On the
/// wire, AdminAnswer tag 4 holds the rows, each a record whose tag is its
/// kind (a List table's code, or 4 for an alert), and tag 5 the cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    /// The rows.
    pub rows: Vec<Row>,
    /// The last row's key, when more rows follow it.
    pub next: Option<Vec<u8>>,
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
    /// Tags 4 and 5, only with [`Outcome::Done`] and only for List and
    /// Alerts.
    pub page: Option<Page>,
    /// Tags 6 and 7, only with [`Outcome::Done`] and only for Log.
    pub log: Option<LogPage>,
}

/// A Log's results: the signed head (tag 6) and the mirror records after
/// the cursor, oldest first (tag 7, each a record of tag 1; absent when
/// there are none). Each is as the
/// issuer signed it; a reader checks them with the log key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogPage {
    /// The signed head, 1 to [`MAX_LOG_HEAD`] bytes.
    pub head: Vec<u8>,
    /// The mirror records, at most [`MAX_LOG_ENTRIES`] and
    /// [`MAX_LOG_BYTES`] in all.
    pub records: Vec<Vec<u8>>,
}

impl Answer {
    /// An answer with no results.
    #[must_use]
    pub fn bare(outcome: Outcome) -> Answer {
        Answer {
            outcome,
            config: None,
            page: None,
            log: None,
        }
    }
}

/// The tags `code`'s arguments may use, or `None` for a code this slice
/// does not read.
fn argument_tags(code: u8) -> Option<&'static [u16]> {
    Some(match code {
        MAKE_TOKEN => &[3, 4, 5, 6, 7, 8],
        REVOKE_TOKEN | REVOKE_NODE | REFUSE_SERIAL | BREAK_GLASS | OPERATORS | REMOVE_OPERATOR
        | FORM => &[3],
        APPROVE | STORE_RAFT_TOKEN | LIST => &[3, 4],
        ALERTS | ACTIVATE_KEY | REMOVE_IMAGE => &[3],
        ALLOW_IMAGE => &[3, 4, 5, 6],
        LOG => &[3, 4],
        TRUST_IDP => &[3, 4, 5, 6, 7, 8],
        IDP_KEYS => &[3, 4, 6],
        UNTRUST => &[3, 4],
        IDPS => &[],
        INTERMEDIATE => &[3, 4, 5],
        EXPORT_KEYS => &[],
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
            ek,
            address,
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
            if let Some(ek) = ek {
                records::push(body, 7, ek)?;
            }
            if let Some(address) = address {
                records::push(body, 8, &address_bytes(*address))?;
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
        Command::List { table, after } => {
            records::push(body, 2, &[LIST])?;
            records::push(body, 3, &[table.code()])?;
            if let Some(after) = after {
                if !(1..=MAX_CURSOR).contains(&after.len()) {
                    return Err(MessageError::Unencodable);
                }
                records::push(body, 4, after)?;
            }
        }
        Command::Alerts { after } => {
            records::push(body, 2, &[ALERTS])?;
            if let Some(after) = after {
                records::push(body, 3, after)?;
            }
        }
        Command::ExportKeys => records::push(body, 2, &[EXPORT_KEYS])?,
        Command::ActivateKey { key } => {
            records::push(body, 2, &[ACTIVATE_KEY])?;
            records::push(body, 3, key)?;
        }
        Command::Intermediate { ca, step } => {
            records::push(body, 2, &[INTERMEDIATE])?;
            records::push(body, 3, &[ca.code()])?;
            records::push(body, 4, &[step.code()])?;
            if let IntermediateStep::Prepare { certificate } = step {
                if !(1..=MAX_INTERMEDIATE).contains(&certificate.len()) {
                    return Err(MessageError::Unencodable);
                }
                records::push(body, 5, certificate)?;
            }
        }
        Command::BreakGlass { authorization } => {
            if !(1..=MAX_BREAK_GLASS).contains(&authorization.len()) {
                return Err(MessageError::Unencodable);
            }
            records::push(body, 2, &[BREAK_GLASS])?;
            records::push(body, 3, authorization)?;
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
        Command::AllowImage {
            uki,
            kernel,
            pcr11,
            name,
        } => {
            if !valid_image_name(name.as_bytes()) {
                return Err(MessageError::Unencodable);
            }
            records::push(body, 2, &[ALLOW_IMAGE])?;
            records::push(body, 3, uki)?;
            records::push(body, 4, pcr11)?;
            records::push(body, 5, name.as_bytes())?;
            if let Some(kernel) = kernel {
                records::push(body, 6, kernel)?;
            }
        }
        Command::RemoveImage { uki } => {
            records::push(body, 2, &[REMOVE_IMAGE])?;
            records::push(body, 3, uki)?;
        }
        Command::Form { nodes } => {
            if !valid_founders(nodes) {
                return Err(MessageError::BadFounders);
            }
            let mut list = Vec::new();
            for (tag, node) in (1u16..).zip(nodes) {
                records::push(&mut list, tag, node.as_bytes())?;
            }
            records::push(body, 2, &[FORM])?;
            records::push(body, 3, &list)?;
        }
        Command::Log { after, max } => {
            if !(1..=MAX_LOG_ENTRIES).contains(max) {
                return Err(MessageError::Unencodable);
            }
            records::push(body, 2, &[LOG])?;
            if let Some(after) = after {
                records::push(body, 3, &after.to_be_bytes())?;
            }
            records::push(body, 4, &max.to_be_bytes())?;
        }
        Command::TrustIdp(t) => {
            idp_names(&t.tenant, &t.issuer)?;
            if !valid_client_id(t.client_id.as_bytes())
                || !valid_jwks(t.jwks.as_bytes())
                || !(1..=MAX_IDP_LIFETIME).contains(&t.max_lifetime)
            {
                return Err(MessageError::BadIdp);
            }
            let rule = t.two_factor.encode()?;
            records::push(body, 2, &[TRUST_IDP])?;
            records::push(body, 3, t.tenant.as_bytes())?;
            records::push(body, 4, t.issuer.as_bytes())?;
            records::push(body, 5, t.client_id.as_bytes())?;
            records::push(body, 6, t.jwks.as_bytes())?;
            records::push(body, 7, &t.max_lifetime.to_be_bytes())?;
            records::push(body, 8, &rule)?;
        }
        Command::IdpKeys {
            tenant,
            issuer,
            jwks,
        } => {
            idp_names(tenant, issuer)?;
            if !valid_jwks(jwks.as_bytes()) {
                return Err(MessageError::BadIdp);
            }
            records::push(body, 2, &[IDP_KEYS])?;
            records::push(body, 3, tenant.as_bytes())?;
            records::push(body, 4, issuer.as_bytes())?;
            records::push(body, 6, jwks.as_bytes())?;
        }
        Command::Untrust { tenant, issuer } => {
            idp_names(tenant, issuer)?;
            records::push(body, 2, &[UNTRUST])?;
            records::push(body, 3, tenant.as_bytes())?;
            records::push(body, 4, issuer.as_bytes())?;
        }
        Command::Idps => records::push(body, 2, &[IDPS])?,
    }
    Ok(())
}

fn idp_names(tenant: &str, issuer: &str) -> Result<(), MessageError> {
    if !valid_tenant(tenant) {
        return Err(MessageError::BadTenant);
    }
    if !valid_idp_issuer(issuer.as_bytes()) {
        return Err(MessageError::BadIdp);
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
    if let Some(page) = &answer.page {
        if answer.outcome != Outcome::Done || answer.config.is_some() {
            return Err(MessageError::Unencodable);
        }
        encode_page(body, page)?;
    }
    if let Some(log) = &answer.log {
        if answer.outcome != Outcome::Done || answer.config.is_some() || answer.page.is_some() {
            return Err(MessageError::Unencodable);
        }
        if !(1..=MAX_LOG_HEAD).contains(&log.head.len())
            || log.records.len() > usize::from(MAX_LOG_ENTRIES)
        {
            return Err(MessageError::Unencodable);
        }
        let mut list = Vec::new();
        for record in &log.records {
            if record.is_empty() {
                return Err(MessageError::Unencodable);
            }
            records::push(&mut list, 1, record)?;
        }
        if list.len() > MAX_LOG_BYTES {
            return Err(MessageError::Unencodable);
        }
        records::push(body, 6, &log.head)?;
        // No records after the cursor: the head alone, without tag 7.
        if !list.is_empty() {
            records::push(body, 7, &list)?;
        }
    }
    Ok(())
}

fn encode_page(body: &mut Vec<u8>, page: &Page) -> Result<(), MessageError> {
    if page.rows.len() > MAX_LIST_ROWS {
        return Err(MessageError::Unencodable);
    }
    let kind = page.rows.first().map(Row::kind);
    let mut rows = Vec::new();
    for row in &page.rows {
        if Some(row.kind()) != kind {
            return Err(MessageError::Unencodable);
        }
        records::push(&mut rows, row.kind(), &row.encode()?)?;
    }
    records::push(body, 4, &rows)?;
    if let Some(next) = &page.next {
        if page.rows.last().map(Row::key).as_ref() != Some(next) {
            return Err(MessageError::Unencodable);
        }
        records::push(body, 5, next)?;
    }
    Ok(())
}

fn decode_page(rows: &[u8], next: Option<&[u8]>) -> Result<Page, MessageError> {
    let records = records::split(
        rows,
        ROW_IDP,
        &[
            1,
            2,
            3,
            ROW_ALERT,
            ROW_KEY,
            ROW_NEXT_KEY,
            ROW_IMAGE,
            ROW_IDP,
        ],
    )
    .map_err(|_| MessageError::BadRow)?;
    if records.len() > MAX_LIST_ROWS {
        return Err(MessageError::BadRow);
    }
    let rows = records
        .iter()
        .map(|r| {
            // One kind per page: split let a higher tag follow a lower.
            if records.first().map(|f| f.tag) != Some(r.tag) {
                return Err(MessageError::BadRow);
            }
            Row::decode(r.tag, r.content)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let next = match next {
        Some(next) if rows.last().map(Row::key).as_deref() == Some(next) => Some(next.to_vec()),
        Some(_) => return Err(MessageError::BadRow),
        None => None,
    };
    Ok(Page { rows, next })
}

/// Reads an Admin message's fields, indexed by tag. Tags past 8 were
/// refused by the caller.
pub(super) fn decode_command(fields: &[Option<&[u8]>]) -> Result<Command, MessageError> {
    let field = |tag: u16| fields.get(usize::from(tag)).copied().flatten();
    let get = |tag: u16| field(tag).ok_or(MessageError::Missing(tag));
    let [code] = exact::<1>(2, get(2)?)?;
    let allowed = argument_tags(code).ok_or(MessageError::BadCommand(code))?;
    if let Some(tag) = (3..=8).find(|t| field(*t).is_some() && !allowed.contains(t)) {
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
            let ek = match field(7) {
                Some(content) => Some(exact::<32>(7, content)?),
                None => None,
            };
            let address = match field(8) {
                Some(content) => Some(address_from_bytes(content).ok_or(MessageError::BadAddress)?),
                None => None,
            };
            Command::MakeToken {
                role: role_from_wire(role)?,
                node: node(4)?,
                lifetime,
                source,
                ek,
                address,
            }
        }
        REVOKE_TOKEN => Command::RevokeToken {
            token: exact::<16>(3, get(3)?)?,
        },
        APPROVE => Command::Approve {
            token: exact::<16>(3, get(3)?)?,
            fingerprint: exact::<16>(4, get(4)?)?,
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
        LIST => {
            let [code] = exact::<1>(3, get(3)?)?;
            let after = match field(4) {
                Some(after) if (1..=MAX_CURSOR).contains(&after.len()) => Some(after.to_vec()),
                Some(after) => {
                    return Err(MessageError::WrongLength {
                        tag: 4,
                        length: after.len(),
                    });
                }
                None => None,
            };
            Command::List {
                table: Table::from_code(code).ok_or(MessageError::BadRow)?,
                after,
            }
        }
        ALERTS => Command::Alerts {
            after: match field(3) {
                Some(after) => Some(exact::<32>(3, after)?),
                None => None,
            },
        },
        EXPORT_KEYS => Command::ExportKeys,
        ACTIVATE_KEY => Command::ActivateKey {
            key: exact::<16>(3, get(3)?)?,
        },
        INTERMEDIATE => {
            let [ca] = exact::<1>(3, get(3)?)?;
            let [step] = exact::<1>(4, get(4)?)?;
            let ca = Ca::from_code(ca).ok_or(MessageError::BadCa(ca))?;
            let step = match (step, field(5)) {
                (1, None) => IntermediateStep::Key,
                (2, Some(certificate)) => {
                    if !(1..=MAX_INTERMEDIATE).contains(&certificate.len()) {
                        return Err(MessageError::WrongLength {
                            tag: 5,
                            length: certificate.len(),
                        });
                    }
                    IntermediateStep::Prepare {
                        certificate: certificate.to_vec(),
                    }
                }
                (2, None) => return Err(MessageError::Missing(5)),
                (3, None) => IntermediateStep::Activate,
                (4, None) => IntermediateStep::Retire,
                (1 | 3 | 4, Some(_)) => {
                    return Err(MessageError::UnexpectedTag {
                        message: super::TYPE_ADMIN,
                        tag: 5,
                    });
                }
                (other, _) => return Err(MessageError::BadStep(other)),
            };
            Command::Intermediate { ca, step }
        }
        BREAK_GLASS => {
            let authorization = get(3)?;
            if !(1..=MAX_BREAK_GLASS).contains(&authorization.len()) {
                return Err(MessageError::WrongLength {
                    tag: 3,
                    length: authorization.len(),
                });
            }
            Command::BreakGlass {
                authorization: authorization.to_vec(),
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
        ALLOW_IMAGE => {
            let name = get(5)?;
            if !valid_image_name(name) {
                return Err(MessageError::WrongLength {
                    tag: 5,
                    length: name.len(),
                });
            }
            Command::AllowImage {
                uki: exact::<32>(3, get(3)?)?,
                kernel: field(6).map(|k| exact::<32>(6, k)).transpose()?,
                pcr11: exact::<32>(4, get(4)?)?,
                name: String::from_utf8(name.to_vec()).map_err(|_| MessageError::BadRow)?,
            }
        }
        REMOVE_IMAGE => Command::RemoveImage {
            uki: exact::<32>(3, get(3)?)?,
        },
        FORM => Command::Form {
            nodes: decode_founders(get(3)?)?,
        },
        TRUST_IDP => {
            let (tenant, issuer) = decode_idp_names(get(3)?, get(4)?)?;
            let client_id = get(5)?;
            if !valid_client_id(client_id) {
                return Err(MessageError::BadIdp);
            }
            let max_lifetime = u32::from_be_bytes(exact::<4>(7, get(7)?)?);
            if !(1..=MAX_IDP_LIFETIME).contains(&max_lifetime) {
                return Err(MessageError::BadIdp);
            }
            Command::TrustIdp(Box::new(TrustIdp {
                tenant,
                issuer,
                client_id: String::from_utf8(client_id.to_vec())
                    .map_err(|_| MessageError::BadIdp)?,
                jwks: decode_jwks(get(6)?)?,
                max_lifetime,
                two_factor: TwoFactorRule::decode(get(8)?)?,
            }))
        }
        IDP_KEYS => {
            let (tenant, issuer) = decode_idp_names(get(3)?, get(4)?)?;
            Command::IdpKeys {
                tenant,
                issuer,
                jwks: decode_jwks(get(6)?)?,
            }
        }
        UNTRUST => {
            let (tenant, issuer) = decode_idp_names(get(3)?, get(4)?)?;
            Command::Untrust { tenant, issuer }
        }
        IDPS => Command::Idps,
        LOG => {
            let max = u16::from_be_bytes(exact::<2>(4, get(4)?)?);
            if !(1..=MAX_LOG_ENTRIES).contains(&max) {
                return Err(MessageError::WrongLength {
                    tag: 4,
                    length: usize::from(max),
                });
            }
            Command::Log {
                after: match field(3) {
                    Some(after) => Some(u64::from_be_bytes(exact::<8>(3, after)?)),
                    None => None,
                },
                max,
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

fn decode_idp_names(tenant: &[u8], issuer: &[u8]) -> Result<(String, String), MessageError> {
    let tenant = std::str::from_utf8(tenant).map_err(|_| MessageError::BadTenant)?;
    if !valid_tenant(tenant) {
        return Err(MessageError::BadTenant);
    }
    if !valid_idp_issuer(issuer) {
        return Err(MessageError::BadIdp);
    }
    Ok((
        tenant.to_owned(),
        String::from_utf8(issuer.to_vec()).map_err(|_| MessageError::BadIdp)?,
    ))
}

fn decode_jwks(jwks: &[u8]) -> Result<String, MessageError> {
    if !valid_jwks(jwks) {
        return Err(MessageError::BadIdp);
    }
    String::from_utf8(jwks.to_vec()).map_err(|_| MessageError::BadIdp)
}

/// Reads Form's founding set: records from tag 1, one node id each, in
/// order, 1, 3 or 5 of them, none twice.
fn decode_founders(content: &[u8]) -> Result<Vec<String>, MessageError> {
    let list = records::split(content, MAX_FOUNDERS, &[]).map_err(|_| MessageError::BadFounders)?;
    let mut nodes = Vec::with_capacity(list.len());
    for (tag, r) in (1u16..).zip(&list) {
        if r.tag != tag {
            return Err(MessageError::BadFounders);
        }
        let node = std::str::from_utf8(r.content).map_err(|_| MessageError::BadNodeId)?;
        if !valid_node_id(node) {
            return Err(MessageError::BadNodeId);
        }
        nodes.push(node.to_owned());
    }
    if !valid_founders(&nodes) {
        return Err(MessageError::BadFounders);
    }
    Ok(nodes)
}

/// Reads an AdminAnswer's fields, indexed by tag. Tags past 5 were refused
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
    let page = match (field(4), field(5)) {
        (Some(_), _) | (None, Some(_)) if outcome != Outcome::Done || config.is_some() => {
            return Err(MessageError::UnexpectedTag {
                message: super::TYPE_ADMIN_ANSWER,
                tag: if field(4).is_some() { 4 } else { 5 },
            });
        }
        (Some(rows), next) => Some(decode_page(rows, next)?),
        (None, Some(_)) => return Err(MessageError::Missing(4)),
        (None, None) => None,
    };
    let log = match (field(6), field(7)) {
        (None, None) => None,
        (Some(_), _) | (_, Some(_))
            if outcome != Outcome::Done || config.is_some() || page.is_some() =>
        {
            return Err(MessageError::UnexpectedTag {
                message: super::TYPE_ADMIN_ANSWER,
                tag: if field(6).is_some() { 6 } else { 7 },
            });
        }
        // No records are said by leaving tag 7 out, so an empty one would be
        // a second encoding of the same answer.
        (Some(_), Some([])) => {
            return Err(MessageError::WrongLength { tag: 7, length: 0 });
        }
        (Some(head), list) => Some(decode_log(head, list.unwrap_or_default())?),
        (None, Some(_)) => return Err(MessageError::Missing(6)),
    };
    Ok(Answer {
        outcome,
        config,
        page,
        log,
    })
}

fn decode_log(head: &[u8], list: &[u8]) -> Result<LogPage, MessageError> {
    if !(1..=MAX_LOG_HEAD).contains(&head.len()) {
        return Err(MessageError::WrongLength {
            tag: 6,
            length: head.len(),
        });
    }
    if list.len() > MAX_LOG_BYTES {
        return Err(MessageError::WrongLength {
            tag: 7,
            length: list.len(),
        });
    }
    let found = records::split(list, 1, &[1]).map_err(|_| MessageError::BadRow)?;
    if found.len() > usize::from(MAX_LOG_ENTRIES) || found.iter().any(|r| r.content.is_empty()) {
        return Err(MessageError::BadRow);
    }
    Ok(LogPage {
        head: head.to_vec(),
        records: found.iter().map(|r| r.content.to_vec()).collect(),
    })
}

/// An operator name as the wire carries it: 1 to [`MAX_OPERATOR_NAME`]
/// bytes of visible ASCII. Which names a list may hold is the issuer's.
fn valid_operator_name(name: &[u8]) -> bool {
    (1..=MAX_OPERATOR_NAME).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic)
}

/// An allowed image's name: 1 to [`MAX_IMAGE_NAME`] bytes of visible ASCII.
#[must_use]
pub fn valid_image_name(name: &[u8]) -> bool {
    (1..=MAX_IMAGE_NAME).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
mod tests;
