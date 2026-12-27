//! `fx issuer`: the operator's Admin commands at the issuer (fx.md,
//! "`fx issuer`"; issuer.md, "Admin commands"). The read-only ones run as
//! given; the ones that change the registry print what they would send
//! and send it only with `--yes`.
//!
//! Each command is one connection, through the join's own TLS client: the
//! issuer is checked against the root's pin as a joining machine checks
//! it, and fx presents the operator's self-signed certificate. What the
//! issuer sends is printed escaped (I2).

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::state::Role;
use ninelives_join::tls;
use ninelives_join::wire::Message;
use ninelives_join::wire::admin::{
    Answer, Ca, Command, Outcome, Row, Source, Table, TokenConfig, TokenState,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};

use crate::render::{escape, time};

/// The most pages `list` reads: 100,000 rows.
pub(crate) const MAX_PAGES: usize = 1000;

/// How to reach the issuer, and as which operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IssuerConn {
    /// `ip:port` or `host:port`, in the order to try.
    pub(crate) addresses: Vec<String>,
    /// The name on the issuer's certificate.
    pub(crate) name: String,
    /// SHA-256 of the issuer root's SubjectPublicKeyInfo.
    pub(crate) root: [u8; 32],
    /// The operator's certificate, PEM.
    pub(crate) cert_file: PathBuf,
    /// Its PKCS#8 P-256 key, PEM, private to the user.
    pub(crate) key_file: PathBuf,
    /// `nl-people` beside the issuer, `host:port`, in the order to try.
    pub(crate) people: Vec<String>,
}

/// What `fx issuer` was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    List(Table),
    Alerts {
        after: Option<[u8; 32]>,
    },
    Keys {
        jwks: bool,
    },
    RevokeNode(String),
    RevokeToken([u8; 16]),
    /// Approve a held core join: the token, and the 16 bytes of its
    /// fingerprint the machine's console shows.
    Approve {
        token: [u8; 16],
        fingerprint: [u8; 16],
    },
    MakeToken {
        role: Role,
        node: String,
        lifetime: Option<u8>,
        source: Option<Source>,
        /// A core or storage machine's fixed address (formation.md).
        address: Option<IpAddr>,
        /// Where the config goes, created new, mode 0600.
        out: PathBuf,
    },
    /// Fix the founding set of the cluster's Raft group (formation.md):
    /// 1, 3 or 5 core nodes, member 1 first.
    Form(Vec<String>),
    /// Take an operator off the list (issuer.md, Remove operator); fx then
    /// revokes their Felix principal, `op/<name>` (formation.md).
    RemoveOperator(String),
}

impl Ask {
    /// Whether the command changes the registry, and so is previewed
    /// unless `--yes` is given.
    pub(crate) fn writes(&self) -> bool {
        matches!(
            self,
            Ask::RevokeNode(_)
                | Ask::RevokeToken(_)
                | Ask::Approve { .. }
                | Ask::MakeToken { .. }
                | Ask::Form(_)
                | Ask::RemoveOperator(_)
        )
    }

    /// The Admin command a write sends.
    fn command(&self) -> Option<Command> {
        Some(match self {
            Ask::RevokeNode(node) => Command::RevokeNode { node: node.clone() },
            Ask::RevokeToken(token) => Command::RevokeToken { token: *token },
            Ask::Approve { token, fingerprint } => Command::Approve {
                token: *token,
                fingerprint: *fingerprint,
            },
            Ask::MakeToken {
                role,
                node,
                lifetime,
                source,
                address,
                ..
            } => Command::MakeToken {
                role: *role,
                node: node.clone(),
                lifetime: *lifetime,
                source: *source,
                // The EK pin for an attested core join is not taken yet.
                ek: None,
                address: *address,
            },
            Ask::Form(nodes) => Command::Form {
                nodes: nodes.clone(),
            },
            Ask::RemoveOperator(name) => Command::RemoveOperator { name: name.clone() },
            _ => return None,
        })
    }

    /// What a write does, in words.
    fn says(&self) -> String {
        match self {
            Ask::RevokeNode(node) => format!(
                "revoke node {}: its renewals, assertions and fetches stop, and its current serials are refused",
                escape(node.as_bytes())
            ),
            Ask::RevokeToken(token) => format!("revoke token {}", hex(token)),
            Ask::Approve { token, fingerprint } => format!(
                "approve the held core join of token {} whose machine's console shows {}: \
                 its join then finishes on its next retry. Send this only if you read that \
                 fingerprint on the machine's own console",
                hex(token),
                groups(fingerprint)
            ),
            Ask::MakeToken {
                role,
                node,
                lifetime,
                source,
                address,
                out,
            } => {
                let mut said = format!(
                    "make a {} token for node {}, good for {} minutes",
                    role.name(),
                    escape(node.as_bytes()),
                    lifetime.map_or_else(|| default_lifetime(*role).to_string(), |m| m.to_string())
                );
                if let Some(address) = address {
                    let _ = write!(said, ", for the machine at {address}");
                }
                if let Some(source) = source {
                    let _ = write!(said, ", redeemable only from {}", prefix(*source));
                }
                let _ = write!(said, ", and write its config to {}", out.display());
                said
            }
            Ask::Form(nodes) => format!(
                "form the cluster's Raft group from {}, once and for good: {}. \
                 Their joins then finish once approved",
                if nodes.len() == 1 {
                    "1 core node".to_owned()
                } else {
                    format!("{} core nodes", nodes.len())
                },
                members(nodes)
            ),
            Ask::RemoveOperator(name) => format!(
                "remove operator {} from its list: from then on they get no Admin and no \
                 assertion, until a root-signed list with a higher sequence number names them",
                escape(name.as_bytes())
            ),
            _ => String::new(),
        }
    }
}

/// The founding set as member numbers and node ids.
fn members(nodes: &[String]) -> String {
    (1..)
        .zip(nodes)
        .map(|(n, node)| format!("member {n} {}", escape(node.as_bytes())))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The issuer's default token lifetime for `role` (issuer.md, "Make
/// token"), which the preview names.
fn default_lifetime(role: Role) -> u8 {
    match role {
        Role::Core => 60,
        Role::Storage | Role::Worker => 15,
    }
}

/// A source range as an operator writes it.
fn prefix(source: Source) -> String {
    match source {
        Source::V4(addr, len) => format!("{}/{len}", std::net::Ipv4Addr::from(addr)),
        Source::V6(addr, len) => format!("{}/{len}", std::net::Ipv6Addr::from(addr)),
    }
}

/// The words fx prints for a write it was not told to send.
pub(crate) fn preview(ask: &Ask, conn: &IssuerConn) -> String {
    format!(
        "would ask the issuer {} ({}) to {}, as the operator in {}.\n\
         Nothing was sent. Run it again with --yes to send it.\n",
        escape(conn.name.as_bytes()),
        escape(conn.addresses.join(", ").as_bytes()),
        ask.says(),
        conn.cert_file.display()
    )
}

/// Why a command did not get its answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fail {
    /// Exit 1: the issuer answered refused or not found.
    Answered(Outcome),
    /// Exit 2: settings, the connection, or an answer that breaks the
    /// protocol.
    Error(String),
}

/// One request and its answer. The real one connects for each.
pub(crate) trait Link {
    fn ask(&mut self, command: &Command) -> Result<Answer, String>;
}

/// The issuer over TLS, one connection per command.
pub(crate) struct Tls {
    addresses: Vec<SocketAddr>,
    name: String,
    config: Arc<rustls::ClientConfig>,
}

impl Tls {
    /// Reads the operator's files and resolves the addresses.
    pub(crate) fn new(conn: &IssuerConn) -> Result<Tls, String> {
        ninelives_reader::conn::check_private(&conn.key_file)?;
        let cert = pem_file(&conn.cert_file, ninelives_join::pem::CERTIFICATE)?;
        let key = pem_file(&conn.key_file, ninelives_join::pem::PRIVATE_KEY)?;
        let config = tls::client_config_as(
            &conn.name,
            conn.root,
            CertificateDer::from(cert.to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .map_err(|_| {
            "the operator certificate and key are not a P-256 pair, or the issuer name is not a DNS name"
                .to_owned()
        })?;
        let mut addresses = Vec::new();
        for text in &conn.addresses {
            let found = text
                .to_socket_addrs()
                .map_err(|e| format!("{}: {e}", escape(text.as_bytes())))?;
            addresses.extend(found);
        }
        if addresses.is_empty() {
            return Err("the issuer addresses resolve to nothing".to_owned());
        }
        Ok(Tls {
            addresses,
            name: conn.name.clone(),
            config: Arc::new(config),
        })
    }
}

impl Link for Tls {
    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        let mut session = tls::connect(&self.addresses, Arc::clone(&self.config), &self.name)
            .map_err(|_| {
                "could not reach the issuer, or it is not the one the root pin names".to_owned()
            })?;
        session
            .send(&Message::Admin(command.clone()))
            .map_err(|_| "the connection to the issuer failed".to_owned())?;
        match session.receive() {
            Ok(Message::AdminAnswer(answer)) => Ok(answer),
            Ok(Message::Refused(refusal)) => Err(format!(
                "the issuer refused the connection ({refusal:?}): is this operator on its list?"
            )),
            Ok(_) => Err("the issuer answered out of turn".to_owned()),
            Err(_) => Err("the connection to the issuer failed".to_owned()),
        }
    }
}

impl crate::tokens::Issuer for Tls {
    fn assertion(&mut self) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let mut session = tls::connect(&self.addresses, Arc::clone(&self.config), &self.name)
            .map_err(|_| {
                "could not reach the issuer, or it is not the one the root pin names".to_owned()
            })?;
        session
            .send(&Message::Assert)
            .map_err(|_| "the connection to the issuer failed".to_owned())?;
        asserted(
            session
                .receive()
                .map_err(|_| "the connection to the issuer failed".to_owned())?,
        )
    }
}

/// The assertion in the issuer's answer to Assert, or why there is none.
pub(crate) fn asserted(message: Message) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use ninelives_join::wire::Refusal;
    match message {
        Message::Assertion { jwt, .. } => Ok(zeroize::Zeroizing::new(jwt.into_bytes())),
        Message::Refused(Refusal::Retry(wait)) => Err(format!(
            "the issuer asks to wait {} s: an operator gets 24 assertions a day, and fx keeps a \
             refresh token so that it needs few",
            wait.as_secs()
        )),
        Message::Refused(Refusal::TokenRefused) => Err(
            "the issuer refused: this operator is not on its list, was removed, or the list has \
             run out"
                .to_owned(),
        ),
        Message::Refused(Refusal::BadRequest) => {
            Err("the issuer did not take the request (bad_request)".to_owned())
        }
        _ => Err("the issuer answered out of turn".to_owned()),
    }
}

pub(crate) fn pem_file(
    path: &std::path::Path,
    label: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    ninelives_join::pem::decode(label, &text).ok_or_else(|| {
        format!(
            "{} is not one {label} in PEM (64 characters a line)",
            path.display()
        )
    })
}

/// What a command got: the rows, and the cursor after them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Got {
    pub(crate) rows: Vec<Row>,
    pub(crate) next: Option<Vec<u8>>,
    /// `list` stopped at [`MAX_PAGES`] with more to read.
    pub(crate) cut: bool,
    /// A write that was sent and answered done: what it did, in words.
    pub(crate) done: Option<String>,
}

/// Runs `ask` against `link`. A write is sent once: a connection that
/// fails after sending is not retried, since the issuer may have done it.
pub(crate) fn run(link: &mut dyn Link, ask: &Ask) -> Result<Got, Fail> {
    match ask {
        Ask::RevokeNode(_)
        | Ask::RevokeToken(_)
        | Ask::Approve { .. }
        | Ask::MakeToken { .. }
        | Ask::Form(_)
        | Ask::RemoveOperator(_) => {
            let command = ask.command().ok_or_else(protocol)?;
            write(link, ask, &command)
        }
        Ask::List(table) => list(link, *table),
        Ask::Alerts { after } => {
            let page = one(link, &Command::Alerts { after: *after })?;
            if page.rows.iter().any(|r| !matches!(r, Row::Alert { .. })) {
                return Err(protocol());
            }
            Ok(Got {
                rows: page.rows,
                next: page.next,
                cut: false,
                done: None,
            })
        }
        Ask::Keys { .. } => {
            let answer = link.ask(&Command::ExportKeys).map_err(Fail::Error)?;
            if answer.outcome != Outcome::Done {
                return Err(Fail::Answered(answer.outcome));
            }
            let rows = answer.page.map(|p| p.rows).unwrap_or_default();
            // An issuer always has an active key. A set with none, or with a
            // key left out for its point, would lock out whoever trusts it.
            let good = |r: &Row| matches!(r, Row::Key { spki, .. } if point(spki).is_some());
            if rows.is_empty() || !rows.iter().all(good) {
                return Err(protocol());
            }
            Ok(Got {
                rows,
                next: None,
                cut: false,
                done: None,
            })
        }
    }
}

fn write(link: &mut dyn Link, ask: &Ask, command: &Command) -> Result<Got, Fail> {
    // The config file is made before anything is sent, so a path that is
    // taken stops the command with no token made.
    let file = match ask {
        Ask::MakeToken { out, .. } => Some((out, create_private(out).map_err(Fail::Error)?)),
        _ => None,
    };
    let answer = link.ask(command);
    let answer = match answer {
        Ok(answer) => answer,
        Err(error) => {
            if let Some((out, _)) = &file {
                let _ = std::fs::remove_file(out);
            }
            let made = if matches!(ask, Ask::MakeToken { .. }) {
                "; a token may have been made with its config lost, which runs out on its own"
            } else {
                ""
            };
            return Err(Fail::Error(format!("{error}{made}")));
        }
    };
    if answer.outcome != Outcome::Done {
        if let Some((out, _)) = &file {
            let _ = std::fs::remove_file(out);
        }
        return Err(Fail::Answered(answer.outcome));
    }
    let done = match (ask, file) {
        (Ask::MakeToken { role, node, .. }, Some((out, mut f))) => {
            let Some(config) = answer.config else {
                let _ = std::fs::remove_file(out);
                return Err(protocol());
            };
            let (token, padded) = match read_config(&config) {
                Ok(read) => read,
                Err(error) => {
                    let _ = std::fs::remove_file(out);
                    return Err(Fail::Error(format!(
                        "{error}; the token was made, so revoke it: fx issuer list tokens shows it"
                    )));
                }
            };
            if let Err(error) = save_config(&mut f, &padded) {
                let _ = std::fs::remove_file(out);
                return Err(Fail::Error(format!(
                    "{error}; token {} was made and its config is gone, so revoke it",
                    hex(&token)
                )));
            }
            format!(
                "made {} token {} for node {}; its config is in {}, which holds the token's secret: \
                 write it to the machine's config partition and delete the file",
                role.name(),
                hex(&token),
                escape(node.as_bytes()),
                out.display()
            )
        }
        (Ask::RevokeNode(node), _) => format!("revoked node {}", escape(node.as_bytes())),
        (Ask::RevokeToken(token), _) => format!("revoked token {}", hex(token)),
        (Ask::Approve { token, .. }, _) => format!(
            "approved token {}; the machine's join finishes on its next retry",
            hex(token)
        ),
        (Ask::Form(nodes), _) => format!("formed the cluster: {}", members(nodes)),
        (Ask::RemoveOperator(name), _) => format!(
            "removed operator {} from the issuer's list",
            escape(name.as_bytes())
        ),
        _ => return Err(protocol()),
    };
    Ok(Got {
        done: Some(done),
        ..Got::default()
    })
}

/// A new file at `path` that only the user can read, which must not exist.
fn create_private(path: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Pads the config to the partition's size and checks it reads as the join
/// will read it. Returns the token id and the padded config.
fn read_config(config: &TokenConfig) -> Result<([u8; 16], zeroize::Zeroizing<Vec<u8>>), String> {
    use ninelives_join::config::{PARTITION_SIZE, Source as Partition, parse};
    let mut padded = zeroize::Zeroizing::new(config.expose().to_vec());
    if padded.len() > PARTITION_SIZE {
        return Err("the issuer's config is larger than a config partition".to_owned());
    }
    padded.resize(PARTITION_SIZE, 0);
    let token = match parse(&padded) {
        Ok(Partition::Config(c)) => *c.token_id(),
        _ => return Err("the issuer's config does not read as a join config".to_owned()),
    };
    Ok((token, padded))
}

/// Writes the config and syncs it.
fn save_config(file: &mut std::fs::File, padded: &[u8]) -> Result<(), String> {
    use std::io::Write;
    file.write_all(padded)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("writing the config: {e}"))
}

fn protocol() -> Fail {
    Fail::Error("the issuer's answer breaks the protocol".to_owned())
}

fn one(link: &mut dyn Link, command: &Command) -> Result<ninelives_join::wire::admin::Page, Fail> {
    let answer = link.ask(command).map_err(Fail::Error)?;
    if answer.outcome != Outcome::Done {
        return Err(Fail::Answered(answer.outcome));
    }
    Ok(answer.page.unwrap_or_default())
}

fn list(link: &mut dyn Link, table: Table) -> Result<Got, Fail> {
    let mut got = Got::default();
    let mut after: Option<Vec<u8>> = None;
    for _ in 0..MAX_PAGES {
        let page = one(
            link,
            &Command::List {
                table,
                after: after.clone(),
            },
        )?;
        if page.rows.iter().any(|r| !row_of(r, table)) {
            return Err(protocol());
        }
        // A cursor that does not move forward would page forever.
        if let (Some(old), Some(new)) = (&after, &page.next)
            && new <= old
        {
            return Err(protocol());
        }
        got.rows.extend(page.rows);
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(got),
        }
    }
    got.cut = true;
    got.next = after;
    Ok(got)
}

fn row_of(row: &Row, table: Table) -> bool {
    matches!(
        (row, table),
        (Row::Token { .. }, Table::Tokens)
            | (Row::Node { .. }, Table::Nodes)
            | (Row::Intermediate { .. }, Table::Intermediates)
            | (Row::Image { .. }, Table::Images)
            | (Row::Env { .. }, Table::Env)
    )
}

/// The env name that says whether a core machine's control plane keeps
/// its bootstrap listener once the cluster is formed (formation.md, "The
/// bootstrap listener after formation").
const BOOTSTRAP_LISTENER: &str = ninelives_join::answer::BOOTSTRAP_LISTENER_ENV;

/// The cluster's choice for the bootstrap listener after formation, from
/// the env table's rows: the config's value, escaped, or `on`, the default,
/// when it has none.
fn bootstrap_listener(rows: &[Row]) -> String {
    rows.iter()
        .find_map(|r| match r {
            Row::Env { name, value } if name == BOOTSTRAP_LISTENER => {
                Some(escape(value.as_bytes()))
            }
            _ => None,
        })
        .unwrap_or_else(|| ninelives_join::answer::BOOTSTRAP_LISTENER_ON.to_owned())
}

/// A console fingerprint as the console prints it: eight groups of four.
fn groups(fingerprint: &[u8; 16]) -> String {
    fingerprint.chunks(2).map(hex).collect::<Vec<_>>().join(" ")
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Milliseconds since 1970, as RFC 3339.
pub(crate) fn millis(ms: u64) -> String {
    time(ms.saturating_mul(1000))
}

fn state(s: TokenState) -> &'static str {
    match s {
        TokenState::Open => "open",
        TokenState::Held => "held",
        TokenState::Approved => "approved",
        TokenState::Joined => "joined",
        TokenState::Revoked => "revoked",
        TokenState::Blocked => "blocked",
    }
}

fn ca(c: Ca) -> &'static str {
    match c {
        Ca::Cluster => "cluster",
        Ca::Internal => "internal",
        Ca::Raft => "raft",
        Ca::Storage => "storage",
        Ca::Credentials => "credentials",
    }
}

/// The issuer's id for a key, as a JWK's `kid`: base64url, no padding.
fn kid(id: &[u8; 16]) -> String {
    base64url(id)
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len().saturating_add(1);
        for i in 0..chars {
            let shift = 18u32.saturating_sub(6u32.saturating_mul(u32::try_from(i).unwrap_or(3)));
            let index = usize::try_from((n >> shift) & 63).unwrap_or(0);
            out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// A P-256 SubjectPublicKeyInfo's x and y.
fn point(spki: &[u8; SPKI_LEN]) -> Option<(&[u8], &[u8])> {
    // The prefix, then the uncompressed point: 04, x, y.
    let rest = spki.strip_prefix(&SPKI_PREFIX)?.strip_prefix(&[4])?;
    let (x, y) = rest.split_at_checked(32)?;
    Some((x, y))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// The JWK set for Felix's inline `jwks`, active key first.
pub(crate) fn jwks(rows: &[Row]) -> Value {
    let keys: Vec<Value> = rows
        .iter()
        .filter_map(|r| match r {
            Row::Key { key, spki, .. } => {
                let (x, y) = point(spki)?;
                Some(json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": base64url(x),
                    "y": base64url(y),
                    "kid": kid(key),
                    "use": "sig",
                    "alg": "ES256",
                }))
            }
            _ => None,
        })
        .collect();
    json!({ "keys": keys })
}

/// One row as a line of text.
fn row_text(row: &Row) -> String {
    match row {
        Row::Token {
            token,
            role,
            node,
            expiry,
            state: s,
        } => format!(
            "token {} {} {} expires {} {}",
            hex(token),
            role.name(),
            escape(node.as_bytes()),
            millis(*expiry),
            state(*s)
        ),
        Row::Node {
            node,
            role,
            incarnation,
            not_after,
            revoked,
        } => format!(
            "node {} {} incarnation {} certificates until {}{}",
            escape(node.as_bytes()),
            role.name(),
            hex(incarnation),
            millis(*not_after),
            if *revoked { " revoked" } else { "" }
        ),
        Row::Intermediate {
            ca: c,
            fingerprint,
            not_after,
        } => format!(
            "intermediate {} sha256 {} until {}",
            ca(*c),
            hex(fingerprint),
            millis(*not_after)
        ),
        Row::Alert {
            entry,
            code,
            subject,
            time: t,
        } => format!(
            "alert {} code {code} {} at {}",
            hex(entry),
            escape(subject),
            millis(*t)
        ),
        Row::Key { key, spki, active } => format!(
            "key {}{} spki sha256 {}",
            kid(key),
            if *active { " active" } else { "" },
            sha256_hex(spki)
        ),
        Row::NextKey { ca: c, spki } => {
            format!("next key {} spki sha256 {}", ca(*c), sha256_hex(spki))
        }
        Row::Image {
            uki,
            kernel,
            pcr11,
            name,
        } => format!(
            "image {} uki {}{} pcr11 {}",
            escape(name.as_bytes()),
            hex(uki),
            kernel.map_or_else(String::new, |k| format!(" kernel {}", hex(&k))),
            hex(pcr11)
        ),
        Row::Env { name, value } => format!(
            "env {}={}",
            escape(name.as_bytes()),
            escape(value.as_bytes())
        ),
    }
}

fn row_json(row: &Row) -> Value {
    match row {
        Row::Token {
            token,
            role,
            node,
            expiry,
            state: s,
        } => json!({
            "token": hex(token),
            "role": role.name(),
            "node": escape(node.as_bytes()),
            "expiry": millis(*expiry),
            "state": state(*s),
        }),
        Row::Node {
            node,
            role,
            incarnation,
            not_after,
            revoked,
        } => json!({
            "node": escape(node.as_bytes()),
            "role": role.name(),
            "incarnation": hex(incarnation),
            "not_after": millis(*not_after),
            "revoked": revoked,
        }),
        Row::Intermediate {
            ca: c,
            fingerprint,
            not_after,
        } => json!({
            "ca": ca(*c),
            "sha256": hex(fingerprint),
            "not_after": millis(*not_after),
        }),
        Row::Alert {
            entry,
            code,
            subject,
            time: t,
        } => json!({
            "entry": hex(entry),
            "code": code,
            "subject": escape(subject),
            "time": millis(*t),
        }),
        Row::Key { key, spki, active } => json!({
            "kid": kid(key),
            "active": active,
            "spki_sha256": sha256_hex(spki),
        }),
        Row::NextKey { ca: c, spki } => json!({
            "ca": ca(*c),
            "spki_sha256": sha256_hex(spki),
        }),
        Row::Image {
            uki,
            kernel,
            pcr11,
            name,
        } => json!({
            "name": name,
            "uki": hex(uki),
            "kernel": kernel.map(|k| hex(&k)),
            "pcr11": hex(pcr11),
        }),
        Row::Env { name, value } => json!({
            "name": escape(name.as_bytes()),
            "value": escape(value.as_bytes()),
        }),
    }
}

/// The cursor to poll Alerts with next: the page's, or the last alert's
/// entry when the page was the last.
fn alerts_next(got: &Got) -> Option<String> {
    match (&got.next, got.rows.last()) {
        (Some(next), _) => Some(hex(next)),
        (None, Some(Row::Alert { entry, .. })) => Some(hex(entry)),
        _ => None,
    }
}

/// What a command printed, for people.
pub(crate) fn text(ask: &Ask, got: &Got) -> String {
    if let Some(done) = &got.done {
        return format!("{done}\n");
    }
    if let Ask::Keys { jwks: true } = ask {
        let mut out = jwks(&got.rows).to_string();
        out.push('\n');
        return out;
    }
    let mut out = String::new();
    for row in &got.rows {
        out.push_str(&row_text(row));
        out.push('\n');
    }
    if got.rows.is_empty() {
        out.push_str("none\n");
    }
    match ask {
        Ask::Alerts { .. } => {
            if let Some(next) = alerts_next(got) {
                let _ = writeln!(out, "next: --after {next}");
            }
        }
        Ask::List(_) if got.cut => {
            let _ = writeln!(
                out,
                "stopped after {MAX_PAGES} pages; the table has more rows"
            );
        }
        Ask::List(Table::Env) => {
            let _ = writeln!(
                out,
                "bootstrap listener after formation: {}",
                bootstrap_listener(&got.rows)
            );
        }
        _ => {}
    }
    out
}

/// What a command printed, for programs.
pub(crate) fn json_of(ask: &Ask, got: &Got) -> String {
    if let Some(done) = &got.done {
        return json!({ "done": done }).to_string();
    }
    if let Ask::Keys { jwks: true } = ask {
        return jwks(&got.rows).to_string();
    }
    let rows: Vec<Value> = got.rows.iter().map(row_json).collect();
    let mut v = serde_json::Map::new();
    v.insert("rows".to_owned(), Value::Array(rows));
    if let Ask::Alerts { .. } = ask {
        v.insert("next".to_owned(), json!(alerts_next(got)));
    }
    if let Ask::List(_) = ask {
        v.insert("complete".to_owned(), json!(!got.cut));
    }
    if let Ask::List(Table::Env) = ask {
        v.insert(
            "bootstrap_listener".to_owned(),
            json!(bootstrap_listener(&got.rows)),
        );
    }
    Value::Object(v).to_string()
}

/// The words for an answer other than done.
pub(crate) fn answered(ask: &Ask, outcome: Outcome) -> String {
    match (ask, outcome) {
        (Ask::Alerts { .. }, Outcome::NotFound) => {
            "the issuer holds no alert with that hash: is this the right cluster?".to_owned()
        }
        (Ask::RevokeNode(node), Outcome::NotFound) => {
            format!("the issuer has no node {}", escape(node.as_bytes()))
        }
        (Ask::RevokeToken(token), Outcome::NotFound) => {
            format!("the issuer has no token {}", hex(token))
        }
        (Ask::MakeToken { .. }, Outcome::Refused) => {
            "the issuer refused: the node id has joined before, the issuer has no Start yet, \
             or the address is not one a core or storage machine can have (a founder keeps the \
             one Form recorded) or is another machine's (one that joined and isn't revoked, or \
             that an open token names)"
                .to_owned()
        }
        (Ask::Form(_), Outcome::Refused) => {
            "the issuer refused: the cluster is formed already, a core node has joined already, \
             two nodes share an address, or a node has no open core token with an address, or \
             open tokens that disagree (fx issuer list tokens shows them)"
                .to_owned()
        }
        (Ask::RevokeToken(_), Outcome::Refused) => {
            "the issuer refused: the token has been used or is blocked".to_owned()
        }
        (Ask::Approve { token, .. }, Outcome::NotFound) => {
            format!("the issuer has no token {}", hex(token))
        }
        (Ask::Approve { .. }, Outcome::Refused) => {
            "the issuer refused: no join is held for that token with that fingerprint, or the \
             token is blocked or already approved. Check the fingerprint on the machine's console"
                .to_owned()
        }
        (Ask::RemoveOperator(name), Outcome::NotFound) => format!(
            "the issuer's list has no operator {}, or they were removed already",
            escape(name.as_bytes())
        ),
        (Ask::RemoveOperator(_), Outcome::Refused) => {
            "the issuer refused: an operator cannot remove themselves".to_owned()
        }
        (_, Outcome::NotFound) => "the issuer answered not found".to_owned(),
        (_, Outcome::Refused) => "the issuer refused the command".to_owned(),
        (_, Outcome::Done) => "done".to_owned(),
    }
}

#[cfg(test)]
mod tests;
