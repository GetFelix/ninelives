//! `fx issuer`: the operator's read-only Admin commands at the issuer
//! (fx.md, "`fx issuer`"; issuer.md, "Admin commands").
//!
//! Each command is one connection, through the join's own TLS client: the
//! issuer is checked against the root's pin as a joining machine checks
//! it, and fx presents the operator's self-signed certificate. What the
//! issuer sends is printed escaped (I2).

use std::fmt::Write as _;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::tls;
use ninelives_join::wire::Message;
use ninelives_join::wire::admin::{Answer, Ca, Command, Outcome, Row, Table, TokenState};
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
}

/// What `fx issuer` was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    List(Table),
    Alerts { after: Option<[u8; 32]> },
    Keys { jwks: bool },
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
        crate::config::check_private(&conn.key_file)?;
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

fn pem_file(path: &std::path::Path, label: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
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
}

/// Runs `ask` against `link`.
pub(crate) fn run(link: &mut dyn Link, ask: &Ask) -> Result<Got, Fail> {
    match ask {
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
            })
        }
    }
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
    )
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Milliseconds since 1970, as RFC 3339.
fn millis(ms: u64) -> String {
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

fn sha256_hex(bytes: &[u8]) -> String {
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
        _ => {}
    }
    out
}

/// What a command printed, for programs.
pub(crate) fn json_of(ask: &Ask, got: &Got) -> String {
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
    Value::Object(v).to_string()
}

/// The words for an answer other than done.
pub(crate) fn answered(ask: &Ask, outcome: Outcome) -> String {
    match (ask, outcome) {
        (Ask::Alerts { .. }, Outcome::NotFound) => {
            "the issuer holds no alert with that hash: is this the right cluster?".to_owned()
        }
        (_, Outcome::NotFound) => "the issuer answered not found".to_owned(),
        (_, Outcome::Refused) => "the issuer refused the command".to_owned(),
        (_, Outcome::Done) => "done".to_owned(),
    }
}

#[cfg(test)]
mod tests;
