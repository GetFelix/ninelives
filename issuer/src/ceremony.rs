//! A throwaway ceremony, for tests and development only (issuer.md,
//! "Provisioning an issuer", and "A test ceremony"): six roots made on the
//! spot, the provisioning request that pins them, the answer that signs the
//! keys an issuer's block shows, a first operator list with one operator,
//! and that operator's Make token, Form and Approve over the issuer's port. For `nl-people`
//! (sign-in.md): its request, the answer for its block under the People
//! root, and the operator's Certify over its port.
//!
//! It exists so a test can provision a real `nl-issuer` and join a real
//! machine to it by the production code path: the issuer cannot tell these
//! roots from a ceremony's. Its keys are made where it runs, kept only in
//! the state directory the caller names, and are worth nothing outside one
//! test cluster.
//!
//! The module and the `nl-test-ceremony` binary are built only with the
//! `test-ceremony` feature. The image builds `nl-issuer` alone, with no
//! features (`scripts/init-build.sh --issuer`), so none of this, and no
//! key it made, can reach an image.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ninelives_join::config::{self as join_config, PARTITION_SIZE};
use ninelives_join::der::{ECDSA_WITH_SHA256, EKU_SERVER};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::records;
use ninelives_join::state::Role;
use ninelives_join::tls;
use ninelives_join::wire::Message;
use ninelives_join::wire::admin::{self, Command, Outcome};
use ring::rand::SecureRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cert::{
    BASIC_CONSTRAINTS_LEAF, KEY_USAGE_DIGITAL_SIGNATURE, OID_BASIC_CONSTRAINTS, OID_CN, OID_EKU,
    OID_KEY_USAGE, OID_SAN, OID_SKI, extension,
};
use crate::der::{
    self, BIT_STRING, BOOLEAN, DNS_NAME, DerError, EXTENSIONS, INTEGER, OCTET_STRING, OID,
    SEQUENCE, SET, UTF8_STRING, VERSION,
};
use crate::entry::{Hash, Roots};
use crate::operators::{self, Operator, Unsigned};
use crate::people::provision::{
    Answer as PeopleAnswer, BLOCK_HEADER as PEOPLE_BLOCK_HEADER, Block as PeopleBlock,
    Request as PeopleRequest,
};
use crate::provision::{Answer, BLOCK_HEADER, Block, Code, ProvisionError, Request};

/// A day, in seconds.
const DAY: u64 = 24 * 3600;
/// The roots' lifetime: far longer than any test.
const ROOT_LIFETIME: u64 = 3650 * DAY;
/// The intermediates' and the server leaf's lifetime, within the 400 days
/// provisioning allows.
const ISSUER_LIFETIME: u64 = 365 * DAY;
/// The operator list's lifetime, within its 13 months.
const LIST_LIFETIME: u64 = 300 * DAY;
/// How far back every certificate starts, for a clock a little behind.
const BACKDATE: u64 = DAY;
/// The one operator's name on the list.
pub const OPERATOR: &str = "test";
/// The broker client port a request sets unless told another: Felix's.
/// The production image's storage broker listens on 5000
/// (images/production/init.toml), so a test that boots it asks for that.
pub const BROKER_PORT: u16 = 7000;
/// keyCertSign and cRLSign, for a CA.
const KEY_USAGE_CA: &[u8] = &[0x01, 0x06];

/// What went wrong, without any key or secret in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CeremonyError {
    /// A key could not be made or read back.
    Key,
    /// A certificate could not be encoded.
    Der,
    /// The request or answer breaks a rule provisioning holds it to.
    Provision(ProvisionError),
    /// The operator list could not be signed.
    Operators(operators::ListError),
    /// The block text is not one block in the form the issuer prints.
    Block(&'static str),
    /// The block was made for another request.
    Code,
    /// The issuer could not be reached, or is not the one the request pins.
    Connect,
    /// The issuer broke the protocol, or its config does not read.
    Protocol,
    /// The issuer answered refused or not found.
    Answered(Outcome),
    /// The issuer refused the connection.
    Refused,
}

impl fmt::Display for CeremonyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key => f.write_str("a P-256 key could not be made or read"),
            Self::Der => f.write_str("a certificate could not be encoded"),
            Self::Provision(e) => write!(f, "provisioning: {e}"),
            Self::Operators(e) => write!(f, "operator list: {e:?}"),
            Self::Block(why) => write!(f, "the block does not read: {why}"),
            Self::Code => f.write_str("the block's code is not this request's"),
            Self::Connect => {
                f.write_str("could not reach the issuer, or it is not the one the request pins")
            }
            Self::Protocol => f.write_str("the issuer's answer breaks the protocol"),
            Self::Answered(o) => write!(f, "the issuer answered {o:?}"),
            Self::Refused => f.write_str("the issuer refused the operator"),
        }
    }
}

impl std::error::Error for CeremonyError {}

impl From<DerError> for CeremonyError {
    fn from(_: DerError) -> Self {
        Self::Der
    }
}

impl From<ProvisionError> for CeremonyError {
    fn from(e: ProvisionError) -> Self {
        Self::Provision(e)
    }
}

/// A P-256 key, as PKCS#8, with its SubjectPublicKeyInfo.
pub struct Key {
    pkcs8: Zeroizing<Vec<u8>>,
    spki: [u8; SPKI_LEN],
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key { .. }")
    }
}

impl Key {
    /// A new key.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::Key`].
    pub fn generate(rng: &dyn SecureRandom) -> Result<Key, CeremonyError> {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
            .map_err(|_| CeremonyError::Key)?;
        Key::from_pkcs8(doc.as_ref())
    }

    /// A key read back from its PKCS#8.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::Key`]: not a P-256 key.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Key, CeremonyError> {
        let pair = pair(pkcs8)?;
        let spki: [u8; SPKI_LEN] = [SPKI_PREFIX.as_slice(), pair.public_key().as_ref()]
            .concat()
            .try_into()
            .map_err(|_| CeremonyError::Key)?;
        Ok(Key {
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
            spki,
        })
    }

    /// Its PKCS#8, to keep.
    #[must_use]
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// Its SubjectPublicKeyInfo.
    #[must_use]
    pub fn spki(&self) -> &[u8; SPKI_LEN] {
        &self.spki
    }

    /// SHA-256 of its SubjectPublicKeyInfo: what a join config pins, and
    /// what the operator list names.
    #[must_use]
    pub fn fingerprint(&self) -> Hash {
        Sha256::digest(self.spki).into()
    }

    fn pair(&self) -> Result<EcdsaKeyPair, CeremonyError> {
        pair(&self.pkcs8)
    }
}

fn pair(pkcs8: &[u8]) -> Result<EcdsaKeyPair, CeremonyError> {
    EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8,
        &ring::rand::SystemRandom::new(),
    )
    .map_err(|_| CeremonyError::Key)
}

/// The seven roots' keys and the operator's: everything the ceremony holds.
#[derive(Debug)]
pub struct Keys {
    /// The issuer root.
    pub issuer: Key,
    /// The cluster CA's root.
    pub cluster: Key,
    /// The internal CA's root.
    pub internal: Key,
    /// The Raft CA's root.
    pub raft: Key,
    /// The storage CA's root (0029).
    pub storage: Key,
    /// The credentials CA's root (0034).
    pub credentials: Key,
    /// The People CA's root (sign-in.md).
    pub people: Key,
    /// The one operator's key.
    pub operator: Key,
}

impl Keys {
    /// Eight new keys.
    ///
    /// # Errors
    ///
    /// [`CeremonyError::Key`].
    pub fn generate(rng: &dyn SecureRandom) -> Result<Keys, CeremonyError> {
        Ok(Keys {
            issuer: Key::generate(rng)?,
            cluster: Key::generate(rng)?,
            internal: Key::generate(rng)?,
            raft: Key::generate(rng)?,
            storage: Key::generate(rng)?,
            credentials: Key::generate(rng)?,
            people: Key::generate(rng)?,
            operator: Key::generate(rng)?,
        })
    }

    /// The roots' fingerprints, as a request pins them.
    #[must_use]
    pub fn roots(&self) -> Roots {
        Roots {
            issuer: self.issuer.fingerprint(),
            cluster: self.cluster.fingerprint(),
            internal: self.internal.fingerprint(),
            raft: self.raft.fingerprint(),
            storage: self.storage.fingerprint(),
            credentials: self.credentials.fingerprint(),
        }
    }

    /// The operator's self-signed certificate, which it presents as its TLS
    /// client certificate (issuer.md, "Operators").
    ///
    /// # Errors
    ///
    /// [`CeremonyError`] if it cannot be signed.
    pub fn operator_certificate(
        &self,
        now: u64,
        rng: &dyn SecureRandom,
    ) -> Result<Vec<u8>, CeremonyError> {
        let name = "ninelives test operator";
        ca_cert(
            &Ca {
                subject: name,
                spki: self.operator.spki(),
                issuer: name,
                signer: &self.operator,
                not_before: now.saturating_sub(BACKDATE),
                not_after: now.saturating_add(ROOT_LIFETIME),
            },
            rng,
        )
    }
}

/// The request for an issuer named `issuer`, reached at `addresses`, under
/// `keys`' roots, with a fresh one-time code, the brokers' client port
/// [`BROKER_PORT`] and no env.
///
/// # Errors
///
/// [`CeremonyError`]: no randomness, or a field provisioning refuses.
pub fn request(
    keys: &Keys,
    issuer: &str,
    addresses: Vec<SocketAddr>,
    development: bool,
    rng: &dyn SecureRandom,
) -> Result<Request, CeremonyError> {
    request_with(
        keys,
        issuer,
        addresses,
        development,
        BROKER_PORT,
        Vec::new(),
        rng,
    )
}

/// [`request`], with the brokers' client port and the env every machine
/// gets (`NAME=value` pairs, which the request keeps in name order).
///
/// # Errors
///
/// [`CeremonyError`]: no randomness, or a field provisioning refuses.
pub fn request_with(
    keys: &Keys,
    issuer: &str,
    addresses: Vec<SocketAddr>,
    development: bool,
    broker_port: u16,
    mut env: Vec<(String, String)>,
    rng: &dyn SecureRandom,
) -> Result<Request, CeremonyError> {
    env.sort();
    let mut code: Code = [0; 16];
    rng.fill(&mut code).map_err(|_| CeremonyError::Key)?;
    let request = Request {
        issuer: issuer.to_owned(),
        broker: format!("broker.{issuer}"),
        control_plane: format!("cp.{issuer}"),
        roots: keys.roots(),
        code,
        broker_port,
        development,
        env,
        addresses,
        people_root: keys.people.fingerprint(),
        leaf_lifetime: None,
        core_workloads: crate::join::CoreWorkloads::Deny,
    };
    // What the issuer will read: checked here so a bad name or address
    // stops the ceremony, not the issuer.
    request.write()?;
    Ok(request)
}

/// Reads the block an issuer printed, in the exact form
/// [`Block::text`] gives it: the header, the records in base64url at 64
/// characters a line, and the fingerprint. Lines may end in `\r`, and
/// blank lines around it are ignored; nothing else is.
///
/// # Errors
///
/// [`CeremonyError::Block`]: anything else, including a fingerprint that is
/// not the records'.
pub fn read_block(text: &str) -> Result<Block, CeremonyError> {
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    let Some((&header, rest)) = lines.split_first() else {
        return Err(CeremonyError::Block("empty"));
    };
    if header != BLOCK_HEADER {
        return Err(CeremonyError::Block("no header line"));
    }
    let Some((&fingerprint, body)) = rest.split_last() else {
        return Err(CeremonyError::Block("no fingerprint line"));
    };
    if !fingerprint.starts_with("fingerprint ") {
        return Err(CeremonyError::Block("no fingerprint line"));
    }
    let encoded: String = body.concat();
    let bytes = base64url_decode(&encoded).ok_or(CeremonyError::Block("not base64url"))?;
    let recs = records::split(&bytes, 8, &[]).map_err(|_| CeremonyError::Block("records"))?;
    let field = |tag: u16| -> Result<&[u8], CeremonyError> {
        recs.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(CeremonyError::Block("a record is missing"))
    };
    let spki = |tag: u16| -> Result<[u8; SPKI_LEN], CeremonyError> {
        field(tag)?
            .try_into()
            .map_err(|_| CeremonyError::Block("a key is the wrong length"))
    };
    let block = Block {
        code: field(1)?
            .try_into()
            .map_err(|_| CeremonyError::Block("the code is the wrong length"))?,
        server: spki(2)?,
        cluster: spki(3)?,
        internal: spki(4)?,
        raft: spki(5)?,
        assertion: spki(6)?,
        storage: spki(7)?,
        credentials: spki(8)?,
    };
    // One spelling: the block must be exactly what the issuer would print
    // for these records, fingerprint and line breaks included.
    let mut given = lines.join("\n");
    given.push('\n');
    if block.text() != given {
        return Err(CeremonyError::Block(
            "the fingerprint or the line breaks are not the issuer's",
        ));
    }
    Ok(block)
}

/// The answer for `block`, which an issuer showed for `request`: its
/// server leaf, its five intermediates under `keys`' roots, the roots (the People root among them), and
/// an operator list naming `keys.operator` as [`OPERATOR`], all valid from
/// a day before `now` (seconds).
///
/// # Errors
///
/// [`CeremonyError::Code`] for a block of another request; otherwise a
/// signing or encoding failure.
pub fn answer(
    keys: &Keys,
    request: &Request,
    block: &Block,
    now: u64,
    rng: &dyn SecureRandom,
) -> Result<Answer, CeremonyError> {
    if block.code != request.code {
        return Err(CeremonyError::Code);
    }
    let from = now.saturating_sub(BACKDATE);
    let until = now.saturating_add(ISSUER_LIFETIME);
    let root = |label: &str, key: &Key| -> Result<Vec<u8>, CeremonyError> {
        let name = format!("ninelives test {label} root");
        ca_cert(
            &Ca {
                subject: &name,
                spki: key.spki(),
                issuer: &name,
                signer: key,
                not_before: from,
                not_after: now.saturating_add(ROOT_LIFETIME),
            },
            rng,
        )
    };
    let pair = |label: &str,
                key: &Key,
                spki: &[u8; SPKI_LEN]|
     -> Result<(Vec<u8>, Vec<u8>), CeremonyError> {
        let intermediate = ca_cert(
            &Ca {
                subject: &format!("ninelives test {label} intermediate"),
                spki,
                issuer: &format!("ninelives test {label} root"),
                signer: key,
                not_before: from,
                not_after: until,
            },
            rng,
        )?;
        Ok((intermediate, root(label, key)?))
    };
    let issuer_root = root("issuer", &keys.issuer)?;
    let server = server_leaf(
        "ninelives test issuer root",
        &keys.issuer,
        &block.server,
        &request.issuer,
        from,
        until,
        rng,
    )?;
    let operators = operator_list(keys, &request.issuer, now, rng)?;
    let answer = Answer {
        code: block.code,
        server,
        issuer_root,
        cluster: pair("cluster", &keys.cluster, &block.cluster)?,
        internal: pair("internal", &keys.internal, &block.internal)?,
        raft: pair("raft", &keys.raft, &block.raft)?,
        storage: pair("storage", &keys.storage, &block.storage)?,
        credentials: pair("credentials", &keys.credentials, &block.credentials)?,
        operators,
        // Named as `people_answer` names it, so `nl-people`'s intermediate
        // chains to it.
        people_root: root("people", &keys.people)?,
    };
    answer.write()?;
    Ok(answer)
}

/// The operator's Make token at the issuer `request` describes, over its
/// port: one connection to its addresses, pinned to its issuer root, with
/// the operator's certificate. `address` is the machine's fixed address,
/// which a core token needs (formation.md). Returns the token's id and the join config,
/// padded with zeros to the config partition's size and checked to read
/// as the join reads it. The config holds the token's secret.
///
/// # Errors
///
/// See [`CeremonyError`]. A token may have been made when the connection
/// fails after sending; it runs out on its own.
pub fn make_token(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    role: Role,
    node: &str,
    address: Option<IpAddr>,
) -> Result<([u8; 16], Zeroizing<Vec<u8>>), CeremonyError> {
    make_token_with_ek(keys, request, certificate, role, node, address, None)
}

/// [`make_token`] with an optional 32-byte EK pin for an attested core join
/// (attested-join.md, #268).
///
/// # Errors
///
/// See [`CeremonyError`].
pub fn make_token_with_ek(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    role: Role,
    node: &str,
    address: Option<IpAddr>,
    ek: Option<Hash>,
) -> Result<([u8; 16], Zeroizing<Vec<u8>>), CeremonyError> {
    let answer = command(
        keys,
        request,
        certificate,
        Command::MakeToken {
            role,
            node: node.to_owned(),
            lifetime: None,
            source: None,
            ek,
            address,
        },
    )?;
    let config = answer.config.ok_or(CeremonyError::Protocol)?;
    let mut padded = Zeroizing::new(config.expose().to_vec());
    if padded.len() > PARTITION_SIZE {
        return Err(CeremonyError::Protocol);
    }
    padded.resize(PARTITION_SIZE, 0);
    let token = match join_config::parse(&padded) {
        Ok(join_config::Source::Config(c)) => *c.token_id(),
        _ => return Err(CeremonyError::Protocol),
    };
    Ok((token, padded))
}

/// The operator's AllowImage: adds an allowed UKI (and optional kernel)
/// Authenticode hash + expected PCR 11 for attested core joins (#268).
///
/// # Errors
///
/// See [`CeremonyError`].
pub fn allow_image(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    uki: Hash,
    kernel: Option<Hash>,
    pcr11: Hash,
    name: &str,
) -> Result<(), CeremonyError> {
    command(
        keys,
        request,
        certificate,
        Command::AllowImage {
            uki,
            kernel,
            pcr11,
            name: name.to_owned(),
        },
    )
    .map(|_| ())
}

/// The operator's RevokeNode: revokes `node` and refuses its current serials
/// (S19, #63).
///
/// # Errors
///
/// See [`CeremonyError`].
pub fn revoke_node(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    node: &str,
) -> Result<(), CeremonyError> {
    command(
        keys,
        request,
        certificate,
        Command::RevokeNode {
            node: node.to_owned(),
        },
    )
    .map(|_| ())
}

/// A CI/test-only self-signed P-256 EK CA certificate (DER) for attested join
/// tests with swtpm (#268). Never built into production images.
///
/// # Errors
///
/// See [`CeremonyError`].
pub fn ek_ca_certificate(
    ca_name: &str,
    ca_key: &Key,
    now: u64,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, CeremonyError> {
    ca_cert(
        &Ca {
            subject: ca_name,
            spki: ca_key.spki(),
            issuer: ca_name,
            signer: ca_key,
            not_before: now.saturating_sub(BACKDATE),
            not_after: now.saturating_add(ROOT_LIFETIME),
        },
        rng,
    )
}

/// Signs an end-entity EK certificate (DER) for `ek_spki` under the CI/test
/// EK CA `ca_key` (#268).
///
/// # Errors
///
/// See [`CeremonyError`].
pub fn sign_ek_certificate(
    ca_name: &str,
    ca_key: &Key,
    subject: &str,
    ek_spki: &[u8],
    now: u64,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, CeremonyError> {
    let exts = [extension(
        OID_BASIC_CONSTRAINTS,
        true,
        BASIC_CONSTRAINTS_LEAF,
    )?];
    let exts: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &der::tlv(VERSION, &der::tlv(INTEGER, &[2])?)?,
        &serial(rng)?,
        &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
        &name(ca_name)?,
        &der::seq(&[
            &der::time(now.saturating_sub(BACKDATE))?,
            &der::time(now.saturating_add(ISSUER_LIFETIME))?,
        ])?,
        &name(subject)?,
        ek_spki,
        &der::tlv(EXTENSIONS, &der::seq(&exts)?)?,
    ])?;
    signed(ca_key, &tbs, rng)
}

/// The operator's Form: the founding core nodes, member 1 first
/// (formation.md, "The founding set").
///
/// # Errors
///
/// See [`CeremonyError`]; [`CeremonyError::Answered`] with `Refused` when
/// the issuer will not form, for instance because it has already.
pub fn form(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    nodes: &[String],
) -> Result<(), CeremonyError> {
    command(
        keys,
        request,
        certificate,
        Command::Form {
            nodes: nodes.to_vec(),
        },
    )
    .map(|_| ())
}

/// The operator's Approve: a held core join's token and the fingerprint
/// its console showed (issuer.md, "Admin commands").
///
/// # Errors
///
/// See [`CeremonyError`]; [`CeremonyError::Answered`] when no held join
/// matches.
pub fn approve(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    token: [u8; 16],
    fingerprint: [u8; 16],
) -> Result<(), CeremonyError> {
    command(
        keys,
        request,
        certificate,
        Command::Approve { token, fingerprint },
    )
    .map(|_| ())
}

/// Sends one Admin command as the ceremony's operator, over the pinned
/// connection `fx` uses, and returns the issuer's `done` answer.
fn command(
    keys: &Keys,
    request: &Request,
    certificate: &[u8],
    command: Command,
) -> Result<admin::Answer, CeremonyError> {
    let config = tls::client_config_as(
        &request.issuer,
        request.roots.issuer,
        CertificateDer::from(certificate.to_vec()),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(keys.operator.pkcs8().to_vec())),
    )
    .map_err(|_| CeremonyError::Key)?;
    let mut session = tls::connect(&request.addresses, Arc::new(config), &request.issuer)
        .map_err(|_| CeremonyError::Connect)?;
    session
        .send(&Message::Admin(command))
        .map_err(|_| CeremonyError::Connect)?;
    let answer = match session.receive() {
        Ok(Message::AdminAnswer(answer)) => answer,
        Ok(Message::Refused(_)) => return Err(CeremonyError::Refused),
        Ok(_) | Err(_) => return Err(CeremonyError::Protocol),
    };
    if answer.outcome != Outcome::Done {
        return Err(CeremonyError::Answered(answer.outcome));
    }
    Ok(answer)
}

/// The request for `nl-people` beside the issuer `request` describes,
/// pinning `keys`' issuer and People roots, with a fresh one-time code.
///
/// # Errors
///
/// [`CeremonyError`]: no randomness, or a field provisioning refuses.
pub fn people_request(
    keys: &Keys,
    request: &Request,
    rng: &dyn SecureRandom,
) -> Result<PeopleRequest, CeremonyError> {
    let mut code: Code = [0; 16];
    rng.fill(&mut code).map_err(|_| CeremonyError::Key)?;
    let people = PeopleRequest {
        issuer: request.issuer.clone(),
        issuer_root: keys.issuer.fingerprint(),
        people_root: keys.people.fingerprint(),
        code,
    };
    people.write()?;
    Ok(people)
}

/// Reads the block `nl-people` wrote, in exactly the form it writes it.
///
/// # Errors
///
/// [`CeremonyError::Block`].
pub fn read_people_block(text: &str) -> Result<PeopleBlock, CeremonyError> {
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    let Some((&header, rest)) = lines.split_first() else {
        return Err(CeremonyError::Block("empty"));
    };
    if header != PEOPLE_BLOCK_HEADER {
        return Err(CeremonyError::Block("no header line"));
    }
    let Some((_, body)) = rest.split_last() else {
        return Err(CeremonyError::Block("no fingerprint line"));
    };
    let bytes = base64url_decode(&body.concat()).ok_or(CeremonyError::Block("not base64url"))?;
    let block = PeopleBlock::from_records(&bytes).map_err(|_| CeremonyError::Block("records"))?;
    let mut given = lines.join("\n");
    given.push('\n');
    if block.text() != given {
        return Err(CeremonyError::Block(
            "the fingerprint or the line breaks are not nl-people's",
        ));
    }
    Ok(block)
}

/// The answer for the block `nl-people` showed for `request`: its server
/// leaf under the issuer root for `people.<issuer>`, the People
/// intermediate under the People root, both roots, and the one-operator
/// list, all valid from a day before `now`.
///
/// # Errors
///
/// [`CeremonyError::Code`] for a block of another request; otherwise a
/// signing or encoding failure.
pub fn people_answer(
    keys: &Keys,
    request: &PeopleRequest,
    block: &PeopleBlock,
    now: u64,
    rng: &dyn SecureRandom,
) -> Result<PeopleAnswer, CeremonyError> {
    if block.code != request.code {
        return Err(CeremonyError::Code);
    }
    let from = now.saturating_sub(BACKDATE);
    let until = now.saturating_add(ISSUER_LIFETIME);
    let root = |label: &str, key: &Key| -> Result<Vec<u8>, CeremonyError> {
        let name = format!("ninelives test {label} root");
        ca_cert(
            &Ca {
                subject: &name,
                spki: key.spki(),
                issuer: &name,
                signer: key,
                not_before: from,
                not_after: now.saturating_add(ROOT_LIFETIME),
            },
            rng,
        )
    };
    let server = server_leaf(
        "ninelives test issuer root",
        &keys.issuer,
        &block.server,
        &crate::people::server_name(&request.issuer),
        from,
        until,
        rng,
    )?;
    let intermediate = ca_cert(
        &Ca {
            subject: "ninelives test people intermediate",
            spki: &block.intermediate,
            issuer: "ninelives test people root",
            signer: &keys.people,
            not_before: from,
            not_after: until,
        },
        rng,
    )?;
    let answer = PeopleAnswer {
        code: block.code,
        server,
        issuer_root: root("issuer", &keys.issuer)?,
        intermediate,
        people_root: root("people", &keys.people)?,
        operators: operator_list(keys, &request.issuer, now, rng)?,
    };
    answer.write()?;
    Ok(answer)
}

/// The one-operator list both answers carry.
fn operator_list(
    keys: &Keys,
    issuer: &str,
    now: u64,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, CeremonyError> {
    let list_key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        keys.issuer.pkcs8(),
        &ring::rand::SystemRandom::new(),
    )
    .map_err(|_| CeremonyError::Key)?;
    operators::sign(
        &Unsigned {
            issuer: issuer.to_owned(),
            sequence: 1,
            expiry: now.saturating_add(LIST_LIFETIME).saturating_mul(1000),
            operators: vec![Operator {
                name: OPERATOR.to_owned(),
                key: keys.operator.fingerprint(),
            }],
        },
        &list_key,
        rng,
    )
    .map_err(CeremonyError::Operators)
}

/// The operator's Certify at `nl-people` on `addresses`, checked against
/// the issuer root for `people.<issuer>`, with the operator's certificate:
/// the leaf and the intermediate it answered.
///
/// # Errors
///
/// See [`CeremonyError`].
pub fn certify(
    keys: &Keys,
    request: &PeopleRequest,
    certificate: &[u8],
    addresses: &[SocketAddr],
) -> Result<(Vec<u8>, Vec<u8>), CeremonyError> {
    let name = crate::people::server_name(&request.issuer);
    let config = tls::client_config_as(
        &name,
        request.issuer_root,
        CertificateDer::from(certificate.to_vec()),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(keys.operator.pkcs8().to_vec())),
    )
    .map_err(|_| CeremonyError::Key)?;
    let mut session =
        tls::connect(addresses, Arc::new(config), &name).map_err(|_| CeremonyError::Connect)?;
    session
        .send(&Message::Certify)
        .map_err(|_| CeremonyError::Connect)?;
    match session.receive() {
        Ok(Message::Certified {
            leaf, intermediate, ..
        }) => Ok((leaf, intermediate)),
        Ok(Message::Refused(_)) => Err(CeremonyError::Refused),
        Ok(_) | Err(_) => Err(CeremonyError::Protocol),
    }
}

/// A CA certificate's fields.
struct Ca<'a> {
    subject: &'a str,
    spki: &'a [u8; SPKI_LEN],
    issuer: &'a str,
    signer: &'a Key,
    not_before: u64,
    not_after: u64,
}

fn name(cn: &str) -> Result<Vec<u8>, DerError> {
    let atv = der::seq(&[
        &der::tlv(OID, OID_CN)?,
        &der::tlv(UTF8_STRING, cn.as_bytes())?,
    ])?;
    der::seq(&[&der::tlv(SET, &atv)?])
}

/// The first 20 bytes of the key's SHA-256, as its key identifier.
fn key_id(spki: &[u8]) -> Vec<u8> {
    Sha256::digest(spki).iter().take(20).copied().collect()
}

/// A serial: 16 random bytes, positive.
fn serial(rng: &dyn SecureRandom) -> Result<Vec<u8>, CeremonyError> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).map_err(|_| CeremonyError::Key)?;
    if let Some(first) = bytes.first_mut() {
        *first = (*first & 0x7f) | 0x01;
    }
    Ok(der::unsigned(&bytes)?)
}

fn ca_cert(ca: &Ca<'_>, rng: &dyn SecureRandom) -> Result<Vec<u8>, CeremonyError> {
    let bc = der::seq(&[&der::tlv(BOOLEAN, &[0xff])?])?;
    let exts = [
        extension(OID_BASIC_CONSTRAINTS, true, &bc)?,
        extension(OID_KEY_USAGE, true, &der::tlv(BIT_STRING, KEY_USAGE_CA)?)?,
        extension(
            OID_SKI,
            false,
            &der::tlv(OCTET_STRING, &key_id(ca.spki.as_slice()))?,
        )?,
    ];
    let exts: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &der::tlv(VERSION, &der::tlv(INTEGER, &[2])?)?,
        &serial(rng)?,
        &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
        &name(ca.issuer)?,
        &der::seq(&[&der::time(ca.not_before)?, &der::time(ca.not_after)?])?,
        &name(ca.subject)?,
        ca.spki.as_slice(),
        &der::tlv(EXTENSIONS, &der::seq(&exts)?)?,
    ])?;
    signed(ca.signer, &tbs, rng)
}

/// The issuer's TLS leaf for `spki`, a server certificate for `dns`,
/// signed by the issuer root `root` (named `root_name`).
fn server_leaf(
    root_name: &str,
    root: &Key,
    spki: &[u8; SPKI_LEN],
    dns: &str,
    not_before: u64,
    not_after: u64,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, CeremonyError> {
    let san = der::seq(&[&der::tlv(DNS_NAME, dns.as_bytes())?])?;
    let eku = der::seq(&[&der::tlv(OID, EKU_SERVER)?])?;
    let exts = [
        extension(OID_BASIC_CONSTRAINTS, true, BASIC_CONSTRAINTS_LEAF)?,
        extension(OID_KEY_USAGE, true, KEY_USAGE_DIGITAL_SIGNATURE)?,
        extension(OID_EKU, false, &eku)?,
        extension(OID_SAN, false, &san)?,
    ];
    let exts: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &der::tlv(VERSION, &der::tlv(INTEGER, &[2])?)?,
        &serial(rng)?,
        &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
        &name(root_name)?,
        &der::seq(&[&der::time(not_before)?, &der::time(not_after)?])?,
        &name(dns)?,
        spki.as_slice(),
        &der::tlv(EXTENSIONS, &der::seq(&exts)?)?,
    ])?;
    signed(root, &tbs, rng)
}

/// The certificate for `tbs`, signed by `signer`.
fn signed(signer: &Key, tbs: &[u8], rng: &dyn SecureRandom) -> Result<Vec<u8>, CeremonyError> {
    let sig = signer
        .pair()?
        .sign(rng, tbs)
        .map_err(|_| CeremonyError::Key)?;
    let mut bits = vec![0];
    bits.extend_from_slice(sig.as_ref());
    Ok(der::seq(&[
        tbs,
        &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
        &der::tlv(BIT_STRING, &bits)?,
    ])?)
}

/// base64url without padding, as [`crate::assertion::base64url`] writes it.
/// `None` for any other character, or a length no encoding has.
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        let v = match c {
            b'A'..=b'Z' => c.checked_sub(b'A')?,
            b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26)?,
            b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52)?,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        Some(u32::from(v))
    };
    let mut out = Vec::with_capacity(text.len().saturating_mul(3).div_ceil(4));
    for chunk in text.as_bytes().chunks(4) {
        // One character alone carries no whole byte.
        let bytes = chunk.len().checked_sub(1).filter(|n| *n > 0)?;
        let mut word: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            let shift = 18u32.checked_sub(u32::try_from(i).ok()?.checked_mul(6)?)?;
            word |= value(c)?.checked_shl(shift)?;
        }
        out.extend(word.to_be_bytes().iter().skip(1).take(bytes));
    }
    // The last character's unused bits must be zero, so one block has one
    // spelling; read_block's comparison with the issuer's text holds that.
    Some(out)
}

#[cfg(test)]
mod tests;
