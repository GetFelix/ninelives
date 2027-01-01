//! `nl-test-ceremony`: a throwaway ceremony for tests and development
//! (docs/components/issuer.md, "A test ceremony"). Built only with the
//! `test-ceremony` feature, which no image build turns on.
//!
//! ```text
//! nl-test-ceremony request --state DIR --issuer-name NAME --address IP:PORT... [--development [--leaf-lifetime-s N]]
//!                          [--broker-port PORT] [--env NAME=VALUE]...
//! nl-test-ceremony answer --state DIR --block FILE
//! nl-test-ceremony make-token --state DIR --role core|storage|worker --node ID [--address IP] --out FILE
//! nl-test-ceremony form --state DIR --node ID...
//! nl-test-ceremony approve --state DIR --token HEX --fingerprint HEX
//! ```
//!
//! `request` makes DIR (0700), six root keys and an operator key in it,
//! and the two 1 MiB provisioning requests an issuer image takes, one for
//! each of its provisioning partitions: `DIR/request` for the config
//! partition (`nl-issuer`) and `DIR/people-request` for `ninelives-people`
//! (`nl-people`). `people-request` writes `DIR/people-request` alone, for a
//! state that has none: an issuer provisioned before `request` wrote both,
//! whose `nl-people` is provisioned on its own once its disk has the
//! partition. `answer` reads the block that issuer printed (its
//! `$DATA/issuer/block`) and writes `DIR/answer`, the 1 MiB provisioning
//! answer. `make-token` asks the provisioned issuer, as the operator, for a
//! token and writes its join config, padded to 1 MiB, to a new file only
//! its owner can read. `form` sends Form with the founding core nodes in
//! member order (formation.md), and `approve` approves a held core join by
//! its token id (32 hex digits, as `make-token` prints it) and the
//! fingerprint the joining machine's console shows (the 32 hex digits of
//! its eight groups, spaces allowed). Exit status 0 on success, 1
//! otherwise.
#![deny(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ninelives_issuer::ceremony::{self, Key, Keys};
use ninelives_issuer::join::CoreWorkloads;
use ninelives_issuer::people::provision::Request as PeopleRequest;
use ninelives_issuer::provision::Request;
use ninelives_join::state::Role;
use ring::rand::SystemRandom;
use zeroize::Zeroizing;

const USAGE: &str = "usage: nl-test-ceremony request --state DIR --issuer-name NAME --address IP:PORT... [--development [--leaf-lifetime-s N]] [--core-workloads deny|allow] [--broker-port PORT] [--env NAME=VALUE]...
       nl-test-ceremony answer --state DIR --block FILE
       nl-test-ceremony make-token --state DIR --role core|storage|worker --node ID [--address IP] [--ek HEX64] --out FILE
       nl-test-ceremony form --state DIR --node ID...
       nl-test-ceremony approve --state DIR --token HEX --fingerprint HEX
       nl-test-ceremony allow-image --state DIR --uki HEX64 --pcr11 HEX64 --name NAME [--kernel HEX64]
       nl-test-ceremony revoke-node --state DIR --node ID
       nl-test-ceremony ek-ca --out DIR
       nl-test-ceremony people-request --state DIR
       nl-test-ceremony people-answer --state DIR --block FILE
       nl-test-ceremony certify --state DIR --address IP:PORT... --out FILE";

/// The files in the state directory.
const KEY_FILES: [&str; 8] = [
    "issuer-root.key",
    "cluster-root.key",
    "internal-root.key",
    "raft-root.key",
    "storage-root.key",
    "credentials-root.key",
    "people-root.key",
    "operator.key",
];
const PEOPLE_REQUEST: &str = "people-request";
const PEOPLE_ANSWER: &str = "people-answer";
const OPERATOR_CERT: &str = "operator.der";
const REQUEST: &str = "request";
const ANSWER: &str = "answer";
/// The most a block file may hold: the block is 755 bytes.
const MAX_BLOCK: u64 = 4096;
/// A partition's size.
const PARTITION: u64 = 1 << 20;

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(said) => {
            let _ = writeln!(io::stdout(), "{said}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "nl-test-ceremony: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The arguments after the command: `--flag value` pairs, and flags alone.
struct Flags(Vec<(String, Option<String>)>);

impl Flags {
    fn parse(args: &[String], alone: &[&str]) -> Result<Flags, String> {
        let mut out = Vec::new();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            if !flag.starts_with("--") {
                return Err(format!("unexpected {flag}\n{USAGE}"));
            }
            if alone.contains(&flag.as_str()) {
                out.push((flag.clone(), None));
            } else {
                let value = it.next().ok_or(format!("{flag} needs a value"))?;
                out.push((flag.clone(), Some(value.clone())));
            }
        }
        Ok(Flags(out))
    }

    fn all(&self, flag: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(f, _)| f == flag)
            .filter_map(|(_, v)| v.as_deref())
            .collect()
    }

    fn one(&self, flag: &str) -> Result<&str, String> {
        match self.all(flag).as_slice() {
            [one] => Ok(one),
            [] => Err(format!("{flag} is required\n{USAGE}")),
            _ => Err(format!("{flag} is given twice")),
        }
    }

    fn has(&self, flag: &str) -> bool {
        self.0.iter().any(|(f, _)| f == flag)
    }

    /// Every flag is one the command takes.
    fn only(&self, known: &[&str]) -> Result<(), String> {
        match self.0.iter().find(|(f, _)| !known.contains(&f.as_str())) {
            Some((f, _)) => Err(format!("unknown argument {f}\n{USAGE}")),
            None => Ok(()),
        }
    }
}

fn run(args: Vec<String>) -> Result<String, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.to_owned());
    };
    match command.as_str() {
        "request" => {
            let flags = Flags::parse(rest, &["--development"])?;
            flags.only(&[
                "--state",
                "--issuer-name",
                "--address",
                "--development",
                "--broker-port",
                "--env",
                "--leaf-lifetime-s",
                "--core-workloads",
            ])?;
            let core_workloads = match flags.all("--core-workloads").as_slice() {
                [] => CoreWorkloads::Deny,
                [one] => CoreWorkloads::from_name(one).ok_or(format!(
                    "bad --core-workloads {one}: expected deny or allow"
                ))?,
                _ => return Err("--core-workloads is given twice".to_owned()),
            };
            let leaf_lifetime = match flags.all("--leaf-lifetime-s").as_slice() {
                [] => None,
                [one] => Some(
                    one.parse::<u32>()
                        .map_err(|_| format!("bad --leaf-lifetime-s {one}"))?,
                ),
                _ => return Err("--leaf-lifetime-s is given twice".to_owned()),
            };
            let broker_port = match flags.all("--broker-port").as_slice() {
                [] => ceremony::BROKER_PORT,
                [one] => one
                    .parse::<u16>()
                    .map_err(|_| format!("bad --broker-port {one}"))?,
                _ => return Err("--broker-port is given twice".to_owned()),
            };
            let env = flags
                .all("--env")
                .iter()
                .map(|e| {
                    e.split_once('=')
                        .map(|(n, v)| (n.to_owned(), v.to_owned()))
                        .ok_or(format!("bad --env {e}: not NAME=VALUE"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let addresses = flags
                .all("--address")
                .iter()
                .map(|a| {
                    a.parse::<SocketAddr>()
                        .map_err(|_| format!("bad --address {a}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            request(RequestOptions {
                state: Path::new(flags.one("--state")?),
                issuer: flags.one("--issuer-name")?,
                addresses,
                development: flags.has("--development"),
                broker_port,
                env,
                leaf_lifetime,
                core_workloads,
            })
        }
        "answer" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--block"])?;
            answer(
                Path::new(flags.one("--state")?),
                Path::new(flags.one("--block")?),
            )
        }
        "make-token" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--role", "--node", "--address", "--ek", "--out"])?;
            let role = flags.one("--role")?;
            let role = Role::from_name(role).ok_or(format!("bad --role {role}"))?;
            // A core machine's fixed address (formation.md).
            let address = match flags.all("--address").as_slice() {
                [] => None,
                [one] => Some(
                    one.parse::<IpAddr>()
                        .map_err(|_| format!("bad --address {one}"))?,
                ),
                _ => return Err("--address is given twice".to_owned()),
            };
            let ek = match flags.all("--ek").as_slice() {
                [] => None,
                [one] => Some(hex32(one).ok_or("bad --ek: not 64 hex digits")?),
                _ => return Err("--ek is given twice".to_owned()),
            };
            make_token(
                Path::new(flags.one("--state")?),
                role,
                flags.one("--node")?,
                address,
                ek,
                &PathBuf::from(flags.one("--out")?),
            )
        }
        "form" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--node"])?;
            let nodes: Vec<String> = flags
                .all("--node")
                .iter()
                .map(|n| (*n).to_owned())
                .collect();
            form(Path::new(flags.one("--state")?), &nodes)
        }
        "approve" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--token", "--fingerprint"])?;
            let token = hex16(flags.one("--token")?).ok_or("bad --token: not 32 hex digits")?;
            let fingerprint =
                hex16(flags.one("--fingerprint")?).ok_or("bad --fingerprint: not 32 hex digits")?;
            approve(Path::new(flags.one("--state")?), token, fingerprint)
        }
        "allow-image" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--uki", "--pcr11", "--name", "--kernel"])?;
            let uki = hex32(flags.one("--uki")?).ok_or("bad --uki: not 64 hex digits")?;
            let pcr11 = hex32(flags.one("--pcr11")?).ok_or("bad --pcr11: not 64 hex digits")?;
            let kernel = match flags.all("--kernel").as_slice() {
                [] => None,
                [one] => Some(hex32(one).ok_or("bad --kernel: not 64 hex digits")?),
                _ => return Err("--kernel is given twice".to_owned()),
            };
            allow_image(
                Path::new(flags.one("--state")?),
                uki,
                kernel,
                pcr11,
                flags.one("--name")?,
            )
        }
        "revoke-node" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--node"])?;
            revoke_node(Path::new(flags.one("--state")?), flags.one("--node")?)
        }
        "ek-ca" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--out"])?;
            ek_ca(Path::new(flags.one("--out")?))
        }
        "people-request" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state"])?;
            people_request(Path::new(flags.one("--state")?))
        }
        "people-answer" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--block"])?;
            people_answer(
                Path::new(flags.one("--state")?),
                Path::new(flags.one("--block")?),
            )
        }
        "certify" => {
            let flags = Flags::parse(rest, &[])?;
            flags.only(&["--state", "--address", "--out"])?;
            let addresses = flags
                .all("--address")
                .iter()
                .map(|a| {
                    a.parse::<SocketAddr>()
                        .map_err(|_| format!("bad --address {a}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            certify(
                Path::new(flags.one("--state")?),
                &addresses,
                &PathBuf::from(flags.one("--out")?),
            )
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// 16 bytes from 32 hex digits, with any spaces between them ignored, as
/// the console groups a fingerprint.
fn hex16(text: &str) -> Option<[u8; 16]> {
    hex_fixed::<16>(text)
}

/// 32 bytes from 64 hex digits (SHA-256 hash or EK pin).
fn hex32(text: &str) -> Option<[u8; 32]> {
    hex_fixed::<32>(text)
}

fn hex_fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b' ')
        .map(|b| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        })
        .collect::<Option<_>>()?;
    let mut out = [0u8; N];
    if digits.len() != out.len().checked_mul(2)? {
        return None;
    }
    let (pairs, []) = digits.as_chunks::<2>() else {
        return None;
    };
    for (byte, [hi, lo]) in out.iter_mut().zip(pairs) {
        *byte = hi.checked_mul(16)?.checked_add(*lo)?;
    }
    Some(out)
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "the clock is before 1970".to_owned())
}

/// A new file that only its owner can read, which must not exist.
fn create(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = create(path)?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Reads at most `max` bytes of `path`.
fn read(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    File::open(path)
        .and_then(|f| f.take(max.saturating_add(1)).read_to_end(&mut out))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max {
        return Err(format!("{}: longer than {max} bytes", path.display()));
    }
    Ok(out)
}

fn load_keys(state: &Path) -> Result<Keys, String> {
    let key = |name: &str| -> Result<Key, String> {
        Key::from_pkcs8(&read(&state.join(name), 4096)?).map_err(|e| format!("{name}: {e}"))
    };
    let [
        issuer,
        cluster,
        internal,
        raft,
        storage,
        credentials,
        people,
        operator,
    ] = KEY_FILES;
    Ok(Keys {
        issuer: key(issuer)?,
        cluster: key(cluster)?,
        internal: key(internal)?,
        raft: key(raft)?,
        storage: key(storage)?,
        credentials: key(credentials)?,
        people: key(people)?,
        operator: key(operator)?,
    })
}

fn load_request(state: &Path) -> Result<Request, String> {
    Request::read(&read(&state.join(REQUEST), PARTITION)?)
        .map_err(|e| format!("{}: {e}", state.join(REQUEST).display()))
}

struct RequestOptions<'a> {
    state: &'a Path,
    issuer: &'a str,
    addresses: Vec<SocketAddr>,
    development: bool,
    broker_port: u16,
    env: Vec<(String, String)>,
    leaf_lifetime: Option<u32>,
    core_workloads: CoreWorkloads,
}

fn request(opts: RequestOptions<'_>) -> Result<String, String> {
    let RequestOptions {
        state,
        issuer,
        addresses,
        development,
        broker_port,
        env,
        leaf_lifetime,
        core_workloads,
    } = opts;
    let rng = SystemRandom::new();
    let keys = Keys::generate(&rng).map_err(|e| e.to_string())?;
    let mut request = ceremony::request_with(
        &keys,
        issuer,
        addresses,
        development,
        broker_port,
        env,
        &rng,
    )
    .map_err(|e| e.to_string())?;
    // Only a development issuer takes it: write() checks, as the issuer will.
    request.leaf_lifetime = leaf_lifetime;
    request.core_workloads = core_workloads;
    let partition = request.write().map_err(|e| e.to_string())?;
    let certificate = keys
        .operator_certificate(now()?, &rng)
        .map_err(|e| e.to_string())?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state)
        .map_err(|e| format!("{}: {e}", state.display()))?;
    let [
        issuer_key,
        cluster,
        internal,
        raft,
        storage,
        credentials,
        people,
        operator,
    ] = KEY_FILES;
    for (name, key) in [
        (issuer_key, &keys.issuer),
        (cluster, &keys.cluster),
        (internal, &keys.internal),
        (raft, &keys.raft),
        (storage, &keys.storage),
        (credentials, &keys.credentials),
        (people, &keys.people),
        (operator, &keys.operator),
    ] {
        write_new(&state.join(name), key.pkcs8())?;
    }
    write_new(&state.join(OPERATOR_CERT), &certificate)?;
    write_new(&state.join(REQUEST), &partition)?;
    // The ceremony writes two partitions: nl-people's request goes with the
    // issuer's (issuer.md, "`nl-people` beside the issuer").
    let people = ceremony::people_request(&keys, &request, &rng).map_err(|e| e.to_string())?;
    write_new(
        &state.join(PEOPLE_REQUEST),
        &people.write().map_err(|e| e.to_string())?,
    )?;
    Ok(format!(
        "the provisioning requests for {issuer} are in {} (ninelives-config) and {} (ninelives-people)",
        state.join(REQUEST).display(),
        state.join(PEOPLE_REQUEST).display()
    ))
}

fn answer(state: &Path, block: &Path) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let text = read(block, MAX_BLOCK)?;
    let text = std::str::from_utf8(&text).map_err(|_| format!("{}: not text", block.display()))?;
    let block = ceremony::read_block(text).map_err(|e| e.to_string())?;
    let rng = SystemRandom::new();
    let answer =
        ceremony::answer(&keys, &request, &block, now()?, &rng).map_err(|e| e.to_string())?;
    let partition = answer.write().map_err(|e| e.to_string())?;
    let out = state.join(ANSWER);
    write_new(&out, &partition)?;
    Ok(format!(
        "block fingerprint {}: the provisioning answer is in {}",
        block.fingerprint(),
        out.display()
    ))
}

fn make_token(
    state: &Path,
    role: Role,
    node: &str,
    address: Option<IpAddr>,
    ek: Option<[u8; 32]>,
    out: &Path,
) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let certificate = read(&state.join(OPERATOR_CERT), 4096)?;
    // Made before anything is sent, so a path that is taken stops the
    // command with no token made.
    let mut file = create(out)?;
    let made = ceremony::make_token_with_ek(&keys, &request, &certificate, role, node, address, ek);
    let (token, config) = match made {
        Ok(made) => made,
        Err(e) => {
            let _ = fs::remove_file(out);
            return Err(e.to_string());
        }
    };
    if let Err(e) = file.write_all(&config).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(out);
        return Err(format!("{}: {e}", out.display()));
    }
    let hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "made {} token {hex} for node {node}; its join config is in {}",
        role.name(),
        out.display()
    ))
}

fn form(state: &Path, nodes: &[String]) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let certificate = read(&state.join(OPERATOR_CERT), 4096)?;
    ceremony::form(&keys, &request, &certificate, nodes).map_err(|e| e.to_string())?;
    Ok(format!("formed: {}", nodes.join(", ")))
}

fn approve(state: &Path, token: [u8; 16], fingerprint: [u8; 16]) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let certificate = read(&state.join(OPERATOR_CERT), 4096)?;
    ceremony::approve(&keys, &request, &certificate, token, fingerprint)
        .map_err(|e| e.to_string())?;
    let hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("approved the join of token {hex}"))
}

fn allow_image(
    state: &Path,
    uki: [u8; 32],
    kernel: Option<[u8; 32]>,
    pcr11: [u8; 32],
    name: &str,
) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let certificate = read(&state.join(OPERATOR_CERT), 4096)?;
    ceremony::allow_image(&keys, &request, &certificate, uki, kernel, pcr11, name)
        .map_err(|e| e.to_string())?;
    Ok(format!("allowed image {name}"))
}

fn revoke_node(state: &Path, node: &str) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let certificate = read(&state.join(OPERATOR_CERT), 4096)?;
    ceremony::revoke_node(&keys, &request, &certificate, node).map_err(|e| e.to_string())?;
    Ok(format!("revoked node {node}"))
}

/// Generates a CI/test-only EK CA certificate (`ek-ca.pem`) and PKCS#8 key
/// (`ek-ca.key`) inside `out` for vTPM attested join tests (#268).
fn ek_ca(out: &Path) -> Result<String, String> {
    let rng = SystemRandom::new();
    let ca_key = Key::generate(&rng).map_err(|e| e.to_string())?;
    let ca_der = ceremony::ek_ca_certificate("ninelives ci test ek ca", &ca_key, now()?, &rng)
        .map_err(|e| e.to_string())?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let mut cert_pem = Vec::new();
    ninelives_join::pem::push(&mut cert_pem, ninelives_join::pem::CERTIFICATE, &ca_der);
    let mut key_pem = Zeroizing::new(Vec::new());
    ninelives_join::pem::push(
        &mut key_pem,
        ninelives_join::pem::PRIVATE_KEY,
        ca_key.pkcs8(),
    );
    write_new(&out.join("ek-ca.pem"), &cert_pem)?;
    write_new(&out.join("ek-ca.key"), &key_pem)?;
    Ok(format!(
        "ci/test ek ca written to {}",
        out.join("ek-ca.pem").display()
    ))
}

fn load_people_request(state: &Path) -> Result<PeopleRequest, String> {
    PeopleRequest::read(&read(&state.join(PEOPLE_REQUEST), PARTITION)?)
        .map_err(|e| format!("{}: {e}", state.join(PEOPLE_REQUEST).display()))
}

/// nl-people's request, beside the issuer's this state holds.
fn people_request(state: &Path) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_request(state)?;
    let rng = SystemRandom::new();
    let people = ceremony::people_request(&keys, &request, &rng).map_err(|e| e.to_string())?;
    let partition = people.write().map_err(|e| e.to_string())?;
    write_new(&state.join(PEOPLE_REQUEST), &partition)?;
    Ok(format!(
        "the nl-people provisioning request is in {}",
        state.join(PEOPLE_REQUEST).display()
    ))
}

fn people_answer(state: &Path, block: &Path) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_people_request(state)?;
    let text = read(block, MAX_BLOCK)?;
    let text = std::str::from_utf8(&text).map_err(|_| format!("{}: not text", block.display()))?;
    let block = ceremony::read_people_block(text).map_err(|e| e.to_string())?;
    let rng = SystemRandom::new();
    let answer = ceremony::people_answer(&keys, &request, &block, now()?, &rng)
        .map_err(|e| e.to_string())?;
    let partition = answer.write().map_err(|e| e.to_string())?;
    let out = state.join(PEOPLE_ANSWER);
    write_new(&out, &partition)?;
    Ok(format!(
        "block fingerprint {}: the nl-people provisioning answer is in {}",
        block.fingerprint(),
        out.display()
    ))
}

/// The operator's Certify: the leaf and the intermediate, as PEM, to a new
/// file.
fn certify(state: &Path, addresses: &[SocketAddr], out: &Path) -> Result<String, String> {
    let keys = load_keys(state)?;
    let request = load_people_request(state)?;
    let certificate = read(&state.join(OPERATOR_CERT), 4096)?;
    let (leaf, intermediate) =
        ceremony::certify(&keys, &request, &certificate, addresses).map_err(|e| e.to_string())?;
    let mut pem = Vec::new();
    ninelives_join::pem::push(&mut pem, "CERTIFICATE", &leaf);
    ninelives_join::pem::push(&mut pem, "CERTIFICATE", &intermediate);
    write_new(out, &pem)?;
    Ok(format!(
        "the operator's certificate is in {}",
        out.display()
    ))
}
