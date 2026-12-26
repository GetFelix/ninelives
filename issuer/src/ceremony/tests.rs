//! The test ceremony against the issuer's own code: its block reader
//! against the issuer's text, its answer against provisioning's checks, and
//! a whole provisioning, Make token, Form and Approve over TLS on loopback.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::fs::{File, OpenOptions};
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ninelives_join::config::{Source as Partition, parse};
use ninelives_join::data::DataDir;
use ninelives_join::partition::Device;
use ring::rand::SystemRandom;

use super::*;
use crate::admin::Maker;
use crate::assertion::{Assertions, Names};
use crate::install::{self, REGISTRY, Step};
use crate::join::Policy;
use crate::provision::Made;
use crate::registry::{FileDisk, Registry};
use crate::rotation::DataKeys;
use crate::serve::tls::{self as serve_tls, Log};
use crate::serve::{Clock, Shared};

/// 2027-01-15T08:00:00Z, in seconds.
const NOW: u64 = 1_800_000_000;
const NAME: &str = "issuer.test.example";

fn new_keys() -> Keys {
    Keys::generate(&SystemRandom::new()).unwrap()
}

fn made() -> Made {
    Made::generate(&SystemRandom::new()).unwrap()
}

fn lab_request(keys: &Keys) -> Request {
    request(
        keys,
        NAME,
        vec!["10.77.0.1:7443".parse().unwrap()],
        false,
        &SystemRandom::new(),
    )
    .unwrap()
}

#[test]
fn a_block_reads_back_from_the_issuers_text() {
    let m = made();
    let block = m.block(&[9; 16]).unwrap();
    let text = block.text();
    assert_eq!(read_block(&text).unwrap(), block);
    // As a serial log carries it: CRLF, and blank lines around it.
    let crlf = format!("\r\n\r\n{}\r\n", text.replace('\n', "\r\n"));
    assert_eq!(read_block(&crlf).unwrap(), block);
}

#[test]
fn a_block_that_is_not_exactly_the_issuers_is_refused() {
    let block = made().block(&[9; 16]).unwrap();
    let text = block.text();
    let lines: Vec<&str> = text.lines().collect();
    // Another fingerprint.
    let mut wrong = lines.clone();
    let fp = "fingerprint 0000-0000-0000-0000-0000-0000-0000-0000";
    *wrong.last_mut().unwrap() = fp;
    assert!(read_block(&wrong.join("\n")).is_err());
    // A changed character in the records: the fingerprint no longer
    // matches, or the records no longer read.
    let mut changed = text.clone().into_bytes();
    let at = lines[0].len() + 10;
    changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
    assert!(read_block(std::str::from_utf8(&changed).unwrap()).is_err());
    // The same records cut at another width.
    let joined: String = lines[1..lines.len() - 1].concat();
    let rewrapped: Vec<String> = joined
        .as_bytes()
        .chunks(60)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect();
    let rewrapped = format!(
        "{}\n{}\n{}\n",
        lines[0],
        rewrapped.join("\n"),
        lines[lines.len() - 1]
    );
    assert!(read_block(&rewrapped).is_err());
    // No header, no fingerprint, nothing.
    assert!(read_block(&lines[1..].join("\n")).is_err());
    assert!(read_block(&lines[..lines.len() - 1].join("\n")).is_err());
    assert!(read_block("").is_err());
    // Something before the header.
    assert!(read_block(&format!("ready\n{text}")).is_err());
}

#[test]
fn base64url_reads_what_the_issuer_writes_and_nothing_else() {
    for n in 0..=7 {
        let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 1) as u8).collect();
        let text = crate::assertion::base64url(&bytes);
        assert_eq!(base64url_decode(&text).unwrap(), bytes, "{n} bytes");
    }
    assert!(base64url_decode("A").is_none());
    assert!(base64url_decode("AB+C").is_none());
    assert!(base64url_decode("AB=C").is_none());
}

#[test]
fn the_answer_passes_provisionings_checks() {
    let keys = new_keys();
    let request = lab_request(&keys);
    let m = made();
    let block = m.block(&request.code).unwrap();
    let answer = answer(&keys, &request, &block, NOW, &SystemRandom::new()).unwrap();
    let checked = answer.check(&request, &m, NOW).unwrap();
    assert_eq!(checked.operators.contents.operators.len(), 1);
    assert_eq!(checked.operators.contents.operators[0].name, OPERATOR);
    assert_eq!(
        checked.operators.contents.operators[0].key,
        keys.operator.fingerprint()
    );
    // It reads back from the partition as written.
    let partition = answer.write().unwrap();
    assert_eq!(Answer::read(&partition).unwrap(), answer);
    // Good from a day before the ceremony's time until the operator list
    // runs out, 300 days after it.
    assert!(answer.check(&request, &m, NOW - DAY + 60).is_ok());
    assert!(answer.check(&request, &m, NOW + 299 * DAY).is_ok());
    assert!(answer.check(&request, &m, NOW + 301 * DAY).is_err());
}

#[test]
fn an_answer_is_only_for_its_requests_block() {
    let keys = new_keys();
    let request = lab_request(&keys);
    let other = made().block(&[1; 16]).unwrap();
    assert_eq!(
        answer(&keys, &request, &other, NOW, &SystemRandom::new()).unwrap_err(),
        CeremonyError::Code
    );
    // Keys another ceremony made do not answer this request.
    let m = made();
    let block = m.block(&request.code).unwrap();
    let theirs = answer(&new_keys(), &request, &block, NOW, &SystemRandom::new()).unwrap();
    assert!(theirs.check(&request, &m, NOW).is_err());
}

#[test]
fn a_request_with_a_bad_name_or_address_is_refused_here() {
    let keys = new_keys();
    let rng = SystemRandom::new();
    let address = vec!["10.77.0.1:7443".parse().unwrap()];
    assert!(request(&keys, "Not A Name", address.clone(), false, &rng).is_err());
    assert!(request(&keys, NAME, vec![], false, &rng).is_err());
    assert!(
        request(
            &keys,
            NAME,
            vec!["10.77.0.1:0".parse().unwrap()],
            false,
            &rng
        )
        .is_err()
    );
    let r = request(&keys, NAME, address, true, &rng).unwrap();
    assert!(r.development);
    assert_eq!(r.roots, keys.roots());
}

/// The config partition as a file.
struct FileDevice(File);

impl Device for FileDevice {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        FileExt::read_at(&self.0, buf, offset)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        FileExt::write_at(&self.0, buf, offset)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.0.sync_data()
    }
}

/// A directory of its own under the system's temporary directory.
fn scratch(what: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "nl-ceremony-{what}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The issuer's clock, fixed, and synchronized.
struct Fixed(u64);

impl Clock for Fixed {
    fn now(&self) -> Option<u64> {
        Some(self.0)
    }
}

/// One provisioning step over `device`, as `nl-issuer provision` runs it.
fn provision_step(root: &std::path::Path, device: &FileDevice, now: u64) -> Step {
    let data = DataDir::open(root).unwrap();
    let new = root.join("issuer/registry.new");
    let done = root.join(REGISTRY);
    install::step(
        device,
        &data,
        &SystemRandom::new(),
        now,
        || {
            let _ = std::fs::remove_file(&new);
            FileDisk::create(&new)
        },
        || std::fs::rename(&new, &done),
    )
    .unwrap()
}

/// Serves the provisioned issuer under `root` on `listener`, as
/// `nl-issuer serve` does, with its clock at `now` (seconds).
fn serve(root: &std::path::Path, listener: TcpListener, now: u64) {
    let data = DataDir::open(root).unwrap();
    let disk = FileDisk::open(&root.join(REGISTRY)).unwrap();
    let (registry, _) = Registry::open(disk, now * 1000).unwrap();
    let start = registry.state().start().cloned().unwrap();
    let store = DataKeys(data);
    let loaded = install::load(&store.0, &store, registry.state()).unwrap();
    let rng = SystemRandom::new();
    let active = crate::assertion::Key::from_pkcs8(&loaded.assertion_keys[0], &rng).unwrap();
    let assertions = Assertions::new(
        Names::new(&start.issuer, &start.control_plane).unwrap(),
        active,
        None,
    );
    let config = &loaded.config;
    let policy = Policy::new(!config.development, config.broker_port, config.env.clone())
        .unwrap()
        .with_lease_keys(loaded.lease_keys.clone());
    let maker = Maker::new(config.addresses.clone()).unwrap();
    let chain = loaded
        .server_chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(loaded.server_key.to_vec()));
    let roots: Vec<CertificateDer<'static>> = loaded
        .client_roots
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let tls_config = serve_tls::server_config(chain, key, &roots).unwrap();
    let shared = Shared::new(
        registry,
        assertions,
        loaded.cas,
        Box::new(store),
        policy,
        Box::new(Fixed(now * 1000)),
        Box::new(SystemRandom::new()),
        maker,
    )
    .unwrap();
    let log: Arc<Log> = Arc::new(|_, _| {});
    std::thread::spawn(move || {
        let _ = serve_tls::run(Arc::new(shared), listener, Arc::new(tls_config), log);
    });
}

#[test]
fn a_request_carries_the_port_and_env_it_is_given_in_name_order() {
    let keys = new_keys();
    let env = vec![
        ("FELIX_SERVER_NAME".to_owned(), format!("broker.{NAME}")),
        ("FELIX_AUTH_TENANT".to_owned(), "lab".to_owned()),
    ];
    let request = request_with(
        &keys,
        NAME,
        vec!["10.77.0.2:7443".parse().unwrap()],
        false,
        5000,
        env,
        &SystemRandom::new(),
    )
    .unwrap();
    assert_eq!(request.broker_port, 5000);
    let names: Vec<&str> = request.env.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["FELIX_AUTH_TENANT", "FELIX_SERVER_NAME"]);
    assert_eq!(Request::read(&request.write().unwrap()).unwrap(), request);
    assert_eq!(lab_request(&keys).broker_port, BROKER_PORT);
}

#[test]
fn a_test_ceremony_provisions_an_issuer_and_its_operator_makes_a_token() {
    // The clock the issuer serves with is the host's, since the ceremony
    // dates its certificates from it.
    let now = host_now();
    let root = scratch("issuer");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let keys = new_keys();
    let rng = SystemRandom::new();
    let request = request(&keys, NAME, vec![address], false, &rng).unwrap();

    // The request on the partition: the issuer makes its keys and waits.
    let part = root.join("config-partition");
    std::fs::write(&part, request.write().unwrap()).unwrap();
    let device = FileDevice(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&part)
            .unwrap(),
    );
    let Step::Waiting(shown) = provision_step(&root, &device, now) else {
        panic!("provisioning did not wait for the answer");
    };
    // The block as the init reads it from $DATA/issuer/block.
    let text = std::fs::read_to_string(root.join(install::BLOCK)).unwrap();
    let block = read_block(&text).unwrap();
    assert_eq!(block, *shown);

    // The answer on the partition: provisioned, and the partition zeroed.
    let answer = answer(&keys, &request, &block, now, &rng).unwrap();
    std::fs::write(&part, answer.write().unwrap()).unwrap();
    assert!(matches!(
        provision_step(&root, &device, now),
        Step::Provisioned
    ));
    assert!(std::fs::read(&part).unwrap().iter().all(|&b| b == 0));

    serve(&root, listener, now);
    let certificate = keys.operator_certificate(now, &rng).unwrap();
    let (token, config) = make_token(
        &keys,
        &request,
        &certificate,
        Role::Storage,
        "storage-1",
        Some("192.0.2.21".parse().unwrap()),
    )
    .unwrap();
    assert_eq!(config.len(), PARTITION_SIZE);
    let Ok(Partition::Config(c)) = parse(&config) else {
        panic!("the config does not read");
    };
    assert_eq!(*c.token_id(), token);
    assert_eq!(c.issuer_name(), NAME);
    assert_eq!(*c.issuer_root(), keys.issuer.fingerprint());
    assert_eq!(c.issuer_addresses(), &[address]);
    let pins = c.roots();
    assert_eq!(pins.cluster, keys.cluster.fingerprint());
    assert_eq!(pins.internal, keys.internal.fingerprint());
    assert_eq!(pins.raft, keys.raft.fingerprint());
    assert_eq!(pins.storage, keys.storage.fingerprint());

    // A founding core machine: its token with its address, then Form,
    // which the issuer takes once.
    let (core, _) = make_token(
        &keys,
        &request,
        &certificate,
        Role::Core,
        "core-1",
        Some("192.0.2.11".parse().unwrap()),
    )
    .unwrap();
    let founders = ["core-1".to_owned()];
    form(&keys, &request, &certificate, &founders).unwrap();
    assert_eq!(
        form(&keys, &request, &certificate, &founders).unwrap_err(),
        CeremonyError::Answered(Outcome::Refused)
    );
    // No join is held for the token yet, so there is nothing to approve.
    assert!(matches!(
        approve(&keys, &request, &certificate, core, [0; 16]).unwrap_err(),
        CeremonyError::Answered(Outcome::Refused | Outcome::NotFound)
    ));

    // An operator the list does not name is refused before its command.
    let mut stranger = new_keys();
    stranger.issuer = Key::from_pkcs8(keys.issuer.pkcs8()).unwrap();
    let theirs = stranger.operator_certificate(now, &rng).unwrap();
    assert_eq!(
        make_token(
            &stranger,
            &request,
            &theirs,
            Role::Storage,
            "storage-2",
            None
        )
        .unwrap_err(),
        CeremonyError::Refused
    );
    // An issuer that is not the one the request pins is never sent the
    // command.
    let mut elsewhere = request.clone();
    elsewhere.roots.issuer = [7; 32];
    assert_eq!(
        make_token(
            &keys,
            &elsewhere,
            &certificate,
            Role::Storage,
            "storage-3",
            None
        )
        .unwrap_err(),
        CeremonyError::Connect
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_test_ceremony_provisions_nl_people_and_its_operator_gets_a_certificate() {
    use crate::people::install as people_install;
    use crate::people::serve as people_serve;

    let now = host_now();
    let keys = new_keys();
    let rng = SystemRandom::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let issuer_request = request(&keys, NAME, vec![address], false, &rng).unwrap();
    let request = people_request(&keys, &issuer_request, &rng).unwrap();

    // nl-people's own $DATA and partition: it makes its keys and waits.
    let root = scratch("people");
    let part = root.join("config-partition");
    std::fs::write(&part, request.write().unwrap()).unwrap();
    let device = FileDevice(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&part)
            .unwrap(),
    );
    let data = DataDir::open(&root).unwrap();
    let step = || people_install::step(&device, &data, &rng, now).unwrap();
    let people_install::Step::Waiting(shown) = step() else {
        panic!("nl-people did not wait for the answer");
    };
    let text = std::fs::read_to_string(root.join(people_install::BLOCK)).unwrap();
    let block = read_people_block(&text).unwrap();
    assert_eq!(block, *shown);
    // The issuer's block reader does not take nl-people's, nor the reverse.
    assert!(read_block(&text).is_err());

    let answer = people_answer(&keys, &request, &block, now, &rng).unwrap();
    std::fs::write(&part, answer.write().unwrap()).unwrap();
    assert!(matches!(step(), people_install::Step::Provisioned));
    assert!(std::fs::read(&part).unwrap().iter().all(|&b| b == 0));
    // Nothing of nl-people's lies outside people/, and its keys are 0600.
    use std::os::unix::fs::PermissionsExt;
    for key in ["people/keys/server.key", "people/keys/intermediate.key"] {
        let mode = std::fs::metadata(root.join(key))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{key}");
    }

    let loaded = people_install::load(&data).unwrap();
    let chain = loaded
        .server_chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(loaded.server_key.to_vec()));
    let tls_config = people_serve::server_config(chain, key).unwrap();
    let shared = people_serve::Shared::new(
        loaded.config.cluster(),
        loaded.roster,
        loaded.ca,
        Box::new(DataDir::open(&root).unwrap()),
        Box::new(Fixed(now * 1000)),
        Box::new(SystemRandom::new()),
    );
    let log: Arc<people_serve::Log> = Arc::new(|_, _| {});
    std::thread::spawn(move || {
        let _ = people_serve::run(Arc::new(shared), listener, Arc::new(tls_config), log);
    });

    let certificate = keys.operator_certificate(now, &rng).unwrap();
    let (leaf, intermediate) = certify(&keys, &request, &certificate, &[address]).unwrap();
    assert_eq!(intermediate, answer.intermediate);
    assert_eq!(
        crate::people::cert::principal_of(&leaf),
        Some(crate::cert::principal_id(NAME, "op/test"))
    );
    let c = ninelives_join::der::parse(&leaf).unwrap();
    assert_eq!(c.spki, keys.operator.spki().as_slice());
    assert_eq!(c.not_after, now + 3600);

    // A key the list does not name gets nothing.
    let stranger = new_keys();
    let theirs = stranger.operator_certificate(now, &rng).unwrap();
    assert_eq!(
        certify(&stranger, &request, &theirs, &[address]).unwrap_err(),
        CeremonyError::Refused
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn host_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
