//! Whole runs on a fake machine: a scripted issuer, `$DATA` and the config
//! partition in memory, and each way a run can stop.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;

use super::*;
use crate::config::{PARTITION_SIZE, TokenSecret};
use crate::keys::{self, KeySet};
use crate::state::{CREDENTIALS, FAILED, FINGERPRINT, ISSUED, KEYS, ROLE, TRUST};
use crate::testissuer::*;
use crate::wire::{Message, Refusal};

/// The config partition in memory.
struct Partition {
    bytes: RefCell<Vec<u8>>,
}

impl Partition {
    fn new(bytes: Vec<u8>) -> Rc<Self> {
        Rc::new(Self {
            bytes: RefCell::new(bytes),
        })
    }

    fn zero(&self) -> bool {
        self.bytes.borrow().iter().all(|&b| b == 0)
    }
}

impl Device for Rc<Partition> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let bytes = self.bytes.borrow();
        let start = usize::try_from(offset).unwrap().min(bytes.len());
        let n = buf.len().min(bytes.len() - start);
        buf[..n].copy_from_slice(&bytes[start..start + n]);
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        let mut bytes = self.bytes.borrow_mut();
        let start = usize::try_from(offset).unwrap().min(bytes.len());
        let n = buf.len().min(bytes.len() - start);
        bytes[start..start + n].copy_from_slice(&buf[..n]);
        Ok(n)
    }

    fn sync_data(&self) -> io::Result<()> {
        Ok(())
    }
}

/// A machine whose clock, partition and issuers are set by the test.
struct Fake {
    partition: Result<Rc<Partition>, io::ErrorKind>,
    clock: Result<(), ClockWait>,
    issuers: VecDeque<Issuer>,
    elapsed: Duration,
    taken: Cell<bool>,
    connects: usize,
    waited: Vec<Duration>,
    said: Vec<String>,
    tpm: bool,
}

impl Fake {
    fn new(partition: Rc<Partition>, issuers: Vec<Issuer>) -> Self {
        Self {
            partition: Ok(partition),
            clock: Ok(()),
            issuers: issuers.into(),
            elapsed: Duration::from_secs(5),
            taken: Cell::new(false),
            connects: 0,
            waited: Vec::new(),
            said: Vec::new(),
            tpm: false,
        }
    }

    fn said(&self, part: &str) -> bool {
        self.said.iter().any(|l| l.contains(part))
    }
}

impl Machine for Fake {
    type Device = Rc<Partition>;
    type Channel = Issuer;

    fn config_partition(&mut self) -> io::Result<Rc<Partition>> {
        assert!(!self.taken.replace(true), "fd 3 taken twice");
        self.partition.clone().map_err(io::Error::from)
    }

    fn clock(&self) -> Result<(), ClockWait> {
        self.clock.clone()
    }

    fn now(&self) -> Duration {
        now()
    }

    fn elapsed(&self) -> Duration {
        self.elapsed
    }

    fn connect(&mut self, _config: &JoinConfig) -> Result<Issuer, Stop> {
        self.connects += 1;
        self.issuers.pop_front().ok_or(Stop::Retry)
    }

    fn wait(&mut self, delay: Duration) {
        self.waited.push(delay);
    }

    fn say(&mut self, line: &str) {
        assert!(!line.contains('\n'));
        self.said.push(line.to_owned());
    }

    fn tpm(&mut self) -> Option<Box<dyn crate::attest::Attester>> {
        self.tpm
            .then(|| -> Box<dyn crate::attest::Attester> { Box::new(Untouched) })
    }
}

/// A TPM for runs whose issuer never asks for attestation.
struct Untouched;

impl crate::attest::Attester for Untouched {
    fn endorse(&mut self, _: &dyn Data) -> Result<crate::attest::Endorsement, Stop> {
        panic!("endorse asked for")
    }

    fn activate(&mut self, _: &[u8], _: &[u8]) -> Result<[u8; 32], Stop> {
        panic!("activate asked for")
    }

    fn attest(&mut self, _: &[u8; 32]) -> Result<crate::attest::Evidence, Stop> {
        panic!("attest asked for")
    }
}

/// A partition holding a config whose roots are `cas`'s.
fn written(cas: &Cas) -> Rc<Partition> {
    let address: SocketAddr = "192.0.2.1:7443".parse().unwrap();
    let config = JoinConfig::new(
        TOKEN_ID,
        TokenSecret::new(SECRET),
        vec![address],
        "issuer.cluster.example".to_owned(),
        cas.roots(),
    )
    .unwrap();
    let bytes = config::encode(&config).unwrap();
    assert_eq!(bytes.len(), PARTITION_SIZE);
    Partition::new(bytes.to_vec())
}

fn joins(cas: &Rc<Cas>, role: Role) -> Issuer {
    Issuer::new(vec![hello(), challenge(role), issued(cas, role, "node-7")])
}

fn go(disk: &Disk, machine: &mut Fake) -> Exit {
    run(disk, machine, JOIN_ENV)
}

#[test]
fn a_fresh_machine_joins_in_one_run() {
    for role in [Role::Worker, Role::Storage, Role::Core] {
        let cas = Cas::new();
        let partition = written(&cas);
        let disk = Disk::default();
        let mut machine = Fake::new(Rc::clone(&partition), vec![joins(&cas, role)]);
        assert_eq!(go(&disk, &mut machine), Exit::Done);
        let mut line = role.name().to_owned();
        line.push('\n');
        assert_eq!(disk.file(ROLE), Some(line.into_bytes()));
        assert!(partition.zero(), "step 11 zeroed the config");
        assert_eq!(disk.file(KEYS), None);
        assert_eq!(disk.file(ISSUED), None);
        assert!(
            disk.file(&format!("{CREDENTIALS}/felixd/client.pem"))
                .is_some()
        );
        assert!(disk.file(&format!("{TRUST}/issuer.pem")).is_some());
        assert_eq!(disk.file(FAILED), None);
        assert_eq!(machine.connects, 1);
        assert!(machine.said(&format!("joined as a {} machine", role.name())));
    }
}

#[test]
fn a_failed_marker_touches_nothing() {
    let cas = Cas::new();
    let partition = written(&cas);
    let before = partition.bytes.borrow().clone();
    let disk = Disk::default();
    disk.write(FAILED, b"earlier\n", 0o640).unwrap();
    let mut machine = Fake::new(Rc::clone(&partition), vec![joins(&cas, Role::Worker)]);
    assert_eq!(go(&disk, &mut machine), Exit::Permanent);
    assert!(!machine.taken.get(), "fd 3 not even taken");
    assert_eq!(machine.connects, 0);
    assert_eq!(*partition.bytes.borrow(), before);
    assert_eq!(disk.file(FAILED), Some(b"earlier\n".to_vec()));
}

/// `$DATA` as step 8 leaves it: the answer saved, nothing installed.
fn saved(cas: &Rc<Cas>, partition: &Rc<Partition>, disk: &Disk) {
    let config = read_config(partition).unwrap();
    let mut issuer = joins(cas, Role::Storage);
    let local = Local {
        join_env: JOIN_ENV,
        now: &now,
    };
    let outcome = exchange::exchange(&mut issuer, disk, &config, &local, None);
    assert_eq!(outcome, Ok(Outcome::Saved));
}

#[test]
fn a_saved_answer_is_installed_without_the_issuer() {
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    saved(&cas, &partition, &disk);
    let mut machine = Fake::new(Rc::clone(&partition), Vec::new());
    assert_eq!(go(&disk, &mut machine), Exit::Done);
    assert_eq!(machine.connects, 0);
    assert_eq!(disk.file(ROLE), Some(b"storage\n".to_vec()));
    assert!(partition.zero());
}

#[test]
fn a_resumed_run_reads_no_config() {
    // A crash after step 11: the partition is already zero.
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    saved(&cas, &partition, &disk);
    partition.bytes.borrow_mut().fill(0);
    let mut machine = Fake::new(Rc::clone(&partition), Vec::new());
    assert_eq!(go(&disk, &mut machine), Exit::Done);
    assert_eq!(disk.file(ROLE), Some(b"storage\n".to_vec()));
}

/// A run that stops for good with `reason`, contacting no issuer.
fn fails_before_contact(machine: &mut Fake, reason: Reason) {
    let disk = Disk::default();
    assert_eq!(go(&disk, machine), Exit::Permanent);
    assert_eq!(machine.connects, 0);
    let mut line = reason.line().to_owned();
    line.push('\n');
    assert_eq!(disk.file(FAILED), Some(line.into_bytes()));
    assert!(machine.said(reason.line()));
    assert_eq!(disk.file(KEYS), None);
}

#[test]
fn an_empty_partition_is_permanent() {
    let cas = Cas::new();
    let partition = Partition::new(vec![0; PARTITION_SIZE]);
    let mut machine = Fake::new(partition, vec![joins(&cas, Role::Worker)]);
    fails_before_contact(&mut machine, Reason::ConfigEmpty);
}

#[test]
fn a_corrupt_config_is_permanent() {
    let cas = Cas::new();
    let partition = written(&cas);
    partition.bytes.borrow_mut()[40] ^= 1;
    let mut machine = Fake::new(partition, vec![joins(&cas, Role::Worker)]);
    fails_before_contact(&mut machine, Reason::ConfigInvalid);
}

#[test]
fn a_partition_of_another_size_is_permanent() {
    let cas = Cas::new();
    for size in [PARTITION_SIZE - 512, PARTITION_SIZE + 512] {
        let mut bytes = written(&cas).bytes.borrow().clone();
        bytes.resize(size, 0);
        let mut machine = Fake::new(Partition::new(bytes), vec![joins(&cas, Role::Worker)]);
        fails_before_contact(&mut machine, Reason::PartitionSize);
    }
}

#[test]
fn no_partition_from_the_init_is_permanent() {
    let cas = Cas::new();
    let mut machine = Fake::new(written(&cas), vec![joins(&cas, Role::Worker)]);
    machine.partition = Err(io::ErrorKind::NotFound);
    fails_before_contact(&mut machine, Reason::ConfigUnreadable);
}

#[test]
fn a_busy_partition_is_retried() {
    let cas = Cas::new();
    let mut machine = Fake::new(written(&cas), vec![joins(&cas, Role::Worker)]);
    machine.partition = Err(io::ErrorKind::ResourceBusy);
    let disk = Disk::default();
    assert_eq!(go(&disk, &mut machine), Exit::Retry);
    assert_eq!(disk.file(FAILED), None);
}

#[test]
fn an_untrusted_clock_sends_nothing() {
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    let mut machine = Fake::new(Rc::clone(&partition), vec![joins(&cas, Role::Worker)]);
    machine.clock = Err(ClockWait::Unsynchronized);
    assert_eq!(go(&disk, &mut machine), Exit::Retry);
    assert_eq!(machine.connects, 0);
    assert!(machine.said("waiting for the clock"));
    assert_eq!(disk.file(FAILED), None);
    assert_eq!(disk.file(KEYS), None);
    assert!(!partition.zero());
}

#[test]
fn an_unreachable_issuer_is_retried() {
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    let mut machine = Fake::new(Rc::clone(&partition), Vec::new());
    assert_eq!(go(&disk, &mut machine), Exit::Retry);
    assert_eq!(machine.connects, 1);
    assert!(machine.said("no connection to the issuer"));
    assert_eq!(disk.file(FAILED), None);
    assert!(!partition.zero());
}

#[test]
fn a_retry_waits_out_the_delay_within_the_run() {
    for (elapsed, waited) in [(5, 30), (250, 20), (300, 0)] {
        let cas = Cas::new();
        let disk = Disk::default();
        let refused = Issuer::new(vec![Step::Give(Message::Refused(Refusal::Retry(
            Duration::from_secs(30),
        )))]);
        let mut machine = Fake::new(written(&cas), vec![refused]);
        machine.elapsed = Duration::from_secs(elapsed);
        assert_eq!(go(&disk, &mut machine), Exit::Retry);
        assert_eq!(machine.waited, vec![Duration::from_secs(waited)]);
        assert_eq!(disk.file(FAILED), None);
    }
}

#[test]
fn a_core_join_shows_its_own_fingerprint_and_is_retried() {
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    let held = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        Step::Answer(Box::new(|p| Message::AwaitingApproval {
            fingerprint: fingerprint_of(p),
        })),
    ]);
    let mut machine = Fake::new(Rc::clone(&partition), vec![held]);
    assert_eq!(go(&disk, &mut machine), Exit::Retry);
    let keys = KeySet::decode(&disk.file(KEYS).unwrap()).unwrap();
    let shown = keys::show_fingerprint(&keys.fingerprint());
    assert!(machine.said(&format!("key fingerprint {shown}")));
    // The same line, for the init to show on the console.
    assert_eq!(
        disk.file(FINGERPRINT),
        Some(format!("{shown}\n").into_bytes())
    );
    assert!(!partition.zero());

    // Approved: the next run proves the same keys and joins.
    let mut machine = Fake::new(Rc::clone(&partition), vec![joins(&cas, Role::Core)]);
    assert_eq!(go(&disk, &mut machine), Exit::Done);
    assert_eq!(disk.file(ROLE), Some(b"core\n".to_vec()));
    assert_eq!(disk.file(FINGERPRINT), None);
}

#[test]
fn a_refused_token_fails_for_good() {
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    let refused = Issuer::new(vec![
        hello(),
        Step::Give(Message::Refused(Refusal::TokenRefused)),
    ]);
    let mut machine = Fake::new(Rc::clone(&partition), vec![refused]);
    assert_eq!(go(&disk, &mut machine), Exit::Permanent);
    let mut line = Reason::TokenRefused.line().to_owned();
    line.push('\n');
    assert_eq!(disk.file(FAILED), Some(line.into_bytes()));
    assert!(!partition.zero(), "a failed join leaves the config");

    // The next run contacts nothing.
    let mut machine = Fake::new(partition, vec![joins(&cas, Role::Worker)]);
    assert_eq!(go(&disk, &mut machine), Exit::Permanent);
    assert_eq!(machine.connects, 0);
}

#[test]
fn the_build_time_is_the_epoch_or_the_floor() {
    assert_eq!(parse_epoch("1797379200"), Some(1_797_379_200));
    for bad in ["", "-1", "1e9", " 1", "1 ", "18446744073709551616"] {
        assert_eq!(parse_epoch(bad), None, "{bad:?}");
    }
    assert_eq!(build_time(None), BUILD_FLOOR);
    assert_eq!(build_time(Some("0")), BUILD_FLOOR);
    assert_eq!(build_time(Some("1797379200")), 1_797_379_200);
    assert!(epoch_valid(None) && epoch_valid(Some("5")) && !epoch_valid(Some("x")));
    assert!(BUILD_TIME.as_secs() >= BUILD_FLOOR);
}

fn args(list: &[&str]) -> Result<Args, ArgsError> {
    Args::parse(list.iter().map(OsString::from))
}

#[test]
fn the_arguments_are_read_strictly() {
    let good = Args {
        data: PathBuf::from("/var/lib/ninelives"),
        join_env: vec!["FELIX_BROKERS".to_owned(), "FELIXD_NODE_ID".to_owned()],
    };
    let flags = [
        "--data",
        "/var/lib/ninelives",
        "--join-env",
        "FELIX_BROKERS,FELIXD_NODE_ID",
    ];
    assert_eq!(args(&flags), Ok(good));
    assert!(args(&[flags[2], flags[3], flags[0], flags[1]]).is_ok());
    // No service takes values from the join: no list.
    assert_eq!(
        args(&["--data", "/d"]),
        Ok(Args {
            data: PathBuf::from("/d"),
            join_env: Vec::new(),
        })
    );
    let refused: &[&[&str]] = &[
        &[],
        &["--join-env", "A"],
        &["--data", "relative", "--join-env", "A"],
        &["--data", "/d", "--join-env", ""],
        &["--data", "/d", "--join-env", "A,,B"],
        &["--data", "/d", "--join-env", "A,a"],
        &["--data", "/d", "--join-env", "A,A"],
        &["--data", "/d", "--join-env", "A", "--data", "/e"],
        &["--data", "/d", "--join-env", "A", "--verbose"],
        &["--data", "/d", "--join-env"],
    ];
    for list in refused {
        assert!(args(list).is_err(), "{list:?}");
    }
    let many = (0..=MAX_JOIN_ENV)
        .map(|i| format!("N{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(args(&["--data", "/d", "--join-env", &many]).is_err());
}

#[test]
fn a_machine_with_a_tpm_waits_for_an_older_issuer_and_joins_once_it_is_upgraded() {
    let cas = Cas::new();
    let partition = written(&cas);
    let disk = Disk::default();
    let older = Issuer::new(vec![
        hello(),
        Step::Give(Message::Refused(Refusal::BadRequest)),
    ]);
    let mut machine = Fake::new(Rc::clone(&partition), vec![older]);
    machine.tpm = true;
    assert_eq!(go(&disk, &mut machine), Exit::Retry);
    assert!(machine.said("upgrade the issuer; the token is unspent"));
    assert_eq!(machine.waited, [exchange::OLDER_ISSUER_RETRY]);
    // Nothing is failed or used up: the config is still there.
    assert_eq!(disk.file(FAILED), None);
    assert!(!partition.zero());

    // The upgraded issuer answers version 2 without asking for evidence,
    // since this token holds no EK pin. The init's next run is a new
    // process.
    let mut machine = Fake::new(Rc::clone(&partition), vec![joins(&cas, Role::Worker)]);
    machine.tpm = true;
    assert_eq!(go(&disk, &mut machine), Exit::Done);
    assert!(partition.zero());
}
