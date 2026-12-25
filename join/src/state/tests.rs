//! Steps 1 to 3 and 10 to 12 against an in-memory `$DATA` and partition that
//! can crash after any number of changes.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use super::*;
use crate::config::PARTITION_SIZE;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    File(Vec<u8>, u32),
    Dir(u32),
}

/// `$DATA` as the init leaves it, and the config partition, in one place so
/// the order of every change across both can be checked.
struct World {
    entries: RefCell<BTreeMap<String, Entry>>,
    partition: RefCell<Vec<u8>>,
    /// Every change, in order.
    log: RefCell<Vec<String>>,
    /// Changes left before a crash; `None` never crashes.
    budget: Cell<Option<usize>>,
    /// The next change fails with this kind, once.
    fail_next: Cell<Option<io::ErrorKind>>,
}

impl World {
    fn new() -> Self {
        let w = Self {
            entries: RefCell::new(BTreeMap::new()),
            partition: RefCell::new(vec![0x5a; PARTITION_SIZE]),
            log: RefCell::new(Vec::new()),
            budget: Cell::new(None),
            fail_next: Cell::new(None),
        };
        for d in [
            "join",
            "credentials",
            "credentials/felixd",
            "credentials/broker",
            "trust",
            "tpm",
        ] {
            w.put(d, Entry::Dir(0o755));
        }
        w
    }

    fn put(&self, path: &str, entry: Entry) {
        self.entries.borrow_mut().insert(path.to_owned(), entry);
    }

    fn file(&self, path: &str, bytes: &[u8]) {
        self.put(path, Entry::File(bytes.to_vec(), 0o600));
    }

    fn get(&self, path: &str) -> Option<Entry> {
        self.entries.borrow().get(path).cloned()
    }

    fn has(&self, path: &str) -> bool {
        self.entries.borrow().contains_key(path)
    }

    fn log(&self) -> Vec<String> {
        self.log.borrow().clone()
    }

    fn zeroed(&self) -> bool {
        self.partition.borrow().iter().all(|&b| b == 0)
    }

    /// Every change goes through here: it may crash, fail once, or go ahead.
    fn change(&self, what: String) -> io::Result<()> {
        if let Some(kind) = self.fail_next.take() {
            return Err(io::Error::new(kind, "injected"));
        }
        match self.budget.get() {
            Some(0) => return Err(io::Error::other("crashed")),
            Some(n) => self.budget.set(Some(n - 1)),
            None => {}
        }
        self.log.borrow_mut().push(what);
        Ok(())
    }

    fn parent_is_dir(&self, path: &str) -> bool {
        match path.rsplit_once('/') {
            Some((parent, _)) => matches!(self.get(parent), Some(Entry::Dir(_))),
            None => true,
        }
    }
}

impl Data for World {
    fn exists(&self, path: &str) -> io::Result<bool> {
        check_path(path).unwrap();
        Ok(self.has(path))
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.get(path) {
            Some(Entry::File(b, _)) if b.len() <= limit => Ok(Zeroizing::new(b)),
            Some(Entry::File(..)) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            Some(Entry::Dir(_)) => Err(io::Error::from(io::ErrorKind::IsADirectory)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        check_path(path).unwrap();
        if !self.parent_is_dir(path) {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        if matches!(self.get(path), Some(Entry::Dir(_))) {
            return Err(io::Error::from(io::ErrorKind::IsADirectory));
        }
        self.change(format!("write {path}"))?;
        self.put(path, Entry::File(bytes.to_vec(), mode));
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        check_path(path).unwrap();
        match self.get(path) {
            None => Ok(()),
            Some(Entry::Dir(_)) => Err(io::Error::from(io::ErrorKind::IsADirectory)),
            Some(Entry::File(..)) => {
                self.change(format!("remove {path}"))?;
                self.entries.borrow_mut().remove(path);
                Ok(())
            }
        }
    }

    fn make_dir(&self, path: &str, mode: u32) -> io::Result<()> {
        check_path(path).unwrap();
        match self.get(path) {
            Some(Entry::Dir(_)) => Ok(()),
            Some(Entry::File(..)) => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
            None => {
                self.change(format!("mkdir {path}"))?;
                self.put(path, Entry::Dir(mode));
                Ok(())
            }
        }
    }

    fn remove_dir(&self, path: &str) -> io::Result<()> {
        check_path(path).unwrap();
        if !self.has(path) {
            return Ok(());
        }
        let prefix = format!("{path}/");
        if self.entries.borrow().keys().any(|k| k.starts_with(&prefix)) {
            return Err(io::Error::from(io::ErrorKind::DirectoryNotEmpty));
        }
        self.change(format!("rmdir {path}"))?;
        self.entries.borrow_mut().remove(path);
        Ok(())
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        check_path(path).unwrap();
        match self.get(path) {
            Some(Entry::Dir(_)) => {}
            Some(Entry::File(..)) => return Err(io::Error::from(io::ErrorKind::NotADirectory)),
            None => return Err(io::Error::from(io::ErrorKind::NotFound)),
        }
        let prefix = format!("{path}/");
        Ok(self
            .entries
            .borrow()
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter(|rest| !rest.contains('/'))
            .map(str::to_owned)
            .collect())
    }

    fn sync(&self) -> io::Result<()> {
        self.change("syncfs".to_owned())
    }
}

impl Device for World {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let p = self.partition.borrow();
        let start = usize::try_from(offset).unwrap().min(p.len());
        let n = buf.len().min(p.len() - start);
        buf[..n].copy_from_slice(&p[start..start + n]);
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        self.change(format!("pwrite {offset}"))?;
        let mut p = self.partition.borrow_mut();
        let start = usize::try_from(offset).unwrap();
        let n = buf.len().min(p.len().saturating_sub(start));
        p[start..start + n].copy_from_slice(&buf[..n]);
        Ok(n)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.change("fdatasync".to_owned())
    }
}

/// A machine that has saved the answer and installed its credentials
/// (through step 9), ready for steps 10 to 12.
fn installed() -> World {
    let w = World::new();
    w.put(PENDING, Entry::Dir(MODE_PENDING_DIR));
    w.file(KEYS, b"private keys");
    w.file(ISSUERS, b"NINELIVES_ISSUERS=10.0.0.2:7443\n");
    w.file(ISSUER_ROOT, b"the issuer root");
    w.file(ISSUED, b"the answer");
    w.file("credentials/felixd/client.pem", b"cert");
    w.file("credentials/felixd/client.key", b"key");
    w.file("trust/cluster.pem", b"root");
    w.file(ENV, b"FELIX_BROKERS=a\n");
    w
}

fn finish_on(w: &World, partition: bool) -> Result<(), Stop> {
    finish(w, partition.then_some(w), Role::Core)
}

#[test]
fn a_failed_marker_stops_the_run_and_writes_nothing() {
    let w = installed();
    w.file(FAILED, b"earlier reason\n");
    assert_eq!(start(&w), Err(Stop::Failed));
    assert_eq!(stop(&w, Stop::Failed), Exit::Permanent);
    assert!(w.log().is_empty());
    assert_eq!(
        w.get(FAILED),
        Some(Entry::File(b"earlier reason\n".to_vec(), 0o600))
    );
}

#[test]
fn a_saved_answer_resumes_without_the_config() {
    let w = installed();
    w.partition.borrow_mut().fill(0);
    assert_eq!(start(&w), Ok(Start::Resume));
}

#[test]
fn a_clean_disk_starts_fresh() {
    let w = World::new();
    assert_eq!(start(&w), Ok(Start::Fresh { keys: false }));
    w.put(PENDING, Entry::Dir(MODE_PENDING_DIR));
    assert_eq!(start(&w), Ok(Start::Fresh { keys: false }));
    w.file(KEYS, b"k");
    assert_eq!(start(&w), Ok(Start::Fresh { keys: true }));
    assert!(w.log().is_empty());
}

#[test]
fn files_written_from_an_answer_with_no_answer_are_foreign() {
    for path in [
        "credentials/felixd/client.pem",
        "credentials/broker/.hidden",
        "trust/issuer.pem",
        ENV,
    ] {
        let w = World::new();
        w.file(path, b"x");
        assert_eq!(
            start(&w),
            Err(Stop::Permanent(Reason::ForeignFiles)),
            "{path}"
        );
    }
    // A role file is never there when the join runs; the init does not
    // start it then. It is not the join's to judge.
    let w = World::new();
    w.put("credentials/felixd/sub", Entry::Dir(0o700));
    assert_eq!(start(&w), Err(Stop::Permanent(Reason::ForeignFiles)));
}

#[test]
fn a_credential_directory_with_a_strange_name_is_refused() {
    for name in [".x", "Felix", "a b", "x\n"] {
        let w = World::new();
        w.put(&format!("credentials/{name}"), Entry::Dir(0o755));
        assert_eq!(
            start(&w),
            Err(Stop::Permanent(Reason::UnexpectedEntry)),
            "{name:?}"
        );
    }
}

#[test]
fn missing_directories_are_permanent() {
    let w = World::new();
    w.entries.borrow_mut().remove(TRUST);
    assert_eq!(start(&w), Err(Stop::Permanent(Reason::Filesystem)));
}

#[test]
fn a_permanent_failure_writes_its_line_and_every_later_run_stops_at_step_one() {
    let w = World::new();
    w.file(ENV, b"x");
    let s = start(&w).unwrap_err();
    assert_eq!(stop(&w, s), Exit::Permanent);
    let line = format!("{}\n", Reason::ForeignFiles.line());
    assert_eq!(
        w.get(FAILED),
        Some(Entry::File(line.into_bytes(), MODE_SHARED))
    );
    assert_eq!(w.log(), ["write join/failed", "syncfs"]);
    assert_eq!(start(&w), Err(Stop::Failed));
}

#[test]
fn a_marker_the_disk_refuses_still_exits_permanently() {
    let w = World::new();
    w.fail_next.set(Some(io::ErrorKind::StorageFull));
    assert_eq!(
        stop(&w, Stop::Permanent(Reason::Filesystem)),
        Exit::Permanent
    );
    assert!(!w.has(FAILED));
}

#[test]
fn a_retry_writes_nothing() {
    let w = World::new();
    assert_eq!(stop(&w, Stop::Retry), Exit::Retry);
    assert!(w.log().is_empty());
}

#[test]
fn exit_codes_are_the_documented_ones() {
    assert_eq!(Exit::Done.code(), 0);
    assert_eq!(Exit::Retry.code(), 75);
    assert_eq!(Exit::Permanent.code(), 78);
}

#[test]
fn every_reason_is_one_short_line() {
    for r in [
        Reason::ForeignFiles,
        Reason::UnexpectedEntry,
        Reason::Filesystem,
        Reason::PartitionSize,
        Reason::SavedKeys,
        Reason::Protocol,
        Reason::IssuerClock,
        Reason::Roots,
        Reason::Certificates,
        Reason::Values,
        Reason::TokenRefused,
        Reason::BadRequest,
        Reason::Fingerprint,
        Reason::SavedAnswer,
        Reason::InstalledKeys,
        Reason::ConfigUnreadable,
        Reason::ConfigEmpty,
        Reason::ConfigInvalid,
    ] {
        let l = r.line();
        assert!(!l.is_empty() && l.len() < 120);
        assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{l}");
    }
}

#[test]
fn finishing_runs_steps_ten_to_twelve_in_order() {
    let w = installed();
    finish_on(&w, true).unwrap();
    let log = w.log();
    let at = |what: &str| log.iter().position(|l| l == what).unwrap();
    assert_eq!(log.first().map(String::as_str), Some("syncfs"));
    assert_eq!(at("remove join/pending/keys"), 1);
    let first_pwrite = log.iter().position(|l| l.starts_with("pwrite")).unwrap();
    assert!(first_pwrite > 1);
    let fdatasync = at("fdatasync");
    let role = at("write join/role");
    assert!(fdatasync < role);
    assert_eq!(log[role - 1], "syncfs");
    assert_eq!(
        &log[role + 1..],
        [
            "remove join/pending/issuers",
            "remove join/pending/issuer-root",
            "remove join/pending/issued",
            "rmdir join/pending"
        ]
    );

    assert!(w.zeroed());
    assert!(!w.has(KEYS) && !w.has(ISSUED) && !w.has(PENDING));
    assert!(!w.has(ISSUERS) && !w.has(ISSUER_ROOT));
    assert_eq!(
        w.get(ROLE),
        Some(Entry::File(b"core\n".to_vec(), MODE_SHARED))
    );
    // What step 9 installed stays.
    assert!(w.has("credentials/felixd/client.key") && w.has(ENV));
}

#[test]
fn a_cloud_image_has_no_partition_to_zero() {
    let w = installed();
    finish_on(&w, false).unwrap();
    assert!(!w.zeroed());
    assert!(w.log().iter().all(|l| !l.starts_with("pwrite")));
    assert!(w.has(ROLE));
}

#[test]
fn a_partition_of_the_wrong_size_fails_permanently_with_no_role() {
    let w = installed();
    w.partition.borrow_mut().truncate(PARTITION_SIZE - 512);
    assert_eq!(
        finish_on(&w, true),
        Err(Stop::Permanent(Reason::PartitionSize))
    );
    assert!(!w.has(ROLE));
}

#[test]
fn a_full_disk_while_finishing_is_retried_with_no_role() {
    let w = installed();
    w.fail_next.set(Some(io::ErrorKind::StorageFull));
    assert_eq!(finish_on(&w, true), Err(Stop::Retry));
    assert!(!w.has(ROLE));
    // And the next run resumes and finishes.
    assert_eq!(start(&w), Ok(Start::Resume));
    finish_on(&w, true).unwrap();
    assert!(w.has(ROLE));
}

#[test]
fn a_crash_after_any_change_is_resumed_and_the_role_comes_last() {
    let total = {
        let w = installed();
        finish_on(&w, true).unwrap();
        w.log().len()
    };
    assert!(total > 20, "{total}");
    for crash_after in 0..total {
        let w = installed();
        w.budget.set(Some(crash_after));
        let finished = finish_on(&w, true);
        w.budget.set(None);
        if w.has(ROLE) {
            // Past the role, only the best-effort removals are left.
            assert!(finished.is_ok(), "crash after {crash_after}");
            // The init never starts the join again; what it left must be
            // complete apart from the saved answer.
            assert!(!w.has(KEYS) && w.zeroed(), "crash after {crash_after}");
            continue;
        }
        assert!(finished.is_err(), "crash after {crash_after}");
        // The role is not there, so the init runs the join again.
        assert_eq!(start(&w), Ok(Start::Resume), "crash after {crash_after}");
        finish_on(&w, true).unwrap();
        assert!(w.has(ROLE) && !w.has(KEYS) && !w.has(PENDING) && w.zeroed());
    }
}

#[test]
fn the_role_waits_for_the_keys_to_go_and_the_partition_to_be_zero() {
    // J7 and J10: whenever the role is on disk, keys are gone and the
    // partition is zero, at every point of a run.
    for crash_after in 0..40 {
        let w = installed();
        w.budget.set(Some(crash_after));
        let _ = finish_on(&w, true);
        if w.has(ROLE) {
            assert!(!w.has(KEYS) && w.zeroed());
        }
    }
}

#[test]
fn errors_are_sorted_into_retry_and_permanent() {
    use io::ErrorKind as K;
    for k in [
        K::StorageFull,
        K::QuotaExceeded,
        K::Interrupted,
        K::ResourceBusy,
    ] {
        assert_eq!(classify(&io::Error::from(k)), Stop::Retry, "{k:?}");
    }
    assert_eq!(classify(&io::Error::from_raw_os_error(5)), Stop::Retry);
    // ELOOP: a link where the join writes.
    assert_eq!(
        classify(&io::Error::from_raw_os_error(40)),
        Stop::Permanent(Reason::Filesystem)
    );
    for k in [
        K::PermissionDenied,
        K::NotFound,
        K::NotADirectory,
        K::CrossesDevices,
        K::Other,
    ] {
        assert_eq!(
            classify(&io::Error::from(k)),
            Stop::Permanent(Reason::Filesystem),
            "{k:?}"
        );
    }
}

#[test]
fn paths_are_lowercase_names_beneath_data() {
    for ok in [FAILED, PENDING, KEYS, ISSUED, ENV, ROLE, CREDENTIALS, TRUST] {
        check_path(ok).unwrap();
    }
    check_path("credentials/core-dev_1/tls.pem").unwrap();
    for bad in [
        "",
        "/join",
        "join/",
        "join//role",
        "../join",
        "join/..",
        "join/.role.tmp",
        ".",
        "Join",
        "join/r\u{e9}le",
        "a/b/c/d/e/f/g/h/i",
        &"x".repeat(65),
    ] {
        assert_eq!(check_path(bad), Err(BadPath), "{bad:?}");
    }
}

#[test]
fn roles_are_the_init_s_names() {
    for (name, role) in [
        ("core", Role::Core),
        ("storage", Role::Storage),
        ("worker", Role::Worker),
    ] {
        assert_eq!(Role::from_name(name), Some(role));
        assert_eq!(role.name(), name);
    }
    assert_eq!(Role::from_name("core-dev"), None);
    assert_eq!(Role::from_name("Core"), None);
}

#[test]
fn finishing_drops_the_ak_and_hands_the_cluster_key_to_nl_tpm() {
    let w = installed();
    w.file(crate::attest::AK, b"ak");
    w.file(crate::attest::CLUSTER_KEY, b"cluster key");
    finish_on(&w, true).unwrap();
    assert!(!w.has(crate::attest::AK));
    assert!(!w.has(crate::attest::CLUSTER_KEY));
    assert_eq!(
        w.get(crate::attest::TPM_KEY),
        Some(Entry::File(b"cluster key".to_vec(), 0o440))
    );
    assert!(w.has(ROLE));
    // The key is in place, on disk, before anything is removed.
    let log = w.log();
    let moved = log
        .iter()
        .position(|l| l == "write tpm/cluster-key")
        .unwrap();
    let first_removal = log.iter().position(|l| l.starts_with("remove ")).unwrap();
    assert!(moved < first_removal, "{log:?}");
    assert_eq!(
        log.get(moved + 1).map(String::as_str),
        Some("syncfs"),
        "{log:?}"
    );
}

/// A run stopped anywhere in finishing, run again, ends with the cluster
/// key in `tpm/` and nowhere else.
#[test]
fn a_crash_while_finishing_never_loses_the_cluster_key() {
    for budget in 0..8 {
        let w = installed();
        w.file(crate::attest::AK, b"ak");
        w.file(crate::attest::CLUSTER_KEY, b"cluster key");
        w.budget.set(Some(budget));
        let _ = finish_on(&w, true);
        assert!(
            w.has(crate::attest::CLUSTER_KEY) || w.has(crate::attest::TPM_KEY),
            "budget {budget}"
        );
        w.budget.set(None);
        finish_on(&w, true).unwrap();
        assert!(!w.has(crate::attest::CLUSTER_KEY), "budget {budget}");
        assert_eq!(
            w.get(crate::attest::TPM_KEY),
            Some(Entry::File(b"cluster key".to_vec(), 0o440)),
            "budget {budget}"
        );
    }
}

/// A join without attestation has no cluster key, and leaves `tpm/` empty.
#[test]
fn finishing_without_a_cluster_key_writes_none() {
    let w = installed();
    finish_on(&w, true).unwrap();
    assert!(!w.has(crate::attest::TPM_KEY));
}
