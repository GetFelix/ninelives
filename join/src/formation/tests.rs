//! The request, Felix's answers and whole runs, against a disk in memory
//! and a fake control plane.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

use super::*;

/// `$DATA` in memory, with each file's mode.
#[derive(Default)]
struct Disk {
    files: RefCell<BTreeMap<String, (Vec<u8>, u32)>>,
    /// A path whose write fails, with this kind.
    fail: Option<(&'static str, io::ErrorKind)>,
}

impl Disk {
    fn with_seed() -> Self {
        let disk = Self::default();
        disk.put(SEED, SEED_JSON);
        disk
    }
    fn put(&self, path: &str, bytes: &[u8]) {
        self.files
            .borrow_mut()
            .insert(path.to_owned(), (bytes.to_vec(), 0o640));
    }
    fn file(&self, path: &str) -> Option<(Vec<u8>, u32)> {
        self.files.borrow().get(path).cloned()
    }
}

impl Data for Disk {
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.files.borrow().contains_key(path))
    }
    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.files.borrow().get(path) {
            Some((b, _)) if b.len() <= limit => Ok(Zeroizing::new(b.clone())),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        crate::state::check_path(path).unwrap();
        if let Some((p, kind)) = self.fail
            && p == path
        {
            return Err(io::Error::from(kind));
        }
        self.files
            .borrow_mut()
            .insert(path.to_owned(), (bytes.to_vec(), mode));
        Ok(())
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.files.borrow_mut().remove(path);
        Ok(())
    }
    fn make_dir(&self, _: &str, _: u32) -> io::Result<()> {
        Ok(())
    }
    fn remove_dir(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
    fn list(&self, _: &str) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

/// The control plane's bootstrap listener: one scripted answer per call,
/// the last one repeated. Time passes only in `wait`, and a call takes
/// `call_takes`.
struct Fake {
    answers: VecDeque<io::Result<Vec<u8>>>,
    requests: Vec<Vec<u8>>,
    now: Duration,
    call_takes: Duration,
    lines: Vec<String>,
}

impl Fake {
    fn new(answers: Vec<io::Result<Vec<u8>>>) -> Self {
        Self {
            answers: answers.into(),
            requests: Vec::new(),
            now: Duration::ZERO,
            call_takes: Duration::ZERO,
            lines: Vec::new(),
        }
    }
}

impl Machine for Fake {
    fn call(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        self.requests.push(request.to_vec());
        self.now += self.call_takes;
        if self.answers.len() > 1 {
            self.answers.pop_front().unwrap()
        } else {
            match self.answers.front().unwrap() {
                Ok(a) => Ok(a.clone()),
                Err(e) => Err(io::Error::from(e.kind())),
            }
        }
    }
    fn wait(&mut self, delay: Duration) {
        self.now += delay;
    }
    fn elapsed(&self) -> Duration {
        self.now
    }
    fn say(&mut self, line: &str) {
        self.lines.push(line.to_owned());
    }
}

const SEED_JSON: &[u8] = br#"{"display_name":"lab","idp_issuers":[],"initial_admin_principals":["group:issuer.lab#operators"]}"#;
const TENANT: &str = "lab";

fn token() -> String {
    "0f".repeat(32)
}

fn founder() -> Settings {
    Settings {
        tenant: TENANT.to_owned(),
        token: Some(Zeroizing::new(token())),
        state: Some("new".to_owned()),
        listener: Listener::On,
    }
}

/// [`founder`], for a cluster provisioned with the listener off.
fn founder_off() -> Settings {
    Settings {
        listener: Listener::Off,
        ..founder()
    }
}

fn answer(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn ok() -> io::Result<Vec<u8>> {
    Ok(answer(
        "200 OK",
        r#"{"tenant_id":"lab","kid":"k1","jwks_url":"/v1/tenants/lab/.well-known/jwks.json","status":"initialized"}"#,
    ))
}

fn conflict() -> io::Result<Vec<u8>> {
    Ok(answer(
        "409 Conflict",
        r#"{"code":"already_initialized","message":"tenant already initialized","request_id":null}"#,
    ))
}

fn unavailable() -> io::Result<Vec<u8>> {
    Ok(answer(
        "503 Service Unavailable",
        r#"{"code":"unavailable","message":"no raft leader or quorum committed the write in time","request_id":null}"#,
    ))
}

fn refused() -> io::Result<Vec<u8>> {
    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
}

#[test]
fn the_request_is_felix_s_bootstrap_call_with_the_seed_verbatim() {
    let request = initialize_request(TENANT, &token(), SEED_JSON).unwrap();
    let text = String::from_utf8(request.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert_eq!(body.as_bytes(), SEED_JSON);
    let lines: Vec<&str> = head.split("\r\n").collect();
    assert_eq!(
        lines,
        [
            "POST /internal/bootstrap/tenants/lab/initialize HTTP/1.1",
            "Host: 127.0.0.1:9095",
            "Connection: close",
            "Content-Type: application/json",
            &format!("Content-Length: {}", SEED_JSON.len()),
            &format!("X-Felix-Bootstrap-Token: {}", token()),
        ]
    );
}

#[test]
fn nothing_is_sent_for_a_bad_tenant_token_or_seed() {
    for tenant in [
        "",
        "Lab",
        "lab/../x",
        "lab x",
        "lab\r\nX: y",
        &"a".repeat(64),
    ] {
        assert_eq!(
            initialize_request(tenant, &token(), SEED_JSON).map(|_| ()),
            Err(Refused::Tenant),
            "{tenant:?}"
        );
    }
    for t in [
        String::new(),
        "0f".repeat(31),
        "0f".repeat(33),
        "0F".repeat(32),
        format!("{}\r\n", "0f".repeat(31)),
        format!("{}zz", "0f".repeat(31)),
    ] {
        assert_eq!(
            initialize_request(TENANT, &t, SEED_JSON).map(|_| ()),
            Err(Refused::Token),
            "{t:?}"
        );
    }
    let long = [b"{".as_slice(), &vec![b' '; wire::MAX_SEED], b"}"].concat();
    for seed in [
        b"".as_slice(),
        b"[]",
        b"{\"a\":1}\n",
        b"{\"a\":\"\x01\"}",
        "{\"a\":\"é\"}".as_bytes(),
        &long,
    ] {
        assert_eq!(
            initialize_request(TENANT, &token(), seed).map(|_| ()),
            Err(Refused::Seed),
            "{seed:?}"
        );
    }
}

#[test]
fn answers_are_read_by_status_and_code() {
    assert_eq!(read_answer(&ok().unwrap()), Answer::Initialized);
    assert_eq!(
        read_answer(&conflict().unwrap()),
        Answer::AlreadyInitialized
    );
    // A 409 with another code is not taken to mean the tenant exists.
    let other = answer("409 Conflict", r#"{"code":"conflict","message":"x"}"#);
    assert!(matches!(read_answer(&other), Answer::Retry(_)));
    let garbled = answer("409 Conflict", "already_initialized");
    assert!(matches!(read_answer(&garbled), Answer::Retry(_)));
    // No leader, not committed in time, an internal error: again.
    for status in [
        "503 Service Unavailable",
        "500 Internal Server Error",
        "421 Misdirected Request",
        "429 Too Many",
    ] {
        let a = answer(status, r#"{"code":"x","message":"y"}"#);
        assert!(matches!(read_answer(&a), Answer::Retry(_)), "{status}");
    }
    // A wrong token, a wrong seed, no bootstrap listener: never again.
    for status in [
        "400 Bad Request",
        "401 Unauthorized",
        "404 Not Found",
        "405 Method Not Allowed",
        "415 Unsupported Media Type",
        "422 Unprocessable Entity",
    ] {
        let a = answer(status, r#"{"code":"x","message":"y"}"#);
        match read_answer(&a) {
            Answer::Permanent(why) => assert!(why.contains(&status[..3]), "{why}"),
            other => panic!("{status}: {other:?}"),
        }
    }
    // An answer that does not read is retried.
    for bad in [b"".as_slice(), b"HTTP/1.1 200 OK\r\n\r\n", b"garbage"] {
        assert!(matches!(read_answer(bad), Answer::Retry(_)));
    }
}

#[test]
fn a_founder_makes_the_tenant_and_records_it() {
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert_eq!(cp.requests.len(), 1);
    assert!(cp.requests[0].ends_with(SEED_JSON));
    assert_eq!(
        disk.file(FORMED),
        Some((b"made the cluster tenant\n".to_vec(), 0o600))
    );
    // Every later start does nothing, and contacts nothing.
    let mut cp = Fake::new(vec![refused()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert!(cp.requests.is_empty());
}

#[test]
fn the_other_founders_get_409_and_record_it_too() {
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![conflict()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert_eq!(
        disk.file(FORMED).unwrap().0,
        b"the cluster tenant exists already\n"
    );
}

#[test]
fn it_waits_for_its_control_plane_and_a_leader_then_forms() {
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![
        refused(),
        refused(),
        unavailable(),
        unavailable(),
        unavailable(),
        ok(),
    ]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert_eq!(cp.requests.len(), 6);
    assert_eq!(cp.now, RETRY_EVERY * 5);
    // Each reason is said once while it lasts.
    let waiting: Vec<_> = cp
        .lines
        .iter()
        .filter(|l| l.starts_with("waiting: "))
        .collect();
    assert_eq!(waiting.len(), 2, "{:?}", cp.lines);
    assert!(disk.exists(FORMED).unwrap());
}

#[test]
fn a_lost_answer_is_settled_by_the_409_of_the_next_call() {
    // The first call committed, but its answer timed out.
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![
        Err(io::Error::from(io::ErrorKind::TimedOut)),
        conflict(),
    ]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert_eq!(cp.requests.len(), 2);
}

#[test]
fn a_run_ends_with_75_within_its_budget() {
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![unavailable()]);
    cp.call_takes = Duration::from_secs(1);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Retry);
    // The last call could have taken CALL_MAX and still ended in time.
    assert!(
        cp.now - cp.call_takes + CALL_MAX <= RUN_BUDGET,
        "{:?}",
        cp.now
    );
    assert!(cp.requests.len() > 30, "{}", cp.requests.len());
    assert!(!disk.exists(FORMED).unwrap());
    assert_eq!(
        cp.lines.last().unwrap(),
        "no tenant yet; to be started again"
    );
}

#[test]
fn a_permanent_answer_ends_with_78_and_records_nothing() {
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![Ok(answer(
        "401 Unauthorized",
        r#"{"code":"unauthorized","message":"invalid bootstrap token"}"#,
    ))]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Permanent);
    assert_eq!(cp.requests.len(), 1);
    assert!(!disk.exists(FORMED).unwrap());
    // The token is in no line.
    assert!(cp.lines.iter().all(|l| !l.contains(&token())));
}

#[test]
fn a_member_joined_after_formation_has_nothing_to_do() {
    let disk = Disk::default();
    let mut settings = founder();
    settings.state = Some("existing".to_owned());
    settings.token = Some(Zeroizing::new(token()));
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &settings, &mut cp), Exit::Done);
    assert!(cp.requests.is_empty());
    assert!(!disk.exists(FORMED).unwrap());
}

#[test]
fn the_join_s_files_must_agree() {
    // A founder without its seed.
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&Disk::default(), &founder(), &mut cp), Exit::Permanent);
    // No Raft state at all.
    let mut s = founder();
    s.state = None;
    assert_eq!(run(&Disk::default(), &s, &mut cp), Exit::Permanent);
    // A seed on a member that is not founding, or with no state.
    for state in [Some("existing"), None, Some("NEW")] {
        let mut s = founder();
        s.state = state.map(str::to_owned);
        assert_eq!(run(&Disk::with_seed(), &s, &mut cp), Exit::Permanent);
    }
    // A seed and no token.
    let mut s = founder();
    s.token = None;
    assert_eq!(run(&Disk::with_seed(), &s, &mut cp), Exit::Permanent);
    // A seed this does not send.
    let disk = Disk::default();
    disk.put(SEED, b"not json");
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Permanent);
    assert!(cp.requests.is_empty());
}

#[test]
fn a_full_disk_after_the_tenant_is_made_is_retried() {
    let mut disk = Disk::with_seed();
    disk.fail = Some((FORMED, io::ErrorKind::StorageFull));
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Retry);
    // The next start gets 409, and records it.
    disk.fail = None;
    let mut cp = Fake::new(vec![conflict()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    // A disk not as the init left it is not retried.
    let mut disk = Disk::with_seed();
    disk.fail = Some((FORMED, io::ErrorKind::PermissionDenied));
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Permanent);
}

#[test]
fn settings_come_from_the_join_s_names() {
    let env: BTreeMap<&str, &str> = [
        ("FELIX_AUTH_TENANT", "lab"),
        ("FELIX_BOOTSTRAP_TOKEN", "deadbeef"),
        ("FELIX_RAFT_INITIAL_CLUSTER_STATE", "new"),
    ]
    .into();
    let s = Settings::from_env(|n| env.get(n).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(s.tenant, "lab");
    assert_eq!(s.token.as_deref().map(String::as_str), Some("deadbeef"));
    assert_eq!(s.state.as_deref(), Some("new"));
    // Absent is on.
    assert_eq!(s.listener, Listener::On);
    assert!(!format!("{s:?}").contains("deadbeef"));
    assert!(Settings::from_env(|_| None).is_err());
    let with = |value: &str| {
        let mut env = env.clone();
        env.insert("NINELIVES_BOOTSTRAP_LISTENER", value);
        Settings::from_env(|n| env.get(n).map(|v| (*v).to_owned())).map(|s| s.listener)
    };
    assert_eq!(with("on"), Ok(Listener::On));
    assert_eq!(with("off"), Ok(Listener::Off));
    for bad in ["", "OFF", "no", "off "] {
        assert!(with(bad).is_err(), "{bad:?}");
    }
}

/// With the listener off, the record goes beside `form/formed` once the
/// tenant exists, whoever made it, and never before.
#[test]
fn off_is_recorded_only_once_the_tenant_exists() {
    for answers in [vec![ok()], vec![conflict()]] {
        let disk = Disk::with_seed();
        let mut cp = Fake::new(answers);
        assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Done);
        assert!(disk.exists(FORMED).unwrap());
        assert_eq!(
            disk.file(BOOTSTRAP_OFF),
            Some((b"NINELIVES_BOOTSTRAP_LISTENER=off\n".to_vec(), 0o600))
        );
        assert!(
            cp.lines
                .last()
                .unwrap()
                .contains("wrote form/bootstrap-off"),
            "{:?}",
            cp.lines
        );
        // A later start keeps it and says nothing more of it.
        let mut cp = Fake::new(vec![refused()]);
        assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Done);
        assert!(disk.exists(BOOTSTRAP_OFF).unwrap());
        assert!(cp.lines.iter().all(|l| !l.contains(BOOTSTRAP_OFF)));
    }
    // A formation that has not finished, for any reason, keeps the
    // listener, so a later run can finish it.
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![unavailable()]);
    assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Retry);
    let mut cp = Fake::new(vec![Ok(answer(
        "401 Unauthorized",
        r#"{"code":"unauthorized","message":"invalid bootstrap token"}"#,
    ))]);
    assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Permanent);
    let mut s = founder_off();
    s.token = None;
    assert_eq!(run(&disk, &s, &mut cp), Exit::Permanent);
    assert!(!disk.exists(BOOTSTRAP_OFF).unwrap());
    // Nor when `form/formed` could not be written: the next start gets 409.
    let mut disk = Disk::with_seed();
    disk.fail = Some((FORMED, io::ErrorKind::StorageFull));
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Retry);
    assert!(!disk.exists(BOOTSTRAP_OFF).unwrap());
}

/// A core member joined after formation has no seed: formation is done from
/// its view, so it records the choice at once.
#[test]
fn a_member_joined_after_formation_records_off_at_once() {
    let disk = Disk::default();
    let mut s = founder_off();
    s.state = Some("existing".to_owned());
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &s, &mut cp), Exit::Done);
    assert!(cp.requests.is_empty());
    assert!(disk.exists(BOOTSTRAP_OFF).unwrap());
    // A founder whose join went wrong records nothing.
    let disk = Disk::default();
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Permanent);
    assert!(!disk.exists(BOOTSTRAP_OFF).unwrap());
}

/// With the listener on, the default, a record an earlier start left is
/// removed, and none is written.
#[test]
fn on_removes_a_record_and_writes_none() {
    let disk = Disk::with_seed();
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert!(!disk.exists(BOOTSTRAP_OFF).unwrap());
    assert!(cp.lines.iter().all(|l| !l.contains(BOOTSTRAP_OFF)));
    disk.put(BOOTSTRAP_OFF, b"NINELIVES_BOOTSTRAP_LISTENER=off\n");
    let mut cp = Fake::new(vec![refused()]);
    assert_eq!(run(&disk, &founder(), &mut cp), Exit::Done);
    assert!(!disk.exists(BOOTSTRAP_OFF).unwrap());
    assert!(
        cp.lines
            .last()
            .unwrap()
            .contains("removed form/bootstrap-off"),
        "{:?}",
        cp.lines
    );
}

/// A record that cannot be written is said, and the run still ends with 0:
/// the tenant exists, and felixd waits for this service.
#[test]
fn a_record_that_cannot_be_written_holds_nothing_back() {
    let mut disk = Disk::with_seed();
    disk.fail = Some((BOOTSTRAP_OFF, io::ErrorKind::StorageFull));
    let mut cp = Fake::new(vec![ok()]);
    assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Done);
    assert!(disk.exists(FORMED).unwrap());
    assert!(!disk.exists(BOOTSTRAP_OFF).unwrap());
    assert!(
        cp.lines
            .last()
            .unwrap()
            .starts_with("the bootstrap listener stays on for now"),
        "{:?}",
        cp.lines
    );
    // The next start writes it.
    disk.fail = None;
    let mut cp = Fake::new(vec![refused()]);
    assert_eq!(run(&disk, &founder_off(), &mut cp), Exit::Done);
    assert!(disk.exists(BOOTSTRAP_OFF).unwrap());
}
