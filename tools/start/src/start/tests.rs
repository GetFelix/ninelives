#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use felixd_core::admission::{self, Outcome, Owners, Policy};
use felixd_core::lease::Lease;
use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::copies::{Machines, Short};
use ninelives_reader::path::StreamRef;
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::{Page, ReadError};
use serde_json::json;

use super::*;
use crate::ready::ready;
use crate::writes::{Published, WriteError};

const ALERT: &str = include_str!("../../../../library/entries/getfelix/threshold-alert.toml");
const JOIN: &str = include_str!("../../../../library/entries/getfelix/join-streams.toml");
const MANIFEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OUT: &str = "wl.admission.out";
const ID: &str = "boiler-alert";
pub(crate) const ME: &str = "alice";
/// What a felixd with settings reads, and the one before it.
pub(crate) const NEW: u32 = 12;
pub(crate) const OLD: u32 = 10;
/// The level that one writes a plain spec at.
const PLAIN: u32 = 8;

/// Enough of a module for the `modules` cache, which checks only its hash.
pub(crate) fn wasm() -> Module {
    Module::new(b"\0asm and the rest of it".to_vec())
}

/// The alert, naming [`wasm`].
pub(crate) fn alert() -> Entry {
    entry(&naming(ALERT, &wasm().hash))
}

/// `text`, a manifest with one program, naming the module `hash`.
fn naming(text: &str, hash: &str) -> String {
    let (before, rest) = text.split_once("\"sha256:").unwrap();
    let (_, after) = rest.split_once('"').unwrap();
    format!("{before}\"sha256:{hash}\"{after}")
}

/// The module the entry names.
fn hash_of(text: &str) -> String {
    let (_, rest) = text.split_once("\"sha256:").unwrap();
    rest.split_once('"').unwrap().0.to_owned()
}

fn entry(text: &str) -> Entry {
    nl_library::read(text.as_bytes()).unwrap()
}

pub(crate) fn given(stream: Stream) -> Given {
    Given {
        settings: [("above", "80"), ("for", "3m")]
            .map(|(id, value)| (id.to_owned(), value.to_owned()))
            .into(),
        streams: [("in".to_owned(), stream)].into(),
        module_bytes: 0,
    }
}

/// What the stand-in for admission does with a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Decides it as a felixd with settings does, and records it.
    Decides,
    /// Decides it with a module from before settings, which drops them.
    OldModule,
    /// Decides it as the first, on a machine from before settings, which
    /// drops them from the record.
    OldNode,
    /// Decides it, and the projector passes over it.
    Skips,
    /// Never decides it.
    Idle,
}

/// A cluster in memory: the log that is read, the intake that is written, and
/// admission deciding what lands there as `ME`.
pub(crate) struct Cluster {
    pub(crate) log: RefCell<MemLog>,
    pub(crate) intake: RefCell<Vec<Vec<u8>>>,
    /// Every put on `modules`, in order.
    puts: RefCell<Vec<String>>,
    /// Every conditional publish, by the offset it expected.
    publishes: RefCell<Vec<u64>>,
    admission: Admission,
    owners: RefCell<Owners>,
    /// Records someone else publishes just before each of the next writes.
    others: Cell<u32>,
    /// The next publish at the tail lands, and its answer is lost.
    pub(crate) lose: Cell<bool>,
    /// After the request lands, how many reads of admission's output Felix
    /// refuses, as while its leader moves.
    moving: Cell<u32>,
}

pub(crate) fn node(reads: u32) -> Vec<u8> {
    let node = json!({"version": "0", "max_workloads": 8, "held": 1, "reads": reads});
    node.to_string().into_bytes()
}

pub(crate) fn put(log: &mut MemLog, cache: &str, key: &str, value: Vec<u8>) {
    let at = (cache.to_owned(), key.to_owned());
    log.caches.insert(at, value);
}

impl Cluster {
    /// One that can start the alert: two machines, the first with admission,
    /// and the module.
    pub(crate) fn new(admission: Admission) -> Cluster {
        let mut log = MemLog {
            machines: Some(Machines { up: 3, named: 3 }),
            ..MemLog::default()
        };
        let runs =
            br#"{"module":"a","input":"sys.intake","output":"wl.admission.out","state":"running"}"#;
        log.cache.insert(names::ADMISSION.to_owned(), runs.to_vec());
        put(&mut log, "nodes", "node-a", node(NEW));
        put(&mut log, "nodes", "node-b", node(NEW));
        let lease = Lease::held("node-a", 1).encode();
        put(&mut log, "leases", names::ADMISSION, lease);
        put(&mut log, "modules", &wasm().hash, wasm().bytes);
        log.streams.insert(OUT.to_owned(), Vec::new());
        log.streams.insert(names::SPECS.to_owned(), Vec::new());
        let cluster = Cluster {
            log: RefCell::new(log),
            intake: RefCell::default(),
            puts: RefCell::default(),
            publishes: RefCell::default(),
            admission,
            owners: RefCell::default(),
            others: Cell::new(0),
            lose: Cell::new(false),
            moving: Cell::new(0),
        };
        // Two before, decided and recorded. The second answers a request at
        // the offset the start's would have if the tails were misread.
        for id in ["prices", "older"] {
            cluster.land(&other(id), "bob", Admission::Decides);
        }
        cluster
    }

    /// Appends `payload` to intake as `who`, and has admission act on it.
    pub(crate) fn land(&self, payload: &[u8], who: &str, admission: Admission) -> u64 {
        let offset = self.intake.borrow().len() as u64;
        self.intake.borrow_mut().push(payload.to_vec());
        if admission == Admission::Idle {
            return offset;
        }
        let policy = Policy::default();
        let owners = &mut self.owners.borrow_mut();
        let decided = admission::decide(&policy, owners, offset, 0, Some(who), payload);
        let decision = decided.into_iter().next().unwrap();
        let accepted = matches!(decision.outcome, Outcome::Accepted { .. });
        let mut decided = serde_json::to_value(&decision).unwrap();
        if admission == Admission::OldModule {
            decided["reads"] = json!(OLD);
            if accepted {
                drop_settings(&mut decided["spec"]);
                decided["spec"]["reads"] = json!(PLAIN);
            }
        }
        let mut log = self.log.borrow_mut();
        let decision_at = log.streams[OUT].len() as u64;
        log.put(OUT, decision_at, decided_record(offset, &decided));
        if accepted {
            let mut record = json!({
                "format": 1,
                "id": decision.id,
                "spec": decided["spec"],
                "admitted": decision_at,
            });
            if admission == Admission::Skips {
                record["skipped"] = json!(true);
            }
            if admission == Admission::OldNode {
                drop_settings(&mut record["spec"]);
            }
            let at = log.streams[names::SPECS].len() as u64;
            log.put(names::SPECS, at, record.to_string().into_bytes());
        }
        offset
    }

    pub(crate) fn nothing_written(&self) -> bool {
        self.puts.borrow().is_empty() && self.publishes.borrow().is_empty()
    }
}

fn drop_settings(spec: &mut Value) {
    spec.as_object_mut().unwrap().remove("settings");
}

/// `decision` as admission's step at `offset` writes it.
pub(crate) fn decided_record(offset: u64, decision: &Value) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: offset,
        index: 0,
    };
    let payload = decision.to_string().into_bytes();
    output::encode_addressed(header, 1, Addressed::unnamed(&payload)).unwrap()
}

/// A log that no refusal of the form or the entry may read or write.
struct Untouched;

impl Log for Untouched {
    async fn page(&self, _: &StreamRef, _: u64, _: u64) -> Result<Page, ReadError> {
        panic!("it was read")
    }

    async fn cache_get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>, ReadError> {
        panic!("it was read")
    }

    async fn tail(&self, _: &StreamRef) -> Result<u64, ReadError> {
        panic!("it was read")
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("it was read")
    }
}

impl Caches for Untouched {
    async fn entries(&self, _: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        panic!("it was read")
    }

    async fn version(&self, _: &str, _: &str) -> Result<Option<u64>, ReadError> {
        panic!("it was read")
    }
}

impl Intake for Untouched {
    async fn put_module(&self, _: &str, _: Vec<u8>) -> Result<(), WriteError> {
        panic!("it was written")
    }

    async fn publish_request(&self, _: Vec<u8>, _: u64) -> Result<Published, WriteError> {
        panic!("it was written")
    }
}

/// Someone else's request.
pub(crate) fn other(id: &str) -> Vec<u8> {
    let spec = json!({
        "module": "b".repeat(64),
        "input": "in",
        "output": format!("wl.{id}.out"),
        "state": "running",
    });
    let request = json!({
        "format": 1, "id": id, "spec": spec, "module_bytes": 9, "replication_factor": 3,
    });
    request.to_string().into_bytes()
}

impl Log for Cluster {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        assert_ne!(stream.name, names::INTAKE, "a submitter may not read it");
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        assert_ne!(stream.name, names::INTAKE, "a submitter may not read it");
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("a start asks for no time")
    }
}

impl Caches for Cluster {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        self.log.borrow().entries(cache).await
    }

    async fn version(&self, _: &str, _: &str) -> Result<Option<u64>, ReadError> {
        panic!("a start asks for no version")
    }

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        self.log.borrow().storage_machines().await
    }
}

impl Intake for Cluster {
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        self.puts.borrow_mut().push(key.to_owned());
        put(&mut self.log.borrow_mut(), "modules", key, value);
        Ok(())
    }

    async fn publish_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        self.publishes.borrow_mut().push(expected);
        if self.others.get() > 0 {
            self.others.set(self.others.get() - 1);
            self.land(&other("third"), "bob", Admission::Decides);
        }
        let tail = self.intake.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let offset = self.land(&payload, ME, self.admission);
        if self.moving.get() > 0 {
            let log = self.log.borrow();
            let mut unserved = log.unserved.borrow_mut();
            unserved.insert(OUT.to_owned(), self.moving.get());
        }
        if self.lose.get() {
            return Err(WriteError::Unknown(
                "no answer within 30 seconds".to_owned(),
            ));
        }
        Ok(Published::Written(offset))
    }
}

fn try_start(
    cluster: &Cluster,
    entry: &Entry,
    given: &Given,
    module: Option<&Module>,
) -> Result<Started, NotStarted> {
    let asked = asked(entry, given);
    let wait = Duration::from_secs(60);
    run(start(cluster, cluster, &asked, module, wait))
}

pub(crate) fn asked<'a>(entry: &'a Entry, given: &'a Given) -> Start<'a> {
    Start {
        entry,
        manifest: MANIFEST,
        app: "boiler",
        given,
        copies: None,
    }
}

/// Starts the alert on a new stream.
fn begin(cluster: &Cluster) -> Result<Started, NotStarted> {
    try_start(cluster, &alert(), &given(Stream::New), None)
}

/// Why a start that was asked for did not end as asked.
fn unsettled(cluster: &Cluster) -> String {
    match begin(cluster) {
        Err(NotStarted::Stopped(Stopped::Unsettled { request: 2, why })) => format!("{why:#}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_entry_starts_as_one_workload() {
    let cluster = Cluster::new(Admission::Decides);
    let started = begin(&cluster).unwrap();
    assert_eq!(
        started,
        Started {
            id: ID.to_owned(),
            module: wasm().hash,
            module_bytes: wasm().len(),
            reads: vec![Read {
                name: "in".to_owned(),
                stream: "wl.boiler-alert.in".to_owned(),
                new: true,
            }],
            output: "wl.boiler-alert.out".to_owned(),
            copies: 3,
            request: 2,
            settled: Settled::Accepted {
                decision: 2,
                record: 2
            },
            unchecked: Vec::new(),
        }
    );
    // The library's own item, unwrapped: what felixd's admission reads.
    let mut one = given(Stream::New);
    one.module_bytes = wasm().len();
    let given = [("alert".to_owned(), one)].into();
    let body = body(&alert(), MANIFEST, "boiler", &given, 3).unwrap();
    let sent: Value = serde_json::from_slice(&cluster.intake.borrow()[2]).unwrap();
    assert_eq!(sent, body["items"][0]["workload"]);
    assert_eq!(
        sent["spec"]["settings"],
        json!({"above": "80", "for": "3m"})
    );
    // The tail came from a refused write, then one write at it. The cluster
    // had the module, so nothing was uploaded.
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 2]);
    assert!(cluster.puts.borrow().is_empty());
}

#[test]
fn a_module_the_cluster_lacks_is_uploaded_first() {
    let cluster = Cluster::new(Admission::Decides);
    let key = ("modules".to_owned(), wasm().hash);
    cluster.log.borrow_mut().caches.remove(&key);
    let named = given(Stream::Named("readings".to_owned()));
    cluster.log.borrow_mut().put("readings", 0, b"21".to_vec());
    let started = try_start(&cluster, &alert(), &named, Some(&wasm())).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
    assert_eq!(
        (started.reads[0].stream.as_str(), started.reads[0].new),
        ("readings", false)
    );
    assert_eq!(*cluster.puts.borrow(), [wasm().hash]);
    // Given again for another cluster that has it, it stays here.
    let cluster = Cluster::new(Admission::Decides);
    try_start(&cluster, &alert(), &given(Stream::New), Some(&wasm())).unwrap();
    assert!(cluster.puts.borrow().is_empty());
}

#[test]
fn a_rejection_is_admissions_reason_and_detail() {
    // prices is bob's, and only bob's workloads may read what it writes.
    let cluster = Cluster::new(Admission::Decides);
    let theirs = given(Stream::Named("wl.prices.out".to_owned()));
    cluster.log.borrow_mut().put("wl.prices.out", 0, vec![1]);
    let started = try_start(&cluster, &alert(), &theirs, None).unwrap();
    let Settled::Rejected {
        decision,
        reason,
        detail,
    } = started.settled
    else {
        panic!("{:?}", started.settled)
    };
    assert_eq!((decision, reason.as_str()), (2, "not_reader"));
    assert!(detail.contains("wl.prices.out"), "{detail}");
}

/// Each thing that is missing is named, and nothing is written for any.
#[test]
fn i13_nothing_is_written_when_the_cluster_is_not_ready() {
    type Change = fn(&mut MemLog);
    let changes: [(&str, Change); 12] = [
        ("no_admission", |log| {
            log.cache.remove("admission");
        }),
        ("admission_too_old", |log| {
            let old = json!({
                "format": 1, "request": 1, "id": "x", "reads": OLD,
                "outcome": "rejected", "reason": "not_owner", "detail": "",
            });
            log.put(OUT, 2, decided_record(1, &old));
        }),
        ("no_module", |log| {
            log.caches.remove(&("modules".to_owned(), wasm().hash));
        }),
        ("bad_module", |log| {
            put(log, "modules", &wasm().hash, b"\0asm other".to_vec());
        }),
        ("no_machine", |log| {
            log.caches.retain(|(cache, _), _| cache != "nodes");
        }),
        ("machines_too_old", |log| {
            put(log, "nodes", "node-a", node(OLD));
            put(log, "nodes", "node-b", node(OLD));
        }),
        ("admission_node_too_old", |log| {
            put(log, "nodes", "node-a", node(OLD));
        }),
        ("no_machine_free", |log| {
            // One is being drained, and the other has no room.
            put(log, "drains", "node-a", b"{}".to_vec());
            let full = String::from_utf8(node(NEW)).unwrap();
            let full = full.replace("\"held\":1", "\"held\":8");
            put(log, "nodes", "node-b", full.into_bytes());
        }),
        ("no_machine_free", |log| {
            for (id, claims) in [("node-a", "system"), ("node-b", "labelled")] {
                let mut kept: Value = serde_json::from_slice(&node(NEW)).unwrap();
                kept["claims"] = json!(claims);
                kept["labels"] = json!({"trust": "tenant-a"});
                put(log, "nodes", id, kept.to_string().into_bytes());
            }
        }),
        ("name_taken", |log| {
            log.cache.insert(ID.to_owned(), b"anything".to_vec());
        }),
        ("name_used", |log| {
            log.put("wl.boiler-alert.out", 0, vec![4, 1]);
        }),
        ("no_stream", |log| {
            log.streams.remove("readings");
        }),
    ];
    let named = given(Stream::Named("readings".to_owned()));
    for (word, change) in changes {
        let cluster = Cluster::new(Admission::Decides);
        cluster.log.borrow_mut().put("readings", 0, vec![1]);
        change(&mut cluster.log.borrow_mut());
        let reasons = match try_start(&cluster, &alert(), &named, None) {
            Err(NotStarted::NotReady(reasons)) => reasons,
            other => panic!("{word}: {other:?}"),
        };
        let words: Vec<&str> = reasons.iter().map(Reason::word).collect();
        assert_eq!(words, [word], "{reasons:?}");
        assert!(cluster.nothing_written(), "{word}");
        // The check alone says the same.
        let entry = alert();
        let found = run(ready(&cluster, &asked(&entry, &named), None)).unwrap();
        assert_eq!(found.reasons, reasons);
    }
}

#[test]
fn a_start_asks_for_the_copies_the_cluster_has_machines_for() {
    let copies = |cluster: &Cluster| {
        let sent = cluster.intake.borrow().last().cloned().unwrap();
        serde_json::from_slice::<Value>(&sent).unwrap()["replication_factor"].clone()
    };
    for (up, named, asked) in [(1, 1, 1), (2, 1, 2), (5, 1, 3)] {
        let cluster = Cluster::new(Admission::Decides);
        cluster.log.borrow_mut().machines = Some(Machines { up, named });
        assert_eq!(begin(&cluster).unwrap().copies, asked);
        assert_eq!(copies(&cluster), json!(asked));
    }
    // One that doesn't say how many it has is asked for the usual three.
    let cluster = Cluster::new(Admission::Decides);
    cluster.log.borrow_mut().machines = None;
    let started = begin(&cluster).unwrap();
    assert!(started.unchecked[0].contains("for 3 copies"), "{started:?}");
    assert_eq!(copies(&cluster), json!(3));
}

#[test]
fn i13_more_copies_than_machines_are_refused_before_a_write() {
    let cluster = Cluster::new(Admission::Decides);
    let before = cluster.intake.borrow().len();
    let refused = |cluster: &Cluster, copies| {
        let (entry, given) = (alert(), given(Stream::New));
        let start = Start {
            copies,
            ..asked(&entry, &given)
        };
        let answer = run(start_checked(
            cluster,
            cluster,
            &start,
            None,
            Duration::from_secs(5),
            |_| Ok(()),
        ));
        match answer {
            Err(NotStarted::NotReady(reasons)) => reasons,
            other => panic!("{other:?}"),
        }
    };
    cluster.log.borrow_mut().machines = Some(Machines { up: 1, named: 1 });
    let reasons = refused(&cluster, Some(3));
    let short = Short { copies: 3, up: 1 };
    assert_eq!(reasons, [Reason::TooManyCopies(short)]);
    let said = reasons[0].to_string();
    assert!(said.contains("Ask for 1, or"), "{said}");
    // One of three is down. A program made now with two would keep two for
    // good, so it isn't made with fewer unasked.
    cluster.log.borrow_mut().machines = Some(Machines { up: 2, named: 3 });
    let short = Short { copies: 3, up: 2 };
    assert_eq!(refused(&cluster, None), [Reason::TooManyCopies(short)]);
    assert_eq!(cluster.intake.borrow().len(), before);
}

#[test]
fn i13_an_entry_that_can_never_start_is_refused_before_a_read() {
    // Without its example, which is about its one program.
    let (before, rest) = ALERT.split_once("[example]").unwrap();
    let alert = before.to_owned() + &rest[rest.find("[watch]").unwrap()..];
    let first = alert.find("[[program]]").unwrap();
    let rest = alert.find("[watch]").unwrap();
    let second = alert[first..rest].replace("name = \"alert\"", "name = \"again\"");
    let watch = alert[rest..]
        .replace("of = \"", "program = \"alert\"\nof = \"")
        .replace("[watch.table]", "[watch.table]\nprogram = \"alert\"");
    let two = format!("{}{second}{watch}", &alert[..rest]);
    let plugin = ALERT.replace(
        "level = 12",
        "level = 12\ninterfaces = [\"acme:tape/store@1\"]",
    );
    let named = |text: &str| text.replace(&hash_of(ALERT), &wasm().hash);
    let unpublished = naming(ALERT, &"0".repeat(64));
    let another = Module::new(b"\0asm another".to_vec());
    for (text, module, word) in [
        (unpublished.clone(), None, "not_published"),
        (unpublished, Some(&another), "not_published"),
        (named(&two), None, "several_programs"),
        (named(&plugin), None, "needs_interface"),
        (named(ALERT), Some(&another), "other_module"),
    ] {
        let (entry, given) = (entry(&text), given(Stream::New));
        let asked = asked(&entry, &given);
        let wait = Duration::from_secs(60);
        match run(start(&Untouched, &Untouched, &asked, module, wait)) {
            Err(NotStarted::NotReady(reasons)) => assert_eq!(reasons[0].word(), word),
            other => panic!("{word}: {other:?}"),
        }
    }
}

#[test]
fn i13_everything_wrong_with_the_form_is_said_at_once_and_nothing_is_written() {
    let mut wrong = given(Stream::Named("sys.specs".to_owned()));
    wrong.settings = [("for", "3"), ("abvoe", "80")]
        .map(|(id, value)| (id.to_owned(), value.to_owned()))
        .into();
    let entry = alert();
    let asked = asked(&entry, &wrong);
    let wait = Duration::from_secs(60);
    match run(start(&Untouched, &Untouched, &asked, None, wait)) {
        Err(NotStarted::Form(problems)) => {
            let at: Vec<&str> = problems.iter().map(|p| p.at.as_str()).collect();
            assert_eq!(
                at,
                [
                    "program.alert.setting.abvoe",
                    "program.alert.setting.for",
                    "program.alert.setting.above",
                    "program.alert.names.in",
                ]
            );
        }
        other => panic!("{other:?}"),
    }
}

/// The alert asking for record level `level` and for no setting.
fn asking(level: u32) -> Entry {
    let text = naming(ALERT, &wasm().hash)
        .replace("one-of = [[\"above\", \"below\"]]\n", "")
        .replace("level = 12", &format!("level = {level}"));
    entry(&text)
}

/// A cluster on the last felixd without settings, admission and machines.
fn before_settings() -> Cluster {
    let cluster = Cluster::new(Admission::OldModule);
    let mut log = cluster.log.borrow_mut();
    log.put("readings", 0, vec![1]);
    put(&mut log, "nodes", "node-a", node(OLD));
    put(&mut log, "nodes", "node-b", node(OLD));
    let old = json!({
        "format": 1, "request": 1, "id": "x", "reads": OLD,
        "outcome": "rejected", "reason": "not_owner", "detail": "",
    });
    log.put(OUT, 2, decided_record(1, &old));
    drop(log);
    cluster
}

/// What an older felixd would drop counts, not only what the entry asks for.
#[test]
fn i13_settings_and_a_new_stream_are_not_asked_of_an_older_felixd() {
    let named = || Stream::Named("readings".to_owned());
    let without = |stream| Given {
        settings: BTreeMap::new(),
        ..given(stream)
    };
    for given in [without(Stream::New), given(named())] {
        let cluster = before_settings();
        match try_start(&cluster, &asking(7), &given, None) {
            Err(NotStarted::NotReady(reasons)) => {
                let words: Vec<&str> = reasons.iter().map(Reason::word).collect();
                assert_eq!(words, ["admission_too_old", "machines_too_old"]);
            }
            other => panic!("{given:?}: {other:?}"),
        }
        assert!(cluster.nothing_written());
    }
    // With neither, it is a workload that felixd runs as asked.
    let started = try_start(&before_settings(), &asking(7), &without(named()), None).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
}

/// An admission from before settings writes level 8 for an entry that needs
/// 10, and an older machine could then take it.
#[test]
fn i13_a_level_an_older_admission_would_lower_is_not_asked_of_it() {
    let cluster = before_settings();
    let given = Given {
        settings: BTreeMap::new(),
        ..given(Stream::Named("readings".to_owned()))
    };
    match try_start(&cluster, &asking(OLD), &given, None) {
        Err(NotStarted::NotReady(reasons)) => assert_eq!(
            reasons,
            [Reason::AdmissionReads {
                reads: OLD,
                needs: NEW
            }]
        ),
        other => panic!("{other:?}"),
    }
    assert!(cluster.nothing_written());
}

/// A module past one cache value, and the start of it on a cluster that has it
/// as felixd stores one with the namespace's secret.
/// An entry whose program goes by names: each has its stream in the spec, and
/// a machine from before names would lose them, so none is asked.
#[test]
fn a_program_that_goes_by_names_gets_each_with_its_stream() {
    let join = entry(&naming(JOIN, &wasm().hash));
    let named = |name: &str| Stream::Named(name.to_owned());
    let given = Given {
        settings: [("key".to_owned(), "/sku".to_owned())].into(),
        streams: [
            ("in".to_owned(), named("shop.sales")),
            ("reference".to_owned(), named("shop.products")),
        ]
        .into(),
        module_bytes: 0,
    };
    let cluster = |reads: u32| {
        let cluster = Cluster::new(Admission::Decides);
        let mut log = cluster.log.borrow_mut();
        for stream in ["shop.sales", "shop.products"] {
            log.put(stream, 0, vec![1]);
        }
        put(&mut log, "nodes", "node-a", node(reads));
        put(&mut log, "nodes", "node-b", node(reads));
        drop(log);
        cluster
    };
    let before = cluster(13);
    let Err(NotStarted::NotReady(reasons)) = try_start(&before, &join, &given, None) else {
        panic!("a machine without names was asked");
    };
    let words: Vec<&str> = reasons.iter().map(Reason::word).collect();
    assert!(words.contains(&"machines_too_old"), "{words:?}");
    assert!(before.nothing_written());

    let cluster = cluster(14);
    let started = try_start(&cluster, &join, &given, None).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
    let reads: Vec<&str> = started.reads.iter().map(|r| r.stream.as_str()).collect();
    assert_eq!(reads, ["shop.sales", "shop.products"]);
    let spec = asked(&join, &given).spec().unwrap();
    let names = spec.names_at(0);
    assert_eq!(names.reading("shop.sales"), Some("in"));
    assert_eq!(names.reading("shop.products"), Some("reference"));
    assert_eq!((spec.reads, spec.bindings_problem()), (14, None));
}

fn keyed() -> (Module, Entry, Cluster) {
    let module = Module::new(vec![7; felixd_core::module::MAX_WHOLE_BYTES + 1]);
    let entry = entry(&naming(ALERT, &module.hash));
    let cluster = Cluster::new(Admission::Decides);
    put_keyed(&mut cluster.log.borrow_mut(), &module);
    (module, entry, cluster)
}

/// Stores `module` in chunks under keyed addresses, and returns the addresses.
pub(crate) fn put_keyed(log: &mut MemLog, module: &Module) -> Vec<String> {
    let secret = felixd_core::keyed::Secret::new([7; 32]);
    let parts = felixd_core::module::split_keyed(&module.bytes, &secret);
    put(log, names::MODULES, &module.hash, parts.head.into_owned());
    let mut keys = Vec::new();
    for (key, chunk) in parts.chunks {
        put(log, names::CHUNKS, &key, chunk.to_vec());
        keys.push(key);
    }
    keys
}

/// A machine that does not know the form would take the workload and then fail
/// on its module, so the start asks for the level that does.
#[test]
fn i13_a_module_with_keyed_chunks_is_asked_of_a_felixd_that_reads_them() {
    let (module, entry, cluster) = keyed();
    match try_start(&cluster, &entry, &given(Stream::New), None) {
        Err(NotStarted::NotReady(reasons)) => {
            let old = Reason::NodesRead {
                reads: NEW,
                needs: 13,
            };
            assert_eq!(reasons, [old]);
        }
        other => panic!("{other:?}"),
    }
    assert!(cluster.nothing_written());
    for name in ["node-a", "node-b"] {
        put(&mut cluster.log.borrow_mut(), "nodes", name, node(13));
    }
    let started = try_start(&cluster, &entry, &given(Stream::New), None).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
    assert_eq!(started.module_bytes, module.len());
    let sent: Value = serde_json::from_slice(&cluster.intake.borrow()[2]).unwrap();
    assert_eq!(sent["spec"]["reads"], json!(13));
    assert!(cluster.puts.borrow().is_empty());
}

/// The machine that runs admission checks every chunk after the decision and
/// passes over the request for good, so a start looks at them all first.
#[test]
fn i13_a_start_looks_at_every_chunk_and_uploads_a_module_that_lacks_one() {
    type Harm = fn(&mut MemLog, &(String, String));
    let harms: [Harm; 2] = [
        |log, first| drop(log.caches.remove(first).unwrap()),
        |log, first| drop(log.caches.insert(first.clone(), vec![0; 9])),
    ];
    for harm in harms {
        let (module, entry, cluster) = keyed();
        let mut log = cluster.log.borrow_mut();
        for name in ["node-a", "node-b"] {
            put(&mut log, "nodes", name, node(13));
        }
        let keys = put_keyed(&mut log, &module);
        harm(&mut log, &(names::CHUNKS.to_owned(), keys[0].clone()));
        drop(log);
        // A page that asks often looks at the last chunk only.
        let new = given(Stream::New);
        let asked = asked(&entry, &new);
        assert_eq!(run(ready(&cluster, &asked, None)).unwrap().reasons, []);
        match try_start(&cluster, &entry, &new, None) {
            Err(NotStarted::NotReady(reasons)) => {
                let [Reason::BadModule { why }] = reasons.as_slice() else {
                    panic!("{reasons:?}")
                };
                assert!(why.contains("chunk 0"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        assert!(cluster.nothing_written());
        // With the module in hand it is stored whole again.
        let started = try_start(&cluster, &entry, &new, Some(&module)).unwrap();
        assert!(matches!(started.settled, Settled::Accepted { .. }));
        assert_eq!(cluster.puts.borrow().last(), Some(&module.hash));
        try_start_again(&cluster, &entry);
    }
}

/// A caller with a Wasm engine runs the cluster's copy on the settings, and
/// one that brought the module has run that.
#[test]
fn i13_a_module_that_refuses_its_settings_is_not_asked_for() {
    let (large, large_entry, chunked) = keyed();
    let mut log = chunked.log.borrow_mut();
    for name in ["node-a", "node-b"] {
        put(&mut log, "nodes", name, node(13));
    }
    put_keyed(&mut log, &large);
    drop(log);
    let whole = Cluster::new(Admission::Decides);
    let new = given(Stream::New);
    for (cluster, entry, module) in [(&whole, alert(), wasm()), (&chunked, large_entry, large)] {
        let asked = asked(&entry, &new);
        let begin = |given: Option<&Module>, takes: &dyn Fn(&Module) -> Result<()>| {
            let wait = Duration::from_secs(60);
            run(start_checked(cluster, cluster, &asked, given, wait, takes))
        };
        let refuses = |held: &Module| {
            assert_eq!((&held.hash, &held.bytes), (&module.hash, &module.bytes));
            bail!("every reading is an alert")
        };
        match begin(None, &refuses) {
            Err(NotStarted::Stopped(Stopped::Unasked(why))) => {
                assert_eq!(why.to_string(), "every reading is an alert");
            }
            other => panic!("{other:?}"),
        }
        assert!(cluster.nothing_written());
        let started = begin(Some(&module), &refuses).unwrap();
        assert!(matches!(started.settled, Settled::Accepted { .. }));
    }
}

/// The module the cluster has now is whole.
fn try_start_again(cluster: &Cluster, entry: &Entry) {
    let new = given(Stream::New);
    let again = Start {
        app: "second",
        ..asked(entry, &new)
    };
    let wait = Duration::from_secs(60);
    let started = run(start(cluster, cluster, &again, None, wait)).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
}

/// The person may not see the chunks, so with the module in hand they are
/// written again.
#[test]
fn chunks_a_person_may_not_read_are_uploaded_with_the_module() {
    let (module, entry, cluster) = keyed();
    cluster.log.borrow_mut().refused = vec![names::CHUNKS.to_owned()];
    let new = given(Stream::New);
    let started = try_start(&cluster, &entry, &new, Some(&module)).unwrap();
    assert!(started.unchecked[0].contains("so it is uploaded"));
    assert_eq!(cluster.puts.borrow().last(), Some(&module.hash));
}

/// felixd's submitter role writes the `modules` cache and cannot read it.
#[test]
fn a_submitter_starts_with_the_module_and_without_it_is_told_the_grant() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.log.borrow_mut().refused = vec!["modules".to_owned()];
    match try_start(&cluster, &alert(), &given(Stream::New), None) {
        Err(NotStarted::NotReady(reasons)) => {
            assert_eq!(reasons, [Reason::ModulesUnread]);
            assert!(
                reasons[0]
                    .to_string()
                    .contains("cache.read on the modules cache")
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(cluster.nothing_written());
    let started = try_start(&cluster, &alert(), &given(Stream::New), Some(&wasm())).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
    assert_eq!(*cluster.puts.borrow(), [wasm().hash]);
    assert!(started.unchecked[0].contains("so it is uploaded"));
}

#[test]
fn a_lost_answer_is_not_published_again() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.lose.set(true);
    match begin(&cluster) {
        Err(NotStarted::Stopped(Stopped::MayHaveAsked { asked_at: 2, why })) => {
            let why = format!("{why:#}");
            assert!(why.contains("may have been published at sys.intake:2"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 2]);
    assert_eq!(cluster.intake.borrow().len(), 3);
}

#[test]
fn a_refused_publish_is_tried_again_at_the_tail_it_carries() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.others.set(2);
    let started = begin(&cluster).unwrap();
    assert_eq!(started.request, 4);
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 3, 4]);
}

#[test]
fn a_leader_move_during_the_wait_is_waited_out() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.moving.set(5);
    let started = begin(&cluster).unwrap();
    assert!(matches!(started.settled, Settled::Accepted { .. }));
    let log = cluster.log.borrow();
    assert_eq!(log.unserved.borrow()[OUT], 0);
}

/// Admission was changed since its last decision, so nothing says beforehand
/// that its module is too old.
#[test]
fn settings_an_older_admission_dropped_are_said() {
    let why = unsettled(&just_upgraded());
    assert!(
        why.starts_with(
            "admission accepted the request at wl.admission.out:2 without its settings (above, for)"
        ),
        "{why}"
    );
    let given = Given {
        settings: BTreeMap::new(),
        ..given(Stream::New)
    };
    match try_start(&just_upgraded(), &asking(NEW), &given, None) {
        Err(NotStarted::Stopped(Stopped::Unsettled { why, .. })) => {
            let why = format!("{why:#}");
            assert!(why.contains("at record level 8, and it needs 12"), "{why}");
        }
        other => panic!("{other:?}"),
    }
}

fn just_upgraded() -> Cluster {
    let cluster = Cluster::new(Admission::OldModule);
    let upgraded = format!(
        r#"{{"module":"{0}","input":"sys.intake","output":"wl.admission.out","state":"running",
           "upgrades":[{{"at":2,"module":"{0}"}}]}}"#,
        "a".repeat(64)
    );
    let admission = names::ADMISSION.to_owned();
    let mut log = cluster.log.borrow_mut();
    log.cache.insert(admission, upgraded.into_bytes());
    drop(log);
    cluster
}

#[test]
fn settings_an_older_machine_dropped_are_said() {
    // Its entry says it is new enough: another took admission over since.
    let why = unsettled(&Cluster::new(Admission::OldNode));
    assert!(
        why.contains("recorded it at sys.specs:2 without its settings (above, for)"),
        "{why}"
    );
}

#[test]
fn a_request_nobody_settles_ends_at_the_wait() {
    let why = unsettled(&Cluster::new(Admission::Idle));
    assert!(why.contains("has not decided the request at sys.intake:2 within 60 seconds"));
    let why = unsettled(&Cluster::new(Admission::Skips));
    assert!(why.contains("passed over it for good"));
}

/// Admission adds to a spec and never takes away.
#[test]
fn more_than_was_sent_is_as_asked_and_less_is_not() {
    let sent = json!({
        "input": "in", "reads": 12, "settings": {"above": "80"},
        "limits": {"fuel_per_call": 5, "max_memory_bytes": 6},
    });
    let changed = |path: &str, value: Value| {
        let mut got = sent.clone();
        got["owner"] = json!("alice");
        got["snapshot_every"] = json!(1000);
        got["limits"]["snapshot_fuel"] = json!(7);
        *got.pointer_mut(path).unwrap() = value;
        differs(&sent, &got)
    };
    assert_eq!(changed("/reads", json!(12)), Vec::<String>::new());
    assert_eq!(changed("/reads", json!(13)), Vec::<String>::new());
    assert_eq!(changed("/reads", json!(8)), ["reads"]);
    assert_eq!(changed("/input", json!("other")), ["input"]);
    assert_eq!(changed("/settings/above", json!("8")), ["settings"]);
    assert_eq!(changed("/limits/fuel_per_call", json!(4)), ["limits"]);
    // A setting nobody asked for is not what was asked.
    let more = json!({"above": "80", "for": "1s"});
    assert_eq!(changed("/settings", more), ["settings"]);
    assert_eq!(differs(&sent, &Value::Null).len(), 4);
}

#[test]
fn container_entry_allows_vm_driver_and_skips_wasm_module_check() {
    let raw = include_str!("../../../../library/entries/getfelix/openbao.toml");
    let openbao = entry(raw);
    assert!(openbao.is_container_only());
    let cluster = Cluster::new(Admission::Decides);
    let mut given = Given::default();
    given
        .settings
        .insert("domain".to_owned(), "vault.internal".to_owned());
    let start = Start {
        entry: &openbao,
        manifest: MANIFEST,
        app: "vault-prod",
        given: &given,
        copies: None,
    };
    assert!(
        start.never(None).is_empty(),
        "container entry should not be blocked by vm/driver@1"
    );
    let problems = start.problems();
    assert!(
        problems.is_empty(),
        "container entry form problems: {problems:?}"
    );
    let found = run(ready(&cluster, &start, None)).unwrap();
    assert!(
        found.reasons.is_empty(),
        "container entry ready reasons: {:?}",
        found.reasons
    );
}
