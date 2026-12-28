#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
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
use felixd_core::spec::SpecRecord;

use ninelives_reader::copies::Machines;

use super::*;
use crate::writes::{Published, WriteError};
use ninelives_reader::testing::{MemLog, run as on_paused_clock};
use ninelives_reader::walk::{Page, ReadError};

const COUNTER: &[u8] = include_bytes!("../../../fx/tests/fixtures/components/counter.wasm");
const JOIN: &[u8] = include_bytes!("../../../fx/tests/fixtures/components/join.wasm");
const THRESHOLD: &[u8] = include_bytes!("../../../fx/tests/fixtures/components/threshold.wasm");

/// Words as fx gives them, which the refusals below are checked against.
const FX: Caller = Caller {
    name: "fx run",
    replaces: "which fx run would send as felixd's defaults",
    give: "Give each with --set",
    escape,
};

fn escape(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

fn set(each: &[(&str, &str)]) -> GuestSettings {
    let each = each.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned()));
    each.collect::<BTreeMap<_, _>>().try_into().unwrap()
}

fn contract(bytes: &[u8]) -> &'static str {
    crate::contract::read(bytes).unwrap()
}

const ID: &str = "stats";
const ME: &str = "alice";

/// What the stand-in for admission does with a request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Decides it with felixd-core's `admission::decide`, and its projector
    /// records an accepted spec.
    Decides,
    /// Decides it, and the projector passes over it.
    Skips,
    /// Accepts it as a spec without a setting, as a module older than the
    /// request's would.
    Older,
    /// Accepts it naming another module.
    OtherModule,
    /// Decides it, and the node it runs on writes it down without its
    /// settings, as one older than they are would.
    OlderNode,
    /// Never decides it.
    Idle,
}

/// A cluster in memory: the log fx reads, the intake it writes, and
/// admission deciding what lands there as `ME`.
struct Cluster {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Vec<u8>>>,
    /// Every put on `modules`, in order.
    puts: RefCell<Vec<String>>,
    /// Every conditional publish, by the offset it expected.
    publishes: RefCell<Vec<u64>>,
    admission: Admission,
    policy: Policy,
    owners: RefCell<Owners>,
    /// Records someone else publishes just before each of fx's next writes.
    others: Cell<u32>,
    /// The next publish at the tail lands, and its answer is lost.
    lose: Cell<bool>,
    /// After fx's request lands, how many reads of admission's output Felix
    /// refuses, as while its leader moves.
    moving: Cell<u32>,
}

impl Cluster {
    fn new(admission: Admission) -> Cluster {
        let mut log = MemLog {
            machines: Some(Machines { up: 3, named: 3 }),
            ..MemLog::default()
        };
        // Admission runs, and has decided requests before.
        log.cache.insert(
            names::ADMISSION.to_owned(),
            spec_of(names::ADMISSION, "a", vec![names::INTAKE.to_owned()]).encode(),
        );
        let decisions = names::output_stream(names::ADMISSION);
        log.streams.insert(decisions.clone(), Vec::new());
        log.streams.insert(names::SPECS.to_owned(), Vec::new());
        for input in ["orders", "prices", "sys.names.in", "wl.prices.out"] {
            log.streams.insert(input.to_owned(), Vec::new());
        }
        // One node, which runs admission and reads what this felixd writes.
        put(&mut log, names::NODES, "node-a", node(spec::SETTINGS_READS));
        let lease = Lease::held("node-a", 1).encode();
        put(&mut log, names::LEASES, names::ADMISSION, lease);
        let cluster = Cluster {
            log: RefCell::new(log),
            intake: RefCell::new(Vec::new()),
            puts: RefCell::new(Vec::new()),
            publishes: RefCell::new(Vec::new()),
            admission,
            policy: Policy::default(),
            owners: RefCell::new(Owners::default()),
            others: Cell::new(0),
            lose: Cell::new(false),
            moving: Cell::new(0),
        };
        // Two requests before fx's, decided and recorded; the second for the
        // same workload id and request offset fx's would have if the tails
        // were misread.
        for (id, who) in [("other", "bob"), ("older", "bob")] {
            let request = Request::new(id, spec_of(id, &"b".repeat(64), vec!["in".into()]), 9, 3);
            cluster.land(request.encode(), who, Admission::Decides);
        }
        cluster
    }

    /// Appends `payload` to intake as `who`, and has admission act on it.
    fn land(&self, payload: Vec<u8>, who: &str, admission: Admission) -> u64 {
        let offset = self.intake.borrow().len() as u64;
        self.intake.borrow_mut().push(payload.clone());
        if admission == Admission::Idle {
            return offset;
        }
        let owners = &mut self.owners.borrow_mut();
        let decided = admission::decide(&self.policy, owners, offset, 0, Some(who), &payload);
        let mut decision = decided.into_iter().next().unwrap();
        if let Outcome::Accepted { spec, .. } = &mut decision.outcome {
            match admission {
                Admission::Older => spec.snapshot_every = spec.snapshot_every.saturating_add(1),
                Admission::OtherModule => spec.module = "e".repeat(64),
                _ => {}
            }
        }
        let mut log = self.log.borrow_mut();
        let decisions = names::output_stream(names::ADMISSION);
        let decision_at = log.streams[&decisions].len() as u64;
        let header = OutputHeader {
            input_offset: offset,
            index: 0,
        };
        let record =
            output::encode_addressed(header, 1, Addressed::unnamed(&decision.encode())).unwrap();
        log.put(&decisions, decision_at, record);
        if let Outcome::Accepted { spec, .. } = decision.outcome {
            let mut spec = spec;
            if admission == Admission::OlderNode {
                spec.settings = GuestSettings::default();
            }
            let mut record = SpecRecord::new(&decision.id, spec);
            record.admitted = Some(decision_at);
            record.skipped = admission == Admission::Skips;
            let at = log.streams[names::SPECS].len() as u64;
            log.put(names::SPECS, at, record.encode());
        }
        offset
    }

    fn requests(&self) -> Vec<Request> {
        self.intake
            .borrow()
            .iter()
            .map(|p| Request::decode(p).unwrap())
            .collect()
    }
}

impl Log for Cluster {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        assert_ne!(stream.name, names::INTAKE, "fx reads sys.intake");
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        assert_ne!(stream.name, names::INTAKE, "fx reads sys.intake");
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(
        &self,
        stream: &StreamRef,
        micros: u64,
    ) -> Result<Option<u64>, ReadError> {
        self.log.borrow().offset_for_time(stream, micros).await
    }
}

impl Caches for Cluster {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        self.log.borrow().entries(cache).await
    }

    async fn version(&self, _: &str, _: &str) -> Result<Option<u64>, ReadError> {
        panic!("fx run asks for no version")
    }

    async fn storage_machines(&self) -> Result<Option<Machines>, ReadError> {
        self.log.borrow().storage_machines().await
    }
}

/// A node that reads record level `reads`, with room for more.
fn node(reads: u32) -> Vec<u8> {
    format!(r#"{{"version":"0","max_workloads":8,"held":1,"reads":{reads}}}"#).into_bytes()
}

fn put(log: &mut MemLog, cache: &str, key: &str, value: Vec<u8>) {
    let at = (cache.to_owned(), key.to_owned());
    log.caches.insert(at, value);
}

impl Intake for Cluster {
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        self.puts.borrow_mut().push(key.to_owned());
        self.log
            .borrow_mut()
            .caches
            .insert((names::MODULES.to_owned(), key.to_owned()), value);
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
            let other = Request::new(
                "third",
                spec_of("third", &"c".repeat(64), vec!["x".into()]),
                1,
                3,
            );
            self.land(other.encode(), "carol", Admission::Decides);
        }
        let tail = self.intake.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let offset = self.land(payload, ME, self.admission);
        if self.moving.get() > 0 {
            self.log
                .borrow_mut()
                .unserved
                .borrow_mut()
                .insert(names::output_stream(names::ADMISSION), self.moving.get());
        }
        if self.lose.get() {
            return Err(WriteError::Unknown(
                "no answer within 30 seconds".to_owned(),
            ));
        }
        Ok(Published::Written(offset))
    }
}

fn ask(inputs: &[&str]) -> Ask {
    Ask {
        id: ID.to_owned(),
        inputs: inputs.iter().map(|s| (*s).to_owned()).collect(),
        settings: GuestSettings::default(),
        reads: 0,
        snapshot_every: spec::DEFAULT_SNAPSHOT_EVERY,
        limits: Limits::default(),
        copies: None,
        expects: Labels::new(),
        wait: Duration::from_secs(60),
    }
}

/// `threshold` over `orders`, on `settings`.
fn ask_set(settings: &[(&str, &str)]) -> Ask {
    Ask {
        settings: set(settings),
        reads: contract_reads(contract(THRESHOLD), &FX).unwrap(),
        ..ask(&["orders"])
    }
}

fn threshold() -> Module {
    Module::new(THRESHOLD.to_vec())
}

/// Why `ask` was refused, with nothing written.
fn unasked(cluster: &Cluster, ask: &Ask, module: &Module) -> String {
    let before = cluster.intake.borrow().len();
    let refused = submit(cluster, ask, module);
    let Err(Stopped::Unasked(why)) = refused else {
        panic!("{refused:?}")
    };
    assert!(cluster.puts.borrow().is_empty() && cluster.publishes.borrow().is_empty());
    assert_eq!(cluster.intake.borrow().len(), before);
    format!("{why:#}")
}

fn counter() -> Module {
    Module {
        hash: module::hash(COUNTER),
        bytes: COUNTER.to_vec(),
    }
}

fn submit(cluster: &Cluster, ask: &Ask, module: &Module) -> Result<Submitted, Stopped> {
    let mut upload = Upload::NotTried;
    on_paused_clock(run(cluster, cluster, ask, module, &FX, &mut upload))
}

#[test]
fn runs_a_module_through_admission_as_the_user() {
    let cluster = Cluster::new(Admission::Decides);
    let module = counter();
    let submitted = submit(&cluster, &ask(&["orders", "prices"]), &module).unwrap();
    // fx's request is the third on intake; its decision and record are
    // after the two already there.
    assert_eq!(
        submitted,
        Submitted {
            id: ID.to_owned(),
            module: module.hash.clone(),
            bytes: COUNTER.len() as u64,
            request: 2,
            settled: Settled::Accepted {
                decision: 2,
                record: 2
            },
            unchecked: vec![],
        }
    );
    // One request, as felixd-core's Request, for felixd's default spec.
    let requests = cluster.requests();
    assert_eq!(requests.len(), 3);
    let request = &requests[2];
    assert_eq!(
        request,
        &Request::new(
            ID,
            spec_of(ID, &module.hash, vec!["orders".into(), "prices".into()]),
            COUNTER.len() as u64,
            REPLICATION_FACTOR
        )
    );
    assert_eq!(request.spec.output, "wl.stats.out");
    assert_eq!(request.spec.owner, None);
    // Admission made the user its owner.
    assert_eq!(cluster.owners.borrow().owner(ID), Some(ME));
    // The module is in the cache under its hash, as felixd reads it.
    let log = cluster.log.borrow();
    let head = &log.caches[&(names::MODULES.to_owned(), module.hash.clone())];
    assert!(matches!(
        module::read_head(&module.hash, head),
        Ok(module::Head::Whole)
    ));
    // The tail came from a refused write, then one write at it.
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 2]);
}

/// Admission would accept it, and the workload would wait for a stream nobody
/// writes.
#[test]
fn a_mistyped_input_is_refused_before_anything_is_written() {
    let cluster = Cluster::new(Admission::Decides);
    let asked = ask(&["orders", "ordres"]);
    let Err(Stopped::Unasked(why)) = submit(&cluster, &asked, &counter()) else {
        panic!()
    };
    let why = why.to_string();
    assert!(why.starts_with("there is no stream ordres,"), "{why}");
    assert!(cluster.puts.borrow().is_empty() && cluster.publishes.borrow().is_empty());
}

#[test]
fn an_input_that_is_there_or_made_with_the_workload_is_not_refused() {
    let cluster = Cluster::new(Admission::Decides);
    // Felix says there is none for a moment, as of one just made.
    let log = cluster.log.borrow();
    log.unserved.borrow_mut().insert("orders".to_owned(), 1);
    drop(log);
    submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    let own = names::input_stream(ID);
    let submitted = submit(&cluster, &ask(&[&own]), &counter()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
}

#[test]
fn another_owners_output_is_not_this_users_to_read() {
    let cluster = Cluster::new(Admission::Decides);
    let submitted = submit(&cluster, &ask(&["wl.prices.out"]), &counter()).unwrap();
    let Settled::Rejected { reason, detail, .. } = submitted.settled else {
        panic!("{:?}", submitted.settled)
    };
    assert_eq!(reason, "not_reader");
    assert!(detail.contains("wl.prices.out"), "{detail}");
}

#[test]
fn a_rejection_is_admissions_reason_and_detail() {
    // bob created the workload, so only bob may change it (felixd #380).
    let cluster = Cluster::new(Admission::Decides);
    let theirs = Request::new(ID, spec_of(ID, &"d".repeat(64), vec!["in".into()]), 1, 3);
    cluster.land(theirs.encode(), "bob", Admission::Decides);
    let submitted = submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    let Settled::Rejected {
        decision,
        reason,
        detail,
    } = submitted.settled
    else {
        panic!("{:?}", submitted.settled)
    };
    assert_eq!((submitted.request, decision), (3, 3));
    assert_eq!(reason, "not_owner");
    assert!(!detail.is_empty());
}

#[test]
fn without_admission_nothing_is_written() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.log.borrow_mut().cache.remove(names::ADMISSION);
    let Err(Stopped::NoAdmission(why)) = submit(&cluster, &ask(&["orders"]), &counter()) else {
        panic!()
    };
    assert!(format!("{why:#}").contains("admission does not run"));
    assert!(cluster.puts.borrow().is_empty());
    assert!(cluster.publishes.borrow().is_empty());
}

#[test]
fn inputs_felixd_would_refuse_are_refused_before_writing() {
    let cluster = Cluster::new(Admission::Decides);
    for inputs in [&[][..], &["orders", "orders"], &["sys.specs"]] {
        let Err(Stopped::Unasked(_)) = submit(&cluster, &ask(inputs), &counter()) else {
            panic!("{inputs:?}")
        };
    }
    assert!(cluster.puts.borrow().is_empty());
    assert!(cluster.publishes.borrow().is_empty());
}

#[test]
fn the_settings_are_in_the_spec_asked_for() {
    let cluster = Cluster::new(Admission::Decides);
    let submitted = submit(&cluster, &ask_set(&[("above", "80")]), &threshold()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
    assert_eq!(submitted.unchecked, [""; 0]);
    let requests = cluster.requests();
    let spec = &requests.last().unwrap().spec;
    assert_eq!(spec.settings, set(&[("above", "80")]));
    assert_eq!(spec.reads, spec::SETTINGS_READS);
}

/// It would drop them, or not know the module's contract, and nobody would be
/// told.
#[test]
fn a_cluster_older_than_settings_is_not_asked() {
    let cluster = Cluster::new(Admission::Decides);
    let old = node(spec::SETTINGS_READS - 1);
    put(&mut cluster.log.borrow_mut(), names::NODES, "node-a", old);
    // The contract alone needs it.
    for settings in [&[("above", "80")][..], &[]] {
        let why = unasked(&cluster, &ask_set(settings), &threshold());
        assert!(
            why.contains("record level 12") && why.contains("nothing was written"),
            "{why}"
        );
    }
    // A module that needs neither still runs there.
    submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
}

#[test]
fn what_could_not_be_checked_is_said() {
    let cluster = Cluster::new(Admission::Decides);
    let lease = (names::LEASES.to_owned(), names::ADMISSION.to_owned());
    cluster.log.borrow_mut().caches.remove(&lease);
    let submitted = submit(&cluster, &ask_set(&[("above", "80")]), &threshold()).unwrap();
    assert!(
        matches!(submitted.unchecked.as_slice(), [one] if one.contains("no machine seems to run admission")),
        "{:?}",
        submitted.unchecked
    );
}

#[test]
fn a_spec_recorded_without_its_settings_is_not_taken_as_asked() {
    let cluster = Cluster::new(Admission::OlderNode);
    let refused = submit(&cluster, &ask_set(&[("above", "80")]), &threshold());
    let Err(Stopped::Unsettled { request, why }) = refused else {
        panic!("{refused:?}")
    };
    assert_eq!(request, 2);
    assert!(format!("{why:#}").contains("without its settings"));
}

#[test]
fn the_name_service_is_not_run_through_admission() {
    // It is a system workload, which may read its own requests, so felixd-core
    // lets the inputs pass and admission says no.
    let cluster = Cluster::new(Admission::Decides);
    let names = Ask {
        id: names::NAME_SERVICE.to_owned(),
        ..ask(&["sys.names.in"])
    };
    let submitted = submit(&cluster, &names, &counter()).unwrap();
    assert!(
        matches!(submitted.settled, Settled::Rejected { .. }),
        "{submitted:?}"
    );
    // Another workload may still read no system stream.
    let other = submit(&cluster, &ask(&["sys.names.in"]), &counter());
    assert!(matches!(other, Err(Stopped::Unasked(_))));
}

#[test]
fn a_refused_publish_is_tried_again_at_the_tail_it_carries() {
    let cluster = Cluster::new(Admission::Decides);
    // Someone publishes before each of fx's next two writes.
    cluster.others.set(2);
    let submitted = submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    assert_eq!(submitted.request, 4);
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 3, 4]);
    assert_eq!(cluster.requests().iter().filter(|r| r.id == ID).count(), 1);
    assert!(matches!(
        submitted.settled,
        Settled::Accepted {
            decision: 4,
            record: 4
        }
    ));
}

#[test]
fn a_lost_answer_is_not_published_again() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.lose.set(true);
    let Err(Stopped::MayHaveAsked { asked_at, why }) =
        submit(&cluster, &ask(&["orders"]), &counter())
    else {
        panic!()
    };
    // It names where it asked, so a script can look there rather than ask
    // twice.
    assert_eq!(asked_at, 2);
    assert!(format!("{why:#}").contains("may have been published at sys.intake:2"));
    assert_eq!(cluster.requests().iter().filter(|r| r.id == ID).count(), 1);
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 2]);
}

#[test]
fn a_spec_accepted_with_another_module_is_not_taken_as_asked() {
    let cluster = Cluster::new(Admission::OtherModule);
    let Err(Stopped::Unsettled { request, why }) = submit(&cluster, &ask(&["orders"]), &counter())
    else {
        panic!()
    };
    assert_eq!(request, 2);
    assert!(format!("{why:#}").contains("as a different spec"));
}

#[test]
fn a_leader_move_during_the_wait_is_waited_out() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.moving.set(5);
    let submitted = submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    assert!(matches!(
        submitted.settled,
        Settled::Accepted {
            decision: 2,
            record: 2
        }
    ));
    // Every refused read happened, and was waited out.
    let log = cluster.log.borrow();
    let left = log.unserved.borrow()[&names::output_stream(names::ADMISSION)];
    assert_eq!(left, 0);
}

#[test]
fn an_undecided_request_stops_after_the_wait() {
    let cluster = Cluster::new(Admission::Idle);
    let Err(Stopped::Unsettled { request, why }) = submit(&cluster, &ask(&["orders"]), &counter())
    else {
        panic!()
    };
    assert_eq!(request, 2);
    assert!(format!("{why:#}").contains("has not decided the request at sys.intake:2"));
}

#[test]
fn a_spec_accepted_without_a_setting_is_not_taken_as_asked() {
    let cluster = Cluster::new(Admission::Older);
    let Err(Stopped::Unsettled { request, why }) = submit(&cluster, &ask(&["orders"]), &counter())
    else {
        panic!()
    };
    assert_eq!(request, 2);
    assert!(format!("{why:#}").contains("as a different spec"));
}

#[test]
fn a_skipped_spec_record_is_not_a_run() {
    let cluster = Cluster::new(Admission::Skips);
    let Err(Stopped::Unsettled { why, .. }) = submit(&cluster, &ask(&["orders"]), &counter())
    else {
        panic!()
    };
    assert!(format!("{why:#}").contains("passed over it"));
}

#[test]
fn fx_runs_spec_needs_no_record_level() {
    // So every admission module reads it whole, and the level check felixd
    // makes before a request with newer settings has nothing to check.
    let spec = spec_of(ID, &"a".repeat(64), vec!["orders".into()]);
    assert_eq!(spec.reads_needed(), None);
    assert_eq!(spec.reads, 0);
}

/// Workload `ID` as it stands: its spec in the workloads cache, and output
/// written when `ran`.
fn existing(cluster: &Cluster, spec: &WorkloadSpec, ran: bool) {
    let mut log = cluster.log.borrow_mut();
    log.cache.insert(ID.to_owned(), spec.encode());
    if ran {
        log.put(&names::output_stream(ID), 0, vec![4, 1]);
    }
}

#[test]
fn another_module_for_a_workload_with_output_is_refused_before_writing() {
    let cluster = Cluster::new(Admission::Decides);
    existing(
        &cluster,
        &spec_of(ID, &"d".repeat(64), vec!["orders".into()]),
        true,
    );
    let Err(Stopped::Unasked(why)) = submit(&cluster, &ask(&["orders"]), &counter()) else {
        panic!()
    };
    assert!(format!("{why:#}").contains("already has output, and it runs module dddd"));
    assert!(cluster.puts.borrow().is_empty());
    assert!(cluster.publishes.borrow().is_empty());
    // Other inputs too.
    existing(
        &cluster,
        &spec_of(ID, &module::hash(COUNTER), vec!["prices".into()]),
        true,
    );
    let Err(Stopped::Unasked(why)) = submit(&cluster, &ask(&["orders"]), &counter()) else {
        panic!()
    };
    assert!(format!("{why:#}").contains("it reads prices"));
}

#[test]
fn the_same_module_and_inputs_again_go_through() {
    let cluster = Cluster::new(Admission::Decides);
    existing(
        &cluster,
        &spec_of(ID, &module::hash(COUNTER), vec!["orders".into()]),
        true,
    );
    let submitted = submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
}

#[test]
fn a_stopped_workload_is_run_again_as_it_was() {
    let cluster = Cluster::new(Admission::Decides);
    let mut stopped = spec_of(ID, &module::hash(COUNTER), vec!["orders".into()]);
    stopped.state = WorkloadState::Stopped;
    existing(&cluster, &stopped, true);
    let submitted = submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
    let requests = cluster.requests();
    let asked = requests.iter().find(|r| r.id == ID).unwrap();
    assert_eq!(asked.spec.state, WorkloadState::Running);
}

#[test]
fn what_is_expected_of_its_inputs_stays_when_it_is_run_again() {
    let cluster = Cluster::new(Admission::Decides);
    let mut stopped = spec_of(ID, &module::hash(COUNTER), vec!["orders".into()]);
    stopped.state = WorkloadState::Stopped;
    let watched = Labels::from([("expect.1".to_owned(), "30s".to_owned())]);
    stopped.labels.clone_from(&watched);
    existing(&cluster, &stopped, true);
    let mut asked = ask(&["orders"]);
    let found = on_paused_clock(look(&cluster, &asked, &counter(), &FX)).unwrap();
    assert_eq!((&found.reasons, &found.expects), (&vec![], &watched));
    submit(&cluster, &asked, &counter()).unwrap();
    let sent = cluster.intake.borrow().last().unwrap().clone();
    let request = Request::decode(&sent).unwrap();
    assert_eq!(request.spec.labels, watched);
    // What is shown is what was sent.
    asked.expects = found.expects;
    let shown: Value = serde_json::from_str(&shown(&asked, &counter())).unwrap();
    assert_eq!(shown, serde_json::from_slice::<Value>(&sent).unwrap());
    // Another label is still not dropped without a word.
    let cluster = Cluster::new(Admission::Decides);
    stopped.labels.insert("team".to_owned(), "heat".to_owned());
    existing(&cluster, &stopped, true);
    let why = unasked(&cluster, &ask(&["orders"]), &counter());
    assert!(why.contains("sets labels"), "{why}");
}

#[test]
fn a_workload_that_never_ran_takes_another_module() {
    let cluster = Cluster::new(Admission::Decides);
    existing(
        &cluster,
        &spec_of(ID, &"d".repeat(64), vec!["prices".into()]),
        false,
    );
    let submitted = submit(&cluster, &ask(&["orders"]), &counter()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
}

#[test]
fn settings_fx_run_cannot_send_are_not_reset_without_a_word() {
    let cluster = Cluster::new(Admission::Decides);
    let mut spec = spec_of(ID, &module::hash(COUNTER), vec!["orders".into()]);
    spec.snapshot_every = 7;
    spec.limits.fuel_per_call = spec.limits.fuel_per_call.saturating_add(1);
    // What admission and the nodes fill in is not a setting.
    spec.owner = Some("bob".to_owned());
    existing(&cluster, &spec, true);
    let Err(Stopped::Unasked(why)) = submit(&cluster, &ask(&["orders"]), &counter()) else {
        panic!()
    };
    let why = format!("{why:#}");
    assert!(why.contains("sets limits, snapshot every"), "{why}");
    assert!(!why.contains("owner"), "{why}");
    assert!(cluster.publishes.borrow().is_empty());
}

#[test]
fn a_workload_is_run_again_only_on_the_settings_it_has() {
    let cluster = Cluster::new(Admission::Decides);
    let has = asked_spec(
        &ask_set(&[("above", "80"), ("for", "3m")]),
        &threshold().hash,
    );
    existing(&cluster, &has, true);
    let asked = ask_set(&[("above", "90"), ("below", "5")]);
    let why = unasked(&cluster, &asked, &threshold());
    assert!(
        why.contains(
            "has other settings: above is \"80\", not \"90\"; for is \"3m\" and was not given; \
             below is not set. It already has output"
        ),
        "{why}"
    );
    let why = unasked(&cluster, &ask_set(&[]), &threshold());
    assert!(why.contains("above is \"80\" and was not given"), "{why}");
    let same = ask_set(&[("for", "3m"), ("above", "80")]);
    let submitted = submit(&cluster, &same, &threshold()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
}

/// Nothing is written with them yet, so another value is only a change. One
/// the command leaves out is more likely forgotten.
#[test]
fn a_workload_that_never_ran_takes_other_settings_and_loses_none() {
    let cluster = Cluster::new(Admission::Decides);
    let has = asked_spec(&ask_set(&[("above", "80")]), &threshold().hash);
    existing(&cluster, &has, false);
    let why = unasked(&cluster, &ask_set(&[("below", "5")]), &threshold());
    assert!(
        why.contains("above is \"80\" and was not given. Give each with --set"),
        "{why}"
    );
    let more = ask_set(&[("above", "90"), ("below", "5")]);
    let submitted = submit(&cluster, &more, &threshold()).unwrap();
    assert!(matches!(submitted.settled, Settled::Accepted { .. }));
}

#[test]
fn a_long_or_odd_value_is_cut_and_escaped() {
    let long = format!("\u{1b}{}", "x".repeat(4000));
    let differ = settings_differ(
        &set(&[("a", &long)]),
        &GuestSettings::default(),
        true,
        escape,
    );
    let shown = format!("a is \"\\x1b{}...\" and was not given", "x".repeat(39));
    assert_eq!(differ, [shown]);
}

#[test]
fn a_module_felixd_does_not_take_by_length_or_contract_is_refused() {
    assert!(size_problem(MOST_BYTES).is_none());
    assert!(size_problem(MOST_BYTES.saturating_add(1)).is_some());
    let why = contract_reads(contract(JOIN), &FX).unwrap_err().to_string();
    assert!(
        why.contains("goes by names, and fx run gives none"),
        "{why}"
    );
}

#[test]
fn settings_are_read_as_fx_reads_them() {
    let read = settings(["above=80", "by=/a=b", "note="]).unwrap();
    assert_eq!(read, set(&[("above", "80"), ("by", "/a=b"), ("note", "")]));
    assert!(settings(["above"]).is_err());
    assert!(
        settings(["a=1", "a=2"])
            .unwrap_err()
            .contains("given twice")
    );
}

#[test]
fn an_input_is_the_stream_its_path_names() {
    assert_eq!(input_stream("/stream/orders").unwrap(), "orders");
    assert_eq!(input_stream("/proc/stats").unwrap(), "wl.stats.out");
    assert!(input_stream("/sys/specs").is_err());
    assert!(input_stream("orders").is_err());
}

#[test]
fn a_look_gives_every_reason_and_writes_nothing() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.log.borrow_mut().cache.remove(names::ADMISSION);
    let asked = ask(&["ordres"]);
    let found = on_paused_clock(look(&cluster, &asked, &counter(), &FX)).unwrap();
    assert!(
        found
            .reasons
            .iter()
            .any(|r| r.contains("admission does not run"))
    );
    assert!(found.reasons.iter().any(|r| r.contains("no stream ordres")));
    assert!(!found.there);
    assert!(cluster.puts.borrow().is_empty() && cluster.publishes.borrow().is_empty());
}

#[test]
fn the_shown_request_is_the_one_published_with_what_was_chosen() {
    let cluster = Cluster::new(Admission::Decides);
    let mut asked = ask(&["orders"]);
    asked.snapshot_every = 5;
    asked.limits.fuel_per_call = 7;
    asked.copies = Some(2);
    let module = counter();
    let shown: Value = serde_json::from_str(&shown(&asked, &module)).unwrap();
    submit(&cluster, &asked, &module).unwrap();
    let published = cluster.intake.borrow().last().unwrap().clone();
    assert_eq!(shown, serde_json::from_slice::<Value>(&published).unwrap());
    let request = Request::decode(&published).unwrap();
    assert_eq!(request.spec.snapshot_every, 5);
    assert_eq!(request.spec.limits.fuel_per_call, 7);
    assert_eq!(request.replication_factor, 2);
}

#[test]
fn a_new_program_gets_the_copies_there_are_machines_for_and_one_there_keeps_its_own() {
    let cluster = Cluster::new(Admission::Decides);
    let machines = |up, named| cluster.log.borrow_mut().machines = Some(Machines { up, named });
    let sent = |cluster: &Cluster| {
        let last = cluster.intake.borrow().last().unwrap().clone();
        Request::decode(&last).unwrap().replication_factor
    };
    let unasked = |cluster: &Cluster, asked: &Ask| match submit(cluster, asked, &counter()) {
        Err(Stopped::Unasked(why)) => format!("{why:#}"),
        other => panic!("{other:?}"),
    };
    let module = counter();
    let mut asked = ask(&["orders"]);
    machines(1, 1);
    submit(&cluster, &asked, &module).unwrap();
    assert_eq!(sent(&cluster), 1);

    asked.copies = Some(3);
    let why = unasked(&cluster, &asked);
    assert!(why.contains("1 storage machine can take one now"), "{why}");
    let found = on_paused_clock(look(&cluster, &asked, &module, &FX)).unwrap();
    assert_eq!((found.copies, found.reasons.len()), (3, 1), "{found:?}");

    // It was made with three, and is asked for again.
    machines(3, 3);
    asked.copies = None;
    submit(&cluster, &asked, &module).unwrap();
    let made = {
        let log = cluster.log.borrow();
        let last = log.streams[names::SPECS].last().unwrap();
        let mut spec = SpecRecord::decode(&last.payload).unwrap().spec;
        spec.record = Some(last.offset);
        spec
    };
    {
        let mut log = cluster.log.borrow_mut();
        log.cache.insert(asked.id.clone(), made.encode());
        log.streams.insert(made.output.clone(), Vec::new());
    }
    // A machine that is down now is no reason against one that has run.
    machines(2, 2);
    submit(&cluster, &asked, &module).unwrap();
    assert_eq!(sent(&cluster), 3);
    asked.copies = Some(1);
    let why = unasked(&cluster, &asked);
    assert!(why.contains("there with 3 of each stream"), "{why}");
    // Unless Felix never opened its streams.
    asked.copies = None;
    cluster.log.borrow_mut().closed.push(made.output.clone());
    let why = unasked(&cluster, &asked);
    assert!(
        why.contains("there and never started: it asks for 3 copies"),
        "{why}"
    );
}

#[test]
fn a_refused_write_names_its_grant() {
    let put = "upload module ab to the modules cache; no request was published: forbidden";
    assert_eq!(missing_grant(put), Some("cache.write on the modules cache"));
    let ask = "find where sys.intake ends; no request was published: forbidden";
    assert_eq!(missing_grant(ask), Some("stream.publish on sys.intake"));
    assert_eq!(
        missing_grant("upload x to the modules cache: no answer"),
        None
    );
}

#[test]
fn the_upload_is_said_however_the_run_ends() {
    let upload = |cluster: &Cluster, inputs: &[&str]| {
        let mut upload = Upload::NotTried;
        let ask = ask(inputs);
        let module = counter();
        let _ = on_paused_clock(run(cluster, cluster, &ask, &module, &FX, &mut upload));
        upload
    };
    let cluster = Cluster::new(Admission::Decides);
    assert_eq!(upload(&cluster, &["ordres"]), Upload::NotTried);
    assert_eq!(upload(&cluster, &["orders"]), Upload::Stored);
    cluster.lose.set(true);
    assert_eq!(upload(&cluster, &["orders"]), Upload::Stored);
}
