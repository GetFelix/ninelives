#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};

use felixd_core::admission::{self, Outcome, Owners, Policy};
use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::spec::SpecRecord;

use super::*;
use crate::at::tests::{COUNTER, FAULTY, THRESHOLD, set};
use ninelives_reader::testing::{MemLog, run as on_paused_clock};
use ninelives_reader::walk::{Page, ReadError};
use ninelives_start::writes::{Published, WriteError};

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
        let mut log = MemLog::default();
        // Admission runs, and has decided requests before.
        log.cache.insert(
            names::ADMISSION.to_owned(),
            spec_of(names::ADMISSION, "a", vec![]).encode(),
        );
        let decisions = names::output_stream(names::ADMISSION);
        log.streams.insert(decisions.clone(), Vec::new());
        log.streams.insert(names::SPECS.to_owned(), Vec::new());
        for input in ["orders", "prices", "sys.names.in", "wl.prices.out"] {
            log.streams.insert(input.to_owned(), Vec::new());
        }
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
        let mut decision = admission::decide(
            &self.policy,
            &mut self.owners.borrow_mut(),
            offset,
            Some(who),
            &payload,
        );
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
        wait: Duration::from_secs(60),
    }
}

fn counter() -> Module {
    check(COUNTER).unwrap();
    Module {
        hash: module::hash(COUNTER),
        bytes: COUNTER.to_vec(),
    }
}

fn submit(cluster: &Cluster, ask: &Ask, module: &Module) -> Result<Submitted, Stopped> {
    on_paused_clock(run(cluster, cluster, ask, module))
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
fn a_module_felixd_would_refuse_is_refused_before_connecting() {
    assert!(check(b"\0asm\x01\0\0\0").is_err());
    assert!(check(b"not wasm").is_err());
    // A component that imports what felixd does not give.
    assert!(check(COUNTER).is_ok() && check(FAULTY).is_ok());
    let dir = std::env::temp_dir().join(format!("fx-run-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.wasm");
    std::fs::write(&bad, b"not wasm").unwrap();
    let error = read_module(bad.to_str().unwrap()).unwrap_err();
    assert!(format!("{error:#}").contains("not a module felixd runs"));
    let good = dir.join("counter.wasm");
    std::fs::write(&good, COUNTER).unwrap();
    let module = read_module(good.to_str().unwrap()).unwrap();
    assert_eq!(module.hash, module::hash(COUNTER));
    assert!(read_module(dir.join("missing.wasm").to_str().unwrap()).is_err());
}

#[test]
fn a_module_that_takes_settings_is_not_run_without_them() {
    let dir = std::env::temp_dir().join(format!("fx-run-set-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let (threshold, counter) = (file("t.wasm", THRESHOLD), file("c.wasm", COUNTER));
    let error = read_plain_module(&threshold).unwrap_err().to_string();
    assert!(
        error.contains("contract 0.5.0, which takes settings"),
        "{error}"
    );
    assert!(read_plain_module(&counter).is_ok());
    // A library entry gives them, so its module is taken.
    assert!(read_module(&threshold).is_ok());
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
fn settings_are_kept_whether_or_not_the_workload_ran() {
    for (ran, said) in [
        (true, "it began with other settings"),
        (false, "sets reads, settings"),
    ] {
        let cluster = Cluster::new(Admission::Decides);
        let mut spec = spec_of(ID, &module::hash(COUNTER), vec!["orders".into()]);
        spec.settings = set(&[("above", "80")]);
        existing(&cluster, &spec, ran);
        let Err(Stopped::Unasked(why)) = submit(&cluster, &ask(&["orders"]), &counter()) else {
            panic!()
        };
        let why = format!("{why:#}");
        assert!(why.contains(said), "{why}");
        assert!(cluster.publishes.borrow().is_empty());
    }
}
