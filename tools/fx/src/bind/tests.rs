//! `fx bind` and `fx unbind` against an in-memory cluster whose name
//! service is the program's own `decide`, writing its outputs as felixd
//! would (names.md, "Test plan").

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};

use felixd_core::output::{Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, run as on_paused_clock};
use ninelives_reader::walk::{Page, ReadError};
use nl_names::{Policy, Reason, Tree, decide};

use super::*;
use crate::intake::{Published, WriteError};
use ninelives_reader::testing::names::running;

const ME: &str = "p:alice";
const OPERATOR: &str = "p:operator";
const OUT: &str = "wl.names.out";

/// What the stand-in for the name service does with a request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    /// Decides it with the program's own `decide`.
    Decides,
    /// Never decides it.
    Idle,
}

/// A cluster in memory: the log fx reads, `sys.names.in`, and the name
/// service deciding what lands there.
struct Cluster {
    log: RefCell<MemLog>,
    /// `sys.names.in`: each request's publisher and bytes.
    requests: RefCell<Vec<(String, Vec<u8>)>>,
    /// Every conditional publish, by the offset it expected.
    publishes: RefCell<Vec<u64>>,
    tree: RefCell<Tree>,
    service: Service,
    /// Who fx publishes as.
    me: &'static str,
    /// Requests someone else publishes just before each of fx's next writes.
    others: Cell<u32>,
    /// The next publish at the tail lands, and its answer is lost.
    lose: Cell<bool>,
    /// The next publish is refused as Felix refuses a write it did not take.
    refuse: Cell<bool>,
}

const POLICY: Policy = Policy {
    operators: &[OPERATOR],
};

impl Cluster {
    fn new(service: Service, me: &'static str) -> Cluster {
        let cluster = Cluster {
            log: RefCell::new(running()),
            requests: RefCell::new(Vec::new()),
            publishes: RefCell::new(Vec::new()),
            tree: RefCell::new(Tree::default()),
            service,
            me,
            others: Cell::new(0),
            lose: Cell::new(false),
            refuse: Cell::new(false),
        };
        // Two requests before fx's, decided: one accepted, one rejected.
        let earlier = nl_names::Ask::bind(View::Root, "/svc/prices", stream("prices"));
        cluster.land(&earlier.encode().unwrap(), OPERATOR, Service::Decides);
        cluster.land(&earlier.encode().unwrap(), "bob", Service::Decides);
        cluster
    }

    /// Appends `payload` to `sys.names.in` as `who`, and has the name
    /// service decide it, writing its outputs as felixd writes a step's.
    fn land(&self, payload: &[u8], who: &str, service: Service) -> u64 {
        let offset = self.requests.borrow().len() as u64;
        self.requests
            .borrow_mut()
            .push((who.to_owned(), payload.to_vec()));
        if service == Service::Idle {
            return offset;
        }
        let outputs = decide(
            &POLICY,
            &mut self.tree.borrow_mut(),
            offset,
            Some(who),
            payload,
        );
        let mut log = self.log.borrow_mut();
        for (index, emitted) in (0u32..).zip(&outputs) {
            let header = OutputHeader {
                input_offset: offset,
                index,
            };
            let addressed = Addressed {
                name: emitted.name,
                key: Some(&emitted.key),
                payload: &emitted.payload,
            };
            let record = output::encode_addressed(header, 1, addressed).unwrap();
            let at = log.streams[OUT].len() as u64;
            log.put(OUT, at, record);
        }
        offset
    }

    fn payloads(&self) -> Vec<String> {
        self.requests
            .borrow()
            .iter()
            .map(|(_, p)| String::from_utf8(p.clone()).unwrap())
            .collect()
    }
}

impl Log for Cluster {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        assert_ne!(stream.name, REQUESTS, "fx reads sys.names.in");
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        assert_ne!(stream.name, REQUESTS, "fx reads sys.names.in");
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
    async fn put_module(&self, _key: &str, _value: Vec<u8>) -> Result<(), WriteError> {
        panic!("fx bind uploads no module")
    }

    async fn publish_request(
        &self,
        _payload: Vec<u8>,
        _expected: u64,
    ) -> Result<Published, WriteError> {
        panic!("fx bind publishes nothing on sys.intake")
    }

    async fn publish_name_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        self.publishes.borrow_mut().push(expected);
        if self.refuse.get() {
            return Err(WriteError::NotWritten(ReadError::Refused(
                "the token does not allow stream.publish".to_owned(),
            )));
        }
        if self.others.get() > 0 {
            self.others.set(self.others.get() - 1);
            let other = nl_names::Ask::bind(View::Own, "/svc/other", stream("other"));
            self.land(&other.encode().unwrap(), "carol", Service::Decides);
        }
        let tail = self.requests.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let offset = self.land(&payload, self.me, self.service);
        if self.lose.get() {
            return Err(WriteError::Unknown(
                "no answer within 30 seconds".to_owned(),
            ));
        }
        Ok(Published::Written(offset))
    }
}

fn stream(name: &str) -> Target {
    Target::Stream {
        stream: name.to_owned(),
    }
}

fn ask(path: &str, target: Option<&str>, root: bool) -> Ask {
    Ask {
        request: request(path, target, root).unwrap(),
        wait: Duration::from_secs(60),
    }
}

fn send_to(cluster: &Cluster, ask: &Ask) -> Result<Sent, Stopped> {
    on_paused_clock(send(cluster, cluster, ask))
}

#[test]
fn a_bind_is_names_md_json_and_waits_for_its_decision() {
    let cluster = Cluster::new(Service::Decides, ME);
    let sent = send_to(&cluster, &ask("/svc/orders", Some("stream:orders"), false)).unwrap();
    // The third request; its decision is after the three outputs there.
    assert_eq!(
        (sent.request, sent.decision, sent.requester.as_deref()),
        (2, 3, Some(ME))
    );
    assert_eq!(sent.settled, Settled::Accepted);
    assert_eq!(
        cluster.payloads()[2],
        r#"{"format":1,"op":"bind","view":"own","path":"/svc/orders","target":{"stream":"orders"}}"#
    );
    // The tail came from a refused write, then one write at it.
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 2]);
    // The name service bound it in alice's view.
    let tree = cluster.tree.borrow();
    let entry = tree.get("u:p_3aalice:/svc/orders").unwrap();
    assert_eq!(entry.target, stream("orders"));
    assert_eq!(entry.bound_by, ME);
}

#[test]
fn root_asks_for_the_root_view_which_only_operators_change() {
    let cluster = Cluster::new(Service::Decides, ME);
    let root = ask("/svc/orders", Some("workload:stats"), true);
    let sent = send_to(&cluster, &root).unwrap();
    assert_eq!(
        cluster.payloads()[2],
        r#"{"format":1,"op":"bind","view":"root","path":"/svc/orders","target":{"workload":"stats"}}"#
    );
    assert_eq!(
        sent.settled,
        Settled::Rejected {
            reason: "not_operator".to_owned(),
            detail: "the root view takes binds from operators only".to_owned(),
        }
    );
    let operator = Cluster::new(Service::Decides, OPERATOR);
    let sent = send_to(&operator, &root).unwrap();
    assert_eq!(sent.settled, Settled::Accepted);
    assert!(operator.tree.borrow().get("root:/svc/orders").is_some());
}

#[test]
fn a_cache_target_binds_a_key() {
    let cluster = Cluster::new(Service::Decides, ME);
    let sent = send_to(
        &cluster,
        &ask("/u/p_3aalice/eur", Some("cache:prices/eur"), false),
    )
    .unwrap();
    assert_eq!(sent.settled, Settled::Accepted);
    assert_eq!(
        cluster.payloads()[2],
        r#"{"format":1,"op":"bind","view":"own","path":"/u/p_3aalice/eur","target":{"cache":"prices","key":"eur"}}"#
    );
}

#[test]
fn an_unbind_names_no_target() {
    let cluster = Cluster::new(Service::Decides, ME);
    send_to(&cluster, &ask("/svc/orders", Some("stream:orders"), false)).unwrap();
    let sent = send_to(&cluster, &ask("/svc/orders", None, false)).unwrap();
    assert_eq!(sent.settled, Settled::Accepted);
    assert_eq!(
        cluster.payloads()[3],
        r#"{"format":1,"op":"unbind","view":"own","path":"/svc/orders"}"#
    );
    assert!(
        cluster
            .tree
            .borrow()
            .get("u:p_3aalice:/svc/orders")
            .is_none()
    );
    // Again: nothing is bound there now.
    let sent = send_to(&cluster, &ask("/svc/orders", None, false)).unwrap();
    let Settled::Rejected { reason, .. } = sent.settled else {
        panic!("{:?}", sent.settled)
    };
    assert_eq!(reason, "not_bound");
}

#[test]
fn a_built_in_path_is_refused_before_anything_is_published() {
    for (path, target) in [
        ("/proc/stats", Some("stream:orders")),
        ("/stream/orders", Some("stream:orders")),
        ("/sys/specs", None),
        ("/vm/a", None),
    ] {
        let error = request(path, target, false).unwrap_err();
        assert!(error.starts_with("built_in: "), "{error}");
        assert!(error.contains("nothing was published"), "{error}");
    }
    // send checks too, with the program's reason, and writes nothing.
    let cluster = Cluster::new(Service::Decides, ME);
    let built_in = Ask {
        request: nl_names::Ask::bind(View::Own, "/proc/stats", stream("orders")),
        wait: Duration::from_secs(60),
    };
    let Err(Stopped::Unasked(why)) = send_to(&cluster, &built_in) else {
        panic!("refused")
    };
    assert!(format!("{why:#}").starts_with("built_in: "), "{why:#}");
    assert!(cluster.publishes.borrow().is_empty());
    assert_eq!(cluster.requests.borrow().len(), 2);
}

#[test]
fn what_the_program_rejects_from_anyone_is_refused_with_its_reason() {
    for (path, target, root, reason) in [
        ("svc/orders", Some("stream:orders"), false, Reason::BadPath),
        ("/svc/", Some("stream:orders"), false, Reason::BadPath),
        ("/u/p_3aalice", None, false, Reason::BadPath),
        ("/u/p_3aalice/x", None, true, Reason::NotYours),
        (
            "/svc/orders",
            Some("stream:sys.specs"),
            false,
            Reason::BadTarget,
        ),
        ("/svc/orders", Some("stream:"), false, Reason::BadTarget),
        (
            "/svc/orders",
            Some("workload:Stats"),
            false,
            Reason::BadTarget,
        ),
        (
            "/svc/orders",
            Some("cache:prices/"),
            false,
            Reason::BadTarget,
        ),
    ] {
        let error = request(path, target, root).unwrap_err();
        assert!(
            error.starts_with(&format!("{}: ", reason.word())),
            "{path} {target:?}: {error}"
        );
    }
}

#[test]
fn targets_read_as_kind_colon_name() {
    assert_eq!(parse_target("stream:orders").unwrap(), stream("orders"));
    assert_eq!(
        parse_target("workload:stats").unwrap(),
        Target::Workload {
            workload: "stats".to_owned()
        }
    );
    // The cache's name ends at the first /; the key is the rest.
    assert_eq!(
        parse_target("cache:prices/eur/2026:q4").unwrap(),
        Target::Cache {
            cache: "prices".to_owned(),
            key: "eur/2026:q4".to_owned()
        }
    );
    // The kind ends at the first ':'; the rest is the name, checked later.
    assert_eq!(parse_target("stream:a:b").unwrap(), stream("a:b"));
    for bad in [
        "orders",
        "",
        "file:x",
        "Stream:orders",
        "cache:prices",
        ":x",
    ] {
        assert!(parse_target(bad).is_err(), "{bad}");
    }
    for text in ["stream:orders", "workload:stats", "cache:prices/eur/1"] {
        assert_eq!(target_text(&parse_target(text).unwrap()), text);
    }
}

#[test]
fn no_decision_before_the_wait_ends() {
    let cluster = Cluster::new(Service::Idle, ME);
    let mut slow = ask("/svc/orders", Some("stream:orders"), false);
    slow.wait = Duration::from_secs(5);
    let Err(Stopped::Unsettled { request, why }) = send_to(&cluster, &slow) else {
        panic!("not settled")
    };
    assert_eq!(request, 2);
    let why = format!("{why:#}");
    assert!(why.contains("sys.names.in:2 within 5 seconds"), "{why}");
}

#[test]
fn without_the_name_service_nothing_is_published() {
    let cluster = Cluster::new(Service::Decides, ME);
    cluster.log.borrow_mut().cache.remove(WORKLOAD);
    let Err(Stopped::NotRunning(why)) =
        send_to(&cluster, &ask("/svc/orders", Some("stream:orders"), false))
    else {
        panic!("not running")
    };
    assert!(format!("{why}").contains("nothing was published"));
    assert!(cluster.publishes.borrow().is_empty());
}

#[test]
fn a_refused_write_is_tried_again_at_the_new_tail() {
    // carol's requests land between fx's finding the tail and each write.
    let cluster = Cluster::new(Service::Decides, ME);
    cluster.others.set(2);
    let sent = send_to(&cluster, &ask("/svc/orders", Some("stream:orders"), false)).unwrap();
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 3, 4]);
    assert_eq!(sent.request, 4);
    // Its decision, not carol's, which came after fx read where the
    // decisions ended.
    assert_eq!(sent.settled, Settled::Accepted);
    assert_eq!(sent.requester.as_deref(), Some(ME));
}

#[test]
fn a_lost_answer_is_not_published_again() {
    let cluster = Cluster::new(Service::Decides, ME);
    cluster.lose.set(true);
    let Err(Stopped::MayHaveAsked { asked_at, why }) =
        send_to(&cluster, &ask("/svc/orders", Some("stream:orders"), false))
    else {
        panic!("may have asked")
    };
    assert_eq!(asked_at, 2);
    assert!(
        format!("{why}").contains("look for a decision on wl.names.out"),
        "{why}"
    );
    assert_eq!(*cluster.publishes.borrow(), [u64::MAX, 2]);
}

#[test]
fn a_write_felix_refuses_publishes_nothing() {
    let cluster = Cluster::new(Service::Decides, ME);
    cluster.refuse.set(true);
    let Err(Stopped::Unasked(why)) =
        send_to(&cluster, &ask("/svc/orders", Some("stream:orders"), false))
    else {
        panic!("unasked")
    };
    assert!(
        format!("{why:#}").contains("no request was published"),
        "{why:#}"
    );
    assert_eq!(cluster.requests.borrow().len(), 2);
}

#[test]
fn the_decision_is_shown_escaped() {
    let sent = Sent {
        ask: nl_names::Ask::bind(View::Root, "/svc/orders", stream("orders")),
        request: 41,
        decision: 87,
        requester: Some("p:\u{1b}[31mbob".to_owned()),
        settled: Settled::Rejected {
            reason: "not_operator".to_owned(),
            detail: "the root view takes binds from operators only\n\u{7}".to_owned(),
        },
    };
    assert_eq!(
        text(&sent),
        "bind /svc/orders to stream:orders in the root view\n\
         request sys.names.in:41, as p:\\x1b[31mbob\n\
         rejected by wl.names.out:87: not_operator: the root view takes binds from operators \
         only\\x0a\\x07\n"
    );
    let value: Value = serde_json::from_str(&json(&sent)).unwrap();
    assert_eq!(
        value,
        json!({
            "op": "bind",
            "view": "root",
            "path": "/svc/orders",
            "target": {"stream": "orders"},
            "request": 41,
            "decision": 87,
            "requester": "p:\\x1b[31mbob",
            "outcome": "rejected",
            "reason": "not_operator",
            "detail": "the root view takes binds from operators only\\x0a\\x07",
            "complete": true,
        })
    );
    let unbound = Sent {
        ask: nl_names::Ask::unbind(View::Own, "/svc/orders"),
        request: 3,
        decision: 5,
        requester: Some(ME.to_owned()),
        settled: Settled::Accepted,
    };
    assert_eq!(
        text(&unbound),
        "unbind /svc/orders in the own view\nrequest sys.names.in:3, as p:alice\naccepted by \
         wl.names.out:5\n"
    );
    let value: Value = serde_json::from_str(&json(&unbound)).unwrap();
    assert_eq!(value["target"], Value::Null);
    assert_eq!(value["outcome"], "accepted");
}
