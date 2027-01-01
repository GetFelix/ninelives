#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};

use ninelives_reader::testing::{MemLog, entry, output, run};
use nl_ipam::alloc::{Cause as NetCause, Input as NetInput, Record};
use nl_vm_placement::pick::PLUGINS;
use nl_vm_placement::placement::action;
use nl_vm_placement::{Cause, Input, Machine, Of};

use super::*;

fn env(_: &str) -> Option<String> {
    None
}

fn settings() -> Vec<String> {
    [
        "--brokers",
        "felix.lab:5000",
        "--server-name",
        "felix.lab",
        "--ca-file",
        "/ca.pem",
        "--tenant",
        "t",
        "--namespace",
        "ns",
        "--token-file",
        "/token",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn parsed(words: &[&str]) -> Result<Command, String> {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    args.extend(settings());
    parse(&args, &env)
}

fn given(words: &[&str]) -> Given {
    match parsed(words).unwrap() {
        Command::Undo(given) => *given,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_path_and_a_moment_are_read_for_dry_run_and_live_send() {
    let g = given(&["/vm/db", "--to", "2026-12-26T14:00:00Z", "--dry-run"]);
    assert_eq!(g.what, What::Vm("db".to_owned()));
    assert_eq!(
        g.to,
        To::Time(rfc3339_micros("2026-12-26T14:00:00Z").unwrap())
    );
    assert!(g.dry_run);
    assert_eq!((g.max_inputs, g.json), (MAX_INPUTS, false));
    let g = given(&["/net/lab", "--to", "4711", "--dry-run", "--json"]);
    assert_eq!(
        (g.what, g.to, g.json, g.dry_run),
        (
            What::Network("lab".to_owned()),
            To::Request(4711),
            true,
            true
        )
    );
    let g = given(&[
        "--dry-run",
        "/vol/pgdata",
        "--to",
        "last",
        "--max-inputs",
        "9",
    ]);
    assert_eq!(
        (g.what, g.to, g.max_inputs),
        (What::Volume("pgdata".to_owned()), To::Last, 9)
    );
    // Live send without --dry-run is accepted, with optional --wait-secs.
    let g = given(&["/vm/db", "--to", "last", "--wait-secs", "45"]);
    assert!(!g.dry_run);
    assert_eq!(g.wait, Duration::from_secs(45));
    // --wait-secs is rejected with --dry-run.
    assert!(parsed(&["/vm/db", "--to", "last", "--dry-run", "--wait-secs", "10"]).is_err());
    for words in [
        vec!["/vm/db", "--dry-run"],
        vec!["/vm/DB", "--to", "last", "--dry-run"],
        vec!["/app/shop", "--to", "last", "--dry-run"],
        vec!["/proc/vm-placement", "--to", "last", "--dry-run"],
        vec!["vm/db", "--to", "last", "--dry-run"],
        vec!["/vm/db", "/vm/web", "--to", "last", "--dry-run"],
        vec!["/vm/db", "--to", "yesterday", "--dry-run"],
        vec!["/vm/db", "--to", "last", "--to", "1", "--dry-run"],
        vec!["/vm/db", "--to", "last", "--dry-run", "--max-inputs", "0"],
        vec!["/vm/db", "--to", "last", "--dry-run", "--yes"],
    ] {
        assert!(parsed(&words).is_err(), "{words:?}");
    }
    // The settings are required, as for every command that connects.
    let bare: Vec<String> = ["/vm/db", "--to", "last", "--dry-run"]
        .map(str::to_owned)
        .to_vec();
    assert!(parse(&bare, &env).is_err());
    assert!(matches!(
        parse(&["--help".to_owned()], &env),
        Ok(Command::Help)
    ));
}

/// `vm-placement`'s state, stepped as its workload steps it.
struct Placed {
    p: Placement,
    offset: u64,
}

impl Placed {
    fn new() -> Self {
        let mut p = Placement::new();
        p.step(Input::Machine {
            host: "node-1".to_owned(),
            facts: Some(Machine {
                vcpus: 64,
                memory_mib: 1 << 17,
                pool_bytes: 4 << 40,
                labels: BTreeSet::new(),
                plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
                heard: BTreeMap::new(),
                arm: false,
                stops_ms: 0,
                migrate_addr: None,
            }),
        });
        p.step(Input::Network {
            name: "office".to_owned(),
            vlan: Some(120),
            copy: None,
            addr: None,
        });
        Self { p, offset: 0 }
    }

    fn ask(&mut self, kind: &str, name: &str, body: Value) {
        self.offset += 1;
        let out = self.p.step(Input::Decision {
            cause: Cause {
                stream: "wl.admission.out".to_owned(),
                offset: self.offset,
                request: self.offset,
            },
            by: "ann".to_owned(),
            of: Of::kind(kind),
            name: name.to_owned(),
            action: action(kind, &body).unwrap(),
        });
        // The storage driver says each new volume is made.
        for o in out {
            let nl_vm_placement::Output::Desired {
                key,
                value: Some(value),
            } = o
            else {
                continue;
            };
            let Some(id) = key.strip_prefix("storage-local.volume.") else {
                continue;
            };
            let v: Value = serde_json::from_slice(&value).unwrap();
            self.p.step(Input::Volume {
                host: "node-1".to_owned(),
                id: id.to_owned(),
                length: v["length"].as_u64(),
                owner: v["owner"].as_str().map(str::to_owned),
                has: nl_vm_placement::placement::Has::default(),
                why: None,
            });
        }
    }
}

/// A VM with its own disk named, and a card with a fixed address.
fn db(memory_mib: u64) -> Value {
    json!({"vcpus": 2, "memory_mib": memory_mib,
        "disks": [{"size_gib": 20, "boot": true, "name": "db-root"}],
        "nics": [{"network": "office", "address": "10.20.0.40"}]})
}

/// A cluster with db made, then grown to 8 GiB of memory.
fn reconfigured() -> (Placement, Placement) {
    let mut c = Placed::new();
    c.ask("ninelives:vm/create@1", "db", db(2048));
    let then = c.p.clone();
    let mut changed = db(8192);
    changed["disks"] = json!([{"volume": "db-root", "boot": true}]);
    c.ask("ninelives:vm/reconfigure@1", "db", changed);
    (then, c.p)
}

#[test]
fn a_vm_is_compared_by_vm_placements_own_undo() {
    let (then, now) = reconfigured();
    let shown = vm(&then, &now, "db");
    assert_eq!(
        shown.changes,
        vec!["memory 8192 MiB -> 2048 MiB".to_owned()]
    );
    assert_eq!(shown.refused, None);
    let (kind, key, body) = shown.request.clone().unwrap();
    assert_eq!(
        (kind.as_str(), key.as_str()),
        (ninelives_reader::vms::RECONFIGURE, "db")
    );
    // The body is one vm-placement and fx take: the disk by its volume, the
    // card with its fixed address.
    assert!(crate::vm::check(&body).is_ok(), "{body}");
    assert!(nl_vm_placement::body::vm(&body).is_ok());
    assert_eq!(body["memory_mib"], 2048);
    assert_eq!(body["disks"][0]["volume"], "db-root");
    assert_eq!(body["nics"][0]["address"], "10.20.0.40");
    // What is the same, and what wasn't there.
    assert_eq!(
        vm(&now, &now, "db").nothing.as_deref(),
        Some("it is as it was")
    );
    let none = vm(&Placed::new().p, &now, "db");
    assert_eq!(none.left, vec!["there was no such VM then".to_owned()]);
    assert!(none.request.is_none());
}

#[test]
fn a_volume_says_only_whether_it_is_there_as_it_was() {
    let mut c = Placed::new();
    c.ask(
        "ninelives:volume/create@1",
        "pgdata",
        json!({"size_gib": 100, "on": {"machine": "node-1"}}),
    );
    let then = c.p.clone();
    assert!(volume(&then, &c.p, "pgdata").nothing.is_some());
    assert_eq!(
        volume(&Placed::new().p, &c.p, "pgdata").nothing.as_deref(),
        Some("there was no such volume then")
    );
    c.ask(
        "ninelives:volume/grow@1",
        "pgdata",
        json!({"size_gib": 200}),
    );
    let grown = volume(&then, &c.p, "pgdata");
    assert_eq!(
        grown.left,
        vec!["pgdata was grown from 100 to 200 GiB, and a volume can't shrink".to_owned()]
    );
    assert!(grown.request.is_none());
    let deleted = volume(&then, &Placed::new().p, "pgdata");
    assert!(
        deleted.left[0].starts_with("pgdata was deleted since"),
        "{deleted:?}"
    );
    assert!(deleted.request.is_none());
}

fn ipam_step(ipam: &mut Ipam, at: u64, name: &str, ask: NetworkRequest) {
    ipam.step(&Record {
        at_ms: at,
        cause: NetCause {
            stream: "wl.admission.out".to_owned(),
            offset: at,
        },
        input: NetInput::Request {
            name: name.to_owned(),
            ask,
        },
    });
}

#[test]
fn a_network_is_compared_by_the_address_controllers_own_undo() {
    let mut ipam = Ipam::new(1000);
    let made = json!({"kind": "private", "subnet": "10.20.0.0/24",
        "pool": ["10.20.0.10", "10.20.0.99"], "gateway": "10.20.0.1", "vlan": 3001});
    let (kind, ask) = nl_ipam::body::create(&made).unwrap();
    ipam_step(&mut ipam, 1, "lab", NetworkRequest::Create(kind, ask));
    let then = ipam.clone();
    let change = json!({"subnet": "10.20.0.0/24", "pool": ["10.20.0.10", "10.20.0.99"]});
    let ask = nl_ipam::body::change(&change).unwrap();
    ipam_step(&mut ipam, 2, "lab", NetworkRequest::Change(ask));
    let shown = network(&then, &ipam, "lab");
    assert_eq!(shown.changes, vec!["gateway none -> 10.20.0.1".to_owned()]);
    assert_eq!(shown.refused, None);
    let (kind, key, body) = shown.request.unwrap();
    assert_eq!(
        (kind.as_str(), key.as_str()),
        ("ninelives:network/change@1", "lab")
    );
    // The body reads as the address controller's own body reads a change.
    let read = nl_ipam::body::change(&body).unwrap();
    assert_eq!(read.gateway, Some("10.20.0.1".parse().unwrap()));
    assert_eq!(read.vlan, None, "it has its VLAN, so none is named");
    assert_eq!(
        network(&ipam, &ipam, "lab").nothing.as_deref(),
        Some("it is as it was")
    );
    assert_eq!(
        network(&Ipam::new(1000), &ipam, "lab").nothing.as_deref(),
        Some("there was no such network then")
    );
    // A deleted one is made again, as it was: its VLAN named.
    let mut gone = ipam.clone();
    ipam_step(&mut gone, 3, "lab", NetworkRequest::Delete);
    let (kind, _, body) = network(&then, &gone, "lab").request.unwrap();
    assert_eq!(kind, "ninelives:network/create@1");
    let (kind, read) = nl_ipam::body::create(&body).unwrap();
    assert_eq!((kind, read.vlan), (nl_ipam::Kind::Private, Some(3001)));
}

#[test]
fn a_controllers_state_reads_as_its_snapshot_lays_it_out() {
    let mut c = VmController::default();
    let settings = nl_vm_placement::controller::Settings::read([("issuer", "lab")]).unwrap();
    c.step(
        &settings,
        nl_vm_placement::controller::Read {
            stream: "wl.ipam.out",
            offset: 0,
            key: b"network/office",
            payload: br#"{"format":1,"vlan":120}"#,
            publisher: None,
            at_ms: 0,
        },
    )
    .unwrap();
    // As the controllers' shell writes a snapshot.
    let bytes = postcard::to_stdvec(&c).unwrap();
    let read = placement_state(Some(&bytes)).unwrap();
    assert_eq!(read.inspect(), c.inspect());
    assert_eq!(
        placement_state(None).unwrap().inspect(),
        VmController::default().inspect()
    );
    let mut more = bytes.clone();
    more.push(0);
    assert!(placement_state(Some(&more)).is_err());
    assert!(placement_state(Some(&[0xff; 3])).is_err());
    let ipam = postcard::to_stdvec(&IpamController::default()).unwrap();
    assert!(ipam_state(Some(&ipam)).is_ok());
}

/// A decision of admission's, as its output record holds it.
fn decided(request: u64, outcome: &str, kind: &str, key: &str) -> Vec<u8> {
    let value = json!({"format": 1, "request": request, "outcome": outcome,
        "type": kind, "key": key, "body": {}});
    output(1, request, value.to_string().as_bytes())
}

/// Admission's decisions at 0 to 3, and `vm-placement`'s merge log, whose
/// steps 1, 3, 5 and 6 are those decisions (input 0), between records of its
/// other inputs.
fn merged() -> MemLog {
    let mut log = MemLog::default();
    let admission = "wl.admission.out";
    log.put(
        admission,
        0,
        decided(10, "granted", "ninelives:vm/create@1", "db"),
    );
    log.put(
        admission,
        1,
        decided(11, "granted", "ninelives:network/create@1", "lab"),
    );
    log.put(
        admission,
        2,
        decided(12, "rejected", "ninelives:vm/reconfigure@1", "db"),
    );
    log.put(
        admission,
        3,
        decided(13, "granted", "ninelives:vm/reconfigure@1", "db"),
    );
    let steps = [
        (1, 0),
        (0, 0),
        (1, 1),
        (0, 1),
        (2, 0),
        (0, 2),
        (0, 3),
        (1, 2),
    ];
    for (at, (input, offset)) in (0_u64..).zip(steps) {
        log.put("wl.vm-placement.merge", at, entry(1, input, offset));
    }
    log
}

fn feed() -> (StreamRef, Option<u16>) {
    (StreamRef::named("wl.vm-placement.merge"), Some(0))
}

#[test]
fn the_moment_is_the_step_of_the_decision_it_names() {
    let log = merged();
    let db = What::Vm("db".to_owned());
    // After request 10: the step that is wl.admission.out:0.
    let (m, said) = run(moment(&log, &db, To::Request(10), &feed())).unwrap();
    assert_eq!(m, Moment::At(Target::Offset(1)));
    assert_eq!((said.decision, said.step), (Some(0), Some(1)));
    // Before the latest granted change of db: request 13, the step at 6.
    let (m, said) = run(moment(&log, &db, To::Last, &feed())).unwrap();
    assert_eq!(m, Moment::At(Target::Offset(5)));
    assert_eq!(said.decision, Some(3));
    // The latest about network lab is wl.admission.out:1, at step 3.
    let lab = What::Network("lab".to_owned());
    let (m, _) = run(moment(&log, &lab, To::Last, &feed())).unwrap();
    assert_eq!(m, Moment::At(Target::Offset(2)));
    // A request admission refused is still a moment.
    let (m, _) = run(moment(&log, &db, To::Request(12), &feed())).unwrap();
    assert_eq!(m, Moment::At(Target::Offset(5)));
    // A time is felixd's own.
    let (m, said) = run(moment(&log, &db, To::Time(7), &feed())).unwrap();
    assert_eq!((m, said.step), (Moment::At(Target::Time(7)), None));
    // What isn't there is said.
    assert!(run(moment(&log, &db, To::Request(99), &feed())).is_err());
    let web = What::Vm("web".to_owned());
    assert!(run(moment(&log, &web, To::Last, &feed())).is_err());
    // A decision the controller hasn't stepped yet.
    let mut log = merged();
    log.put(
        "wl.admission.out",
        4,
        decided(14, "granted", "ninelives:vm/start@1", "db"),
    );
    let late = run(moment(&log, &db, To::Last, &feed())).unwrap_err();
    assert!(format!("{late:#}").contains("not stepped"), "{late:#}");
    // The first step of all is before anything: the state it starts with.
    let mut log = MemLog::default();
    log.put(
        "wl.admission.out",
        0,
        decided(10, "granted", "ninelives:vm/create@1", "db"),
    );
    log.put("wl.vm-placement.merge", 0, entry(1, 0, 0));
    let (m, said) = run(moment(&log, &db, To::Last, &feed())).unwrap();
    assert_eq!((m, said.step), (Moment::Before, None));
    // The latest granted request about it is what an undo names as if.
    assert_eq!(run(seen(&merged(), "vm", "db")).unwrap(), Some(13));
    assert_eq!(run(seen(&merged(), "volume", "db")).unwrap(), None);
}

#[test]
fn what_it_shows_is_escaped_and_says_nothing_was_sent() {
    let (then, now) = reconfigured();
    let mut shown = vm(&then, &now, "db");
    shown.path = "/vm/db".to_owned();
    shown.controller = VM_PLACEMENT;
    shown.moment = Said {
        to: To::Last,
        decision: Some(3),
        prior_request: Some(10),
        step: Some(5),
    };
    shown.now = 7;
    shown.seen = Some(13);
    attach_undo(&mut shown);
    shown.left.push("a\u{1b}b".to_owned());
    let shown_text = text(&shown);
    assert!(
        shown_text.starts_with(
            "/vm/db now (step 7 of vm-placement), against before its latest change \
             (wl.admission.out:3, step 5 of the controller)\n  memory 8192 MiB -> 2048 MiB\n"
        ),
        "{shown_text}"
    );
    assert!(shown_text.contains("  a\\x1bb\n"), "{shown_text}");
    assert!(
        shown_text.contains("1 request: ninelives:vm/reconfigure@1 db, if 13\n"),
        "{shown_text}"
    );
    assert!(shown_text.contains("It takes effect when db restarts."));
    assert!(shown_text.ends_with("Nothing was sent (--dry-run).\n"));
    let j: Value = serde_json::from_str(&json(&shown)).unwrap();
    assert_eq!(j["sent"], false);
    assert_eq!(j["request"]["if"], 13);
    assert_eq!(j["request"]["type"], "ninelives:vm/reconfigure@1");
    assert_eq!(j["request"]["body"]["undo"], json!({"to": 10}));
    assert_eq!(j["left"][0], "a\\x1bb");
    assert_eq!(
        (j["decision"].clone(), j["step"].clone()),
        (json!(3), json!(5))
    );
    let refused = Shown {
        refused: Some(("no_room".to_owned(), "no machine fits".to_owned())),
        ..shown
    };
    assert!(
        text(&refused).contains("vm-placement would refuse it now: no_room: no machine fits\n")
    );
}

#[test]
fn live_undo_sends_request_with_if_and_undo_metadata() {
    use ninelives_reader::walk::Page;
    use ninelives_start::writes::{Published, WriteError};
    use std::cell::RefCell;

    fn addressed(input_offset: u64, name: &str, key: &str, body: &Value) -> Vec<u8> {
        let payload = body.to_string().into_bytes();
        let header = felixd_core::output::OutputHeader {
            input_offset,
            index: 0,
        };
        let rec = felixd_core::output::Addressed {
            name,
            key: Some(key.as_bytes()),
            payload: &payload,
        };
        felixd_core::output::encode_addressed(header, 2, rec).unwrap()
    }

    struct FakeCluster {
        log: RefCell<MemLog>,
        sent: RefCell<Vec<Value>>,
        answer_outcome: &'static str,
    }

    #[allow(clippy::await_holding_refcell_ref)]
    impl Log for FakeCluster {
        async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
            self.log.borrow().page(stream, from, end).await
        }
        async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
            self.log.borrow().cache_get(cache, key).await
        }
        async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
            self.log.borrow().tail(stream).await
        }
        async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
            Ok(None)
        }
    }

    impl Requests for FakeCluster {
        async fn publish_typed(
            &self,
            payload: Vec<u8>,
            expected: u64,
        ) -> Result<Published, WriteError> {
            let tail = self.sent.borrow().len() as u64;
            if expected != tail {
                return Ok(Published::Refused(tail));
            }
            let v: Value = serde_json::from_slice(&payload).unwrap();
            let req = tail;
            self.sent.borrow_mut().push(v);
            let mut log = self.log.borrow_mut();
            let dec = json!({
                "format": 1, "request": req, "id": "vm/db",
                "requester": "p:ann", "outcome": "granted",
                "type": "ninelives:vm/reconfigure@1", "key": "db", "body": {}
            });
            log.put(
                "wl.admission.out",
                req,
                addressed(req, "out", "vm/db", &dec),
            );
            let ans = json!({
                "format": 1, "request": req, "vm": "db",
                "outcome": self.answer_outcome
            });
            log.put(
                "wl.vm-placement.out",
                req,
                addressed(req, "answers", &req.to_string(), &ans),
            );
            Ok(Published::Written(req))
        }
    }

    let (then, now) = reconfigured();
    let mut shown = vm(&then, &now, "db");
    shown.path = "/vm/db".to_owned();
    shown.controller = VM_PLACEMENT;
    shown.moment = Said {
        to: To::Request(4711),
        decision: Some(3),
        prior_request: Some(4711),
        step: Some(5),
    };
    shown.now = 7;
    shown.seen = Some(13);
    attach_undo(&mut shown);

    let cluster = FakeCluster {
        log: RefCell::new(MemLog::default()),
        sent: RefCell::new(Vec::new()),
        answer_outcome: "changed",
    };
    let sent = run(send(&cluster, &cluster, &shown, Duration::from_secs(5))).unwrap();
    assert!(ok(&sent));
    let wire = cluster.sent.borrow()[0].clone();
    assert_eq!(wire["type"], "ninelives:vm/reconfigure@1");
    assert_eq!(wire["key"], "db");
    assert_eq!(wire["if"], 13);
    assert_eq!(wire["body"]["undo"], json!({"to": 4711}));
    assert!(nl_vm_placement::body::reconfigure(&wire["body"]).is_ok());

    let txt = sent_text(&shown, &sent, Duration::from_secs(5));
    assert!(
        txt.contains("sent request 0 (decision 0): vm-placement answered changed"),
        "{txt}"
    );
    let j: Value = serde_json::from_str(&sent_json(&shown, &sent)).unwrap();
    assert_eq!(j["sent"], true);
    assert_eq!(j["outcome"], "changed");
    assert_eq!(j["sent_request"], 0);

    // Pre-refused undo does not publish anything to intake.
    let mut pre_refused = shown.clone();
    pre_refused.refused = Some(("no_room".to_owned(), "full".to_owned()));
    let before = cluster.sent.borrow().len();
    assert!(
        run(send(
            &cluster,
            &cluster,
            &pre_refused,
            Duration::from_secs(5)
        ))
        .is_err()
    );
    assert_eq!(cluster.sent.borrow().len(), before);
}

/// The controllers' modules say how they lay their state out, and a field added
/// there is a new layout. fx reads the state with the same crates, so it has to
/// name the same one, or it refuses every cluster's.
#[test]
fn the_layouts_are_the_ones_the_modules_declare() {
    for (id, layout) in [(VM_PLACEMENT, VM_PLACEMENT_LAYOUT), (IPAM, IPAM_LAYOUT)] {
        let module = format!(
            "{}/../../system/controllers/{id}/src/sys.rs",
            env!("CARGO_MANIFEST_DIR")
        );
        let source = std::fs::read_to_string(module).unwrap();
        let declared = format!(r#"{{"format":"{layout}","reads":[]}}"#);
        assert!(source.contains(&declared), "{id}: {layout}");
    }
}
