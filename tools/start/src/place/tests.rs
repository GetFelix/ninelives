#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::time::Duration;

use felixd_core::lease::Lease;
use ninelives_reader::testing::run;
use nl_library::start::Stream;
use serde_json::json;

use super::*;
use crate::ask::{Settled, Stopped};
use crate::ready::{Reason, ready};
use crate::start::tests::{Admission, Cluster, ID, ME, alert, asked, given, node, put};
use crate::start::{NotStarted, Started, start};
use crate::stop::{Answer, stop};
use crate::writes::{Intake, Published, WriteError};

const WAIT: Duration = Duration::from_secs(5);

/// Two namespaces of a cluster: `default`, which has no admission, and
/// `system`, whose admission decides for both.
struct Both {
    here: Cluster,
    system: Cluster,
    /// Admission's module is from before that, and reads past the namespace.
    old: bool,
}

impl Both {
    fn new() -> Both {
        let both = Both {
            here: Cluster::new(Admission::Idle),
            system: Cluster::new(Admission::Decides),
            old: false,
        };
        {
            let mut here = both.here.log.borrow_mut();
            here.cache.remove(names::ADMISSION);
            let lease = (names::LEASES.to_owned(), names::ADMISSION.to_owned());
            here.caches.remove(&lease);
            // `node-a` runs admission and is no node of `default`.
            put(&mut here, "nodes", "worker", node(NAMESPACE_LEVEL));
            here.caches
                .remove(&("nodes".to_owned(), "node-a".to_owned()));
            let mut system = both.system.log.borrow_mut();
            put(&mut system, "nodes", "node-a", node(NAMESPACE_LEVEL));
        }
        both.system.reads(NAMESPACE_LEVEL);
        both
    }

    fn place(&self) -> Place<'_, Cluster> {
        run(Place::find("default", &self.here, &self.system)).unwrap()
    }

    fn start(&self) -> Result<Started, NotStarted> {
        let (entry, given) = (alert(), given(Stream::New));
        run(start(
            self.place(),
            self,
            &asked(&entry, &given),
            None,
            WAIT,
        ))
    }

    fn asked(&self) -> Value {
        serde_json::from_slice(self.system.intake.borrow().last().unwrap()).unwrap()
    }
}

impl Intake for Both {
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        self.here.put_module(key, value).await
    }

    async fn publish_request(
        &self,
        to: &str,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        assert_eq!(to, "system");
        let tail = self.system.intake.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let asked: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(asked["namespace"], "default");
        let offset = self.system.land(&payload, ME, Admission::Decides);
        if !self.old {
            self.system.reads(NAMESPACE_LEVEL);
            self.system.moved("default", &self.here);
        }
        Ok(Published::Written(offset))
    }
}

#[test]
fn a_workload_in_default_is_decided_in_system() {
    let both = Both::new();
    let place = both.place();
    assert_eq!(place.elsewhere(), Some("system"));
    let started = both.start().unwrap();
    let Settled::Accepted {
        decision: 2,
        decided_in: Some("system"),
        ..
    } = started.settled
    else {
        panic!("{started:?}");
    };
    assert_eq!(both.asked()["spec"]["reads"], NAMESPACE_LEVEL);

    // And stopped there, by the decision its record names.
    both.here.point();
    let Answer::Asked { settled, .. } = run(stop(place, &both, ID, WAIT)).unwrap() else {
        panic!("nothing was asked");
    };
    assert!(
        matches!(settled, Settled::Accepted { decision: 3, .. }),
        "{settled:?}"
    );
    let asked = both.asked();
    assert_eq!(asked["spec"]["state"], "stopped");
    assert_eq!(asked["namespace"], "default");
}

/// It would start the workload in `system`, so it isn't asked.
#[test]
fn an_admission_from_before_this_is_not_asked() {
    let both = Both::new();
    both.system.reads(19);
    let before = both.system.intake.borrow().len();
    let Err(NotStarted::NotReady(reasons)) = both.start() else {
        panic!("it started");
    };
    let too_old = Reason::AdmissionReads {
        reads: 19,
        needs: NAMESPACE_LEVEL,
    };
    assert_eq!(reasons, [too_old]);
    assert_eq!(both.system.intake.borrow().len(), before);

    // One that was put back since the look is told of.
    let both = Both {
        old: true,
        ..Both::new()
    };
    let Err(NotStarted::Stopped(Stopped::Unsettled { why, .. })) = both.start() else {
        panic!("it was settled");
    };
    assert!(
        why.to_string().contains("the namespace admission runs in"),
        "{why}"
    );
}

#[test]
fn the_machine_with_admission_need_not_run_anything_in_default() {
    let both = Both::new();
    let look = || {
        let (entry, given) = (alert(), given(Stream::New));
        run(ready(both.place(), &asked(&entry, &given), None)).unwrap()
    };
    let found = look();
    assert_eq!((found.reasons, found.unchecked), (vec![], vec![]));
    let old = |level| {
        put(
            &mut both.system.log.borrow_mut(),
            "nodes",
            "node-a",
            node(level),
        )
    };
    old(19);
    let older = Reason::AdmissionNodeReads {
        node: "node-a".to_owned(),
        reads: 19,
        needs: NAMESPACE_LEVEL,
    };
    assert_eq!(look().reasons, [older]);
    old(NAMESPACE_LEVEL);
    let gone = Lease::held("node-z", 1).encode();
    put(
        &mut both.system.log.borrow_mut(),
        "leases",
        names::ADMISSION,
        gone,
    );
    assert_eq!(look().unchecked.len(), 1);
}

#[test]
fn a_namespace_with_an_admission_decides_for_itself() {
    let (own, system) = (
        Cluster::new(Admission::Decides),
        Cluster::new(Admission::Decides),
    );
    let place = run(Place::find("prod", &own, &system)).unwrap();
    assert_eq!((place.elsewhere(), place.intake()), (None, "prod"));
    let request = Map::from_iter([("spec".to_owned(), json!({"reads": 8}))]);
    assert_eq!(place.asked(request.clone()), request);
    // `system`'s takes a request that names nothing for `default`.
    let place = run(Place::find("system", &system, &system)).unwrap();
    assert_eq!((place.elsewhere(), place.intake()), (None, "system"));
    let asked = place.asked(request);
    assert_eq!(asked["namespace"], "system");
    assert_eq!(asked["spec"]["reads"], 8);
}
