#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use felixd_driver::claim::State as Claim;
use serde_json::json;

use super::*;

fn entry(phase: &str) -> serde_json::Value {
    json!({"format": 1, "copy": "shop-try", "ends": 900, "do": phase, "vms": [
        {"vm": "shop-db", "as": "shop-try-db", "volumes": [["db-root", "7-0"], ["db-vars", "7-1"]]},
        {"vm": "shop-web", "as": "shop-try-web", "volumes": [["web-root", "7-2"]]},
    ]})
}

fn set(phase: &str) -> Option<Desired> {
    let value = entry(phase).to_string().into_bytes();
    Some(Desired::Set { version: 4, value })
}

#[test]
fn an_entry_is_read_strictly() {
    let ask = read(entry("go-on").to_string().as_bytes()).unwrap();
    assert_eq!(
        (ask.copy.as_str(), ask.ends, ask.phase),
        ("shop-try", 900, Phase::GoOn)
    );
    assert_eq!(ask.vms.len(), 2);
    assert_eq!(ask.vms[0].of_copy.as_str(), "shop-try-db");
    assert_eq!(ask.vms[0].volumes[1].1.as_str(), "7-1");
    let bad = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut e = entry("ready");
        change(&mut e);
        assert!(read(e.to_string().as_bytes()).is_err(), "{e}");
    };
    bad(&|e| e["format"] = json!(2));
    bad(&|e| e["do"] = json!("stop"));
    bad(&|e| e["more"] = json!(true));
    bad(&|e| e["vms"] = json!([]));
    bad(&|e| e["vms"] = json!(vec![entry("ready")["vms"][0].clone(); MAX_VMS + 1]));
    bad(&|e| e["vms"][0]["volumes"] = json!([]));
    bad(&|e| e["vms"][0]["volumes"] = json!(vec![["a", "b"]; MAX_CLONES + 1]));
    bad(&|e| e["vms"][0]["volumes"][0][1] = json!("../b"));
    bad(&|e| e["vms"][0]["volumes"] = json!([["db-root", "7-0"], ["db-root", "7-1"]]));
    bad(&|e| e["vms"][0]["as"] = json!("a.b"));
}

#[test]
fn a_copys_key_is_no_vms() {
    let key = key("shop-try.node-3");
    assert_eq!(key, "vm-qemu.copy.shop-try.node-3");
    assert!(is(&key) && crate::wire::vm_of(&key).is_none());
    assert!(!is("vm-qemu.vm.copy") && !is("vm-qemu.copyx"));
    assert!(listed("shop-try.node-3") && !listed("shop-try") && !listed("a.b/c"));
}

#[test]
fn a_phase_is_done_once_and_an_end_is_the_end() {
    let next = |phase: &str, state: State| {
        let holds = state == State::Cloned;
        decide(
            set(phase).as_ref(),
            &Seen { state, holds },
            &Claim::Held,
            true,
        )
    };
    let step = |step: &str| Next::Step(step.to_owned());
    assert_eq!(next("ready", State::New), step("ready"));
    assert_eq!(next("ready", State::Ready), Next::Settled);
    assert_eq!(next("clone", State::Ready), step("clone"));
    // A driver that started again since prepares again.
    assert_eq!(next("clone", State::New), step("clone"));
    assert_eq!(next("clone", State::Cloned), Next::Settled);
    assert_eq!(next("go-on", State::Cloned), step("go-on"));
    // One that knows of no pause gives up, in the step.
    assert_eq!(next("go-on", State::New), step("go-on"));
    assert_eq!(next("whole", State::New), step("clone"));
    for phase in ["ready", "clone", "go-on", "whole"] {
        assert_eq!(next(phase, State::Done(3)), Next::Settled);
        assert_eq!(next(phase, State::gave_up("no")), Next::Settled);
    }
}

#[test]
fn it_is_let_go_and_forgotten_before_its_claim_is_released() {
    let held = Claim::Held;
    let cloned = Seen {
        state: State::Cloned,
        holds: true,
    };
    let none = Seen::default();
    let gone = Some(Desired::Deleted { version: None });
    let let_go = Next::Step("let-go".to_owned());
    for (desired, placed) in [(set("clone"), false), (None, false), (gone.clone(), true)] {
        assert_eq!(decide(desired.as_ref(), &cloned, &held, placed), let_go);
    }
    assert_eq!(decide(None, &none, &held, false), Next::Release);
    assert_eq!(decide(gone.as_ref(), &none, &held, true), Next::Wait);
    // Nothing is begun without the claim, or on an entry it can't read.
    assert_eq!(
        decide(set("clone").as_ref(), &none, &Claim::InDoubt, true),
        Next::Wait
    );
    let odd = Some(Desired::Set {
        version: 1,
        value: b"{}".to_vec(),
    });
    assert_eq!(decide(odd.as_ref(), &none, &held, true), Next::Wait);
    assert_eq!(decide(None, &none, &held, true), Next::Wait);
}

#[test]
fn what_it_says() {
    let says = |state, holds| status(&Seen { state, holds });
    assert_eq!(
        says(State::New, false),
        json!({"state": "new", "here": false})
    );
    assert_eq!(
        says(State::Cloned, true),
        json!({"state": "cloned", "here": true})
    );
    assert_eq!(
        says(State::Done(7), false),
        json!({"state": "done", "still_ms": 7, "here": false})
    );
    let long = says(State::gave_up("x".repeat(999)), false);
    assert_eq!(long["why"].as_str().unwrap().len(), MAX_WHY);
}

#[test]
fn a_snapshot_is_each_vms_own_and_done_in_one_step() {
    let mut e = entry("snapshot");
    e["vms"][0]["as"] = json!("shop-db");
    e["vms"][1]["as"] = json!("shop-web");
    let ask = read(e.to_string().as_bytes()).unwrap();
    assert_eq!(ask.phase, Phase::Snapshot);
    // Another VM's would be a copy, not a snapshot.
    assert!(read(entry("snapshot").to_string().as_bytes()).is_err());
    let value = e.to_string().into_bytes();
    let desired = Some(Desired::Set { version: 4, value });
    let next = |state: State| {
        decide(
            desired.as_ref(),
            &Seen {
                state,
                holds: false,
            },
            &Claim::Held,
            true,
        )
    };
    assert_eq!(next(State::New), Next::Step("clone".to_owned()));
    assert_eq!(next(State::Done(3)), Next::Settled);
    assert_eq!(next(State::gave_up("no")), Next::Settled);
}
