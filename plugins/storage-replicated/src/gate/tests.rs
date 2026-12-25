#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use super::*;

const fn t(epoch: u64, session: u64) -> Ticket {
    Ticket { epoch, session }
}

fn ok(_: u64) -> std::io::Result<()> {
    Ok(())
}

#[test]
fn a_write_enters_only_at_the_gates_ticket() {
    let gate = Gate::new(4);
    gate.raise(t(4, 1), |_| panic!("a session needs nothing written"))
        .unwrap();
    drop(gate.enter(t(4, 1)).unwrap());
    assert_eq!(gate.enter(t(4, 0)).unwrap_err(), Refused::Fenced(t(4, 1)));
    // A higher ticket must be raised to first, by the session's hello.
    assert_eq!(gate.enter(t(5, 1)).unwrap_err(), Refused::Fenced(t(4, 1)));
    assert_eq!(gate.raise(t(3, 9), ok), Err(Refused::Fenced(t(4, 1))));
    gate.raise(t(4, 1), ok).unwrap();
}

#[test]
fn raising_waits_for_writes_in_hand_and_refuses_later_ones() {
    let gate = Arc::new(Gate::new(1));
    gate.raise(t(1, 1), ok).unwrap();
    let pass = gate.enter(t(1, 1)).unwrap();
    let raised = Arc::new(AtomicBool::new(false));
    let raiser = {
        let (gate, raised) = (gate.clone(), raised.clone());
        thread::spawn(move || {
            gate.raise(t(2, 1), ok).unwrap();
            raised.store(true, Ordering::SeqCst);
        })
    };
    // The raise has begun: the old ticket is refused at once, while the
    // write in hand is still waited for.
    while gate.ticket() != t(2, 1) {
        thread::yield_now();
    }
    assert_eq!(gate.enter(t(1, 1)).unwrap_err(), Refused::Fenced(t(2, 1)));
    thread::sleep(Duration::from_millis(50));
    assert!(!raised.load(Ordering::SeqCst));
    drop(pass);
    raiser.join().unwrap();
    assert!(raised.load(Ordering::SeqCst));
    drop(gate.enter(t(2, 1)).unwrap());
}

#[test]
fn nothing_enters_at_a_new_epoch_until_it_is_durable() {
    let gate = Arc::new(Gate::new(1));
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let persisted = Arc::new(AtomicBool::new(false));
    let raiser = {
        let (gate, persisted) = (gate.clone(), persisted.clone());
        thread::spawn(move || {
            gate.raise(t(2, 1), |epoch| {
                assert_eq!(epoch, 2);
                wait.recv().unwrap();
                persisted.store(true, Ordering::SeqCst);
                Ok(())
            })
        })
    };
    while gate.ticket() != t(2, 1) {
        thread::yield_now();
    }
    let writer = {
        let (gate, persisted) = (gate.clone(), persisted.clone());
        thread::spawn(move || {
            let _pass = gate.enter(t(2, 1)).unwrap();
            assert!(persisted.load(Ordering::SeqCst));
        })
    };
    thread::sleep(Duration::from_millis(50));
    go.send(()).unwrap();
    raiser.join().unwrap().unwrap();
    writer.join().unwrap();
}

#[test]
fn a_failed_write_or_persist_closes_the_gate_for_good() {
    let gate = Gate::new(1);
    gate.raise(t(1, 1), ok).unwrap();
    gate.fail();
    assert_eq!(gate.enter(t(1, 1)).unwrap_err(), Refused::Failed);
    assert_eq!(gate.raise(t(9, 1), ok), Err(Refused::Failed));

    let gate = Gate::new(1);
    let err = gate
        .raise(t(2, 1), |_| Err(std::io::Error::other("disk")))
        .unwrap_err();
    assert!(matches!(err, Refused::Persist(_)));
    assert!(gate.failed());
    assert_eq!(gate.enter(t(2, 1)).unwrap_err(), Refused::Failed);
}

#[test]
fn a_raise_that_waited_on_a_failed_write_says_so() {
    let gate = Arc::new(Gate::new(1));
    gate.raise(t(1, 1), ok).unwrap();
    let pass = gate.enter(t(1, 1)).unwrap();
    let raiser = {
        let gate = gate.clone();
        thread::spawn(move || gate.raise(t(2, 1), ok))
    };
    while gate.ticket() != t(2, 1) {
        thread::yield_now();
    }
    // The write in hand fails on the disk while the raise waits for it.
    gate.fail();
    drop(pass);
    assert_eq!(raiser.join().unwrap(), Err(Refused::Failed));
}

#[test]
fn a_session_opens_only_above_the_gates_ticket() {
    let gate = Gate::new(1);
    gate.open_session(t(1, 1), ok).unwrap();
    assert_eq!(
        gate.open_session(t(1, 1), ok),
        Err(Refused::Fenced(t(1, 1)))
    );
    gate.open_session(t(1, 2), ok).unwrap();
}
