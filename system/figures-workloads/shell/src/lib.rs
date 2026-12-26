//! What is the same in both workloads: felixd's contract 0.5 around a state of
//! `nl-figures`, with its one setting and its snapshots. wit-bindgen's bindings
//! and exports, and each snapshot layout's link section, are the only `unsafe`
//! (decision 0005).

#![deny(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::thread::LocalKey;

use nl_figures::state as chunks;
use serde::Serialize;
use serde::de::DeserializeOwned;

use sys::exports::felixd::workload::{settings, state, step};

pub use sys::exports::felixd::workload::step::{
    Addressed, EffectRequest, ErrorCode, Input, InputBody, Outcome, Output, StepError,
};

/// wit-bindgen's bindings, which are its own `unsafe`.
#[allow(unsafe_code)]
pub mod sys;

/// A workload: its state, and what a step does to it.
pub trait Program: 'static {
    type State: Serialize + DeserializeOwned + Default;

    /// Where the one instance keeps its state.
    fn state() -> &'static LocalKey<RefCell<Self::State>>;

    /// `issuer` names the machines, whose reports it takes.
    /// The state for a person, as JSON.
    fn inspect(state: &Self::State) -> String;

    fn step(state: &mut Self::State, issuer: &str, input: Input) -> Result<Vec<Output>, StepError>;
}

thread_local! {
    static ISSUER: RefCell<String> = const { RefCell::new(String::new()) };
    /// The chunks of the snapshot under way, or of the restore.
    static CHUNKS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    /// How many the restore has in all.
    static RESTORING: Cell<usize> = const { Cell::new(0) };
}

/// Stops the workload. A trap is how a component refuses what the host hands it
/// in `restore`, which returns nothing, and how it gives up on what can't
/// happen: felixd fails the workload and says where.
#[allow(clippy::panic)]
fn trap(why: &str) -> ! {
    panic!("{why}")
}

/// The component of `P`.
pub struct Shell<P>(PhantomData<P>);

impl<P: Program> settings::Guest for Shell<P> {
    /// `issuer`: the name of the cluster's issuer, as its assertions have it.
    fn configure(settings: Vec<settings::Setting>) -> Result<(), String> {
        let mut issuer = None;
        for settings::Setting { name, value } in settings {
            match name.as_str() {
                "issuer" if !value.is_empty() => issuer = Some(value),
                "issuer" => return Err("issuer is empty".to_owned()),
                _ => return Err(format!("no setting is called {name}")),
            }
        }
        ISSUER.set(issuer.ok_or("issuer is not set")?);
        Ok(())
    }
}

impl<P: Program> step::Guest for Shell<P> {
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        ISSUER
            .with_borrow(|issuer| P::state().with_borrow_mut(|state| P::step(state, issuer, input)))
    }
}

impl<P: Program> state::Guest for Shell<P> {
    fn snapshot() -> u32 {
        let written = P::state().with_borrow(chunks::write);
        let written = written.unwrap_or_else(|e| trap(&format!("the state isn't written: {e}")));
        let count = u32::try_from(written.len()).unwrap_or(u32::MAX);
        CHUNKS.set(written);
        count
    }

    fn snapshot_chunk(index: u32) -> Vec<u8> {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        CHUNKS.with_borrow_mut(|chunks| {
            let chunk = chunks.get_mut(index).map(std::mem::take);
            chunk.unwrap_or_else(|| trap("there is no such chunk"))
        })
    }

    fn restore(count: u32) {
        CHUNKS.set(Vec::new());
        RESTORING.set(usize::try_from(count).unwrap_or(usize::MAX));
        if count == 0 {
            P::state().set(P::State::default());
        }
    }

    fn restore_chunk(index: u32, chunk: Vec<u8>) {
        let read = CHUNKS.with_borrow_mut(|chunks| {
            if usize::try_from(index) != Ok(chunks.len()) {
                trap("the chunks of a snapshot come in order");
            }
            chunks.push(chunk);
            chunks.len()
        });
        if read < RESTORING.get() {
            return;
        }
        let state = chunks::read(&CHUNKS.take());
        P::state().set(state.unwrap_or_else(|e| trap(&format!("the snapshot doesn't read: {e}"))));
    }

    fn inspect() -> String {
        P::state().with_borrow(P::inspect)
    }
}

/// A record of the output `name`. Without a value its key is deleted from a
/// view.
pub fn record(name: &str, key: String, value: Option<String>) -> Output {
    Output::Record(Addressed {
        name: name.to_owned(),
        key: Some(key.into_bytes()),
        payload: value.unwrap_or_default().into_bytes(),
    })
}

/// The input is bad, and the workload carries on.
pub fn reject(code: u32, detail: &str) -> StepError {
    StepError::Reject(ErrorCode {
        code,
        detail: detail.to_owned(),
    })
}

/// The codes of rejected inputs.
pub mod code {
    /// A report that isn't taken, with the reason.
    pub const REPORT: u32 = 1;
    /// A record of another workload that doesn't read.
    pub const UNREADABLE: u32 = 2;
}

/// The time of an input, in milliseconds.
pub fn at_ms(input: &Input) -> u64 {
    input.timestamp_micros / 1000
}
