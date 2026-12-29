//! What is the same in every controller's workload: felixd's contract 0.5
//! around a state, with its settings and its snapshots. wit-bindgen's bindings
//! and exports, and each snapshot layout's link section, are the only `unsafe`
//! (decision 0005).

#![deny(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::thread::LocalKey;

use serde::Serialize;
use serde::de::DeserializeOwned;

use sys::exports::felixd::workload::{settings, state, step};

pub use sys::exports::felixd::workload::step::{Input, InputBody, Outcome, Output, StepError};

use sys::exports::felixd::workload::step::{Addressed, EffectRequest, ErrorCode};

/// wit-bindgen's bindings, which are its own `unsafe`.
#[allow(unsafe_code)]
pub mod sys;

/// The size of a snapshot's chunk. felixd takes 4 MiB in one.
const CHUNK: usize = 1 << 20;

/// A workload: its state and settings, and what a step does.
pub trait Program: 'static {
    type State: Serialize + DeserializeOwned + Default;
    type Settings;

    /// Where the one instance keeps its state, and its settings once it has
    /// them.
    fn state() -> &'static LocalKey<RefCell<Self::State>>;
    fn settings() -> &'static LocalKey<RefCell<Option<Self::Settings>>>;

    /// Reads the settings, all of them.
    fn configure(set: &[(&str, &str)]) -> Result<Self::Settings, String>;

    /// The state for a person, as JSON.
    fn inspect(state: &Self::State) -> String;

    fn step(
        state: &mut Self::State,
        settings: &Self::Settings,
        input: Input,
    ) -> Result<Vec<Output>, StepError>;

    /// Called once after a snapshot is deserialized, so skipped derived caches
    /// can be populated under the restore fuel budget instead of on a later step.
    fn restored(_state: &mut Self::State) {}
}

thread_local! {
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
    fn configure(settings: Vec<settings::Setting>) -> Result<(), String> {
        let set: Vec<(&str, &str)> = settings
            .iter()
            .map(|s| (s.name.as_str(), s.value.as_str()))
            .collect();
        P::settings().set(Some(P::configure(&set)?));
        Ok(())
    }
}

impl<P: Program> step::Guest for Shell<P> {
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        P::settings().with_borrow(|settings| match settings {
            Some(settings) => P::state().with_borrow_mut(|state| P::step(state, settings, input)),
            None => Err(StepError::Poison("it has no settings".to_owned())),
        })
    }
}

impl<P: Program> state::Guest for Shell<P> {
    fn snapshot() -> u32 {
        let whole = P::state().with_borrow(postcard::to_stdvec);
        let whole = whole.unwrap_or_else(|e| trap(&format!("the state isn't written: {e}")));
        let chunks: Vec<Vec<u8>> = whole.chunks(CHUNK).map(<[u8]>::to_vec).collect();
        let count = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        CHUNKS.set(chunks);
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
        let whole = CHUNKS.take().concat();
        match postcard::take_from_bytes(&whole) {
            Ok((mut state, [])) => {
                P::restored(&mut state);
                P::state().set(state);
            }
            Ok(_) => trap("the snapshot has more than a state in it"),
            Err(e) => trap(&format!("the snapshot doesn't read: {e}")),
        }
    }

    fn inspect() -> String {
        P::state().with_borrow(P::inspect)
    }
}

/// A record of the output `name`. Without a value its key is taken out of a
/// view.
pub fn record(name: &str, key: String, value: Option<Vec<u8>>) -> Output {
    Output::Record(Addressed {
        name: name.to_owned(),
        key: Some(key.into_bytes()),
        payload: value.unwrap_or_default(),
    })
}

/// A request for the effect `kind`, which its executor knows the target of.
pub fn effect(kind: &str, body: Vec<u8>) -> Output {
    Output::Request(EffectRequest {
        kind: kind.to_owned(),
        credential: None,
        target: None,
        key: None,
        body,
    })
}

/// The input doesn't read, and the workload carries on: the log says why.
pub fn unreadable(why: &str) -> StepError {
    StepError::Reject(ErrorCode {
        code: UNREADABLE,
        detail: why.to_owned(),
    })
}

/// The code of an input that doesn't read.
pub const UNREADABLE: u32 = 1;
