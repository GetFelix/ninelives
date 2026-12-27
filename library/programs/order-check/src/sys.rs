//! The component around [`crate::State`]: felixd's workload contract 0.5.
//! wit-bindgen's bindings and exports, and the snapshot layout's link section,
//! are the crate's only `unsafe` (decision 0005).

wit_bindgen::generate!({
    path: "wit/0.5",
    world: "workload",
});

use std::cell::{Cell, RefCell};

use exports::felixd::workload::settings::{self, Setting};
use exports::felixd::workload::state;
use exports::felixd::workload::step::{
    self, Addressed, ErrorCode, Input, InputBody, Output, StepError,
};

use crate::{Rules, State};

// The layout of its snapshots, so that a later module that keeps its state the
// same way can start from them (felixd's contract, "Snapshot layouts").
// SAFETY: the static only places these bytes in a custom section of the
// module, which nothing executes; felixd reads it as JSON.
#[used]
#[unsafe(link_section = "felixd.snapshot")]
static SNAPSHOT_LAYOUT: [u8; 35] = *br#"{"format":"getfelix.order-check.1"}"#;

thread_local! {
    static RULES: RefCell<Option<Rules>> = const { RefCell::new(None) };
    static STATE: RefCell<State> = RefCell::new(State::default());
    /// The chunks of the snapshot under way, or of the restore.
    static CHUNKS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    /// How many the restore has in all.
    static RESTORING: Cell<usize> = const { Cell::new(0) };
}

/// Stops the workload. A trap is how a component refuses what the host hands
/// it in `restore`, which returns nothing; felixd fails the workload and says
/// where.
#[allow(clippy::panic)]
fn trap(why: &str) -> ! {
    panic!("order-check: {why}")
}

struct Component;

impl settings::Guest for Component {
    fn configure(settings: Vec<Setting>) -> Result<(), String> {
        let given = settings.into_iter().map(|s| (s.name, s.value));
        RULES.set(Some(Rules::read(given)?));
        Ok(())
    }
}

impl step::Guest for Component {
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        let InputBody::Record(record) = input.body else {
            return Err(StepError::Poison(
                "order-check asks for no effects".to_owned(),
            ));
        };
        let written = RULES.with_borrow(|rules| {
            let rules = rules
                .as_ref()
                .unwrap_or_else(|| trap("the host configures first"));
            STATE
                .with_borrow_mut(|state| state.take(rules, input.timestamp_micros, &record.payload))
        });
        let written = written.map_err(|refused| {
            StepError::Reject(ErrorCode {
                code: refused.code,
                detail: refused.why,
            })
        })?;
        let outputs = written.into_iter().map(|written| {
            Output::Record(Addressed {
                name: written.name.to_owned(),
                key: Some(written.key.into_bytes()),
                payload: written.payload,
            })
        });
        Ok(outputs.collect())
    }
}

impl state::Guest for Component {
    fn snapshot() -> u32 {
        let chunks = STATE.with_borrow(State::chunks);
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
            STATE.set(State::default());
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
        let state = State::restored(&CHUNKS.take());
        STATE.set(state.unwrap_or_else(|_| trap("the snapshot is not of this layout")));
    }

    fn inspect() -> String {
        STATE.with_borrow(|state| state.inspect().to_string())
    }
}

export!(Component);
