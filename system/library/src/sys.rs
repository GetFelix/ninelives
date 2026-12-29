//! The component around [`crate::step`]: felixd's workload contract 0.5.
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
use nl_library::state::State;

use crate::{ENTRY, Refused, inspect, step};

// The layout of its snapshots, so that a later module that keeps the library
// the same way can start from them (felixd's contract, "Snapshot layouts").
// SAFETY: the static only places these bytes in a custom section of the
// module, which nothing executes; felixd reads it as JSON.
#[used]
#[unsafe(link_section = "felixd.snapshot")]
static SNAPSHOT_LAYOUT: [u8; 43] = *br#"{"format":"ninelives.library/1","reads":[]}"#;

thread_local! {
    static LIBRARY: RefCell<State> = RefCell::new(State::default());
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
    panic!("library: {why}")
}

struct Component;

impl settings::Guest for Component {
    /// It has none yet. The publishers' keys will be.
    fn configure(settings: Vec<Setting>) -> Result<(), String> {
        match settings.first() {
            None => Ok(()),
            Some(setting) => Err(format!("no setting is called {}", setting.name)),
        }
    }
}

impl step::Guest for Component {
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        let InputBody::Record(record) = input.body else {
            return Err(StepError::Poison("library asks for no effects".to_owned()));
        };
        let changes = LIBRARY.with_borrow_mut(|library| {
            let stream = &input.source.stream;
            step(library, stream, &record.payload, input.timestamp_micros)
        });
        let changes = changes.map_err(|refused| match refused {
            Refused::Rejected { code, why } => StepError::Reject(ErrorCode { code, detail: why }),
            Refused::Input(stream) => StepError::Poison(format!("library doesn't read {stream}")),
        })?;
        let mut written = Vec::with_capacity(changes.len());
        let mut last: Option<(_, Vec<u8>)> = None;
        for (key, value) in changes {
            let payload = match &last {
                Some((prev, bytes)) if *prev == value => bytes.clone(),
                _ => {
                    let bytes = value.to_string().into_bytes();
                    last = Some((value, bytes.clone()));
                    bytes
                }
            };
            written.push(Output::Record(Addressed {
                name: ENTRY.to_owned(),
                key: Some(key.into_bytes()),
                payload,
            }));
        }
        Ok(written)
    }
}

impl state::Guest for Component {
    fn snapshot() -> u32 {
        let chunks = LIBRARY.with_borrow(State::chunks);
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
            LIBRARY.set(State::default());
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
        let library = State::restored(&CHUNKS.take());
        LIBRARY.set(library.unwrap_or_else(|e| trap(&format!("the snapshot doesn't read: {e}"))));
    }

    fn inspect() -> String {
        LIBRARY.with_borrow(inspect)
    }
}

export!(Component);
