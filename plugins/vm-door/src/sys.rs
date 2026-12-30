//! Wasm component adapter around [`crate::DoorState`] for `felixd:workload@0.5.0`.
//! Only compiled for `wasm32-unknown-unknown`. Contains the crate's sole `unsafe`
//! (wit-bindgen exports and `felixd.snapshot` custom section, decision 0005).

wit_bindgen::generate!({
    path: "wit/0.5",
    world: "workload",
});

use std::cell::{Cell, RefCell};

use exports::felixd::workload::settings::{self, Setting};
use exports::felixd::workload::state;
use exports::felixd::workload::step::{
    self, Addressed, EffectRequest, ErrorCode, Input, InputBody, Outcome, Output, StepError,
};

use crate::{ANSWERS_OUT, DoorOutput, DoorState, EffectOutcome, GUEST_TARGET, Rules};

// SAFETY: places static JSON metadata in the `felixd.snapshot` Wasm custom
// section; never executed and read as UTF-8 JSON by felixd.
#[used]
#[unsafe(link_section = "felixd.snapshot")]
static SNAPSHOT_LAYOUT: [u8; 30] = *br#"{"format":"ninelives.door.v1"}"#;

thread_local! {
    static RULES: RefCell<Option<Rules>> = const { RefCell::new(None) };
    static STATE: RefCell<DoorState> = RefCell::new(DoorState::default());
    static CHUNKS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static RESTORING: Cell<usize> = const { Cell::new(0) };
}

#[allow(clippy::panic)]
fn trap(why: &str) -> ! {
    panic!("nl-door: {why}")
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
        let now_ms = input.timestamp_micros / 1_000;
        let input_offset = input.offset;
        let kind = RULES.with_borrow(|r| {
            r.as_ref()
                .map(Rules::executor_kind)
                .unwrap_or_else(|| trap("host must configure nl-door before step"))
        });

        let door_outputs = match input.body {
            InputBody::Record(rec) => RULES.with_borrow(|rules| {
                let rules = rules
                    .as_ref()
                    .unwrap_or_else(|| trap("host must configure nl-door before step"));
                STATE
                    .with_borrow_mut(|st| st.step_call(rules, now_ms, input_offset, &rec.payload))
                    .map_err(|rej| {
                        StepError::Reject(ErrorCode {
                            code: rej.code,
                            detail: rej.detail,
                        })
                    })
            })?,
            InputBody::Response(resp) => {
                let mapped = match resp.outcome {
                    Outcome::Ok(bytes) => EffectOutcome::Ok(bytes),
                    Outcome::Error(err) => EffectOutcome::Error {
                        code: err.code.to_string(),
                        detail: err.detail,
                    },
                    Outcome::Timeout => EffectOutcome::Timeout,
                    Outcome::Unknown => EffectOutcome::Unknown,
                    Outcome::Backpressure => EffectOutcome::Backpressure,
                };
                STATE.with_borrow_mut(|st| {
                    st.step_response(
                        now_ms,
                        input_offset,
                        resp.request.input_offset,
                        resp.request.index,
                        mapped,
                    )
                })
            }
        };

        let mut out = Vec::with_capacity(door_outputs.len());
        for item in door_outputs {
            match item {
                DoorOutput::Answer { key, answer } => {
                    let payload = serde_json::to_vec(&answer).unwrap_or_default();
                    out.push(Output::Record(Addressed {
                        name: ANSWERS_OUT.to_owned(),
                        key: Some(key.into_bytes()),
                        payload,
                    }));
                }
                DoorOutput::GuestEffect { key, payload } => {
                    let body = serde_json::to_vec(&payload).unwrap_or_default();
                    out.push(Output::Request(EffectRequest {
                        kind: kind.clone(),
                        credential: None,
                        target: Some(GUEST_TARGET.to_owned()),
                        key: Some(key),
                        body,
                    }));
                }
            }
        }
        Ok(out)
    }
}

impl state::Guest for Component {
    fn snapshot() -> u32 {
        let chunks = STATE.with_borrow(DoorState::snapshot_chunks);
        let count = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        CHUNKS.set(chunks);
        count
    }

    fn snapshot_chunk(index: u32) -> Vec<u8> {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        CHUNKS.with_borrow_mut(|chunks| {
            let chunk = chunks.get_mut(index).map(std::mem::take);
            chunk.unwrap_or_else(|| trap("missing snapshot chunk"))
        })
    }

    fn restore(count: u32) {
        CHUNKS.set(Vec::new());
        RESTORING.set(usize::try_from(count).unwrap_or(usize::MAX));
        if count == 0 {
            STATE.set(DoorState::default());
        }
    }

    fn restore_chunk(index: u32, chunk: Vec<u8>) {
        let read = CHUNKS.with_borrow_mut(|chunks| {
            if usize::try_from(index) != Ok(chunks.len()) {
                trap("snapshot chunks must arrive in order");
            }
            chunks.push(chunk);
            chunks.len()
        });
        if read < RESTORING.get() {
            return;
        }
        let restored = DoorState::restore_chunks(&CHUNKS.take());
        STATE.set(restored.unwrap_or_else(|_| trap("invalid nl-door snapshot")));
    }

    fn inspect() -> String {
        RULES.with_borrow(|rules| STATE.with_borrow(|st| st.inspect(rules.as_ref()).to_string()))
    }
}

export!(Component);
