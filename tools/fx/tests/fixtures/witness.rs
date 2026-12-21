//! Keeps everything each step is given, so a replay that gives a step a
//! wrong timestamp, key, publisher or response, or runs steps in another
//! order, ends in another state. Built as a felixd example workload
//! (tests/fixtures/README.md).
//!
//! The state is one line a step:
//! `<stream> <offset> <timestamp> key=<hex> publisher=<name> payload=<hex>`,
//! `-` for no key or publisher, or, for an effect's answer,
//! `<stream> <offset> <timestamp> answers=<input offset>:<index>:<epoch> <outcome>`.

use std::cell::RefCell;

wit_bindgen::generate!({
    path: "../../wit/0.3",
    world: "workload",
});

use exports::felixd::workload::state;
use exports::felixd::workload::step::{self, Input, InputBody, Outcome, Output, StepError};

thread_local! {
    static SEEN: RefCell<String> = const { RefCell::new(String::new()) };
}

struct Witness;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl step::Guest for Witness {
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        let given = match &input.body {
            InputBody::Record(record) => format!(
                "key={} publisher={} payload={}",
                record.key.as_deref().map_or("-".to_string(), hex),
                record.publisher.as_deref().unwrap_or("-"),
                hex(&record.payload)
            ),
            InputBody::Response(response) => {
                let id = &response.request;
                let outcome = match &response.outcome {
                    Outcome::Ok(result) => format!("ok:{}", hex(result)),
                    Outcome::Error(error) => format!("error:{}:{}", error.code, error.detail),
                    Outcome::Timeout => "timeout".to_string(),
                    Outcome::Unknown => "unknown".to_string(),
                    Outcome::Backpressure => "backpressure".to_string(),
                };
                format!(
                    "answers={}:{}:{} {outcome}",
                    id.input_offset, id.index, id.epoch
                )
            }
        };
        let line = format!(
            "{} {} {} {given}\n",
            input.source.stream, input.offset, input.timestamp_micros
        );
        SEEN.with_borrow_mut(|seen| seen.push_str(&line));
        Ok(Vec::new())
    }
}

impl state::Guest for Witness {
    fn snapshot() -> u32 {
        1
    }

    fn snapshot_chunk(_index: u32) -> Vec<u8> {
        SEEN.with_borrow(|seen| seen.clone().into_bytes())
    }

    fn restore(chunks: u32) {
        assert_eq!(chunks, 1, "witness state is one chunk");
    }

    fn restore_chunk(_index: u32, chunk: Vec<u8>) {
        SEEN.set(String::from_utf8(chunk).expect("witness state is text"));
    }

    fn inspect() -> String {
        SEEN.with_borrow(String::clone)
    }
}

export!(Witness);
