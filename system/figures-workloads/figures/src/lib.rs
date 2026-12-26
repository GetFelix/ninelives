//! `figures`: keeps the history that graphs are drawn from
//! (docs/components/figures.md). What it does is `nl_figures::history`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_figures::history::{History, Out};
use nl_figures::{place, report};
use nl_workload_shell::*;

thread_local! {
    static HISTORY: RefCell<History> = RefCell::default();
}

struct Figures;

impl Program for Figures {
    type State = History;

    fn state() -> &'static LocalKey<RefCell<History>> {
        &HISTORY
    }

    fn inspect(history: &History) -> String {
        history.inspect().to_string()
    }

    fn step(history: &mut History, issuer: &str, input: Input) -> Result<Vec<Output>, StepError> {
        let at = at_ms(&input);
        let InputBody::Record(record) = input.body else {
            return Err(StepError::Poison("figures asks for no effects".to_owned()));
        };
        let key = record.key.unwrap_or_default();
        let publisher = record.publisher.unwrap_or_default();
        let out = match input.source.stream.as_str() {
            report::STREAM => history
                .reported(&record.payload, issuer, &publisher, at)
                .map_err(|no| reject(code::REPORT, no.word()))?,
            place::STREAM => history
                .placed(&key, &record.payload)
                .map_err(|_| reject(code::UNREADABLE, "it isn't about a VM"))?,
            other => return Err(StepError::Poison(format!("figures doesn't read {other}"))),
        };
        let out = out.into_iter();
        Ok(out
            .map(|Out { key, value }| record_out(key, value))
            .collect())
    }
}

/// Everything is in the default output, so that a workload can read it too.
fn record_out(key: String, value: Option<String>) -> Output {
    record("out", key, value)
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
