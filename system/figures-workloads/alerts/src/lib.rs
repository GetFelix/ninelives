//! `alerts`: says when a figure is over its limit, or a machine is quiet
//! (docs/components/figures.md). What it does is `nl_figures::watch`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_figures::watch::{Alerts, DECISIONS, Out};
use nl_figures::{place, report};
use nl_workload_shell::*;

/// The one time that felixd is asked to wake it at.
const ALARM: &str = "felixd:time/alarm@0.1.0";

thread_local! {
    static ALERTS: RefCell<Alerts> = RefCell::default();
}

struct Watch;

impl Program for Watch {
    type State = Alerts;

    fn state() -> &'static LocalKey<RefCell<Alerts>> {
        &ALERTS
    }

    fn inspect(alerts: &Alerts) -> String {
        alerts.inspect().to_string()
    }

    fn step(alerts: &mut Alerts, issuer: &str, input: Input) -> Result<Vec<Output>, StepError> {
        let at = at_ms(&input);
        let out = match input.body {
            InputBody::Response(response) => alerts.fired(fired(response.outcome)?),
            InputBody::Record(record) => {
                let key = record.key.unwrap_or_default();
                let publisher = record.publisher.unwrap_or_default();
                let unreadable = |what| reject(code::UNREADABLE, what);
                match input.source.stream.as_str() {
                    report::STREAM => alerts
                        .reported(&record.payload, issuer, &publisher, at)
                        .map_err(|no| reject(code::REPORT, no.word()))?,
                    place::STREAM => alerts
                        .placed(&key, &record.payload, at)
                        .map_err(|_| unreadable("it isn't about a VM"))?,
                    DECISIONS => alerts
                        .decided(&record.payload, at)
                        .map_err(|_| unreadable("it isn't a decision"))?,
                    other => {
                        return Err(StepError::Poison(format!("alerts doesn't read {other}")));
                    }
                }
            }
        };
        Ok(out.into_iter().map(written).collect())
    }
}

/// When the alarm went off, in milliseconds. Without an alarm nobody would hear
/// of a machine that is off, so it stops where it can't have one.
fn fired(outcome: Outcome) -> Result<u64, StepError> {
    if let Outcome::Ok(body) = &outcome
        && let Ok(micros) = <[u8; 8]>::try_from(body.as_slice())
    {
        return Ok(u64::from_be_bytes(micros) / 1000);
    }
    Err(StepError::Poison(format!("no alarm: {outcome:?}")))
}

fn written(out: Out) -> Output {
    match out {
        Out::Alert { key, value } => record("out", key, Some(value)),
        Out::Firing { key, value } => record("firing", key, value),
        Out::Message { tell, value } => record("message", tell, Some(value)),
        Out::Alarm(at) => Output::Request(EffectRequest {
            kind: ALARM.to_owned(),
            credential: None,
            target: None,
            key: None,
            body: at.saturating_mul(1000).to_be_bytes().to_vec(),
        }),
    }
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
