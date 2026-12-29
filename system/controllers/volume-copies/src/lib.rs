//! `volume-copies`: where each volume of two copies lives, which copies count,
//! and who holds it (docs/components/storage-replicated.md, 0022). What it
//! reads and writes is `nl_volume_copies::workload`, and what it decides
//! `nl_volume_copies::controller`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_volume_copies::workload::{NotTaken, Read, Settings, To, Workload, Written};

thread_local! {
    static STATE: RefCell<Workload> = RefCell::default();
    static SETTINGS: RefCell<Option<Settings>> = const { RefCell::new(None) };
}

struct VolumeCopies;

impl Program for VolumeCopies {
    type State = Workload;
    type Settings = Settings;

    fn state() -> &'static LocalKey<RefCell<Workload>> {
        &STATE
    }

    fn settings() -> &'static LocalKey<RefCell<Option<Settings>>> {
        &SETTINGS
    }

    fn configure(set: &[(&str, &str)]) -> Result<Settings, String> {
        Settings::read(set.iter().copied())
    }

    fn inspect(workload: &Workload) -> String {
        workload.inspect().to_string()
    }

    fn step(
        workload: &mut Workload,
        settings: &Settings,
        input: Input,
    ) -> Result<Vec<Output>, StepError> {
        let InputBody::Record(record) = &input.body else {
            let why = "volume-copies asks for no effects";
            return Err(StepError::Poison(why.to_owned()));
        };
        let read = Read {
            stream: &input.source.stream,
            offset: input.offset,
            key: record.key.as_deref().unwrap_or_default(),
            payload: &record.payload,
            publisher: record.publisher.as_deref(),
            at_ms: input.timestamp_micros / 1000,
        };
        match workload.step(settings, read) {
            Ok(out) => Ok(out.into_iter().map(written).collect()),
            Err(NotTaken::Unreadable(why)) => Err(unreadable(why)),
            Err(NotTaken::Input(stream)) => {
                let why = format!("volume-copies doesn't read {stream}");
                Err(StepError::Poison(why))
            }
        }
    }

    fn restored(workload: &mut Workload) {
        workload.warm();
    }
}

fn written(Written { to, key, value }: Written) -> Output {
    let name = match to {
        To::Desired => "desired",
        To::Out => "out",
        To::Answers => "answers",
    };
    record(name, key, value)
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
