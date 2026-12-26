//! `vm-placement`: the VMs and volumes that people ask for, each on a machine
//! (docs/components/vm-placement.md). What it does is
//! `nl_vm_placement::controller`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_vm_placement::controller::{Controller, NotTaken, Read, Settings, To, Written};

thread_local! {
    static STATE: RefCell<Controller> = RefCell::default();
    static SETTINGS: RefCell<Option<Settings>> = const { RefCell::new(None) };
}

struct VmPlacement;

impl Program for VmPlacement {
    type State = Controller;
    type Settings = Settings;

    fn state() -> &'static LocalKey<RefCell<Controller>> {
        &STATE
    }

    fn settings() -> &'static LocalKey<RefCell<Option<Settings>>> {
        &SETTINGS
    }

    fn configure(set: &[(&str, &str)]) -> Result<Settings, String> {
        Settings::read(set.iter().copied())
    }

    fn inspect(controller: &Controller) -> String {
        controller.inspect().to_string()
    }

    fn step(
        controller: &mut Controller,
        settings: &Settings,
        input: Input,
    ) -> Result<Vec<Output>, StepError> {
        let InputBody::Record(record) = &input.body else {
            let why = "vm-placement asks for no effects";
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
        match controller.step(settings, read) {
            Ok(out) => Ok(out.into_iter().map(written).collect()),
            Err(NotTaken::Unreadable(why)) => Err(unreadable(why)),
            Err(NotTaken::Input(stream)) => {
                let why = format!("vm-placement doesn't read {stream}");
                Err(StepError::Poison(why))
            }
        }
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
