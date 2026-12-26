//! `images`: the records of the disk images that VMs are made from
//! (docs/components/vm-images.md). What it does is
//! `nl_vm_images::library::controller`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_vm_images::library::controller::{Controller, NotTaken, Read, Settings, To, Written};

thread_local! {
    static STATE: RefCell<Controller> = RefCell::default();
    static SETTINGS: RefCell<Option<Settings>> = const { RefCell::new(None) };
}

struct Images;

impl Program for Images {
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
            return Err(StepError::Poison("images asks for no effects".to_owned()));
        };
        let read = Read {
            stream: &input.source.stream,
            offset: input.offset,
            at_ms: input.timestamp_micros / 1000,
            payload: &record.payload,
        };
        match controller.step(settings, read) {
            Ok(out) => Ok(out.into_iter().map(written).collect()),
            Err(NotTaken::Unreadable(why)) => Err(unreadable(why)),
            Err(NotTaken::Input(stream)) => {
                Err(StepError::Poison(format!("images doesn't read {stream}")))
            }
        }
    }
}

fn written(Written { to, key, value }: Written) -> Output {
    let name = match to {
        To::Out => "out",
        To::Answers => "answers",
    };
    record(name, key, value.map(|v| v.to_string().into_bytes()))
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
