//! `vm-ha`: a VM started again on another machine once its own is lost, only
//! where every disk is fenced (docs/components/vm-ha.md, #333). What it reads
//! and writes is `nl_vm_ha::workload`, and what it decides `nl_vm_ha::step`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_vm_ha::workload::{NotTaken, Read, Settings, Workload, Written};

thread_local! {
    static STATE: RefCell<Workload> = RefCell::default();
    static SETTINGS: RefCell<Option<Settings>> = const { RefCell::new(None) };
}

struct VmHa;

impl Program for VmHa {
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
        let InputBody::Record(read_in) = &input.body else {
            let why = "vm-ha asks for no effects";
            return Err(StepError::Poison(why.to_owned()));
        };
        let read = Read {
            stream: &input.source.stream,
            offset: input.offset,
            key: read_in.key.as_deref().unwrap_or_default(),
            payload: &read_in.payload,
            publisher: read_in.publisher.as_deref(),
            at_ms: input.timestamp_micros / 1000,
        };
        match workload.step(settings, read) {
            Ok(out) => Ok(out
                .into_iter()
                .map(|Written { key, value }| record("out", key, value))
                .collect()),
            Err(NotTaken::Unreadable(why)) => Err(unreadable(why)),
            Err(NotTaken::Input(stream)) => {
                let why = format!("vm-ha doesn't read {stream}");
                Err(StepError::Poison(why))
            }
        }
    }
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
