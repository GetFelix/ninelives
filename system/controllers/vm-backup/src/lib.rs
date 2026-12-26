//! `vm-backup`: backups of VMs' volumes on a schedule, pruned by keep rules
//! (docs/components/vm-backup.md). What it reads and writes is
//! `nl_vm_backup::workload`, and what it decides `nl_vm_backup::controller`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_vm_backup::workload::{NotTaken, Read, Settings, To, Workload, Written};

thread_local! {
    static STATE: RefCell<Workload> = RefCell::default();
    static SETTINGS: RefCell<Option<Settings>> = const { RefCell::new(None) };
}

struct VmBackup;

impl Program for VmBackup {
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
            let why = "vm-backup asks for no effects";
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
                let why = format!("vm-backup doesn't read {stream}");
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
