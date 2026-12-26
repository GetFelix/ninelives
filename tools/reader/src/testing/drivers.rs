//! What NineLives' drivers and their controller write once they run on
//! felixd's driver runtime (drivers/controller-view, #506): `vm-placement`'s
//! view `desired` in `views`, its `desired` outputs on `wl.vm-placement.out`,
//! and the drivers' events on `obs.<plugin>`, every one in `system`; and the
//! drivers' `observed` entries where their machine's felixd agent is a node.
//!
//! The shapes are the ones the serializers write: felixd-core's
//! `views::Entry::encode` and `output::encode_addressed` for the view and the
//! outputs, and felixd-driver's `observed::Event::encode` (format 1,
//! `{resource, observed: {status, acted_on, epoch, host}}`) for the events,
//! with the statuses of vm-driver's `wire::status` and storage-local-driver's
//! `wire::status`, and the machine's event of driver-host's `machine_event`.
//! The VM entry is the one vm-driver's own tests read
//! (`plugins/vm-driver/src/qemu/tests.rs`), and the volume's and host list's
//! are vm-placement.md's "Outputs".

use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::views::{Entry, Value};

use super::MemLog;

/// vm-placement's output stream, its view's cache and the drivers' streams.
pub const PLACEMENT: &str = "wl.vm-placement.out";
pub const VIEWS: &str = "views";
pub const VM_EVENTS: &str = "obs.vm-qemu";
pub const VOLUME_EVENTS: &str = "obs.storage-local";

/// The incarnation a machine's drivers say they are on.
pub const INCARNATION: &str = "0123456789abcdef0123456789abcdef";

/// A VM's entry, as vm-placement writes it and vm-driver reads it, with
/// its power.
pub fn vm_entry(power: &str) -> Vec<u8> {
    format!(
        r#"{{"format":1,"power":"{power}","spec":{{"vcpus":2,"memory_mib":256,"vars":"web-1-vars","disks":[{{"volume":"web-1-boot","serial":"boot","boot":true}}]}}}}"#
    )
    .into_bytes()
}

/// A volume file's entry: where it is, whose it is and its length.
pub fn volume_entry(host: &str, owner: &str, length: u64) -> Vec<u8> {
    format!(r#"{{"format":1,"host":"{host}","owner":"{owner}","length":{length}}}"#).into_bytes()
}

/// A machine's list of VMs.
pub fn host_list(vms: &[&str]) -> Vec<u8> {
    let vms: Vec<String> = vms.iter().map(|vm| format!("\"{vm}\"")).collect();
    format!(r#"{{"format":1,"vms":[{}]}}"#, vms.join(",")).into_bytes()
}

/// The view's entry for an output at `at`: its payload, or a delete for an
/// empty one.
pub fn view_entry(at: u64, payload: &[u8]) -> Vec<u8> {
    let value = if payload.is_empty() {
        Value::Deleted
    } else {
        Value::Payload(payload.to_vec())
    };
    Entry { at, value }.encode()
}

/// The view's entry for an output at `at` too large for a cache value.
pub fn view_elsewhere(at: u64) -> Vec<u8> {
    Entry {
        at,
        value: Value::Elsewhere,
    }
    .encode()
}

/// Puts the view's entry for claim key `key` in `system`.
pub fn put_view(system: &mut MemLog, key: &str, entry: Vec<u8>) {
    let view_key = format!("vm-placement/desired/{key}");
    system.caches.insert((VIEWS.to_owned(), view_key), entry);
}

/// vm-placement's `desired` output keyed `key`, at step `step`; an empty
/// value deletes it.
pub fn desired_out(step: u64, key: &str, value: &[u8]) -> Vec<u8> {
    keyed_out(step, "desired", key, value)
}

/// A controller's output `name` keyed `key`, at step `step`.
pub fn keyed_out(step: u64, name: &str, key: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// A driver's event about `resource`, as felixd-driver's `Event::encode`
/// writes it.
pub fn event(resource: &str, status: &str, acted_on: u64, epoch: u64, host: &str) -> Vec<u8> {
    format!(
        r#"{{"format":1,"value":{{"resource":"{resource}","observed":{{"status":{status},"acted_on":{acted_on},"epoch":{epoch},"host":"{host}"}}}}}}"#
    )
    .into_bytes()
}

/// An `observed` entry, as felixd-driver's `Observed::encode` writes it.
pub fn observed(status: &str, acted_on: u64, epoch: u64, host: &str) -> Vec<u8> {
    format!(
        r#"{{"format":1,"value":{{"status":{status},"acted_on":{acted_on},"epoch":{epoch},"host":"{host}"}}}}"#
    )
    .into_bytes()
}

/// vm-driver's status of a VM in `state` (`wire::status`).
pub fn vm_status(state: &str) -> String {
    match state {
        "running" | "starting" => format!(r#"{{"state":"{state}","version":1,"here":true}}"#),
        _ => format!(r#"{{"state":"{state}","here":true}}"#),
    }
}

/// storage-local-driver's status of a volume on `host` (`wire::status`).
pub fn volume_status(length: u64, owner: &str, host: &str) -> String {
    format!(
        r#"{{"state":"present","length":{length},"owner":"{owner}","attached":null,"hosts":["{host}"]}}"#
    )
}

/// What vm-qemu's driver on `host` says of its machine first, as the status
/// of its host claim (driver-host's `machine_event`).
pub fn vm_machine_event(host: &str) -> Vec<u8> {
    let status = format!(
        r#"{{"vcpus":16,"memory_mib":60000,"labels":["ssd"],"incarnation":"{INCARNATION}"}}"#
    );
    event(&format!("vm-qemu.host.{host}"), &status, 0, 1, host)
}
