//! Resources from the `desired` and `observed` caches of an in-memory log.

use super::*;
use crate::testing::{MemLog, run};

fn vm() -> &'static Kind {
    kind_in("vm").unwrap()
}

fn put(log: &mut MemLog, cache: &str, key: &str, value: &[u8]) {
    log.caches
        .insert((cache.to_owned(), key.to_owned()), value.to_vec());
}

/// web-1 runs, db-1 is placed and not yet seen, old-1 was deleted and its
/// driver still reports it; a volume and another plugin's key are not VMs.
fn cluster() -> MemLog {
    let mut log = MemLog::default();
    put(
        &mut log,
        "desired",
        "vm-qemu.vm.web-1",
        b"{\"power\":\"on\"}",
    );
    put(&mut log, "observed", "vm-qemu.vm.web-1", b"{\"format\":1}");
    put(
        &mut log,
        "desired",
        "vm-qemu.vm.db-1",
        b"{\"power\":\"on\"}",
    );
    put(&mut log, "observed", "vm-qemu.vm.old-1", b"{\"format\":1}");
    put(&mut log, "desired", "vm-qemu.vm.gone-1", b"");
    put(&mut log, "desired", "vm-qemu.host.h1", b"{\"vms\":[]}");
    put(&mut log, "desired", "storage-local.volume.v1-d0", b"{}");
    put(&mut log, "desired", "vm-qemu.vm.Bad_Name", b"{}");
    log
}

#[test]
fn a_kind_maps_keys_to_names_and_back() {
    assert_eq!(vm().key("web-1"), "vm-qemu.vm.web-1");
    assert_eq!(vm().name_of("vm-qemu.vm.web-1"), Some("web-1"));
    assert_eq!(vm().name_of("vm-qemu.host.h1"), None);
    assert_eq!(vm().name_of("vm-qemu.vm."), None);
    assert_eq!(vm().name_of("vm-qemu.vm.a.b"), None);
    assert_eq!(vm().name_of("vm-qemu.vmx.a"), None);
    assert_eq!(vm().events("h1"), "obs.h1.vm-qemu");
    assert!(kind_in("node").is_none());
    assert!(kind_in("vol").is_none());
}

#[test]
fn listed_from_desired_with_observed_beside() {
    let listed = run(list(&cluster(), vm())).unwrap();
    let names: Vec<&str> = listed.resources.keys().map(String::as_str).collect();
    assert_eq!(names, ["db-1", "web-1"]);
    assert_eq!(listed.unnamed, 1);
    assert!(listed.resources["web-1"].observed.is_some());
    assert_eq!(listed.resources["db-1"].observed, None);
}

#[test]
fn one_reads_two_keys_and_a_deleted_resource_is_none() {
    let log = cluster();
    let web = run(one(&log, vm(), "web-1")).unwrap().unwrap();
    assert_eq!(web.desired, b"{\"power\":\"on\"}");
    assert!(run(one(&log, vm(), "old-1")).unwrap().is_none());
    assert!(run(one(&log, vm(), "gone-1")).unwrap().is_none());
    assert!(run(one(&log, vm(), "never")).unwrap().is_none());
}

#[test]
fn a_cache_that_cannot_be_listed_is_an_error() {
    let mut log = cluster();
    log.broken = Some(ReadError::Refused("no grant".to_owned()));
    assert!(run(list(&log, vm())).is_err());
}
