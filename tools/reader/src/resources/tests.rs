//! Resources from the `desired` cache of a control namespace and the
//! `observed` cache of the namespace connected to, each an in-memory log.

use super::*;
use crate::testing::{MemLog, run};

fn vm() -> &'static Kind {
    kind_in("vm").unwrap()
}

fn vol() -> &'static Kind {
    kind_in("vol").unwrap()
}

fn put(log: &mut MemLog, cache: &str, key: &str, value: &[u8]) {
    log.caches
        .insert((cache.to_owned(), key.to_owned()), value.to_vec());
}

/// The control namespace (`system`) and the drivers' one. web-1 runs,
/// db-1 is placed and not yet seen, old-1 was deleted and its driver still
/// reports it; a host list and another plugin's key are not VMs. One
/// volume of web-1's is present. stray-1 is in the drivers' `desired`,
/// where no controller writes, and is no VM.
fn cluster() -> (MemLog, MemLog) {
    let mut control = MemLog::default();
    let mut drivers = MemLog::default();
    put(
        &mut control,
        "desired",
        "vm-qemu.vm.web-1",
        b"{\"power\":\"on\"}",
    );
    put(
        &mut drivers,
        "observed",
        "vm-qemu.vm.web-1",
        b"{\"format\":1}",
    );
    put(
        &mut control,
        "desired",
        "vm-qemu.vm.db-1",
        b"{\"power\":\"on\"}",
    );
    put(
        &mut drivers,
        "observed",
        "vm-qemu.vm.old-1",
        b"{\"format\":1}",
    );
    put(&mut control, "desired", "vm-qemu.vm.gone-1", b"");
    put(&mut control, "desired", "vm-qemu.host.h1", b"{\"vms\":[]}");
    put(
        &mut control,
        "desired",
        "storage-local.volume.v1f-d0",
        b"{}",
    );
    put(
        &mut drivers,
        "observed",
        "storage-local.volume.v1f-d0",
        b"{\"format\":1}",
    );
    put(&mut control, "desired", "vm-qemu.vm.Bad_Name", b"{}");
    put(&mut drivers, "desired", "vm-qemu.vm.stray-1", b"{}");
    // The control namespace's observed is not where drivers write.
    put(
        &mut control,
        "observed",
        "vm-qemu.vm.db-1",
        b"{\"format\":1}",
    );
    (control, drivers)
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
    assert_eq!(vol().key("v1f-d0"), "storage-local.volume.v1f-d0");
    assert_eq!(vol().name_of("storage-local.host.h1"), None);
    assert_eq!(vol().events("h1"), "obs.h1.storage-local");
    for not_built in ["node", "net", "lib", "app"] {
        assert!(kind_in(not_built).is_none(), "{not_built}");
    }
}

#[test]
fn every_kind_has_a_directory_of_its_own_and_its_control_namespace() {
    for kind in &KINDS {
        assert_eq!(KINDS.iter().filter(|k| k.dir == kind.dir).count(), 1);
        assert_eq!(kind.control, SYSTEM, "{}", kind.dir);
    }
}

#[test]
fn listed_from_control_desired_with_drivers_observed_beside() {
    let (control, drivers) = cluster();
    let listed = run(list(&control, &drivers, vm())).unwrap();
    let names: Vec<&str> = listed.resources.keys().map(String::as_str).collect();
    assert_eq!(names, ["db-1", "web-1"]);
    assert_eq!(listed.unnamed, 1);
    assert!(listed.resources["web-1"].observed.is_some());
    // db-1's observed entry is in the control namespace, not read.
    assert_eq!(listed.resources["db-1"].observed, None);
}

#[test]
fn volumes_are_listed_by_their_ids() {
    let (control, drivers) = cluster();
    let listed = run(list(&control, &drivers, vol())).unwrap();
    let names: Vec<&str> = listed.resources.keys().map(String::as_str).collect();
    assert_eq!(names, ["v1f-d0"]);
    assert!(listed.resources["v1f-d0"].observed.is_some());
}

#[test]
fn desired_read_in_the_wrong_namespace_lists_nothing_of_the_controllers() {
    let (control, drivers) = cluster();
    // Read as if the drivers' namespace were the control one: only stray-1.
    let listed = run(list(&drivers, &control, vm())).unwrap();
    let names: Vec<&str> = listed.resources.keys().map(String::as_str).collect();
    assert_eq!(names, ["stray-1"]);
    let none = run(list(&MemLog::default(), &drivers, vm())).unwrap();
    assert!(none.resources.is_empty());
}

#[test]
fn one_reads_two_keys_and_a_deleted_resource_is_none() {
    let (control, drivers) = cluster();
    let web = run(one(&control, &drivers, vm(), "web-1"))
        .unwrap()
        .unwrap();
    assert_eq!(web.desired, b"{\"power\":\"on\"}");
    assert!(web.observed.is_some());
    let db = run(one(&control, &drivers, vm(), "db-1")).unwrap().unwrap();
    assert_eq!(db.observed, None);
    for gone in ["old-1", "gone-1", "never", "stray-1"] {
        assert!(
            run(one(&control, &drivers, vm(), gone)).unwrap().is_none(),
            "{gone}"
        );
    }
}

#[test]
fn a_cache_that_cannot_be_listed_is_an_error() {
    let (mut control, drivers) = cluster();
    control.broken = Some(ReadError::Refused("no grant".to_owned()));
    assert!(run(list(&control, &drivers, vm())).is_err());
    let (control, mut drivers) = cluster();
    drivers.broken = Some(ReadError::Refused("no grant".to_owned()));
    assert!(run(list(&control, &drivers, vm())).is_err());
}
