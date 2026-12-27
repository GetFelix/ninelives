//! Resources from a controller's view in the `views` cache of a control
//! namespace and the `observed` cache of the namespace connected to, each an
//! in-memory log, with records in the shapes drivers/controller-view's
//! drivers and vm-placement write ([`crate::testing::drivers`]).

use super::*;
use crate::testing::drivers::{
    PLACEMENT, VM_EVENTS, desired_out, event, host_list, observed as observed_entry, put_view,
    view_elsewhere, view_entry, vm_entry, vm_machine_event, vm_status, volume_entry,
};
use crate::testing::{MemLog, run};

fn vm() -> &'static Kind {
    kind_in("vm").unwrap()
}

fn put(log: &mut MemLog, cache: &str, key: &str, value: &[u8]) {
    log.caches
        .insert((cache.to_owned(), key.to_owned()), value.to_vec());
}

/// The control namespace (`system`) and the drivers' one. web-1 runs,
/// db-1 is placed and not yet seen, old-1 was deleted and its driver still
/// reports it, gone-1's view entry is a delete; big-1's entry was too large
/// for the cache and is on the output stream. A host list, a volume's file
/// and another controller's view are not VMs. stray-1 is in the old
/// `desired` cache, which nothing reads any more, and in the drivers' own
/// `views`, where no controller writes.
fn cluster() -> (MemLog, MemLog) {
    let mut control = MemLog::default();
    let mut drivers = MemLog::default();
    put_view(
        &mut control,
        "vm-qemu.vm.web-1",
        view_entry(4, &vm_entry("on")),
    );
    put(
        &mut drivers,
        "observed",
        "vm-qemu.vm.web-1",
        &observed_entry(&vm_status("running"), 4, 2, "h1"),
    );
    put_view(
        &mut control,
        "vm-qemu.vm.db-1",
        view_entry(5, &vm_entry("on")),
    );
    put(
        &mut drivers,
        "observed",
        "vm-qemu.vm.old-1",
        &observed_entry(&vm_status("stopping"), 3, 2, "h1"),
    );
    put_view(&mut control, "vm-qemu.vm.old-1", view_entry(6, b""));
    put_view(&mut control, "vm-qemu.vm.gone-1", view_entry(2, b""));
    put_view(&mut control, "vm-qemu.vm.big-1", view_elsewhere(7));
    control.put(
        PLACEMENT,
        7,
        desired_out(15, "vm-qemu.vm.big-1", &vm_entry("off")),
    );
    put_view(
        &mut control,
        "vm-qemu.host.h1",
        view_entry(4, &host_list(&["web-1"])),
    );
    put_view(
        &mut control,
        "storage-local.volume.v1f-d0",
        view_entry(3, &volume_entry("h1", "web-1", 1 << 30)),
    );
    put(
        &mut drivers,
        "observed",
        "storage-local.volume.v1f-d0",
        &observed_entry("{}", 3, 2, "h1"),
    );
    put_view(
        &mut control,
        "vm-qemu.vm.Bad_Name",
        view_entry(8, &vm_entry("on")),
    );
    put_view(&mut control, "vm-qemu.vm.junk-1", vec![9, 9]);
    put(
        &mut control,
        "views",
        "ipam/desired/vm-qemu.vm.other-1",
        &view_entry(1, &vm_entry("on")),
    );
    put(
        &mut control,
        "desired",
        "vm-qemu.vm.stray-1",
        &vm_entry("on"),
    );
    put_view(
        &mut drivers,
        "vm-qemu.vm.stray-1",
        view_entry(1, &vm_entry("on")),
    );
    // The control namespace's observed is not where drivers write.
    put(
        &mut control,
        "observed",
        "vm-qemu.vm.db-1",
        &observed_entry(&vm_status("running"), 5, 2, "h1"),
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
    // Where drivers/controller-view's drivers read and write (driver-host's
    // `placement()`, felixd-driver's `observed::events`).
    assert_eq!(
        vm().view_key("web-1"),
        "vm-placement/desired/vm-qemu.vm.web-1"
    );
    assert_eq!(vm().events(), "obs.vm-qemu");
    assert_eq!(vm().outputs(), "wl.vm-placement.out");
    // Volumes are vm-placement's records, not a kind's keys
    // (crate::volumes).
    for not_built in ["node", "net", "lib", "app", "vol"] {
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
fn listed_from_the_controllers_view_with_drivers_observed_beside() {
    let (control, drivers) = cluster();
    let listed = run(list(&control, &drivers, vm())).unwrap();
    let names: Vec<&str> = listed.resources.keys().map(String::as_str).collect();
    assert_eq!(names, ["big-1", "db-1", "web-1"]);
    // Bad_Name, and junk-1 whose entry does not decode.
    assert_eq!(listed.unnamed, 2);
    let web = &listed.resources["web-1"];
    assert_eq!((web.desired.clone(), web.at), (vm_entry("on"), 4));
    assert!(web.observed.is_some() && web.silent);
    // db-1's observed entry is in the control namespace, not read.
    assert_eq!(listed.resources["db-1"].observed, None);
    // Too large for the cache: read from the output it names.
    let big = &listed.resources["big-1"];
    assert_eq!((big.desired.clone(), big.at), (vm_entry("off"), 7));
}

#[test]
fn a_machine_that_is_not_among_felixds_is_silent() {
    let (control, mut drivers) = cluster();
    let read = |drivers: &_| {
        let one = run(one(&control, drivers, vm(), "web-1")).unwrap().unwrap();
        let all = run(list(&control, drivers, vm())).unwrap();
        assert_eq!(all.resources["web-1"], one);
        // Not observed: nothing to be silent about.
        assert!(!all.resources["db-1"].silent);
        one.silent
    };
    assert!(read(&drivers));
    put(&mut drivers, "nodes", "h1", b"{}");
    assert!(!read(&drivers));
}

#[test]
fn a_volumes_or_a_hosts_key_is_not_a_vm() {
    let (control, drivers) = cluster();
    let listed = run(list(&control, &drivers, vm())).unwrap();
    assert!(!listed.resources.keys().any(|name| name.contains("v1f")));
    assert!(!listed.resources.keys().any(|name| name.contains("h1")));
    assert!(!listed.resources.contains_key("other-1"));
}

#[test]
fn the_view_read_in_the_wrong_namespace_lists_nothing_of_the_controllers() {
    let (control, drivers) = cluster();
    // Read as if the drivers' namespace were the control one: only stray-1.
    let listed = run(list(&drivers, &control, vm())).unwrap();
    let names: Vec<&str> = listed.resources.keys().map(String::as_str).collect();
    assert_eq!(names, ["stray-1"]);
    let none = run(list(&MemLog::default(), &drivers, vm())).unwrap();
    assert!(none.resources.is_empty());
}

#[test]
fn the_old_desired_cache_is_not_read() {
    let mut control = MemLog::default();
    put(&mut control, "desired", "vm-qemu.vm.web-1", &vm_entry("on"));
    let drivers = MemLog::default();
    assert!(
        run(list(&control, &drivers, vm()))
            .unwrap()
            .resources
            .is_empty()
    );
    assert!(
        run(one(&control, &drivers, vm(), "web-1"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn one_reads_two_keys_and_a_deleted_resource_is_none() {
    let (control, drivers) = cluster();
    let web = run(one(&control, &drivers, vm(), "web-1"))
        .unwrap()
        .unwrap();
    assert_eq!((web.desired, web.at), (vm_entry("on"), 4));
    assert!(web.observed.is_some());
    let db = run(one(&control, &drivers, vm(), "db-1")).unwrap().unwrap();
    assert_eq!(db.observed, None);
    let big = run(one(&control, &drivers, vm(), "big-1"))
        .unwrap()
        .unwrap();
    assert_eq!(big.desired, vm_entry("off"));
    for gone in ["old-1", "gone-1", "never", "stray-1", "junk-1"] {
        assert!(
            run(one(&control, &drivers, vm(), gone)).unwrap().is_none(),
            "{gone}"
        );
    }
}

#[test]
fn an_entry_too_large_whose_record_is_trimmed_is_listed_with_no_spec() {
    let (mut control, drivers) = cluster();
    control.floors.insert(PLACEMENT.to_owned(), 8);
    let big = run(one(&control, &drivers, vm(), "big-1"))
        .unwrap()
        .unwrap();
    assert_eq!((big.desired.len(), big.at), (0, 7));
    let listed = run(list(&control, &drivers, vm())).unwrap();
    assert!(listed.resources["big-1"].desired.is_empty());
    // Another output at that offset is not the entry.
    let (mut control, _) = cluster();
    control.streams.remove(PLACEMENT);
    control.put(
        PLACEMENT,
        7,
        desired_out(15, "vm-qemu.vm.web-1", &vm_entry("on")),
    );
    let big = run(one(&control, &drivers, vm(), "big-1"))
        .unwrap()
        .unwrap();
    assert!(big.desired.is_empty());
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

#[test]
fn an_event_is_about_the_resource_it_names() {
    let running = event("vm-qemu.vm.web-1", &vm_status("running"), 4, 2, "h1");
    assert!(event_about(&running, "vm-qemu.vm.web-1"));
    assert!(!event_about(&running, "vm-qemu.vm.web-10"));
    assert!(!event_about(&running, "vm-qemu.vm.web"));
    // What a machine says of itself is about its host claim, no VM.
    assert!(!event_about(&vm_machine_event("h1"), "vm-qemu.vm.h1"));
    assert!(event_about(&vm_machine_event("h1"), "vm-qemu.host.h1"));
    assert!(!event_about(b"not json", "vm-qemu.vm.web-1"));
    let two = br#"{"format":2,"value":{"resource":"vm-qemu.vm.web-1"}}"#;
    assert!(!event_about(two, "vm-qemu.vm.web-1"));
    assert_eq!(VM_EVENTS, vm().events());
}
