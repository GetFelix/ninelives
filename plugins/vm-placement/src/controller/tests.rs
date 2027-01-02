#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::json;

use super::*;

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";
const VMS: &str = "obs.vm-qemu";
const VOLUMES: &str = "obs.storage-local";

fn settings() -> Settings {
    Settings::read([("issuer", ISSUER)]).unwrap()
}

type Out = Vec<(To, String, Value)>;

struct Run {
    c: Controller,
    offset: u64,
    at_ms: u64,
}

impl Run {
    fn take(
        &mut self,
        stream: &str,
        key: &str,
        value: &Value,
        publisher: Option<&str>,
    ) -> Result<Out, NotTaken> {
        self.offset += 1;
        let payload = match value {
            Value::Null => String::new(),
            v => v.to_string(),
        };
        let read = Read {
            stream,
            offset: self.offset,
            key: key.as_bytes(),
            payload: payload.as_bytes(),
            publisher,
            at_ms: self.at_ms,
        };
        let json = |v: Option<Vec<u8>>| match v {
            Some(v) => serde_json::from_slice(&v).unwrap(),
            None => Value::Null,
        };
        let out = self.c.step(&settings(), read)?;
        Ok(out
            .into_iter()
            .map(|w| (w.to, w.key, json(w.value)))
            .collect())
    }

    fn asked(&mut self, kind: &str, name: &str, body: Value) -> Out {
        let decision = json!({"format": 1, "request": 900 + self.offset, "id": name,
            "requester": "p:ann", "reads": 14, "outcome": "granted",
            "type": format!("ninelives:{kind}@1"), "key": name, "body": body});
        self.take(DECISIONS, name, &decision, None).unwrap()
    }

    /// `host`'s driver of the stream's plugin says so, as itself.
    fn said(&mut self, stream: &str, host: &str, resource: &str, status: Value) -> Out {
        let plugin = stream.strip_prefix("obs.").unwrap();
        let who = principal(ISSUER, host, INC, plugin).unwrap();
        let event = event(host, resource, 3, status);
        self.take(stream, resource, &event, Some(&who)).unwrap()
    }
}

fn event(host: &str, resource: &str, epoch: u64, status: Value) -> Value {
    json!({"format": 1, "value": {"resource": resource, "observed": {
        "status": status, "acted_on": 3, "epoch": epoch, "host": host}}})
}

fn on(out: &Out, to: To) -> Vec<(&str, &Value)> {
    let of = out.iter().filter(|(t, ..)| *t == to);
    of.map(|(_, k, v)| (k.as_str(), v)).collect()
}

/// The machines `a` and `b`, and the network `prod`.
fn cluster() -> Run {
    let mut run = Run {
        c: Controller::default(),
        offset: 0,
        at_ms: 1_800_000_000_000,
    };
    for (host, mib) in [("a", 4096), ("b", 8192)] {
        let has = json!({"incarnation": INC, "vcpus": 8, "memory_mib": mib, "labels": ["ssd"]});
        run.said(VMS, host, &format!("vm-qemu.host.{host}"), has);
        let has = json!({"incarnation": INC, "pool_bytes": 1u64 << 40});
        run.said(VOLUMES, host, &format!("storage-local.host.{host}"), has);
    }
    let prod = json!({"format": 1, "kind": "private", "vlan": 3000, "subnet": "10.0.0.0/24",
        "cause": {"stream": DECISIONS, "offset": 1}});
    assert_eq!(run.take(NETWORKS, "network/prod", &prod, None).unwrap(), []);
    assert_eq!(run.c.placement().counts(), [2, 1, 0, 0]);
    run
}

fn web() -> Value {
    json!({"vcpus": 1, "memory_mib": 1024, "disks": [{"size_gib": 1, "boot": true}],
        "nics": [{"network": "prod"}], "on": ["ssd"]})
}

#[test]
fn a_vm_from_its_request_to_its_drivers_and_back() {
    let mut run = cluster();
    let out = run.asked("vm/create", "web", web());
    let made = run.offset;
    assert_eq!(
        on(&out, To::Answers),
        [(
            made.to_string().as_str(),
            &json!({"format": 1, "request": 899 + made, "vm": "web", "host": "b", "outcome": "placed"})
        )]
    );
    let disk = json!({"format": 1, "id": format!("v{made:x}-d0"), "length": 1u64 << 30,
        "owner": "p:ann", "made": made, "host": "b", "vm": "web"});
    assert_eq!(
        on(&out, To::Out),
        [
            // As ipam's NicsWire reads it.
            (
                "nics/web",
                &json!({"format": 1, "nics": [{"nic": 0, "mac": "02:4e:00:00:00:00", "network": "prod"}]})
            ),
            (
                "vm/web",
                &json!({"format": 1, "host": "b", "owner": "p:ann", "made": made})
            ),
            ("volume/web-disk0", &disk),
            // As vm-ha's PlacedWire reads it.
            (
                "ha/web",
                &json!({"format": 1, "machine": "b", "start": 1, "vcpus": 1,
                    "memory_mib": 1024, "disks": [format!("v{made:x}-d0")]})
            ),
            (
                "used/p:ann",
                &json!({"format": 1, "vms": 1, "vcpus": 1, "memory_mib": 1024,
                    "volumes": 1, "volumes_gib": 1})
            ),
        ]
    );
    let (vars, d0) = (
        format!("storage-local.volume.v{made:x}-vars"),
        format!("storage-local.volume.v{made:x}-d0"),
    );
    let desired: Vec<&str> = on(&out, To::Desired).iter().map(|(k, _)| *k).collect();
    assert_eq!(desired, [d0.as_str(), &vars, "storage-local.host.b"]);
    let there = |length: u64| json!({"state": "present", "length": length, "owner": "web"});
    run.said(VOLUMES, "b", &vars, there(crate::VARS_BYTES));
    let out = run.said(VOLUMES, "b", &d0, there(1 << 30));
    let desired = on(&out, To::Desired);
    assert_eq!(desired[0].0, "vm-qemu.vm.web");
    assert_eq!(desired[0].1["spec"]["nics"][0]["vlan"], 3000);

    let out = run.asked("vm/delete", "web", json!({"volumes": "delete"}));
    let gone = run.offset;
    assert_eq!(on(&out, To::Answers)[0].1["outcome"], "deleting");
    // Its address is another's only when it runs no more.
    let nics = ("nics/web", &Value::Null);
    assert!(!on(&out, To::Out).contains(&nics));
    let out = run.said(VMS, "b", "vm-qemu.vm.web", json!({"here": false}));
    assert!(on(&out, To::Out).contains(&nics));
    run.said(VOLUMES, "b", &vars, json!({"state": "deleted"}));
    let out = run.said(VOLUMES, "b", &d0, json!({"state": "deleted"}));
    // The answer to the same request again, once it is done.
    assert_eq!(
        on(&out, To::Answers),
        [(
            gone.to_string().as_str(),
            &json!({"format": 1, "request": 899 + gone, "vm": "web", "outcome": "deleted"})
        )]
    );
    assert_eq!(
        on(&out, To::Out),
        [
            ("volume/web-disk0", &Value::Null),
            ("used/p:ann", &Value::Null)
        ]
    );
    assert_eq!(run.c.placement().counts(), [2, 1, 0, 0]);
}

#[test]
fn a_quota_is_kept_to_and_written_for_who_shows_it() {
    let mut run = cluster();
    let out = run.asked("quota/set", "everyone", json!({"vms": 1, "networks": 3}));
    // The networks are ipam's to count, and the quota is one.
    let quota = json!({"format": 1, "vms": 1, "networks": 3});
    assert_eq!(on(&out, To::Out), [("quota/everyone", &quota)]);
    let made = run.offset;
    let said =
        json!({"format": 1, "request": 899 + made, "quota": "everyone", "outcome": "changed"});
    assert_eq!(on(&out, To::Answers), [(made.to_string().as_str(), &said)]);
    run.asked("vm/create", "web", web());
    let out = run.asked("vm/create", "two", web());
    let said = on(&out, To::Answers)[0].1;
    assert_eq!(
        (&said["word"], &said["reason"]),
        (
            &json!("over_quota"),
            &json!("that would be 2 VMs in all, over the quota of 1")
        )
    );
    assert_eq!(on(&out, To::Out), []);
    let out = run.asked("quota/delete", "everyone", json!({}));
    assert_eq!(on(&out, To::Out), [("quota/everyone", &Value::Null)]);
    let out = run.asked("vm/create", "two", web());
    assert_eq!(on(&out, To::Answers)[0].1["outcome"], "placed");
    // Admission refuses this one. It would change nothing here.
    let out = run.asked("quota/set", "everyone", json!({"cpus": 1}));
    assert_eq!(on(&out, To::Answers)[0].1["word"], "body");
    assert_eq!(on(&out, To::Out), []);
}

#[test]
fn a_refusal_has_a_word_and_what_each_machine_lacks() {
    let mut run = cluster();
    let mut big = web();
    big["memory_mib"] = json!(6000);
    big["on"] = json!([]);
    assert_eq!(
        on(&run.asked("vm/create", "x", big.clone()), To::Answers)[0].1["host"],
        "b"
    );
    let out = run.asked("vm/create", "y", big);
    let said = on(&out, To::Answers)[0].1;
    assert_eq!(
        (&said["outcome"], &said["word"]),
        (&json!("refused"), &json!("no_room"))
    );
    assert_eq!(
        said["passed"],
        json!([{"host": "a", "reason": "4096 MiB left, 6000 MiB asked"},
               {"host": "b", "reason": "2192 MiB left, 6000 MiB asked"}])
    );
    // A volume's answer says that it is one.
    let out = run.asked("volume/grow", "x", json!({"size_gib": 2}));
    let said = on(&out, To::Answers)[0].1;
    assert_eq!(
        (&said["volume"], &said["word"]),
        (&json!("x"), &json!("no_volume"))
    );
    let out = run.asked("vm/create", "z", json!({"vcpus": 0}));
    assert_eq!(on(&out, To::Answers)[0].1["word"], "body");
    // The network goes: nobody new comes on it.
    run.take(NETWORKS, "network/prod", &Value::Null, None)
        .unwrap();
    let out = run.asked("vm/create", "z", web());
    assert_eq!(on(&out, To::Answers)[0].1["word"], "no_network");
}

#[test]
fn what_is_for_others_is_passed_over_and_what_doesnt_read_is_said() {
    let mut run = cluster();
    let mut one = json!({"format": 1, "request": 1, "requester": "p:ann", "outcome": "granted",
        "type": "ninelives:network/create@1", "key": "n", "body": {}});
    assert_eq!(run.take(DECISIONS, "n", &one, None), Ok(vec![]));
    one["type"] = json!("ninelives:vm/start@1");
    one["outcome"] = json!("refused");
    assert_eq!(run.take(DECISIONS, "n", &one, None), Ok(vec![]));
    one["outcome"] = json!("granted");
    one["requester"] = Value::Null;
    let unreadable = |r: Result<Out, NotTaken>| matches!(r, Err(NotTaken::Unreadable(_)));
    assert!(unreadable(run.take(DECISIONS, "n", &one, None)));
    assert!(unreadable(run.take(
        DECISIONS,
        "n",
        &json!({"format": 2}),
        None
    )));
    assert!(unreadable(run.take(
        NETWORKS,
        "network/n",
        &json!({"format": 1}),
        None
    )));
    assert_eq!(
        run.take(NETWORKS, "lease/web/0", &json!({}), None),
        Ok(vec![])
    );
    assert!(unreadable(run.take(
        NETWORKS,
        "network/n",
        &json!("x".repeat(MAX_RECORD)),
        None
    )));
    assert_eq!(
        run.take("obs.net-bridge", "", &json!({}), None),
        Err(NotTaken::Input("obs.net-bridge".to_owned()))
    );
}

/// The image library's own records, as its controller writes them.
#[test]
fn an_image_is_read_from_the_library() {
    let mut run = cluster();
    let mut image = json!({"format": 1, "id": "ab".repeat(32), "kind": "disk", "length": 5 << 20,
        "bytes": 1 << 20, "owner": "p:ann", "made": 3, "state": "uploading", "upload": "x"});
    let mut from = web();
    from["disks"][0]["image"] = json!("public/debian-13");
    let asks = |run: &mut Run, image: &Value| {
        let read = run.take(IMAGES, "image/public/debian-13", image, None);
        assert_eq!(read.unwrap(), []);
        let out = run.asked("vm/create", "web", from.clone());
        let answer = on(&out, To::Answers)[0].1.clone();
        answer.get("word").unwrap_or(&answer["outcome"]).clone()
    };
    assert_eq!(asks(&mut run, &image), "image_not_ready");
    assert_eq!(asks(&mut run, &Value::Null), "no_image");
    image["state"] = json!("uploaded");
    assert_eq!(asks(&mut run, &image), "placed");
    // The entry beside it is for the machines, however long.
    let entry = json!("x".repeat(9000));
    assert_eq!(
        run.take(IMAGES, "entry/public/ab", &entry, None),
        Ok(vec![])
    );
    let odd = run.take(IMAGES, "image/public/x", &json!({"format": 2}), None);
    assert!(matches!(odd, Err(NotTaken::Unreadable(_))));
}

/// A machine that is broken into says nothing of another one.
#[test]
fn a_drivers_event_counts_from_its_own_machine_only() {
    let mut run = cluster();
    run.asked("vm/create", "web", web());
    let vars = format!("storage-local.volume.v{:x}-vars", run.offset);
    let gone = json!({"state": "deleted"});
    let as_a = principal(ISSUER, "a", INC, "storage-local").unwrap();
    let as_b = principal(ISSUER, "b", INC, "storage-local").unwrap();
    let vm_b = principal(ISSUER, "b", INC, "vm-qemu").unwrap();
    let refused = Err(NotTaken::Unreadable(ANOTHER));
    let of_b = event("b", &vars, 9, gone);
    // Machine a's driver, b's other driver, and nobody.
    assert_eq!(run.take(VOLUMES, "", &of_b, Some(&as_a)), refused);
    assert_eq!(run.take(VOLUMES, "", &of_b, Some(&vm_b)), refused);
    assert!(run.take(VOLUMES, "", &of_b, None).is_err());
    // b's driver of volumes says nothing of a VM.
    let of_vm = event("b", "vm-qemu.vm.web", 9, json!({"here": false}));
    assert!(run.take(VOLUMES, "", &of_vm, Some(&as_b)).is_err());
    // Nor what a has: it isn't a, whatever incarnation it gives.
    let has = |inc: &str| json!({"incarnation": inc, "pool_bytes": 0});
    let of_a = event("a", "storage-local.host.a", u64::MAX, has(INC));
    assert_eq!(run.take(VOLUMES, "", &of_a, Some(&as_b)), refused);
    let of_a = event("b", "storage-local.host.a", u64::MAX, has(INC));
    assert!(run.take(VOLUMES, "", &of_a, Some(&as_b)).is_err());
    // A machine that never said what it has isn't known.
    let c = principal(ISSUER, "c", INC, "storage-local").unwrap();
    let of_c = event("c", &vars, 9, json!({"state": "deleted"}));
    assert_eq!(run.take(VOLUMES, "", &of_c, Some(&c)), refused);
    assert_eq!(run.take(VOLUMES, "", &of_b, Some(&as_b)), Ok(vec![]));
}

#[test]
fn a_machines_facts_are_the_latest_of_its_newest_claim() {
    let mut run = cluster();
    let has = |inc: &str, mib: u64| json!({"incarnation": inc, "vcpus": 8, "memory_mib": mib});
    let room = |run: &mut Run| {
        let out = run.asked(
            "vm/create",
            "x",
            json!({"vcpus": 1, "memory_mib": 1 << 20,
            "disks": [{"size_gib": 1, "boot": true}]}),
        );
        on(&out, To::Answers)[0].1["passed"][0]["reason"].clone()
    };
    let first = principal(ISSUER, "a", INC, "vm-qemu").unwrap();
    let key = "vm-qemu.host.a";
    let old = event("a", key, 2, has(INC, 64));
    assert_eq!(run.take(VMS, key, &old, Some(&first)), Ok(vec![]));
    assert_eq!(room(&mut run), "4096 MiB left, 1048576 MiB asked");
    run.take(VMS, key, &event("a", key, 3, has(INC, 2048)), Some(&first))
        .unwrap();
    assert_eq!(room(&mut run), "2048 MiB left, 1048576 MiB asked");
    // Installed anew: another incarnation, whose claim counts from its first.
    let inc = "f".repeat(32);
    let second = principal(ISSUER, "a", &inc, "vm-qemu").unwrap();
    run.take(
        VMS,
        key,
        &event("a", key, 1, has(&inc, 1024)),
        Some(&second),
    )
    .unwrap();
    assert_eq!(room(&mut run), "1024 MiB left, 1048576 MiB asked");
    let vm = event("a", "vm-qemu.vm.x", 9, json!({"here": false}));
    assert!(run.take(VMS, "", &vm, Some(&first)).is_err());
    assert_eq!(run.take(VMS, "", &vm, Some(&second)), Ok(vec![]));
    // Without one that is written as one, it is nobody.
    for inc in ["", "x", &"F".repeat(32), "a/0123456789abcdef0123456789abcd"] {
        assert_eq!(principal(ISSUER, "a", inc, "vm-qemu"), None);
        assert!(
            run.take(VMS, key, &event("a", key, 9, has(inc, 1)), Some(""))
                .is_err()
        );
    }
    // A label that isn't one could never be asked for.
    let mut odd = has(INC, 1);
    odd["labels"] = json!(["SSD"]);
    assert!(
        run.take(VMS, key, &event("a", key, 9, odd), Some(&first))
            .is_err()
    );
}

/// What a driver says of its machine every two minutes, as `cluster` has it.
fn report(run: &mut Run, host: &str, plugin: &str) {
    let mib = if host == "a" { 4096 } else { 8192 };
    let has = json!({"incarnation": INC, "vcpus": 8, "memory_mib": mib,
        "labels": ["ssd"], "pool_bytes": 1u64 << 40});
    let (stream, resource) = (format!("obs.{plugin}"), format!("{plugin}.host.{host}"));
    run.said(&stream, host, &resource, has);
}

const PLUGINS: [&str; 2] = ["vm-qemu", "storage-local"];

fn answer(run: &mut Run, kind: &str, name: &str, body: Value) -> Value {
    on(&run.asked(kind, name, body), To::Answers)[0].1.clone()
}

/// A machine that is off says nothing. So nothing new goes there once it has
/// missed two of its reports, and what is there stays.
#[test]
fn nothing_new_goes_to_a_machine_that_is_quiet() {
    let mut run = cluster();
    let on_b = json!({"size_gib": 1, "on": {"machine": "b"}});
    run.asked("volume/create", "data", on_b.clone());
    assert_eq!(answer(&mut run, "vm/create", "old", web())["host"], "b");
    // `a` goes on. `b`, the one with more room, has said nothing for exactly as
    // long as it may.
    for ms in [10_000, 10_000, 10_000] {
        run.at_ms += ms;
        PLUGINS.iter().for_each(|p| report(&mut run, "a", p));
    }
    assert_eq!(answer(&mut run, "vm/create", "one", web())["host"], "b");
    // Then for a little longer. One of its drivers alone isn't enough.
    run.at_ms += 1;
    PLUGINS.iter().for_each(|p| report(&mut run, "a", p));
    report(&mut run, "b", "vm-qemu");
    let two = answer(&mut run, "vm/create", "two", web());
    assert_eq!(two["host"], "a");
    assert_eq!(
        two["passed"],
        json!([{"host": "b", "reason": "not heard from for 30 seconds"}])
    );
    let volume = answer(&mut run, "volume/create", "more", on_b.clone());
    assert_eq!(volume["word"], "no_room");
    // A new VM can't go where its volume is, and a VM that is there can still
    // be changed: its driver does that when it is back.
    let mut with_data = web();
    with_data["disks"] = json!([{"size_gib": 1, "boot": true}, {"volume": "data"}]);
    let tied = answer(&mut run, "vm/create", "tied", with_data);
    assert_eq!(tied["word"], "machine_down");
    let stop = answer(&mut run, "vm/stop", "old", json!({"how": "clean"}));
    assert_eq!(stop["outcome"], "changed");
    // A record of a broker whose clock is behind doesn't turn the time back.
    run.at_ms -= 20_000;
    report(&mut run, "a", "storage-local");
    run.at_ms += 20_000;
    report(&mut run, "a", "storage-local");
    let three = answer(&mut run, "vm/create", "three", web());
    assert_eq!(three["host"], "a");
    // Back again.
    report(&mut run, "b", "storage-local");
    let volume = answer(&mut run, "volume/create", "more", on_b);
    assert_eq!(volume["host"], "b");
}

/// The controller can read requests long before the reports that were written
/// before them, and there can be no reports for a while. Neither makes a machine
/// quiet.
#[test]
fn only_a_machine_that_others_outlast_is_quiet() {
    let mut run = cluster();
    let start = run.at_ms;
    run.at_ms = start + 600_000;
    let network = json!({"format": 1, "kind": "private", "vlan": 3001, "subnet": "10.1.0.0/24",
        "cause": {"stream": DECISIONS, "offset": 1}});
    run.take(NETWORKS, "network/lab", &network, None).unwrap();
    let ahead = answer(&mut run, "vm/create", "ahead", web());
    assert_eq!((&ahead["host"], ahead.get("passed")), (&json!("b"), None));
    // An hour without any report, right before `b` would have spoken. The first
    // to speak again is `a`, twice.
    run.at_ms = start + 9_000;
    PLUGINS.iter().for_each(|p| report(&mut run, "a", p));
    for ms in [3_600_000, 1_000] {
        run.at_ms += ms;
        PLUGINS.iter().for_each(|p| report(&mut run, "a", p));
    }
    let after = answer(&mut run, "vm/create", "after", web());
    assert_eq!((&after["host"], after.get("passed")), (&json!("b"), None));
    // One stream that is behind the other, as by a flood: each has its own time.
    for _ in 0..3 {
        run.at_ms += 10_000;
        report(&mut run, "a", "storage-local");
        report(&mut run, "b", "storage-local");
    }
    let flooded = answer(&mut run, "vm/create", "flooded", web());
    assert_eq!(
        (&flooded["host"], flooded.get("passed")),
        (&json!("b"), None)
    );
}

/// Nothing new goes to a machine that is to reboot or power off, from the moment
/// that it is granted until both its drivers have started again, or until it is
/// clear that it won't stop.
#[test]
fn nothing_new_goes_to_a_machine_that_is_about_to_stop() {
    let mut run = cluster();
    let start = run.at_ms;
    let create = |run: &mut Run, name: &str| {
        on(&run.asked("vm/create", name, web()), To::Answers)[0]
            .1
            .clone()
    };
    let says = |run: &mut Run, epoch: u64, plugin: &str| {
        let has = json!({"incarnation": INC, "vcpus": 8, "memory_mib": 8192,
            "labels": ["ssd"], "pool_bytes": 1u64 << 40});
        let key = format!("{plugin}.host.b");
        let who = principal(ISSUER, "b", INC, plugin);
        let said = event("b", &key, epoch, has);
        let out = run.take(&format!("obs.{plugin}"), &key, &said, who.as_deref());
        assert_eq!(out, Ok(vec![]));
    };
    let stop =
        |ms: u64| json!({"boot": "2c91a4d8-0e71-4f0a-9b55-3a1d6c0e8f21", "deadline": ms / 1000});
    assert_eq!(create(&mut run, "one")["host"], "b");
    assert_eq!(run.asked("node/reboot", "b", stop(start + 300_000)), []);
    let two = create(&mut run, "two");
    assert_eq!(two["host"], "a");
    assert_eq!(
        two["passed"],
        json!([{"host": "b", "reason": "about to reboot or power off"}])
    );
    // Its drivers go on until it stops. One that starts again alone isn't the
    // machine being back.
    says(&mut run, 3, "vm-qemu");
    says(&mut run, 4, "storage-local");
    assert_eq!(create(&mut run, "three")["host"], "a");
    says(&mut run, 4, "vm-qemu");
    assert_eq!(create(&mut run, "four")["host"], "b");

    // One that never stops, by a request whose deadline is too far ahead: it
    // counts from the longest that nl-ops would take.
    assert_eq!(
        run.asked("node/poweroff", "b", stop(start + 86_400_000)),
        []
    );
    let until = start + 900_000 + crate::pick::QUIET_MS;
    for (at, host) in [(until - 1, "a"), (until, "b")] {
        run.at_ms = at;
        for plugin in ["vm-qemu", "storage-local"] {
            says(&mut run, 4, plugin);
            let has = json!({"incarnation": INC, "vcpus": 8, "memory_mib": 4096,
                "labels": ["ssd"], "pool_bytes": 1u64 << 40});
            run.said(
                &format!("obs.{plugin}"),
                "a",
                &format!("{plugin}.host.a"),
                has,
            );
        }
        assert_eq!(create(&mut run, &format!("at-{host}"))["host"], host);
    }
    // Installed anew it is another machine, which nobody asked to stop.
    assert_eq!(run.asked("node/reboot", "b", stop(until)), []);
    assert_eq!(create(&mut run, "five")["host"], "a");
    for plugin in ["vm-qemu", "storage-local"] {
        let inc = "f".repeat(32);
        let has = json!({"incarnation": inc, "vcpus": 8, "memory_mib": 8192,
            "labels": ["ssd"], "pool_bytes": 1u64 << 40});
        let key = format!("{plugin}.host.b");
        let who = principal(ISSUER, "b", &inc, plugin);
        run.take(
            &format!("obs.{plugin}"),
            &key,
            &event("b", &key, 4, has),
            who.as_deref(),
        )
        .unwrap();
    }
    assert_eq!(create(&mut run, "six")["host"], "b");
    // One nobody knows, and one without a deadline.
    assert_eq!(run.asked("node/reboot", "x", stop(start)), []);
    let bad = json!({"format": 1, "request": 1, "outcome": "granted", "requester": "p:ann",
        "type": "ninelives:node/reboot@1", "key": "b", "body": {}});
    assert!(run.take(DECISIONS, "b", &bad, None).is_err());
}

#[test]
fn settings_are_checked() {
    for bad in [
        &[][..],
        &[("issuer", "")],
        &[("issuer", "x"), ("vlans", "1-2")],
        &[("issuer", "x"), ("live_snapshots", "yes")],
    ] {
        assert!(Settings::read(bad.iter().copied()).is_err(), "{bad:?}");
    }
    // Off unless it is said.
    assert!(!settings().live_snapshots);
    let on = Settings::read([("issuer", "x"), ("live_snapshots", "true")]).unwrap();
    assert!(on.live_snapshots);
}

/// A principal by hand: `printf '%s' 'https://issuer.example|nl/a/0123…/vm-qemu' | sha256sum`.
#[test]
fn a_principal_is_felixs() {
    assert_eq!(
        principal(ISSUER, "a", INC, "vm-qemu").unwrap(),
        "de938ac60ee9ee703e158d8f3226ce0c781ae4cc2b7bb47c076cb3216a0d398c"
    );
}

/// The address a card asks for goes to ipam. One that asks for none has no field
/// for it, as before.
#[test]
fn a_card_with_an_address_of_its_own() {
    let mut run = cluster();
    let mut vm = web();
    vm["nics"] = json!([{"network": "prod", "address": "10.0.0.9"}, {"network": "prod"}]);
    let out = run.asked("vm/create", "web", vm);
    let cards = json!({"format": 1, "nics": [
        {"nic": 0, "mac": "02:4e:00:00:00:00", "network": "prod", "address": "10.0.0.9"},
        {"nic": 1, "mac": "02:4e:00:00:00:01", "network": "prod"}]});
    assert!(on(&out, To::Out).contains(&("nics/web", &cards)));
}

/// A machine forgotten as gone for good: its answer says what went with it,
/// and nothing its drivers say counts again. One that joins again under the
/// name has another incarnation, and so other drivers, and is a new machine.
#[test]
fn a_forgotten_machines_drivers_are_not_heard_again() {
    let mut run = cluster();
    assert_eq!(answer(&mut run, "vm/create", "old", web())["host"], "b");
    let refused = answer(&mut run, "node/forget", "b", json!({}));
    assert_eq!(refused["word"], "not_quiet");
    for ms in [120_000, 120_000, 60_001] {
        run.at_ms += ms;
        PLUGINS.iter().for_each(|p| report(&mut run, "a", p));
    }
    let gone = answer(&mut run, "node/forget", "b", json!({}));
    assert_eq!(
        gone,
        json!({"format": 1, "request": gone["request"], "machine": "b", "outcome": "forgotten",
            "vms": ["old"], "volumes": ["old-disk0"]})
    );
    // Its drivers, as they were, count for nothing; their reports aren't taken.
    let has = json!({"incarnation": INC, "vcpus": 8, "memory_mib": 8192, "labels": ["ssd"],
        "pool_bytes": 1u64 << 40});
    let who = principal(ISSUER, "b", INC, "vm-qemu").unwrap();
    let old = event("b", "vm-qemu.host.b", 3, has.clone());
    assert_eq!(
        run.take(VMS, "vm-qemu.host.b", &old, Some(&who)),
        Err(NotTaken::Unreadable("its machine is gone for good"))
    );
    assert_eq!(answer(&mut run, "vm/create", "old", web())["host"], "a");
    // Joined again: another incarnation is heard as a new machine.
    let again = "fedcba9876543210fedcba9876543210";
    let mut has = has;
    has["incarnation"] = json!(again);
    for plugin in PLUGINS {
        let who = principal(ISSUER, "b", again, plugin).unwrap();
        let resource = format!("{plugin}.host.b");
        let new = event("b", &resource, 1, has.clone());
        run.take(&format!("obs.{plugin}"), &resource, &new, Some(&who))
            .unwrap();
    }
    assert_eq!(answer(&mut run, "vm/create", "new", web())["host"], "b");
}

/// ipam's lease records: a key that names no card is unreadable; a refused
/// card, or one whose record doesn't read, has no lease.
#[test]
fn leases_are_read_by_their_card() {
    let mut run = cluster();
    let unreadable = |r: Result<Out, NotTaken>| matches!(r, Err(NotTaken::Unreadable(_)));
    for key in ["lease/web", "lease/web/x", "lease/web/300"] {
        assert!(
            unreadable(run.take(NETWORKS, key, &json!({}), None)),
            "{key}"
        );
    }
    let leased = json!({"format": 1, "network": "prod", "mac": "02:4e:00:00:00:00",
        "address": "10.0.0.7", "cause": {"stream": DECISIONS, "offset": 1}});
    assert_eq!(run.take(NETWORKS, "lease/web/0", &leased, None), Ok(vec![]));
    let refused = json!({"format": 1, "network": "prod",
        "refused": {"word": "full", "reason": "no address is free"}});
    assert_eq!(
        run.take(NETWORKS, "lease/web/0", &refused, None),
        Ok(vec![])
    );
    assert_eq!(
        mac_bytes("02:4e:00:0a:ff:01"),
        Some([2, 0x4e, 0, 10, 0xff, 1])
    );
    for bad in [
        "02:4e:00:0a:ff",
        "02:4e:00:0a:ff:01:02",
        "2:4e:00:0a:ff:01",
        "zz:4e:00:0a:ff:01",
    ] {
        assert_eq!(mac_bytes(bad), None, "{bad}");
    }
}

/// A volume of two copies, as volume-copies and vm-ha read and write it:
/// `copies/` for the one, `start/` and `ha/` for both, and `volume/` and
/// `moved/` read back.
#[test]
fn a_volume_of_two_copies_through_the_other_controllers() {
    let mut run = cluster();
    let out = run.asked("volume/create", "data", json!({"size_gib": 1, "copies": 2}));
    let id = format!("v{:x}", run.offset);
    assert_eq!(
        on(&out, To::Out)
            .into_iter()
            .filter(|(k, _)| k.starts_with("copies/"))
            .collect::<Vec<_>>(),
        [(
            format!("copies/{id}").as_str(),
            &json!({"format": 1, "length": 1u64 << 30, "labels": [], "name": "data"})
        )]
    );
    // As volume-copies' workload writes it.
    let record = json!({"format": 1, "hosts": ["a", "b"],
        "record": {"length": 1u64 << 30, "placed": ["a", "b"], "copies": {}, "current": []}});
    assert_eq!(
        run.take(COPIES, &format!("volume/{id}"), &record, None)
            .unwrap(),
        []
    );
    assert!(matches!(
        run.take(COPIES, &format!("volume/{id}"), &json!({"format": 2}), None),
        Err(NotTaken::Unreadable(_))
    ));
    let body = json!({"vcpus": 1, "memory_mib": 1024, "disks": [{"volume": "data", "boot": true}],
        "nics": [{"network": "prod"}]});
    let out = run.asked("vm/create", "web", body);
    let start = on(&out, To::Out)
        .into_iter()
        .find(|(k, _)| *k == format!("start/{id}"))
        .unwrap()
        .1
        .clone();
    assert_eq!(start, json!({"format": 1, "number": 1, "machine": "b"}));
    // vm-ha's move, and a deleted VM's, which is nothing.
    let moved = json!({"format": 1, "number": 5, "machine": "a"});
    let out = run.take(HA, "moved/web", &moved, None).unwrap();
    let ha = on(&out, To::Out)
        .into_iter()
        .find(|(k, _)| *k == "ha/web")
        .unwrap()
        .1
        .clone();
    assert_eq!(
        ha,
        json!({"format": 1, "machine": "a", "start": 5, "vcpus": 1, "memory_mib": 1024,
            "disks": [id]})
    );
    assert_eq!(run.take(HA, "moved/web", &Value::Null, None).unwrap(), []);
    assert_eq!(
        run.take(HA, &format!("start/{id}"), &moved, None).unwrap(),
        []
    );
}

/// A machine's labels on the output: its image's when it is first heard, and
/// those an operator set over them, which the answer gives too. A VM that asks
/// for a label goes where it is set.
#[test]
fn labels_an_operator_sets_are_on_the_output_and_place_vms() {
    let mut run = Run {
        c: Controller::default(),
        offset: 0,
        at_ms: 1_800_000_000_000,
    };
    let has = json!({"incarnation": INC, "vcpus": 8, "memory_mib": 4096, "labels": ["ssd"]});
    let out = run.said(VMS, "a", "vm-qemu.host.a", has);
    assert_eq!(
        on(&out, To::Out),
        [(
            "labels/a",
            &json!({"format": 1, "image": ["ssd"], "set": {}, "labels": ["ssd"]})
        )]
    );
    let has = json!({"incarnation": INC, "pool_bytes": 1u64 << 40});
    // storage-local's word doesn't change them.
    let out = run.said(VOLUMES, "a", "storage-local.host.a", has);
    assert_eq!(on(&out, To::Out), []);

    let gpu = json!({"vcpus": 1, "memory_mib": 1024, "disks": [{"size_gib": 1, "boot": true}],
        "on": ["gpu"]});
    assert_eq!(
        answer(&mut run, "vm/create", "x", gpu.clone())["word"],
        "no_room"
    );
    let out = run.asked(
        "machine/labels",
        "a",
        json!({"labels": {"gpu": true, "ssd": false}}),
    );
    let said = on(&out, To::Answers)[0].1;
    assert_eq!(
        said,
        &json!({"format": 1, "request": said["request"], "machine": "a",
            "outcome": "changed", "labels": ["gpu"]})
    );
    assert_eq!(
        on(&out, To::Out),
        [(
            "labels/a",
            &json!({"format": 1, "image": ["ssd"], "set": {"gpu": true, "ssd": false},
                "labels": ["gpu"]})
        )]
    );
    assert_eq!(answer(&mut run, "vm/create", "x", gpu)["host"], "a");
    let nobody = answer(
        &mut run,
        "machine/labels",
        "z",
        json!({"labels": {"gpu": true}}),
    );
    assert_eq!(nobody["word"], "no_machine");
    assert_eq!(nobody["machine"], "z");
    let bad = answer(&mut run, "machine/labels", "a", json!({"labels": {}}));
    assert_eq!(bad["word"], "body");
}

#[test]
fn vm_snapshot_and_undo_metadata_through_controller() {
    let mut run = cluster();
    let live_settings = Settings::read([("issuer", ISSUER), ("live_snapshots", "true")]).unwrap();
    let multi = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "disks": [
            {"size_gib": 1, "boot": true, "name": "d-root"},
            {"size_gib": 2, "name": "d-data"}
        ],
        "nics": [{"network": "prod"}],
        "on": ["ssd"]
    });
    let out = run.asked("vm/create", "db", multi);
    let made = run.offset;
    let host = on(&out, To::Answers)[0].1["host"]
        .as_str()
        .unwrap()
        .to_owned();
    let vars = format!("storage-local.volume.v{made:x}-vars");
    let d0 = format!("storage-local.volume.v{made:x}-d0");
    let d1 = format!("storage-local.volume.v{made:x}-d1");
    let there = |length: u64| json!({"state": "present", "length": length, "owner": "db"});
    run.said(VOLUMES, &host, &vars, there(crate::VARS_BYTES));
    run.said(VOLUMES, &host, &d0, there(1 << 30));
    run.said(VOLUMES, &host, &d1, there(2 << 30));
    run.said(VMS, &host, "vm-qemu.vm.db", json!({"here": true}));

    // Without live_snapshots, vm/snapshot@1 on a running VM is refused with "running".
    let refused = answer(&mut run, "vm/snapshot", "db", json!({"name": "noon"}));
    assert_eq!(
        (&refused["vm"], &refused["word"]),
        (&json!("db"), &json!("running"))
    );

    // With live_snapshots=true, vm/snapshot@1 emits a single copy entry for both disks.
    run.offset += 1;
    let snap_req = 900 + run.offset;
    let decision = json!({
        "format": 1, "request": snap_req, "id": "db",
        "requester": "p:ann", "reads": 14, "outcome": "granted",
        "type": "ninelives:vm/snapshot@1", "key": "db", "body": {"name": "noon"}
    });
    let payload = decision.to_string();
    let out: Out = run
        .c
        .step(
            &live_settings,
            Read {
                stream: DECISIONS,
                offset: run.offset,
                key: b"db",
                payload: payload.as_bytes(),
                publisher: None,
                at_ms: run.at_ms,
            },
        )
        .unwrap()
        .into_iter()
        .map(|w| {
            let v = w
                .value
                .map_or(Value::Null, |b| serde_json::from_slice(&b).unwrap());
            (w.to, w.key, v)
        })
        .collect();
    assert_eq!(on(&out, To::Answers)[0].1["outcome"], "taking");
    let snap_id = format!("snap-{:x}", run.offset);
    let copy_key = format!("vm-qemu.copy.{snap_id}.{host}");
    let desired = on(&out, To::Desired);
    let entry = desired.iter().find(|(k, _)| *k == copy_key).unwrap().1;
    assert_eq!(entry["do"], "snapshot");
    assert_eq!(entry["vms"][0]["volumes"].as_array().unwrap().len(), 2);

    // A vm/reconfigure@1 carrying `undo` metadata is accepted and leaves the VM changed.
    let out = run.asked(
        "vm/reconfigure",
        "db",
        json!({
            "vcpus": 2,
            "memory_mib": 1024,
            "disks": [
                {"volume": "d-root", "boot": true},
                {"volume": "d-data"}
            ],
            "nics": [{"network": "prod"}],
            "on": ["ssd"],
            "undo": {"to": made}
        }),
    );
    assert_eq!(on(&out, To::Answers)[0].1["outcome"], "changed");
}

#[test]
fn live_migration_wires_migrate_addr_and_observed_events_through_controller() {
    let mut run = cluster();
    // Both hosts advertise their mTLS migration listener address.
    for (host, mib, addr) in [("a", 4096, "10.0.0.1:7440"), ("b", 8192, "10.0.0.2:7440")] {
        let has = json!({
            "incarnation": INC,
            "vcpus": 8,
            "memory_mib": mib,
            "labels": ["ssd"],
            "migrate_addr": addr
        });
        run.said(VMS, host, &format!("vm-qemu.host.{host}"), has);
    }

    // Create a replicated volume with current copies on both `a` and `b`.
    run.asked("volume/create", "data", json!({"size_gib": 1, "copies": 2}));
    let id = format!("v{:x}", run.offset);
    let record = json!({
        "format": 1,
        "hosts": ["a", "b"],
        "record": {
            "length": 1u64 << 30,
            "placed": ["a", "b"],
            "copies": {},
            "current": ["a", "b"]
        }
    });
    run.take(COPIES, &format!("volume/{id}"), &record, None)
        .unwrap();

    // Place a VM on `b` (more memory) and mark its vars volume ready.
    let body = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "disks": [{"volume": "data", "boot": true}],
        "nics": [{"network": "prod"}]
    });
    run.asked("vm/create", "web", body);
    let vm_made = run.offset;
    let vars = format!("storage-local.volume.v{vm_made:x}-vars");
    run.said(
        VOLUMES,
        "b",
        &vars,
        json!({"state": "present", "length": crate::VARS_BYTES, "owner": "web"}),
    );

    // Initiate live migration from `b` to `a`.
    let out = run.asked("vm/migrate", "web", json!({"to": "a"}));
    assert_eq!(on(&out, To::Answers)[0].1["outcome"], "migrating");
    let desired = on(&out, To::Desired);
    let src = desired
        .iter()
        .find(|(k, _)| *k == "vm-qemu.migrate.web.b")
        .unwrap()
        .1;
    let dst = desired
        .iter()
        .find(|(k, _)| *k == "vm-qemu.migrate.web.a")
        .unwrap()
        .1;
    assert_eq!(src["role"], "source");
    assert_eq!(dst["role"], "target");
    assert_eq!(src["target_addr"], "10.0.0.1:7440");
    assert_eq!(dst["target_addr"], "10.0.0.1:7440");
    let start = src["start"].as_u64().unwrap();

    // Target reports completed -> both coordination entries are retracted.
    let out = run.said(
        VMS,
        "a",
        "vm-qemu.migrate.web.a",
        json!({"state": "completed", "start": start}),
    );
    let desired = on(&out, To::Desired);
    assert!(
        desired
            .iter()
            .any(|(k, v)| *k == "vm-qemu.migrate.web.a" && v.is_null())
    );
    assert!(
        desired
            .iter()
            .any(|(k, v)| *k == "vm-qemu.migrate.web.b" && v.is_null())
    );

    // Start a second migration back to `b` and report failure from source `a` -> rolls back to `a`.
    let out = run.asked("vm/migrate", "web", json!({"to": "b"}));
    let start2 = on(&out, To::Desired)
        .iter()
        .find(|(k, _)| *k == "vm-qemu.migrate.web.a")
        .unwrap()
        .1["start"]
        .as_u64()
        .unwrap();
    let out = run.said(
        VMS,
        "a",
        "vm-qemu.migrate.web.a",
        json!({"state": "failed", "start": start2, "why": "peer closed"}),
    );
    let where_out = on(&out, To::Out)
        .into_iter()
        .find(|(k, _)| *k == "vm/web")
        .unwrap()
        .1;
    assert_eq!(where_out["host"], "a");
    assert!(where_out.get("migrating_from").is_none());
}

#[test]
fn firewall_rules_flow_through_reconfigure_into_desired_entry() {
    let mut run = cluster();
    let mut body = json!({
        "vcpus": 1,
        "memory_mib": 1024,
        "disks": [{"size_gib": 1, "boot": true}],
        "nics": [{
            "network": "prod",
            "security_groups": ["web"],
            "firewall": [{
                "direction": "ingress",
                "action": "drop",
                "protocol": "tcp",
                "ports": "22",
                "cidr": "10.0.0.0/8",
                "comment": "block ssh"
            }]
        }]
    });
    let out = run.asked("vm/create", "web", body.clone());
    let host = on(&out, To::Out)
        .into_iter()
        .find(|(k, _)| *k == "vm/web")
        .unwrap()
        .1["host"]
        .as_str()
        .unwrap()
        .to_owned();
    let made = run.offset;
    let d0 = format!("storage-local.volume.v{made:x}-d0");
    run.said(
        VOLUMES,
        &host,
        &d0,
        json!({"state": "present", "length": 1u64 << 30, "owner": "web"}),
    );
    let vars = format!("storage-local.volume.v{made:x}-vars");
    let out = run.said(
        VOLUMES,
        &host,
        &vars,
        json!({"state": "present", "length": crate::VARS_BYTES, "owner": "web"}),
    );
    let desired = on(&out, To::Desired)
        .into_iter()
        .find(|(k, _)| *k == "vm-qemu.vm.web")
        .unwrap()
        .1
        .clone();
    let mac = desired["spec"]["nics"][0]["mac"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        desired["spec"]["nics"][0]["security_groups"],
        json!(["web"])
    );
    assert_eq!(
        desired["spec"]["nics"][0]["firewall"][0]["ports"],
        json!("22")
    );
    assert_eq!(
        desired["spec"]["nics"][0]["firewall"][0]["action"],
        json!("drop")
    );

    // Reconfigure firewall rules: MAC stays unchanged, desired entry updates.
    body["disks"] = json!([{"volume": "web-disk0", "boot": true}]);
    body["nics"][0]["firewall"] = json!([{
        "direction": "ingress",
        "action": "allow",
        "protocol": "tcp",
        "ports": "443",
        "cidr": "0.0.0.0/0"
    }]);
    let out = run.asked("vm/reconfigure", "web", body);
    assert_eq!(on(&out, To::Answers)[0].1["outcome"], "changed");
    let updated = on(&out, To::Desired)
        .into_iter()
        .find(|(k, _)| *k == "vm-qemu.vm.web")
        .unwrap()
        .1;
    assert_eq!(updated["spec"]["nics"][0]["mac"], json!(mac));
    assert_eq!(
        updated["spec"]["nics"][0]["firewall"][0]["ports"],
        json!("443")
    );
    assert_eq!(
        updated["spec"]["nics"][0]["firewall"][0]["action"],
        json!("allow")
    );
}
