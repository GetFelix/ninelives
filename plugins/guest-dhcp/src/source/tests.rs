use std::collections::HashMap;
use std::net::Ipv4Addr;

use super::*;

#[derive(Default)]
struct Fake(HashMap<String, Found>);

impl Fake {
    fn set(mut self, key: &str, value: &str) -> Self {
        self.0.insert(
            key.to_owned(),
            Found::Set {
                version: 1,
                value: value.as_bytes().to_vec(),
            },
        );
        self
    }

    fn not_yet(mut self, key: &str) -> Self {
        self.0.insert(key.to_owned(), Found::NotYet);
        self
    }
}

impl Source for Fake {
    async fn get(&self, key: &str) -> Result<Found> {
        Ok(self.0.get(key).cloned().unwrap_or(Found::NotYet))
    }
}

const VM: &str =
    r#"{"format":1,"power":"on","spec":{"vcpus":1,"memory_mib":512,"disks":[],"nics":[{},{}]}}"#;
const PROD: &str = r#"{"format":1,"kind":"private","vlan":20,"subnet":"10.20.0.0/24","gateway":"10.20.0.1","dns":[],"pool":["10.20.0.10","10.20.0.249"],"responder":"10.20.0.250","cause":{}}"#;

fn placement() -> Fake {
    Fake::default()
        .set("vm-qemu.host.m1", r#"{"format":1,"vms":["db"]}"#)
        .set("vm-qemu.vm.db", VM)
}

#[tokio::test]
async fn a_vms_leases_on_their_vlan() {
    let ipam = Fake::default()
        .set("lease/db/0", r#"{"format":1,"network":"prod","mac":"02:4e:00:00:00:01","address":"10.20.0.40","cause":{}}"#)
        .set("lease/db/1", r#"{"format":1,"network":"prod","refused":{"word":"full"},"cause":{}}"#)
        .set("network/prod", PROD);
    let mut r = Reader::new("m1".into(), placement(), ipam);
    let read = r.read().await.unwrap();
    assert!(!read.waiting);
    assert!(
        read.wanted.left_out.is_empty(),
        "{:?}",
        read.wanted.left_out
    );
    let prod = &read.wanted.vlans[&20];
    assert_eq!(prod.responder, Ipv4Addr::new(10, 20, 0, 250));
    assert_eq!(prod.leases.len(), 1);
    assert_eq!(prod.leases[0].gateway, Some(Ipv4Addr::new(10, 20, 0, 1)));
}

#[tokio::test]
async fn a_lease_or_network_not_there_yet_is_waited_for() {
    let ipam = Fake::default()
        .not_yet("lease/db/0")
        .set("lease/db/1", r#"{"format":1,"network":"prod","mac":"02:4e:00:00:00:02","address":"10.20.0.41","cause":{}}"#)
        .not_yet("network/prod");
    let mut r = Reader::new("m1".into(), placement(), ipam);
    let read = r.read().await.unwrap();
    assert!(read.waiting);
    assert!(read.wanted.vlans.is_empty());
}

#[tokio::test]
async fn a_host_with_no_entry_serves_nothing_and_a_bad_record_is_named() {
    let mut r = Reader::new(
        "m2".into(),
        Fake::default().set("vm-qemu.host.m2", r#"{"format":9,"vms":[]}"#),
        Fake::default(),
    );
    let read = r.read().await.unwrap();
    assert!(read.wanted.vlans.is_empty());
    assert_eq!(read.wanted.left_out.len(), 1);
    let mut r = Reader::new("m3".into(), Fake::default(), Fake::default());
    assert!(r.read().await.unwrap().waiting);
}

/// Any node of `system` can write cache `views`. A key it overwrites reads as
/// [`Found::NotYet`], or as an output older than the last one read, and the
/// guests keep what they have until the controller says otherwise.
#[tokio::test]
async fn what_a_node_writes_into_the_view_takes_no_address_away() {
    let set = |version, value: &str| Found::Set {
        version,
        value: value.as_bytes().to_vec(),
    };
    let lease = |last| {
        format!(
            r#"{{"format":1,"network":"prod","mac":"02:4e:00:00:00:01","address":"10.20.0.{last}","cause":{{}}}}"#
        )
    };
    let ipam = Fake::default()
        .set(
            "lease/db/1",
            r#"{"format":1,"network":"prod","refused":{"word":"full"},"cause":{}}"#,
        )
        .set("network/prod", PROD);
    let mut r = Reader::new("m1".into(), placement(), ipam);
    r.ipam.0.insert("lease/db/0".into(), set(7, &lease(40)));
    let first = r.read().await.unwrap();
    assert!(!first.waiting);
    assert_eq!(first.wanted.vlans[&20].leases.len(), 1);

    for (key, placed) in [
        ("vm-qemu.host.m1", true),
        ("vm-qemu.vm.db", true),
        ("lease/db/0", false),
        ("network/prod", false),
    ] {
        let of = if placed {
            &mut r.placement
        } else {
            &mut r.ipam
        };
        let was = of.0.insert(key.into(), Found::NotYet).unwrap();
        let read = r.read().await.unwrap();
        assert!(read.waiting, "{key}");
        assert_eq!(read.wanted, first.wanted, "{key}");
        let of = if placed {
            &mut r.placement
        } else {
            &mut r.ipam
        };
        of.0.insert(key.into(), was);
    }

    // An older output than the last one read, then a later one.
    r.ipam.0.insert("lease/db/0".into(), set(3, &lease(9)));
    assert_eq!(r.read().await.unwrap().wanted, first.wanted);
    r.ipam.0.insert("lease/db/0".into(), set(8, &lease(41)));
    let moved = r.read().await.unwrap().wanted;
    assert_eq!(
        moved.vlans[&20].leases[0].address,
        Ipv4Addr::new(10, 20, 0, 41)
    );
    let deleted = Found::Deleted { version: 9 };
    r.ipam.0.insert("lease/db/0".into(), deleted);
    assert!(r.read().await.unwrap().wanted.vlans.is_empty());
}
