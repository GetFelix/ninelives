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
    let r = Reader {
        host: "m1".into(),
        placement: placement(),
        ipam,
    };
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
    let r = Reader {
        host: "m1".into(),
        placement: placement(),
        ipam,
    };
    let read = r.read().await.unwrap();
    assert!(read.waiting);
    assert!(read.wanted.vlans.is_empty());
}

#[tokio::test]
async fn a_host_with_no_entry_serves_nothing_and_a_bad_record_is_named() {
    let r = Reader {
        host: "m2".into(),
        placement: Fake::default().set("vm-qemu.host.m2", r#"{"format":9,"vms":[]}"#),
        ipam: Fake::default(),
    };
    let read = r.read().await.unwrap();
    assert!(read.wanted.vlans.is_empty());
    assert_eq!(read.wanted.left_out.len(), 1);
    let r = Reader {
        host: "m3".into(),
        placement: Fake::default(),
        ipam: Fake::default(),
    };
    assert!(r.read().await.unwrap().waiting);
}
