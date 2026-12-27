#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::HashMap;

use felixd_driver::desired::Found;

use super::*;

#[derive(Default)]
struct Fake(HashMap<String, Found>);

impl Fake {
    fn set(mut self, key: &str, version: u64, value: &str) -> Self {
        let value = value.as_bytes().to_vec();
        self.0.insert(key.to_owned(), Found::Set { version, value });
        self
    }
}

impl Source for Fake {
    async fn get(&self, key: &str) -> Result<Found> {
        Ok(self.0.get(key).cloned().unwrap_or(Found::Absent))
    }
}

const HOST: &str = r#"{"format":1,"vms":["db","web"]}"#;
const DB: &str = r#"{"format":1,"nics":[{"mac":"02:4e:00:00:00:07","vlan":7,"allow":["tcp 5432 from office"]}]}"#;
const WEB: &str = r#"{"format":1,"nics":[{"mac":"02:4e:00:00:00:08","vlan":7}]}"#;

#[tokio::test]
async fn this_machines_vms_and_the_networks_they_name() {
    let placement = Fake::default()
        .set("vm-qemu.host.m1", 1, HOST)
        .set("vm-rules.vm.db", 7, DB)
        .set("vm-rules.vm.other", 9, WEB);
    let mut reader = Reader::new("m1".to_owned(), placement, Fake::default());
    let read = reader.read().await.unwrap();
    // The one VM's rules aren't written yet, nor is the network.
    assert!(read.waiting);
    assert_eq!(read.vms.keys().collect::<Vec<_>>(), ["db"]);
    assert_eq!(read.left_out.len(), 1, "{:?}", read.left_out);
    assert_eq!(read.vms["db"].cards[0].1[..4], [0; 4]);

    let office = r#"{"format":1,"subnet":"10.20.0.0/24"}"#;
    reader.placement = reader.placement.set("vm-rules.vm.web", 8, WEB);
    reader.ipam = reader.ipam.set("network/office", 2, office);
    let read = reader.read().await.unwrap();
    assert!(!read.waiting && read.left_out.is_empty(), "{read:?}");
    assert_eq!(read.vms["db"].at, 7);
    assert_eq!(read.vms["db"].cards[0].1[..4], 1u32.to_ne_bytes());
    assert_eq!(read.vms["web"].cards[0].1[..4], u32::MAX.to_ne_bytes());

    // An older output, which any node could name, changes nothing; one that
    // isn't rules is said, and the port keeps what it has.
    reader.placement =
        reader
            .placement
            .set("vm-rules.vm.db", 3, WEB)
            .set("vm-rules.vm.web", 9, "{}");
    let read = reader.read().await.unwrap();
    assert_eq!(read.vms["db"].at, 7);
    assert!(!read.vms.contains_key("web"));
    assert_eq!(read.left_out.len(), 1);
}
