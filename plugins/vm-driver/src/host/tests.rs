#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn keys_from_a_host_entry() {
    let set = desired::Desired::Set {
        version: 4,
        value: br#"{"format":1,"vms":["vm-b","vm-a"]}"#.to_vec(),
    };
    let keys: Vec<String> = placed_keys(&set).unwrap().into_iter().collect();
    assert_eq!(keys, ["vm-qemu.vm.vm-a", "vm-qemu.vm.vm-b"]);
    assert!(placed_keys(&desired::Desired::Deleted).unwrap().is_empty());
    let bad = desired::Desired::Set {
        version: 5,
        value: b"{}".to_vec(),
    };
    assert!(placed_keys(&bad).is_err());
    assert_eq!(host_claim_key("node-3"), "node-3.vm-qemu");
}

#[test]
fn a_new_list_claims_and_unplaces() {
    let before: BTreeSet<String> = ["vm-qemu.vm.a", "vm-qemu.vm.b"].map(String::from).into();
    let after: BTreeSet<String> = ["vm-qemu.vm.b", "vm-qemu.vm.c"].map(String::from).into();
    assert_eq!(
        changes(&before, &after),
        (
            vec!["vm-qemu.vm.c".to_owned()],
            vec!["vm-qemu.vm.a".to_owned()]
        )
    );
}
