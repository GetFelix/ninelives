use felixd_core::output::{self, Addressed, OutputHeader};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

fn out(step: u64, name: &str, key: &str, value: &str) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: value.as_bytes(),
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// As vm-placement and the address controller write them: their tests
/// `a_quota_is_kept_to_and_written_for_who_shows_it` and
/// `a_person_has_no_more_networks_than_their_quota` have these records.
#[test]
fn both_controllers_counts_are_one_person_s() {
    let mut log = MemLog::default();
    let ann = r#"{"format":1,"memory_mib":1024,"vcpus":1,"vms":1,"volumes":1,"volumes_gib":1}"#;
    let placement = "wl.vm-placement.out";
    log.put(placement, 0, claim(2, None, "node-a"));
    let everyone = r#"{"format":1,"networks":3,"vms":1}"#;
    log.put(placement, 1, out(1, "out", "quota/everyone", everyone));
    log.put(placement, 2, out(2, "out", "used/ann", ann));
    log.put(placement, 3, out(3, "out", "used/ben", ann));
    log.put(placement, 4, out(4, "answers", "used/ann", "{}"));
    log.put(placement, 5, out(5, "out", "used/ben", ""));
    log.put(placement, 6, out(6, "out", "vm/web", r#"{"format":1}"#));
    let own = r#"{"format":1,"volumes":2}"#;
    log.put(placement, 7, out(7, "out", "quota/ben", own));
    let read = run(Counted::read(&log)).unwrap();
    // The address controller has written nothing yet.
    assert_eq!(read.used["ann"].networks, 0);
    log.put("wl.ipam.out", 0, claim(2, None, "node-a"));
    let nets = r#"{"format":1,"networks":2}"#;
    log.put("wl.ipam.out", 1, out(1, "out", "used/ann", nets));
    log.put("wl.ipam.out", 2, out(2, "out", "used/cay", nets));
    let read = run(Counted::read(&log)).unwrap();
    assert!(read.whole);
    let who: Vec<&str> = read.used.keys().map(String::as_str).collect();
    assert_eq!(who, ["ann", "cay"]);
    let ann = &read.used["ann"];
    assert_eq!((ann.vms, ann.memory_mib, ann.networks), (1, 1024, 2));
    let (quota, own) = read.quota_of("ann");
    assert_eq!(
        (quota.body(), own),
        (json!({"networks": 3, "vms": 1}), false)
    );
    let (quota, own) = read.quota_of("ben");
    assert_eq!((quota.body(), own), (json!({"volumes": 2}), true));
}
