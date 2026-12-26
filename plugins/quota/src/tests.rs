use serde_json::json;

use super::*;

const ANA: &str = "6d0ce178acf95d6ce72c35985b520740c25bc24d6ec0c8779d342f6915f42aa0";

fn used(vms: u64, memory_mib: u64) -> Used {
    Used {
        vms,
        memory_mib,
        ..Used::default()
    }
}

#[test]
fn a_quota_reads_as_it_is_written_and_nothing_else_does() {
    let body = json!({"memory_mib": 32768, "networks": 0, "vms": 5});
    let quota = Quota::read(&body).unwrap();
    assert_eq!((quota.vms, quota.networks), (Some(5), Some(0)));
    assert_eq!((quota.volumes, quota.memory_mib), (None, Some(32768)));
    assert_eq!(quota.body(), body);
    assert_eq!(
        quota.record(),
        json!({"format": 1, "vms": 5, "memory_mib": 32768, "networks": 0})
    );
    for (body, why) in [
        (json!([]), "a quota is an object"),
        (json!({}), "the quota limits nothing"),
        (
            json!({"cpus": 4}),
            "a quota has no \"cpus\", only vms, vcpus, memory_mib, volumes, volumes_gib, networks",
        ),
        (
            json!({"vms": -1}),
            "vms is not a whole number from 0 to 1099511627776",
        ),
    ] {
        assert_eq!(Quota::read(&body).unwrap_err().to_string(), why);
    }
    for bad in [json!(1.5), json!("5"), json!(null), json!(MOST + 1)] {
        let read = Quota::read(&json!({"volumes": bad}));
        assert_eq!(read, Err(NotAQuota::NotANumber(What::Volumes)));
    }
}

#[test]
fn only_what_becomes_more_is_held_against_it() {
    let quota = Quota::read(&json!({"vms": 2, "memory_mib": 1000})).unwrap();
    let none = Used::default();
    assert_eq!(quota.allows(&used(1, 400), &none, &used(1, 600)), Ok(()));
    let over = quota.allows(&used(1, 401), &none, &used(1, 600));
    assert_eq!(
        over.unwrap_err().to_string(),
        "that would be 1001 MiB of memory in all, over the quota of 1000"
    );
    let over = quota.allows(&used(2, 0), &none, &used(1, 0)).unwrap_err();
    assert_eq!(
        over.to_string(),
        "that would be 3 VMs in all, over the quota of 2"
    );
    // The quota came later than the four VMs. One of them may become smaller,
    // and not larger.
    let has = used(4, 4000);
    let change = |to| quota.allows(&has, &used(1, 1000), &used(1, to));
    assert_eq!(change(900), Ok(()));
    assert_eq!(change(1000), Ok(()));
    assert_eq!(change(1001).unwrap_err().would, 4001);
    // Nothing else is limited.
    let volumes = Used {
        volumes: 1000,
        ..none
    };
    assert_eq!(quota.allows(&none, &none, &volumes), Ok(()));
}

#[test]
fn a_person_s_own_quota_stands_in_place_of_everyone_s() {
    let mut quotas = Quotas::default();
    assert_eq!(quotas.of(ANA), Quota::default());
    let five = json!({"vms": 5});
    let all = quotas.take(SET, EVERYONE, &five).unwrap().unwrap().unwrap();
    assert_eq!(quotas.of(ANA), all);
    let own = json!({"networks": 1});
    let own = quotas.take(SET, ANA, &own).unwrap().unwrap().unwrap();
    assert_eq!(quotas.of(ANA), own);
    assert_eq!(quotas.of(ANA).vms, None);
    // One that doesn't read changes nothing.
    assert!(quotas.take(SET, ANA, &json!({})).unwrap().is_err());
    assert_eq!(quotas.of(ANA), own);
    assert_eq!(quotas.take(DELETE, ANA, &json!({})), Some(Ok(None)));
    assert_eq!(quotas.of(ANA), all);
    assert_eq!(quotas.take("ninelives:vm/create@1", ANA, &five), None);
}

#[test]
fn a_key_is_everyone_or_a_principal() {
    assert!(key_ok(EVERYONE) && key_ok(ANA));
    let upper = ANA.to_uppercase();
    for bad in ["ana", "", "Everyone", &ANA[1..], upper.as_str()] {
        assert!(!key_ok(bad), "{bad}");
    }
}
