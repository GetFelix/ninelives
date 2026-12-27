//! What a cluster's records say of its virtual machines, as the pages take it.

use ninelives_reader::resources::{Listed, Observed, Resource, observed};
use ninelives_reader::vms;
use ninelives_reader::volumes::Volumes;

use super::{Disk, Placed, Record, Rules, Run, Runs, Seen, Wants};
use crate::follow::clean;

/// Where they are. The records are folded with the volumes'.
pub(crate) fn placed(found: &Volumes) -> Placed {
    let vms = found.vms.iter().map(|(name, found)| {
        let record = match &found.value {
            Ok(vm) => Ok(Record {
                host: clean(&vm.host),
                owner: clean(&vm.owner),
                made: vm.made,
                refused: vm.refused.as_deref().map(clean),
            }),
            Err(why) => Err(clean(why)),
        };
        (name.clone(), record)
    });
    Placed {
        vms: vms.collect(),
        from: (!found.whole).then_some(found.from),
    }
}

/// How they run.
pub(crate) fn runs(found: &Listed) -> Runs {
    let vms = found.resources.iter();
    Runs {
        vms: vms
            .map(|(name, r)| {
                let rules = found.rules.get(name).map(Vec::as_slice);
                (name.clone(), run(r, rules))
            })
            .collect(),
        unnamed: found.unnamed,
    }
}

pub(crate) fn run(found: &Resource, rules: Option<&[u8]>) -> Run {
    Run {
        at: found.at,
        wants: vms::wanted(&found.desired)
            .map(wants)
            .map_err(|why| clean(&why)),
        seen: found
            .observed
            .as_deref()
            .map(|entry| observed(entry).map(seen).map_err(|why| clean(&why))),
        rules: rules.map(|entry| match vms::rules(entry) {
            Ok(cards) => Ok(cards.into_iter().map(card).collect()),
            Err(why) => Err(clean(&why)),
        }),
    }
}

fn card(found: vms::CardRules) -> Rules {
    let clean = |rules: Vec<String>| rules.iter().map(|r| clean(r)).collect();
    Rules {
        mac: found.mac,
        allow: found.allow.map(clean),
    }
}

fn wants(found: vms::Wanted) -> Wants {
    let disk = |d: &vms::WantedDisk| Disk {
        id: clean(&d.id),
        serial: d.serial.as_deref().map(clean),
        boot: d.boot,
        read_only: d.read_only,
    };
    Wants {
        on: found.on,
        vcpus: found.vcpus,
        memory_mib: found.memory_mib,
        disks: found.disks.iter().map(disk).collect(),
        cards: found.cards.iter().map(|mac| clean(mac)).collect(),
    }
}

fn seen(found: Observed) -> Seen {
    let status = |field: &str| found.status.get(field);
    Seen {
        state: found.state().map_or("no state".to_string(), clean),
        host: clean(&found.host),
        runs: status("version").and_then(|v| v.as_u64()),
        paused: status("paused").and_then(|v| v.as_str()).map(clean),
        by_guest: status("by").and_then(|v| v.as_str()) == Some("guest"),
    }
}

#[cfg(test)]
mod tests {
    use ninelives_reader::networks::Found;
    use ninelives_reader::testing::drivers;

    use super::*;

    fn resource(desired: &[u8], observed: Option<Vec<u8>>) -> Resource {
        Resource {
            desired: desired.to_vec(),
            at: 5,
            observed,
            silent: false,
        }
    }

    #[test]
    fn a_vm_is_what_its_controller_wants_and_its_driver_says() {
        let entry = drivers::observed(&drivers::vm_status("running"), 5, 1, "h1");
        let rules = br#"{"format":1,"nics":[{"mac":"02:4e:00:00:00:01","vlan":7,
            "allow":["tcp 1 from a\u001b"]},{"mac":"02:4e:00:00:00:02","vlan":7}]}"#;
        let run = run(&resource(&drivers::vm_entry("on"), Some(entry)), Some(rules));
        let rules = run.rules.clone().unwrap().unwrap();
        assert_eq!(rules[0].allow, Some(vec!["tcp 1 from a\u{fffd}".to_string()]));
        assert_eq!(rules[1].allow, None);
        let wants = run.wants().unwrap();
        assert!(wants.on);
        assert_eq!((wants.vcpus, wants.memory_mib), (2, 256));
        assert_eq!(wants.disks[0].id, "web-1-boot");
        assert_eq!(wants.disks[0].serial.as_deref(), Some("boot"));
        assert!(wants.disks[0].boot && !wants.disks[0].read_only);
        let seen = run.seen().unwrap();
        assert_eq!((seen.state.as_str(), seen.host.as_str()), ("running", "h1"));
        assert_eq!(seen.runs, Some(1));
        assert!(run.changed());

        let guest = r#"{"state":"stopped","here":false,"by":"guest","paused":"r\u001boom"}"#;
        let entry = drivers::observed(guest, 5, 1, "h1");
        let run = super::run(&resource(&drivers::vm_entry("off"), Some(entry)), None);
        let seen = run.seen().unwrap();
        assert!(seen.by_guest);
        assert_eq!(seen.paused.as_deref(), Some("r\u{fffd}oom"));
    }

    #[test]
    fn an_entry_that_does_not_decode_says_why() {
        let entry = resource(br#"{"format":2}"#, Some(b"{}".to_vec()));
        let run = run(&entry, Some(b"{}"));
        assert!(run.rules.clone().unwrap().unwrap_err().contains("format 1"));
        assert!(run.wants.unwrap_err().contains("format 1"));
        assert!(run.seen.unwrap().unwrap_err().contains("format 1"));
    }

    #[test]
    fn where_it_is_comes_from_the_volumes_stream() {
        let mut found = Volumes::default();
        found.whole = true;
        for (at, (name, bytes)) in (0..).zip([
            (
                "db",
                r#"{"format":1,"host":"h1","owner":"ann","made":7,"refused":"no\u001b room"}"#,
            ),
            ("old", r#"{"format":2}"#),
        ]) {
            let value = vms::placed(bytes.as_bytes());
            found.vms.insert(name.to_string(), Found { at, value });
        }
        let kept = placed(&found);
        let db = kept.vms[0].1.clone().unwrap();
        assert_eq!(
            (db.host.as_str(), db.owner.as_str(), db.made),
            ("h1", "ann", 7)
        );
        assert_eq!(db.refused.as_deref(), Some("no\u{fffd} room"));
        assert!(kept.vms[1].1.clone().unwrap_err().starts_with("format 2"));
        assert_eq!(kept.from, None);
        found.whole = false;
        found.from = 9;
        assert_eq!(placed(&found).from, Some(9));
    }
}
