#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use nl_vm_ha::{Input, Machine, Need, Priority, Step};

use super::*;

fn env(_: &str) -> Option<String> {
    None
}

fn parsed(words: &[&str]) -> Result<Command, String> {
    let mut args: Vec<String> = words.iter().map(|s| (*s).to_owned()).collect();
    args.extend(
        [
            "--brokers",
            "felix.lab:5000",
            "--server-name",
            "felix.lab",
            "--ca-file",
            "/ca.pem",
            "--tenant",
            "t",
            "--namespace",
            "ns",
            "--token-file",
            "/token",
        ]
        .map(str::to_owned),
    );
    parse(&args, &env)
}

#[test]
fn parses_ha_flags_and_rejects_bad_machine() {
    let Command::VmHa(ask) = parsed(&["--lose", "worker-1", "--strict", "--json"]).unwrap() else {
        panic!("expected Command::VmHa");
    };
    assert_eq!(ask.lose.as_deref(), Some("worker-1"));
    assert!(ask.strict);
    assert!(ask.json);
    assert!(parsed(&["--lose", "Bad_Name"]).is_err());
    assert!(parsed(&["extra"]).is_err());
}

#[test]
fn renders_text_and_json_for_cluster_and_single_machine() {
    let mut s = Step::default();
    for (m, vcpus, memory_mib) in [("worker-1", 8, 8192), ("worker-2", 8, 8192)] {
        s.step(Input::Machine {
            name: m.into(),
            facts: Machine { vcpus, memory_mib },
        });
        s.step(Input::Lease {
            machine: m.into(),
            held: true,
            at: 0,
        });
    }
    s.step(Input::Volume {
        id: "vol-1".into(),
        hosts: BTreeSet::from(["worker-1".into(), "worker-2".into()]),
        fenced: true,
    });
    s.step(Input::Placed {
        vm: "forgejo".into(),
        machine: "worker-1".into(),
        start: 1,
        need: Need {
            vcpus: 2,
            memory_mib: 2048,
        },
        disks: vec!["vol-1".into()],
        grace_s: None,
        group: None,
        priority: Priority::Normal,
    });

    let cluster = Outcome::Cluster(s.readiness());
    assert!(cluster.ready());
    let text = render(&cluster, false);
    assert!(text.contains("N+1 READY"), "{text}");
    assert!(text.contains("forgejo"), "{text}");
    assert!(text.contains("-> worker-2"), "{text}");

    let json = render(&cluster, true);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["ready"], true);
    assert_eq!(parsed["protected_vms"], 1);
}
