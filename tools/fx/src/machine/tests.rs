#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use super::*;

fn env(_: &str) -> Option<String> {
    None
}

fn parsed(words: &[&str]) -> Result<Command, String> {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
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
fn label_sends_on_off_and_the_images_word() {
    let Command::Typed(given) =
        parsed(&["label", "core-2", "gpu", "ssd=off", "rack-a=", "nvme=on"]).unwrap()
    else {
        panic!("not a request");
    };
    assert_eq!(given.ask.command(), "machine label");
    let request = given.ask.request().unwrap();
    assert_eq!(request.kind, "ninelives:machine/labels@1");
    assert_eq!(request.key, "core-2");
    assert_eq!(
        request.body,
        json!({"labels": {"gpu": true, "nvme": true, "rack-a": null, "ssd": false}})
    );
    // What vm-placement reads, as admission checks it.
    nl_vm_placement::body::labels(&request.body).unwrap();
    assert_eq!(given.wait, Duration::from_secs(WAIT_SECS));
    let Command::Typed(given) = parsed(&["label", "core-2", "gpu", "--wait-secs", "5"]).unwrap()
    else {
        panic!("not a request");
    };
    assert_eq!(given.wait, Duration::from_secs(5));

    // Exclusive key=value trust/tenant labels (#348).
    let Command::Typed(given) = parsed(&[
        "label",
        "worker-1",
        "trust=untrusted=on",
        "tenant=acme=off",
        "site=dc1=",
    ])
    .unwrap() else {
        panic!("not a request");
    };
    let request = given.ask.request().unwrap();
    assert_eq!(
        request.body,
        json!({"labels": {"site=dc1": null, "tenant=acme": false, "trust=untrusted": true}})
    );
    nl_vm_placement::body::labels(&request.body).unwrap();
}

#[test]
fn what_vm_placement_would_refuse_is_refused_here() {
    let many: Vec<String> = (0..65).map(|n| format!("l{n}")).collect();
    let mut too_many = vec!["label", "core-2"];
    too_many.extend(many.iter().map(String::as_str));
    for words in [
        vec!["label", "core-2"],
        vec!["label", "Core-2", "gpu"],
        vec!["label", "core-2", "GPU"],
        vec!["label", "core-2", "gpu=yes"],
        vec!["label", "core-2", "gpu", "gpu=off"],
        vec!["label", "core-2", "=on"],
        vec!["labels"],
        vec!["labels", "core-2", "gpu"],
        vec!["labels", "core-2", "--wait-secs", "5"],
        vec!["label", "core-2", "gpu", "--wait-secs", "0"],
        vec!["paint", "core-2"],
        vec!["label", "core-2", "gpu", "--force"],
        too_many,
    ] {
        assert!(parsed(&words).is_err(), "{words:?}");
    }
}

#[test]
fn labels_reads_and_shows_what_it_is_placed_by() {
    let Command::MachineLabels(show) = parsed(&["labels", "core-2", "--json"]).unwrap() else {
        panic!("not a read");
    };
    assert_eq!((show.name.as_str(), show.json), ("core-2", true));
    let labels = Labels {
        image: BTreeSet::from(["ssd".to_owned()]),
        set: [("gpu".to_owned(), true), ("ssd".to_owned(), false)].into(),
        labels: BTreeSet::from(["gpu".to_owned()]),
    };
    let one = One::There {
        at: 41,
        labels: Ok(labels),
    };
    let text = shown("core-2", &one, false).unwrap();
    assert_eq!(
        text,
        "core-2: placed by gpu\n  image: ssd\n  set:   gpu=on, ssd=off\nfrom \
         wl.vm-placement.out:41 in system\n"
    );
    let json: serde_json::Value =
        serde_json::from_str(&shown("core-2", &one, true).unwrap()).unwrap();
    assert_eq!(
        json,
        json!({"machine": "core-2", "at": 41, "image": ["ssd"],
            "set": {"gpu": true, "ssd": false}, "labels": ["gpu"]})
    );
    // A label from the log is printed escaped.
    let odd = One::There {
        at: 2,
        labels: Ok(Labels {
            image: BTreeSet::from(["a\u{1b}[2J".to_owned()]),
            set: BTreeMap::new(),
            labels: BTreeSet::new(),
        }),
    };
    let text = shown("core-2", &odd, false).unwrap();
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.contains("placed by none"), "{text}");
    for nothing in [
        One::Gone { at: 9 },
        One::Never,
        One::Unread { from: 3 },
        One::There {
            at: 4,
            labels: Err("not JSON".to_owned()),
        },
    ] {
        assert!(shown("core-2", &nothing, false).is_err());
    }
}
