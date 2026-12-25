use super::*;
use crate::ask::*;
use crate::book::{Book, Rights};
use crate::cert::Untrusted;
use crate::sealed::Secret;
use crate::target::Service;

fn asker(node: &str, service: Service) -> Asker {
    Asker {
        node: node.to_owned(),
        service,
    }
}

fn pgdata() -> Work {
    Work::Volume(name("home/default/pgdata"))
}

fn waiting(by: &Signer, credential: &Name, version: Option<u32>) -> Waiting {
    let work = Some(pgdata());
    Waiting::new(credential.clone(), version, iscsi(BOX), work, by, NOW).unwrap()
}

/// One core machine whose book has versions 1 to 3 of `nas-login`, of which 1
/// is ended, and a version 1 of the same name in another namespace.
fn book() -> (Book, Books) {
    let (mut book, mut said) = (Book::default(), books(&["core-1"]));
    let rights = Rights {
        set: true,
        ..Rights::default()
    };
    let other = name("home/other/nas-login");
    for request in [
        checked(&nas(), 1, set(1, &[iscsi(BOX)]), "a11ce"),
        checked(&nas(), 2, set(2, &[iscsi(BOX)]), "a11ce"),
        checked(&nas(), 3, set(3, &[iscsi("10.0.0.6:3260")]), "a11ce"),
        checked(&nas(), 1, Does::End, "a11ce"),
        checked(&other, 1, set(9, &[iscsi(BOX)]), "a11ce"),
    ] {
        book.write(&request, rights, &[], &said).unwrap();
        hear(&mut said, "core-1", &book.lines().collect::<Vec<_>>());
    }
    (book, said)
}

fn on_machine_2() -> Use {
    Use {
        node: "machine-2".to_owned(),
        credential: nas(),
        targets: vec![iscsi(BOX)],
        on: Some(name("home/default/nas")),
    }
}

#[test]
fn a_volume_gets_its_box_s_password() {
    let cluster = Cluster::new();
    let (core, machine) = (cluster.core("core-1"), cluster.machine("machine-2"));
    let waiting = waiting(&machine, &nas(), Some(2));
    let raw = waiting.ask().encode();
    only_whole(&raw, Ask::decode, Ask::encode);

    let ask = Ask::decode(&raw).unwrap();
    let names = ask.check(&cluster.machines.root(), NOW).unwrap();
    assert_eq!(names.node(), Some("machine-2"));
    let who = asker("machine-2", Service::Storage);
    let (book, said) = book();
    let given = may_have(&ask, &who, &who, |_, _| Some(on_machine_2()), &book, &said).unwrap();
    assert_eq!(given.hash, [2; 32]);
    assert_eq!(
        given.to_json(),
        serde_json::json!({"credential": "home/default/nas-login", "version": 2,
            "machine": "machine-2", "work": "volume:home/default/pgdata"})
    );

    let value = Secret::new(b"hunter2hunter2".to_vec()).unwrap();
    let answer = Answer::give(&ask, &given, &value, "core-1", &core).unwrap();
    only_whole(&answer.encode(), Answer::decode, Answer::encode);
    let root = cluster.credentials.root();
    let is_core = |node: &str| node == "core-1";
    let open = |waiting: &Waiting, answer: &Answer| waiting.open(answer, &root, is_core, NOW);
    assert_eq!(open(&waiting, &answer), Ok((2, value.clone())));

    // C10: nobody else's answer is taken.
    let name = Err(NoValue::Untrusted(Untrusted::Name));
    let certificate = Err(NoValue::Untrusted(Untrusted::Certificate));
    let by = |node: &str, signer: &Signer| Answer::give(&ask, &given, &value, node, signer);
    assert_eq!(
        open(&waiting, &by("core-1", &machine).unwrap()),
        certificate
    );
    let revoked = cluster.core("core-2");
    assert_eq!(open(&waiting, &by("core-2", &revoked).unwrap()), name);
    assert_eq!(open(&waiting, &by("core-1", &revoked).unwrap()), name);
    // An answer to another ask of the same.
    let another = super::ask::waiting(&machine, &nas(), Some(2));
    assert_eq!(open(&another, &answer), name);
    // An older version than the one asked for.
    let older = Given {
        version: 1,
        ..given.clone()
    };
    let older = Answer::give(&ask, &older, &value, "core-1", &core).unwrap();
    assert_eq!(open(&waiting, &older), Err(NoValue::Closed));

    let refused = Answer::refuse(&ask, Why::Lost, "core-1", &core).unwrap();
    only_whole(&refused.encode(), Answer::decode, Answer::encode);
    assert_eq!(open(&waiting, &refused), Err(NoValue::Refused(Why::Lost)));
}

/// C3 and C11: each rule, with everything else right.
#[test]
fn every_rule_alone() {
    let cluster = Cluster::new();
    let machine = cluster.machine("machine-2");
    let storage = asker("machine-2", Service::Storage);
    let (book, said) = book();
    let ask = |version| waiting(&machine, &nas(), version).ask().clone();
    let may = |ask: &Ask, stamp: &Asker, signed: &Asker, uses: Option<Use>| {
        may_have(ask, stamp, signed, |_, _| uses, &book, &said).map(|given| given.version)
    };
    let (good, uses) = (ask(Some(2)), on_machine_2());
    assert_eq!(may(&good, &storage, &storage, Some(uses.clone())), Ok(2));

    // A broker that forges the stamp, and one that forges it for a machine
    // that signed for something else.
    let elsewhere = asker("machine-3", Service::Storage);
    let http = asker("machine-2", Service::Http);
    for stamp in [&elsewhere, &http] {
        let got = may(&good, stamp, &storage, Some(uses.clone()));
        assert_eq!(got, Err(Why::Asker));
    }
    let got = may(&good, &http, &http, Some(uses.clone()));
    assert_eq!(got, Err(Why::Service));

    // The volume moved away a moment ago, or there is none.
    let moved = Use {
        node: "machine-3".to_owned(),
        ..uses.clone()
    };
    assert_eq!(may(&good, &storage, &storage, Some(moved)), Err(Why::Work));
    assert_eq!(may(&good, &storage, &storage, None), Err(Why::Work));
    let mut always = Waiting::new(nas(), Some(2), iscsi(BOX), None, &machine, NOW).unwrap();
    let got = may(always.ask(), &storage, &storage, Some(uses.clone()));
    assert_eq!(got, Err(Why::Work), "a volume's service names the volume");

    let another = Use {
        credential: name("home/default/other"),
        ..uses.clone()
    };
    let another_box = Use {
        targets: vec![iscsi("10.0.0.6:3260")],
        ..uses.clone()
    };
    for uses in [another, another_box] {
        assert_eq!(may(&good, &storage, &storage, Some(uses)), Err(Why::Use));
    }

    // The same name in another namespace.
    let other = name("home/other/nas-login");
    let there = waiting(&machine, &other, None);
    let theirs = Use {
        credential: other,
        on: None,
        ..uses.clone()
    };
    let namespace = Err(Why::Namespace);
    let got = may(there.ask(), &storage, &storage, Some(theirs));
    assert_eq!(got, namespace);
    let box_there = Use {
        on: Some(name("home/other/nas")),
        ..uses.clone()
    };
    assert_eq!(may(&good, &storage, &storage, Some(box_there)), namespace);

    for (version, want) in [
        (Some(1), Why::Ended),
        (Some(4), Why::Version),
        // The newest is for another box.
        (Some(3), Why::Target),
        (None, Why::Target),
    ] {
        let got = may(&ask(version), &storage, &storage, Some(uses.clone()));
        assert_eq!(got, Err(want), "{version:?}");
    }

    // `nl-links` has no work in particular.
    let links = asker("storage-1", Service::Links);
    let bucket = Target::bucket("https://s3.example/backups").unwrap();
    always = Waiting::new(nas(), None, bucket.clone(), None, &machine, NOW).unwrap();
    let uses = Use {
        node: "storage-1".to_owned(),
        targets: vec![bucket],
        on: None,
        ..uses
    };
    let got = may(always.ask(), &links, &links, Some(uses));
    assert_eq!(got, Err(Why::Target), "it gets as far as the book");
}

#[test]
fn an_ask_that_was_changed() {
    let cluster = Cluster::new();
    let waiting = waiting(&cluster.machine("machine-2"), &nas(), None);
    let root = cluster.machines.root();
    let raw = waiting.ask().encode();
    for at in 0..raw.len() {
        let mut other = raw.clone();
        other[at] ^= 1;
        if let Ok(ask) = Ask::decode(&other) {
            assert!(ask.check(&root, NOW).is_err(), "at {at}");
        }
    }
    let ask = waiting.ask();
    let certificate = Err(Untrusted::Certificate);
    assert_eq!(ask.check(&cluster.credentials.root(), NOW), certificate);
    assert_eq!(ask.check(&root, NOW - 301), Err(Untrusted::Time));
}

/// Its place in the list is what an answer has.
#[test]
fn every_reason_is_read_back() {
    let cluster = Cluster::new();
    let (core, machine) = (cluster.core("core-1"), cluster.machine("machine-2"));
    let waiting = waiting(&machine, &nas(), None);
    for why in [
        Why::Asker,
        Why::Service,
        Why::Work,
        Why::Use,
        Why::Namespace,
        Why::Version,
        Why::Ended,
        Why::Target,
        Why::Lost,
    ] {
        let raw = Answer::refuse(waiting.ask(), why, "core-1", &core)
            .unwrap()
            .encode();
        let answer = Answer::decode(&raw).unwrap();
        let root = cluster.credentials.root();
        let got = waiting.open(&answer, &root, |_| true, NOW);
        assert_eq!(got, Err(NoValue::Refused(why)));
    }
}
