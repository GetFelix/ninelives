use super::*;
use crate::ask::*;
use crate::book::{Book, Rights};
use crate::cert::Untrusted;
use crate::sealed::Secret;
use crate::target::Service;

const ISSUER: &str = "issuer.home.example";

fn asker(node: &str, service: Service) -> Asker {
    Asker::new(node, &"ab".repeat(16), service).unwrap()
}

fn storage() -> Asker {
    asker("machine-2", Service::Storage)
}

/// A service with the certificate it reaches Felix by.
fn signer(cluster: &Cluster, asker: &Asker) -> Signer {
    let uri = format!("felix:principal:{}", asker.principal(ISSUER));
    let leaf = certs::Leaf::uri(&uri, NOW - HOUR, NOW + 23 * HOUR);
    cluster.machines.signer(&leaf)
}

fn pgdata() -> Work {
    Work::Volume(name("home/default/pgdata"))
}

fn waiting(by: &Signer, credential: &Name, version: Option<u32>) -> Waiting {
    let work = Some(pgdata());
    Waiting::new(
        storage(),
        credential.clone(),
        version,
        iscsi(BOX),
        work,
        by,
        NOW,
    )
    .unwrap()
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
    let (core, machine) = (cluster.core("core-1"), signer(&cluster, &storage()));
    let waiting = waiting(&machine, &nas(), Some(2));
    let raw = waiting.ask().encode();
    only_whole(&raw, Ask::decode, Ask::encode);

    let ask = Ask::decode(&raw).unwrap();
    assert_eq!(ask.check(&cluster.machines.root(), ISSUER, NOW), Ok(()));
    let (book, said) = book();
    let given = may_have(&ask, |_, _| Some(on_machine_2()), &book, &said).unwrap();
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
    let machine = signer(&cluster, &storage());
    let (book, said) = book();
    let ask = |version| waiting(&machine, &nas(), version).ask().clone();
    let may = |ask: &Ask, uses: Option<Use>| {
        may_have(ask, |_, _| uses, &book, &said).map(|given| given.version)
    };
    let (good, uses) = (ask(Some(2)), on_machine_2());
    assert_eq!(may(&good, Some(uses.clone())), Ok(2));

    let http = asker("machine-2", Service::Http);
    let by = signer(&cluster, &http);
    let theirs = Waiting::new(http, nas(), Some(2), iscsi(BOX), Some(pgdata()), &by, NOW).unwrap();
    let got = may(theirs.ask(), Some(uses.clone()));
    assert_eq!(got, Err(Why::Service));

    // The volume moved away a moment ago, or there is none.
    let moved = Use {
        node: "machine-3".to_owned(),
        ..uses.clone()
    };
    assert_eq!(may(&good, Some(moved)), Err(Why::Work));
    assert_eq!(may(&good, None), Err(Why::Work));
    let always = Waiting::new(storage(), nas(), Some(2), iscsi(BOX), None, &machine, NOW).unwrap();
    let got = may(always.ask(), Some(uses.clone()));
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
        assert_eq!(may(&good, Some(uses)), Err(Why::Use));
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
    let got = may(there.ask(), Some(theirs));
    assert_eq!(got, namespace);
    let box_there = Use {
        on: Some(name("home/other/nas")),
        ..uses.clone()
    };
    assert_eq!(may(&good, Some(box_there)), namespace);

    for (version, want) in [
        (Some(1), Why::Ended),
        (Some(4), Why::Version),
        // The newest is for another box.
        (Some(3), Why::Target),
        (None, Why::Target),
    ] {
        let got = may(&ask(version), Some(uses.clone()));
        assert_eq!(got, Err(want), "{version:?}");
    }

    // `nl-links` has no work in particular.
    let links = asker("storage-1", Service::Links);
    let bucket = Target::bucket("https://s3.example/backups").unwrap();
    let always = Waiting::new(links, nas(), None, bucket.clone(), None, &machine, NOW).unwrap();
    let uses = Use {
        node: "storage-1".to_owned(),
        targets: vec![bucket],
        on: None,
        ..uses
    };
    let got = may(always.ask(), Some(uses));
    assert_eq!(got, Err(Why::Target), "it gets as far as the book");
}

#[test]
fn an_ask_that_was_changed() {
    let cluster = Cluster::new();
    let waiting = waiting(&signer(&cluster, &storage()), &nas(), None);
    let root = cluster.machines.root();
    let raw = waiting.ask().encode();
    for at in 0..raw.len() {
        let mut other = raw.clone();
        other[at] ^= 1;
        if let Ok(ask) = Ask::decode(&other) {
            assert!(ask.check(&root, ISSUER, NOW).is_err(), "at {at}");
        }
    }
    let ask = waiting.ask();
    let certificate = Err(Untrusted::Certificate);
    let credentials = cluster.credentials.root();
    assert_eq!(ask.check(&credentials, ISSUER, NOW), certificate);
    for now in [NOW - 301, NOW + 301] {
        assert_eq!(ask.check(&root, ISSUER, now), Err(Untrusted::Time));
    }
    assert_eq!(
        ask.check(&root, "issuer.else.example", NOW),
        Err(Untrusted::Name)
    );

    // Another machine's service, or another service of this machine, in the
    // name of this one.
    let elsewhere = asker("machine-3", Service::Storage);
    let http = asker("machine-2", Service::Http);
    for who in [elsewhere, http] {
        let forged = super::ask::waiting(&signer(&cluster, &who), &nas(), None);
        let got = forged.ask().check(&root, ISSUER, NOW);
        assert_eq!(got, Err(Untrusted::Name));
    }
}

#[test]
fn a_subject_has_one_form() {
    let id = "ab".repeat(16);
    let good = format!("nl/machine-2/{id}/links");
    assert_eq!(Asker::read(&good), Some(asker("machine-2", Service::Links)));
    for bad in [
        String::new(),
        format!("nl/machine-2/{id}"),
        format!("nl/machine-2/{id}/links/x"),
        format!("nl//{id}/links"),
        format!("op/machine-2/{id}/links"),
        format!("nl/machine-2/{id}/figures"),
    ] {
        assert_eq!(Asker::read(&bad), None, "{bad}");
    }
}

/// Its place in the list is what an answer has.
#[test]
fn every_reason_is_read_back() {
    let cluster = Cluster::new();
    let (core, machine) = (cluster.core("core-1"), cluster.machine("machine-2"));
    let waiting = waiting(&machine, &nas(), None);
    for why in [
        Why::Machine,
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

#[test]
fn a_vm_gets_its_ssh_ca_key() {
    let cluster = Cluster::new();
    let vm_ssh = asker("machine-4", Service::Ssh);
    let (core, machine) = (cluster.core("core-1"), signer(&cluster, &vm_ssh));
    let ca_cred = name("home/default/vm-ssh-ca");
    let target = Target::ssh("web-1").unwrap();
    let work = Work::Vm(name("home/default/web-1"));
    let waiting = Waiting::new(
        vm_ssh.clone(),
        ca_cred.clone(),
        Some(1),
        target.clone(),
        Some(work.clone()),
        &machine,
        NOW,
    )
    .unwrap();
    let raw = waiting.ask().encode();
    only_whole(&raw, Ask::decode, Ask::encode);

    let ask = Ask::decode(&raw).unwrap();
    assert_eq!(ask.check(&cluster.machines.root(), ISSUER, NOW), Ok(()));

    let (mut book, mut said) = (Book::default(), books(&["core-1"]));
    let rights = Rights {
        set: true,
        ..Rights::default()
    };
    let req = checked(&ca_cred, 1, set(7, std::slice::from_ref(&target)), "a11ce");
    book.write(&req, rights, &[], &said).unwrap();
    hear(&mut said, "core-1", &book.lines().collect::<Vec<_>>());

    let uses = Use {
        node: "machine-4".to_owned(),
        credential: ca_cred.clone(),
        targets: vec![target.clone()],
        on: None,
    };
    let given = may_have(&ask, |_, _| Some(uses.clone()), &book, &said).unwrap();
    assert_eq!(given.hash, [7; 32]);
    assert_eq!(
        given.to_json(),
        serde_json::json!({
            "credential": "home/default/vm-ssh-ca",
            "version": 1,
            "machine": "machine-4",
            "work": "vm:home/default/web-1",
        })
    );

    // Wrong service cannot ask for an SSH target.
    let storage_asker = asker("machine-4", Service::Storage);
    let wrong_svc = Waiting::new(
        storage_asker.clone(),
        ca_cred.clone(),
        Some(1),
        target.clone(),
        Some(work),
        &signer(&cluster, &storage_asker),
        NOW,
    )
    .unwrap();
    assert_eq!(
        may_have(wrong_svc.ask(), |_, _| Some(uses.clone()), &book, &said),
        Err(Why::Service)
    );

    // C11: a VM in another namespace cannot ask for this namespace's CA credential.
    let cross_ns = Waiting::new(
        vm_ssh,
        ca_cred,
        Some(1),
        target,
        Some(Work::Vm(name("home/other/web-1"))),
        &machine,
        NOW,
    )
    .unwrap();
    assert_eq!(
        may_have(cross_ns.ask(), |_, _| Some(uses), &book, &said),
        Err(Why::Namespace)
    );

    // Round-trip sealed answer for the VM SSH CA key.
    let secret = Secret::new(vec![0x42; 32]).unwrap();
    let answer = Answer::give(&ask, &given, &secret, "core-1", &core).unwrap();
    let got = waiting.open(&answer, &cluster.credentials.root(), |n| n == "core-1", NOW);
    assert_eq!(got, Ok((1, secret)));
}
