use std::collections::BTreeMap;

use super::*;
use crate::book::{Begun, Refused, Rights};
use crate::machine::{Machine, NotTaken};
use crate::says::{Says, Stated};

const SETS: Rights = Rights {
    set: true,
    delete: true,
    operator: false,
};

/// Three core machines and what they say, which reaches the ones that are on.
struct Three {
    cores: BTreeMap<String, Machine>,
    said: Vec<Stated>,
    /// How much of it each has heard.
    heard: BTreeMap<String, usize>,
    off: BTreeSet<String>,
    time: u64,
}

const NODES: [&str; 3] = ["core-1", "core-2", "core-3"];

impl Three {
    fn new() -> Three {
        let mut three = Three {
            cores: BTreeMap::new(),
            said: Vec::new(),
            heard: BTreeMap::new(),
            off: BTreeSet::new(),
            time: NOW,
        };
        NODES.iter().for_each(|node| three.begin(node));
        three
    }

    fn begin(&mut self, node: &str) {
        self.time += 1;
        let book = [u8::try_from(self.time - NOW).unwrap(); 16];
        let machine = Machine::begin(node, cores(&NODES), book, self.time);
        self.say(node, machine.all());
        self.cores.insert(node.to_owned(), machine);
        self.heard.insert(node.to_owned(), 0);
    }

    fn say(&mut self, node: &str, all: Vec<Says>) {
        let (node, time_s) = (node.to_owned(), self.time);
        self.said.extend(all.into_iter().map(|says| Stated {
            node: node.clone(),
            time_s,
            says,
        }));
    }

    /// Until nobody has anything to say any more.
    fn settle(&mut self) {
        loop {
            let on = |node: &&String| !self.off.contains(*node);
            let next = self
                .heard
                .iter()
                .find(|(n, at)| on(n) && **at < self.said.len());
            let Some((node, at)) = next.map(|(node, at)| (node.clone(), *at)) else {
                return;
            };
            self.heard.insert(node.clone(), at + 1);
            let stated = self.said[at].clone();
            let says = self.cores.get_mut(&node).unwrap().hear(stated);
            self.say(&node, says);
        }
    }

    fn ask(&mut self, node: &str, request: &Checked) -> Result<(), NotTaken> {
        let says = self
            .cores
            .get_mut(node)
            .unwrap()
            .request(request, SETS, &[])?;
        self.say(node, says);
        Ok(())
    }

    /// The version that each would give.
    fn newest(&self) -> Vec<Option<(u32, u8)>> {
        let newest = |machine: &Machine| {
            let found = machine.book()?.newest(&nas(), machine.books())?;
            Some((found.0, found.1.hash[0]))
        };
        self.cores.values().map(newest).collect()
    }
}

fn request(version: u32, does: Does) -> Checked {
    checked(&nas(), version, does, "a11ce")
}

fn value(version: u32, hash: u8) -> Checked {
    request(version, set(hash, &[iscsi(BOX)]))
}

/// Nobody has a book, and each hears that from both others for itself.
#[test]
fn a_new_cluster_begins_its_books() {
    let mut three = Three::new();
    assert_eq!(three.ask("core-1", &value(1, 5)), Err(NotTaken::NotYet));
    three.off.insert("core-3".to_owned());
    three.settle();
    let has = |three: &Three| three.cores.values().filter(|c| c.book().is_some()).count();
    assert_eq!(
        has(&three),
        0,
        "the third could have one with something in it"
    );
    three.off.clear();
    three.settle();
    assert_eq!(has(&three), 3);
    for node in NODES {
        three.ask(node, &value(1, 5)).unwrap();
    }
    three.settle();
    assert_eq!(three.newest(), [Some((1, 5)); 3]);
}

/// With one core machine there is nobody to ask.
#[test]
fn a_cluster_with_one_core_machine() {
    let mut one = Machine::begin("core-1", cores(&["core-1"]), [1; 16], NOW);
    one.request(&value(1, 5), SETS, &[]).unwrap();
    let newest = one.book().unwrap().newest(&nas(), one.books());
    assert_eq!(newest.map(|(version, _)| version), Some(1));
}

/// A core machine is off while a value is set, and one is ended. By the time it
/// is back nobody can check those requests any more.
#[test]
fn a_machine_that_was_off_takes_over_what_most_have() {
    let mut three = Three::new();
    three.settle();
    for node in NODES {
        three.ask(node, &value(1, 5)).unwrap();
    }
    three.settle();
    three.off.insert("core-3".to_owned());
    three.ask("core-1", &value(2, 6)).unwrap();
    three.settle();
    // One book alone is no proof.
    let (first, rest) = (three.said.len(), three.said.clone());
    let mut alone = three.cores["core-3"].clone();
    for stated in &rest[..first] {
        alone.hear(stated.clone());
    }
    assert_eq!(alone.book().unwrap().get(&nas(), 2), None);
    three.ask("core-2", &value(2, 6)).unwrap();
    three.settle();
    for node in ["core-1", "core-2"] {
        three.ask(node, &request(1, Does::End)).unwrap();
    }
    three.settle();
    let all = |three: &Three| three.cores["core-1"].books().not_ended(&nas(), 1).len();
    assert_eq!(all(&three), 1);
    three.off.clear();
    three.settle();
    assert_eq!(three.newest(), [Some((2, 6)); 3]);
    assert_eq!(all(&three), 0);
}

/// It burns what only one other has, and that ends nothing for the others.
#[test]
fn a_burnt_version_is_not_an_end() {
    let mut three = Three::new();
    three.settle();
    three.ask("core-1", &value(1, 5)).unwrap();
    three.begin("core-3");
    three.settle();
    let burnt = three.cores["core-3"].book().unwrap().get(&nas(), 1);
    assert!(burnt.is_some_and(|entry| entry.ended && entry.taken.is_none()));
    assert_eq!(three.newest(), [None; 3]);
    three.ask("core-2", &value(1, 5)).unwrap();
    three.settle();
    assert_eq!(three.newest(), [Some((1, 5)), Some((1, 5)), None]);
    assert_eq!(three.ask("core-3", &value(1, 5)), {
        Err(NotTaken::Refused(Refused::Version(1)))
    });
}

/// Two core machines draw. The first offer on the stream counts, also for a
/// machine that has not read the request yet.
#[test]
fn a_value_that_is_made() {
    let mut three = Three::new();
    three.settle();
    let make = request(
        1,
        Does::Make {
            targets: targets(&[iscsi(BOX)]),
            bytes: 32,
        },
    );
    let drew = |hash| Says::Drew {
        name: nas(),
        version: 1,
        hash: [hash; 32],
    };
    three.ask("core-1", &make).unwrap();
    three.ask("core-2", &make).unwrap();
    let wait = |three: &Three, node| three.cores[node].book().unwrap().to_draw().count();
    assert_eq!(wait(&three, "core-1"), 1);
    three.say("core-1", vec![drew(1)]);
    three.say("core-2", vec![drew(2)]);
    three.settle();
    assert_eq!(three.newest(), [Some((1, 1)); 3]);
    // It took the value over, and has nothing left to draw for.
    three.ask("core-3", &make).unwrap_err();
    assert!(NODES.iter().all(|node| wait(&three, node) == 0));

    let make = request(2, make.request.does);
    let late = |version, hash| Says::Drew {
        name: nas(),
        version,
        hash: [hash; 32],
    };
    three.say("core-1", vec![late(2, 3)]);
    three.settle();
    for node in NODES {
        three.ask(node, &make).unwrap();
    }
    three.settle();
    assert_eq!(three.newest(), [Some((2, 3)); 3]);
}

/// A core machine was taken out because somebody broke into it. Its certificate
/// still works for a while, and it knows the values that it offers: neither one
/// that it offered ahead of time is taken, nor one that it offers now.
#[test]
fn a_machine_that_left_draws_nothing() {
    let mut three = Three::new();
    three.settle();
    let drew = |version, hash| Says::Drew {
        name: nas(),
        version,
        hash: [hash; 32],
    };
    three.say("core-3", vec![drew(1, 9)]);
    three.settle();
    three.off.insert("core-3".to_owned());
    for node in ["core-1", "core-2"] {
        let left = cores(&["core-1", "core-2"]);
        three.cores.get_mut(node).unwrap().set_cores(left);
    }
    let make = Does::Make {
        targets: targets(&[iscsi(BOX)]),
        bytes: 32,
    };
    for node in ["core-1", "core-2"] {
        three.ask(node, &request(1, make.clone())).unwrap();
    }
    three.say("core-3", vec![drew(1, 9)]);
    three.say("core-1", vec![drew(1, 1)]);
    three.settle();
    assert_eq!(three.newest()[..2], [Some((1, 1)); 2]);
}

/// Somebody who isn't core says nothing here, and neither does an old book.
#[test]
fn only_core_machines_are_heard() {
    let mut three = Three::new();
    three.settle();
    let machine = three.cores.get_mut("core-1").unwrap();
    let before = machine.encode();
    for node in ["core-9", "core-1"] {
        let begins = Stated {
            node: node.to_owned(),
            time_s: NOW + 100,
            says: Says::Begins { book: [9; 16] },
        };
        assert_eq!(machine.hear(begins), []);
    }
    assert_eq!(machine.encode(), before);
    machine.set_cores(cores(&["core-1", "core-2"]));
    let left = Begun {
        node: "core-3".to_owned(),
        book: [9; 16],
        since_s: NOW + 100,
    };
    let begins = Stated {
        node: left.node.clone(),
        time_s: left.since_s,
        says: Says::Begins { book: left.book },
    };
    assert_eq!(machine.hear(begins), []);
}

/// Replacing a sole core machine with an operator-signed initial book and the
/// offline recovery key preserves live versions, keeps ended versions ended,
/// and rejects non-operators, multi-core clusters, wrong nodes, and bad certs.
#[test]
fn sole_core_replacement_uses_operator_signed_book_and_recovery_key() {
    use crate::book::{NotUsable, SignedBook};
    use crate::cert::Untrusted;
    use crate::machine::InitialBookError;
    use crate::sealed::{Sealed, SealingKey, Secret};

    let cluster = Cluster::new();
    let operator = cluster.person("09e4a704");
    let non_operator = cluster.person("a11ce");
    let recovery = SealingKey::generate().unwrap();
    let old_core_key = SealingKey::generate().unwrap();
    let new_core_key = SealingKey::generate().unwrap();

    // Sole core `core-1` had v1 (ended) and v2 (live) sealed to core-1 + recovery.
    let v1_secret = Secret::new(b"sole-core-v1-secret".to_vec()).unwrap();
    let (v1_sealed, v1_dk) = Sealed::new(nas(), 1, targets(&[iscsi(BOX)]), &v1_secret).unwrap();
    let v2_secret = Secret::new(b"sole-core-v2-secret".to_vec()).unwrap();
    let (v2_sealed, v2_dk) = Sealed::new(nas(), 2, targets(&[iscsi(BOX)]), &v2_secret).unwrap();
    let v2_recovery_entry = v2_dk.seal_to(&recovery.public(), &v2_sealed).unwrap();
    let _v1_old_entry = v1_dk.seal_to(&old_core_key.public(), &v1_sealed).unwrap();

    let mut old_core = Machine::begin("core-1", cores(&["core-1"]), [1; 16], NOW);
    old_core
        .request(
            &checked(
                &nas(),
                1,
                Does::Set {
                    targets: targets(&[iscsi(BOX)]),
                    sealed: v1_sealed.hash(),
                    note: String::new(),
                },
                "a11ce",
            ),
            SETS,
            &[],
        )
        .unwrap();
    old_core
        .request(
            &checked(
                &nas(),
                2,
                Does::Set {
                    targets: targets(&[iscsi(BOX)]),
                    sealed: v2_sealed.hash(),
                    note: String::new(),
                },
                "a11ce",
            ),
            SETS,
            &[],
        )
        .unwrap();
    old_core.request(&request(1, Does::End), SETS, &[]).unwrap();

    // Operator signs the replacement sole core `core-2`'s initial book with the
    // lines carried over from `core-1` (deliberately reversed to test canonical sort).
    let mut carried: Vec<_> = old_core.book().unwrap().lines().collect();
    carried.reverse();
    let signed = SignedBook::sign(&operator, "core-2", [2; 16], NOW, carried.clone()).unwrap();
    only_whole(&signed.encode(), SignedBook::decode, SignedBook::encode);

    // Duplicate (name, version) and invalid node names are refused at signing.
    let mut dup = carried.clone();
    dup.push(carried[0].clone());
    assert!(SignedBook::sign(&operator, "core-2", [2; 16], NOW, dup).is_none());
    assert!(SignedBook::sign(&operator, "BAD_NODE", [2; 16], NOW, carried.clone()).is_none());

    // Signature checks: wrong root, machine cert (no principal URI), future time.
    let rogue = Cluster::new();
    assert_eq!(
        signed.clone().check(&rogue.people_root(), NOW),
        Err(Untrusted::Certificate)
    );
    let node_signed = SignedBook::sign(
        &cluster.core("core-2"),
        "core-2",
        [2; 16],
        NOW,
        carried.clone(),
    )
    .unwrap();
    assert_eq!(
        node_signed.check(&cluster.credentials.root(), NOW),
        Err(Untrusted::Name)
    );
    let future =
        SignedBook::sign(&operator, "core-2", [2; 16], NOW + 400, carried.clone()).unwrap();
    assert_eq!(
        future.check(&cluster.people_root(), NOW),
        Err(Untrusted::Time)
    );

    let checked_book = signed.check(&cluster.people_root(), NOW).unwrap();
    assert_eq!(checked_book.by, "09e4a704");
    let op_rights = Rights {
        set: true,
        delete: true,
        operator: true,
    };

    // Refused for non-operator, multi-core cluster, or wrong replacement node.
    let non_op_checked = SignedBook::sign(&non_operator, "core-2", [2; 16], NOW, carried)
        .unwrap()
        .check(&cluster.people_root(), NOW)
        .unwrap();
    assert_eq!(
        Machine::begin_signed("core-2", cores(&["core-2"]), &non_op_checked, SETS, NOW)
            .unwrap_err(),
        InitialBookError::NotOperator
    );
    assert_eq!(
        Machine::begin_signed(
            "core-2",
            cores(&["core-1", "core-2"]),
            &checked_book,
            op_rights,
            NOW,
        )
        .unwrap_err(),
        InitialBookError::NotSoleCore
    );
    assert_eq!(
        Machine::begin_signed("core-3", cores(&["core-3"]), &checked_book, op_rights, NOW)
            .unwrap_err(),
        InitialBookError::WrongNode
    );

    // Accepted for replacement sole core `core-2`.
    let (mut new_core, says) =
        Machine::begin_signed("core-2", cores(&["core-2"]), &checked_book, op_rights, NOW).unwrap();
    assert!(!says.is_empty());
    assert!(new_core.books().are_enough());
    let book = new_core.book().unwrap();
    assert_eq!(
        book.usable(&nas(), 1, new_core.books()),
        Err(NotUsable::Ended)
    );
    assert_eq!(
        book.usable(&nas(), 2, new_core.books()).unwrap().hash,
        v2_sealed.hash()
    );
    assert!(new_core.books().not_ended(&nas(), 1).is_empty());

    // Old versions cannot be overwritten; version 3 can be set cleanly.
    assert_eq!(
        new_core.request(&value(1, 9), SETS, &[]),
        Err(NotTaken::Refused(Refused::Version(2)))
    );
    assert_eq!(
        new_core.request(&value(2, 9), SETS, &[]),
        Err(NotTaken::Refused(Refused::Version(2)))
    );
    new_core.request(&value(3, 9), SETS, &[]).unwrap();

    // Persistence roundtrip preserves the signed book.
    let encoded = new_core.encode();
    let reopened = Machine::decode(&encoded, cores(&["core-2"])).unwrap();
    assert_eq!(reopened.encode(), encoded);

    // Recovery key reseals v2's data key to `core-2` without ever revealing it
    // to any broker, and rejects mismatched values or wrong keys.
    let resealed = v2_sealed
        .reseal(&v2_recovery_entry, &recovery, &new_core_key.public())
        .unwrap();
    let opened_dk = resealed.open(&new_core_key).unwrap();
    assert_eq!(v2_sealed.open(&opened_dk).unwrap(), v2_secret);
    assert!(
        v1_sealed
            .reseal(&v2_recovery_entry, &recovery, &new_core_key.public())
            .is_err()
    );
    assert!(
        v2_sealed
            .reseal(&v2_recovery_entry, &old_core_key, &new_core_key.public())
            .is_err()
    );
}

/// Zero-touch core join and old-core departure: `core-4` joins, takes over the
/// book from the existing majority, then `core-1` leaves; remaining cores keep
/// v1 usable and set v2 while `core-1` is ignored.
#[test]
fn core_joins_and_old_core_leaves_without_disruption() {
    let mut three = Three::new();
    three.settle();
    for node in NODES {
        three.ask(node, &value(1, 5)).unwrap();
    }
    three.settle();
    assert_eq!(three.newest(), [Some((1, 5)); 3]);

    // `core-4` joins the core set.
    let four = cores(&["core-1", "core-2", "core-3", "core-4"]);
    for node in NODES {
        let says = three.cores.get_mut(node).unwrap().set_cores(four.clone());
        three.say(node, says);
    }
    three.time += 1;
    let core4 = Machine::begin("core-4", four.clone(), [44; 16], three.time);
    three.say("core-4", core4.all());
    three.cores.insert("core-4".to_owned(), core4);
    three.heard.insert("core-4".to_owned(), 0);
    three.settle();
    assert!(three.cores["core-4"].book().is_some());
    assert_eq!(three.newest(), [Some((1, 5)); 4]);

    // `core-1` is removed from the core set.
    let after = cores(&["core-2", "core-3", "core-4"]);
    three.off.insert("core-1".to_owned());
    for node in ["core-2", "core-3", "core-4"] {
        let says = three.cores.get_mut(node).unwrap().set_cores(after.clone());
        three.say(node, says);
    }
    three.settle();

    // v1 remains usable on all remaining cores, and v2 reaches quorum without `core-1`.
    for node in ["core-2", "core-3", "core-4"] {
        let m = &three.cores[node];
        assert_eq!(
            m.book().unwrap().usable(&nas(), 1, m.books()).unwrap().hash,
            [5; 32]
        );
        three.ask(node, &value(2, 8)).unwrap();
    }
    three.settle();
    for node in ["core-2", "core-3", "core-4"] {
        let m = &three.cores[node];
        assert_eq!(m.book().unwrap().newest(&nas(), m.books()).unwrap().0, 2);
    }
}
