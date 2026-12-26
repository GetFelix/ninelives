use super::*;
use crate::book::{Book, Entry, Line, Refused, Rights, Speaks, Taken, Wrote};
use crate::cert::Untrusted;
use crate::says::*;
use crate::sealed::SealingKey;

fn line(version: u32, long: bool) -> Line {
    let web = |n: usize| Target::web(&format!("https://{n}.example/{}/", "x".repeat(1000)));
    let targets = match long {
        true => targets(&(0..8).map(|n| web(n).unwrap()).collect::<Vec<_>>()),
        false => targets(&[iscsi(BOX)]),
    };
    let taken = Taken {
        hash: [7; 32],
        targets,
        by: "a11ce".to_owned(),
    };
    Line {
        name: nas(),
        version,
        entry: Entry {
            taken: Some(taken),
            ended: version.is_multiple_of(2),
        },
    }
}

fn speaks() -> Speaks {
    Speaks {
        book: [3; 16],
        since_s: NOW,
        knows: vec![begun("core-2", 4, NOW - 5)],
    }
}

fn key() -> Says {
    Says::Key {
        incarnation: [1; 16],
        key: SealingKey::generate().unwrap().public(),
    }
}

#[test]
fn a_core_machine_speaks_for_itself() {
    let cluster = Cluster::new();
    let (core, root) = (cluster.core("core-1"), cluster.credentials.root());
    for says in [
        key(),
        Says::Wrote {
            speaks: speaks(),
            lines: vec![line(1, false), line(2, false)],
        },
        Says::Begins { book: [6; 16] },
        Says::None {
            speaks: speaks(),
            to: [6; 16],
        },
        Says::Wrote {
            speaks: speaks(),
            lines: Vec::new(),
        },
        Says::Drew {
            name: nas(),
            version: 1,
            hash: [9; 32],
        },
        Says::Book {
            speaks: speaks(),
            to: [2; 16],
            part: 0,
            of: 1,
            lines: Vec::new(),
        },
    ] {
        let statement = Statement::sign(&core, "core-1", NOW, says.clone()).unwrap();
        only_whole(&statement.encode(), Statement::decode, Statement::encode);
        let stated = statement.check(&root, NOW).unwrap();
        assert_eq!((stated.node.as_str(), stated.says), ("core-1", says));
    }
    let check = |by: &Signer, node: &str, time, now| {
        let statement = Statement::sign(by, node, time, key()).unwrap();
        statement.check(&root, now).map(|_| ())
    };
    assert_eq!(check(&core, "core-2", NOW, NOW), Err(Untrusted::Name));
    let machine = cluster.machine("core-1");
    let certificate = Err(Untrusted::Certificate);
    assert_eq!(check(&machine, "core-1", NOW, NOW), certificate);
    assert_eq!(check(&core, "core-1", NOW, NOW + 25 * HOUR), certificate);
    // C6: signed a day ago, though the certificate is still good.
    let day = 24 * HOUR;
    assert_eq!(check(&core, "core-1", NOW - day + 1, NOW), Ok(()));
    let time = Err(Untrusted::Time);
    assert_eq!(check(&core, "core-1", NOW - day, NOW), time);
    assert_eq!(check(&core, "core-1", NOW + 301, NOW), time);
}

/// Nothing that one kind of record signs is another kind's.
#[test]
fn a_statement_that_was_changed() {
    let cluster = Cluster::new();
    let (core, root) = (cluster.core("core-1"), cluster.credentials.root());
    let says = Says::Wrote {
        speaks: speaks(),
        lines: vec![line(1, false)],
    };
    let raw = Statement::sign(&core, "core-1", NOW, says)
        .unwrap()
        .encode();
    for at in 0..raw.len() {
        let mut other = raw.clone();
        other[at] ^= 1;
        if let Ok(statement) = Statement::decode(&other) {
            assert!(statement.check(&root, NOW).is_err(), "at {at}");
        }
    }
}

/// A book with much in it goes out in statements that can all be read, and is
/// put together in whatever order they come.
#[test]
fn a_book_in_parts() {
    let cluster = Cluster::new();
    let core = cluster.core("core-1");
    let mut mine = books(&["core-1", "core-2"]);
    let mut book = Book::default();
    let sets = Rights {
        set: true,
        ..Rights::default()
    };
    for n in 1..=100 {
        let taken = line(n, n > 70).entry.taken.unwrap();
        let does = set(1, taken.targets.as_slice());
        let wrote: Result<Wrote, Refused> =
            book.write(&checked(&nas(), n, does, "a11ce"), sets, &[], &mine);
        assert!(wrote.is_ok());
    }
    let asks = begun("core-2", 5, NOW);
    let mut parts = Parts::new(asks.book);
    let said = answer(&asks, &book, &mut mine);
    assert!(said.len() > 4);
    let heard: Vec<_> = said
        .into_iter()
        .chain(answer(&asks, &Book::default(), &mut mine))
        .map(|says| {
            let raw = Statement::sign(&core, "core-1", NOW, says)
                .unwrap()
                .encode();
            let statement = Statement::decode(&raw).expect("no statement is too long");
            statement.check(&cluster.credentials.root(), NOW).unwrap()
        })
        .collect();
    let (empty, heard) = heard.split_last().unwrap();
    for (n, stated) in heard.iter().rev().enumerate() {
        assert!(parts.whole().is_empty(), "after {n}");
        parts.hear(stated.clone());
    }
    let whole = &parts.whole()["core-1"];
    assert_eq!(whole.lines, book.lines().collect::<Vec<_>>());
    assert_eq!(whole.speaks.knows, std::slice::from_ref(&asks));

    let mut other = Parts::new([6; 16]);
    other.hear(empty.clone());
    assert!(other.whole().is_empty(), "an answer to another question");
    parts.hear(empty.clone());
    assert!(
        parts.whole()["core-1"].lines.is_empty(),
        "it answered again"
    );

    // The same machine begins once more. Its first question, shown again, gets
    // no answer.
    assert_eq!(
        answer(&begun("core-2", 6, NOW + 9), &book, &mut mine).len(),
        4 + said_more(&book)
    );
    assert_eq!(answer(&asks, &book, &mut mine), []);
}

/// How many parts there are beyond the first four.
fn said_more(book: &Book) -> usize {
    let mut fresh = books(&["core-1", "core-2"]);
    answer(&begun("core-2", 5, NOW), book, &mut fresh).len() - 4
}
