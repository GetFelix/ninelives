use std::collections::BTreeMap;

use super::*;
use crate::book::{Book, Line, Make, NotUsable, Refused, Rights, Speaks, Whole, Wrote};

const SETS: Rights = Rights {
    set: true,
    delete: false,
    operator: false,
};
const OPERATOR: Rights = Rights {
    set: true,
    delete: true,
    operator: true,
};

fn images_key() -> Name {
    name("home/system/images-key")
}

fn make(all: &[Target]) -> Does {
    Does::Make {
        targets: targets(all),
        bytes: 32,
    }
}

fn ours() -> [Target; 1] {
    [Target::cluster("images-key").unwrap()]
}

/// Core machines that all hear each other.
struct Cores {
    books: BTreeMap<String, Book>,
    said: Books,
}

impl Cores {
    fn new(nodes: &[&str]) -> Cores {
        Cores {
            books: nodes
                .iter()
                .map(|n| ((*n).to_owned(), Book::default()))
                .collect(),
            said: books(nodes),
        }
    }

    /// Those of `at` get the request.
    fn write(
        &mut self,
        at: &[&str],
        request: &Checked,
        rights: Rights,
        used: &[&str],
    ) -> Vec<Result<Wrote, Refused>> {
        let used: Vec<_> = used.iter().map(|u| (*u).to_owned()).collect();
        let mut wrote = Vec::new();
        for node in at {
            let book = self.books.get_mut(*node).unwrap();
            let result = book.write(request, rights, &used, &self.said);
            if let Ok(Wrote::Lines(lines)) = &result {
                hear(&mut self.said, node, lines);
            }
            wrote.push(result);
        }
        wrote
    }

    fn set(&mut self, at: &[&str], version: u32, hash: u8) {
        let request = checked(&nas(), version, set(hash, &[iscsi(BOX)]), "a11ce");
        for result in self.write(at, &request, SETS, &[]) {
            assert!(matches!(result, Ok(Wrote::Lines(l)) if l.len() == 1));
        }
    }

    fn newest(&self, node: &str) -> Option<u32> {
        Some(self.books[node].newest(&nas(), &self.said)?.0)
    }
}

const ALL: [&str; 3] = ["core-1", "core-2", "core-3"];

/// C7.
#[test]
fn a_version_is_used_when_more_than_half_have_it() {
    let mut cores = Cores::new(&ALL);
    cores.set(&["core-1"], 1, 1);
    assert_eq!(cores.newest("core-1"), None);
    assert_eq!(
        cores.books["core-1"].usable(&nas(), 1, &cores.said),
        Err(NotUsable::TooFew)
    );
    cores.set(&["core-3"], 1, 1);
    assert_eq!(cores.said.in_use(&nas(), 1), Some([1; 32]));
    assert_eq!(cores.newest("core-1"), Some(1));
    assert_eq!(cores.newest("core-2"), None, "it isn't in its own book");

    // The one before stays until somebody ends it.
    cores.set(&ALL, 2, 2);
    assert_eq!(cores.newest("core-1"), Some(2));
    assert!(cores.books["core-1"].usable(&nas(), 1, &cores.said).is_ok());
    let end = checked(&nas(), 1, Does::End, "a11ce");
    cores.write(&["core-1", "core-2"], &end, SETS, &["volume:x"]);
    assert_eq!(cores.said.not_ended(&nas(), 1), BTreeSet::from(["core-3"]));
    let usable = cores.books["core-1"].usable(&nas(), 1, &cores.said);
    assert_eq!(usable, Err(NotUsable::Ended));
    cores.write(&["core-3"], &end, SETS, &[]);
    assert!(cores.said.not_ended(&nas(), 1).is_empty());

    // Two of four aren't more than half.
    let four = ["core-1", "core-2", "core-3", "core-4"];
    let mut cores = Cores::new(&four);
    cores.set(&four[..2], 1, 1);
    assert_eq!(cores.newest("core-1"), None);
}

/// C8, on one machine.
#[test]
fn a_version_has_one_value_forever() {
    let mut cores = Cores::new(&["core-1"]);
    let at = ["core-1"];
    cores.set(&at, 3, 1);
    let mut wrote = |version, does, rights| {
        let request = checked(&nas(), version, does, "b0b");
        cores.write(&at, &request, rights, &[]).remove(0)
    };
    let taken = Err(Refused::Version(3));
    let nothing = Ok(Wrote::Lines(Vec::new()));
    let (one, two) = (set(1, &[iscsi(BOX)]), set(2, &[iscsi(BOX)]));
    assert_eq!(wrote(3, one.clone(), SETS), nothing, "told again");
    for version in [1, 2, 3] {
        assert_eq!(wrote(version, two.clone(), SETS), taken);
        assert_eq!(wrote(version, make(&[iscsi(BOX)]), SETS), taken);
    }
    assert!(matches!(wrote(3, Does::Delete, OPERATOR), Ok(Wrote::Lines(l)) if l.len() == 1));
    assert_eq!(wrote(3, two.clone(), SETS), taken, "ended and deleted too");
    // The first `set`, shown again, brings nothing back.
    assert_eq!(wrote(3, one, SETS), nothing);
    assert_eq!(cores.newest("core-1"), None);
    cores.set(&at, 4, 2);
    assert_eq!(cores.newest("core-1"), Some(4));
}

#[test]
fn who_may() {
    let mut cores = Cores::new(&["core-1"]);
    cores.set(&["core-1"], 1, 1);
    let mut wrote = |name: &Name, version, does, rights| {
        let request = checked(name, version, does, "b0b");
        cores.write(&["core-1"], &request, rights, &[]).remove(0)
    };
    let none = Rights::default();
    let deletes = Rights {
        delete: true,
        ..none
    };
    let grant = Err(Refused::Grant);
    for does in [set(2, &[iscsi(BOX)]), make(&[iscsi(BOX)]), Does::End] {
        assert_eq!(wrote(&nas(), 2, does.clone(), none), grant);
        assert_eq!(wrote(&nas(), 2, does, deletes), grant);
    }
    assert_eq!(wrote(&nas(), 1, Does::Delete, SETS), grant);

    // A key of the cluster's own.
    let key = images_key();
    let operator = Err(Refused::Operator);
    let made = set(2, &ours());
    assert_eq!(wrote(&key, 1, made, OPERATOR), Err(Refused::OnlyMade));
    let person = Rights {
        operator: false,
        ..OPERATOR
    };
    assert_eq!(wrote(&key, 1, make(&ours()), person), operator);
    assert!(wrote(&key, 1, make(&ours()), OPERATOR).is_ok());
    cores
        .books
        .get_mut("core-1")
        .unwrap()
        .drawn(&key, 1, [3; 32])
        .unwrap();
    let mut wrote = |version, does, rights, used: &[&str]| {
        let request = checked(&key, version, does, "b0b");
        cores.write(&["core-1"], &request, rights, used).remove(0)
    };
    assert_eq!(wrote(1, Does::End, person, &[]), operator);
    assert_eq!(wrote(1, Does::Delete, person, &[]), operator);
    let used = Err(Refused::Used(vec!["image:debian".to_owned()]));
    for does in [Does::End, Does::Delete] {
        assert_eq!(wrote(1, does, OPERATOR, &["image:debian"]), used);
    }
}

#[test]
fn what_an_end_leaves() {
    let mut cores = Cores::new(&ALL);
    let end = |version| checked(&nas(), version, Does::End, "a11ce");
    cores.set(&ALL, 1, 1);
    // Version 2 is in one book only, so without 1 there is nothing to use.
    cores.set(&["core-1"], 2, 2);
    let last = Err(Refused::Last);
    assert_eq!(cores.write(&["core-1"], &end(1), SETS, &[])[0], last);
    // Nobody uses version 2 yet, so it can go. Its number is used up, on a
    // machine that hasn't heard of it too.
    for result in cores.write(&ALL, &end(2), SETS, &[]) {
        assert!(matches!(result, Ok(Wrote::Lines(l)) if l.len() == 1 && l[0].entry.ended));
    }
    let late = checked(&nas(), 2, set(2, &[iscsi(BOX)]), "a11ce");
    let taken = Err(Refused::Version(2));
    assert_eq!(cores.write(&["core-2"], &late, SETS, &[])[0], taken);
    assert_eq!(cores.newest("core-2"), Some(1));

    let ahead = checked(&nas(), 1003, Does::End, "a11ce");
    let result = &cores.write(&["core-1"], &ahead, SETS, &[])[0];
    assert_eq!(*result, Err(Refused::Ahead(2)));
}

/// A storage machine shows an old request again.
#[test]
fn a_delete_ends_what_there_was() {
    let mut cores = Cores::new(&ALL);
    let delete = |version| checked(&nas(), version, Does::Delete, "a11ce");
    let unknown = Err(Refused::Unknown);
    assert_eq!(
        cores.write(&["core-1"], &delete(1), OPERATOR, &[])[0],
        unknown
    );
    cores.set(&ALL, 1, 1);
    cores.set(&ALL, 2, 2);
    let used = Err(Refused::Used(vec!["volume:pgdata".to_owned()]));
    let result = &cores.write(&["core-1"], &delete(2), OPERATOR, &["volume:pgdata"])[0];
    assert_eq!(*result, used);
    cores.write(&ALL, &delete(2), OPERATOR, &[]);
    assert_eq!(cores.newest("core-1"), None);
    cores.set(&ALL, 3, 3);
    let nothing = Ok(Wrote::Lines(Vec::new()));
    assert_eq!(
        cores.write(&["core-1"], &delete(2), OPERATOR, &[])[0],
        nothing
    );
    assert_eq!(cores.newest("core-1"), Some(3));
}

#[test]
fn a_machine_that_catches_up() {
    let mut cores = Cores::new(&ALL);
    cores.set(&ALL, 1, 1);
    cores.set(&ALL, 2, 2);
    cores.set(&["core-1", "core-2"], 3, 3);
    cores.set(&["core-1"], 4, 4);
    let end = checked(&nas(), 1, Does::End, "a11ce");
    cores.write(&["core-2"], &end, SETS, &[]);
    let whole = |node: &str| Whole {
        speaks: Speaks {
            book: [1; 16],
            since_s: 1,
            knows: Vec::new(),
        },
        lines: cores.books[node].lines().collect(),
    };
    let from = |stated: &[(&str, &str)]| {
        let mut books = Books::new(begun("core-3", 2, 2), super::cores(&ALL), Vec::new());
        let stated = stated.iter().map(|(as_, n)| ((*as_).to_owned(), whole(n)));
        Book::from_others(&mut books, &stated.collect())
    };
    // One other isn't enough, nor is what it says of itself, nor a stranger.
    let (one, two) = (("core-1", "core-1"), ("core-2", "core-2"));
    assert_eq!(from(&[one]), None);
    assert_eq!(from(&[one, ("core-3", "core-3")]), None);
    assert_eq!(from(&[one, ("core-9", "core-2")]), None);
    let book = from(&[one, two]).unwrap();
    let entry = |version| book.get(&nas(), version).unwrap();
    let hash = |version| entry(version).taken.as_ref().map(|t| t.hash);
    assert!(entry(1).ended, "one of them says so");
    assert_eq!((hash(1), hash(2)), (Some([1; 32]), Some([2; 32])));
    assert_eq!((hash(3), entry(3).ended), (Some([3; 32]), false));
    assert_eq!(
        (hash(4), entry(4).ended),
        (None, true),
        "one book isn't enough"
    );
}

#[test]
fn a_book_is_kept() {
    let mut cores = Cores::new(&["core-1"]);
    cores.set(&["core-1"], 1, 1);
    let web = Target::web("https://a.example/").unwrap();
    let request = checked(&images_key(), 1, make(&ours()), "b0b");
    cores.write(&["core-1"], &request, OPERATOR, &[]);
    let request = checked(&nas(), 2, make(&[web]), "a11ce");
    let want = Make {
        targets: targets(&[Target::web("https://a.example/").unwrap()]),
        bytes: 32,
        by: "a11ce".to_owned(),
    };
    let wrote = cores.write(&["core-1"], &request, SETS, &[]);
    assert_eq!(wrote[0], Ok(Wrote::ToDraw(want)));

    let mut book = cores.books.remove("core-1").unwrap();
    let mut file = book.encode();
    let read = |file: &[Vec<u8>]| Book::decode(file.iter().map(Vec::as_slice));
    assert_eq!(read(&file), Ok(book.clone()));
    for raw in &file {
        only_whole(
            raw,
            |raw| Book::decode([raw]),
            |book| book.encode().remove(0),
        );
    }
    // Lines are added at the end.
    assert_eq!(book.drawn(&nas(), 3, [9; 32]), None, "nobody asked for it");
    let line = book.drawn(&nas(), 2, [9; 32]).unwrap();
    assert_eq!(book.drawn(&nas(), 2, [8; 32]), None, "the first one counts");
    file.push(line_record(&line));
    assert_eq!(read(&file), Ok(book));
}

fn line_record(line: &Line) -> Vec<u8> {
    let mut out = crate::codec::Out::new("line");
    line.write(&mut out);
    out.done()
}

/// What happens to a `make` on three core machines of which two may draw, in
/// every order, with one machine that is down for good at any point.
#[derive(Clone)]
struct Model {
    books: Vec<Book>,
    /// Which offers each machine hasn't seen: by core-1 and by core-2.
    unseen: Vec<Vec<u8>>,
    said: Books,
    down: Option<usize>,
    /// Every hash that was ever in use.
    used: BTreeSet<[u8; 32]>,
}

impl Model {
    fn step(&self, count: &mut usize) {
        *count += 1;
        let (key, mut ended) = (images_key(), true);
        let mut used = self.used.clone();
        used.extend(self.said.in_use(&key, 1));
        assert!(used.len() <= 1, "two values under one version");
        for (node, name) in ALL.iter().enumerate() {
            if self.down.is_none() {
                let mut next = self.clone();
                next.down = Some(node);
                next.used.clone_from(&used);
                next.step(count);
            }
            if self.down == Some(node) {
                continue;
            }
            for (at, by) in self.unseen[node].iter().enumerate() {
                ended = false;
                let mut next = self.clone();
                next.used.clone_from(&used);
                next.unseen[node].remove(at);
                if let Some(line) = next.books[node].drawn(&key, 1, [*by; 32]) {
                    hear(&mut next.said, name, &[line]);
                }
                next.step(count);
            }
        }
        if ended {
            // Everybody has seen all there is: it is in use, or known to be
            // split, or it waits for the machine that is down.
            let split = self.said.is_split(&key, 1);
            let waits = self.down.is_some();
            assert!(used.len() == 1 || split || waits);
            assert!(!(used.len() == 1 && split));
        }
    }
}

/// C8, over the machines.
#[test]
fn two_machines_draw_for_one_make() {
    let mut said = books(&ALL);
    let mut books = vec![Book::default(); 3];
    let request = checked(&images_key(), 1, make(&ours()), "b0b");
    for book in &mut books {
        assert!(book.write(&request, OPERATOR, &[], &said).is_ok());
    }
    // Each of the two sees its own offer first.
    for (node, by) in [(0, 1), (1, 2)] {
        let line = books[node].drawn(&images_key(), 1, [by; 32]).unwrap();
        hear(&mut said, ALL[node], &[line]);
    }
    let mut count = 0;
    Model {
        books,
        unseen: vec![vec![2], vec![1], vec![1, 2]],
        said,
        down: None,
        used: BTreeSet::new(),
    }
    .step(&mut count);
    assert!(count > 50, "{count}");

    // Three that draw, with one book each, can't agree any more.
    let mut said = super::books(&ALL);
    for (node, by) in ALL.iter().zip([1, 2, 3]) {
        assert!(!said.is_split(&nas(), 1));
        let mut book = Book::default();
        let request = checked(&nas(), 1, set(by, &[iscsi(BOX)]), "a11ce");
        book.write(&request, SETS, &[], &said).unwrap();
        hear(&mut said, node, &book.lines().collect::<Vec<_>>());
    }
    assert!(said.is_split(&nas(), 1));
    assert_eq!(said.in_use(&nas(), 1), None);
}
