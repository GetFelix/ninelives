//! Core machines, and a storage machine between them that shows each of them
//! what it likes: any request and any statement there ever was, late, again and
//! in any order, or not at all. Machines lose their books and start again.
//!
//! Whatever it does, a version has one value (C8).

use std::collections::BTreeMap;

use super::*;
use crate::book::Rights;
use crate::machine::Machine;
use crate::says::{Says, Stated};

/// A small generator, so that a run that fails can be run again.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }
}

struct World {
    cores: Vec<Machine>,
    nodes: Vec<String>,
    /// Everything that was ever stated.
    stated: Vec<Stated>,
    time: u64,
    /// The hash that some machine would give for a version.
    given: BTreeMap<u32, [u8; 32]>,
}

impl World {
    /// A new cluster, whose machines all begin.
    fn new(n: usize) -> World {
        let nodes: Vec<_> = (1..=n).map(|n| format!("core-{n}")).collect();
        let mut world = World {
            cores: Vec::new(),
            nodes: nodes.clone(),
            stated: Vec::new(),
            time: 0,
            given: BTreeMap::new(),
        };
        for node in &nodes {
            let begins = world.begin(node);
            world.cores.push(begins);
        }
        world
    }

    /// The same, once all of its machines have their first book.
    fn begun(n: usize) -> World {
        let mut world = World::new(n);
        let mut next = 0;
        while let Some(stated) = world.stated.get(next).cloned() {
            (0..n).for_each(|at| world.show(at, stated.clone()));
            next += 1;
        }
        assert!(world.cores.iter().all(|core| core.book().is_some()));
        world
    }

    fn begin(&mut self, node: &str) -> Machine {
        self.time += 1;
        let mut book = [0; 16];
        book[..8].copy_from_slice(&self.time.to_be_bytes());
        let names = self.nodes.iter().cloned().collect();
        let machine = Machine::begin(node, names, book, self.time);
        self.state(node, machine.all());
        machine
    }

    fn state(&mut self, node: &str, all: Vec<Says>) {
        let time_s = self.time;
        let node = node.to_owned();
        self.stated.extend(all.into_iter().map(|says| Stated {
            node: node.clone(),
            time_s,
            says,
        }));
    }

    fn request(&mut self, at: usize, request: &Checked) {
        let rights = Rights {
            set: true,
            delete: true,
            operator: false,
        };
        let says = self.cores[at].request(request, rights, &[]);
        let node = self.nodes[at].clone();
        self.state(&node, says.unwrap_or_default());
    }

    fn show(&mut self, at: usize, stated: Stated) {
        let says = self.cores[at].hear(stated);
        let node = self.nodes[at].clone();
        self.state(&node, says);
    }

    /// Without its book, and without all that it knew.
    fn lose(&mut self, at: usize) {
        let node = self.nodes[at].clone();
        self.cores[at] = self.begin(&node);
    }

    /// More than half still have a book after it, or nobody ever wrote anything.
    fn can_lose(&self, at: usize) -> bool {
        let others = self.cores.iter().enumerate().filter(|(n, _)| *n != at);
        let left = others.filter(|(_, core)| core.book().is_some()).count();
        let wrote = |core: &Machine| core.book().is_some_and(|b| b.lines().next().is_some());
        left > self.cores.len() / 2 || !self.cores.iter().any(wrote)
    }

    /// It has its file.
    fn restart(&mut self, at: usize) {
        let raw = self.cores[at].encode();
        let names: BTreeSet<_> = self.nodes.iter().cloned().collect();
        self.cores[at] = Machine::decode(&raw, names.clone()).unwrap();
        assert_eq!(self.cores[at].encode(), raw);
        let short = &raw[..raw.len() - 1];
        assert!(Machine::decode(short, names).is_err());
    }

    fn check(&mut self, versions: u32) {
        for core in &self.cores {
            let Some(book) = core.book() else { continue };
            for version in 1..=versions {
                if let Ok(taken) = book.usable(&nas(), version, core.books()) {
                    let first = *self.given.entry(version).or_insert(taken.hash);
                    assert_eq!(first, taken.hash, "two values for version {version}");
                }
            }
        }
    }
}

fn run(n: usize, seed: u64) -> World {
    const VERSIONS: u32 = 2;
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut world = match seed.is_multiple_of(3) {
        true => World::new(n),
        false => World::begun(n),
    };
    // Two people set each version, and one ends the first.
    let mut requests: Vec<_> = (1..=VERSIONS)
        .flat_map(|v| [(v, 2 * v as u8), (v, 2 * v as u8 + 1)])
        .map(|(v, hash)| checked(&nas(), v, set(hash, &[iscsi(BOX)]), "a11ce"))
        .collect();
    requests.push(checked(&nas(), 1, Does::End, "a11ce"));
    for _ in 0..60 * n {
        let at = random.below(n);
        match random.below(20) {
            0 if world.can_lose(at) => world.lose(at),
            0 => {}
            1 => world.restart(at),
            2..6 => {
                let request = &requests[random.below(requests.len())];
                world.request(at, request);
            }
            _ if world.stated.is_empty() => {}
            // Often what a machine without a book waits for.
            6..12 => {
                let waits = |core: &Machine| core.book().is_none();
                let new = world.cores.iter().position(waits).unwrap_or(at);
                let book = world.cores[new].books().speaks().book;
                let asks = |s: &&Stated| s.says == Says::Begins { book };
                let to_it = |s: &&Stated| matches!(s.says, Says::Book { to, .. } | Says::None { to, .. } if to == book);
                if random.below(2) == 0 {
                    let asked = world.stated.iter().find(asks).cloned();
                    asked.into_iter().for_each(|asks| world.show(at, asks));
                } else {
                    let all: Vec<_> = world.stated.iter().filter(to_it).cloned().collect();
                    if !all.is_empty() {
                        world.show(new, all[random.below(all.len())].clone());
                    }
                }
            }
            // Mostly something new, so that machines get anywhere at all.
            kind => {
                let all = world.stated.len();
                let from = if kind < 14 { 0 } else { all.saturating_sub(12) };
                let stated = world.stated[from + random.below(all - from)].clone();
                world.show(at, stated);
            }
        }
        world.check(VERSIONS);
    }
    world
}

#[test]
fn one_value_whatever_a_storage_machine_shows() {
    let (mut given, mut caught_up) = (0, 0);
    for (n, runs) in [(3, 3000), (4, 500), (5, 1500)] {
        for seed in 0..runs {
            let world = run(n, seed);
            given += world.given.len();
            let new =
                |core: &&Machine| core.book().is_some() && core.books().speaks().since_s > n as u64;
            caught_up += world.cores.iter().filter(new).count();
        }
    }
    // It isn't that nothing ever gets anywhere.
    assert!(given > 500, "{given}");
    assert!(caught_up > 500, "{caught_up}");
}

/// Core machine 5 says yes to one value and loses its book. Its new one rests
/// on what 2, 3 and 4 have. Machine 1 hears nothing of that but from 2, whose
/// own yes came after.
#[test]
fn a_machine_that_did_not_hear_of_a_new_book() {
    let mut world = World::begun(5);
    let request = |hash| checked(&nas(), 1, set(hash, &[iscsi(BOX)]), "a11ce");
    let (one, two) = (request(1), request(2));
    let last = |world: &World| world.stated.last().unwrap().clone();
    let [a, b, c, d, e] = [0, 1, 2, 3, 4];

    world.request(e, &one);
    let before = last(&world);
    world.request(a, &one);
    world.show(a, before);
    world.lose(e);
    let begins = last(&world);
    for other in [b, c, d] {
        world.show(other, begins.clone());
        let answer = last(&world);
        world.show(e, answer);
    }
    assert!(world.cores[e].book().is_some());

    world.request(b, &one);
    let late = last(&world);
    world.show(a, late);
    world.check(1);
    let mut said = Vec::new();
    for other in [c, d, e] {
        world.request(other, &two);
        said.push(last(&world));
    }
    said.into_iter().for_each(|says| world.show(c, says));
    world.check(1);
    assert_eq!(world.given, BTreeMap::from([(1, [2; 32])]));
}
