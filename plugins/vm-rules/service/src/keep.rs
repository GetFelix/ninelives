//! The map, kept at what vm-placement says for the cards that have a port
//! here. An entry stays until a later one is written or its port is gone: what
//! can't be read now, or a service that starts again, closes no port that was
//! open and opens none that was closed.

use std::collections::BTreeMap;
use std::io;

use nl_vm_rules::bpf;
use nl_vm_rules::rule::ENTRY;

use crate::cards::Ports;
use crate::read::Vm;
use crate::record::Which;

/// The map of the ports' entries.
pub trait Map {
    fn all(&self) -> io::Result<Vec<u32>>;
    fn read(&self, port: u32) -> io::Result<Option<[u8; ENTRY]>>;
    fn write(&self, port: u32, entry: &[u8; ENTRY]) -> io::Result<()>;
    fn remove(&self, port: u32) -> io::Result<bool>;
}

impl Map for bpf::Ports {
    fn all(&self) -> io::Result<Vec<u32>> {
        self.all()
    }

    fn read(&self, port: u32) -> io::Result<Option<[u8; ENTRY]>> {
        self.read(port)
    }

    fn write(&self, port: u32, entry: &[u8; ENTRY]) -> io::Result<()> {
        self.write(port, entry)
    }

    fn remove(&self, port: u32) -> io::Result<bool> {
        self.remove(port)
    }
}

/// Writes what isn't in the map yet, and takes out the entries of ports that
/// are gone. The VMs whose cards all have a port that is held to `vms` now.
pub fn settle(
    map: &impl Map,
    ports: &Ports,
    vms: &BTreeMap<String, Vm>,
) -> io::Result<Vec<String>> {
    for port in map.all()? {
        if !ports.contains_key(&port) {
            map.remove(port)?;
        }
    }
    let mut at: BTreeMap<Which, Vec<u32>> = BTreeMap::new();
    for (port, card) in ports {
        at.entry(*card).or_default().push(*port);
    }
    let mut held = Vec::new();
    for (vm, of) in vms {
        let mut all = !of.cards.is_empty();
        for (card, entry) in &of.cards {
            let here = at.get(card).map(Vec::as_slice).unwrap_or_default();
            all &= !here.is_empty();
            for port in here {
                if map.read(*port)?.as_ref() != Some(entry) {
                    map.write(*port, entry)?;
                }
            }
        }
        if all {
            held.push(vm.clone());
        }
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::cell::RefCell;

    use super::*;

    #[derive(Default)]
    struct Fake(RefCell<BTreeMap<u32, u8>>, RefCell<u32>);

    impl Map for Fake {
        fn all(&self) -> io::Result<Vec<u32>> {
            Ok(self.0.borrow().keys().copied().collect())
        }

        fn read(&self, port: u32) -> io::Result<Option<[u8; ENTRY]>> {
            Ok(self.0.borrow().get(&port).map(|b| [*b; ENTRY]))
        }

        fn write(&self, port: u32, entry: &[u8; ENTRY]) -> io::Result<()> {
            self.0.borrow_mut().insert(port, *entry.first().unwrap());
            self.1.replace_with(|n| n.saturating_add(1));
            Ok(())
        }

        fn remove(&self, port: u32) -> io::Result<bool> {
            Ok(self.0.borrow_mut().remove(&port).is_some())
        }
    }

    fn mac(n: u8) -> Which {
        (120, [2, 0x4e, 0, 0, 0, n])
    }

    fn vm(cards: &[(u8, u8)]) -> Vm {
        let cards = cards.iter().map(|(m, e)| (mac(*m), [*e; ENTRY]));
        Vm {
            at: 1,
            cards: cards.collect(),
        }
    }

    #[test]
    fn the_map_is_what_the_vms_with_a_port_have() {
        let map = Fake::default();
        map.0.borrow_mut().extend([(3, 9), (5, 9), (6, 9)]);
        // 3 is gone, 5 is `db`'s, 6 a VM's that nothing is known of now, and
        // 7 and 8 are `web`'s two.
        // 9 is a card of a copy of `db`, on a network of the copy's.
        let copy = (121, mac(1).1);
        let ports = Ports::from([
            (5, mac(1)),
            (6, mac(2)),
            (7, mac(3)),
            (8, mac(4)),
            (9, copy),
        ]);
        let mut vms = BTreeMap::from([
            ("db".to_owned(), vm(&[(1, 1)])),
            ("web".to_owned(), vm(&[(3, 3), (4, 4)])),
            ("off".to_owned(), vm(&[(9, 5)])),
            ("half".to_owned(), vm(&[(1, 1), (9, 5)])),
            ("bare".to_owned(), vm(&[])),
        ]);
        assert_eq!(settle(&map, &ports, &vms).unwrap(), ["db", "web"]);
        let want = BTreeMap::from([(5, 1), (6, 9), (7, 3), (8, 4)]);
        assert_eq!(*map.0.borrow(), want);
        assert_eq!(*map.1.borrow(), 3);
        // Nothing new, so nothing is written.
        settle(&map, &ports, &vms).unwrap();
        assert_eq!(*map.1.borrow(), 3);
        vms.insert("db".to_owned(), vm(&[(1, 2)]));
        vms.remove("half");
        settle(&map, &ports, &vms).unwrap();
        assert_eq!(*map.1.borrow(), 4);
    }
}
