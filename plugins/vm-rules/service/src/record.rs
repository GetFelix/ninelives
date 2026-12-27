//! `vm-rules.vm.<vm>` in vm-placement's view: the VM's cards in their order,
//! each with its MAC, the number of its network on a machine, and what its
//! `allow` says. A copy's cards have the MACs of the VM's it is of, on other
//! networks, so a card is both.
//!
//! ```json
//! {"format": 1, "nics": [{"mac": "02:4e:00:00:00:07", "vlan": 120, "allow": ["tcp 5432 from office"]}]}
//! ```
//!
//! A card with no list has no `allow`.

use std::collections::BTreeMap;

use nl_vm_rules::rule::{ENTRY, From, Held, MOST, OPEN, Range, Rule, entry};
use serde::Deserialize;

/// The records' format this build reads.
pub const FORMAT: u32 = 1;
/// The most cards a VM has.
const MOST_NICS: usize = 64;

/// The key of this machine's word that one of its VMs' rules changed.
pub fn host_key(host: &str) -> String {
    format!("vm-rules.host.{host}")
}

/// The key of a VM's rules.
pub fn vm_key(vm: &str) -> String {
    format!("vm-rules.vm.{vm}")
}

/// Which card it is: the number of its network, and its MAC.
pub type Which = (u16, [u8; 6]);

/// A card's rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub which: Which,
    /// `None` for a card with no list.
    pub allow: Option<Vec<Rule>>,
}

#[derive(Deserialize)]
struct Wire {
    format: u32,
    nics: Vec<NicWire>,
}

#[derive(Deserialize)]
struct NicWire {
    mac: String,
    vlan: u16,
    allow: Option<Vec<String>>,
}

fn mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0; 6];
    let mut parts = text.split(':');
    for byte in &mut out {
        let part = parts.next().filter(|p| p.len() == 2)?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// A VM's cards. One line that is no rule fails the whole record: a card held
/// to a part of its list would look as if it were held to all of it.
pub fn cards(record: &[u8]) -> Result<Vec<Card>, String> {
    let wire: Wire = serde_json::from_slice(record).map_err(|e| format!("its rules: {e}"))?;
    if wire.format != FORMAT {
        return Err(format!(
            "its rules have format {}, and this build reads {FORMAT}",
            wire.format
        ));
    }
    if wire.nics.len() > MOST_NICS {
        return Err(format!("it has {} cards", wire.nics.len()));
    }
    let card = |nic: NicWire| {
        let mac = mac(&nic.mac).ok_or_else(|| format!("a card's MAC is {:?}", nic.mac))?;
        let rule = |line: String| Rule::read(&line).map_err(|why| format!("{line:?}: {why}"));
        let allow = match nic.allow {
            Some(lines) if lines.len() > MOST => {
                return Err(format!("a card has {} rules, over {MOST}", lines.len()));
            }
            Some(lines) => Some(lines.into_iter().map(rule).collect::<Result<_, _>>()?),
            None => None,
        };
        Ok(Card {
            which: (nic.vlan, mac),
            allow,
        })
    };
    wire.nics.into_iter().map(card).collect()
}

/// The networks that the card's rules name.
pub fn names(card: &Card) -> impl Iterator<Item = &str> {
    let rules = card.allow.iter().flatten();
    rules.filter_map(|rule| match &rule.from {
        From::Network(name) => Some(name.as_str()),
        From::Any | From::Range(_) => None,
    })
}

/// What the card's port is held to, with the addresses of each network that is
/// there. A rule for one that isn't lets nobody in.
pub fn held(card: &Card, networks: &BTreeMap<String, Range>) -> Option<[u8; ENTRY]> {
    let Some(rules) = &card.allow else {
        return entry(None);
    };
    let one = |rule: &Rule| {
        let from = match &rule.from {
            From::Any => Range::ALL,
            From::Range(range) => *range,
            From::Network(name) => *networks.get(name)?,
        };
        Some(Held {
            proto: rule.proto,
            ports: rule.ports,
            from,
        })
    };
    let rules: Vec<Held> = rules.iter().filter_map(one).collect();
    entry(Some(&rules))
}

/// How many rules an entry has, `None` for a card with no list.
pub fn count(entry: &[u8; ENTRY]) -> Option<u32> {
    let head = entry.first_chunk().copied().unwrap_or_default();
    Some(u32::from_ne_bytes(head)).filter(|n| *n != OPEN)
}

/// What the machine `host` says once each card of `vm` has a port that is held to
/// its rules: the output of vm-placement that has them, and how many each port
/// has, nothing for a card with no list. So `fx why` goes from a rule's request
/// to the port that has it.
#[cfg(target_os = "linux")]
pub fn said(host: &str, vm: &str, of: &crate::read::Vm) -> Vec<u8> {
    let rules: Vec<_> = of.cards.iter().map(|(_, entry)| count(entry)).collect();
    let said = serde_json::json!({
        "format": FORMAT, "host": host, "vm": vm, "at": of.at, "rules": rules,
    });
    said.to_string().into_bytes()
}

#[derive(Deserialize)]
struct NetworkWire {
    format: u32,
    subnet: String,
}

/// The addresses of a network, from its record in ipam's view.
pub fn network(record: &[u8]) -> Result<Range, String> {
    let wire: NetworkWire = serde_json::from_slice(record).map_err(|e| e.to_string())?;
    if wire.format != FORMAT {
        return Err(format!(
            "its record has format {}, and this build reads {FORMAT}",
            wire.format
        ));
    }
    Range::read(&wire.subnet).ok_or_else(|| format!("its subnet is {:?}", wire.subnet))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const DB: &str = r#"{"format":1,"nics":[
        {"mac":"02:4e:00:00:00:07","vlan":7,"allow":["tcp 5432 from office","icmp from any"]},
        {"mac":"02:4e:00:00:00:08","vlan":7},
        {"mac":"02:4e:00:00:00:09","vlan":8,"allow":[]}]}"#;

    #[test]
    fn a_vms_cards_and_what_their_ports_are_held_to() {
        let cards = cards(DB.as_bytes()).unwrap();
        assert_eq!(cards[0].which, (7, [2, 0x4e, 0, 0, 0, 7]));
        assert_eq!(names(&cards[0]).collect::<Vec<_>>(), ["office"]);
        let mut networks = BTreeMap::new();
        // The network isn't there: its rule lets nobody in, the other holds.
        assert_eq!(count(&held(&cards[0], &networks).unwrap()), Some(1));
        let office = network(br#"{"format":1,"subnet":"10.20.0.0/24","vlan":7}"#).unwrap();
        networks.insert("office".to_owned(), office);
        let entry = held(&cards[0], &networks).unwrap();
        assert_eq!(count(&entry), Some(2));
        assert_eq!(entry[8..16], [10, 20, 0, 0, 255, 255, 255, 0]);
        assert_eq!(count(&held(&cards[1], &networks).unwrap()), None);
        assert_eq!(count(&held(&cards[2], &networks).unwrap()), Some(0));
    }

    #[test]
    fn what_is_no_record_of_rules_says_why() {
        for (from, to, why) in [
            ("tcp 5432", "tcp x", "\"tcp x from office\""),
            ("\"format\":1", "\"format\":2", "format 2"),
            ("00:07", "0007", "MAC"),
            ("\"nics\"", "\"cards\"", "nics"),
        ] {
            let said = cards(DB.replacen(from, to, 1).as_bytes()).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
        let many = vec!["\"icmp from any\""; MOST + 1].join(",");
        let many = format!(
            r#"{{"format":1,"nics":[{{"mac":"02:4e:00:00:00:07","vlan":7,"allow":[{many}]}}]}}"#
        );
        assert!(cards(many.as_bytes()).unwrap_err().contains("33 rules"));
        assert!(network(br#"{"format":1,"subnet":"10.20.0.1/24"}"#).is_err());
    }
}
