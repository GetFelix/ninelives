//! Networks as a cluster's records tell of them, with nothing that those do
//! not hold: not whether the machines hear each other, and no history. A
//! network and a lease are the sample's types, with those parts left empty.

use super::{Cause, Lease, Network};
use crate::data::thousands;
use crate::feed::Hollow;

/// What a person needs to read them.
pub(crate) const GRANT: &str = "stream.subscribe on wl.ipam.out in the namespace system";

/// Every network and lease the records tell of, and how much was read.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Kept {
    /// By name.
    pub(crate) networks: Vec<Entry>,
    /// By VM and card.
    pub(crate) leases: Vec<Lease>,
    /// The VM and card of each lease that this build cannot read, and why.
    pub(crate) unread: Vec<(String, u8, String)>,
    /// Older records were not read, and reading began at this one.
    pub(crate) from: Option<u64>,
}

/// One network, by its latest record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Entry {
    pub(crate) name: String,
    /// What the record says, or why this build cannot read it.
    pub(crate) record: Result<Network, String>,
}

impl Hollow for Kept {
    fn hollow(&self) -> bool {
        self.networks.is_empty() && self.left_out().is_empty()
    }
}

impl Kept {
    /// What is missing here, a sentence or two for each reason.
    pub(crate) fn left_out(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.from {
            None => {}
            Some(0) => out.push(
                "Some records were gone before they could be read. A network or an address may be missing here, or shown as it was before."
                    .to_string(),
            ),
            Some(from) => out.push(format!(
                "Records before @{} were not read. A network or an address that has not changed since then is missing here.",
                thousands(from)
            )),
        }
        match self.unread.as_slice() {
            [] => {}
            [(vm, card, why)] => out.push(format!(
                "What the cluster keeps of card {card} of {vm} cannot be read by this build: {why}"
            )),
            more => out.push(format!(
                "What the cluster keeps of {} network cards cannot be read by this build.",
                thousands(u64::try_from(more.len()).unwrap_or(u64::MAX))
            )),
        }
        out
    }

    /// The cards that asked for an address on network `name`, by VM and card.
    pub(crate) fn on<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Lease> + 'a {
        self.leases.iter().filter(move |l| l.network == name)
    }

    /// The cards of VM `vm`.
    pub(crate) fn of<'a>(&'a self, vm: &'a str) -> impl Iterator<Item = &'a Lease> + 'a {
        self.leases.iter().filter(move |l| l.vm == vm)
    }
}

/// What the pages show of networks with `?state=`: other names than the whole
/// sample's, so the page check can tell when those get in.
pub(crate) fn sample() -> Kept {
    let cause = |stream: &str, offset: u64| Cause {
        stream: stream.to_string(),
        offset,
    };
    let network = |name: &str, vlan: u64, net: [u8; 3], pool: (u8, u8), offset: u64| {
        let [a, b, c] = net;
        let at = |d: u8| std::net::Ipv4Addr::new(a, b, c, d);
        Network {
            name: name.to_string(),
            kind: if vlan == 0 { "lan" } else { "private" }.to_string(),
            vlan,
            subnet: format!("{a}.{b}.{c}.0/24"),
            gateway: Some(at(1)),
            dns: vec![at(1)],
            pool: (at(pool.0), at(pool.1)),
            copy: None,
            cause: cause("wl.admission.out", offset),
            heard: Vec::new(),
            history: Vec::new(),
        }
    };
    let lease = |vm: &str, card: u8, network: &str, mac: u8, at: [u8; 4], offset: u64| Lease {
        vm: vm.to_string(),
        card,
        network: network.to_string(),
        leased: Some((format!("02:4e:00:00:00:{mac:02x}"), at.into())),
        refused: None,
        cause: cause("wl.vm-placement.out", offset),
    };
    let entry = |record: Network| Entry {
        name: record.name.clone(),
        record: Ok(record),
    };
    Kept {
        networks: vec![
            entry(network("backend", 40, [10, 60, 0], (10, 99), 211)),
            entry(network("house", 0, [10, 0, 7], (200, 238), 198)),
            Entry {
                name: "older".to_string(),
                record: Err("format 2, not 1, the records this build reads".to_string()),
            },
            entry(Network {
                gateway: None,
                dns: Vec::new(),
                ..network("vault", super::TUNNEL, [10, 70, 0], (10, 249), 388)
            }),
        ],
        leases: vec![
            lease("batch", 0, "house", 4, [10, 0, 7, 201], 410),
            lease("ci", 0, "backend", 1, [10, 60, 0, 10], 402),
            lease("db", 0, "backend", 2, [10, 60, 0, 11], 398),
            Lease {
                leased: None,
                refused: Some((
                    "taken".to_string(),
                    "card 0 of ci has the address".to_string(),
                )),
                ..lease("db", 1, "backend", 5, [10, 60, 0, 10], 433)
            },
            lease("web", 0, "house", 3, [10, 0, 7, 200], 415),
        ],
        unread: Vec::new(),
        from: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_has_no_name_of_the_whole_sample_and_claims_nothing_the_records_do_not_hold() {
        let whole = crate::networks::sample();
        for entry in sample().networks {
            assert!(whole.iter().all(|n| n.name != entry.name), "{}", entry.name);
            if let Ok(record) = entry.record {
                assert!(record.heard.is_empty() && record.history.is_empty());
            }
        }
    }

    #[test]
    fn the_cards_of_a_network_and_of_a_vm_are_found() {
        let kept = sample();
        let on: Vec<(&str, u8)> = kept
            .on("backend")
            .map(|l| (l.vm.as_str(), l.card))
            .collect();
        assert_eq!(on, [("ci", 0), ("db", 0), ("db", 1)]);
        assert_eq!(kept.of("db").count(), 2);
        assert_eq!(kept.of("nobody").count(), 0);
    }

    #[test]
    fn what_was_not_read_is_said_and_is_not_no_networks() {
        assert!(Kept::default().hollow());
        assert!(sample().left_out().is_empty());
        let part = Kept {
            from: Some(4_096),
            unread: vec![("db".to_string(), 1, "no format".to_string())],
            ..Kept::default()
        };
        assert!(!part.hollow());
        let said = part.left_out();
        assert!(said[0].starts_with("Records before @4,096 were not read."));
        assert!(said[1].contains("card 1 of db"));
        let gap = Kept {
            from: Some(0),
            ..Kept::default()
        };
        assert!(!gap.left_out()[0].contains("@0"));
    }
}
