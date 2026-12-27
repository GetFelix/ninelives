//! What a cluster's records say of its networks, as the pages take it.

use ninelives_reader::networks::{self, Networks};

use super::kept::{Entry, Kept};
use super::{Cause, Lease, Network};
use crate::follow::clean;

/// The networks and the leases found, by name and by card.
pub(crate) fn kept(found: &Networks) -> Kept {
    let networks = found.networks.iter().map(|(name, found)| Entry {
        name: name.clone(),
        record: match &found.value {
            Ok(network) => Ok(record(name, network)),
            Err(why) => Err(clean(why)),
        },
    });
    let mut leases = Vec::new();
    let mut unread = Vec::new();
    for ((vm, card), found) in &found.leases {
        match &found.value {
            Ok(of) => leases.push(lease(vm, *card, of)),
            Err(why) => unread.push((vm.clone(), *card, clean(why))),
        }
    }
    Kept {
        networks: networks.collect(),
        leases,
        unread,
        from: (!found.whole).then_some(found.from),
    }
}

fn cause(of: &networks::Cause) -> Cause {
    Cause {
        stream: clean(&of.stream),
        offset: of.offset,
    }
}

fn record(name: &str, of: &networks::Network) -> Network {
    Network {
        name: name.to_string(),
        kind: clean(&of.kind),
        vlan: of.vlan,
        subnet: clean(&of.subnet),
        gateway: of.gateway,
        dns: of.dns.clone(),
        pool: of.pool,
        copy: of.copy.as_deref().map(clean),
        cause: cause(&of.cause),
        heard: Vec::new(),
        history: Vec::new(),
    }
}

fn lease(vm: &str, card: u8, of: &networks::Lease) -> Lease {
    let cleaned = |(a, b): &(String, String)| (clean(a), clean(b));
    Lease {
        vm: vm.to_string(),
        card,
        network: clean(&of.network),
        leased: of.leased.as_ref().map(|(mac, at)| (clean(mac), *at)),
        refused: of.refused.as_ref().map(cleaned),
        cause: cause(&of.cause),
    }
}

#[cfg(test)]
mod tests {
    use ninelives_reader::networks::{Found, NAMESPACE, lease, network, stream};
    use ninelives_reader::testing::{MemLog, run};

    use super::*;
    use crate::networks::kept;

    fn found() -> Networks {
        let mut found = Networks::default();
        found.whole = true;
        for (at, (name, bytes)) in (0..).zip([
            (
                "lab",
                r#"{"format":1,"kind":"private","vlan":20,"subnet":"10.1.0.0/24","gateway":null,
                    "dns":["10.1.0.2"],"pool":["10.1.0.5","10.1.0.8"],"copy":"shop\u001b",
                    "cause":{"stream":"wl.admission.out","offset":4}}"#,
            ),
            ("old", r#"{"format":2}"#),
        ]) {
            let value = network(bytes.as_bytes());
            found.networks.insert(name.to_string(), Found { at, value });
        }
        for (at, (vm, bytes)) in (0..).zip([
            (
                "db",
                r#"{"format":1,"network":"lab","mac":"02:4e:00:00:00:01","address":"10.1.0.5",
                    "cause":{"stream":"wl.vm-placement.out","offset":9}}"#,
            ),
            (
                "web",
                r#"{"format":1,"network":"lab","refused":{"word":"pool_full","reason":"no\u202e room"},
                    "cause":{"stream":"wl.vm-placement.out","offset":10}}"#,
            ),
            ("worse", r#"{"format":1}"#),
        ]) {
            let value = lease(bytes.as_bytes());
            found.leases.insert((vm.to_string(), 0), Found { at, value });
        }
        found
    }

    #[test]
    fn a_network_and_a_lease_are_what_their_records_say() {
        let kept = super::kept(&found());
        let lab = kept.networks[0].record.clone().unwrap();
        assert_eq!((lab.kind.as_str(), lab.vlan), ("private", 20));
        assert_eq!(lab.copy.as_deref(), Some("shop\u{fffd}"));
        assert_eq!(lab.gateway, None);
        assert_eq!(lab.cause.path(), "/proc/admission@4");
        assert!(
            kept.networks[1]
                .record
                .clone()
                .unwrap_err()
                .starts_with("format 2")
        );
        assert_eq!(kept.leases[0].address(), "10.1.0.5");
        assert_eq!(kept.leases[0].cause.path(), "/proc/vm-placement@9");
        assert_eq!(kept.leases[1].address(), "none, pool_full: no\u{fffd} room");
        assert_eq!(kept.unread.len(), 1);
        assert_eq!((kept.unread[0].0.as_str(), kept.unread[0].1), ("worse", 0));
        assert_eq!(kept.from, None);
    }

    #[test]
    fn a_cluster_with_no_such_stream_has_no_networks_and_a_read_in_part_says_from_where() {
        let none = run(Networks::read(&MemLog::default())).unwrap();
        assert_eq!(super::kept(&none), Kept::default());
        let mut part = found();
        part.whole = false;
        part.from = 7;
        assert_eq!(super::kept(&part).from, Some(7));
    }

    #[test]
    fn the_grant_and_the_namespace_are_where_the_reader_reads() {
        assert!(kept::GRANT.contains(&stream()));
        assert!(kept::GRANT.ends_with(NAMESPACE));
    }
}
