//! `/net`: networks, by name, and the addresses their cards have, as the
//! address controller keeps them (guest-leases.md, "Interfaces";
//! volumes-and-networks.md, "What it does").
//!
//! | Path | Is |
//! |---|---|
//! | `/net/` | every network: the controller's latest `out` output keyed `network/<name>` on `wl.ipam.out`, for each name |
//! | `/net/<name>` | that record, which `fx cat` shows and `fx why` walks back from; as a directory, `leases` (and `reachability` on tagged VLANs) |
//! | `/net/<name>/leases` | each card on it: its address, or why it has none, from the outputs keyed `lease/<vm>/<card>` |
//! | `/net/<name>/leases/<addr>` | one card's lease record (by IPv4 address or `<vm>:<card>`), which `fx cat` shows and `fx why` walks back to the request behind it |
//! | `/net/<name>/reachability` | inter-compute VLAN reachability check (`heard/<name>`) on a tagged VLAN (#582) |
//!
//! All of it is read in `system`, where the controller runs (0019). A
//! network's record names the request that made it; a lease the record of
//! `vm-placement`'s that asked for it. `fx at` is not built for `/net`.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use ninelives_reader::networks::{
    self as kept, Found, Heard, Lease, NAMESPACE, Network, Networks, OUTPUT,
};
use ninelives_reader::path::{At, StreamRef, valid_id};
use ninelives_reader::walk::{self, Bytes, Log, Meta};
use serde_json::{Value, json};

use super::{Item, Listing};
use crate::cat::{self, Catted, Line, Through};
use crate::render::escape;

/// The directory.
pub(crate) const TOP: &str = "net";

/// Leases entry in a network's directory.
const LEASES: &str = "leases";

/// VLAN reachability entry in a network's directory (#582).
const REACHABILITY: &str = "reachability";

/// A path under `/net`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    /// The network, if the path names one.
    pub(crate) name: Option<String>,
    /// Whether it is under the network's `leases`.
    pub(crate) leases: bool,
    /// One specific lease under `/net/<name>/leases/<lease>` (IPv4 address or
    /// `<vm>:<card>`).
    pub(crate) lease: Option<String>,
    /// Whether it is the network's `reachability`.
    pub(crate) reachability: bool,
}

/// Parses `/net`, `/net/`, `/net/<name>`, `/net/<name>/`, `/net/<name>/leases`,
/// `/net/<name>/leases/<addr>`, and `/net/<name>/reachability`. `None` for a
/// path not under `/net`.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    let rest = text.strip_prefix('/')?.strip_prefix(TOP)?;
    let below = match rest {
        "" => "",
        rest => rest.strip_prefix('/')?,
    };
    let path = |name: Option<&str>, leases, lease: Option<&str>, reachability| Path {
        text: text.to_owned(),
        name: name.map(str::to_owned),
        leases,
        lease: lease.map(str::to_owned),
        reachability,
    };
    if below.is_empty() {
        return Some(Ok(path(None, false, None, false)));
    }
    let (name, file) = below.split_once('/').unwrap_or((below, ""));
    if !kept::valid_name(name) {
        return Some(Err(format!(
            "/{TOP}/{}: a network is named by its name, 1 to 32 characters of a-z, 0-9 and '-', \
             with no '-' at either end",
            escape(name.as_bytes())
        )));
    }
    match file {
        "" => Some(Ok(path(Some(name), false, None, false))),
        LEASES | "leases/" => Some(Ok(path(Some(name), true, None, false))),
        REACHABILITY | "reachability/" => Some(Ok(path(Some(name), false, None, true))),
        other => {
            if let Some(id) = other.strip_prefix("leases/") {
                if valid_lease_id(id) {
                    return Some(Ok(path(Some(name), true, Some(id), false)));
                }
                return Some(Err(format!(
                    "/{TOP}/{name}/{LEASES}/{}: name a lease by its IPv4 address or <vm>:<card>",
                    escape(id.as_bytes())
                )));
            }
            Some(Err(format!(
                "/{TOP}/{name}/ holds {LEASES} and {REACHABILITY}, not {}",
                escape(other.as_bytes())
            )))
        }
    }
}

fn valid_lease_id(id: &str) -> bool {
    if id.is_empty() || id.contains('/') {
        return false;
    }
    if id.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let Some((vm, card)) = id.split_once(':') else {
        return false;
    };
    valid_id(vm)
        && card
            .parse::<u8>()
            .ok()
            .is_some_and(|n| n.to_string() == card)
}

fn stream() -> StreamRef {
    StreamRef::named(&kept::stream())
}

fn read_failed(e: ninelives_reader::walk::ReadError) -> String {
    format!(
        "read {} in {NAMESPACE}: {:#}",
        kept::stream(),
        ninelives_reader::error::said(e)
    )
}

/// What a network's record says, in a few words.
fn says(found: &Found<Network>, cards: usize, heard: Option<&Found<Heard>>) -> String {
    let network = match &found.value {
        Ok(network) => network,
        Err(why) => {
            return format!(
                "record unreadable: {} ({}@{})",
                escape(why.as_bytes()),
                kept::stream(),
                found.at
            );
        }
    };
    let on = match (network.kind.as_str(), network.vlan) {
        ("lan", _) => "LAN, on the machines' own network".to_owned(),
        (kind, vlan) if vlan >= 4096 => format!("{}, tunnel {vlan}", escape(kind.as_bytes())),
        (kind, vlan) => format!("{}, VLAN {vlan}", escape(kind.as_bytes())),
    };
    let mut says = format!(
        "{on}, {}, pool {} to {}",
        escape(network.subnet.as_bytes()),
        network.pool.0,
        network.pool.1
    );
    if let Some(gateway) = network.gateway {
        let _ = write!(says, ", gateway {gateway}");
    }
    if let Some(copy) = &network.copy {
        let _ = write!(says, ", the copy {}'s", escape(copy.as_bytes()));
    }
    let _ = write!(
        says,
        ", {cards} card{}, made by {}@{}",
        if cards == 1 { "" } else { "s" },
        escape(network.cause.stream.as_bytes()),
        network.cause.offset
    );
    if let Some(found_heard) = heard {
        match &found_heard.value {
            Ok(h) if !h.is_healthy() => {
                let _ = write!(
                    says,
                    "; WARNING: {}",
                    escape(h.problems().join("; ").as_bytes())
                );
            }
            Ok(h) if h.machines.len() >= 2 => {
                let _ = write!(
                    says,
                    ", VLAN {} reachable across {} machines",
                    h.vlan,
                    h.machines.len()
                );
            }
            Ok(_) => {}
            Err(why) => {
                let _ = write!(
                    says,
                    "; reachability record unreadable: {}",
                    escape(why.as_bytes())
                );
            }
        }
    }
    says
}

fn reachability_summary(network: Option<&Network>, heard: Option<&Found<Heard>>) -> Option<String> {
    if let Some(found_heard) = heard {
        return Some(match &found_heard.value {
            Ok(h) if !h.is_healthy() => {
                format!("WARNING: {}", escape(h.problems().join("; ").as_bytes()))
            }
            Ok(h) if h.machines.len() >= 2 => {
                format!(
                    "all {} machines hear each other on VLAN {}",
                    h.machines.len(),
                    h.vlan
                )
            }
            Ok(h) => format!("{} machine reporting on VLAN {}", h.machines.len(), h.vlan),
            Err(why) => format!(
                "record unreadable: {} ({}@{})",
                escape(why.as_bytes()),
                kept::stream(),
                found_heard.at
            ),
        });
    }
    let net = network?;
    if (1..=4094).contains(&net.vlan) {
        Some(format!("no probe reports yet on VLAN {}", net.vlan))
    } else {
        None
    }
}

fn record(found: &Found<Network>, heard: Option<&Found<Heard>>) -> Value {
    let mut base = match &found.value {
        Ok(n) => json!({
            "kind": n.kind,
            "vlan": n.vlan,
            "subnet": n.subnet,
            "gateway": n.gateway.map(|g| g.to_string()),
            "dns": n.dns.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "pool": [n.pool.0.to_string(), n.pool.1.to_string()],
            "copy": n.copy,
            "cause": {"stream": n.cause.stream, "offset": n.cause.offset},
            "stream": kept::stream(),
            "offset": found.at,
        }),
        Err(why) => json!({"error": why, "stream": kept::stream(), "offset": found.at}),
    };
    if let (Some(found_heard), Some(obj)) = (heard, base.as_object_mut()) {
        let reach = match &found_heard.value {
            Ok(h) => {
                let machines: serde_json::Map<String, Value> = h
                    .machines
                    .iter()
                    .map(|(m, r)| (m.clone(), json!({ "heard": r.heard, "unheard": r.unheard })))
                    .collect();
                json!({
                    "vlan": h.vlan,
                    "healthy": h.is_healthy(),
                    "problems": h.problems(),
                    "machines": machines,
                    "offset": found_heard.at,
                })
            }
            Err(why) => json!({"error": why, "offset": found_heard.at}),
        };
        obj.insert("reachability".to_owned(), reach);
    }
    base
}

/// What a card's lease says, and its name in `leases`: its address, or
/// `<vm>:<card>` for one that has none.
fn lease_line(vm: &str, card: u8, found: &Found<Lease>) -> (String, String) {
    let at = format!("{}@{}", kept::stream(), found.at);
    let lease = match &found.value {
        Ok(lease) => lease,
        Err(why) => {
            return (
                format!("{vm}:{card}"),
                format!("record unreadable: {} ({at})", escape(why.as_bytes())),
            );
        }
    };
    let cause = format!(
        "asked by {}@{}",
        escape(lease.cause.stream.as_bytes()),
        lease.cause.offset
    );
    match (&lease.leased, &lease.refused) {
        (Some((mac, address)), _) => (
            address.to_string(),
            format!(
                "card {card} of VM {}, MAC {}, {cause} ({at})",
                escape(vm.as_bytes()),
                escape(mac.as_bytes())
            ),
        ),
        (None, Some((word, reason))) => (
            format!("{vm}:{card}"),
            format!(
                "no address: {}: {}, {cause} ({at})",
                escape(word.as_bytes()),
                escape(reason.as_bytes())
            ),
        ),
        (None, None) => (format!("{vm}:{card}"), format!("no address ({at})")),
    }
}

/// Finds a specific lease on `name` by IPv4 address or `<vm>:<card>`.
fn find_lease<'a>(
    read: &'a Networks,
    name: &'a str,
    id: &str,
) -> Result<((&'a str, u8), &'a Found<Lease>), String> {
    let wanted_addr = id.parse::<Ipv4Addr>().ok();
    for ((vm, card), found) in read.leases_on(name) {
        if let Some(addr) = wanted_addr
            && found
                .value
                .as_ref()
                .ok()
                .and_then(|l| l.leased.as_ref())
                .is_some_and(|(_, a)| *a == addr)
        {
            return Ok(((vm.as_str(), *card), found));
        }
        if format!("{vm}:{card}") == id {
            return Ok(((vm.as_str(), *card), found));
        }
    }
    Err(format!(
        "no lease {} on network {name}: {} in {NAMESPACE} holds no record of it from offset {} on",
        escape(id.as_bytes()),
        kept::stream(),
        read.from
    ))
}

async fn all<C: Log>(control: &C) -> Result<Networks, String> {
    Networks::read(control).await.map_err(read_failed)
}

/// Where a listing was read from, and what it did not read.
fn from(read: &Networks, what: &str) -> String {
    let mut from = format!(
        "/{TOP}: {what} from the address controller's {OUTPUT} outputs on {} in {NAMESPACE}, \
         offsets {} to {}",
        kept::stream(),
        read.from,
        read.next
    );
    if !read.whole {
        let _ = write!(
            from,
            "; what is below {} is not read (trimmed, or more than {} records back)",
            read.from,
            kept::SCAN
        );
    }
    from
}

/// The network `name` in `read`, or why there is none.
fn one<'a>(read: &'a Networks, name: &str) -> Result<&'a Found<Network>, String> {
    read.networks.get(name).ok_or_else(|| {
        format!(
            "no network {name}: {} in {NAMESPACE} holds no record of it from offset {} on",
            kept::stream(),
            read.from
        )
    })
}

/// `fx ls` on a `/net` path: every network, a network's directory, its
/// leases, or its VLAN reachability check.
pub(crate) async fn ls<C: Log>(control: &C, path: &Path) -> Result<Listing, String> {
    let read = all(control).await?;
    let Some(name) = &path.name else {
        let items = read
            .networks
            .iter()
            .map(|(name, found)| {
                let heard = read.heard.get(name);
                Item::Described {
                    name: name.clone(),
                    says: says(found, read.leases_on(name).count(), heard),
                    record: record(found, heard),
                }
            })
            .collect::<Vec<_>>();
        return Ok(Listing {
            path: format!("/{TOP}/"),
            directory: true,
            heading: "computed: the address controller's networks".to_owned(),
            from: from(&read, &format!("{} networks", items.len())),
            items,
        });
    };
    let found = one(&read, name)?;
    let heard = read.heard.get(name);
    if let Some(id) = &path.lease {
        let _ = find_lease(&read, name, id)?;
        return Err(format!(
            "/{TOP}/{name}/{LEASES}/{} is a lease; fx cat shows its record and fx why walks back \
             to the request behind it",
            escape(id.as_bytes())
        ));
    }
    let cards: Vec<Item> = read
        .leases_on(name)
        .map(|((vm, card), lease)| {
            let (name, says) = lease_line(vm, *card, lease);
            Item::Entry { name, says }
        })
        .collect();
    let heading = format!(
        "computed: network {name}, {}",
        says(found, cards.len(), heard)
    );
    if path.reachability {
        let items = match heard {
            Some(found_heard) => match &found_heard.value {
                Ok(h) => h
                    .machines
                    .iter()
                    .map(|(machine, reach)| {
                        let says = match (reach.heard.is_empty(), reach.unheard.is_empty()) {
                            (true, true) => "no other machines reporting yet".to_owned(),
                            (false, true) => {
                                format!("hears {}", escape(reach.heard.join(", ").as_bytes()))
                            }
                            (true, false) => format!(
                                "does not hear {} on VLAN {}: allow it on their switch ports",
                                escape(reach.unheard.join(", ").as_bytes()),
                                h.vlan
                            ),
                            (false, false) => format!(
                                "hears {}; does not hear {} on VLAN {}: allow it on their switch ports",
                                escape(reach.heard.join(", ").as_bytes()),
                                escape(reach.unheard.join(", ").as_bytes()),
                                h.vlan
                            ),
                        };
                        Item::Entry {
                            name: machine.clone(),
                            says,
                        }
                    })
                    .collect(),
                Err(why) => vec![Item::Entry {
                    name: "error".to_owned(),
                    says: format!(
                        "record unreadable: {} ({}@{})",
                        escape(why.as_bytes()),
                        kept::stream(),
                        found_heard.at
                    ),
                }],
            },
            None => Vec::new(),
        };
        return Ok(Listing {
            path: format!("/{TOP}/{name}/{REACHABILITY}/"),
            directory: true,
            heading,
            from: from(&read, &format!("{} machines", items.len())),
            items,
        });
    }
    if path.leases {
        return Ok(Listing {
            path: format!("/{TOP}/{name}/{LEASES}/"),
            directory: true,
            heading,
            from: from(&read, &format!("{} cards", cards.len())),
            items: cards,
        });
    }
    let leased = cards
        .iter()
        .filter(|c| matches!(c, Item::Entry { name, .. } if !name.contains(':')))
        .count();
    let mut items = vec![Item::Entry {
        name: LEASES.to_owned(),
        says: format!("{} cards, {leased} with an address", cards.len()),
    }];
    if let Some(summary) = reachability_summary(found.value.as_ref().ok(), heard) {
        items.push(Item::Entry {
            name: REACHABILITY.to_owned(),
            says: summary,
        });
    }
    Ok(Listing {
        path: format!("/{TOP}/{name}/"),
        directory: true,
        heading,
        from: from(&read, &format!("network {name}")),
        items,
    })
}

/// `fx cat` on a `/net` path: a network's record, a lease's record, or a
/// network's VLAN reachability record.
pub(crate) async fn cat<C: Log>(control: &C, path: &Path) -> Result<Catted, String> {
    let Some(name) = &path.name else {
        return Err(format!(
            "/{TOP}/ is a directory; fx ls lists it, and fx cat shows one network, such as \
             /{TOP}/<name>"
        ));
    };
    let read = all(control).await?;
    let found = one(&read, name)?;
    let (offset, points) = if let Some(id) = &path.lease {
        let ((vm, card), lease_found) = find_lease(&read, name, id)?;
        let (_, desc) = lease_line(vm, card, lease_found);
        (
            lease_found.at,
            format!(
                "the address controller's {OUTPUT} output {}{vm}/{card} in {NAMESPACE}, {}@{}: {desc}",
                kept::LEASE,
                escape(stream().name.as_bytes()),
                lease_found.at,
            ),
        )
    } else if path.leases {
        return Err(format!(
            "/{TOP}/{name}/{LEASES} is a directory; fx ls lists each card and its address, and \
             fx cat /{TOP}/{name}/{LEASES}/<addr> shows one lease"
        ));
    } else if path.reachability {
        let Some(found_heard) = read.heard.get(name) else {
            return Err(format!(
                "no VLAN reachability record for network {name}: {} in {NAMESPACE} holds none from \
                 offset {} on",
                kept::stream(),
                read.from
            ));
        };
        (
            found_heard.at,
            format!(
                "the address controller's {OUTPUT} output {}{name} in {NAMESPACE}, {}@{}",
                kept::HEARD,
                escape(stream().name.as_bytes()),
                found_heard.at,
            ),
        )
    } else {
        (
            found.at,
            format!(
                "the address controller's {OUTPUT} output {}{name} in {NAMESPACE}, {}@{}: {}",
                kept::NETWORK,
                escape(stream().name.as_bytes()),
                found.at,
                says(found, read.leases_on(name).count(), read.heard.get(name))
            ),
        )
    };
    let stream = stream();
    let end = offset.saturating_add(1);
    let records = walk::read(control, &stream, offset, end)
        .await
        .map_err(|e| format!("{:#}", ninelives_reader::error::failed(&stream, e)))?;
    let lines = records
        .into_iter()
        .map(|rec| Line {
            offset: rec.offset,
            meta: Meta {
                timestamp_micros: rec.timestamp_micros,
                publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
            },
            what: cat::decoded(&rec.payload),
        })
        .collect();
    Ok(Catted {
        path: path.text.clone(),
        through: Through::Computed { points },
        shown: cat::Shown::Records {
            stream,
            workload: Some(kept::WORKLOAD.to_owned()),
            from: offset,
            tail: end,
            records: lines,
        },
    })
}

/// `fx why /net/<name>` or `fx why /net/<name>/leases/<addr>`: the record on
/// `wl.ipam.out`, to walk back from to the request behind it.
pub(crate) async fn why_from<C: Log>(control: &C, path: &Path) -> Result<(String, At), String> {
    let Some(name) = path.name.as_deref() else {
        return Err(format!(
            "fx why takes one network or lease, such as /{TOP}/<name> or \
             /{TOP}/<name>/{LEASES}/<addr>"
        ));
    };
    if path.reachability {
        return Err(format!(
            "/{TOP}/{name}/{REACHABILITY} is an observation from compute machines' VLAN probes; \
             fx ls /{TOP}/{name}/{REACHABILITY} shows which machines hear each other"
        ));
    }
    let read = all(control).await?;
    let found = one(&read, name)?;
    if let Some(id) = &path.lease {
        let ((vm, card), lease_found) = find_lease(&read, name, id)?;
        let at = At {
            stream: stream(),
            offset: lease_found.at,
        };
        let lead = format!(
            "{}  its record, the address controller's {OUTPUT} output {}{vm}/{card} in \
             {NAMESPACE}, was last written at {}",
            escape(path.text.as_bytes()),
            kept::LEASE,
            at.path()
        );
        return Ok((lead, at));
    }
    if path.leases {
        return Err(format!(
            "fx why takes one network or lease, such as /{TOP}/{name} or \
             /{TOP}/{name}/{LEASES}/<addr>"
        ));
    }
    let at = At {
        stream: stream(),
        offset: found.at,
    };
    let lead = format!(
        "{}  its record, the address controller's {OUTPUT} output {}{name} in {NAMESPACE}, was \
         last written at {}",
        escape(path.text.as_bytes()),
        kept::NETWORK,
        at.path()
    );
    Ok((lead, at))
}

/// `fx at` on `/net`: not built.
pub(crate) fn at(path: &Path) -> anyhow::Result<super::Then> {
    Err(anyhow::anyhow!(
        "fx at is not built for /{TOP} yet; fx cat {} shows the record now, and fx why walks \
         back from it",
        escape(path.text.as_bytes())
    ))
}

#[cfg(test)]
mod tests;
