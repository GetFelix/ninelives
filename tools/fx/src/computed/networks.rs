//! `/net`: networks, by name, and the addresses their cards have, as the
//! address controller keeps them (guest-leases.md, "Interfaces";
//! volumes-and-networks.md, "What it does").
//!
//! | Path | Is |
//! |---|---|
//! | `/net/` | every network: the controller's latest `out` output keyed `network/<name>` on `wl.ipam.out`, for each name |
//! | `/net/<name>` | that record, which `fx cat` shows and `fx why` walks back from; as a directory, `leases` |
//! | `/net/<name>/leases` | each card on it: its address, or why it has none, from the outputs keyed `lease/<vm>/<card>` |
//!
//! All of it is read in `system`, where the controller runs (0019). A
//! network's record names the request that made it; a lease the record of
//! `vm-placement`'s that asked for it. `fx at` is not built for `/net`.

use std::fmt::Write as _;

use ninelives_reader::networks::{
    self as kept, Found, Lease, NAMESPACE, Network, Networks, OUTPUT,
};
use ninelives_reader::path::{At, StreamRef};
use ninelives_reader::walk::{self, Bytes, Log, Meta};
use serde_json::{Value, json};

use super::{Item, Listing};
use crate::cat::{self, Catted, Line, Through};
use crate::render::escape;

/// The directory.
pub(crate) const TOP: &str = "net";

/// The one name in a network's directory.
const LEASES: &str = "leases";

/// A path under `/net`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    /// The network, if the path names one.
    pub(crate) name: Option<String>,
    /// Whether it is the network's `leases`.
    pub(crate) leases: bool,
}

/// Parses `/net`, `/net/`, `/net/<name>`, `/net/<name>/` and
/// `/net/<name>/leases`. `None` for a path not under `/net`.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    let rest = text.strip_prefix('/')?.strip_prefix(TOP)?;
    let below = match rest {
        "" => "",
        rest => rest.strip_prefix('/')?,
    };
    let path = |name: Option<&str>, leases| Path {
        text: text.to_owned(),
        name: name.map(str::to_owned),
        leases,
    };
    if below.is_empty() {
        return Some(Ok(path(None, false)));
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
        "" => Some(Ok(path(Some(name), false))),
        LEASES | "leases/" => Some(Ok(path(Some(name), true))),
        other => Some(Err(format!(
            "/{TOP}/{name}/ holds {LEASES}, not {}",
            escape(other.as_bytes())
        ))),
    }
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
fn says(found: &Found<Network>, cards: usize) -> String {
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
    says
}

fn record(found: &Found<Network>) -> Value {
    match &found.value {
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
    }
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

/// `fx ls` on a `/net` path: every network, a network's directory, or its
/// leases.
pub(crate) async fn ls<C: Log>(control: &C, path: &Path) -> Result<Listing, String> {
    let read = all(control).await?;
    let Some(name) = &path.name else {
        let items = read
            .networks
            .iter()
            .map(|(name, found)| Item::Described {
                name: name.clone(),
                says: says(found, read.leases_on(name).count()),
                record: record(found),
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
    let cards: Vec<Item> = read
        .leases_on(name)
        .map(|((vm, card), lease)| {
            let (name, says) = lease_line(vm, *card, lease);
            Item::Entry { name, says }
        })
        .collect();
    let heading = format!("computed: network {name}, {}", says(found, cards.len()));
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
    Ok(Listing {
        path: format!("/{TOP}/{name}/"),
        directory: true,
        heading,
        from: from(&read, &format!("network {name}")),
        items: vec![Item::Entry {
            name: LEASES.to_owned(),
            says: format!("{} cards, {leased} with an address", cards.len()),
        }],
    })
}

/// `fx cat` on a `/net` path: a network's record.
pub(crate) async fn cat<C: Log>(control: &C, path: &Path) -> Result<Catted, String> {
    let Some(name) = &path.name else {
        return Err(format!(
            "/{TOP}/ is a directory; fx ls lists it, and fx cat shows one network, such as \
             /{TOP}/<name>"
        ));
    };
    if path.leases {
        return Err(format!(
            "/{TOP}/{name}/{LEASES} is a directory; fx ls lists each card and its address"
        ));
    }
    let read = all(control).await?;
    let found = one(&read, name)?;
    let stream = stream();
    let end = found.at.saturating_add(1);
    let records = walk::read(control, &stream, found.at, end)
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
    let points = format!(
        "the address controller's {OUTPUT} output {}{name} in {NAMESPACE}, {}@{}: {}",
        kept::NETWORK,
        escape(stream.name.as_bytes()),
        found.at,
        says(found, read.leases_on(name).count())
    );
    Ok(Catted {
        path: path.text.clone(),
        through: Through::Computed { points },
        shown: cat::Shown::Records {
            stream,
            workload: Some(kept::WORKLOAD.to_owned()),
            from: found.at,
            tail: end,
            records: lines,
        },
    })
}

/// `fx why /net/<name>`: the network's record, to walk back from to the
/// request that made it.
pub(crate) async fn why_from<C: Log>(control: &C, path: &Path) -> Result<(String, At), String> {
    let Some(name) = path.name.as_deref().filter(|_| !path.leases) else {
        return Err(format!(
            "fx why takes one network, such as /{TOP}/<name>; fx ls /{TOP}/<name>/{LEASES} names \
             the record of {} that asked for each card's address",
            "vm-placement"
        ));
    };
    let read = all(control).await?;
    let found = one(&read, name)?;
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
