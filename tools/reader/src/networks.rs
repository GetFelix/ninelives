//! Networks and their leases, as the address controller keeps them
//! (guest-leases.md, "Interfaces"): `out` outputs on `wl.ipam.out` in
//! `system` (0019), keyed `network/<name>` for a network and
//! `lease/<vm>/<card>` for the address of a VM's card, or why it has none,
//! and an empty one when it is gone.
//!
//! The controller's view is its `out`, so the latest record of each key is
//! also in felixd's `views` cache; it is folded from the stream here, as
//! [`crate::volumes`] folds `vm-placement`'s, so a record can be named by
//! its offset and `fx why` can start there. [`Networks`] folds the last
//! [`SCAN`] records, and folds on from where it stopped when asked again, as
//! [`crate::follow`] does at each look.
//!
//! fx's `/net` and mission control read through here.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use felixd_core::{names, output};
use serde_json::{Map, Value};

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError, Rec};

/// The workload that keeps the records.
pub const WORKLOAD: &str = "ipam";

/// The output its records are written under.
pub const OUTPUT: &str = "out";

/// The namespace it runs in (0019).
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// The first part of a network's output key.
pub const NETWORK: &str = "network/";

/// The first part of a lease's output key.
pub const LEASE: &str = "lease/";

/// How many of the stream's latest records a read folds. A network or a
/// lease whose record was last written further back is not found; the read
/// says so.
pub const SCAN: u64 = 1 << 20;

/// Records read at a time.
const PAGE: u64 = 256;

/// Longest network name.
const MAX_NAME: usize = 32;

/// The stream the records are on.
pub fn stream() -> String {
    names::output_stream(WORKLOAD)
}

/// A network's name: 1 to 32 of `a-z`, `0-9` and `-`, with no `-` at either
/// end, as the controller takes it.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Where a record came from: the input the controller stepped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cause {
    pub stream: String,
    pub offset: u64,
}

/// A network, as the controller's record, format 1, says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// `private` or `lan`.
    pub kind: String,
    /// 0 for the LAN, 1 to 4094 for a VLAN, from 4096 for a tunnel.
    pub vlan: u64,
    /// Such as `10.20.0.0/24`.
    pub subnet: String,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// The first and last address it hands out.
    pub pool: (Ipv4Addr, Ipv4Addr),
    /// The address its DHCP responder answers from: the last of the pool
    /// that was asked for, so a request that keeps the pool names
    /// `[pool.0, responder]`. `None` in a record without one.
    pub responder: Option<Ipv4Addr>,
    /// The app copy it is the network of, if it is one.
    pub copy: Option<String>,
    pub cause: Cause,
}

/// A card's lease, or why it has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub network: String,
    /// What it has: its MAC and address.
    pub leased: Option<(String, Ipv4Addr)>,
    /// Why it has none: the word and the reason.
    pub refused: Option<(String, String)>,
    pub cause: Cause,
}

fn format_1(bytes: &[u8]) -> Result<Map<String, Value>, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("not a JSON object".to_owned());
    };
    match map.get("format").and_then(Value::as_u64) {
        Some(1) => Ok(map),
        Some(other) => Err(format!(
            "format {other}, not 1, the records this build reads"
        )),
        None => Err("no format".to_owned()),
    }
}

fn text(map: &Map<String, Value>, field: &str) -> Result<String, String> {
    map.get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("no {field}, or not a string"))
}

fn address(value: &Value, field: &str) -> Result<Ipv4Addr, String> {
    value
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{field} is not an IPv4 address"))
}

fn cause(map: &Map<String, Value>) -> Result<Cause, String> {
    let cause = map.get("cause").ok_or("no cause")?;
    Ok(Cause {
        stream: cause
            .get("stream")
            .and_then(Value::as_str)
            .ok_or("cause has no stream")?
            .to_owned(),
        offset: cause
            .get("offset")
            .and_then(Value::as_u64)
            .ok_or("cause has no offset")?,
    })
}

/// Decodes a network's record. Fields this build does not know are passed
/// over, so a later controller can add some.
pub fn network(bytes: &[u8]) -> Result<Network, String> {
    let map = format_1(bytes)?;
    let pool = match map.get("pool").and_then(Value::as_array).map(Vec::as_slice) {
        Some([first, last]) => (address(first, "pool")?, address(last, "pool")?),
        _ => return Err("pool is not two addresses".to_owned()),
    };
    let gateway = match map.get("gateway") {
        None | Some(Value::Null) => None,
        Some(value) => Some(address(value, "gateway")?),
    };
    let dns = match map.get("dns") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|v| address(v, "dns"))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("dns is not a list".to_owned()),
    };
    Ok(Network {
        kind: text(&map, "kind")?,
        vlan: map
            .get("vlan")
            .and_then(Value::as_u64)
            .ok_or("no vlan, or not a whole number")?,
        subnet: text(&map, "subnet")?,
        gateway,
        dns,
        pool,
        responder: match map.get("responder") {
            None | Some(Value::Null) => None,
            Some(value) => Some(address(value, "responder")?),
        },
        copy: map.get("copy").and_then(Value::as_str).map(str::to_owned),
        cause: cause(&map)?,
    })
}

/// Decodes a lease's record.
pub fn lease(bytes: &[u8]) -> Result<Lease, String> {
    let map = format_1(bytes)?;
    let refused = match map.get("refused") {
        None | Some(Value::Null) => None,
        Some(refused) => {
            let field = |f: &str| refused.get(f).and_then(Value::as_str).map(str::to_owned);
            Some((
                field("word").ok_or("refused has no word")?,
                field("reason").unwrap_or_default(),
            ))
        }
    };
    let leased = match (&refused, map.get("address")) {
        (Some(_), _) => None,
        (None, Some(at)) => Some((text(&map, "mac")?, address(at, "address")?)),
        (None, None) => return Err("neither an address nor why there is none".to_owned()),
    };
    Ok(Lease {
        network: text(&map, "network")?,
        leased,
        refused,
        cause: cause(&map)?,
    })
}

/// A record's offset, and what it says or why it does not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found<T> {
    pub at: u64,
    pub value: Result<T, String>,
}

/// Every network and lease a read found, and how much of the stream it
/// read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Networks {
    /// By name.
    pub networks: BTreeMap<String, Found<Network>>,
    /// By VM and card.
    pub leases: BTreeMap<(String, u8), Found<Lease>>,
    /// The offsets folded, `from..next`.
    pub from: u64,
    pub next: u64,
    /// Whether every record from the stream's first was folded.
    pub whole: bool,
    /// Whether the stream has been read once.
    begun: bool,
}

impl Networks {
    /// Every network and lease, folded from the stream's last [`SCAN`]
    /// records, read in `control`, the controller's namespace.
    pub async fn read<C: Log>(control: &C) -> Result<Networks, ReadError> {
        let stream = StreamRef::named(&stream());
        let tail = walk::known_tail(control, &stream).await?;
        let mut networks = Networks::default();
        networks.fold_to(control, &stream, tail).await?;
        Ok(networks)
    }

    /// Folds the records written since the last read, as
    /// [`crate::volumes::Volumes::more`] does: a stream that is shorter than
    /// what was folded was made again and is folded anew, and one that Felix
    /// does not serve is asked for once.
    pub async fn more<C: Log>(&mut self, control: &C) -> Result<(), ReadError> {
        let stream = StreamRef::named(&stream());
        let tail = match control.tail(&stream).await {
            Ok(tail) => Some(tail),
            Err(ReadError::NoStream | ReadError::Unassigned) => None,
            Err(e) => return Err(e),
        };
        self.fold_to(control, &stream, tail).await
    }

    async fn fold_to<C: Log>(
        &mut self,
        control: &C,
        stream: &StreamRef,
        tail: Option<u64>,
    ) -> Result<(), ReadError> {
        let Some(tail) = tail else {
            // The controller has written nothing yet, or no broker serves its
            // stream for now: what was folded stays.
            if !self.begun {
                self.whole = true;
            }
            return Ok(());
        };
        if self.begun && tail < self.next {
            *self = Networks::default();
        }
        if !self.begun {
            self.from = tail.saturating_sub(SCAN);
            self.next = self.from;
            self.whole = self.from == 0;
            self.begun = true;
        }
        while self.next < tail {
            let end = self.next.saturating_add(PAGE).min(tail);
            match walk::read(control, stream, self.next, end).await {
                Ok(records) => records.iter().for_each(|r| self.fold(r)),
                Err(ReadError::Trimmed { oldest }) if oldest > self.next => {
                    if self.next == self.from {
                        self.from = oldest;
                    }
                    self.whole = false;
                    self.next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            self.next = end;
        }
        Ok(())
    }

    fn fold(&mut self, record: &Rec) {
        let Ok(output::Record::Output(_, addressed)) = output::decode(&record.payload) else {
            return;
        };
        if addressed.name != OUTPUT {
            return;
        }
        let Some(key) = addressed.key.and_then(|k| std::str::from_utf8(k).ok()) else {
            return;
        };
        let value = addressed.payload;
        if let Some(name) = key.strip_prefix(NETWORK) {
            if !valid_name(name) {
                return;
            }
            match value.is_empty() {
                true => self.networks.remove(name),
                false => self.networks.insert(
                    name.to_owned(),
                    Found {
                        at: record.offset,
                        value: network(value),
                    },
                ),
            };
        } else if let Some(card) = key.strip_prefix(LEASE) {
            let Some((vm, nic)) = card.split_once('/') else {
                return;
            };
            let Some(nic) = nic.parse::<u8>().ok().filter(|n| n.to_string() == nic) else {
                return;
            };
            if !crate::path::valid_id(vm) {
                return;
            }
            let at = (vm.to_owned(), nic);
            match value.is_empty() {
                true => self.leases.remove(&at),
                false => self.leases.insert(
                    at,
                    Found {
                        at: record.offset,
                        value: lease(value),
                    },
                ),
            };
        }
    }

    /// The leases on network `name`, by VM and card.
    pub fn leases_on<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = (&'a (String, u8), &'a Found<Lease>)> + 'a {
        self.leases
            .iter()
            .filter(move |(_, found)| found.value.as_ref().is_ok_and(|l| l.network == name))
    }
}

#[cfg(test)]
mod tests;
