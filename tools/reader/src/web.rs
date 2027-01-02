//! Open web addresses (`/web/<host>`), folded from admission's accepted
//! `ninelives:web/open@1` and `ninelives:web/close@1` decisions
//! (docs/components/web-gateway.md, ADR 0030, #548).
//!
//! `fx ls /web`, `fx ls /web/<host>`, `fx web ls`, and Mission Control all
//! read open addresses through here so they show the exact same bindings and
//! consistently surface `"requests are not recorded"` for VM pass-through
//! (`pages`) addresses per ADR 0030.

use std::collections::BTreeMap;

use felixd_core::{names, output};
use nl_web_routes::{OpenSpec, valid_host};
use serde_json::Value;

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError, Rec};

/// The namespace NineLives' admission decides web addresses in (`system`, 0019).
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// Request types that open and close a web address.
pub const OPEN: &str = nl_web_routes::OPEN;
pub const CLOSE: &str = nl_web_routes::CLOSE;

/// How many of admission's latest records a read folds.
pub const SCAN: u64 = 65_536;

/// Records read at a time.
const PAGE: u64 = 256;

/// One granted decision about a web address on admission's output stream.
#[derive(Clone, Debug, PartialEq)]
pub struct Decided {
    /// The decision's offset on admission's output stream.
    pub offset: u64,
    /// `ninelives:web/open@1` or `ninelives:web/close@1`.
    pub kind: String,
    /// The full host name.
    pub host: String,
    /// Who asked admission, if recorded on the decision.
    pub requester: String,
    pub body: Value,
}

/// Extracts a granted `web/open@1` or `web/close@1` decision from an admission
/// output record. Refusals and other request types are ignored.
pub fn decided(record: &Rec) -> Option<Decided> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    let value: Value = serde_json::from_slice(addressed.payload).ok()?;
    if value.get("outcome")?.as_str()? != "granted" {
        return None;
    }
    let kind = value.get("type")?.as_str()?;
    if kind != OPEN && kind != CLOSE {
        return None;
    }
    let host = value.get("key")?.as_str()?;
    let requester = value
        .get("requester")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Some(Decided {
        offset: record.offset,
        kind: kind.to_owned(),
        host: host.to_owned(),
        requester,
        body: value.get("body").cloned().unwrap_or(Value::Null),
    })
}

/// One currently open web address at `/web/<host>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAddress {
    pub host: String,
    pub spec: OpenSpec,
    /// Offset of the `web/open@1` decision on `wl.admission.out`.
    pub opened_at: u64,
    pub opened_by: String,
}

impl WebAddress {
    /// Returns whether requests to this address are recorded on the log
    /// (`false` for VM pass-through `pages`, ADR 0030).
    pub fn is_recorded(&self) -> bool {
        self.spec.recorded
    }

    /// Human-readable ADR 0030 disclosure notice when requests are not recorded.
    pub fn recording_notice(&self) -> &'static str {
        if self.spec.recorded {
            "requests recorded on the log"
        } else {
            "requests are not recorded (VM pass-through, ADR 0030)"
        }
    }
}

/// Folds granted `web/open@1` and `web/close@1` decisions into open addresses
/// keyed by host name.
fn fold_into(
    addresses: &mut BTreeMap<String, WebAddress>,
    decisions: impl IntoIterator<Item = Decided>,
) {
    for decision in decisions {
        if !valid_host(&decision.host) {
            continue;
        }
        match decision.kind.as_str() {
            OPEN => {
                if let Ok(spec) = OpenSpec::parse(&decision.body) {
                    addresses.insert(
                        decision.host.clone(),
                        WebAddress {
                            host: decision.host,
                            spec,
                            opened_at: decision.offset,
                            opened_by: decision.requester,
                        },
                    );
                }
            }
            CLOSE => {
                addresses.remove(&decision.host);
            }
            _ => {}
        }
    }
}

/// Folds granted web decisions in order into the current map of open addresses.
pub fn fold(decisions: impl IntoIterator<Item = Decided>) -> BTreeMap<String, WebAddress> {
    let mut addresses = BTreeMap::new();
    fold_into(&mut addresses, decisions);
    addresses
}

/// All open web addresses folded from admission's output stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebAddresses {
    pub addresses: BTreeMap<String, WebAddress>,
    /// Offsets folded: `from..tail`.
    pub from: u64,
    pub tail: u64,
    /// True if folding started from offset 0 with no trimmed records missed.
    pub whole: bool,
}

impl WebAddresses {
    /// Incrementally folds any new records written since the previous read.
    pub async fn more<L: Log>(&mut self, log: &L) -> Result<(), ReadError> {
        let stream = StreamRef::named(&stream());
        let tail = match log.tail(&stream).await {
            Ok(tail) => Some(tail),
            Err(ReadError::NoStream | ReadError::Unassigned) => None,
            Err(e) => return Err(e),
        };
        self.fold_to(log, &stream, tail).await
    }

    async fn fold_to<L: Log>(
        &mut self,
        log: &L,
        stream: &StreamRef,
        tail: Option<u64>,
    ) -> Result<(), ReadError> {
        let Some(tail) = tail else {
            if self.tail == 0 {
                self.whole = true;
            }
            return Ok(());
        };
        if tail < self.tail {
            self.addresses.clear();
            self.from = 0;
            self.tail = 0;
            self.whole = false;
        }
        let mut next = if self.tail == 0 {
            self.from = tail.saturating_sub(SCAN);
            self.whole = self.from == 0;
            self.from
        } else {
            self.tail
        };
        let mut decisions = Vec::new();
        while next < tail {
            let end = next.saturating_add(PAGE).min(tail);
            match walk::read(log, stream, next, end).await {
                Ok(records) => decisions.extend(records.iter().filter_map(decided)),
                Err(ReadError::Trimmed { oldest }) if oldest > next => {
                    self.whole = false;
                    if self.tail == 0 {
                        self.from = oldest;
                    }
                    next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            next = end;
        }
        fold_into(&mut self.addresses, decisions);
        self.tail = tail;
        Ok(())
    }
}

/// The stream admission answers on (`wl.admission.out`).
pub fn stream() -> String {
    names::output_stream(names::ADMISSION)
}

/// Reads and folds every open web address from admission's last [`SCAN`] records.
pub async fn read<L: Log>(log: &L) -> Result<WebAddresses, ReadError> {
    let stream = StreamRef::named(&stream());
    let tail = walk::known_tail(log, &stream).await?;
    let mut addresses = WebAddresses::default();
    addresses.fold_to(log, &stream, tail).await?;
    Ok(addresses)
}

/// Parsed `/web[/<host>[/spec]]` path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebPath {
    /// `/web` or `/web/`
    Dir,
    /// `/web/<host>` or `/web/<host>/`
    Host(String),
    /// `/web/<host>/spec`
    HostSpec(String),
}

/// Parses a `/web` computed path. Returns `None` if `text` is not under `/web`.
pub fn parse_path(text: &str) -> Option<Result<WebPath, String>> {
    let rest = text.strip_prefix("/web")?;
    let below = match rest {
        "" | "/" => return Some(Ok(WebPath::Dir)),
        rest => rest.strip_prefix('/')?,
    };
    let (host, under) = below.split_once('/').unwrap_or((below, ""));
    if !valid_host(host) {
        return Some(Err(format!(
            "/web/{host}: a web address is named by its lowercase RFC 1123 host name, \
             such as receipts.example.org"
        )));
    }
    match under {
        "" => Some(Ok(WebPath::Host(host.to_owned()))),
        "spec" => Some(Ok(WebPath::HostSpec(host.to_owned()))),
        other => Some(Err(format!("/web/{host}/ holds spec, not {other}"))),
    }
}

/// Result of reading a `/web` or `/web/<host>` path from the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathRead {
    Dir(WebAddresses),
    Host {
        address: Box<WebAddress>,
        read: WebAddresses,
    },
}

/// Why reading a `/web/<host>` path failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathReadError {
    InvalidPath(String),
    NotFound { host: String, read: WebAddresses },
    Log(ReadError),
}

/// Reads `/web` or `/web/<host>[/spec]` from admission's output stream.
pub async fn read_path<L: Log>(log: &L, path: &str) -> Result<PathRead, PathReadError> {
    let parsed = parse_path(path)
        .ok_or_else(|| PathReadError::InvalidPath(format!("{path} is not under /web")))?
        .map_err(PathReadError::InvalidPath)?;
    let mut read = read(log).await.map_err(PathReadError::Log)?;
    match parsed {
        WebPath::Dir => Ok(PathRead::Dir(read)),
        WebPath::Host(host) | WebPath::HostSpec(host) => match read.addresses.remove(&host) {
            Some(address) => Ok(PathRead::Host {
                address: Box::new(address),
                read,
            }),
            None => Err(PathReadError::NotFound { host, read }),
        },
    }
}

#[cfg(test)]
mod tests;
