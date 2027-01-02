//! `/web`: open web addresses computed from admission's accepted
//! `ninelives:web/open@1` and `ninelives:web/close@1` decisions
//! (docs/components/web-gateway.md, ADR 0030, #548).
//!
//! | Path | Is |
//! |---|---|
//! | `/web/` | every open web address |
//! | `/web/<host>` | the open address and its `spec` decision |
//! | `/web/<host>/spec` | the accepted `web/open@1` decision on `wl.admission.out` |

use anyhow::{Result, anyhow};

use ninelives_reader::path::{At, StreamRef};
use ninelives_reader::walk::{self, Bytes, Log, Meta, Rec};
use ninelives_reader::web::{self, WebAddress, WebAddresses, WebPath};
use nl_web_routes::{Target, Who};

use super::{File, Item, Listing, Picked, Points, Then, read_error};
use crate::at::{self as replay, Target as AtTarget};
use crate::cat::{self, Catted, Line, Through};
use crate::render::escape;

/// The top-level computed directory.
pub(crate) const TOP: &str = "web";

/// A parsed path under `/web`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    pub(crate) parsed: WebPath,
}

/// Parses `/web`, `/web/`, `/web/<host>`, `/web/<host>/`, or `/web/<host>/spec`.
/// Returns `None` for paths outside `/web`.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    web::parse_path(text).map(|res| {
        res.map(|parsed| Path {
            text: text.to_owned(),
            parsed,
        })
    })
}

fn who_label(who: &Who) -> String {
    match who {
        Who::Anyone => "anyone (public)".to_owned(),
        Who::People => "people (oidc)".to_owned(),
        Who::Groups(groups) => format!("groups [{}] (oidc)", groups.join(", ")),
    }
}

fn target_label(target: &Target) -> String {
    match target {
        Target::Pages(pages) => format!("vm {}:{}", pages.to, pages.port),
        Target::App { site, calls, live } => {
            let mut parts = Vec::new();
            if site.is_some() {
                parts.push("site".to_owned());
            }
            if !calls.is_empty() {
                parts.push(format!("{} call(s)", calls.len()));
            }
            if !live.is_empty() {
                parts.push(format!("{} live", live.len()));
            }
            parts.join(" + ")
        }
    }
}

/// Human-readable summary for one open web address. Explicitly surfaces
/// `"requests are not recorded"` for VM passthrough addresses per ADR 0030.
pub(crate) fn says(addr: &WebAddress) -> String {
    let base = format!(
        "app {}, {}, {}, tls {}",
        escape(addr.spec.app.as_bytes()),
        escape(target_label(&addr.spec.target).as_bytes()),
        escape(who_label(&addr.spec.who).as_bytes()),
        addr.spec.tls.as_str(),
    );
    if addr.is_recorded() {
        base
    } else {
        format!("{base}; requests are not recorded (VM pass-through, ADR 0030)")
    }
}

fn read_from(read: &WebAddresses) -> String {
    let missed = if read.whole {
        String::new()
    } else {
        format!(
            "; an address opened before {}@{} is not found, since fx reads {} records back",
            web::stream(),
            read.from,
            web::SCAN
        )
    };
    format!(
        "admission's accepted web decisions, {}@{}..{}{missed}",
        web::stream(),
        read.from,
        read.tail
    )
}

fn missing(host: &str, read: &WebAddresses) -> String {
    format!(
        "no open web address {host}: {} holds no active {} for it{}",
        web::stream(),
        web::OPEN,
        if read.whole {
            String::new()
        } else {
            format!(" from offset {} on", read.from)
        }
    )
}

async fn address<L: Log>(log: &L, host: &str) -> Result<(WebAddress, WebAddresses), String> {
    let mut read = web::read(log)
        .await
        .map_err(|e| read_error("admission's output stream and the", e))?;
    match read.addresses.remove(host) {
        Some(addr) => Ok((addr, read)),
        None => Err(missing(host, &read)),
    }
}

fn spec_points(addr: &WebAddress) -> Points {
    Points::Record {
        stream: web::stream(),
        offset: addr.opened_at,
        about: if addr.is_recorded() {
            "the accepted web/open decision".to_owned()
        } else {
            "the accepted web/open decision (requests are not recorded, ADR 0030)".to_owned()
        },
    }
}

/// `fx ls` on `/web`, `/web/<host>`, or `/web/<host>/spec`.
pub(crate) async fn ls<L: Log>(log: &L, path: &Path) -> Result<Listing, String> {
    match &path.parsed {
        WebPath::Dir => {
            let read = web::read(log)
                .await
                .map_err(|e| read_error("admission's output stream and the", e))?;
            let items: Vec<Item> = read
                .addresses
                .iter()
                .map(|(host, addr)| Item::Resource {
                    name: host.clone(),
                    says: says(addr),
                })
                .collect();
            let from = format!("/{TOP}: {} from {}", items.len(), read_from(&read));
            Ok(Listing {
                path: format!("/{TOP}/"),
                directory: true,
                heading: "computed: web addresses".to_owned(),
                items,
                from,
            })
        }
        WebPath::Host(host) => {
            let (addr, read) = address(log, host).await?;
            let spec = Item::File {
                file: File::Spec,
                points: spec_points(&addr),
            };
            let from = format!("/{TOP}/{host}: computed from {}", read_from(&read));
            Ok(Listing {
                path: format!("/{TOP}/{host}/"),
                directory: true,
                heading: format!("computed: web {host}, {}", says(&addr)),
                items: vec![spec],
                from,
            })
        }
        WebPath::HostSpec(host) => {
            let (addr, read) = address(log, host).await?;
            let spec = Item::File {
                file: File::Spec,
                points: spec_points(&addr),
            };
            let from = format!("/{TOP}/{host}: computed from {}", read_from(&read));
            Ok(Listing {
                path: path.text.clone(),
                directory: false,
                heading: format!("computed: web {host}, {}", says(&addr)),
                items: vec![spec],
                from,
            })
        }
    }
}

/// `fx cat /web/<host>` or `/web/<host>/spec`.
pub(crate) async fn cat<L: Log>(log: &L, path: &Path) -> Result<Catted, String> {
    let host = match &path.parsed {
        WebPath::Dir => {
            return Err(format!(
                "/{TOP}/ is a directory; fx ls lists it, and fx cat shows one open address \
                 such as /{TOP}/<host>"
            ));
        }
        WebPath::Host(h) | WebPath::HostSpec(h) => h.as_str(),
    };
    let (addr, _) = address(log, host).await?;
    let stream = StreamRef::named(&web::stream());
    let end = addr.opened_at.saturating_add(1);
    let records = walk::read(log, &stream, addr.opened_at, end)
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
        through: Through::Computed {
            points: spec_points(&addr).about(),
        },
        shown: cat::Shown::Records {
            stream,
            workload: Some("admission".to_owned()),
            from: addr.opened_at,
            tail: end,
            records: lines,
        },
    })
}

fn about(rec: &Rec, host: &str) -> Option<Picked> {
    let decided = web::decided(rec)?;
    (decided.host == host).then(|| Picked {
        step: None,
        payload: rec.payload.clone(),
    })
}

/// `fx at <position> /web/<host>`: admission's last accepted decision about `host`.
pub(crate) async fn at<L: Log>(log: &L, path: &Path, target: AtTarget) -> Result<Then> {
    let host = match &path.parsed {
        WebPath::Dir => {
            return Err(anyhow!(
                "/{TOP}/ is a directory; give one host such as /{TOP}/<host>"
            ));
        }
        WebPath::Host(h) | WebPath::HostSpec(h) => h.clone(),
    };
    let stream = StreamRef::named(&web::stream());
    let tail = replay::tail(log, &stream).await?;
    let end = replay::end_of(log, &stream, target, tail).await?;
    let wanted = host.clone();
    let pick = move |rec: &Rec| about(rec, &wanted);
    let found = super::last_picked(log, &stream, end, &pick).await?;
    Ok(Then {
        path: path.text.clone(),
        stream,
        end,
        namespace: Some(web::NAMESPACE),
        what: format!("admission's accepted decisions about web address {host}"),
        found,
    })
}

/// `fx why /web/<host>`: walks back from the accepted `web/open@1` decision.
pub(crate) async fn why_from<L: Log>(log: &L, path: &Path) -> Result<(String, At), String> {
    let host = match &path.parsed {
        WebPath::Dir => {
            return Err(format!(
                "/{TOP}/ is a directory; fx why takes one host such as /{TOP}/<host>"
            ));
        }
        WebPath::Host(h) | WebPath::HostSpec(h) => h.as_str(),
    };
    let (addr, _) = address(log, host).await?;
    let at = At {
        stream: StreamRef::named(&web::stream()),
        offset: addr.opened_at,
    };
    let lead = format!(
        "{}  opened by admission's decision {}",
        escape(path.text.as_bytes()),
        at.path()
    );
    Ok((lead, at))
}
