//! Verified reader for the cluster's security event streams in namespace
//! `security` (docs/components/security-log.md, slice 5, #269):
//!
//! - `security.registry`: mirrored issuer registry entries, each verified for
//!   issuer log-key signature, L2 secret redaction, and continuous SHA-256
//!   hash-chain linkage from index 0 (L1, L2, L3).
//! - `security.head`: periodic signed issuer head checked against the verified
//!   chain to detect a stopped relay, withheld entries, clock skew, or a fork.
//! - `security.boots`: per-node per-boot conformance and privilege-drop records,
//!   verified for `report` certificate L4 rules and continuous per-node
//!   previous-boot hash chaining across boots.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use ninelives_issuer::entry::{AlertKind, Entry, Hash, OperatorChange};
use ninelives_issuer::mirror::{self, Behind, Break, Chain, Head, Mirrored};
use ninelives_join::keys::SPKI_LEN;
use ninelives_join::records;
use nl_security_relay::boot_report::{self, BootChain};
pub use nl_security_relay::boot_report::{
    BootBreak, BootInvalid, BootLink, FilterHash, FilterKind, PrivilegeState, ReportCert,
    ReportCertKind, ReportCertRegistry, SECURITY_NAMESPACE, STREAM_BOOTS, STREAM_HEAD,
    STREAM_REGISTRY,
};

use crate::conn::Conn;
use crate::once;
use crate::path::StreamRef;
use crate::requests::{self, ReadBack};
use crate::walk::{Log, ReadError, Rec, read};

/// How the reader obtained the issuer's log public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// Pinned locally by the operator (e.g., via `FX_LOG_KEY_FILE`).
    Pinned,
    /// Bootstrapped from index 0 (`Start`) when no local pin was configured.
    StartEntry,
}

/// Verification status of the latest signed head on `security.head`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadStatus {
    /// Head signature verified, hash matches the chain, and age is within 3 minutes.
    Current {
        issuer: String,
        index: u64,
        time_ms: u64,
    },
    /// Head signature verified, but older than 3 minutes (relay stopped).
    Stale {
        issuer: String,
        index: u64,
        time_ms: u64,
        age_ms: u64,
    },
    /// Head names entries not yet present on `security.registry`.
    Missing {
        issuer: String,
        head_index: u64,
        missing: u64,
        time_ms: u64,
    },
    /// Head chain hash disagrees with the verified `security.registry` chain.
    Forked {
        issuer: String,
        head_index: u64,
        time_ms: u64,
    },
    /// Head timestamp is more than 60 seconds ahead of local clock.
    Future {
        issuer: String,
        head_index: u64,
        time_ms: u64,
    },
    /// Latest head record failed signature or format verification.
    Invalid { reason: String },
    /// No head record was found on `security.head`.
    Absent,
}

/// Cryptographic and hash-chain verification verdict for one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordVerification {
    /// Signature verified against pinned log key / `report` cert and hash chain intact.
    Verified,
    /// Signature and hash chain intact under the `Start` entry's key (no local pin)
    /// or structural boot chain intact without a loaded `report` cert registry.
    Unpinned,
    /// Record signature, format, L2 redaction, or L4 `report` cert check failed.
    InvalidSignature { reason: String },
    /// Record broke hash-chain continuity (gap, reorder, or previous-hash mismatch).
    BrokenChain { reason: String },
}

impl RecordVerification {
    /// Whether this record passed verification (pinned or unpinned).
    #[must_use]
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Verified | Self::Unpinned)
    }
}

/// One decoded & checked entry from `security.registry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEvent {
    pub index: u64,
    pub at_ms: u64,
    pub who: String,
    pub what: String,
    pub object: String,
    pub refused: bool,
    pub detail: String,
    pub chain_hash: Hash,
    pub verification: RecordVerification,
}

/// One decoded & checked boot report from `security.boots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootEvent {
    pub offset: u64,
    pub at_ms: u64,
    pub node: String,
    pub incarnation: [u8; 16],
    pub boot_id: [u8; 16],
    pub image_version: String,
    pub uki_sha256: Hash,
    pub filter_count: usize,
    pub privilege: PrivilegeState,
    pub link: Option<BootLink>,
    pub detail: String,
    pub verification: RecordVerification,
}

/// A tamper-evidence or liveness alert raised while verifying security streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainAlert {
    pub stream: String,
    pub offset: Option<u64>,
    pub node: Option<String>,
    pub summary: String,
    pub detail: String,
}

/// Offsets observed while reading a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamRange {
    pub oldest: u64,
    pub first: u64,
    pub last: Option<u64>,
}

/// Verified result of reading `security.registry` and `security.head`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryRead {
    pub range: StreamRange,
    pub key_source: Option<KeySource>,
    pub events: Vec<RegistryEvent>,
    pub head: HeadStatus,
    pub verified_count: u64,
    pub broken: bool,
    pub alerts: Vec<ChainAlert>,
}

/// Verified result of reading `security.boots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootsRead {
    pub range: StreamRange,
    pub events: Vec<BootEvent>,
    pub verified_count: u64,
    pub broken: bool,
    pub alerts: Vec<ChainAlert>,
}

/// Combined read of `security.registry` (+ `security.head`) and `security.boots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityAudit {
    pub registry: Result<RegistryRead, ReadError>,
    pub boots: Result<BootsRead, ReadError>,
}

/// Reads an issuer log public key from `path` (91 raw SPKI bytes or 182 hex chars).
///
/// # Errors
///
/// Returns an error message if the file cannot be read or is not a valid P-256 SPKI.
pub fn read_log_key_file(path: &Path) -> Result<[u8; SPKI_LEN], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() == SPKI_LEN {
        return bytes
            .try_into()
            .map_err(|_| "invalid SPKI length".to_owned());
    }
    if let Ok(text) = std::str::from_utf8(&bytes) {
        let trimmed = text.trim();
        if trimmed.len() == SPKI_LEN.saturating_mul(2) {
            let mut out = [0u8; SPKI_LEN];
            let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
            for (slot, pair) in out.iter_mut().zip(pairs) {
                let s = std::str::from_utf8(pair).map_err(|_| "non-UTF-8 hex".to_owned())?;
                *slot = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte {s:?}"))?;
            }
            return Ok(out);
        }
    }
    Err(format!(
        "{}: expected {SPKI_LEN}-byte SPKI or hex encoding",
        path.display()
    ))
}

/// Reads and verifies `security.registry` from offset 0 along with the latest
/// signed head on `security.head`.
pub async fn read_registry<L: Log>(
    log: &L,
    pinned_key: Option<[u8; SPKI_LEN]>,
    now_ms: u64,
) -> Result<RegistryRead, ReadError> {
    let stream = StreamRef::named(STREAM_REGISTRY);
    let Some(tail) = fast_tail(log, &stream).await? else {
        return Err(ReadError::Unassigned);
    };
    let (oldest, first, records) = read_from_start(log, &stream, tail).await?;
    let range = StreamRange {
        oldest,
        first,
        last: tail.checked_sub(1).filter(|last| *last >= first),
    };
    let mut alerts = Vec::new();
    let mut broken = false;

    if oldest > 0 {
        broken = true;
        alerts.push(ChainAlert {
            stream: STREAM_REGISTRY.to_owned(),
            offset: Some(0),
            node: None,
            summary: format!("records 0..{} were trimmed", oldest.saturating_sub(1)),
            detail: "security.registry no longer holds index 0, so the hash chain cannot be verified from genesis.".to_owned(),
        });
    }

    if records.is_empty() {
        let head = match pinned_key {
            Some(key) => {
                verify_head(
                    log,
                    &key,
                    &Chain::default(),
                    now_ms,
                    &mut alerts,
                    &mut broken,
                )
                .await
            }
            None => HeadStatus::Absent,
        };
        return Ok(RegistryRead {
            range,
            key_source: pinned_key.map(|_| KeySource::Pinned),
            events: Vec::new(),
            head,
            verified_count: 0,
            broken,
            alerts,
        });
    }

    let (log_key, key_source) = match pinned_key {
        Some(key) => (key, KeySource::Pinned),
        None => match records
            .first()
            .and_then(|r| extract_start_log_key(&r.payload))
        {
            Some(key) => (key, KeySource::StartEntry),
            None => {
                broken = true;
                alerts.push(ChainAlert {
                    stream: STREAM_REGISTRY.to_owned(),
                    offset: records.first().map(|r| r.offset),
                    node: None,
                    summary: "missing issuer log key".to_owned(),
                    detail: "No local log key was pinned and record 0 does not contain a Start entry log key.".to_owned(),
                });
                return Ok(RegistryRead {
                    range,
                    key_source: None,
                    events: Vec::new(),
                    head: HeadStatus::Absent,
                    verified_count: 0,
                    broken,
                    alerts,
                });
            }
        },
    };

    let ok_verdict = match key_source {
        KeySource::Pinned => RecordVerification::Verified,
        KeySource::StartEntry => RecordVerification::Unpinned,
    };

    let mut chain = Chain::default();
    let mut events = Vec::with_capacity(records.len());
    let mut verified_count = 0u64;

    for rec in &records {
        let fallback_ms = rec.timestamp_micros / 1_000;
        let mirrored = match mirror::verify(&rec.payload, &log_key) {
            Ok(m) => m,
            Err(why) => {
                broken = true;
                let reason = why.to_string();
                alerts.push(ChainAlert {
                    stream: STREAM_REGISTRY.to_owned(),
                    offset: Some(rec.offset),
                    node: None,
                    summary: format!(
                        "invalid issuer signature or format at offset {}",
                        rec.offset
                    ),
                    detail: format!(
                        "Verification stopped at security.registry@{}: {reason}",
                        rec.offset
                    ),
                });
                events.push(RegistryEvent {
                    index: rec.offset,
                    at_ms: fallback_ms,
                    who: "unknown".to_owned(),
                    what: "unverified record".to_owned(),
                    object: format!("{STREAM_REGISTRY}@{}", rec.offset),
                    refused: true,
                    detail: reason.clone(),
                    chain_hash: [0; 32],
                    verification: RecordVerification::InvalidSignature { reason },
                });
                // Per security-log.md: stop verifying the chain at the first bad record.
                break;
            }
        };

        if let Err(chain_break) = chain.push(&mirrored) {
            broken = true;
            let reason = describe_mirror_break(chain_break);
            alerts.push(ChainAlert {
                stream: STREAM_REGISTRY.to_owned(),
                offset: Some(rec.offset),
                node: None,
                summary: format!("broken hash chain at offset {}", rec.offset),
                detail: format!(
                    "Verification stopped at security.registry@{}: {reason}",
                    rec.offset
                ),
            });
            let mut ev = summarize_mirrored(
                &mirrored,
                fallback_ms,
                RecordVerification::BrokenChain { reason },
            );
            ev.refused = true;
            events.push(ev);
            break;
        }

        verified_count = verified_count.saturating_add(1);
        events.push(summarize_mirrored(
            &mirrored,
            fallback_ms,
            ok_verdict.clone(),
        ));
    }

    let head = verify_head(log, &log_key, &chain, now_ms, &mut alerts, &mut broken).await;

    Ok(RegistryRead {
        range,
        key_source: Some(key_source),
        events,
        head,
        verified_count,
        broken,
        alerts,
    })
}

/// Reads and verifies `security.boots` from offset 0, checking `report`
/// certificate L4 validity (when `certs` is populated) and per-node hash-chain
/// continuity across boots.
pub async fn read_boots<L: Log>(
    log: &L,
    certs: &ReportCertRegistry,
) -> Result<BootsRead, ReadError> {
    let stream = StreamRef::named(STREAM_BOOTS);
    let Some(tail) = fast_tail(log, &stream).await? else {
        return Err(ReadError::Unassigned);
    };
    let (oldest, first, records) = read_from_start(log, &stream, tail).await?;
    let range = StreamRange {
        oldest,
        first,
        last: tail.checked_sub(1).filter(|last| *last >= first),
    };
    let mut alerts = Vec::new();
    let mut broken = false;

    if oldest > 0 {
        broken = true;
        alerts.push(ChainAlert {
            stream: STREAM_BOOTS.to_owned(),
            offset: Some(0),
            node: None,
            summary: format!("boot records 0..{} were trimmed", oldest.saturating_sub(1)),
            detail: "Older boot records were trimmed, so per-node hash chains may not link from genesis.".to_owned(),
        });
    }

    let mut chain = BootChain::default();
    let mut events = Vec::with_capacity(records.len());
    let mut verified_count = 0u64;
    let verify_sigs = !certs.is_empty();

    for rec in &records {
        let fallback_ms = rec.timestamp_micros / 1_000;
        let (verified, ok_verdict) = if verify_sigs {
            match boot_report::verify_with_registry(&rec.payload, certs) {
                Ok(v) => (v, RecordVerification::Verified),
                Err(invalid) => {
                    broken = true;
                    let reason = invalid.to_string();
                    let decoded = boot_report::decode_unverified(&rec.payload).ok();
                    let node = decoded
                        .as_ref()
                        .map_or_else(|| "unknown".to_owned(), |d| d.record.node.clone());
                    alerts.push(ChainAlert {
                        stream: STREAM_BOOTS.to_owned(),
                        offset: Some(rec.offset),
                        node: Some(node.clone()),
                        summary: format!("boot record for {node} failed L4 verification"),
                        detail: format!("security.boots@{}: {reason}", rec.offset),
                    });
                    events.push(match decoded {
                        Some(d) => BootEvent {
                            offset: rec.offset,
                            at_ms: d.record.time_ms,
                            node: d.record.node,
                            incarnation: d.record.incarnation,
                            boot_id: d.record.boot_id,
                            image_version: d.record.image_version,
                            uki_sha256: d.record.uki_sha256,
                            filter_count: d.record.filters.len(),
                            privilege: d.record.privilege,
                            link: None,
                            detail: format!("signature/cert check failed: {reason}"),
                            verification: RecordVerification::InvalidSignature { reason },
                        },
                        None => BootEvent {
                            offset: rec.offset,
                            at_ms: fallback_ms,
                            node,
                            incarnation: [0; 16],
                            boot_id: [0; 16],
                            image_version: String::new(),
                            uki_sha256: [0; 32],
                            filter_count: 0,
                            privilege: PrivilegeState {
                                no_root_outside_kthreads: false,
                                pid1_kept_caps: 0,
                                securebits: 0,
                                ptrace_scope: 0,
                            },
                            link: None,
                            detail: reason.clone(),
                            verification: RecordVerification::InvalidSignature { reason },
                        },
                    });
                    continue;
                }
            }
        } else {
            match boot_report::decode_unverified(&rec.payload) {
                Ok(v) => (v, RecordVerification::Unpinned),
                Err(invalid) => {
                    broken = true;
                    let reason = invalid.to_string();
                    alerts.push(ChainAlert {
                        stream: STREAM_BOOTS.to_owned(),
                        offset: Some(rec.offset),
                        node: None,
                        summary: format!("malformed boot record at offset {}", rec.offset),
                        detail: format!("security.boots@{}: {reason}", rec.offset),
                    });
                    events.push(BootEvent {
                        offset: rec.offset,
                        at_ms: fallback_ms,
                        node: "unknown".to_owned(),
                        incarnation: [0; 16],
                        boot_id: [0; 16],
                        image_version: String::new(),
                        uki_sha256: [0; 32],
                        filter_count: 0,
                        privilege: PrivilegeState {
                            no_root_outside_kthreads: false,
                            pid1_kept_caps: 0,
                            securebits: 0,
                            ptrace_scope: 0,
                        },
                        link: None,
                        detail: reason.clone(),
                        verification: RecordVerification::InvalidSignature { reason },
                    });
                    continue;
                }
            }
        };

        match chain.push(&verified) {
            Ok(link) => {
                verified_count = verified_count.saturating_add(1);
                let detail = format_boot_detail(&verified.record, Some(link));
                events.push(BootEvent {
                    offset: rec.offset,
                    at_ms: verified.record.time_ms,
                    node: verified.record.node,
                    incarnation: verified.record.incarnation,
                    boot_id: verified.record.boot_id,
                    image_version: verified.record.image_version,
                    uki_sha256: verified.record.uki_sha256,
                    filter_count: verified.record.filters.len(),
                    privilege: verified.record.privilege,
                    link: Some(link),
                    detail,
                    verification: ok_verdict,
                });
            }
            Err(boot_break) => {
                broken = true;
                let reason = boot_break.to_string();
                let node = verified.record.node.clone();
                alerts.push(ChainAlert {
                    stream: STREAM_BOOTS.to_owned(),
                    offset: Some(rec.offset),
                    node: Some(node.clone()),
                    summary: format!("broken boot hash chain for {node}"),
                    detail: format!("security.boots@{}: {reason}", rec.offset),
                });
                events.push(BootEvent {
                    offset: rec.offset,
                    at_ms: verified.record.time_ms,
                    node,
                    incarnation: verified.record.incarnation,
                    boot_id: verified.record.boot_id,
                    image_version: verified.record.image_version,
                    uki_sha256: verified.record.uki_sha256,
                    filter_count: verified.record.filters.len(),
                    privilege: verified.record.privilege,
                    link: None,
                    detail: reason.clone(),
                    verification: RecordVerification::BrokenChain { reason },
                });
            }
        }
    }

    Ok(BootsRead {
        range,
        events,
        verified_count,
        broken,
        alerts,
    })
}

/// Reads both `security.registry` (+ `security.head`) and `security.boots` in parallel.
pub async fn read_security<L: Log>(
    log: &L,
    pinned_key: Option<[u8; SPKI_LEN]>,
    certs: &ReportCertRegistry,
    now_ms: u64,
) -> SecurityAudit {
    let (registry, boots) = tokio::join!(
        read_registry(log, pinned_key, now_ms),
        read_boots(log, certs),
    );
    SecurityAudit { registry, boots }
}

/// Connects once to Felix, reads `sys.intake` requests in the user's namespace,
/// and reads `security.registry`, `security.head`, and `security.boots` in
/// namespace `security` over the same connection in parallel.
pub async fn read_audit_once(
    conn: &Conn,
    most_requests: u64,
    pinned_key: Option<[u8; SPKI_LEN]>,
    certs: &ReportCertRegistry,
    now_ms: u64,
    within: Duration,
) -> Result<(ReadBack, SecurityAudit), ReadError> {
    let log = once::connect(conn, within)
        .await
        .map_err(ReadError::Failed)?;
    let sec_log = log.beside(SECURITY_NAMESPACE);
    let sec_within = within.min(Duration::from_secs(2));
    let (intake, security) = tokio::join!(
        requests::read_back(&log, most_requests),
        tokio::time::timeout(
            sec_within,
            read_security(&sec_log, pinned_key, certs, now_ms),
        ),
    );
    let intake = intake?;
    let security = security.unwrap_or(SecurityAudit {
        registry: Err(ReadError::Unassigned),
        boots: Err(ReadError::Unassigned),
    });
    Ok((intake, security))
}

async fn fast_tail<L: Log>(log: &L, stream: &StreamRef) -> Result<Option<u64>, ReadError> {
    match log.tail(stream).await {
        Ok(tail) => Ok(Some(tail)),
        Err(ReadError::NoStream | ReadError::Unassigned) => Ok(None),
        Err(error) => Err(error),
    }
}

async fn read_from_start<L: Log>(
    log: &L,
    stream: &StreamRef,
    tail: u64,
) -> Result<(u64, u64, Vec<Rec>), ReadError> {
    if tail == 0 {
        return Ok((0, 0, Vec::new()));
    }
    match read(log, stream, 0, tail).await {
        Ok(records) => Ok((0, 0, records)),
        Err(ReadError::Trimmed { oldest }) => {
            let records = read(log, stream, oldest, tail).await?;
            Ok((oldest, oldest, records))
        }
        Err(e) => Err(e),
    }
}

async fn verify_head<L: Log>(
    log: &L,
    log_key: &[u8; SPKI_LEN],
    chain: &Chain,
    now_ms: u64,
    alerts: &mut Vec<ChainAlert>,
    broken: &mut bool,
) -> HeadStatus {
    let head_stream = StreamRef::named(STREAM_HEAD);
    let tail = match fast_tail(log, &head_stream).await {
        Ok(Some(t)) if t > 0 => t,
        _ => return HeadStatus::Absent,
    };
    let last_offset = tail.saturating_sub(1);
    let records = match read(log, &head_stream, last_offset, tail).await {
        Ok(r) => r,
        Err(_) => return HeadStatus::Absent,
    };
    let Some(latest) = records.last() else {
        return HeadStatus::Absent;
    };
    let head = match Head::verify(&latest.payload, log_key) {
        Ok(h) => h,
        Err(why) => {
            *broken = true;
            let reason = why.to_string();
            alerts.push(ChainAlert {
                stream: STREAM_HEAD.to_owned(),
                offset: Some(latest.offset),
                node: None,
                summary: "signed head failed verification".to_owned(),
                detail: format!("security.head@{}: {reason}", latest.offset),
            });
            return HeadStatus::Invalid { reason };
        }
    };
    match chain.against(&head, now_ms) {
        Behind::Current => HeadStatus::Current {
            issuer: head.issuer,
            index: head.index,
            time_ms: head.time,
        },
        Behind::StaleHead => {
            let age_ms = now_ms.saturating_sub(head.time);
            alerts.push(ChainAlert {
                stream: STREAM_HEAD.to_owned(),
                offset: Some(latest.offset),
                node: None,
                summary: format!(
                    "security.head is stale ({} s old)",
                    age_ms / 1_000
                ),
                detail: format!(
                    "Issuer {} head at index {} is older than 3 minutes; nl-security-relay may have stopped.",
                    head.issuer, head.index
                ),
            });
            HeadStatus::Stale {
                issuer: head.issuer,
                index: head.index,
                time_ms: head.time,
                age_ms,
            }
        }
        Behind::Missing(missing) => {
            alerts.push(ChainAlert {
                stream: STREAM_HEAD.to_owned(),
                offset: Some(latest.offset),
                node: None,
                summary: format!("security.registry is missing {missing} entries named by head"),
                detail: format!(
                    "Issuer {} signed head at index {}, ahead of verified chain next={}.",
                    head.issuer,
                    head.index,
                    chain.next()
                ),
            });
            HeadStatus::Missing {
                issuer: head.issuer,
                head_index: head.index,
                missing,
                time_ms: head.time,
            }
        }
        Behind::Forked => {
            *broken = true;
            alerts.push(ChainAlert {
                stream: STREAM_HEAD.to_owned(),
                offset: Some(latest.offset),
                node: None,
                summary: "FORK DETECTED: signed head disagrees with security.registry".to_owned(),
                detail: format!(
                    "Issuer {} signed head at index {} has a different chain hash than security.registry.",
                    head.issuer, head.index
                ),
            });
            HeadStatus::Forked {
                issuer: head.issuer,
                head_index: head.index,
                time_ms: head.time,
            }
        }
        Behind::FutureHead => {
            alerts.push(ChainAlert {
                stream: STREAM_HEAD.to_owned(),
                offset: Some(latest.offset),
                node: None,
                summary: "security.head timestamp is ahead of local clock".to_owned(),
                detail: format!(
                    "Issuer {} signed head at {} ms is more than 60 s ahead of local time {} ms.",
                    head.issuer, head.time, now_ms
                ),
            });
            HeadStatus::Future {
                issuer: head.issuer,
                head_index: head.index,
                time_ms: head.time,
            }
        }
    }
}

/// Extracts `Start.log_key` from mirror record 0 when no pinned key was supplied.
fn extract_start_log_key(mirror_bytes: &[u8]) -> Option<[u8; SPKI_LEN]> {
    let outer = records::split(mirror_bytes, 8, &[]).ok()?;
    let entry_bytes = outer.iter().find(|r| r.tag == 3)?.content;
    let entry = Entry::decode(entry_bytes).ok()?;
    match entry {
        Entry::Start(start) => start.log_key,
        _ => None,
    }
}

fn describe_mirror_break(b: Break) -> String {
    match b {
        Break::Index { expected, found } => {
            format!("expected registry index {expected}, found {found}")
        }
        Break::Link(index) => {
            format!("record {index} previous hash does not match prior chain hash")
        }
    }
}

fn format_boot_detail(
    rec: &nl_security_relay::boot_report::BootRecord,
    link: Option<BootLink>,
) -> String {
    let link_word = match link {
        Some(BootLink::Genesis) => "genesis",
        Some(BootLink::Chained) => "chained",
        Some(BootLink::Rejoined) => "rejoined",
        Some(BootLink::Duplicate) => "duplicate",
        None => "unlinked",
    };
    let priv_word = if rec.privilege.no_root_outside_kthreads && rec.privilege.pid1_kept_caps == 0 {
        "privilege drop ok"
    } else {
        "privilege state non-minimal"
    };
    format!(
        "image {} · uki {} · {} filters · {} · ptrace={} · {}",
        rec.image_version,
        short_hex(&rec.uki_sha256, 6),
        rec.filters.len(),
        priv_word,
        rec.privilege.ptrace_scope,
        link_word
    )
}

fn summarize_mirrored(
    mirrored: &Mirrored,
    fallback_ms: u64,
    verification: RecordVerification,
) -> RegistryEvent {
    if mirrored.removed.is_empty()
        && let Ok(entry) = Entry::decode(&mirrored.entry)
    {
        return summarize_entry(mirrored.index, mirrored.chain, &entry, verification);
    }
    summarize_redacted(mirrored, fallback_ms, verification)
}

fn summarize_entry(
    index: u64,
    chain_hash: Hash,
    entry: &Entry,
    verification: RecordVerification,
) -> RegistryEvent {
    let (at_ms, who, what, object, refused, detail) = match entry {
        Entry::Start(s) => (
            s.time,
            "issuer".to_owned(),
            "provision registry".to_owned(),
            s.issuer.clone(),
            false,
            format!("broker {} · control plane {}", s.broker, s.control_plane),
        ),
        Entry::TokenMade(t) => (
            t.time,
            t.operator.clone(),
            "issue join token".to_owned(),
            format!("{} ({})", t.node, t.role.name()),
            false,
            format!("token {} · expires {}", short_hex(&t.token, 6), t.expiry),
        ),
        Entry::TokenRevoked {
            token,
            operator,
            time,
        } => (
            *time,
            operator.clone(),
            "revoke join token".to_owned(),
            short_hex(token, 8),
            true,
            "token revoked".to_owned(),
        ),
        Entry::Held {
            token, keys, time, ..
        } => (
            *time,
            "issuer".to_owned(),
            "hold core join".to_owned(),
            short_hex(token, 8),
            false,
            format!("{} keys waiting for operator approval", keys.len()),
        ),
        Entry::Blocked { token, time } => (
            *time,
            "issuer".to_owned(),
            "block core join".to_owned(),
            short_hex(token, 8),
            true,
            "second key set reached held core token".to_owned(),
        ),
        Entry::Approved {
            token,
            operator,
            time,
            ..
        } => (
            *time,
            operator.clone(),
            "approve core join".to_owned(),
            short_hex(token, 8),
            false,
            "core join fingerprint approved".to_owned(),
        ),
        Entry::Joined(j) => (
            j.time,
            j.node.clone(),
            "join cluster".to_owned(),
            format!("{} ({})", j.node, j.role.name()),
            false,
            format!(
                "incarnation {} · {} certs{}",
                short_hex(&j.incarnation, 6),
                j.certs.len(),
                if j.attested.is_some() {
                    " · TPM attested"
                } else {
                    ""
                }
            ),
        ),
        Entry::Renewed(r) => (
            r.time,
            r.node.clone(),
            "renew certificates".to_owned(),
            r.node.clone(),
            false,
            format!("{} certs renewed", r.certs.len()),
        ),
        Entry::NodeRevoked {
            node,
            operator,
            time,
        } => (
            *time,
            operator.clone(),
            "revoke node".to_owned(),
            node.clone(),
            true,
            "node certificates revoked".to_owned(),
        ),
        Entry::SerialRefused {
            serial,
            operator,
            time,
        } => (
            *time,
            operator.clone(),
            "refuse certificate serial".to_owned(),
            short_hex(serial, 8),
            true,
            "serial refused".to_owned(),
        ),
        Entry::RaftToken {
            node,
            incarnation,
            operator,
            time,
            ..
        } => (
            *time,
            operator.clone(),
            "store raft token".to_owned(),
            node.clone(),
            false,
            format!("incarnation {}", short_hex(incarnation, 6)),
        ),
        Entry::Operators {
            change,
            operator,
            time,
        } => {
            let (what, obj) = match change {
                OperatorChange::List(_) => ("update operator list", "operators".to_owned()),
                OperatorChange::Removed(name) => ("remove operator", name.clone()),
            };
            (
                *time,
                operator.clone(),
                what.to_owned(),
                obj,
                false,
                "operator list updated".to_owned(),
            )
        }
        Entry::KeyActive {
            key,
            operator,
            time,
        } => (
            *time,
            operator.clone(),
            "activate assertion key".to_owned(),
            short_hex(key, 8),
            false,
            "assertion signing key activated".to_owned(),
        ),
        Entry::Intermediate {
            ca,
            stage,
            operator,
            time,
            ..
        } => (
            *time,
            operator.clone(),
            format!("intermediate {stage:?}").to_lowercase(),
            format!("{ca:?}"),
            false,
            format!("CA {ca:?} intermediate stage {stage:?}"),
        ),
        Entry::BreakGlass { operator, time, .. } => (
            *time,
            operator.clone(),
            "open break-glass window".to_owned(),
            "issuer".to_owned(),
            true,
            "root-signed break-glass authorization".to_owned(),
        ),
        Entry::Alert {
            kind,
            subject,
            time,
        } => (
            *time,
            "issuer".to_owned(),
            format!("alert: {}", alert_name(*kind)),
            std::str::from_utf8(subject).map_or_else(|_| short_hex(subject, 8), str::to_owned),
            true,
            format!("issuer security alert ({})", alert_name(*kind)),
        ),
        Entry::ImageAllowed {
            uki,
            name,
            operator,
            time,
            ..
        } => (
            *time,
            operator.clone(),
            "allow image".to_owned(),
            name.clone(),
            false,
            format!("uki {}", short_hex(uki, 8)),
        ),
        Entry::ImageRemoved {
            uki,
            operator,
            time,
        } => (
            *time,
            operator.clone(),
            "remove allowed image".to_owned(),
            short_hex(uki, 8),
            true,
            "image removed from allowlist".to_owned(),
        ),
        Entry::AttestationFailed { token, check, time } => (
            *time,
            "issuer".to_owned(),
            "attestation failed".to_owned(),
            short_hex(token, 8),
            true,
            format!("attested join failed check {check}"),
        ),
        Entry::Formed {
            members,
            operator,
            time,
        } => (
            *time,
            operator.clone(),
            "form cluster".to_owned(),
            format!("{} core founders", members.len()),
            false,
            members
                .iter()
                .map(|m| m.node.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
    };
    RegistryEvent {
        index,
        at_ms,
        who,
        what,
        object,
        refused,
        detail,
        chain_hash,
        verification,
    }
}

/// Decodes redacted mirror entries (`TokenMade` without tag 3, `RaftToken` without tag 4).
fn summarize_redacted(
    mirrored: &Mirrored,
    fallback_ms: u64,
    verification: RecordVerification,
) -> RegistryEvent {
    let fields = records::split(&mirrored.entry, 11, &[2, 3, 6]).unwrap_or_default();
    let field = |tag: u16| fields.iter().find(|r| r.tag == tag).map(|r| r.content);
    let kind = field(1).and_then(|b| b.first().copied()).unwrap_or(0);
    let u64_of = |tag: u16| {
        field(tag)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_be_bytes)
    };
    let str_of = |tag: u16| {
        field(tag)
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_owned)
    };

    match kind {
        // TokenMade (tag 3 secret_hash redacted per L2).
        2 => {
            let token = field(2).map_or_else(|| "?".to_owned(), |b| short_hex(b, 6));
            let role = str_of(4).unwrap_or_else(|| "unknown".to_owned());
            let node = str_of(5).unwrap_or_else(|| "unknown".to_owned());
            let operator = str_of(8).unwrap_or_else(|| "operator".to_owned());
            let at_ms = u64_of(9).unwrap_or(fallback_ms);
            RegistryEvent {
                index: mirrored.index,
                at_ms,
                who: operator,
                what: "issue join token".to_owned(),
                object: format!("{node} ({role})"),
                refused: false,
                detail: format!("token {token} · secret hash redacted (L2)"),
                chain_hash: mirrored.chain,
                verification,
            }
        }
        // RaftToken (tag 4 ciphertext redacted per L2).
        11 => {
            let node = str_of(2).unwrap_or_else(|| "unknown".to_owned());
            let incarnation = field(3).map_or_else(|| "?".to_owned(), |b| short_hex(b, 6));
            let operator = str_of(5).unwrap_or_else(|| "operator".to_owned());
            let at_ms = u64_of(6).unwrap_or(fallback_ms);
            RegistryEvent {
                index: mirrored.index,
                at_ms,
                who: operator,
                what: "store raft token".to_owned(),
                object: node,
                refused: false,
                detail: format!("incarnation {incarnation} · ciphertext redacted (L2)"),
                chain_hash: mirrored.chain,
                verification,
            }
        }
        _ => RegistryEvent {
            index: mirrored.index,
            at_ms: fallback_ms,
            who: "issuer".to_owned(),
            what: format!("registry entry type {kind}"),
            object: format!("{STREAM_REGISTRY}@{}", mirrored.index),
            refused: false,
            detail: format!("redacted tags {:?}", mirrored.removed),
            chain_hash: mirrored.chain,
            verification,
        },
    }
}

fn alert_name(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::TokenReuse => "token reuse",
        AlertKind::WrongSecret => "wrong secret",
        AlertKind::TokenBlocked => "token blocked",
        AlertKind::SerialSuperseded => "serial superseded",
        AlertKind::SerialRefused => "serial refused",
        AlertKind::Assertions => "assertion burst",
        AlertKind::IntermediateExpiry => "intermediate expiring",
        AlertKind::OperatorsExpiry => "operator list expiring",
        AlertKind::RegistryTorn => "registry torn",
        AlertKind::BreakGlass => "break-glass",
        AlertKind::Attestation => "attestation failed",
        AlertKind::EkMismatch => "EK mismatch",
    }
}

fn short_hex(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take.saturating_mul(2));
    for b in bytes.iter().take(take) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests;
