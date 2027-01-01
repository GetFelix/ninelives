//! The Audit page's read of a cluster: `sys.intake` requests & admission
//! answers, plus verified `security.registry`, `security.head`, and
//! `security.boots` streams (docs/components/security-log.md, slice 5, #269).
//! In the desktop build only.

use std::path::PathBuf;
use std::time::Duration;

use ninelives_reader::requests::ReadBack;
use ninelives_reader::security::{
    BootsRead, HeadStatus, KeySource, RecordVerification, RegistryRead, ReportCertRegistry,
    STREAM_BOOTS, STREAM_REGISTRY, SecurityAudit, read_audit_once, read_log_key_file,
};
use ninelives_reader::walk::ReadError;
use ninelives_reader::{conn, names};

use crate::audit::{
    self, ChainBadge, Entry, LAST, Outcome, Read, Source, StreamIntegrity, Timeline, Verification,
};
use crate::connect::Form;
use crate::follow::{clean, entry, now};

/// For the whole read.
const WITHIN: Duration = Duration::from_secs(60);

/// Connects as the form says, and reads the latest requests and security streams.
pub(crate) async fn timeline(form: &Form, tenant: String) -> Result<Timeline, String> {
    let conn =
        crate::live::conn(form).map_err(|_| "The connection's settings changed.".to_string())?;
    let token = conn::read_token(&conn.token_file).ok();
    let subject = token.and_then(|t| names::principal(&t));
    let pinned_key = std::env::var_os("FX_LOG_KEY_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .and_then(|p| read_log_key_file(&p).ok());
    let certs = ReportCertRegistry::default();
    let at_ms = now();
    let (found, security) = read_audit_once(&conn, LAST, pinned_key, &certs, at_ms, WITHIN)
        .await
        .map_err(why)?;
    Ok(taken(found, Some(security), subject, at_ms, tenant))
}

fn why(error: ReadError) -> String {
    match error {
        ReadError::Refused(_) => "Your token may not read the requests. It needs the grant stream.subscribe on sys.intake and wl.admission.out.".to_string(),
        ReadError::NotReady(why) | ReadError::Failed(why) => {
            format!("Reading the requests failed: {}.", clean(&why))
        }
        ReadError::NoStream | ReadError::Unassigned => {
            "Reading the requests failed: no broker serves their stream right now.".to_string()
        }
        ReadError::Trimmed { .. } | ReadError::NotWritten => {
            "Reading the requests failed: the stream moved while it was read.".to_string()
        }
    }
}

fn map_verification(v: &RecordVerification) -> Verification {
    match v {
        RecordVerification::Verified => Verification::Verified,
        RecordVerification::Unpinned => Verification::Unpinned,
        RecordVerification::BrokenChain { .. } => Verification::BrokenChain,
        RecordVerification::InvalidSignature { .. } => Verification::InvalidSignature,
    }
}

fn registry_integrity(reg: &RegistryRead) -> StreamIntegrity {
    let head_note = match &reg.head {
        HeadStatus::Current { index, .. } => format!("head current at #{index}"),
        HeadStatus::Stale { age_ms, .. } => format!("head stale ({} s old)", age_ms / 1_000),
        HeadStatus::Missing { missing, .. } => format!("head names {missing} missing entries"),
        HeadStatus::Forked { head_index, .. } => format!("FORK at #{head_index}"),
        HeadStatus::Future { .. } => "head timestamp ahead of local clock".to_string(),
        HeadStatus::Invalid { reason } => format!("invalid head: {}", clean(reason)),
        HeadStatus::Absent => "no signed head yet".to_string(),
    };
    let badge = if reg.broken
        || matches!(
            reg.head,
            HeadStatus::Forked { .. } | HeadStatus::Invalid { .. }
        ) {
        ChainBadge::Broken
    } else if matches!(
        reg.head,
        HeadStatus::Stale { .. } | HeadStatus::Missing { .. } | HeadStatus::Future { .. }
    ) {
        ChainBadge::Stale
    } else if reg.key_source == Some(KeySource::Pinned) {
        ChainBadge::Verified
    } else {
        ChainBadge::Unpinned
    };
    let summary = format!("{} verified · {head_note}", reg.verified_count);
    let alerts = reg
        .alerts
        .iter()
        .map(|a| clean(&format!("{}: {}", a.summary, a.detail)))
        .collect();
    StreamIntegrity {
        source: Source::Issuer,
        stream: STREAM_REGISTRY.to_string(),
        badge,
        summary,
        alerts,
    }
}

fn boots_integrity(boots: &BootsRead) -> StreamIntegrity {
    let any_pinned = boots
        .events
        .iter()
        .any(|e| e.verification == RecordVerification::Verified);
    let badge = if boots.broken {
        ChainBadge::Broken
    } else if any_pinned {
        ChainBadge::Verified
    } else {
        ChainBadge::Unpinned
    };
    let summary = if boots.broken {
        format!(
            "{} verified, {} chain/signature alert(s)",
            boots.verified_count,
            boots.alerts.len()
        )
    } else {
        format!("{} boot records verified", boots.verified_count)
    };
    let alerts = boots
        .alerts
        .iter()
        .map(|a| clean(&format!("{}: {}", a.summary, a.detail)))
        .collect();
    StreamIntegrity {
        source: Source::Boots,
        stream: STREAM_BOOTS.to_string(),
        badge,
        summary,
        alerts,
    }
}

fn taken(
    found: ReadBack,
    security: Option<SecurityAudit>,
    subject: Option<String>,
    at_ms: u64,
    tenant: String,
) -> Timeline {
    let mut reads = vec![Read {
        source: Source::Intake,
        // Stream offsets start at 0.
        wanted: 0,
        oldest: found.oldest,
        first: found.from,
        last: found.last(),
    }];
    let mut entries: Vec<Entry> = found.asked.into_iter().map(entry).collect();
    let mut integrity = Vec::new();

    if let Some(sec) = security {
        if let Ok(reg) = sec.registry {
            reads.push(Read {
                source: Source::Issuer,
                wanted: 0,
                oldest: reg.range.oldest,
                first: reg.range.first,
                last: reg.range.last,
            });
            integrity.push(registry_integrity(&reg));
            for ev in reg.events {
                let verification = map_verification(&ev.verification);
                let outcome = if ev.refused || !ev.verification.is_ok() {
                    Outcome::Refused
                } else {
                    Outcome::Done
                };
                entries.push(Entry {
                    source: Source::Issuer,
                    seq: ev.index,
                    at_ms: ev.at_ms,
                    who: clean(&ev.who),
                    what: clean(&ev.what),
                    object: clean(&ev.object),
                    outcome,
                    detail: clean(&ev.detail),
                    why: None,
                    verification: Some(verification),
                });
            }
        }
        if let Ok(boots) = sec.boots {
            reads.push(Read {
                source: Source::Boots,
                wanted: 0,
                oldest: boots.range.oldest,
                first: boots.range.first,
                last: boots.range.last,
            });
            integrity.push(boots_integrity(&boots));
            for ev in boots.events {
                let verification = map_verification(&ev.verification);
                let outcome = if ev.verification.is_ok() {
                    Outcome::Done
                } else {
                    Outcome::Refused
                };
                entries.push(Entry {
                    source: Source::Boots,
                    seq: ev.offset,
                    at_ms: ev.at_ms,
                    who: clean(&ev.node),
                    what: "boot conformance".to_string(),
                    object: clean(&ev.node),
                    outcome,
                    detail: clean(&ev.detail),
                    why: None,
                    verification: Some(verification),
                });
            }
        }
    }

    Timeline {
        reads,
        entries: audit::merge(entries),
        integrity,
        by: subject.map_or_else(
            || "not known (the token names no subject)".to_string(),
            |s| clean(&s),
        ),
        at_ms,
        tenant,
    }
}

#[cfg(test)]
mod tests {
    use ninelives_reader::requests::{Answer, Asked, Change};
    use ninelives_reader::security::{
        BootEvent, BootLink, ChainAlert, PrivilegeState, RegistryEvent, StreamRange,
    };

    use super::*;
    use crate::audit::Outcome;

    fn asked(offset: u64, answer: Answer) -> Asked {
        Asked {
            offset,
            micros: 1_700_000_000_000_000,
            by: Some("sam@acme".to_string()),
            what: Some(("stats".to_string(), Change::Run)),
            answer,
            answered_at: None,
        }
    }

    #[test]
    fn a_read_of_requests_becomes_the_intake_source() {
        let found = ReadBack {
            asked: vec![asked(1, Answer::Unknown), asked(0, Answer::Accepted)],
            from: 0,
            tail: 2,
            oldest: 0,
        };
        let t = taken(
            found,
            None,
            Some("lee@acme".to_string()),
            7,
            "acme".to_string(),
        );
        let seen: Vec<_> = t.entries.iter().map(|e| (e.seq, e.outcome)).collect();
        assert_eq!(seen, [(0, Outcome::Done), (1, Outcome::Unknown)]);
        assert_eq!(t.entries[0].why.as_deref(), Some("/sys/intake@0"));
        assert_eq!((t.by.as_str(), t.at_ms), ("lee@acme", 7));
        let [read] = t.reads[..] else {
            panic!("{:?}", t.reads)
        };
        assert_eq!((read.source, read.last), (Source::Intake, Some(1)));
        assert_eq!((read.gap(), read.unread()), (None, None));
    }

    #[test]
    fn a_read_that_stopped_says_what_it_left() {
        let found = ReadBack {
            asked: Vec::new(),
            from: 9,
            tail: 9,
            oldest: 4,
        };
        let t = taken(found, None, None, 7, "acme".to_string());
        assert_eq!(t.reads[0].gap(), Some((0, 3)));
        assert_eq!(t.reads[0].unread(), Some((4, 8)));
        assert_eq!(t.reads[0].last, None);
        assert_eq!(t.by, "not known (the token names no subject)");
    }

    #[test]
    fn verified_security_streams_surface_badges_and_entries() {
        let found = ReadBack {
            asked: vec![asked(0, Answer::Accepted)],
            from: 0,
            tail: 1,
            oldest: 0,
        };
        let sec = SecurityAudit {
            registry: Ok(RegistryRead {
                range: StreamRange {
                    oldest: 0,
                    first: 0,
                    last: Some(0),
                },
                key_source: Some(KeySource::Pinned),
                events: vec![RegistryEvent {
                    index: 0,
                    at_ms: 1_700_000_000_001,
                    who: "gabriel".to_string(),
                    what: "issue join token".to_string(),
                    object: "worker-1 (worker)".to_string(),
                    refused: false,
                    detail: "secret hash redacted (L2)".to_string(),
                    chain_hash: [1; 32],
                    verification: RecordVerification::Verified,
                }],
                head: HeadStatus::Current {
                    issuer: "issuer.example".to_string(),
                    index: 0,
                    time_ms: 1_700_000_000_001,
                },
                verified_count: 1,
                broken: false,
                alerts: Vec::new(),
            }),
            boots: Ok(BootsRead {
                range: StreamRange {
                    oldest: 0,
                    first: 0,
                    last: Some(0),
                },
                events: vec![BootEvent {
                    offset: 0,
                    at_ms: 1_700_000_000_002,
                    node: "core-1".to_string(),
                    incarnation: [1; 16],
                    boot_id: [2; 16],
                    image_version: "0.1.0-preview.4".to_string(),
                    uki_sha256: [3; 32],
                    filter_count: 11,
                    privilege: PrivilegeState {
                        no_root_outside_kthreads: true,
                        pid1_kept_caps: 0,
                        securebits: 0x2f,
                        ptrace_scope: 2,
                    },
                    link: Some(BootLink::Genesis),
                    detail: "image 0.1.0-preview.4 · genesis".to_string(),
                    verification: RecordVerification::Verified,
                }],
                verified_count: 1,
                broken: false,
                alerts: Vec::new(),
            }),
        };
        let t = taken(
            found,
            Some(sec),
            Some("auditor".into()),
            10,
            "cluster".into(),
        );
        assert_eq!(t.reads.len(), 3);
        assert_eq!(t.integrity.len(), 2);
        assert_eq!(t.integrity[0].badge, ChainBadge::Verified);
        assert_eq!(t.integrity[1].badge, ChainBadge::Verified);
        assert!(t.integrity[0].alerts.is_empty());
        assert_eq!(
            t.entries
                .iter()
                .filter(|e| e.verification == Some(Verification::Verified))
                .count(),
            2
        );
    }

    #[test]
    fn broken_chain_and_stale_head_surface_alerts() {
        let found = ReadBack {
            asked: Vec::new(),
            from: 0,
            tail: 0,
            oldest: 0,
        };
        let sec = SecurityAudit {
            registry: Ok(RegistryRead {
                range: StreamRange {
                    oldest: 0,
                    first: 0,
                    last: Some(1),
                },
                key_source: Some(KeySource::Pinned),
                events: vec![RegistryEvent {
                    index: 1,
                    at_ms: 1_700_000_000_010,
                    who: "unknown".to_string(),
                    what: "unverified record".to_string(),
                    object: "security.registry@1".to_string(),
                    refused: true,
                    detail: "signature failed".to_string(),
                    chain_hash: [0; 32],
                    verification: RecordVerification::InvalidSignature {
                        reason: "signature failed".to_string(),
                    },
                }],
                head: HeadStatus::Forked {
                    issuer: "issuer.example".to_string(),
                    head_index: 1,
                    time_ms: 1_700_000_000_010,
                },
                verified_count: 0,
                broken: true,
                alerts: vec![ChainAlert {
                    stream: STREAM_REGISTRY.to_string(),
                    offset: Some(1),
                    node: None,
                    summary: "invalid issuer signature at offset 1".to_string(),
                    detail: "signature failed".to_string(),
                }],
            }),
            boots: Err(ReadError::Refused("no grant".to_string())),
        };
        let t = taken(found, Some(sec), None, 20, "cluster".into());
        assert_eq!(t.integrity.len(), 1);
        assert_eq!(t.integrity[0].badge, ChainBadge::Broken);
        assert!(t.integrity[0].badge.is_alert());
        assert_eq!(t.integrity[0].alerts.len(), 1);
        assert_eq!(
            t.entries[0].verification,
            Some(Verification::InvalidSignature)
        );
        assert_eq!(t.entries[0].outcome, Outcome::Refused);
    }
}
