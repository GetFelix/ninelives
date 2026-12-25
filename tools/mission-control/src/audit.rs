//! One audit timeline from the places that record who did what, and the
//! export an auditor takes away (decision 0016).
//!
//! The sources keep their own numbering: the control plane's audit log has
//! gapless sequence numbers and keeps the newest 10,000 (Felix's audit-log
//! page), and NineLives' records are offsets on their streams. An export is
//! only what the person read, so it says which ranges it read from each
//! source and where it knows records are missing.

use sha2::{Digest, Sha256};

/// Where a record comes from.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub(crate) enum Source {
    /// Felix's control-plane audit log: RBAC, tenants, tokens, refusals.
    ControlPlane,
    /// `sys.intake` requests and admission's answers to them.
    Intake,
    /// `sys.nodeops` requests and what `nl-ops` did (0014).
    NodeOps,
    /// `sys.plugins` requests and admission's answers (0015).
    Plugins,
    /// The issuer's Admin log: join tokens, approvals, revocations, and
    /// changes to the trusted plugin publishers (0015).
    Issuer,
}

impl Source {
    pub(crate) const ALL: [Source; 5] = [
        Source::ControlPlane,
        Source::Intake,
        Source::NodeOps,
        Source::Plugins,
        Source::Issuer,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Source::ControlPlane => "control plane",
            Source::Intake => "intake",
            Source::NodeOps => "node ops",
            Source::Plugins => "plugins",
            Source::Issuer => "issuer",
        }
    }

    /// The short id used in an export.
    fn id(self) -> &'static str {
        match self {
            Source::ControlPlane => "felix.audit",
            Source::Intake => "sys.intake",
            Source::NodeOps => "sys.nodeops",
            Source::Plugins => "sys.plugins",
            Source::Issuer => "issuer.admin",
        }
    }
}

/// How a request ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Outcome {
    Done,
    Refused,
    Waiting,
    /// Answered, and the answer was not found or could not be read.
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Unknown,
}

impl Outcome {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Outcome::Done => "done",
            Outcome::Refused => "refused",
            Outcome::Waiting => "waiting",
            Outcome::Unknown => "not known",
        }
    }
}

/// One record, in the shape every source is turned into.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Entry {
    pub(crate) source: Source,
    /// The source's own sequence number or offset.
    pub(crate) seq: u64,
    /// Milliseconds since the epoch, by the recording member's clock.
    pub(crate) at_ms: u64,
    /// Who asked: the Felix subject, or the machine for its own records.
    pub(crate) who: String,
    pub(crate) what: String,
    pub(crate) object: String,
    pub(crate) outcome: Outcome,
    /// Why it was refused, or what was done, in the source's words.
    pub(crate) detail: String,
    /// The record to ask Why about, when there is one.
    pub(crate) why: Option<String>,
}

/// What was read from one source: the records after `after`, up to and
/// including `last`, while the source still kept `oldest` and up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Read {
    pub(crate) source: Source,
    pub(crate) after: u64,
    pub(crate) oldest: u64,
    pub(crate) last: u64,
}

impl Read {
    /// The records known to be missing: trimmed before they were read, as
    /// Felix's `oldest_seq` reports. `None` when nothing is missing.
    pub(crate) fn gap(&self) -> Option<(u64, u64)> {
        let wanted = self.after.checked_add(1)?;
        (wanted < self.oldest).then(|| (wanted, self.oldest.saturating_sub(1)))
    }
}

/// Every source's records in one timeline: by time, then source, then the
/// source's own order, so records from one source never change places.
pub(crate) fn merge(mut entries: Vec<Entry>) -> Vec<Entry> {
    entries.sort_by(|a, b| {
        a.at_ms
            .cmp(&b.at_ms)
            .then(a.source.cmp(&b.source))
            .then(a.seq.cmp(&b.seq))
    });
    entries
}

/// What the Audit page's filter box and chips select.
#[derive(Clone, PartialEq, Debug, Default)]
pub(crate) struct Filter {
    /// Words that must all appear in who, what, object or detail, case
    /// ignored.
    pub(crate) text: String,
    /// Sources to show; empty shows all.
    pub(crate) sources: Vec<Source>,
    pub(crate) refused_only: bool,
}

impl Filter {
    pub(crate) fn keeps(&self, e: &Entry) -> bool {
        if !self.sources.is_empty() && !self.sources.contains(&e.source) {
            return false;
        }
        if self.refused_only && e.outcome != Outcome::Refused {
            return false;
        }
        let hay = format!("{} {} {} {}", e.who, e.what, e.object, e.detail).to_lowercase();
        self.text
            .to_lowercase()
            .split_whitespace()
            .all(|word| hay.contains(word))
    }
}

/// Who took an export, when, and with what filter: the manifest's header.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Taken {
    pub(crate) by: String,
    pub(crate) at_ms: u64,
    pub(crate) tenant: String,
    pub(crate) filter: String,
}

/// An export format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Format {
    /// One JSON object per line: the manifest, then every record.
    JsonLines,
    /// A spreadsheet: manifest lines prefixed `#`, a header, then rows.
    Csv,
}

impl Format {
    pub(crate) fn file_name(self, at_ms: u64) -> String {
        match self {
            Format::JsonLines => format!("ninelives-audit-{at_ms}.jsonl"),
            Format::Csv => format!("ninelives-audit-{at_ms}.csv"),
        }
    }
}

/// The SHA-256 of the records as JSON Lines, without the manifest. A CSV
/// export carries the same digest, so the two exports of one read can be
/// checked against each other and against the cluster later.
pub(crate) fn digest(entries: &[Entry]) -> String {
    let mut hash = Sha256::new();
    for e in entries {
        hash.update(entry_json(e).as_bytes());
        hash.update(b"\n");
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The whole export, manifest first. `entries` are the filtered records in
/// timeline order; `reads` are every source read, filtered or not.
pub(crate) fn export(format: Format, taken: &Taken, reads: &[Read], entries: &[Entry]) -> String {
    let sha = digest(entries);
    match format {
        Format::JsonLines => {
            let mut out = manifest_json(taken, reads, entries.len(), &sha);
            out.push('\n');
            for e in entries {
                out.push_str(&entry_json(e));
                out.push('\n');
            }
            out
        }
        Format::Csv => {
            let mut out = String::new();
            for line in manifest_lines(taken, reads, entries.len(), &sha) {
                out.push_str(&csv_row(&[&format!("# {line}")]));
            }
            out.push_str(&csv_row(&[
                "time_ms", "source", "seq", "who", "what", "object", "outcome", "detail",
            ]));
            for e in entries {
                out.push_str(&csv_row(&[
                    &e.at_ms.to_string(),
                    e.source.id(),
                    &e.seq.to_string(),
                    &e.who,
                    &e.what,
                    &e.object,
                    e.outcome.name(),
                    &e.detail,
                ]));
            }
            out
        }
    }
}

fn manifest_lines(taken: &Taken, reads: &[Read], count: usize, sha: &str) -> Vec<String> {
    let mut lines = vec![
        "NineLives audit export".to_string(),
        format!(
            "taken by {} at {} ms, tenant {}",
            taken.by, taken.at_ms, taken.tenant
        ),
        format!(
            "filter: {}",
            if taken.filter.is_empty() {
                "none"
            } else {
                &taken.filter
            }
        ),
        format!("records: {count}, sha256 {sha}"),
    ];
    for r in reads {
        lines.push(match r.gap() {
            Some((from, to)) => format!(
                "{}: read {}..={}, MISSING {from}..={to} (trimmed before it was read)",
                r.source.id(),
                r.after.saturating_add(1),
                r.last
            ),
            None => format!(
                "{}: read {}..={}, complete",
                r.source.id(),
                r.after.saturating_add(1),
                r.last
            ),
        });
    }
    lines
}

fn manifest_json(taken: &Taken, reads: &[Read], count: usize, sha: &str) -> String {
    let sources: Vec<String> = reads
        .iter()
        .map(|r| {
            let gap = match r.gap() {
                Some((from, to)) => format!("{{\"from\":{from},\"to\":{to}}}"),
                None => "null".to_string(),
            };
            format!(
                "{{\"source\":{},\"after\":{},\"last\":{},\"oldest_kept\":{},\"missing\":{gap}}}",
                json_str(r.source.id()),
                r.after,
                r.last,
                r.oldest
            )
        })
        .collect();
    format!(
        "{{\"manifest\":{{\"kind\":\"ninelives-audit\",\"version\":1,\"taken_by\":{},\"taken_at_ms\":{},\"tenant\":{},\"filter\":{},\"records\":{count},\"sha256\":{},\"sources\":[{}]}}}}",
        json_str(&taken.by),
        taken.at_ms,
        json_str(&taken.tenant),
        json_str(&taken.filter),
        json_str(sha),
        sources.join(",")
    )
}

fn entry_json(e: &Entry) -> String {
    format!(
        "{{\"source\":{},\"seq\":{},\"at_ms\":{},\"who\":{},\"what\":{},\"object\":{},\"outcome\":{},\"detail\":{}}}",
        json_str(e.source.id()),
        e.seq,
        e.at_ms,
        json_str(&e.who),
        json_str(&e.what),
        json_str(&e.object),
        json_str(e.outcome.name()),
        json_str(&e.detail)
    )
}

/// A JSON string literal. Records carry text a hostile workload or caller
/// chose, so every control character is escaped, not only quotes.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Line and paragraph separators break some JavaScript readers.
            '\u{2028}' | '\u{2029}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One CSV row, ending in CRLF (RFC 4180).
fn csv_row(cells: &[&str]) -> String {
    let mut row = cells
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",");
    row.push_str("\r\n");
    row
}

/// A CSV cell a spreadsheet will show as text. A cell a caller wrote that
/// starts with a formula character would run as a formula when the export is
/// opened (OWASP's CSV injection), so it gets a leading `'`; every cell is
/// quoted, with quotes doubled.
fn csv_cell(value: &str) -> String {
    let formula = value
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'));
    let mut out = String::with_capacity(value.len().saturating_add(3));
    out.push('"');
    if formula {
        out.push('\'');
    }
    for c in value.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(source: Source, seq: u64, at_ms: u64, who: &str) -> Entry {
        Entry {
            source,
            seq,
            at_ms,
            who: who.into(),
            what: "POST /v1/tenants/getfelix/rbac/policies".into(),
            object: "tenant:getfelix".into(),
            outcome: Outcome::Done,
            detail: String::new(),
            why: None,
        }
    }

    fn taken() -> Taken {
        Taken {
            by: "gabriel@getfelix".into(),
            at_ms: 1_795_369_947_596,
            tenant: "getfelix".into(),
            filter: String::new(),
        }
    }

    #[test]
    fn merge_orders_by_time_then_source_then_seq() {
        let merged = merge(vec![
            e(Source::Intake, 9, 200, "b"),
            e(Source::ControlPlane, 41, 200, "a"),
            e(Source::Intake, 8, 200, "c"),
            e(Source::Issuer, 1, 100, "d"),
        ]);
        let order: Vec<&str> = merged.iter().map(|x| x.who.as_str()).collect();
        assert_eq!(order, ["d", "a", "c", "b"]);
    }

    #[test]
    fn gaps_are_what_was_trimmed_before_the_read() {
        let r = |after, oldest| Read {
            source: Source::ControlPlane,
            after,
            oldest,
            last: 20_000,
        };
        assert_eq!(r(0, 1).gap(), None);
        assert_eq!(r(5, 3).gap(), None);
        assert_eq!(r(0, 10_001).gap(), Some((1, 10_000)));
        assert_eq!(r(9_999, 10_001).gap(), Some((10_000, 10_000)));
        assert_eq!(r(u64::MAX, 1).gap(), None);
    }

    #[test]
    fn filter() {
        let mut x = e(Source::ControlPlane, 1, 1, "alice");
        x.outcome = Outcome::Refused;
        x.detail = "invalid_token".into();
        let f = |text: &str| Filter {
            text: text.into(),
            ..Filter::default()
        };
        assert!(f("").keeps(&x));
        assert!(f("ALICE rbac").keeps(&x));
        assert!(!f("alice bob").keeps(&x));
        assert!(f("invalid").keeps(&x));
        let only = Filter {
            sources: vec![Source::Intake],
            ..Filter::default()
        };
        assert!(!only.keeps(&x));
        let refused = Filter {
            refused_only: true,
            ..Filter::default()
        };
        assert!(refused.keeps(&x));
        x.outcome = Outcome::Done;
        assert!(!refused.keeps(&x));
    }

    /// I9: formula characters are escaped and cells are quoted.
    #[test]
    fn csv_cells_cannot_run() {
        for bad in ["=1+1", "+SUM(A1)", "-2", "@cmd", "\tx", "\rx"] {
            let cell = csv_cell(bad);
            assert!(cell.starts_with("\"'"), "{bad:?} became {cell:?}");
        }
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("a,b\nc"), "\"a,b\nc\"");
        assert_eq!(csv_cell("ok"), "\"ok\"");
        assert_eq!(csv_cell(""), "\"\"");
    }

    #[test]
    fn json_escapes_controls() {
        assert_eq!(json_str("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(
            json_str("\n\u{1}\u{7f}\u{2028}"),
            "\"\\n\\u0001\\u007f\\u2028\""
        );
        assert_eq!(json_str("é"), "\"é\"");
    }

    #[test]
    fn export_leads_with_a_manifest_that_names_the_gap() {
        let entries = merge(vec![
            e(Source::ControlPlane, 10_001, 5, "a"),
            e(Source::Intake, 1_043, 6, "b"),
        ]);
        let reads = [
            Read {
                source: Source::ControlPlane,
                after: 0,
                oldest: 10_001,
                last: 10_001,
            },
            Read {
                source: Source::Intake,
                after: 1_042,
                oldest: 0,
                last: 1_043,
            },
        ];
        let jsonl = export(Format::JsonLines, &taken(), &reads, &entries);
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("{\"manifest\":{\"kind\":\"ninelives-audit\""));
        assert!(lines[0].contains("\"missing\":{\"from\":1,\"to\":10000}"));
        assert!(lines[0].contains("\"source\":\"sys.intake\",\"after\":1042,\"last\":1043,\"oldest_kept\":0,\"missing\":null"));
        assert!(lines[0].contains(&format!("\"sha256\":\"{}\"", digest(&entries))));
        assert!(lines[1].contains("\"seq\":10001"));

        let csv = export(Format::Csv, &taken(), &reads, &entries);
        assert!(csv.contains(
            "\"# felix.audit: read 1..=10001, MISSING 1..=10000 (trimmed before it was read)\""
        ));
        assert!(csv.contains(&digest(&entries)));
        // Manifest, header and one row per record.
        assert_eq!(
            csv.matches("\r\n").count(),
            4 + reads.len() + 1 + entries.len()
        );
    }

    #[test]
    fn the_digest_covers_every_field() {
        let a = vec![e(Source::Intake, 1, 1, "a")];
        let mut b = a.clone();
        b[0].detail = "changed".into();
        assert_ne!(digest(&a), digest(&b));
        assert_eq!(digest(&a), digest(&a.clone()));
        // Known value for no records: SHA-256 of nothing.
        assert_eq!(
            digest(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
