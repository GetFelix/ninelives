//! The Audit page's read of a cluster: the requests on `sys.intake` and
//! admission's answers. In the desktop build only.

use std::time::Duration;

use ninelives_reader::requests::{ReadBack, read_back_once};
use ninelives_reader::walk::ReadError;
use ninelives_reader::{conn, names};

use crate::audit::{self, LAST, Read, Source, Timeline};
use crate::connect::Form;
use crate::follow::{clean, entry, now};

/// For the whole read.
const WITHIN: Duration = Duration::from_secs(60);

/// Connects as the form says, and reads the latest requests.
pub(crate) async fn timeline(form: &Form, tenant: String) -> Result<Timeline, String> {
    let conn =
        crate::live::conn(form).map_err(|_| "The connection's settings changed.".to_string())?;
    let token = conn::read_token(&conn.token_file).ok();
    let subject = token.and_then(|t| names::principal(&t));
    let found = read_back_once(&conn, LAST, WITHIN).await.map_err(why)?;
    Ok(taken(found, subject, now(), tenant))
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

fn taken(found: ReadBack, subject: Option<String>, at_ms: u64, tenant: String) -> Timeline {
    let read = Read {
        source: Source::Intake,
        // Stream offsets start at 0.
        wanted: 0,
        oldest: found.oldest,
        first: found.from,
        last: found.last(),
    };
    Timeline {
        reads: vec![read],
        entries: audit::merge(found.asked.into_iter().map(entry).collect()),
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
        let t = taken(found, Some("lee@acme".to_string()), 7, "acme".to_string());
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
        let t = taken(found, None, 7, "acme".to_string());
        assert_eq!(t.reads[0].gap(), Some((0, 3)));
        assert_eq!(t.reads[0].unread(), Some((4, 8)));
        assert_eq!(t.reads[0].last, None);
        assert_eq!(t.by, "not known (the token names no subject)");
    }
}
