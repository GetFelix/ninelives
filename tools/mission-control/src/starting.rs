//! Starts an entry on a cluster, as the person using the app. In the desktop
//! build only, and the only file that names `ninelives-start`'s writes (I2).
//!
//! It never uploads a module: a cluster without it says so, and
//! `fx library start --module` puts it there.

use std::time::Duration;

use dioxus::prelude::*;
use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_start::{NotStarted, Reason, Settled, Start, Started, Stopped};
use nl_library::Entry;
use nl_library::start::Given;
use sha2::{Digest, Sha256};

use crate::connect;
use crate::follow::cut;
use crate::library;
use crate::library::form::Form;
use crate::start::{Ask, Look, Reads, Sent};

/// How long to wait for admission's answer.
const WAIT: Duration = Duration::from_secs(30);
/// The pause in typing after which the cluster is asked, and how many of them
/// pass before it is asked again.
const PAUSE: Duration = Duration::from_millis(400);
const PAUSES: u32 = 25;
/// The most characters shown of why a start stopped. Longer than a record's:
/// it says what to look for before trying again.
const MOST: usize = 1200;

/// Keeps `look` to what the cluster says of `filled`, until the page goes.
pub(crate) async fn follow(
    on: connect::Form,
    entry: Entry,
    filled: Signal<Form>,
    mut look: Signal<Look>,
) {
    let Ok(conn) = crate::live::conn(&on) else {
        return;
    };
    let mut felix = None;
    let mut asked = None;
    let mut left = 0u32;
    loop {
        // Only the name and the streams are the cluster's to check.
        let now = {
            let form = filled.peek();
            (form.app.clone(), form.streams.clone())
        };
        if asked.as_ref() != Some(&now) {
            asked = Some(now);
            left = 0;
            look.set(Look::Looking);
        } else if left == 0 {
            let form = filled.peek().clone();
            let found = once(&conn, &mut felix, &entry, &form).await;
            // An answer about what the form no longer says is no answer.
            let same = {
                let form = filled.peek();
                asked == Some((form.app.clone(), form.streams.clone()))
            };
            if same {
                if *look.peek() != found {
                    look.set(found);
                }
                left = PAUSES;
            }
        } else {
            left = left.saturating_sub(1);
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// One look, over `felix` when it is connected.
async fn once(conn: &Conn, felix: &mut Option<Felix>, entry: &Entry, form: &Form) -> Look {
    let reader = match felix.take() {
        Some(reader) => reader,
        None => match Felix::connect(conn).await {
            Ok(reader) => reader,
            Err(why) => return Look::Failed(sentence(&format!("{why:#}"))),
        },
    };
    let given = given(entry, form);
    let manifest = manifest(entry);
    let start = start(entry, form, &given, &manifest);
    match ninelives_start::ready(&reader, &start, None).await {
        Ok(ready) => {
            *felix = Some(reader);
            Look::Found {
                missing: said(&ready.reasons),
                unchecked: ready.unchecked.iter().map(|u| sentence(u)).collect(),
            }
        }
        // The next look connects again.
        Err(why) => Look::Failed(sentence(&format!("{why:#}"))),
    }
}

/// Asks for the start, over a connection of its own.
pub(crate) async fn send(on: connect::Form, ask: Ask) -> Sent {
    let Ok(conn) = crate::live::conn(&on) else {
        return Sent::NotSent("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Sent::NotSent(sentence(&format!("{why:#}"))),
    };
    let given = given(&ask.entry, &ask.form);
    let manifest = manifest(&ask.entry);
    let start = start(&ask.entry, &ask.form, &given, &manifest);
    answer(ninelives_start::start(&reader, &intake, &start, None, WAIT).await)
}

fn answer(answer: Result<Started, NotStarted>) -> Sent {
    match answer {
        Ok(started) => match started.settled {
            Settled::Accepted { decision, .. } => Sent::Accepted {
                id: started.id,
                reads: started
                    .reads
                    .into_iter()
                    .map(|read| Reads {
                        stream: read.stream,
                        new: read.new,
                    })
                    .collect(),
                output: started.output,
                decision: format!("/proc/admission@{decision}"),
            },
            Settled::Rejected { reason, detail, .. } => Sent::Refused {
                reason: cut(&reason, MOST),
                detail: sentence(&detail),
            },
        },
        Err(NotStarted::NotReady(reasons)) => Sent::NotReady(said(&reasons)),
        // The page checks the form with the same code before it sends.
        Err(NotStarted::Form(problems)) => Sent::NotSent(
            problems
                .iter()
                .map(|p| sentence(&p.to_string()))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        Err(NotStarted::Stopped(stopped)) => match stopped {
            Stopped::Unasked(why) => Sent::NotSent(sentence(&format!("{why:#}"))),
            Stopped::MayHaveAsked { why, .. } => Sent::Maybe(sentence(&format!("{why:#}"))),
            Stopped::Unsettled { why, .. } => Sent::Unsettled(sentence(&format!("{why:#}"))),
        },
    }
}

fn start<'a>(entry: &'a Entry, form: &'a Form, given: &'a Given, manifest: &'a str) -> Start<'a> {
    Start {
        entry,
        manifest,
        app: &form.app,
        given,
        copies: form.copies().unwrap_or(0),
    }
}

/// What was given to the entry's program. One with more is refused.
fn given(entry: &Entry, form: &Form) -> Given {
    let all = form.given(entry, &std::collections::BTreeMap::new());
    all.into_values().next().unwrap_or_default()
}

/// The sha256 of the entry's manifest, which the request names it by.
fn manifest(entry: &Entry) -> String {
    let text = library::source(entry).unwrap_or_default();
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn said(reasons: &[Reason]) -> Vec<String> {
    reasons.iter().map(|r| sentence(&r.to_string())).collect()
}

/// `text`, some of it from the cluster, safe to show and as a sentence.
fn sentence(text: &str) -> String {
    let text = cut(text.trim(), MOST);
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return text;
    };
    let end = if text.ends_with(['.', '?', '!', '…']) {
        ""
    } else {
        "."
    };
    format!("{}{}{end}", first.to_uppercase(), chars.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_reads_as_a_sentence() {
        assert_eq!(sentence("no machine is up"), "No machine is up.");
        assert_eq!(sentence("Is it running?"), "Is it running?");
        assert_eq!(sentence(" a\u{202e}b "), "A\u{fffd}b.");
        assert_eq!(sentence(""), "");
    }

    #[test]
    fn the_manifests_hash_is_of_the_file_in_the_library() {
        for entry in library::sample() {
            let hash = manifest(&entry);
            assert_eq!(hash.len(), 64);
            assert_ne!(hash, format!("{:x}", Sha256::digest(b"")), "{}", entry.id);
        }
    }

    #[test]
    fn an_answer_that_was_lost_is_never_said_to_be_nothing() {
        let lost = || std::io::Error::other("no answer within 5 seconds").into();
        let maybe = Stopped::MayHaveAsked {
            asked_at: 7,
            why: lost(),
        };
        assert!(matches!(
            answer(Err(NotStarted::Stopped(maybe))),
            Sent::Maybe(_)
        ));
        let unsettled = Stopped::Unsettled {
            request: 7,
            why: lost(),
        };
        assert!(matches!(
            answer(Err(NotStarted::Stopped(unsettled))),
            Sent::Unsettled(_)
        ));
        assert!(matches!(
            answer(Err(NotStarted::Stopped(Stopped::Unasked(lost())))),
            Sent::NotSent(_)
        ));
    }

    /// The rest of the app reads. This file is the one that asks, and it asks
    /// for a start and nothing else.
    #[test]
    fn i2_nothing_else_in_the_app_can_write() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut dirs = vec![src];
        let mut seen = 0;
        while let Some(dir) = dirs.pop() {
            for file in std::fs::read_dir(dir).unwrap() {
                let path = file.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") || path.ends_with("src/starting.rs") {
                    continue;
                }
                seen += 1;
                let source = std::fs::read_to_string(&path).unwrap();
                for name in ["ninelives_start", "felix_client", "felix::client("] {
                    assert!(!source.contains(name), "{} names {name}", path.display());
                }
            }
        }
        assert!(seen > 40, "read {seen} files");
        let own = include_str!("starting.rs").split("#[cfg(test)]").next();
        let own = own.unwrap_or_default();
        for name in ["put_module", "publish", "cache_put", "Submitter"] {
            assert!(!own.contains(name), "starting.rs names {name}");
        }
    }
}
