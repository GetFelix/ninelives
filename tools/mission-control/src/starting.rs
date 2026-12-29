//! Starts an entry, stops a program and says how often data should reach one,
//! on a cluster and as the person using the app. In the desktop build only. With src/running.rs, the only file that
//! names `ninelives-start` (I2).
//!
//! It never uploads an entry's module: a cluster without it says so, and
//! `fx library start --module` puts it there.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::pin::pin;
use std::time::Duration;

use dioxus::prelude::*;
use ninelives_reader::conn::Conn;
use ninelives_reader::expect::Pace;
use ninelives_reader::felix::Felix;
use ninelives_start::stop::Answer;
use ninelives_start::{NotStarted, Reason, Settled, Start, Started, Stopped};
use nl_library::Entry;
use nl_library::start::Given;
use sha2::{Digest, Sha256};

use crate::connect;
use crate::follow::cut;
use crate::inputs::Change;
use crate::library;
use crate::library::form::Form;
use crate::start::{Ask, Halted, Look, Reads, Sent};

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
    // Kept between looks. One that fails or is given up drops it, and the next
    // connects again.
    let felix = RefCell::new(None);
    keep(
        || Checked::of(&filled.peek()),
        || once(&conn, &felix, &entry, filled.peek().clone()),
        |found| {
            if *look.peek() != found {
                look.set(found);
            }
        },
    )
    .await;
}

/// The parts of a form that the cluster's answer depends on.
#[derive(PartialEq)]
struct Checked {
    app: String,
    streams: BTreeMap<String, String>,
    /// Settings need a newer felixd than none.
    set: bool,
    copies: String,
}

impl Checked {
    fn of(form: &Form) -> Checked {
        Checked {
            app: form.app.clone(),
            streams: form.streams.clone(),
            set: form.settings.values().any(|v| !v.trim().is_empty()),
            copies: form.copies.clone(),
        }
    }
}

/// An answer that has a way to say it is not there yet.
pub(crate) trait Waiting {
    fn looking() -> Self;
}

impl Waiting for Look {
    fn looking() -> Look {
        Look::Looking
    }
}

/// Tells `say` what `ask` answers: once `now` has stood still for a pause,
/// and again every few seconds. An answer about what `now` no longer is
/// is given up at once, however slow the cluster is.
pub(crate) async fn keep<K: PartialEq, T: Waiting, F: Future<Output = T>>(
    now: impl Fn() -> K,
    ask: impl Fn() -> F,
    mut say: impl FnMut(T),
) {
    let mut asked = None;
    let mut left = 0u32;
    loop {
        let same = |asked: &Option<K>| asked.as_ref() == Some(&now());
        if !same(&asked) {
            asked = Some(now());
            left = 0;
            say(T::looking());
        } else if left == 0 {
            let mut answer = pin!(ask());
            let found = loop {
                let found = tokio::time::timeout(PAUSE, answer.as_mut()).await;
                if !same(&asked) {
                    break None;
                }
                if let Ok(found) = found {
                    break Some(found);
                }
            };
            if let Some(found) = found {
                say(found);
                left = PAUSES;
            }
            continue;
        } else {
            left = left.saturating_sub(1);
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// One look, over `felix` when it is connected.
async fn once(conn: &Conn, felix: &RefCell<Option<Felix>>, entry: &Entry, form: Form) -> Look {
    let connected = felix.take();
    let reader = match connected {
        Some(reader) => reader,
        None => match Felix::connect(conn).await {
            Ok(reader) => reader,
            Err(why) => return Look::Failed(sentence(&format!("{why:#}"))),
        },
    };
    let given = given(entry, &form);
    let manifest = manifest(entry);
    let start = start(entry, &form, &given, &manifest);
    match ninelives_start::ready(&reader, &start, None).await {
        Ok(ready) => {
            // What the form leaves to the cluster is asked for apart, so that
            // the field says it whatever is typed there.
            let room = ninelives_start::copies(&reader, None).await;
            felix.replace(Some(reader));
            Look::Found {
                missing: said(&ready.reasons),
                unchecked: ready.unchecked.iter().map(|u| sentence(u)).collect(),
                room: room.unchecked.is_none().then_some(room.copies),
            }
        }
        Err(why) => Look::Failed(sentence(&format!("{why:#}"))),
    }
}

/// Asks for the start, over a connection of its own.
pub(crate) async fn send(on: connect::Form, ask: Ask) -> Sent {
    let Ok(conn) = crate::live::conn(&on) else {
        return Sent::Kept("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Sent::Kept(sentence(&format!("{why:#}"))),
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
        Err(NotStarted::Form(problems)) => Sent::Kept(
            problems
                .iter()
                .map(|p| sentence(&p.to_string()))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        Err(NotStarted::Stopped(stopped)) => match stopped {
            Stopped::Unasked(why) => Sent::Kept(sentence(&format!("{why:#}"))),
            Stopped::MayHaveAsked { why, .. } => Sent::Maybe(sentence(&format!("{why:#}"))),
            Stopped::Unsettled { why, .. } => Sent::Unsettled(sentence(&format!("{why:#}"))),
        },
    }
}

/// Asks for program `id` to stop, start again, or be removed, over a connection of its own.
pub(crate) async fn halt(on: connect::Form, action: crate::start::Action, id: String) -> Halted {
    let Ok(conn) = crate::live::conn(&on) else {
        return Halted::Kept("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Halted::Kept(sentence(&format!("{why:#}"))),
    };
    let answer = match action {
        crate::start::Action::Stop => {
            ninelives_start::stop::stop(&reader, &intake, &id, WAIT).await
        }
        crate::start::Action::Start => {
            ninelives_start::stop::start(&reader, &intake, &id, WAIT).await
        }
        crate::start::Action::Remove => {
            ninelives_start::stop::remove(&reader, &intake, &id, WAIT).await
        }
    };
    halted(answer)
}

/// Asks for `change`, over a connection of its own.
pub(crate) async fn expect(on: connect::Form, change: Change) -> Halted {
    let every = change.every.as_deref().map(Pace::read).transpose();
    let (Ok(conn), Ok(every)) = (crate::live::conn(&on), every) else {
        return Halted::Kept("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Halted::Kept(sentence(&format!("{why:#}"))),
    };
    let Change { id, input, .. } = change;
    let asked = ninelives_start::expect::expect(&reader, &intake, &id, input, every, WAIT);
    halted(asked.await)
}

fn halted(answer: Result<Answer, Stopped>) -> Halted {
    let at = |decision: u64| format!("/proc/admission@{decision}");
    match answer {
        Ok(Answer::Already) => Halted::Already,
        Ok(Answer::Asked { settled, .. }) => match settled {
            Settled::Accepted { decision, .. } => Halted::Accepted {
                decision: at(decision),
            },
            Settled::Rejected {
                decision,
                reason,
                detail,
            } => Halted::Refused {
                reason: cut(&reason, MOST),
                detail: sentence(&detail),
                decision: at(decision),
            },
        },
        Err(Stopped::Unasked(why)) => Halted::Kept(sentence(&format!("{why:#}"))),
        Err(Stopped::MayHaveAsked { why, .. }) => Halted::Maybe(sentence(&format!("{why:#}"))),
        Err(Stopped::Unsettled { why, .. }) => Halted::Unsettled(sentence(&format!("{why:#}"))),
    }
}

fn start<'a>(entry: &'a Entry, form: &'a Form, given: &'a Given, manifest: &'a str) -> Start<'a> {
    Start {
        entry,
        manifest,
        app: &form.app,
        given,
        // The page sends no form with a problem.
        copies: form.copies().unwrap_or_default(),
    }
}

/// What was given to the entry's program. One with more is refused.
fn given(entry: &Entry, form: &Form) -> Given {
    let all = form.given(entry, &BTreeMap::new());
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
pub(crate) fn sentence(text: &str) -> String {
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
            Sent::Kept(_)
        ));
    }

    #[test]
    fn every_answer_to_a_stop_is_kept_as_what_it_was() {
        let lost = || std::io::Error::other("no answer within 5 seconds").into();
        let why = "No answer within 5 seconds.".to_string();
        let asked = |settled| {
            halted(Ok(Answer::Asked {
                request: 7,
                settled,
            }))
        };
        assert_eq!(halted(Ok(Answer::Already)), Halted::Already);
        assert_eq!(
            asked(Settled::Accepted {
                decision: 8,
                record: 3,
            }),
            Halted::Accepted {
                decision: "/proc/admission@8".to_string(),
            }
        );
        assert_eq!(
            asked(Settled::Rejected {
                decision: 9,
                reason: "not_owner".to_string(),
                detail: "it is a\u{202e}b's".to_string(),
            }),
            Halted::Refused {
                reason: "not_owner".to_string(),
                detail: "It is a\u{fffd}b's.".to_string(),
                decision: "/proc/admission@9".to_string(),
            }
        );
        assert_eq!(
            halted(Err(Stopped::Unasked(lost()))),
            Halted::Kept(why.clone())
        );
        let maybe = Stopped::MayHaveAsked {
            asked_at: 7,
            why: lost(),
        };
        assert_eq!(halted(Err(maybe)), Halted::Maybe(why.clone()));
        let unsettled = Stopped::Unsettled {
            request: 7,
            why: lost(),
        };
        assert_eq!(halted(Err(unsettled)), Halted::Unsettled(why));
    }

    /// Runs `keep` for `ticks` pauses, on a clock that only it moves. The form
    /// is `typed` from the third pause on; an answer takes `slow` pauses, and
    /// names the form it was asked about.
    fn kept(typed: &'static str, slow: u32, ticks: u32) -> Vec<Look> {
        let clock = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        clock.block_on(async {
            let start = tokio::time::Instant::now();
            let form = || {
                if start.elapsed() < PAUSE.saturating_mul(3) {
                    "first"
                } else {
                    typed
                }
            };
            let said = RefCell::new(Vec::new());
            let ask = || {
                let about = form();
                async move {
                    tokio::time::sleep(PAUSE.saturating_mul(slow)).await;
                    Look::Failed(about.to_string())
                }
            };
            let forever = keep(form, ask, |look| said.borrow_mut().push(look));
            let _ = tokio::time::timeout(PAUSE.saturating_mul(ticks), forever).await;
            said.into_inner()
        })
    }

    #[test]
    fn an_answer_for_an_old_form_is_given_up_and_never_said() {
        // The first look would answer after 100 pauses. The form changes at the
        // third, and what is said next is about the new one.
        let said = kept("second", 100, 110);
        let second = Look::Failed("second".to_string());
        assert_eq!(said, [Look::Looking, Look::Looking, second]);
    }

    #[test]
    fn a_form_that_stands_still_is_looked_at_again() {
        let first = Look::Failed("first".to_string());
        assert_eq!(kept("first", 0, 10), [Look::Looking, first.clone()]);
        let again = kept("first", 0, PAUSES.saturating_mul(2));
        assert_eq!(again, [Look::Looking, first.clone(), first]);
    }

    /// What can lead to a write. The reader hands out its client in this
    /// build, because ninelives-start needs it to.
    const REACHES: [&str; 5] = [
        "ninelives_start",
        "felix_client",
        "felix::client",
        "felix::{",
        "Felix::over",
    ];

    /// The rest of the app reads. This file asks for a start or a stop, and
    /// running.rs for a run of the person's own module, which `ninelives-start`
    /// uploads. Neither names a write.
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
                let asks = ["src/starting.rs", "src/running.rs"];
                if path.extension().is_none_or(|e| e != "rs")
                    || asks.iter().any(|f| path.ends_with(f))
                {
                    continue;
                }
                seen += 1;
                let source = std::fs::read_to_string(&path).unwrap();
                for name in REACHES {
                    assert!(!source.contains(name), "{} names {name}", path.display());
                }
            }
        }
        assert!(seen > 40, "read {seen} files");
        for (file, source) in [
            ("starting.rs", include_str!("starting.rs")),
            ("running.rs", include_str!("running.rs")),
        ] {
            let own = source.split("#[cfg(test)]").next().unwrap_or_default();
            for name in ["put_module", "publish", "cache_put", "Submitter"] {
                assert!(!own.contains(name), "{file} names {name}");
            }
            for name in REACHES.iter().filter(|n| **n != "ninelives_start") {
                assert!(!own.contains(name), "{file} names {name}");
            }
        }
    }
}
