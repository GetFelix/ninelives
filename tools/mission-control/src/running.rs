//! Checks a module of one's own and asks a cluster to run it, as the person
//! using the app. In the desktop build only. With src/starting.rs, the only
//! file that names `ninelives-start` (I2). The request and the checks against
//! the cluster are `fx run`'s. The module is read and not compiled, so the
//! cluster is the first to run it.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Duration;

use dioxus::prelude::*;
use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_start::run::{self, Ask, Caller, Limits, Stopped, Submitted, Upload};
use ninelives_start::{Module, Settled, contract};

use crate::connect;
use crate::follow::cut;
use crate::run::{Filled, Form, Found, Left, Look, Sent};
use crate::starting::{Waiting, keep, sentence};

/// How long to wait for admission's answer.
const WAIT: Duration = Duration::from_secs(30);
/// The most characters shown of a value from the cluster inside a refusal.
const MOST: usize = 80;

const CALLER: Caller = Caller {
    name: "this page",
    replaces: "which this form would send differently",
    give: "Give each under Module settings",
    escape,
};

fn escape(bytes: &[u8]) -> String {
    cut(&String::from_utf8_lossy(bytes), MOST)
}

impl Waiting for Look {
    fn looking() -> Look {
        Look::Looking
    }
}

/// What the check of a module found.
#[derive(Clone)]
struct Examined {
    /// What to tell of it.
    lines: Vec<String>,
    /// The module and what to ask it with, or why it cannot run.
    fit: Result<Fit, String>,
}

#[derive(Clone)]
struct Fit {
    module: Arc<Module>,
    /// The record level its contract needs.
    reads: u32,
    settings: run::GuestSettings,
}

/// The parts of a form that the check of the module depends on.
#[derive(Clone, PartialEq)]
struct Given {
    bytes: Arc<Vec<u8>>,
    settings: String,
}

fn given(filled: &Filled) -> Option<Given> {
    Some(Given {
        bytes: Arc::clone(&filled.module.as_ref()?.bytes),
        settings: filled.settings.clone(),
    })
}

/// felixd's limits, with what was typed where it is a number.
fn limits(filled: &Filled) -> Limits {
    let mut limits = Limits::default();
    if let Some(fuel) = filled.fuel() {
        limits.fuel_per_call = fuel;
    }
    if let Some(memory) = filled.memory_bytes() {
        limits.max_memory_bytes = memory;
    }
    limits
}

/// Reads the module and holds the settings to its contract.
fn examine(filled: &Filled) -> Examined {
    let mut lines = Vec::new();
    let fit = fit(filled, &mut lines).map_err(|why| sentence(&why));
    Examined { lines, fit }
}

fn fit(filled: &Filled, lines: &mut Vec<String>) -> Result<Fit, String> {
    let Some(file) = &filled.module else {
        return Err("choose a .wasm file".to_string());
    };
    let len = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
    if let Some(why) = run::size_problem(len) {
        return Err(why);
    }
    let contract = contract::read(&file.bytes)
        .map_err(|why| format!("this is not a module felixd runs: {why}"))?;
    lines.push(format!("Workload contract {contract}."));
    let reads = run::contract_reads(contract, &CALLER).map_err(|why| format!("{why:#}"))?;
    lines.push(if contract::takes_settings(contract) {
        "It takes settings.".to_string()
    } else {
        "It takes no settings.".to_string()
    });
    let settings = run::settings(filled.set_lines())?;
    contract::check_settings(contract, &settings)?;
    Ok(Fit {
        module: Arc::new(Module::new(file.bytes.to_vec())),
        reads,
        settings,
    })
}

/// The request's parts, from a form with no problems.
fn ask_of(filled: &Filled, fit: &Fit) -> Result<Ask, String> {
    let mut inputs = Vec::new();
    for path in filled.paths() {
        let stream = run::input_stream(&path).map_err(|why| format!("{path}: {why}"))?;
        inputs.push(stream);
    }
    let id = filled.name.clone();
    let mut ask = Ask::new(id, inputs, fit.settings.clone(), fit.reads, WAIT);
    ask.limits = limits(filled);
    let (Some(snapshot), Ok(copies)) = (filled.snapshot(), filled.copies()) else {
        return Err("a number in the form is not one".to_string());
    };
    ask.snapshot_every = snapshot;
    ask.copies = copies;
    Ok(ask)
}

/// What is kept between looks.
#[derive(Default)]
struct Kept {
    felix: RefCell<Option<Felix>>,
    /// The last check of a module, which the cluster's answers do not change.
    module: RefCell<Option<(Given, Examined)>>,
}

/// Keeps `look` to what is said of `form`, until the page goes.
pub(crate) async fn follow(on: connect::Form, form: Signal<Form>, mut look: Signal<Look>) {
    let Ok(conn) = crate::live::conn(&on) else {
        return;
    };
    let kept = Kept::default();
    keep(
        || form.peek().filled.clone(),
        || once(&conn, &kept, form.peek().filled.clone()),
        |found| {
            if *look.peek() != found {
                look.set(found);
            }
        },
    )
    .await;
}

async fn once(conn: &Conn, kept: &Kept, filled: Filled) -> Look {
    let mut found = Box::new(Found {
        about: filled.clone(),
        ..Found::default()
    });
    let Some(key) = given(&filled) else {
        return Look::Found(found);
    };
    let last = kept.module.borrow().clone();
    let examined = match last.filter(|(of, _)| *of == key) {
        Some((_, examined)) => examined,
        None => {
            let examined = examine(&filled);
            kept.module.replace(Some((key, examined.clone())));
            examined
        }
    };
    found.module = examined.lines;
    let fit = match examined.fit {
        Ok(fit) => fit,
        Err(why) => {
            found.missing.push(why);
            return Look::Found(found);
        }
    };
    if !filled.problems().is_empty() {
        return Look::Found(found);
    }
    let mut ask = match ask_of(&filled, &fit) {
        Ok(ask) => ask,
        Err(why) => {
            found.missing.push(sentence(&why));
            return Look::Found(found);
        }
    };
    found.request = Some(run::shown(&ask, &fit.module));
    let connected = kept.felix.take();
    let reader = match connected {
        Some(reader) => reader,
        None => match Felix::connect(conn).await {
            Ok(reader) => reader,
            Err(why) => return Look::Failed(sentence(&format!("{why:#}"))),
        },
    };
    match run::look(&reader, &ask, &fit.module, &CALLER).await {
        Ok(cluster) => {
            let room = ninelives_start::copies(&reader, None).await;
            found.room = room.unchecked.is_none().then_some(room.copies);
            kept.felix.replace(Some(reader));
            ask.expects = cluster.expects;
            // What is shown is what would be sent.
            ask.copies = Some(cluster.copies);
            found.request = Some(run::shown(&ask, &fit.module));
            found.missing = cluster.reasons.iter().map(|r| sentence(r)).collect();
            found.unchecked = cluster.unchecked.iter().map(|u| sentence(u)).collect();
            found.note = cluster.there.then(|| {
                format!(
                    "The cluster already has a program {}. This asks for it again: a stopped one \
                     runs again, and one that never ran takes what is typed here.",
                    ask.id
                )
            });
            Look::Found(found)
        }
        Err(why) => Look::Failed(sentence(&format!("{why:#}"))),
    }
}

fn kept(why: String) -> Sent {
    Sent::Kept {
        why,
        left: Left::Nothing,
    }
}

/// Checks once more and asks, over a connection of its own.
pub(crate) async fn send(on: connect::Form, filled: Filled) -> Sent {
    let Ok(conn) = crate::live::conn(&on) else {
        return kept("The connection's settings are not complete.".to_string());
    };
    let fit = match examine(&filled).fit {
        Ok(fit) => fit,
        Err(why) => return kept(why),
    };
    let ask = match ask_of(&filled, &fit) {
        Ok(ask) => ask,
        Err(why) => return kept(sentence(&why)),
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return kept(sentence(&format!("{why:#}"))),
    };
    let mut upload = Upload::NotTried;
    let answered = run::run(&reader, &intake, &ask, &fit.module, &CALLER, &mut upload).await;
    answer(answered, upload)
}

/// A refusal before any request, naming the grant when one is missing.
fn refused_early(why: &str, upload: Upload) -> Sent {
    let mut left = match upload {
        Upload::NotTried => Left::Nothing,
        Upload::Tried => Left::Partly,
        Upload::Stored => Left::Module,
    };
    let why = match run::missing_grant(why) {
        Some(grant) => {
            let may = if grant.starts_with("cache.write") {
                // The first write was refused, so none landed.
                left = Left::Nothing;
                "write modules"
            } else {
                "ask for programs"
            };
            format!(
                "Your token may not {may}: that takes the grant {grant}, which an operator gives."
            )
        }
        None => sentence(why),
    };
    Sent::Kept { why, left }
}

fn answer(answer: Result<Submitted, Stopped>, upload: Upload) -> Sent {
    let at = |decision: u64| format!("/proc/admission@{decision}");
    match answer {
        Ok(submitted) => match submitted.settled {
            Settled::Accepted { decision, .. } => Sent::Accepted {
                id: submitted.id,
                decision: at(decision),
                unchecked: submitted.unchecked.iter().map(|u| sentence(u)).collect(),
            },
            Settled::Rejected {
                decision,
                reason,
                detail,
            } => Sent::Refused {
                reason: cut(&reason, MOST),
                detail: sentence(&detail),
                decision: at(decision),
            },
        },
        Err(Stopped::Unasked(why) | Stopped::NoAdmission(why)) => {
            refused_early(&format!("{why:#}"), upload)
        }
        Err(Stopped::MayHaveAsked { why, .. }) => Sent::Maybe(sentence(&format!("{why:#}"))),
        Err(Stopped::Unsettled { why, .. }) => Sent::Unsettled(sentence(&format!("{why:#}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run::Module as File;

    const JOIN: &[u8] = include_bytes!("../../fx/tests/fixtures/components/join.wasm");
    const COUNTER: &[u8] = include_bytes!("../../fx/tests/fixtures/components/counter.wasm");
    const THRESHOLD: &[u8] = include_bytes!("../../fx/tests/fixtures/components/threshold.wasm");

    fn filled(bytes: &[u8]) -> Filled {
        Filled {
            module: Some(File {
                file: "m.wasm".to_string(),
                bytes: Arc::new(bytes.to_vec()),
            }),
            name: "stats".to_string(),
            inputs: "orders".to_string(),
            ..Filled::default()
        }
    }

    fn refused(filled: &Filled) -> String {
        match examine(filled).fit {
            Err(why) => why,
            Ok(_) => String::new(),
        }
    }

    #[test]
    fn a_module_too_large_not_wasm_or_on_an_unsupported_contract_is_refused() {
        assert_eq!(crate::run::MOST_BYTES, run::MOST_BYTES);
        let large = vec![0; usize::try_from(run::MOST_BYTES).unwrap().saturating_add(1)];
        assert!(refused(&filled(&large)).contains("not 1 to"));
        assert!(refused(&filled(b"not wasm")).starts_with("This is not a module felixd runs"));
        let join = examine(&filled(JOIN));
        assert!(join.lines.first().unwrap().contains("0.6.0"));
        let why = join.fit.err().unwrap();
        assert!(why.contains("this page gives none"), "{why}");
    }

    #[test]
    fn settings_are_held_to_the_contract_and_not_run() {
        let mut threshold = filled(THRESHOLD);
        // The module would refuse these together. Only running it says so.
        threshold.settings = "above=10\nbelow=90".to_string();
        assert!(examine(&threshold).fit.is_ok());
        threshold.settings = "above".to_string();
        assert!(!refused(&threshold).is_empty());
        let mut counter = filled(COUNTER);
        counter.settings = "above=80".to_string();
        assert!(refused(&counter).contains("takes none"));
        threshold.settings = "above=80".to_string();
        let examined = examine(&threshold);
        assert!(
            examined
                .lines
                .iter()
                .any(|l| l.starts_with("It takes settings"))
        );
        assert!(examined.fit.is_ok());
    }

    #[test]
    fn the_form_is_the_request() {
        let mut filled = filled(THRESHOLD);
        filled.inputs = "orders\n/proc/prices".to_string();
        filled.settings = "above=80".to_string();
        let fit = examine(&filled).fit.ok().unwrap();
        let ask = ask_of(&filled, &fit).unwrap();
        assert_eq!(ask.id, "stats");
        assert_eq!(ask.inputs, ["orders", "wl.prices.out"]);
        assert_eq!(ask.settings.get("above"), Some("80"));
        // Untouched fields are fx run's.
        let usual = Ask::new(
            ask.id.clone(),
            ask.inputs.clone(),
            ask.settings.clone(),
            ask.reads,
            WAIT,
        );
        assert_eq!(ask.snapshot_every, usual.snapshot_every);
        assert_eq!(ask.limits, usual.limits);
        assert_eq!(ask.copies, usual.copies);
        let shown = run::shown(&ask, &fit.module);
        assert!(shown.contains("\"wl.prices.out\""), "{shown}");
        assert!(shown.contains(&fit.module.hash), "{shown}");

        filled.inputs = "/sys/specs".to_string();
        let why = ask_of(&filled, &fit).err().unwrap();
        assert!(why.contains("reads no system stream"), "{why}");
    }

    #[test]
    fn every_refusal_is_kept_as_what_it_was() {
        let lost = |why: &str| run::Error::msg(why.to_string());
        let kept = |why: &str, upload| match answer(Err(Stopped::Unasked(lost(why))), upload) {
            Sent::Kept { why, left } => (why, left),
            other => (format!("{other:?}"), Left::Nothing),
        };
        let put = "upload module ab to the modules cache; no request was sent: forbidden";
        let (why, left) = kept(put, Upload::Tried);
        assert!(why.contains("cache.write on the modules cache"), "{why}");
        assert_eq!(left, Left::Nothing);
        let (why, left) = kept("find where sys.intake ends: forbidden", Upload::Stored);
        assert!(why.contains("stream.publish on sys.intake"), "{why}");
        assert_eq!(left, Left::Module);
        let (_, left) = kept("upload x to the modules cache: no answer", Upload::Tried);
        assert_eq!(left, Left::Partly);
        let admission = Stopped::NoAdmission(lost("no admission"));
        assert!(matches!(
            answer(Err(admission), Upload::NotTried),
            Sent::Kept { .. }
        ));
        let maybe = Stopped::MayHaveAsked {
            asked_at: 7,
            why: lost("no answer"),
        };
        assert!(matches!(answer(Err(maybe), Upload::Stored), Sent::Maybe(_)));
        let unsettled = Stopped::Unsettled {
            request: 7,
            why: lost("no answer"),
        };
        assert!(matches!(
            answer(Err(unsettled), Upload::Stored),
            Sent::Unsettled(_)
        ));
    }
}
