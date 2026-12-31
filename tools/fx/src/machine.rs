//! `fx machine label` and `fx machine labels`: the labels an operator sets on
//! a machine over its image's, which `vm-placement` places VMs and volumes by
//! (vm-placement.md, "Labels an operator sets").
//!
//! `label` sends one `ninelives:machine/labels@1` through [`crate::typed`]:
//! `<label>` or `<label>=on` gives the machine a label, `<label>=off` takes
//! one of its image's away, and `<label>=` takes back what was set, so that
//! the image's word counts again. A label it doesn't name stays as it is.
//!
//! `labels` reads `vm-placement`'s record of the machine, on
//! `wl.vm-placement.out` in `system`: its image's labels, those set over them,
//! and so the ones it is placed by.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use serde_json::json;

use ninelives_reader::conn::Conn;
use ninelives_reader::labels::{Labels, One};
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, Given};

/// The most labels one request names, as `vm-placement` takes them.
const MAX_LABELS: usize = 64;

/// `fx machine labels <machine>`: what it is placed by, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Show {
    pub(crate) name: String,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// `fx machine`'s words and flags, after the word itself.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut wait = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--wait-secs" => {
                if wait.replace(value("a number")?).is_some() {
                    return Err("--wait-secs given twice".to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx machine",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }
    let usage = "give fx machine label <machine> <label>[=on|=off|=]... or fx machine labels \
                 <machine>";
    let (word, name, rest) = match words.as_slice() {
        [word, name, rest @ ..] => (*word, *name, rest),
        _ => return Err(usage.to_owned()),
    };
    if !valid_id(name) {
        return Err(format!(
            "{} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        ));
    }
    let name = name.to_owned();
    match word {
        "labels" => {
            if !rest.is_empty() {
                return Err(usage.to_owned());
            }
            if wait.is_some() {
                return Err(
                    "--wait-secs is not for fx machine labels, which sends nothing".to_owned(),
                );
            }
            Ok(Command::MachineLabels(Box::new(Show {
                name,
                json,
                conn: conn(&given, env)?,
            })))
        }
        "label" => {
            let wait = match wait.as_deref() {
                None => WAIT_SECS,
                Some(v) => v
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=3600).contains(n))
                    .ok_or("--wait-secs is 1 to 3600")?,
            };
            let labels = labels(rest)?;
            Ok(Command::Typed(Box::new(Given {
                ask: Ask::MachineLabels { name, labels },
                wait: Duration::from_secs(wait),
                json,
                conn: conn(&given, env)?,
            })))
        }
        _ => Err(usage.to_owned()),
    }
}

/// `<label>`, `<label>=on`, `<label>=off` and `<label>=`, read: each label
/// once, 1 to 64 of them. A `key=value` label (such as `trust=untrusted` or
/// `tenant=acme`) carries an explicit `=on`, `=off`, or `=` suffix so a typo
/// like `gpu=yes` is still rejected.
pub(crate) fn labels(words: &[&str]) -> Result<BTreeMap<String, Option<bool>>, String> {
    if words.is_empty() {
        return Err(
            "name a label to set: <label>, <label>=off, or <label>= for the image's".to_owned(),
        );
    }
    if words.len() > MAX_LABELS {
        return Err(format!("at most {MAX_LABELS} labels at once"));
    }
    let mut labels = BTreeMap::new();
    for word in words {
        let (label, carries) = if let Some(l) = word.strip_suffix("=on") {
            (l, Some(true))
        } else if let Some(l) = word.strip_suffix("=off") {
            (l, Some(false))
        } else if let Some(l) = word.strip_suffix('=') {
            (l, None)
        } else if let Some((l, other)) = word.split_once('=') {
            return Err(format!(
                "{l}={}: a label is on, off, or left empty for the image's (for key=value labels use <key>=<value>=on|=off|=)",
                escape(other.as_bytes())
            ));
        } else {
            (*word, Some(true))
        };
        if !nl_vm_placement::body::label_ok(label) {
            return Err(format!(
                "{} is not a label: 1 to 64 of a-z, 0-9 and '-' (or key=value of those)",
                escape(label.as_bytes())
            ));
        }
        if labels.insert(label.to_owned(), carries).is_some() {
            return Err(format!("{label} given twice"));
        }
    }
    Ok(labels)
}

/// What `fx machine labels` prints of what was read, or why there is nothing.
pub(crate) fn shown(name: &str, one: &One, json: bool) -> Result<String, String> {
    let stream = ninelives_reader::volumes::stream();
    let control = crate::typed::CONTROL;
    let (at, labels) = match one {
        One::There { at, labels } => (
            *at,
            labels.as_ref().map_err(|why| {
                format!(
                    "the record of {name} at {stream}:{at} in {control} does not read: {}",
                    escape(why.as_bytes())
                )
            })?,
        ),
        One::Gone { at } => {
            return Err(format!(
                "{name} is gone for good, by {stream}:{at} in {control}"
            ));
        }
        One::Never => {
            return Err(format!(
                "vm-placement in {control} has never heard from a machine {name}"
            ));
        }
        One::Unread { from } => {
            return Err(format!(
                "no record of {name} on {stream} in {control} from offset {from} on, and what is \
                 before was not read"
            ));
        }
    };
    Ok(match json {
        true => {
            let value = json!({"machine": name, "at": at, "image": labels.image,
                "set": labels.set, "labels": labels.labels});
            escaped(value).to_string() + "\n"
        }
        false => text(name, at, labels),
    })
}

fn text(name: &str, at: u64, labels: &Labels) -> String {
    let list = |all: &mut dyn Iterator<Item = String>| {
        let all: Vec<String> = all.map(|l| escape(l.as_bytes())).collect();
        match all.is_empty() {
            true => "none".to_owned(),
            false => all.join(", "),
        }
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{name}: placed by {}",
        list(&mut labels.labels.iter().cloned())
    );
    let _ = writeln!(out, "  image: {}", list(&mut labels.image.iter().cloned()));
    let set = labels.set.iter().map(|(label, carries)| match carries {
        true => format!("{label}=on"),
        false => format!("{label}=off"),
    });
    let _ = writeln!(out, "  set:   {}", list(&mut set.into_iter()));
    let _ = writeln!(
        out,
        "from {}:{at} in {}",
        ninelives_reader::volumes::stream(),
        crate::typed::CONTROL
    );
    out
}

#[cfg(test)]
mod tests;
