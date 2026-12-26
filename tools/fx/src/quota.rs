//! `fx quota set`, `fx quota delete` and `fx quota ls`: how much of the cluster
//! one person's VMs, volumes and networks may take, and what they take
//! (volumes-and-networks.md, "Who may do what").
//!
//! `set` and `delete` each send one typed request, as `fx volume` does
//! ([`crate::typed`]). `ls` reads what the two controllers count.

use std::collections::BTreeSet;
use std::time::Duration;

use nl_quota::{EVERYONE, Quota, What};
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::quotas::Counted;
use ninelives_reader::settings::Setting as Connection;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::{Ask, CONTROL, Given};

/// What each thing is called on the command line, and over its column.
const FLAGS: [(What, &str, &str); 6] = [
    (What::Vms, "--vms", "VMS"),
    (What::Vcpus, "--vcpus", "VCPUS"),
    (What::MemoryMib, "--memory", "MEMORY"),
    (What::Volumes, "--volumes", "VOLUMES"),
    (What::VolumesGib, "--volumes-size", "SIZE"),
    (What::Networks, "--networks", "NETWORKS"),
];

/// `fx quota ls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// The words and flags after `fx quota`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut wait = None;
    let mut limits: Map<String, Value> = Map::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--wait-secs" => {
                let seconds = value()?.parse::<u64>().ok();
                let seconds = seconds.filter(|n| (1..=3600).contains(n));
                if wait.is_some() {
                    return Err("--wait-secs given twice".to_owned());
                }
                wait = Some(seconds.ok_or("--wait-secs is 1 to 3600")?);
            }
            flag if flag.starts_with('-') => {
                if let Some((what, _, _)) = FLAGS.iter().find(|(_, f, _)| *f == flag) {
                    let n = amount(*what, flag, &value()?)?;
                    if limits.insert(what.name().to_owned(), n.into()).is_some() {
                        return Err(format!("{flag} given twice"));
                    }
                    continue;
                }
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    let flag = escape(arg.as_bytes());
                    return Err(format!("unknown flag {flag:?} for fx quota"));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let ask = match words.as_slice() {
        ["set", who] => {
            let quota = Quota::read(&Value::Object(limits)).map_err(|_| {
                let flags = FLAGS.map(|(_, flag, _)| flag).join(", ");
                format!("say what to limit: {flags}")
            })?;
            Ask::QuotaSet {
                who: person(who)?,
                quota,
            }
        }
        ["delete" | "ls", ..] if !limits.is_empty() => {
            return Err("only fx quota set takes limits".to_owned());
        }
        ["delete", who] => Ask::QuotaDelete { who: person(who)? },
        ["ls"] if wait.is_some() => {
            return Err("--wait-secs is not for fx quota ls, which sends nothing".to_owned());
        }
        ["ls"] => {
            let conn = conn(&given, env)?;
            return Ok(Command::QuotaList(Box::new(List { json, conn })));
        }
        _ => {
            return Err(format!(
                "give fx quota set|delete <principal|{EVERYONE}> or fx quota ls"
            ));
        }
    };
    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait.unwrap_or(WAIT_SECS)),
        json,
        conn: conn(&given, env)?,
    })))
}

fn person(who: &str) -> Result<String, String> {
    if nl_quota::key_ok(who) {
        return Ok(who.to_owned());
    }
    Err(format!(
        "{:?} is not a person's principal, the 64 lowercase hex digits fx login prints, nor \
         {EVERYONE}",
        escape(who.as_bytes())
    ))
}

/// A number, for a size with its unit: `32GiB`, and of memory `512MiB` too.
fn amount(what: What, flag: &str, text: &str) -> Result<u64, String> {
    let no = |wants: &str| {
        let text = escape(text.as_bytes());
        Err(format!("{flag} {text} is not {wants}"))
    };
    let whole = |n: &str| n.parse::<u64>().ok().filter(|v| v.to_string() == n);
    let cut = |long: &str, short: char| {
        let n = text.strip_suffix(long).or_else(|| text.strip_suffix(short));
        n.and_then(whole)
    };
    let n = match what {
        What::MemoryMib => cut("GiB", 'G')
            .and_then(|n| n.checked_mul(1024))
            .or_else(|| cut("MiB", 'M')),
        What::VolumesGib => cut("GiB", 'G').or_else(|| whole(text)),
        _ => whole(text),
    };
    match (n, what) {
        (Some(n), _) if n <= 1 << 40 => Ok(n),
        (_, What::MemoryMib) => no("an amount of memory, such as 32GiB"),
        (_, What::VolumesGib) => no("a size, such as 500GiB"),
        _ => no("a whole number"),
    }
}

/// `n` of `what` in a cell.
fn shown(what: What, n: u64) -> String {
    match what {
        What::MemoryMib if n > 0 && n.is_multiple_of(1024) => format!("{}GiB", n / 1024),
        What::MemoryMib => format!("{n}MiB"),
        What::VolumesGib => format!("{n}GiB"),
        _ => n.to_string(),
    }
}

/// `fx quota ls`, for people: a row for each person who has something or a quota,
/// with what they have and may have.
pub(crate) fn text(found: &Counted) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut head = vec!["WHO".to_owned()];
    head.extend(FLAGS.map(|(_, _, column)| column.to_owned()));
    rows.push(head);
    if let Some(quota) = found.quotas.get(EVERYONE) {
        let mut row = vec![EVERYONE.to_owned()];
        row.extend(FLAGS.map(|(what, _, _)| match quota.get(what) {
            Some(n) => format!("up to {}", shown(what, n)),
            None => "-".to_owned(),
        }));
        rows.push(row);
    }
    let people: BTreeSet<&String> = found.quotas.keys().chain(found.used.keys()).collect();
    for person in people.into_iter().filter(|p| *p != EVERYONE) {
        let used = found.used.get(person).copied().unwrap_or_default();
        let (quota, own) = found.quota_of(person);
        let mark = if own { " (own quota)" } else { "" };
        let mut row = vec![format!("{}{mark}", escape(person.as_bytes()))];
        row.extend(FLAGS.map(|(what, _, _)| {
            let has = shown(what, used.get(what));
            match quota.get(what) {
                Some(n) => format!("{has} of {}", shown(what, n)),
                None => has,
            }
        }));
        rows.push(row);
    }
    let mut out = String::new();
    if rows.len() == 1 {
        out.push_str("nobody has VMs, volumes or networks, and there is no quota\n");
    } else {
        let width = |i: usize| {
            let cells = rows.iter().filter_map(|row| row.get(i));
            cells.map(String::len).max().unwrap_or_default()
        };
        for row in &rows {
            let cells = row.iter().enumerate();
            let line: Vec<String> = cells
                .map(|(i, c)| format!("{c:<w$}", w = width(i)))
                .collect();
            out.push_str(line.join("  ").trim_end());
            out.push('\n');
        }
    }
    if !found.whole {
        out.push_str(
            "somebody may be missing: the records are not read from their beginning, which is \
             gone or too long ago\n",
        );
    }
    out
}

/// `fx quota ls --json`.
pub(crate) fn json(found: &Counted) -> String {
    let quotas = found.quotas.iter();
    let quotas: Map<String, Value> = quotas.map(|(who, q)| (who.clone(), q.body())).collect();
    let used = found.used.iter().map(|(who, used)| {
        let has = What::ALL.map(|w| (w.name().to_owned(), used.get(w).into()));
        (who.clone(), Value::Object(has.into_iter().collect()))
    });
    let used: Map<String, Value> = used.collect();
    let all = json!({"command": "quota ls", "namespace": CONTROL, "quotas": quotas,
        "used": used, "complete": found.whole});
    escaped(all).to_string()
}

#[cfg(test)]
mod tests;
