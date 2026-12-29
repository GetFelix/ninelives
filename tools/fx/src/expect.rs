//! `fx expect`: how often data should reach a workload's inputs
//! ([`ninelives_reader::expect`]). It shows each input and when data last came,
//! or changes what is expected of one. The change and the wait for its answer
//! are `ninelives-start`'s, which mission control uses too.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ninelives_reader::cluster::{self, Caches, Memory, Unread};
use ninelives_reader::conn::Conn;
use ninelives_reader::expect::{self, Expected, Last, Pace, Standing, words};
use ninelives_reader::path::StreamRef;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;
use serde_json::{Map, Value, json};

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped, settled_json, settled_text, time};
use crate::stop::Answer;

pub(crate) use ninelives_start::expect::expect;

/// `fx expect`, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) id: String,
    /// The input, counted from 1, and what to expect of it. Without one it
    /// shows what is expected.
    pub(crate) change: Option<(usize, Option<Pace>)>,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// The words and flags after `fx expect`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut input = None;
    let mut wait = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        let number = |text: String, most: u64| {
            let n = text.parse::<u64>().ok().filter(|n| (1..=most).contains(n));
            n.ok_or_else(|| format!("{arg} is 1 to {most}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--input" | "--wait-secs" => {
                let (slot, most) = match arg.as_str() {
                    "--input" => (&mut input, 1000),
                    _ => (&mut wait, 3600),
                };
                if slot.replace(number(value()?, most)?).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    let flag = escape(arg.as_bytes());
                    return Err(format!("unknown flag {flag:?} for fx expect"));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let (path, pace) = match words.as_slice() {
        [path] => (path, None),
        [path, "nothing"] => (path, Some(None)),
        [path, pace] => (path, Some(Some(Pace::read(pace)?))),
        _ => {
            return Err(
                "give fx expect /proc/<id> <time>, such as fx expect /proc/stats 30s, or no \
                 time to see what is expected"
                    .to_owned(),
            );
        }
    };
    if pace.is_none() && (input.is_some() || wait.is_some()) {
        return Err("--input and --wait-secs go with a time, or with nothing".to_owned());
    }
    let input = usize::try_from(input.unwrap_or(1)).unwrap_or(usize::MAX);
    let id = crate::at::parse_workload(path)
        .map_err(|_| "give the workload as /proc/<id>, such as /proc/stats".to_owned())?;
    Ok(Command::Expect(Box::new(Given {
        id,
        change: pace.map(|pace| (input, pace)),
        wait: Duration::from_secs(wait.unwrap_or(WAIT_SECS)),
        json,
        conn: conn(&given, env)?,
    })))
}

/// One input as it is shown.
pub(crate) struct Input {
    stream: String,
    /// What is expected of it, if anything is.
    expected: Option<(Expected, Standing)>,
    /// Of one that nothing is expected of: when data came, oldest first, or
    /// why that can't be read.
    recent: Result<Vec<u64>, String>,
}

/// Every input of workload `id`.
pub(crate) async fn read<L: Log + Caches>(log: &L, id: &str) -> Result<Vec<Input>, String> {
    let said = |error| format!("{:#}", ninelives_reader::error::said(error));
    let found = cluster::one(log, &Memory::default(), id).await;
    let found = found.map_err(said)?;
    let found = found.ok_or_else(|| format!("there is no workload {id}"))?;
    let at = found.found.map_err(|why| match why {
        Unread::Records(why) => why,
        Unread::Short(held) => held.short.to_string(),
        Unread::Read(error) => said(error),
    })?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
    let mut inputs = Vec::new();
    for (n, stream) in (1..).zip(&at.spec.inputs) {
        let expected = at.expected.iter().find(|e| e.input == n);
        let recent = match expected {
            Some(_) => Ok(Vec::new()),
            None => expect::recent(log, stream).await.map_err(said),
        };
        inputs.push(Input {
            stream: stream.clone(),
            expected: expected.map(|e| (e.clone(), e.stands(now))),
            recent,
        });
    }
    Ok(inputs)
}

fn line(input: &Input) -> String {
    let Some((expected, stands)) = &input.expected else {
        let came = match &input.recent {
            Err(why) => format!("its data can't be read: {why}"),
            Ok(times) => match (times.last(), expect::suggest(times)) {
                (None, _) => "no data yet".to_owned(),
                (Some(at), None) => format!("last data {}", time(*at)),
                (Some(at), Some(pace)) => {
                    format!(
                        "last data {}, and lately usually at least every {pace}",
                        time(*at)
                    )
                }
            },
        };
        return format!("nothing expected; {came}");
    };
    let pace = match &expected.pace {
        Ok(pace) => format!("data at least every {pace}"),
        Err(why) => return format!("what is expected can't be read: {why}"),
    };
    let last = match &expected.last {
        Last::At { micros, .. } => format!(", last at {}", time(*micros)),
        _ => String::new(),
    };
    let stands = match stands {
        Standing::Arrives { ago } => format!("arriving, {} ago", words(*ago)),
        Standing::Stopped { ago: Some(ago) } => format!("STOPPED {} ago", words(*ago)),
        Standing::Stopped { ago: None } => "STOPPED, and Felix no longer has the last".to_owned(),
        Standing::Waits => "none yet".to_owned(),
        Standing::NeverCame { waited } => format!("NONE CAME in {}", words(*waited)),
        Standing::Unknown => match &expected.last {
            Last::Unread(error) => {
                let error = ninelives_reader::error::said(error.clone());
                format!("not known: {error:#}")
            }
            _ => "not known: the stream ends in records of felixd's own".to_owned(),
        },
    };
    format!("{pace}; {stands}{last}")
}

/// What is expected of `inputs`, workload `id`'s.
pub(crate) fn shown(id: &str, inputs: &[Input], as_json: bool) -> String {
    let path = |input: &Input| StreamRef::named(&input.stream).path();
    let lines = (1..).zip(inputs);
    if !as_json {
        let mut out = format!("workload {}\n", escape(id.as_bytes()));
        for (n, input) in lines {
            let (path, line) = (path(input), line(input));
            let line = escape(format!("{n} {path}: {line}").as_bytes());
            let _ = writeln!(out, "input {line}");
        }
        return out;
    }
    let each = |(n, input): (usize, &Input)| {
        let mut one = Map::new();
        one.insert("input".to_owned(), json!(n));
        one.insert("path".to_owned(), json!(path(input)));
        if let Some((expected, stands)) = &input.expected {
            let pace = expected.pace.as_ref().ok();
            let last = match expected.last {
                Last::At { offset, micros } => json!({"offset": offset, "micros": micros}),
                _ => Value::Null,
            };
            let state = match stands {
                Standing::Arrives { .. } => "arriving",
                Standing::Stopped { .. } => "stopped",
                Standing::Waits => "none_yet",
                Standing::NeverCame { .. } => "none_came",
                Standing::Unknown => "unknown",
            };
            one.insert("every_seconds".to_owned(), json!(pace.map(|p| p.seconds())));
            one.insert("last".to_owned(), last);
            one.insert("state".to_owned(), json!(state));
        }
        Value::Object(one)
    };
    let inputs: Vec<Value> = lines.map(each).collect();
    let all = json!({"command": "expect", "workload": id, "inputs": inputs, "complete": true});
    escaped(all).to_string() + "\n"
}

/// What became of the change of input `input` to `pace`.
pub(crate) fn answered(
    id: &str,
    input: usize,
    pace: Option<Pace>,
    answer: &Answer,
    as_json: bool,
) -> String {
    let asked = pace.map_or_else(|| "nothing".to_owned(), |pace| pace.to_string());
    if !as_json {
        let mut out = format!("workload {}\n", escape(id.as_bytes()));
        match answer {
            Answer::Already => {
                let _ = writeln!(
                    out,
                    "input {input} expects {asked} already, so nothing was asked"
                );
            }
            Answer::Asked { request, settled } => {
                let _ = writeln!(
                    out,
                    "{asked} expected on input {input}, asked for at sys.intake:{request}"
                );
                settled_text(&mut out, settled);
            }
        }
        return out;
    }
    let mut value = json!({
        "workload": id, "input": input, "every_seconds": pace.map(Pace::seconds),
        "complete": true,
    });
    let more = match answer {
        Answer::Already => json!({"outcome": "already_expected"}),
        Answer::Asked { request, settled } => {
            let mut settled = settled_json(settled);
            if let Value::Object(map) = &mut settled {
                map.insert("request".to_owned(), json!(request));
            }
            settled
        }
    };
    if let (Value::Object(map), Value::Object(more)) = (&mut value, more) {
        map.extend(more);
    }
    escaped(value).to_string() + "\n"
}

#[cfg(test)]
mod tests;
