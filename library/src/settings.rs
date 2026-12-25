//! What a person gave a program, checked against what its entry asks for.
//!
//! felixd hands the module its settings, and the module has the last word.
//! This spares a person that round, and lets a form say which field is wrong.

use std::collections::BTreeMap;

use crate::Problem;
use crate::entry::{Kind, Program, Setting};
use crate::rule::number;
use crate::text::{is_id, is_pointer, seconds};

/// felixd's bound on one value, in bytes.
pub const MAX_VALUE: usize = 4 << 10;
/// felixd's bound on every name and value together.
pub const MAX_TOGETHER: usize = 32 << 10;

/// Everything wrong with `given`, by the setting's id. An empty value counts
/// as left out: send nothing for it.
pub fn problems(program: &Program, given: &BTreeMap<String, String>) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut problem = |at: &str, what: String| {
        problems.push(Problem {
            at: at.to_owned(),
            what,
        });
    };
    let value = |id: &str| given.get(id).map(String::as_str).filter(|v| !v.is_empty());
    for id in given.keys() {
        if !program.settings.iter().any(|s| s.id == *id) {
            problem(id, "is not a setting of this program".to_owned());
        }
    }
    for setting in &program.settings {
        match value(&setting.id) {
            None if setting.required => problem(&setting.id, "is needed".to_owned()),
            None => {}
            Some(value) => {
                if let Some(why) = problem_with(setting, value) {
                    problem(&setting.id, why);
                }
            }
        }
    }
    for set in &program.one_of {
        if let Some(first) = set.first()
            && set.iter().all(|id| value(id).is_none())
        {
            problem(first, format!("one of {} is needed", set.join(", ")));
        }
    }
    let together: usize = given
        .iter()
        .map(|(id, value)| id.len().saturating_add(value.len()))
        .fold(0, usize::saturating_add);
    if together > MAX_TOGETHER {
        problem(
            "",
            format!("the settings are {together} bytes, over {MAX_TOGETHER}"),
        );
    }
    problems
}

/// Why `value` cannot be what `setting` is set to.
fn problem_with(setting: &Setting, value: &str) -> Option<String> {
    if value.len() > MAX_VALUE {
        return Some(format!("is {} bytes, over {MAX_VALUE}", value.len()));
    }
    match &setting.kind {
        Kind::Text => None,
        Kind::Field => {
            (!is_pointer(value)).then(|| "says where a field is, such as /sensor/id".to_owned())
        }
        Kind::Duration { min } => {
            let Some(length) = seconds(value) else {
                return Some("is a length of time such as 90s, 5m, 2h or 1d".to_owned());
            };
            let least = min.as_deref()?;
            (length < seconds(least)?).then(|| format!("is at least {least}"))
        }
        Kind::Number { min, max, whole } => {
            let Some(n) = number(value) else {
                return Some("is not a number".to_owned());
            };
            if *whole && value.contains('.') {
                Some("is a whole number".to_owned())
            } else if min.is_some_and(|min| n < min) {
                min.map(|min| format!("is at least {min}"))
            } else if max.is_some_and(|max| n > max) {
                max.map(|max| format!("is at most {max}"))
            } else {
                None
            }
        }
        Kind::Fields => fields_problem(value),
        Kind::Pairs => pairs_problem(value),
        Kind::Json => match serde_json::from_str(value) {
            Ok(serde_json::Value::Object(_)) => None,
            Ok(_) => Some("is JSON, but not an object".to_owned()),
            Err(why) => Some(format!("is not JSON: {why}")),
        },
    }
}

/// Places of fields as the `mask` workload reads them.
fn fields_problem(text: &str) -> Option<String> {
    let mut places = text.split(',').map(str::trim).filter(|p| !p.is_empty());
    match places.clone().find(|place| !is_pointer(place)) {
        Some(place) => Some(format!("{place:?} is not a field such as /user/email")),
        None => places.next().is_none().then(|| "holds no field".to_owned()),
    }
}

/// `value=output` pairs as the `route` workload reads them: the last `=`
/// parts a pair, so a value may hold one, and no value comes twice.
fn pairs_problem(text: &str) -> Option<String> {
    let mut seen = Vec::new();
    for pair in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((value, output)) = pair.rsplit_once('=') else {
            return Some(format!("{pair:?} is not value=output"));
        };
        let (value, output) = (value.trim(), output.trim());
        if !is_id(output, 64) {
            return Some(format!("{output:?} is not 1 to 64 of a-z, 0-9 and -"));
        }
        if seen.contains(&value) {
            return Some(format!("{value:?} comes twice"));
        }
        seen.push(value);
    }
    seen.is_empty().then(|| "holds no pair".to_owned())
}
