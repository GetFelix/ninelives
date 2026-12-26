//! The setting `budget`: `2000000 tokens a day; desk 500000 tokens a day`.
//!
//! Each part is a limit, for the program as a whole or for one that asks.

use std::fmt;

use crate::calendar::Period;

const MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    /// The program it is for, by its name in the app, or everyone together.
    pub asker: Option<String>,
    pub tokens: u64,
    pub per: Period,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(asker) = &self.asker {
            write!(f, "{asker} ")?;
        }
        write!(f, "{} tokens a {}", self.tokens, self.per.word())
    }
}

/// The limits in `text`, or what is wrong with it, in words for the person who
/// wrote it.
pub fn read(text: &str) -> Result<Vec<Limit>, String> {
    let mut limits: Vec<Limit> = Vec::new();
    for part in text.split(';') {
        let part = part.trim();
        let limit = one(part).ok_or_else(|| {
            let part: String = part.chars().take(80).collect();
            format!(
                "{part:?} isn't a limit. Write one as \"2000000 tokens a day\", or with a \
                 program's name in front, and separate them with a semicolon. The period is a \
                 day, a week or a month."
            )
        })?;
        let same = |l: &&Limit| (&l.asker, l.per) == (&limit.asker, limit.per);
        if let Some(other) = limits.iter().find(same) {
            return Err(format!(
                "\"{other}\" and \"{limit}\" are for the same period"
            ));
        }
        limits.push(limit);
        if limits.len() > MAX {
            return Err(format!("there are more than {MAX} limits"));
        }
    }
    // Without one, a program that nobody thought of could spend without end.
    if limits.iter().all(|l| l.asker.is_some()) {
        return Err("one limit has to be for all programs together, with no name in front".into());
    }
    Ok(limits)
}

fn one(part: &str) -> Option<Limit> {
    let words: Vec<&str> = part.split_whitespace().collect();
    let (asker, rest) = match *words.as_slice() {
        [asker, ref rest @ ..] if rest.len() == 4 => (Some(asker), rest),
        ref rest => (None, rest),
    };
    let &[tokens, "tokens", "a", per] = rest else {
        return None;
    };
    // A program's name, as an app gives it.
    let name = |name: &str| {
        name.len() <= 64
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !asker.is_none_or(name) || !tokens.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Limit {
        asker: asker.map(str::to_owned),
        tokens: tokens.parse().ok()?,
        per: match per {
            "day" => Period::Day,
            "week" => Period::Week,
            "month" => Period::Month,
            _ => return None,
        },
    })
}
