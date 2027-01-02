//! The setting `budget`:
//! `2000000 tokens a day; desk 500000 tokens a day; 20 USD a month`.
//!
//! Each part is a limit in tokens or in money (micro-dollars), for the program
//! as a whole or for one that asks.

use std::fmt;

use crate::calendar::Period;

const MAX: usize = 64;

/// Micro-dollars per US dollar (`$1.00 = 1_000_000`).
pub const MICRO_DOLLARS_PER_USD: u64 = 1_000_000;

/// What a limit counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    Tokens,
    /// Millionths of a US dollar (`1_000_000` = `$1.00`).
    MicroDollars,
}

/// A limit's ceiling and unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cap {
    Tokens(u64),
    MicroDollars(u64),
}

impl Cap {
    pub fn unit(self) -> Unit {
        match self {
            Cap::Tokens(_) => Unit::Tokens,
            Cap::MicroDollars(_) => Unit::MicroDollars,
        }
    }

    pub fn amount(self) -> u64 {
        match self {
            Cap::Tokens(n) | Cap::MicroDollars(n) => n,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    /// The program it is for, by its name in the app, or everyone together.
    pub asker: Option<String>,
    pub cap: Cap,
    pub per: Period,
}

impl Limit {
    /// The token ceiling, if this is a token limit.
    pub fn tokens(&self) -> Option<u64> {
        match self.cap {
            Cap::Tokens(n) => Some(n),
            Cap::MicroDollars(_) => None,
        }
    }

    /// The money ceiling in micro-dollars, if this is a money limit.
    pub fn micro_dollars(&self) -> Option<u64> {
        match self.cap {
            Cap::MicroDollars(n) => Some(n),
            Cap::Tokens(_) => None,
        }
    }

    /// Whether this limit is denominated in money (USD / micro-dollars).
    pub fn is_money(&self) -> bool {
        matches!(self.cap, Cap::MicroDollars(_))
    }

    /// The ceiling in the limit's own unit.
    pub fn amount(&self) -> u64 {
        self.cap.amount()
    }
}

/// Formats micro-dollars as a decimal USD amount (e.g. `20`, `2.50`, `0.000500`).
pub fn format_usd(micro_dollars: u64) -> String {
    let whole = micro_dollars / MICRO_DOLLARS_PER_USD;
    let frac = micro_dollars % MICRO_DOLLARS_PER_USD;
    if frac == 0 {
        return whole.to_string();
    }
    let six = format!("{frac:06}");
    let trimmed = six.trim_end_matches('0');
    let shown = if trimmed.len() < 2 {
        six.get(..2).unwrap_or(trimmed)
    } else {
        trimmed
    };
    format!("{whole}.{shown}")
}

/// Parses a non-negative decimal USD amount (up to 6 decimal places) into
/// micro-dollars. Rejects signs, commas, empty parts and overflow.
pub fn parse_usd(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let (whole_str, frac_str) = match text.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.len() > 6 {
                return None;
            }
            (w, Some(f))
        }
        None => (text, None),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = whole_str.parse().ok()?;
    let base = whole.checked_mul(MICRO_DOLLARS_PER_USD)?;
    let frac = match frac_str {
        None => 0u64,
        Some(f) => {
            if !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let scale = 10u64.checked_pow(u32::try_from(6usize.checked_sub(f.len())?).ok()?)?;
            f.parse::<u64>().ok()?.checked_mul(scale)?
        }
    };
    base.checked_add(frac)
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(asker) = &self.asker {
            write!(f, "{asker} ")?;
        }
        match self.cap {
            Cap::Tokens(n) => write!(f, "{n} tokens a {}", self.per.word()),
            Cap::MicroDollars(n) => write!(f, "{} USD a {}", format_usd(n), self.per.word()),
        }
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
                "{part:?} isn't a limit. Write one as \"2000000 tokens a day\" or \"20 USD a \
                 month\", or with a program's name in front, and separate them with a semicolon. \
                 The period is a day, a week or a month."
            )
        })?;
        let same = |l: &&Limit| {
            (&l.asker, l.per, l.cap.unit()) == (&limit.asker, limit.per, limit.cap.unit())
        };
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

fn valid_asker(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_period(per: &str) -> Option<Period> {
    match per {
        "day" => Some(Period::Day),
        "week" => Some(Period::Week),
        "month" => Some(Period::Month),
        _ => None,
    }
}

fn one(part: &str) -> Option<Limit> {
    let words: Vec<&str> = part.split_whitespace().collect();
    match words.as_slice() {
        // `[asker] <n> tokens a <period>`
        [asker, amount, "tokens", "a", per] => {
            if !valid_asker(asker) || !amount.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Limit {
                asker: Some((*asker).to_owned()),
                cap: Cap::Tokens(amount.parse().ok()?),
                per: parse_period(per)?,
            })
        }
        [amount, "tokens", "a", per] => {
            if !amount.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Limit {
                asker: None,
                cap: Cap::Tokens(amount.parse().ok()?),
                per: parse_period(per)?,
            })
        }
        // `[asker] <amount> USD a <period>`
        [asker, amount, "USD", "a", per] => {
            if !valid_asker(asker) {
                return None;
            }
            Some(Limit {
                asker: Some((*asker).to_owned()),
                cap: Cap::MicroDollars(parse_usd(amount)?),
                per: parse_period(per)?,
            })
        }
        [amount, "USD", "a", per] => Some(Limit {
            asker: None,
            cap: Cap::MicroDollars(parse_usd(amount)?),
            per: parse_period(per)?,
        }),
        // `[asker] $<amount> a <period>`
        [asker, dollar, "a", per] if dollar.starts_with('$') => {
            if !valid_asker(asker) {
                return None;
            }
            let amount = dollar.strip_prefix('$')?;
            Some(Limit {
                asker: Some((*asker).to_owned()),
                cap: Cap::MicroDollars(parse_usd(amount)?),
                per: parse_period(per)?,
            })
        }
        [dollar, "a", per] if dollar.starts_with('$') => {
            let amount = dollar.strip_prefix('$')?;
            Some(Limit {
                asker: None,
                cap: Cap::MicroDollars(parse_usd(amount)?),
                per: parse_period(per)?,
            })
        }
        // `[asker] <n> microusd a <period>`
        [asker, amount, "microusd", "a", per] => {
            if !valid_asker(asker) || !amount.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Limit {
                asker: Some((*asker).to_owned()),
                cap: Cap::MicroDollars(amount.parse().ok()?),
                per: parse_period(per)?,
            })
        }
        [amount, "microusd", "a", per] => {
            if !amount.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(Limit {
                asker: None,
                cap: Cap::MicroDollars(amount.parse().ok()?),
                per: parse_period(per)?,
            })
        }
        _ => None,
    }
}
