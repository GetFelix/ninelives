//! Configuration parsing and validation for `excursion-budget`.

use std::collections::BTreeMap;

use crate::text::{duration_micros, is_pointer, number};

/// Maximum tracked devices.
pub(crate) const MAX_KEYS_LIMIT: usize = 10_000;

/// Validated settings for `excursion-budget`.
#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) value: String,
    pub(crate) key: Option<String>,
    pub(crate) above: Option<f64>,
    pub(crate) below: Option<f64>,
    pub(crate) window_micros: u64,
    pub(crate) budget_micros: u64,
    pub(crate) max_degree_minutes: Option<f64>,
    pub(crate) max_keys: usize,
}

impl Rules {
    /// Parses settings with defaults applied.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if any setting is unknown or invalid.
    pub fn read(settings: impl IntoIterator<Item = (String, String)>) -> Result<Rules, String> {
        let mut given: BTreeMap<String, String> = settings
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .collect();

        let value = match given.remove("value") {
            Some(v) if is_pointer(&v) => v,
            Some(v) => return Err(format!("value is not a JSON pointer field: {v:?}")),
            None => "/value".to_owned(),
        };

        let key = match given.remove("key") {
            Some(k) if is_pointer(&k) => Some(k),
            Some(k) => return Err(format!("key is not a JSON pointer field: {k:?}")),
            None => None,
        };

        let above = match given.remove("above") {
            Some(s) => {
                Some(number(&s).ok_or_else(|| format!("above is not a finite number: {s:?}"))?)
            }
            None => None,
        };

        let below = match given.remove("below") {
            Some(s) => {
                Some(number(&s).ok_or_else(|| format!("below is not a finite number: {s:?}"))?)
            }
            None => None,
        };

        if above.is_none() && below.is_none() {
            return Err("one of above or below is required".to_owned());
        }

        if let (Some(lo), Some(hi)) = (below, above)
            && hi < lo
        {
            return Err(format!("above ({hi}) is less than below ({lo})"));
        }

        let window_micros = match given.remove("window") {
            Some(w) => duration_micros(&w)
                .filter(|d| *d >= 60_000_000)
                .ok_or_else(|| format!("window must be a duration of at least 1m, not {w:?}"))?,
            None => 86_400_000_000,
        };

        let budget_micros = match given.remove("budget") {
            Some(b) => duration_micros(&b)
                .filter(|d| *d >= 1_000_000)
                .ok_or_else(|| format!("budget must be a duration of at least 1s, not {b:?}"))?,
            None => 1_800_000_000,
        };

        let max_degree_minutes = match given.remove("max-degree-minutes") {
            Some(m) => {
                let val = number(&m)
                    .filter(|v| *v >= 0.000_001)
                    .ok_or_else(|| format!("max-degree-minutes must be > 0, not {m:?}"))?;
                Some(val)
            }
            None => None,
        };

        let max_keys = match given.remove("max-keys") {
            Some(m) => {
                if m.contains('.') {
                    return Err(format!(
                        "max-keys must be a whole number from 1 to {MAX_KEYS_LIMIT}, not {m:?}"
                    ));
                }
                m.parse::<usize>()
                    .ok()
                    .filter(|n| (1..=MAX_KEYS_LIMIT).contains(n))
                    .ok_or_else(|| {
                        format!(
                            "max-keys must be a whole number from 1 to {MAX_KEYS_LIMIT}, not {m:?}"
                        )
                    })?
            }
            None => 1_000,
        };

        if !given.is_empty() {
            let names: Vec<&str> = given.keys().map(String::as_str).collect();
            return Err(format!("no such setting: {}", names.join(", ")));
        }

        Ok(Rules {
            value,
            key,
            above,
            below,
            window_micros,
            budget_micros,
            max_degree_minutes,
            max_keys,
        })
    }

    /// How far `reading` is past the configured upper/lower limit, or `0.0` if in range.
    pub(crate) fn excess(&self, reading: f64) -> f64 {
        let over = self
            .above
            .map_or(0.0, |a| if reading > a { reading - a } else { 0.0 });
        let under = self
            .below
            .map_or(0.0, |b| if reading < b { b - reading } else { 0.0 });
        over.max(under)
    }
}
