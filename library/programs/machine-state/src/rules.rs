//! Configuration parsing and validation for `machine-state`.

use std::collections::BTreeMap;

use crate::text::{duration_micros, is_pointer, number};

/// Maximum tracked machines.
pub(crate) const MAX_KEYS_LIMIT: usize = 10_000;

/// Validated settings for `machine-state`.
#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) value: String,
    pub(crate) key: Option<String>,
    pub(crate) idle_above: f64,
    pub(crate) run_above: f64,
    pub(crate) fault_above: Option<f64>,
    pub(crate) debounce_micros: u64,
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

        let idle_above = match given.remove("idle-above") {
            Some(s) => {
                number(&s).ok_or_else(|| format!("idle-above is not a finite number: {s:?}"))?
            }
            None => 0.5,
        };

        let run_above = match given.remove("run-above") {
            Some(s) => {
                number(&s).ok_or_else(|| format!("run-above is not a finite number: {s:?}"))?
            }
            None => 5.0,
        };

        let fault_above = match given.remove("fault-above") {
            Some(s) => Some(
                number(&s).ok_or_else(|| format!("fault-above is not a finite number: {s:?}"))?,
            ),
            None => None,
        };

        if run_above < idle_above {
            return Err(format!(
                "run-above ({run_above}) is less than idle-above ({idle_above})"
            ));
        }

        if let Some(fault) = fault_above
            && fault < run_above
        {
            return Err(format!(
                "fault-above ({fault}) is less than run-above ({run_above})"
            ));
        }

        let debounce_micros = match given.remove("debounce") {
            Some(d) => duration_micros(&d).ok_or_else(|| {
                format!("debounce is a length of time such as 0s, 10s or 1m, not {d:?}")
            })?,
            None => 10_000_000,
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
            idle_above,
            run_above,
            fault_above,
            debounce_micros,
            max_keys,
        })
    }
}
