//! Configuration parsing and validation for `sensor-correlate`.

use std::collections::BTreeMap;

use crate::text::{is_pointer, number};

/// Maximum tracked devices.
pub(crate) const MAX_KEYS_LIMIT: usize = 10_000;

/// Correlation operating mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Alert when `|primary - secondary| > max-diff`.
    Divergence,
    /// Alert when `primary` violates `above`/`below` while `guard == guard-value`.
    Guarded,
}

impl Mode {
    /// Canonical lowercase name of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Divergence => "divergence",
            Mode::Guarded => "guarded",
        }
    }
}

/// Validated settings for `sensor-correlate`.
#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) mode: Mode,
    pub(crate) key: Option<String>,
    pub(crate) primary: String,
    pub(crate) secondary: String,
    pub(crate) max_diff: f64,
    pub(crate) guard: String,
    pub(crate) guard_value: String,
    pub(crate) above: Option<f64>,
    pub(crate) below: Option<f64>,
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

        let mode = match given.remove("mode").as_deref() {
            None | Some("divergence") => Mode::Divergence,
            Some("guarded") => Mode::Guarded,
            Some(other) => {
                return Err(format!("mode must be divergence or guarded, not {other:?}"));
            }
        };

        let key = match given.remove("key") {
            Some(k) if is_pointer(&k) => Some(k),
            Some(k) => return Err(format!("key is not a JSON pointer field: {k:?}")),
            None => None,
        };

        let primary = match given.remove("primary") {
            Some(p) if is_pointer(&p) => p,
            Some(p) => return Err(format!("primary is not a JSON pointer field: {p:?}")),
            None => "/value".to_owned(),
        };

        let secondary = match given.remove("secondary") {
            Some(s) if is_pointer(&s) => s,
            Some(s) => return Err(format!("secondary is not a JSON pointer field: {s:?}")),
            None => "/secondary".to_owned(),
        };

        let max_diff = match given.remove("max-diff") {
            Some(m) => number(&m)
                .filter(|v| *v >= 0.000_001)
                .ok_or_else(|| format!("max-diff must be > 0, not {m:?}"))?,
            None => 2.0,
        };

        let guard = match given.remove("guard") {
            Some(g) if is_pointer(&g) => g,
            Some(g) => return Err(format!("guard is not a JSON pointer field: {g:?}")),
            None => "/guard".to_owned(),
        };

        let guard_value = given
            .remove("guard-value")
            .unwrap_or_else(|| "closed".to_owned());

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

        if let (Some(lo), Some(hi)) = (below, above)
            && hi < lo
        {
            return Err(format!("above ({hi}) is less than below ({lo})"));
        }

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
            mode,
            key,
            primary,
            secondary,
            max_diff,
            guard,
            guard_value,
            above,
            below,
            max_keys,
        })
    }
}
