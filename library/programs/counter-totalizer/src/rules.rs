//! Configuration parsing and validation for `counter-totalizer`.

use std::collections::BTreeMap;

use crate::text::{duration_micros, is_pointer};

/// Maximum keys supported by `counter-totalizer`.
pub(crate) const MAX_KEYS_LIMIT: usize = 10_000;

/// Operating mode of the totalizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Trapezoidal integration of instantaneous rate over time.
    Integrate,
    /// Monotonic pulse/meter counter with rollover/reset detection.
    Counter,
}

impl Mode {
    /// Canonical lowercase name of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Integrate => "integrate",
            Mode::Counter => "counter",
        }
    }
}

/// Time base for `integrate` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateUnit {
    PerSec,
    PerMin,
    PerHour,
}

impl RateUnit {
    /// Microseconds per unit of the rate's denominator.
    #[must_use]
    pub const fn micros_per_unit(self) -> f64 {
        match self {
            RateUnit::PerSec => 1_000_000.0,
            RateUnit::PerMin => 60_000_000.0,
            RateUnit::PerHour => 3_600_000_000.0,
        }
    }
}

/// Validated settings for `counter-totalizer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub(crate) mode: Mode,
    pub(crate) value: String,
    pub(crate) key: Option<String>,
    pub(crate) rate_unit: RateUnit,
    pub(crate) bucket_micros: u64,
    pub(crate) unit: Option<String>,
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
            None | Some("integrate") => Mode::Integrate,
            Some("counter") => Mode::Counter,
            Some(other) => {
                return Err(format!("mode must be integrate or counter, not {other:?}"));
            }
        };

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

        let rate_unit = match given.remove("rate-unit").as_deref() {
            None | Some("per-hour") => RateUnit::PerHour,
            Some("per-sec") => RateUnit::PerSec,
            Some("per-min") => RateUnit::PerMin,
            Some(other) => {
                return Err(format!(
                    "rate-unit must be per-sec, per-min or per-hour, not {other:?}"
                ));
            }
        };

        let bucket_micros = match given.remove("bucket") {
            Some(b) => duration_micros(&b)
                .filter(|d| *d >= 1_000_000)
                .ok_or_else(|| format!("bucket must be a duration of at least 1s, not {b:?}"))?,
            None => 3_600_000_000,
        };

        let unit = given
            .remove("unit")
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());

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
            value,
            key,
            rate_unit,
            bucket_micros,
            unit,
            max_keys,
        })
    }
}
