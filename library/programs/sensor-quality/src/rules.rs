//! Configuration rules for `sensor-quality`.

use std::collections::BTreeMap;

use crate::text::{duration, is_pointer};

const MAX_KEYS_LIMIT: usize = 10_000;
const MAX_STUCK_COUNT: u32 = 1_000;

/// What to do with bad readings on the primary `out` stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassBad {
    /// Only send bad readings to `quarantine`, keeping `out` clean.
    Drop,
    /// Send bad readings to `quarantine` AND emit them tagged on `out`.
    Tag,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) min: Option<f64>,
    pub(crate) max: Option<f64>,
    pub(crate) max_step: Option<f64>,
    pub(crate) stuck_count: Option<u32>,
    /// Microseconds a reading may remain flat before being flagged as stuck.
    pub(crate) stuck_for: Option<u64>,
    pub(crate) pass_bad: PassBad,
    pub(crate) max_keys: usize,
}

impl Rules {
    /// Reads and validates settings, applying defaults for omitted keys.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message explaining why the settings are invalid.
    pub fn read(settings: impl IntoIterator<Item = (String, String)>) -> Result<Rules, String> {
        let mut given: BTreeMap<String, String> = settings.into_iter().collect();
        let mut take_opt = |name: &str| {
            given
                .remove(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let key = take_opt("key").unwrap_or_else(|| "/device".to_owned());
        let value = take_opt("value").unwrap_or_else(|| "/value".to_owned());
        let min_text = take_opt("min");
        let max_text = take_opt("max");
        let max_step_text = take_opt("max-step");
        let stuck_count_text = take_opt("stuck-count");
        let stuck_for_text = take_opt("stuck-for");
        let pass_bad_text = take_opt("pass-bad").unwrap_or_else(|| "drop".to_owned());
        let max_keys_text = take_opt("max-keys").unwrap_or_else(|| "1000".to_owned());

        if !given.is_empty() {
            let names: Vec<&str> = given.keys().map(String::as_str).collect();
            return Err(format!("no such setting: {}", names.join(", ")));
        }

        if !is_pointer(&key) {
            return Err(format!(
                "key must be a JSON pointer such as /device, not {key:?}"
            ));
        }
        if !is_pointer(&value) {
            return Err(format!(
                "value must be a JSON pointer such as /value, not {value:?}"
            ));
        }

        let min = match min_text {
            Some(ref s) => Some(parse_finite("min", s)?),
            None => None,
        };
        let max = match max_text {
            Some(ref s) => Some(parse_finite("max", s)?),
            None => None,
        };
        if let (Some(lo), Some(hi)) = (min, max)
            && lo > hi
        {
            return Err(format!("max ({hi}) must not be less than min ({lo})"));
        }

        let max_step = match max_step_text {
            Some(ref s) => {
                let n = parse_finite("max-step", s)?;
                if n <= 0.0 {
                    return Err(format!("max-step must be greater than 0, not {s:?}"));
                }
                Some(n)
            }
            None => None,
        };

        let stuck_count = match stuck_count_text {
            Some(ref s) => {
                let n = s
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (2..=MAX_STUCK_COUNT).contains(n))
                    .ok_or_else(|| {
                        format!(
                            "stuck-count is a whole number from 2 to {MAX_STUCK_COUNT}, not {s:?}"
                        )
                    })?;
                Some(n)
            }
            None => None,
        };

        let stuck_for = match stuck_for_text {
            Some(ref s) => {
                let d = duration(s).filter(|d| *d > 0).ok_or_else(|| {
                    format!("stuck-for is a length of time such as 30s, 5m or 1h, not {s:?}")
                })?;
                Some(d)
            }
            None => None,
        };

        let pass_bad = match pass_bad_text.as_str() {
            "drop" => PassBad::Drop,
            "tag" => PassBad::Tag,
            _ => {
                return Err(format!(
                    "pass-bad must be drop or tag, not {pass_bad_text:?}"
                ));
            }
        };

        let max_keys = max_keys_text
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_KEYS_LIMIT).contains(n))
            .ok_or_else(|| {
                format!(
                    "max-keys is a whole number from 1 to {MAX_KEYS_LIMIT}, not {max_keys_text:?}"
                )
            })?;

        Ok(Rules {
            key,
            value,
            min,
            max,
            max_step,
            stuck_count,
            stuck_for,
            pass_bad,
            max_keys,
        })
    }
}

fn parse_finite(name: &str, text: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .ok_or_else(|| format!("{name} must be a finite number, not {text:?}"))
}
