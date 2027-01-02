//! Configuration rules for `rate-of-change`.

use std::collections::BTreeMap;

use crate::text::is_pointer;

const MAX_KEYS_LIMIT: usize = 10_000;
const MIN_WARMUP: u64 = 2;
const MAX_WARMUP: u64 = 1_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) max_rise: Option<f64>,
    pub(crate) max_fall: Option<f64>,
    pub(crate) drift_sigma: Option<f64>,
    pub(crate) warmup: u64,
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
        let max_rise_text = take_opt("max-rise");
        let max_fall_text = take_opt("max-fall");
        let drift_sigma_text = take_opt("drift-sigma");
        let warmup_text = take_opt("warmup").unwrap_or_else(|| "5".to_owned());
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

        let max_rise = match max_rise_text {
            Some(ref s) => Some(parse_positive("max-rise", s)?),
            None => None,
        };
        let max_fall = match max_fall_text {
            Some(ref s) => Some(parse_positive("max-fall", s)?),
            None => None,
        };
        let drift_sigma = match drift_sigma_text {
            Some(ref s) => {
                let n = s
                    .parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite() && (0.5..=20.0).contains(n))
                    .ok_or_else(|| {
                        format!("drift-sigma must be a number from 0.5 to 20.0, not {s:?}")
                    })?;
                Some(n)
            }
            None => None,
        };

        if max_rise.is_none() && max_fall.is_none() && drift_sigma.is_none() {
            return Err(
                "at least one of max-rise, max-fall, or drift-sigma must be set".to_owned(),
            );
        }

        let warmup = warmup_text
            .parse::<u64>()
            .ok()
            .filter(|n| (MIN_WARMUP..=MAX_WARMUP).contains(n))
            .ok_or_else(|| {
                format!("warmup is a whole number from {MIN_WARMUP} to {MAX_WARMUP}, not {warmup_text:?}")
            })?;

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
            max_rise,
            max_fall,
            drift_sigma,
            warmup,
            max_keys,
        })
    }
}

fn parse_positive(name: &str, text: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n > 0.0)
        .ok_or_else(|| format!("{name} must be a positive number, not {text:?}"))
}
