//! Configuration rules for `smooth-signal`.

use std::collections::BTreeMap;

use crate::text::is_pointer;

const MAX_KEYS_LIMIT: usize = 10_000;
const MIN_WINDOW: usize = 3;
const MAX_WINDOW: usize = 25;

/// Signal smoothing algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Exponentially weighted moving average.
    Ewma,
    /// Rolling median over the last `window` samples.
    Median,
    /// Hampel MAD outlier replacement over the last `window` samples.
    Hampel,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) method: Method,
    pub(crate) alpha: f64,
    pub(crate) window: usize,
    pub(crate) hampel_sigma: f64,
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
        let method_text = take_opt("method").unwrap_or_else(|| "ewma".to_owned());
        let alpha_text = take_opt("alpha").unwrap_or_else(|| "0.3".to_owned());
        let window_text = take_opt("window").unwrap_or_else(|| "5".to_owned());
        let hampel_sigma_text = take_opt("hampel-sigma").unwrap_or_else(|| "3.0".to_owned());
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

        let method = match method_text.as_str() {
            "ewma" => Method::Ewma,
            "median" => Method::Median,
            "hampel" => Method::Hampel,
            _ => {
                return Err(format!(
                    "method must be ewma, median, or hampel, not {method_text:?}"
                ));
            }
        };

        let alpha = alpha_text
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite() && (0.01..=1.0).contains(n))
            .ok_or_else(|| {
                format!("alpha must be a number from 0.01 to 1.0, not {alpha_text:?}")
            })?;

        let window = window_text
            .parse::<usize>()
            .ok()
            .filter(|n| (MIN_WINDOW..=MAX_WINDOW).contains(n))
            .ok_or_else(|| {
                format!(
                    "window is a whole number from {MIN_WINDOW} to {MAX_WINDOW}, not {window_text:?}"
                )
            })?;

        let hampel_sigma = hampel_sigma_text
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite() && (0.5..=10.0).contains(n))
            .ok_or_else(|| {
                format!("hampel-sigma must be a number from 0.5 to 10.0, not {hampel_sigma_text:?}")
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
            method,
            alpha,
            window,
            hampel_sigma,
            max_keys,
        })
    }
}
