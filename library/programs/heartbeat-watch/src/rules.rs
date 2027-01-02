//! Configuration rules for `heartbeat-watch`.

use std::collections::BTreeMap;

use crate::text::{duration, is_pointer};

/// Maximum number of devices this module can track.
const MAX_KEYS_LIMIT: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub(crate) key: String,
    /// Silence threshold in microseconds.
    pub(crate) timeout: u64,
    /// Optional JSON pointer to an MQTT LWT / Sparkplug NDEATH status field.
    pub(crate) lwt_field: Option<String>,
    /// Case-insensitive value on `lwt_field` that marks a device offline immediately.
    pub(crate) lwt_value: String,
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
        let timeout_text = take_opt("timeout").unwrap_or_else(|| "2m".to_owned());
        let lwt_field = take_opt("lwt-field");
        let lwt_value = take_opt("lwt-value").unwrap_or_else(|| "offline".to_owned());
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
        if let Some(ref field) = lwt_field
            && !is_pointer(field)
        {
            return Err(format!(
                "lwt-field must be a JSON pointer such as /status, not {field:?}"
            ));
        }
        let timeout = duration(&timeout_text).filter(|t| *t > 0).ok_or_else(|| {
            format!("timeout is a length of time such as 30s, 2m, 1h or 1d, not {timeout_text:?}")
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
            timeout,
            lwt_field,
            lwt_value: lwt_value.to_ascii_lowercase(),
            max_keys,
        })
    }
}
