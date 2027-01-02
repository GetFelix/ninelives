//! Configuration rules for `mqtt-normalize`.

use std::collections::BTreeMap;

use crate::text::is_pointer;

/// One segment of a topic pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Segment {
    /// Captures the topic segment under this field name (e.g. `{device}`).
    Capture(String),
    /// Matches a literal segment exactly.
    Literal(String),
    /// Matches any single segment (`+` or `*`).
    Wildcard,
    /// Matches all remaining segments (`#`, only valid at the end).
    MultiWildcard,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub(crate) topic_field: String,
    pub(crate) payload_field: String,
    pub(crate) pattern: Vec<Segment>,
    pub(crate) device_field: String,
    pub(crate) value_field: String,
}

impl Rules {
    /// Reads and validates settings, applying defaults for omitted keys.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message explaining why the settings are invalid.
    pub fn read(settings: impl IntoIterator<Item = (String, String)>) -> Result<Rules, String> {
        let mut given: BTreeMap<String, String> = settings.into_iter().collect();
        let mut take = |name: &str, default: &str| {
            let text = given
                .remove(name)
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| default.to_owned());
            text.trim().to_owned()
        };
        let topic_field = take("topic-field", "/topic");
        let payload_field = take("payload-field", "/payload");
        let pattern_text = take("pattern", "{site}/{zone}/{device}/{metric}");
        let device_field = take("device-field", "/device");
        let value_field = take("value-field", "/value");

        if !given.is_empty() {
            let names: Vec<&str> = given.keys().map(String::as_str).collect();
            return Err(format!("no such setting: {}", names.join(", ")));
        }

        for (name, ptr) in [
            ("topic-field", &topic_field),
            ("payload-field", &payload_field),
            ("device-field", &device_field),
            ("value-field", &value_field),
        ] {
            if !is_pointer(ptr) {
                return Err(format!(
                    "{name} must be a JSON pointer such as /topic, not {ptr:?}"
                ));
            }
        }

        let pattern = parse_pattern(&pattern_text)?;

        Ok(Rules {
            topic_field,
            payload_field,
            pattern,
            device_field,
            value_field,
        })
    }
}

fn parse_pattern(text: &str) -> Result<Vec<Segment>, String> {
    let trimmed = text.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err("pattern must not be empty".to_owned());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    let mut segments = Vec::with_capacity(parts.len());
    let last_idx = parts.len().saturating_sub(1);
    for (idx, part) in parts.into_iter().enumerate() {
        if part.is_empty() {
            return Err(format!("pattern has an empty segment in {text:?}"));
        }
        if part == "#" {
            if idx != last_idx {
                return Err("pattern wildcard # may only appear at the end".to_owned());
            }
            segments.push(Segment::MultiWildcard);
        } else if part == "+" || part == "*" {
            segments.push(Segment::Wildcard);
        } else if let Some(inner) = part.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            if inner.is_empty()
                || !inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!(
                    "pattern placeholder {{{inner}}} must use letters, digits, _ or -"
                ));
            }
            segments.push(Segment::Capture(inner.to_owned()));
        } else if part.contains('{') || part.contains('}') {
            return Err(format!("pattern segment {part:?} has unmatched braces"));
        } else {
            segments.push(Segment::Literal(part.to_owned()));
        }
    }
    Ok(segments)
}
