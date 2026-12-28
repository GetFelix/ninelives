//! The places in a JSON record that a setting of the kind `field` can name, as
//! JSON pointers (RFC 6901).

use serde_json::Value;

/// The most places a record is taken apart into.
const MOST: usize = 200;

/// One value in a record and where it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    /// Such as `/reading/0`.
    pub at: String,
    pub value: Value,
}

/// Every value in `record` that holds no others, by key, at most 200. Empty for a record that is no JSON object or list.
pub fn places(record: &[u8]) -> Vec<Place> {
    let mut found = Vec::new();
    if let Ok(value) = serde_json::from_slice::<Value>(record) {
        take(&value, &mut String::new(), &mut found);
    }
    found
}

fn take(value: &Value, at: &mut String, found: &mut Vec<Place>) {
    let mut each = |key: &str, value: &Value| {
        let length = at.len();
        at.push('/');
        at.push_str(&key.replace('~', "~0").replace('/', "~1"));
        match value {
            Value::Object(inner) if !inner.is_empty() => take(value, at, found),
            Value::Array(inner) if !inner.is_empty() => take(value, at, found),
            _ if found.len() < MOST => found.push(Place {
                at: at.clone(),
                value: value.clone(),
            }),
            _ => {}
        }
        at.truncate(length);
    };
    match value {
        Value::Object(fields) => fields.iter().for_each(|(key, value)| each(key, value)),
        Value::Array(items) => {
            let items = items.iter().enumerate();
            items.for_each(|(n, value)| each(&n.to_string(), value));
        }
        _ => {}
    }
}

/// What is at `at` in `record`: the whole record when `at` is empty.
pub fn at(record: &[u8], at: &str) -> Option<Value> {
    let value: Value = serde_json::from_slice(record).ok()?;
    value.pointer(at).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(record: &str) -> Vec<String> {
        places(record.as_bytes())
            .into_iter()
            .map(|p| p.at)
            .collect()
    }

    #[test]
    fn a_record_is_taken_apart_down_to_its_values() {
        let record = r#"{"key":"hall","reading":[20.5,{"unit":"C"}],"empty":{},"none":null}"#;
        let mut want = ["/empty", "/key", "/none", "/reading/0", "/reading/1/unit"];
        want.sort_unstable();
        let mut got = all(record);
        got.sort_unstable();
        assert_eq!(got, want);
        for place in places(record.as_bytes()) {
            assert_eq!(at(record.as_bytes(), &place.at), Some(place.value));
        }
    }

    #[test]
    fn a_key_with_a_slash_or_a_tilde_is_found_again() {
        let record = r#"{"a/b":1,"c~d":2}"#;
        assert_eq!(all(record), ["/a~1b", "/c~0d"]);
        assert_eq!(at(record.as_bytes(), "/a~1b"), Some(1.into()));
    }

    #[test]
    fn what_is_no_record_of_fields_has_no_places() {
        for record in ["", "plain text", "4", "\"text\"", "{", "{}", "[]"] {
            assert!(all(record).is_empty(), "{record}");
        }
        assert_eq!(at(b"4", ""), Some(4.into()));
        assert_eq!(at(b"{\"a\":1}", "/b"), None);
    }

    #[test]
    fn a_record_of_very_many_values_is_cut() {
        let record = format!("[{}]", vec!["1"; 1_000].join(","));
        assert_eq!(all(&record).len(), MOST);
    }
}
