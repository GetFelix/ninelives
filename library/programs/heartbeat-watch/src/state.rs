//! Device liveness tracking, O(k log N) silence sweep, and chunked snapshots.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::text::{span, time};
use crate::{ALERT, OUT, Rules};

/// Rejection codes matching felixd's library stream convention.
pub mod code {
    /// The record is not valid JSON or not a JSON object.
    pub const NOT_JSON: u32 = 1;
    /// The device key field is missing or empty.
    pub const NO_FIELD: u32 = 2;
    /// Tracking another device would exceed `max-keys`.
    pub const TOO_MANY_KEYS: u32 = 3;
}

/// Number of hash-partitioned chunks for tracked devices in a snapshot.
const BUCKETS: usize = 32;

/// Why a record was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: u32,
    pub why: String,
}

/// One output record written by this workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub name: &'static str,
    pub key: String,
    pub payload: Vec<u8>,
}

/// The snapshot bytes do not match this layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Status {
    Online,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Device {
    last_seen: u64,
    status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Meta {
    last_clock: u64,
    alerts: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    meta: Meta,
    devices: BTreeMap<String, Device>,
    /// Ordered index of currently `Online` devices by `(last_seen, device_id)` so
    /// sweeping timed-out devices is O(expired * log N).
    online_by_seen: BTreeSet<(u64, String)>,
}

impl State {
    /// Processes one incoming record at broker time `at` (microseconds).
    ///
    /// # Errors
    ///
    /// Returns [`Refused`] if the input is not a JSON object, lacks the key field,
    /// or would exceed `max-keys`.
    pub fn take(&mut self, rules: &Rules, at: u64, record: &[u8]) -> Result<Vec<Written>, Refused> {
        let root: Value = serde_json::from_slice(record).map_err(|_| Refused {
            code: code::NOT_JSON,
            why: "record is not valid JSON".to_owned(),
        })?;
        let Some(root_obj) = root.as_object() else {
            return Err(Refused {
                code: code::NOT_JSON,
                why: "record must be a JSON object".to_owned(),
            });
        };

        let device_id = scalar_string(root.pointer(&rules.key)).ok_or_else(|| Refused {
            code: code::NO_FIELD,
            why: format!("missing device key at {}", rules.key),
        })?;

        if !self.devices.contains_key(&device_id) && self.devices.len() >= rules.max_keys {
            return Err(Refused {
                code: code::TOO_MANY_KEYS,
                why: format!("already tracking {} devices (max-keys)", rules.max_keys),
            });
        }

        let now = self.meta.last_clock.max(at);
        self.meta.last_clock = now;

        let site = root_obj
            .get("site")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let zone = root_obj
            .get("zone")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let is_lwt_offline = rules
            .lwt_field
            .as_deref()
            .and_then(|ptr| root.pointer(ptr))
            .is_some_and(|val| matches_lwt(val, &rules.lwt_value));

        let mut written = Vec::new();

        if is_lwt_offline {
            let prev = self.devices.get(&device_id).cloned();
            let was_offline = prev.as_ref().is_some_and(|d| d.status == Status::Offline);
            let last_seen = prev.as_ref().map_or(now, |d| d.last_seen);
            if let Some(old) = &prev
                && old.status == Status::Online
            {
                self.online_by_seen
                    .remove(&(old.last_seen, device_id.clone()));
            }
            let updated = Device {
                last_seen,
                status: Status::Offline,
                site: site.or_else(|| prev.as_ref().and_then(|d| d.site.clone())),
                zone: zone.or_else(|| prev.as_ref().and_then(|d| d.zone.clone())),
            };
            let silent_micros = now.saturating_sub(last_seen);
            let silent_secs = silent_micros.checked_div(1_000_000).unwrap_or_default();
            let field_label = rules.lwt_field.as_deref().unwrap_or("lwt");
            let reason = format!(
                "{device_id} reported offline ({field_label}={}).",
                rules.lwt_value
            );
            let out_record = build_record(
                &device_id,
                &updated,
                "offline",
                silent_secs,
                now,
                Some(&reason),
                false,
            );
            written.push(make_written(OUT, &device_id, out_record));
            if !was_offline {
                self.meta.alerts = self.meta.alerts.saturating_add(1);
                let alert_record = build_record(
                    &device_id,
                    &updated,
                    "offline",
                    silent_secs,
                    now,
                    Some(&reason),
                    true,
                );
                written.push(make_written(ALERT, &device_id, alert_record));
            }
            self.devices.insert(device_id.clone(), updated);
        } else {
            let prev = self.devices.get(&device_id).cloned();
            if let Some(old) = &prev
                && old.status == Status::Online
            {
                self.online_by_seen
                    .remove(&(old.last_seen, device_id.clone()));
            }
            let was_offline = prev.as_ref().is_some_and(|d| d.status == Status::Offline);
            let silent_micros = prev.as_ref().map_or(0, |d| now.saturating_sub(d.last_seen));
            let silent_secs = silent_micros.checked_div(1_000_000).unwrap_or_default();

            let updated = Device {
                last_seen: now,
                status: Status::Online,
                site: site.or_else(|| prev.as_ref().and_then(|d| d.site.clone())),
                zone: zone.or_else(|| prev.as_ref().and_then(|d| d.zone.clone())),
            };
            self.online_by_seen.insert((now, device_id.clone()));

            if was_offline {
                let reason = format!("{device_id} recovered after {}.", span(silent_micros));
                let out_record = build_record(
                    &device_id,
                    &updated,
                    "recovered",
                    silent_secs,
                    now,
                    Some(&reason),
                    false,
                );
                let alert_record = build_record(
                    &device_id,
                    &updated,
                    "recovered",
                    silent_secs,
                    now,
                    Some(&reason),
                    true,
                );
                written.push(make_written(OUT, &device_id, out_record));
                written.push(make_written(ALERT, &device_id, alert_record));
            } else {
                let out_record = build_record(&device_id, &updated, "online", 0, now, None, false);
                written.push(make_written(OUT, &device_id, out_record));
            }
            self.devices.insert(device_id.clone(), updated);
        }

        // Sweep all other online devices that have been silent for at least `rules.timeout`.
        let mut expired = Vec::new();
        while let Some((seen, _)) = self.online_by_seen.first() {
            if now.saturating_sub(*seen) >= rules.timeout {
                if let Some(entry) = self.online_by_seen.pop_first() {
                    expired.push(entry);
                }
            } else {
                break;
            }
        }
        // Sort expired keys deterministically by device id.
        expired.sort_by(|a, b| a.1.cmp(&b.1));
        for (seen, id) in expired {
            if let Some(dev) = self.devices.get_mut(&id) {
                dev.status = Status::Offline;
                let silent_micros = now.saturating_sub(seen);
                let silent_secs = silent_micros.checked_div(1_000_000).unwrap_or_default();
                let reason = format!(
                    "{id} has been silent for {} (timeout {}).",
                    span(silent_micros),
                    span(rules.timeout)
                );
                self.meta.alerts = self.meta.alerts.saturating_add(1);
                let out_record =
                    build_record(&id, dev, "offline", silent_secs, now, Some(&reason), false);
                let alert_record =
                    build_record(&id, dev, "offline", silent_secs, now, Some(&reason), true);
                written.push(make_written(OUT, &id, out_record));
                written.push(make_written(ALERT, &id, alert_record));
            }
        }

        Ok(written)
    }

    /// Inspection summary for debugging and replay verification.
    #[must_use]
    pub fn inspect(&self) -> Value {
        let online = self
            .devices
            .values()
            .filter(|d| d.status == Status::Online)
            .count();
        let offline = self.devices.len().saturating_sub(online);
        json!({
            "tracked": self.devices.len(),
            "online": online,
            "offline": offline,
            "alerts": self.meta.alerts,
        })
    }

    /// Encodes the state into deterministic hash-partitioned chunks.
    #[must_use]
    pub fn chunks(&self) -> Vec<Vec<u8>> {
        let mut chunks = vec![bytes(&self.meta)];
        chunks.extend(buckets(&self.devices));
        chunks
    }

    /// Restores state from chunks produced by [`State::chunks`].
    ///
    /// # Errors
    ///
    /// Returns [`Unreadable`] if the chunks do not match this snapshot layout.
    pub fn restored(chunks: &[Vec<u8>]) -> Result<State, Unreadable> {
        let (meta_bytes, rest) = chunks.split_first().ok_or(Unreadable)?;
        if rest.len() != BUCKETS {
            return Err(Unreadable);
        }
        let meta: Meta = serde_json::from_slice(meta_bytes).map_err(|_| Unreadable)?;
        let devices: BTreeMap<String, Device> = gathered(rest)?;
        let online_by_seen: BTreeSet<(u64, String)> = devices
            .iter()
            .filter(|(_, d)| d.status == Status::Online)
            .map(|(id, d)| (d.last_seen, id.clone()))
            .collect();
        Ok(State {
            meta,
            devices,
            online_by_seen,
        })
    }
}

fn build_record(
    device_id: &str,
    device: &Device,
    state: &str,
    silent_secs: u64,
    now: u64,
    reason: Option<&str>,
    is_alert: bool,
) -> Value {
    let mut obj = Map::new();
    obj.insert("device".to_owned(), Value::String(device_id.to_owned()));
    if let Some(site) = &device.site {
        obj.insert("site".to_owned(), Value::String(site.clone()));
    }
    if let Some(zone) = &device.zone {
        obj.insert("zone".to_owned(), Value::String(zone.clone()));
    }
    obj.insert("state".to_owned(), Value::String(state.to_owned()));
    obj.insert("silent_secs".to_owned(), json!(silent_secs));
    obj.insert(
        "last_seen".to_owned(),
        Value::String(time(device.last_seen)),
    );
    obj.insert("ts".to_owned(), Value::String(time(now)));
    if let Some(why) = reason {
        obj.insert("reason".to_owned(), Value::String(why.to_owned()));
    }
    if is_alert {
        obj.insert("alert".to_owned(), Value::Bool(true));
    }
    Value::Object(obj)
}

fn matches_lwt(val: &Value, expected_lower: &str) -> bool {
    match val {
        Value::String(s) => s.trim().to_ascii_lowercase() == expected_lower,
        Value::Bool(b) => (if *b { "true" } else { "false" }) == expected_lower,
        Value::Number(n) => n.to_string() == expected_lower,
        _ => false,
    }
}

fn scalar_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn make_written(name: &'static str, key: &str, payload: Value) -> Written {
    Written {
        name,
        key: key.to_owned(),
        payload: payload.to_string().into_bytes(),
    }
}

fn buckets<V: Serialize>(all: &BTreeMap<String, V>) -> impl Iterator<Item = Vec<u8>> {
    let mut buckets: Vec<Vec<(&String, &V)>> = (0..BUCKETS).map(|_| Vec::new()).collect();
    for (name, value) in all {
        if let Some(bucket) = buckets.get_mut(bucket_of(name)) {
            bucket.push((name, value));
        }
    }
    let written: Vec<Vec<u8>> = buckets.iter().map(bytes).collect();
    written.into_iter()
}

fn gathered<V: for<'a> Deserialize<'a>>(
    chunks: &[Vec<u8>],
) -> Result<BTreeMap<String, V>, Unreadable> {
    let mut all: Vec<(String, V)> = Vec::new();
    for chunk in chunks {
        let bucket: Vec<(String, V)> = serde_json::from_slice(chunk).map_err(|_| Unreadable)?;
        all.extend(bucket);
    }
    Ok(all.into_iter().collect())
}

fn bucket_of(name: &str) -> usize {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let of = u64::try_from(BUCKETS).unwrap_or(1);
    usize::try_from(hash.checked_rem(of).unwrap_or_default()).unwrap_or_default()
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}
