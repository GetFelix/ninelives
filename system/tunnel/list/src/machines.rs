//! The list that the workload writes and every machine reads: one record,
//! the whole list each time, so nobody ever acts on a part of one.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{Key, MAX_MACHINES, Place, is_name, is_reachable};

/// The workload that writes it, the output it writes it to, which is its view
/// as well, and the record's key there.
pub const WORKLOAD: &str = "tunnel";
pub const OUTPUT: &str = "out";
pub const KEY: &str = "machines";

/// The machines in the tunnel, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Machines(pub BTreeMap<String, Place>);

impl Machines {
    pub fn write(&self) -> String {
        let machine = |(name, Place { key, address }): (&String, &Place)| {
            // Neither a name nor the others need escaping.
            format!(r#""{name}":{{"key":"{key}","address":"{address}"}}"#)
        };
        let machines: Vec<String> = self.0.iter().map(machine).collect();
        let machines = machines.join(",");
        format!(r#"{{"format":1,"machines":{{{machines}}}}}"#)
    }

    /// Reads a record, all of it or nothing: to leave a machine out is to cut
    /// it off.
    pub fn read(raw: &[u8]) -> Option<Machines> {
        let value: Value = serde_json::from_slice(raw).ok()?;
        if value.get("format").and_then(Value::as_u64) != Some(1) {
            return None;
        }
        let entries = value.get("machines")?.as_object()?;
        let mut places = BTreeSet::new();
        let machines = entries.iter().map(|(name, entry)| {
            let text = |key: &str| entry.get(key).and_then(Value::as_str);
            let place = Place {
                key: Key::read(text("key")?)?,
                address: text("address")?.parse().ok()?,
            };
            let ok = is_name(name) && is_reachable(place.address);
            // net-bridge takes no list with one key twice.
            (ok && places.insert(place.key.place())).then(|| (name.clone(), place))
        });
        let machines: BTreeMap<String, Place> = machines.collect::<Option<_>>()?;
        (machines.len() <= MAX_MACHINES).then_some(Machines(machines))
    }

    /// The machines that `me` sends guests' frames to, if the list has `me`
    /// with the key it has now. A list without it is from before it started, or
    /// from while it couldn't say that it is there, and says nothing about whom
    /// it should cut off.
    pub fn others(&self, me: &str, key: Key) -> Option<Vec<Place>> {
        if self.0.get(me)?.key != key {
            return None;
        }
        let others = self.0.iter().filter(|(name, _)| *name != me);
        Some(others.map(|(_, place)| *place).collect())
    }
}
