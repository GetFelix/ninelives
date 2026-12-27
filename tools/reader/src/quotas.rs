//! What each person has of the cluster, and the quotas on it
//! (docs/components/volumes-and-networks.md, "Who may do what"): what
//! `vm-placement` counts of VMs and volumes and the address controller of
//! networks, each on its own output stream in `system` (0019), under
//! `used/<person>`, and the quotas themselves, which `vm-placement` writes under
//! `quota/<person>` and `quota/everyone`.

use std::collections::BTreeMap;

use felixd_core::{names, output};
use nl_quota::{Quota, Quotas, SET, Used, What};
use serde_json::Value;

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError};

const QUOTA: &str = "quota/";
const USED: &str = "used/";

/// The workloads that count, with the first writing the quotas.
const COUNTERS: [&str; 2] = ["vm-placement", "ipam"];

/// How many of each stream's latest records are read back over.
const SCAN: u64 = 1 << 20;
/// Records read at a time.
const PAGE: u64 = 256;

/// What was found, by person or [`nl_quota::EVERYONE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counted {
    pub quotas: BTreeMap<String, Quota>,
    pub used: BTreeMap<String, Used>,
    /// Whether both streams were read from their first record. If not, somebody
    /// whose things haven't changed for long may be missing.
    pub whole: bool,
}

impl Counted {
    /// What `person` may have, and whether that is a quota of their own.
    pub fn quota_of(&self, person: &str) -> (Quota, bool) {
        let mut all = Quotas::default();
        for (key, quota) in &self.quotas {
            all.take(SET, key, &quota.body());
        }
        (all.of(person), self.quotas.contains_key(person))
    }

    /// Reads both streams through `control`, a reader of `system`.
    pub async fn read<C: Log>(control: &C) -> Result<Counted, ReadError> {
        let mut found = Counted {
            quotas: BTreeMap::new(),
            used: BTreeMap::new(),
            whole: true,
        };
        for counter in COUNTERS {
            let (latest, whole) = latest(control, counter).await?;
            found.whole &= whole;
            for (key, value) in latest {
                if let Some(who) = key.strip_prefix(QUOTA) {
                    if let Some(quota) = quota(&value) {
                        found.quotas.insert(who.to_owned(), quota);
                    }
                } else if let Some(who) = key.strip_prefix(USED) {
                    let had = found.used.entry(who.to_owned()).or_default();
                    *had = had.plus(&used(&value));
                }
            }
        }
        Ok(found)
    }
}

/// The latest value of each key about quotas on what `workload` writes for
/// others, and whether the stream was read whole.
async fn latest<C: Log>(
    control: &C,
    workload: &str,
) -> Result<(BTreeMap<String, Value>, bool), ReadError> {
    let stream = StreamRef::named(&names::output_stream(workload));
    let mut found = BTreeMap::new();
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok((found, true));
    };
    let mut next = tail.saturating_sub(SCAN);
    let mut whole = next == 0;
    while next < tail {
        let end = next.saturating_add(PAGE).min(tail);
        let records = match walk::read(control, &stream, next, end).await {
            Ok(records) => records,
            Err(ReadError::Trimmed { oldest }) if oldest > next => {
                whole = false;
                next = oldest;
                continue;
            }
            Err(e) => return Err(e),
        };
        for record in &records {
            let Ok(output::Record::Output(_, said)) = output::decode(&record.payload) else {
                continue;
            };
            let key = said.key.and_then(|key| std::str::from_utf8(key).ok());
            let Some(key) = key.filter(|key| key.starts_with(QUOTA) || key.starts_with(USED))
            else {
                continue;
            };
            if said.name != "out" {
                continue;
            }
            match serde_json::from_slice::<Value>(said.payload) {
                Ok(value) if value.get("format") == Some(&1.into()) => {
                    found.insert(key.to_owned(), value);
                }
                // Gone, or in a form that this build doesn't know.
                _ => {
                    found.remove(key);
                }
            }
        }
        next = end;
    }
    Ok((found, whole))
}

fn quota(record: &Value) -> Option<Quota> {
    let mut fields = record.as_object()?.clone();
    fields.remove("format");
    Quota::read(&Value::Object(fields)).ok()
}

fn used(record: &Value) -> Used {
    let n = |what: What| {
        record
            .get(what.name())
            .and_then(Value::as_u64)
            .unwrap_or_default()
    };
    Used {
        vms: n(What::Vms),
        vcpus: n(What::Vcpus),
        memory_mib: n(What::MemoryMib),
        volumes: n(What::Volumes),
        volumes_gib: n(What::VolumesGib),
        networks: n(What::Networks),
    }
}

#[cfg(test)]
mod tests;
