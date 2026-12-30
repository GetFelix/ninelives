//! Recent history of one virtual machine: driver lifecycle transitions from
//! `obs.vm-qemu` and admitted VM requests from `wl.admission.out`, both in
//! namespace `system`.

use felixd_core::{names, output};
use serde_json::Value;

use crate::path::StreamRef;
use crate::resources;
use crate::walk::{self, Log, ReadError};

/// How many records back from each stream's tail to scan.
const SCAN_RECORDS: u64 = 4_096;
const PAGE: u64 = 256;
/// Maximum history rows kept per VM.
const MAX_EVENTS: usize = 64;

/// Where a history event came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// Driver observation written to `obs.vm-qemu`.
    Driver {
        state: String,
        host: Option<String>,
        version: Option<u64>,
        epoch: Option<u64>,
    },
    /// Admission decision written to `wl.admission.out` for `ninelives:vm/*`.
    Request {
        verb: String,
        granted: bool,
        reason: Option<String>,
    },
}

/// One chronological event in a VM's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmEvent {
    /// Timestamp in microseconds since Unix epoch (from the Felix record).
    pub timestamp_micros: u64,
    /// Offset on its source stream (`obs.vm-qemu` or `wl.admission.out`).
    pub offset: u64,
    /// Source path suitable for `fx why` (e.g. `/proc/admission@89` or `obs.vm-qemu@128`).
    pub source: String,
    pub kind: EventKind,
}

/// Recent history of one VM, sorted newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmHistory {
    pub events: Vec<VmEvent>,
}

/// Reads recent driver observations and admission decisions for VM `vm_name`
/// from `control` (namespace `system`).
pub async fn read<C: Log>(control: &C, vm_name: &str) -> Result<VmHistory, ReadError> {
    let mut events = Vec::new();
    let claim_key = format!("vm-qemu.vm.{vm_name}");
    scan_driver(control, &claim_key, &mut events).await?;
    scan_admission(control, vm_name, &mut events).await?;

    // Sort newest-first by timestamp, breaking ties by offset descending.
    events.sort_by(|a, b| {
        b.timestamp_micros
            .cmp(&a.timestamp_micros)
            .then_with(|| b.offset.cmp(&a.offset))
    });
    events.truncate(MAX_EVENTS);
    Ok(VmHistory { events })
}

async fn scan_driver<C: Log>(
    control: &C,
    claim_key: &str,
    out: &mut Vec<VmEvent>,
) -> Result<(), ReadError> {
    let stream = StreamRef::named(&resources::events("vm-qemu"));
    let Some(tail) = known_tail(control, &stream).await? else {
        return Ok(());
    };
    let floor = tail.saturating_sub(SCAN_RECORDS);
    let mut to = tail;
    while to > floor && out.len() < MAX_EVENTS {
        let from = to.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, &stream, from, to).await {
            Ok(r) => r,
            Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => break,
            Err(e) => return Err(e),
        };
        for rec in records.iter().rev() {
            if !resources::event_about(&rec.payload, claim_key) {
                continue;
            }
            if let Some(ev) = decode_driver_event(rec.offset, rec.timestamp_micros, &rec.payload) {
                out.push(ev);
                if out.len() >= MAX_EVENTS {
                    break;
                }
            }
        }
        if from == floor {
            break;
        }
        to = from;
    }
    Ok(())
}

async fn scan_admission<C: Log>(
    control: &C,
    vm_name: &str,
    out: &mut Vec<VmEvent>,
) -> Result<(), ReadError> {
    let stream = StreamRef::named(&names::output_stream("admission"));
    let Some(tail) = known_tail(control, &stream).await? else {
        return Ok(());
    };
    let floor = tail.saturating_sub(SCAN_RECORDS);
    let mut to = tail;
    let mut found = 0usize;
    while to > floor && found < MAX_EVENTS {
        let from = to.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, &stream, from, to).await {
            Ok(r) => r,
            Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => break,
            Err(e) => return Err(e),
        };
        for rec in records.iter().rev() {
            if let Some(ev) =
                decode_admission_event(rec.offset, rec.timestamp_micros, &rec.payload, vm_name)
            {
                out.push(ev);
                found = found.saturating_add(1);
                if found >= MAX_EVENTS {
                    break;
                }
            }
        }
        if from == floor {
            break;
        }
        to = from;
    }
    Ok(())
}

async fn known_tail<C: Log>(control: &C, stream: &StreamRef) -> Result<Option<u64>, ReadError> {
    match walk::known_tail(control, stream).await {
        Ok(tail) => Ok(tail),
        Err(ReadError::NotWritten | ReadError::Trimmed { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

fn decode_driver_event(offset: u64, timestamp_micros: u64, payload: &[u8]) -> Option<VmEvent> {
    let v: Value = serde_json::from_slice(payload).ok()?;
    let obs = v.pointer("/value/observed")?;
    let status = obs.get("status")?;
    let state = status.get("state").and_then(Value::as_str)?.to_owned();
    let host = obs.get("host").and_then(Value::as_str).map(str::to_owned);
    let version = status
        .get("version")
        .and_then(Value::as_u64)
        .or_else(|| obs.get("acted_on").and_then(Value::as_u64));
    let epoch = obs.get("epoch").and_then(Value::as_u64);
    Some(VmEvent {
        timestamp_micros,
        offset,
        source: format!("obs.vm-qemu@{offset}"),
        kind: EventKind::Driver {
            state,
            host,
            version,
            epoch,
        },
    })
}

fn decode_admission_event(
    offset: u64,
    timestamp_micros: u64,
    payload: &[u8],
    vm_name: &str,
) -> Option<VmEvent> {
    let output::Record::Output(_, addressed) = output::decode(payload).ok()? else {
        return None;
    };
    if addressed.name != "out" {
        return None;
    }
    let v: Value = serde_json::from_slice(addressed.payload).ok()?;
    let kind_str = v.get("type").and_then(Value::as_str)?;
    let verb = kind_str
        .strip_prefix("ninelives:vm/")?
        .split('@')
        .next()?
        .to_owned();
    if v.get("key").and_then(Value::as_str) != Some(vm_name) {
        return None;
    }
    let decision = v.get("decision").and_then(Value::as_str)?;
    let granted = decision == "granted";
    let reason = if granted {
        None
    } else {
        v.get("detail")
            .or_else(|| v.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    Some(VmEvent {
        timestamp_micros,
        offset,
        source: format!("/proc/admission@{offset}"),
        kind: EventKind::Request {
            verb,
            granted,
            reason,
        },
    })
}

#[cfg(test)]
mod tests {
    use felixd_core::output::{Addressed, OutputHeader, encode_addressed};
    use serde_json::json;

    use super::*;
    use crate::testing::{MemLog, run};
    use crate::walk::Rec;

    #[test]
    fn collects_driver_events_and_admission_requests_newest_first() {
        let mut log = MemLog::default();
        let obs_payload = json!({
            "format": 1,
            "value": {
                "resource": "vm-qemu.vm.demo-vm",
                "observed": {
                    "status": {"here": true, "state": "running", "version": 89},
                    "acted_on": 89,
                    "epoch": 3,
                    "host": "compute-1"
                }
            }
        })
        .to_string()
        .into_bytes();
        let r1 = Rec {
            offset: 0,
            payload: obs_payload,
            publisher: None,
            timestamp_micros: 2_000_000,
        };
        log.streams
            .entry("obs.vm-qemu".to_owned())
            .or_default()
            .push(r1);

        let adm_json = json!({
            "format": 2,
            "decision": "granted",
            "type": "ninelives:vm/start@1",
            "key": "demo-vm",
            "body": {}
        })
        .to_string()
        .into_bytes();
        let adm_bytes = encode_addressed(
            OutputHeader::default(),
            1,
            Addressed {
                name: "out",
                key: None,
                payload: &adm_json,
            },
        )
        .unwrap();
        let r2 = Rec {
            offset: 5,
            payload: adm_bytes,
            publisher: None,
            timestamp_micros: 1_000_000,
        };
        log.streams
            .entry(names::output_stream("admission"))
            .or_default()
            .push(r2);

        run(async {
            let hist = read(&log, "demo-vm").await.unwrap();
            assert_eq!(hist.events.len(), 2);
            assert_eq!(
                hist.events[0].kind,
                EventKind::Driver {
                    state: "running".to_owned(),
                    host: Some("compute-1".to_owned()),
                    version: Some(89),
                    epoch: Some(3),
                }
            );
            assert_eq!(
                hist.events[1].kind,
                EventKind::Request {
                    verb: "start".to_owned(),
                    granted: true,
                    reason: None,
                }
            );
        });
    }
}
