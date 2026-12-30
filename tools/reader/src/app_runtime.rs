//! Live `nl-runner` container runtime state and logs for one app VM, read from
//! `plg.vm.app.<vm>.state` and `plg.vm.app.<vm>.log` in namespace `system`
//! (`docs/components/app-runner.md`, written by `nl-guest`).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::path::{StreamRef, valid_id};
use crate::walk::{self, Log, ReadError};

/// How many records back from each stream's tail to scan.
const STATE_SCAN: u64 = 1_024;
const LOG_SCAN: u64 = 512;
const PAGE: u64 = 256;
/// Maximum log lines returned in one snapshot.
const MAX_LOGS: usize = 200;

/// Health of the host-to-guest `nl-runner` virtio-serial channel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ChannelState {
    /// No `hello` or `broken` record observed on `plg.vm.app.<vm>.state` yet.
    #[default]
    Waiting,
    /// `nl-runner` shook hands on this channel.
    Up {
        protocol_version: u32,
        runner_version: String,
        /// SHA-256 of the guest's `description.json` (provenance check R2).
        description_sha256: String,
    },
    /// `nl-guest` closed the channel after an invalid or oversized frame (R7).
    Broken { reason: String },
}

/// Lifecycle state of one container inside the app VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerStatus {
    pub name: String,
    /// One of `starting`, `up`, `well`, `ill`, `ended`, `failed` (or unknown string).
    pub status: String,
    /// Unix microseconds of the state record on `plg.vm.app.<vm>.state`.
    pub updated_micros: u64,
    /// Stream offset of the state record.
    pub offset: u64,
}

/// In-guest filesystem usage for one mounted data volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeUsage {
    pub name: String,
    pub used_bytes: u64,
    pub total_bytes: u64,
}

/// Latest in-guest resource figures reported by `nl-runner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestFigures {
    pub memory_bytes: u64,
    pub cpu_ms: u64,
    pub volumes: Vec<VolumeUsage>,
    pub updated_micros: u64,
}

/// One log record from `plg.vm.app.<vm>.log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppLogLine {
    pub offset: u64,
    pub timestamp_micros: u64,
    pub container: String,
    /// `stdout`, `stderr`, or `runner`.
    pub stream: String,
    /// Total bytes dropped before this record (guest drop + host 1 MiB/min rate limit).
    pub dropped: u64,
    pub text: String,
}

/// Combined live `nl-runner` state and recent logs for one app VM.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppRuntime {
    pub channel: ChannelState,
    /// Latest known status per container, ordered by container name.
    pub containers: BTreeMap<String, ContainerStatus>,
    pub figures: Option<GuestFigures>,
    /// Recent container and runner log lines in chronological order (oldest to newest).
    pub logs: Vec<AppLogLine>,
    /// Sum of dropped bytes reported across the scanned log window.
    pub total_dropped: u64,
}

/// Stream name for `nl-guest` app state records (`plg.vm.app.<vm>.state`).
pub fn state_stream(vm: &str) -> Option<String> {
    valid_id(vm).then(|| format!("plg.vm.app.{vm}.state"))
}

/// Stream name for `nl-guest` app log records (`plg.vm.app.<vm>.log`).
pub fn log_stream(vm: &str) -> Option<String> {
    valid_id(vm).then(|| format!("plg.vm.app.{vm}.log"))
}

/// Reads the live `nl-runner` state and recent logs for `vm_name` from `control`
/// (namespace `system`). Returns an empty `Waiting` state when the streams do
/// not exist yet.
pub async fn read<C: Log>(control: &C, vm_name: &str) -> Result<AppRuntime, ReadError> {
    let mut runtime = AppRuntime::default();
    let (Some(state_name), Some(log_name)) = (state_stream(vm_name), log_stream(vm_name)) else {
        return Ok(runtime);
    };

    read_state(control, &StreamRef::named(&state_name), &mut runtime).await?;
    read_logs(control, &StreamRef::named(&log_name), &mut runtime).await?;
    Ok(runtime)
}

async fn read_state<C: Log>(
    control: &C,
    stream: &StreamRef,
    out: &mut AppRuntime,
) -> Result<(), ReadError> {
    let Some(tail) = known_tail(control, stream).await? else {
        return Ok(());
    };
    let floor = tail.saturating_sub(STATE_SCAN);
    let mut from = floor;
    while from < tail {
        let to = from.saturating_add(PAGE).min(tail);
        let records = match walk::read(control, stream, from, to).await {
            Ok(r) => r,
            Err(ReadError::Trimmed { oldest }) if oldest < tail => {
                from = oldest;
                continue;
            }
            Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => break,
            Err(e) => return Err(e),
        };
        for rec in &records {
            apply_state_record(rec.offset, rec.timestamp_micros, &rec.payload, out);
        }
        from = to;
    }
    Ok(())
}

async fn read_logs<C: Log>(
    control: &C,
    stream: &StreamRef,
    out: &mut AppRuntime,
) -> Result<(), ReadError> {
    let Some(tail) = known_tail(control, stream).await? else {
        return Ok(());
    };
    let floor = tail.saturating_sub(LOG_SCAN);
    let mut rev_lines = Vec::new();
    let mut to = tail;
    while to > floor && rev_lines.len() < MAX_LOGS {
        let from = to.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, stream, from, to).await {
            Ok(r) => r,
            Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => break,
            Err(e) => return Err(e),
        };
        for rec in records.iter().rev() {
            if let Some(line) = decode_log_record(rec.offset, rec.timestamp_micros, &rec.payload) {
                out.total_dropped = out.total_dropped.saturating_add(line.dropped);
                rev_lines.push(line);
                if rev_lines.len() >= MAX_LOGS {
                    break;
                }
            }
        }
        if from == floor {
            break;
        }
        to = from;
    }
    rev_lines.reverse();
    out.logs = rev_lines;
    Ok(())
}

async fn known_tail<C: Log>(control: &C, stream: &StreamRef) -> Result<Option<u64>, ReadError> {
    match walk::known_tail(control, stream).await {
        Ok(tail) => Ok(tail),
        Err(ReadError::NotWritten | ReadError::Trimmed { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

fn apply_state_record(offset: u64, timestamp_micros: u64, payload: &[u8], out: &mut AppRuntime) {
    let Ok(v) = serde_json::from_slice::<Value>(payload) else {
        return;
    };
    let Some(kind) = v.get("kind").and_then(Value::as_str) else {
        return;
    };
    match kind {
        "hello" => {
            let protocol_version = v
                .get("version")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(1);
            let runner_version = v
                .get("runner_version")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let description_sha256 = v
                .get("description_sha256")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            out.channel = ChannelState::Up {
                protocol_version,
                runner_version,
                description_sha256,
            };
        }
        "channel" if v.get("channel").and_then(Value::as_str) == Some("broken") => {
            let reason = v
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("invalid guest frame")
                .to_owned();
            out.channel = ChannelState::Broken { reason };
        }
        "state" => {
            let Some(name) = v.get("container").and_then(Value::as_str) else {
                return;
            };
            let Some(status) = v.get("status").and_then(Value::as_str) else {
                return;
            };
            out.containers.insert(
                name.to_owned(),
                ContainerStatus {
                    name: name.to_owned(),
                    status: status.to_owned(),
                    updated_micros: timestamp_micros,
                    offset,
                },
            );
        }
        "figures" => {
            let memory_bytes = v.get("memory_bytes").and_then(Value::as_u64).unwrap_or(0);
            let cpu_ms = v.get("cpu_ms").and_then(Value::as_u64).unwrap_or(0);
            let volumes = v
                .get("volumes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            Some(VolumeUsage {
                                name: item.get("name")?.as_str()?.to_owned(),
                                used_bytes: item.get("used_bytes")?.as_u64()?,
                                total_bytes: item.get("total_bytes")?.as_u64()?,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.figures = Some(GuestFigures {
                memory_bytes,
                cpu_ms,
                volumes,
                updated_micros: timestamp_micros,
            });
        }
        _ => {}
    }
}

fn decode_log_record(offset: u64, timestamp_micros: u64, payload: &[u8]) -> Option<AppLogLine> {
    let v: Value = serde_json::from_slice(payload).ok()?;
    let container = v.get("container")?.as_str()?.to_owned();
    let stream = v
        .get("stream")
        .and_then(Value::as_str)
        .unwrap_or("stdout")
        .to_owned();
    let dropped = v.get("dropped").and_then(Value::as_u64).unwrap_or(0);
    let text = v.get("text")?.as_str()?.to_owned();
    Some(AppLogLine {
        offset,
        timestamp_micros,
        container,
        stream,
        dropped,
        text,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use serde_json::json;

    use super::*;
    use crate::testing::{MemLog, run};
    use crate::walk::Rec;

    fn append(log: &mut MemLog, stream: &str, payload: Value) {
        let entry = log.streams.entry(stream.to_owned()).or_default();
        let offset = u64::try_from(entry.len()).unwrap();
        entry.push(Rec {
            offset,
            payload: payload.to_string().into_bytes(),
            publisher: None,
            timestamp_micros: offset.saturating_add(1).saturating_mul(1_000_000),
        });
    }

    #[test]
    fn empty_streams_return_waiting_state() {
        let log = MemLog::default();
        let rt = run(read(&log, "openbao-vault")).unwrap();
        assert_eq!(rt.channel, ChannelState::Waiting);
        assert!(rt.containers.is_empty());
        assert!(rt.figures.is_none());
        assert!(rt.logs.is_empty());
        assert_eq!(rt.total_dropped, 0);
    }

    #[test]
    fn folds_hello_container_states_figures_and_logs() {
        let mut log = MemLog::default();
        let state = state_stream("openbao-vault").unwrap();
        let logs = log_stream("openbao-vault").unwrap();

        append(
            &mut log,
            &state,
            json!({
                "format": 1,
                "kind": "hello",
                "channel": "up",
                "version": 1,
                "runner_version": "0.1.0",
                "description_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        );
        append(
            &mut log,
            &state,
            json!({"format": 1, "kind": "state", "container": "openbao", "status": "starting"}),
        );
        append(
            &mut log,
            &state,
            json!({"format": 1, "kind": "state", "container": "openbao", "status": "well"}),
        );
        append(
            &mut log,
            &state,
            json!({
                "format": 1,
                "kind": "figures",
                "memory_bytes": 67_108_864u64,
                "cpu_ms": 1_250u64,
                "volumes": [{"name": "data", "used_bytes": 1024u64, "total_bytes": 4_294_967_296u64}]
            }),
        );
        append(
            &mut log,
            &logs,
            json!({"format": 1, "container": "openbao", "stream": "stdout", "dropped": 0, "text": "OpenBao server started\n"}),
        );
        append(
            &mut log,
            &logs,
            json!({"format": 1, "container": "openbao", "stream": "stderr", "dropped": 128, "text": "sealed\n"}),
        );

        let rt = run(read(&log, "openbao-vault")).unwrap();
        assert_eq!(
            rt.channel,
            ChannelState::Up {
                protocol_version: 1,
                runner_version: "0.1.0".to_owned(),
                description_sha256:
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            }
        );
        assert_eq!(rt.containers.len(), 1);
        assert_eq!(rt.containers["openbao"].status, "well");
        let figs = rt.figures.as_ref().unwrap();
        assert_eq!(figs.memory_bytes, 67_108_864);
        assert_eq!(figs.cpu_ms, 1_250);
        assert_eq!(figs.volumes.len(), 1);
        assert_eq!(figs.volumes[0].name, "data");
        assert_eq!(rt.logs.len(), 2);
        assert_eq!(rt.logs[0].text, "OpenBao server started\n");
        assert_eq!(rt.logs[1].stream, "stderr");
        assert_eq!(rt.total_dropped, 128);
    }

    #[test]
    fn broken_channel_overrides_previous_hello() {
        let mut log = MemLog::default();
        let state = state_stream("bad-app").unwrap();
        append(
            &mut log,
            &state,
            json!({"format": 1, "kind": "hello", "channel": "up", "version": 1, "runner_version": "0.1.0", "description_sha256": "deadbeef"}),
        );
        append(
            &mut log,
            &state,
            json!({"format": 1, "kind": "channel", "channel": "broken", "reason": "frame too large"}),
        );

        let rt = run(read(&log, "bad-app")).unwrap();
        assert_eq!(
            rt.channel,
            ChannelState::Broken {
                reason: "frame too large".to_owned()
            }
        );
    }

    #[test]
    fn rejects_invalid_vm_names_for_stream_paths() {
        assert_eq!(state_stream("../sys.intake"), None);
        assert_eq!(log_stream("bad.name"), None);
        assert_eq!(
            state_stream("openbao-vault").as_deref(),
            Some("plg.vm.app.openbao-vault.state")
        );
    }
}
