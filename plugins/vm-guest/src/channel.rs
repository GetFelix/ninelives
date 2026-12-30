//! Host-side channel handler for one running app VM (`app-runner.md`).
//!
//! Enforces R6 (stream names come exclusively from the validated VM id handed
//! by the VM driver, never from guest bytes) and R7 (bounded frame reads,
//! broken-frame isolation with 60 s reconnect backoff, and 1 MiB/min log
//! rate-limiting).

use std::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use nl_runner::channel::{FromGuest, PROTOCOL_VERSION, ToGuest};
use nl_vm_console::wire::vm_ok;
use serde_json::json;

use crate::log_budget::{LogBudget, Verdict};

/// Reconnect backoff after a guest sends a broken frame (`app-runner.md`).
pub const BROKEN_BACKOFF: Duration = Duration::from_secs(60);

/// Returns `plg.vm.app.<vm>.state` for a validated VM id (R6).
pub fn state_stream(vm: &str) -> Option<String> {
    vm_ok(vm).then(|| format!("plg.vm.app.{vm}.state"))
}

/// Returns `plg.vm.app.<vm>.log` for a validated VM id (R6).
pub fn log_stream(vm: &str) -> Option<String> {
    vm_ok(vm).then(|| format!("plg.vm.app.{vm}.log"))
}

/// Where `nl-guest` writes validated state, figure, and log records.
pub trait Sink: Send + Sync {
    fn publish_state(&self, vm: &str, payload: Vec<u8>) -> io::Result<()>;
    fn publish_log(&self, vm: &str, payload: Vec<u8>) -> io::Result<()>;
}

/// Why one guest channel session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelFault {
    /// Guest sent an invalid or oversized frame: mark `channel: broken` and
    /// back off for [`BROKEN_BACKOFF`].
    Broken(String),
    /// Transport closed cleanly or I/O error (e.g., VM stopped/restarted).
    Closed(String),
}

impl fmt::Display for ChannelFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Broken(why) => write!(f, "broken guest channel frame: {why}"),
            Self::Closed(why) => write!(f, "guest channel closed: {why}"),
        }
    }
}

/// Runs one guest channel connection until EOF, transport error, or broken
/// frame. Sends `ToGuest::Hello` first and forwards every valid guest frame
/// (`Hello`, `State`, `Figures`, rate-limited `Log`) to `sink`.
pub fn serve_channel<S: Read + Write>(
    vm: &str,
    connection: u64,
    stream: &mut S,
    sink: &dyn Sink,
) -> Result<(), ChannelFault> {
    serve_channel_with_router(vm, connection, stream, sink, None, &mut |_, _| {})
}

/// As [`serve_channel`], also routing guest `Answer`, `Bytes`, and `Not`
/// frames through `router` and notifying `on_outcome` as each question settles
/// (including settling all in-flight questions as `Unknown` on disconnect).
pub fn serve_channel_with_router<S: Read + Write>(
    vm: &str,
    connection: u64,
    stream: &mut S,
    sink: &dyn Sink,
    mut router: Option<&mut crate::router::GuestRouter>,
    on_outcome: &mut dyn FnMut(String, crate::router::QuestionOutcome),
) -> Result<(), ChannelFault> {
    if !vm_ok(vm) {
        return Err(ChannelFault::Broken("invalid vm id".to_owned()));
    }
    let hello = ToGuest::Hello {
        version: PROTOCOL_VERSION,
        connection,
    };
    hello
        .write_to(stream)
        .map_err(|e| ChannelFault::Closed(e.to_string()))?;

    let start = Instant::now();
    let mut budget = LogBudget::new();

    loop {
        match FromGuest::read_from(stream) {
            Ok(None) => {
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(r) = router.as_deref_mut() {
                    for (key, outcome) in r.on_disconnect(now_ms) {
                        on_outcome(key, outcome);
                    }
                }
                return Ok(());
            }
            Ok(Some(frame)) => {
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                handle_frame(
                    vm,
                    now_ms,
                    frame,
                    &mut budget,
                    sink,
                    router.as_deref_mut(),
                    on_outcome,
                )
                .map_err(|e| ChannelFault::Closed(e.to_string()))?;
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(r) = router.as_deref_mut() {
                    for (key, outcome) in r.on_disconnect(now_ms) {
                        on_outcome(key, outcome);
                    }
                }
                let msg = e.to_string();
                let broken = json!({
                    "format": 1,
                    "kind": "channel",
                    "channel": "broken",
                    "reason": msg,
                });
                let _ = sink.publish_state(vm, broken.to_string().into_bytes());
                return Err(ChannelFault::Broken(msg));
            }
            Err(e) => {
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(r) = router.as_deref_mut() {
                    for (key, outcome) in r.on_disconnect(now_ms) {
                        on_outcome(key, outcome);
                    }
                }
                return Err(ChannelFault::Closed(e.to_string()));
            }
        }
    }
}

fn handle_frame(
    vm: &str,
    now_ms: u64,
    frame: FromGuest,
    budget: &mut LogBudget,
    sink: &dyn Sink,
    router: Option<&mut crate::router::GuestRouter>,
    on_outcome: &mut dyn FnMut(String, crate::router::QuestionOutcome),
) -> io::Result<()> {
    match frame {
        FromGuest::Hello {
            version,
            runner_version,
            description_sha256,
        } => {
            let rec = json!({
                "format": 1,
                "kind": "hello",
                "channel": "up",
                "version": version,
                "runner_version": runner_version,
                "description_sha256": description_sha256,
            });
            sink.publish_state(vm, rec.to_string().into_bytes())
        }
        FromGuest::State { container, state } => {
            let rec = json!({
                "format": 1,
                "kind": "state",
                "container": container,
                "status": state,
            });
            sink.publish_state(vm, rec.to_string().into_bytes())
        }
        FromGuest::Figures {
            memory_bytes,
            cpu_ms,
            volumes,
        } => {
            let rec = json!({
                "format": 1,
                "kind": "figures",
                "memory_bytes": memory_bytes,
                "cpu_ms": cpu_ms,
                "volumes": volumes,
            });
            sink.publish_state(vm, rec.to_string().into_bytes())
        }
        FromGuest::Log {
            container,
            stream,
            dropped,
            text,
        } => match budget.admit(now_ms, text.len(), dropped) {
            Verdict::Drop => Ok(()),
            Verdict::Emit {
                keep,
                dropped: total_dropped,
            } => {
                let slice = text.get(..keep).unwrap_or_default();
                let rec = json!({
                    "format": 1,
                    "container": container,
                    "stream": stream,
                    "dropped": total_dropped,
                    "text": String::from_utf8_lossy(slice),
                });
                sink.publish_log(vm, rec.to_string().into_bytes())
            }
        },
        frame @ (FromGuest::Answer { .. } | FromGuest::Bytes { .. } | FromGuest::Not { .. }) => {
            if let Some(r) = router
                && let Some((key, outcome)) = r.on_guest_frame(frame, now_ms)
            {
                on_outcome(key, outcome);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::io::Cursor;
    use std::sync::Mutex;

    use nl_runner::channel::{ContainerState, LogStream, VolumeFigure};

    use super::*;

    struct MemSink {
        states: Mutex<Vec<(String, serde_json::Value)>>,
        logs: Mutex<Vec<(String, serde_json::Value)>>,
    }

    impl MemSink {
        fn new() -> Self {
            Self {
                states: Mutex::new(Vec::new()),
                logs: Mutex::new(Vec::new()),
            }
        }
    }

    impl Sink for MemSink {
        fn publish_state(&self, vm: &str, payload: Vec<u8>) -> io::Result<()> {
            let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            self.states.lock().unwrap().push((vm.to_owned(), v));
            Ok(())
        }
        fn publish_log(&self, vm: &str, payload: Vec<u8>) -> io::Result<()> {
            let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            self.logs.lock().unwrap().push((vm.to_owned(), v));
            Ok(())
        }
    }

    struct Duplex {
        incoming: Cursor<Vec<u8>>,
        outgoing: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.outgoing.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn streams_are_strictly_bounded_by_vm_id() {
        assert_eq!(
            state_stream("openbao-vault").as_deref(),
            Some("plg.vm.app.openbao-vault.state")
        );
        assert_eq!(
            log_stream("openbao-vault").as_deref(),
            Some("plg.vm.app.openbao-vault.log")
        );
        assert_eq!(state_stream("../sys.intake"), None);
        assert_eq!(log_stream("bad.name"), None);
    }

    #[test]
    fn forwards_hello_state_figures_and_logs_and_isolates_broken_frames() {
        let mut guest_bytes = Vec::new();
        FromGuest::Hello {
            version: PROTOCOL_VERSION,
            runner_version: "0.1.0".into(),
            description_sha256: "a".repeat(64),
        }
        .write_to(&mut guest_bytes)
        .unwrap();
        FromGuest::State {
            container: "openbao".into(),
            state: ContainerState::Well,
        }
        .write_to(&mut guest_bytes)
        .unwrap();
        FromGuest::Figures {
            memory_bytes: 64 << 20,
            cpu_ms: 900,
            volumes: vec![VolumeFigure {
                name: "data".into(),
                used_bytes: 4096,
                free_bytes: 10 << 30,
            }],
        }
        .write_to(&mut guest_bytes)
        .unwrap();
        FromGuest::Log {
            container: "openbao".into(),
            stream: LogStream::Stdout,
            dropped: 0,
            text: b"OpenBao ready\n".to_vec(),
        }
        .write_to(&mut guest_bytes)
        .unwrap();

        let mut duplex = Duplex {
            incoming: Cursor::new(guest_bytes),
            outgoing: Vec::new(),
        };
        let sink = MemSink::new();
        serve_channel("openbao-vault", 7, &mut duplex, &sink).unwrap();

        // Host sent ToGuest::Hello first.
        let mut sent = Cursor::new(duplex.outgoing);
        assert_eq!(
            ToGuest::read_from(&mut sent).unwrap(),
            Some(ToGuest::Hello {
                version: PROTOCOL_VERSION,
                connection: 7,
            })
        );
        assert_eq!(sink.states.lock().unwrap().len(), 3);
        assert_eq!(sink.logs.lock().unwrap().len(), 1);
        assert_eq!(sink.logs.lock().unwrap()[0].1["text"], "OpenBao ready\n");

        // Broken oversized frame marks channel broken and returns ChannelFault::Broken.
        let bad_bytes = 999_999u32.to_be_bytes().to_vec();
        let mut bad_duplex = Duplex {
            incoming: Cursor::new(bad_bytes),
            outgoing: Vec::new(),
        };
        let bad_sink = MemSink::new();
        let err = serve_channel("openbao-vault", 8, &mut bad_duplex, &bad_sink).unwrap_err();
        assert!(matches!(err, ChannelFault::Broken(_)));
        assert_eq!(bad_sink.states.lock().unwrap()[0].1["channel"], "broken");
    }
}
