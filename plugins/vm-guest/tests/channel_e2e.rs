//! End-to-end host-side channel and resilience tests for `nl-guest` (#508).
//!
//! Verifies:
//! - R4 / R5: killing a guest/channel mid-flight while a question is in flight
//!   settles the question as `QuestionOutcome::Unknown` (never double-fires,
//!   never hangs, never returns partial HTTP bytes).
//! - R6 / R7: a hostile guest flooding the virtio-serial channel with >1 MiB
//!   logs, oversized frames, malformed JSON, or truncated framing is strictly
//!   bounded and isolated, and never slows or contaminates another VM's
//!   concurrent channel.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nl_runner::channel::{
    ContainerState, FromGuest, LogStream, MAX_BODY_BYTES, MAX_CHUNK, NotReason, PROTOCOL_VERSION,
    ToGuest, VolumeFigure,
};
use nl_vm_guest::channel::{ChannelFault, Sink, serve_channel_with_router};
use nl_vm_guest::log_budget::MAX_BYTES_PER_MIN;
use nl_vm_guest::router::{GuestRouter, QuestionOutcome, QuestionRequest, SubmitVerdict};

#[derive(Default)]
struct RecordingSink {
    states: Mutex<Vec<(String, serde_json::Value)>>,
    logs: Mutex<Vec<(String, serde_json::Value)>>,
}

impl Sink for RecordingSink {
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

/// R4 / R5: a guest killed mid-flight before answering (or mid-body before
/// `last = true`) settles strictly as `QuestionOutcome::Unknown`, encodes to
/// the exact JSON `nl-door` expects, and is never re-sent on a duplicate submit
/// before deadline.
#[test]
fn mid_flight_guest_kill_records_unknown_and_never_double_fires() {
    let (mut host_sock, mut guest_sock) = UnixStream::pair().unwrap();
    host_sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    guest_sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let mut router = GuestRouter::new();
    let req_before_answer = QuestionRequest {
        call_key: "call-charge-1#1".into(),
        epoch: 10,
        answer: 0,
        within_ms: 5_000,
        deadline_ms: 100_000,
        content_type: "application/json".into(),
        param: None,
        body: br#"{"amount_cents":4200}"#.to_vec(),
    };
    let req_mid_body = QuestionRequest {
        call_key: "call-charge-2#1".into(),
        epoch: 10,
        answer: 0,
        within_ms: 5_000,
        deadline_ms: 100_000,
        content_type: "application/json".into(),
        param: Some("inv-7".into()),
        body: br#"{"confirm":true}"#.to_vec(),
    };

    let frames_1 = match router.submit(req_before_answer.clone(), 1_000) {
        SubmitVerdict::Send { frames, .. } => frames,
        other => panic!("expected Send, got {other:?}"),
    };
    let (q2_id, frames_2) = match router.submit(req_mid_body.clone(), 1_000) {
        SubmitVerdict::Send {
            question_id,
            frames,
        } => (question_id, frames),
        other => panic!("expected Send, got {other:?}"),
    };

    // Guest thread receives Hello + both Ask requests, starts answering q2
    // partially (Answer + partial Bytes with last=false), then dies abruptly
    // without finishing either question.
    let guest = thread::spawn(move || {
        assert!(matches!(
            ToGuest::read_from(&mut guest_sock).unwrap(),
            Some(ToGuest::Hello {
                version: PROTOCOL_VERSION,
                connection: 1,
            })
        ));
        // Read Ask + Bytes for both questions.
        let mut saw_asks = 0usize;
        let mut saw_last_bytes = 0usize;
        while saw_last_bytes < 2 {
            match ToGuest::read_from(&mut guest_sock).unwrap().unwrap() {
                ToGuest::Ask { .. } => saw_asks += 1,
                ToGuest::Bytes { last: true, .. } => saw_last_bytes += 1,
                _ => {}
            }
        }
        assert_eq!(saw_asks, 2);

        // Send partial response for q2, then drop socket (simulating SIGKILL).
        FromGuest::Answer {
            question: q2_id,
            status: 200,
            content_type: "application/json".into(),
        }
        .write_to(&mut guest_sock)
        .unwrap();
        FromGuest::Bytes {
            question: q2_id,
            last: false,
            data: br#"{"partial":"#.to_vec(),
        }
        .write_to(&mut guest_sock)
        .unwrap();
        guest_sock.flush().unwrap();
        drop(guest_sock);
    });

    // Write the submitted question frames right after serve_channel sends Hello.
    let mut writer = host_sock.try_clone().unwrap();
    let host_writer = thread::spawn(move || {
        for f in frames_1.iter().chain(frames_2.iter()) {
            f.write_to(&mut writer).unwrap();
        }
        writer.flush().unwrap();
    });

    let sink = RecordingSink::default();
    let mut settled = Vec::new();
    let res = serve_channel_with_router(
        "payments-app",
        1,
        &mut host_sock,
        &sink,
        Some(&mut router),
        &mut |key, outcome| settled.push((key, outcome)),
    );
    assert!(res.is_ok(), "clean EOF after guest kill: {res:?}");
    host_writer.join().unwrap();
    guest.join().unwrap();

    // Both in-flight questions settled strictly as Unknown (never partial Http).
    assert_eq!(
        settled,
        vec![
            ("call-charge-1#1".to_owned(), QuestionOutcome::Unknown),
            ("call-charge-2#1".to_owned(), QuestionOutcome::Unknown),
        ]
    );
    assert_eq!(router.in_flight_count(), 0);
    // Partial response body is freed; only small settled Unknown metadata remains until deadline.
    assert!(router.buffered_bytes() <= 128);

    // Wire JSON matches nl-door's GuestReply::Unknown exactly.
    let wire = serde_json::to_value(&settled[0].1).unwrap();
    assert_eq!(wire, serde_json::json!({"outcome": "unknown"}));

    // Re-submitting the same call_key before deadline returns remembered Unknown
    // immediately and NEVER re-sends frames into the guest (R5).
    assert_eq!(
        router.submit(req_before_answer, 2_000),
        SubmitVerdict::Immediate(QuestionOutcome::Unknown)
    );
    assert_eq!(
        router.submit(req_mid_body, 2_000),
        SubmitVerdict::Immediate(QuestionOutcome::Unknown)
    );
}

/// R6 / R7: a hostile VM flooding logs (>1.5 MiB), oversized frames, malformed
/// JSON, and truncated headers cannot delay, panic, or pollute a concurrent
/// healthy VM's channel.
#[test]
fn hostile_guest_flood_and_broken_frames_never_slow_or_break_other_vm() {
    let sink = Arc::new(RecordingSink::default());

    // --- VM A: hostile guest (session 1: 1.5 MiB log flood + oversized frame) ---
    let (mut hostile_host_1, mut hostile_guest_1) = UnixStream::pair().unwrap();
    // --- VM A: hostile guest (session 2: invalid JSON payload) ---
    let (mut hostile_host_2, mut hostile_guest_2) = UnixStream::pair().unwrap();
    // --- VM B: healthy web+db app VM ---
    let (mut victim_host, mut victim_guest) = UnixStream::pair().unwrap();
    for s in [
        &hostile_host_1,
        &hostile_guest_1,
        &hostile_host_2,
        &hostile_guest_2,
        &victim_host,
        &victim_guest,
    ] {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    }

    let sink_hostile = Arc::clone(&sink);
    let hostile_host_thread = thread::spawn(move || {
        let err1 = serve_channel_with_router(
            "hostile-flood",
            1,
            &mut hostile_host_1,
            sink_hostile.as_ref(),
            None,
            &mut |_, _| {},
        )
        .unwrap_err();
        let err2 = serve_channel_with_router(
            "hostile-flood",
            2,
            &mut hostile_host_2,
            sink_hostile.as_ref(),
            None,
            &mut |_, _| {},
        )
        .unwrap_err();
        (err1, err2)
    });

    let hostile_guest_thread = thread::spawn(move || {
        let _ = ToGuest::read_from(&mut hostile_guest_1);
        // Blast 1.5 MiB of rapid logs (200 * 8 KiB = 1.6 MiB > 1 MiB/min budget).
        let chunk = vec![b'X'; 8 * 1024];
        for _ in 0..200 {
            let frame = FromGuest::Log {
                container: "spammer".into(),
                stream: LogStream::Stdout,
                dropped: 0,
                text: chunk.clone(),
            };
            if frame.write_to(&mut hostile_guest_1).is_err() {
                break;
            }
        }
        // Follow up with an oversized frame header (> 64 KiB cap).
        let _ = hostile_guest_1.write_all(&999_999u32.to_be_bytes());
        let _ = hostile_guest_1.flush();
        drop(hostile_guest_1);

        // Second session: send valid length header with corrupt non-JSON bytes.
        let _ = ToGuest::read_from(&mut hostile_guest_2);
        let garbage = b"\xff\xfenot-valid-json{{{";
        let len = u32::try_from(garbage.len()).unwrap().to_be_bytes();
        let _ = hostile_guest_2.write_all(&len);
        let _ = hostile_guest_2.write_all(garbage);
        let _ = hostile_guest_2.flush();
        drop(hostile_guest_2);
    });

    // Healthy VM runs concurrently while hostile VM floods.
    let started = Instant::now();
    let mut victim_router = GuestRouter::new();
    let mut submitted_frames = Vec::new();
    for i in 0..8u32 {
        let req = QuestionRequest {
            call_key: format!("web-req-{i}#1"),
            epoch: 1,
            answer: 0,
            within_ms: 2_000,
            deadline_ms: 60_000,
            content_type: "application/json".into(),
            param: Some(format!("item-{i}")),
            body: format!(r#"{{"n":{i}}}"#).into_bytes(),
        };
        match victim_router.submit(req, 1_000) {
            SubmitVerdict::Send { frames, .. } => submitted_frames.extend(frames),
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    let victim_guest_thread = thread::spawn(move || {
        assert!(matches!(
            ToGuest::read_from(&mut victim_guest).unwrap(),
            Some(ToGuest::Hello {
                version: PROTOCOL_VERSION,
                connection: 1,
            })
        ));
        FromGuest::Hello {
            version: PROTOCOL_VERSION,
            runner_version: "0.1.0".into(),
            description_sha256: "b".repeat(64),
        }
        .write_to(&mut victim_guest)
        .unwrap();
        for state in [
            ContainerState::Starting,
            ContainerState::Up,
            ContainerState::Well,
        ] {
            FromGuest::State {
                container: "web".into(),
                state,
            }
            .write_to(&mut victim_guest)
            .unwrap();
        }
        FromGuest::Figures {
            memory_bytes: 48 << 20,
            cpu_ms: 350,
            volumes: vec![VolumeFigure {
                name: "pgdata".into(),
                used_bytes: 16 << 20,
                free_bytes: 2 << 30,
            }],
        }
        .write_to(&mut victim_guest)
        .unwrap();
        FromGuest::Log {
            container: "web".into(),
            stream: LogStream::Stdout,
            dropped: 0,
            text: b"listening on :8080\n".to_vec(),
        }
        .write_to(&mut victim_guest)
        .unwrap();

        // Answer all 8 questions cleanly.
        for _ in 0..8 {
            let qid = match ToGuest::read_from(&mut victim_guest).unwrap().unwrap() {
                ToGuest::Ask { question, .. } => question,
                other => panic!("expected Ask, got {other:?}"),
            };
            let body = match ToGuest::read_from(&mut victim_guest).unwrap().unwrap() {
                ToGuest::Bytes {
                    last: true, data, ..
                } => data,
                other => panic!("expected final Bytes, got {other:?}"),
            };
            FromGuest::Answer {
                question: qid,
                status: 200,
                content_type: "application/json".into(),
            }
            .write_to(&mut victim_guest)
            .unwrap();
            FromGuest::Bytes {
                question: qid,
                last: true,
                data: body,
            }
            .write_to(&mut victim_guest)
            .unwrap();
        }
        victim_guest.flush().unwrap();
        drop(victim_guest);
    });

    let mut victim_writer = victim_host.try_clone().unwrap();
    let victim_writer_thread = thread::spawn(move || {
        for f in &submitted_frames {
            f.write_to(&mut victim_writer).unwrap();
        }
        victim_writer.flush().unwrap();
    });

    let mut victim_outcomes = Vec::new();
    serve_channel_with_router(
        "victim-web",
        1,
        &mut victim_host,
        sink.as_ref(),
        Some(&mut victim_router),
        &mut |key, outcome| victim_outcomes.push((key, outcome)),
    )
    .unwrap();
    let victim_elapsed = started.elapsed();

    victim_writer_thread.join().unwrap();
    victim_guest_thread.join().unwrap();
    let (err1, err2) = hostile_host_thread.join().unwrap();
    hostile_guest_thread.join().unwrap();

    // Hostile VM failed with Broken on both oversized frame and corrupt JSON.
    assert!(matches!(err1, ChannelFault::Broken(_)), "{err1:?}");
    assert!(matches!(err2, ChannelFault::Broken(_)), "{err2:?}");

    // Hostile VM log bytes admitted are strictly capped at MAX_BYTES_PER_MIN (1 MiB).
    let logs = sink.logs.lock().unwrap();
    let hostile_log_bytes: usize = logs
        .iter()
        .filter(|(vm, _)| vm == "hostile-flood")
        .map(|(_, v)| v["text"].as_str().unwrap().len())
        .sum();
    assert!(
        hostile_log_bytes <= MAX_BYTES_PER_MIN,
        "hostile logs exceeded 1 MiB budget: {hostile_log_bytes}"
    );
    assert!(hostile_log_bytes > 0);

    // Hostile VM emitted two `channel: broken` state records.
    let states = sink.states.lock().unwrap();
    let broken_count = states
        .iter()
        .filter(|(vm, v)| vm == "hostile-flood" && v["channel"] == "broken")
        .count();
    assert_eq!(broken_count, 2);

    // Victim VM finished rapidly (well under R7's 1s budget) with all 8 answers
    // intact and zero cross-VM contamination.
    assert!(
        victim_elapsed < Duration::from_secs(1),
        "victim channel delayed by hostile flood: {victim_elapsed:?}"
    );
    assert_eq!(victim_outcomes.len(), 8);
    for (i, (key, outcome)) in victim_outcomes.iter().enumerate() {
        assert_eq!(key, &format!("web-req-{i}#1"));
        assert_eq!(
            outcome,
            &QuestionOutcome::Http {
                status: 200,
                content_type: "application/json".into(),
                body: format!(r#"{{"n":{i}}}"#).into_bytes(),
            }
        );
    }
    let victim_logs: Vec<_> = logs
        .iter()
        .filter(|(vm, _)| vm == "victim-web")
        .map(|(_, v)| v["text"].as_str().unwrap())
        .collect();
    assert_eq!(victim_logs, vec!["listening on :8080\n"]);
}

/// R7: a hostile guest streaming response chunks beyond `MAX_BODY_BYTES` is
/// rejected with `NotReason::TooLarge` and its buffered bytes are freed.
#[test]
fn hostile_guest_oversized_response_body_is_bounded_and_rejected() {
    let mut router = GuestRouter::new();
    let req = QuestionRequest {
        call_key: "big-resp#1".into(),
        epoch: 1,
        answer: 0,
        within_ms: 5_000,
        deadline_ms: 60_000,
        content_type: String::new(),
        param: None,
        body: Vec::new(),
    };
    let qid = match router.submit(req, 1_000) {
        SubmitVerdict::Send { question_id, .. } => question_id,
        other => panic!("expected Send, got {other:?}"),
    };
    assert_eq!(
        router.on_guest_frame(
            FromGuest::Answer {
                question: qid,
                status: 200,
                content_type: "application/octet-stream".into(),
            },
            1_100,
        ),
        None
    );

    // Stream MAX_CHUNK frames until we exceed MAX_BODY_BYTES (1 MiB).
    let chunks_needed = (MAX_BODY_BYTES / MAX_CHUNK) + 2;
    let mut final_outcome = None;
    for _ in 0..chunks_needed {
        if let Some(done) = router.on_guest_frame(
            FromGuest::Bytes {
                question: qid,
                last: false,
                data: vec![0xAB; MAX_CHUNK],
            },
            1_200,
        ) {
            final_outcome = Some(done);
            break;
        }
    }
    assert_eq!(
        final_outcome,
        Some((
            "big-resp#1".to_owned(),
            QuestionOutcome::Not {
                reason: NotReason::TooLarge,
            },
        ))
    );
    assert_eq!(router.in_flight_count(), 0);
    // Settled entry stores only the small Not outcome, not the 1 MiB body.
    assert!(router.buffered_bytes() < 256);
}
