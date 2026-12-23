#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Cursor;

use super::*;

/// A stream that reads a script of QEMU's lines and records what is
/// written.
struct Fake {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Fake {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // A few bytes at a time, as a socket may give them.
        let n = buf.len().min(7);
        self.input.read(&mut buf[..n])
    }
}

impl Write for Fake {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fake(lines: &[&str]) -> Fake {
    let mut input = Vec::new();
    for l in lines {
        input.extend_from_slice(l.as_bytes());
        input.extend_from_slice(b"\r\n");
    }
    Fake {
        input: Cursor::new(input),
        output: Vec::new(),
    }
}

const GREETING: &str = r#"{"QMP": {"version": {"qemu": {"micro": 2, "minor": 2, "major": 8}, "package": "Debian 1:8.2.2"}, "capabilities": ["oob"]}}"#;

#[test]
fn handshake_status_and_events() {
    let f = fake(&[
        GREETING,
        r#"{"return": {}, "id": 1}"#,
        r#"{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "POWERDOWN"}"#,
        r#"{"return": {"status": "running", "running": true}, "id": 2}"#,
        r#"{"event": "SHUTDOWN", "data": {"guest": true, "reason": "guest-shutdown"}}"#,
    ]);
    let mut s = Session::handshake(f).unwrap();
    assert_eq!(s.version, "8.2.2");
    assert_eq!(s.status().unwrap(), RunState::Running);
    assert_eq!(s.take_events(), [("POWERDOWN".to_owned(), Value::Null)]);
    let (name, data) = s.wait_event().unwrap();
    assert_eq!(name, "SHUTDOWN");
    assert_eq!(data["reason"], "guest-shutdown");
    assert!(matches!(s.wait_event(), Err(QmpError::Closed)));
    let sent = String::from_utf8(s.stream.output.clone()).unwrap();
    assert_eq!(
        sent,
        "{\"execute\":\"qmp_capabilities\",\"id\":1}\n{\"execute\":\"query-status\",\"id\":2}\n"
    );
}

#[test]
fn refusals_and_wrong_ids() {
    let f = fake(&[
        GREETING,
        r#"{"return": {}, "id": 1}"#,
        r#"{"error": {"class": "GenericError", "desc": "no\u0007 way"}, "id": 2}"#,
        r#"{"return": {}, "id": 9}"#,
    ]);
    let mut s = Session::handshake(f).unwrap();
    match s.execute(Command::SystemPowerdown) {
        Err(QmpError::Refused { class, desc }) => {
            assert_eq!((class.as_str(), desc.as_str()), ("GenericError", "no way"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(s.execute(Command::Quit), Err(QmpError::Id)));
}

#[test]
fn no_greeting_no_session() {
    assert!(Session::handshake(fake(&[r#"{"return": {}, "id": 1}"#])).is_err());
    assert!(Session::handshake(fake(&[r#"{"QMP": {}}"#])).is_err());
}

#[test]
fn bounded_lines_and_events() {
    let long = "x".repeat(MAX_LINE + 10);
    let f = fake(&[GREETING, &long]);
    assert!(matches!(Session::handshake(f), Err(QmpError::TooMuch)));

    let event = r#"{"event": "RTC_CHANGE", "data": {"offset": 1}}"#;
    let mut lines = vec![GREETING, r#"{"return": {}, "id": 1}"#];
    lines.extend(std::iter::repeat_n(event, MAX_EVENTS + 1));
    let mut s = Session::handshake(fake(&lines)).unwrap();
    assert!(matches!(s.status(), Err(QmpError::TooMuch)));
}

#[test]
fn parse_refuses_what_it_does_not_know() {
    for line in [
        &b"not json"[..],
        b"[1, 2]",
        b"{}",
        br#"{"return": {}}"#,
        br#"{"return": {}, "id": "a"}"#,
        br#"{"error": {"class": "x"}, "id": 1}"#,
        br#"{"event": "lower"}"#,
        br#"{"event": ""}"#,
    ] {
        assert!(parse(line).is_err(), "{}", String::from_utf8_lossy(line));
    }
}

#[test]
fn run_states() {
    let st = |s: &str| RunState::from_status(&serde_json::json!({"status": s})).unwrap();
    assert_eq!(st("paused"), RunState::Paused);
    assert_eq!(st("shutdown"), RunState::Shutdown);
    assert_eq!(st("guest-panicked"), RunState::Failed);
    assert_eq!(st("prelaunch"), RunState::Other("prelaunch".to_owned()));
    assert!(RunState::from_status(&serde_json::json!({})).is_err());
}

#[test]
fn command_lines() {
    assert_eq!(
        Command::SystemPowerdown.line(7),
        "{\"execute\":\"system_powerdown\",\"id\":7}\n"
    );
}

/// Answers a byte at a time, slowly.
struct Drip(Fake);

impl Read for Drip {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_millis(1));
        self.0.read(&mut buf[..1])
    }
}

impl Write for Drip {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_reply_a_byte_at_a_time_ends_at_the_limit() {
    let mut s = Session {
        stream: Drip(fake(&[&"x".repeat(MAX_LINE)])),
        buf: Vec::new(),
        next_id: 1,
        version: String::new(),
        events: Vec::new(),
    };
    let until = Instant::now() + Duration::from_millis(50);
    assert!(matches!(s.read_message(Some(until)), Err(QmpError::Slow)));
}
