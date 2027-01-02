use std::sync::Mutex;

use felixd_core::names;
use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use ninelives_reader::testing::{MemLog, run};
use ninelives_start::writes::{Published, WriteError};
use nl_approvals::{Approvals, AskRequest, OptionChoice, WAITING_VIEW};

use super::*;

struct FakeAnswers {
    published: Mutex<Vec<(String, Vec<u8>)>>,
}

impl FakeAnswers {
    fn new() -> FakeAnswers {
        FakeAnswers {
            published: Mutex::new(Vec::new()),
        }
    }
}

impl ApprovalAnswers for FakeAnswers {
    async fn publish_approval_say(
        &self,
        stream: &str,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        if expected == u64::MAX {
            return Ok(Published::Refused(0));
        }
        self.published
            .lock()
            .unwrap()
            .push((stream.to_owned(), payload));
        Ok(Published::Written(expected))
    }
}

fn sample_ask() -> AskRequest {
    AskRequest {
        title: "File a receipt over $500?".into(),
        facts: vec![
            ("From".into(), "Ana".into()),
            ("Amount".into(), "$1,240.00".into()),
        ],
        options: vec![
            OptionChoice {
                id: "file".into(),
                label: "File it".into(),
            },
            OptionChoice {
                id: "refuse".into(),
                label: "Refuse".into(),
            },
        ],
        ask_for_text: Some("refuse".into()),
        for_person: Some("p:okta|ana".into()),
        until: Some(1_798_795_200_000_000),
        then: Some("refuse".into()),
    }
}

fn env_conn(var: &str) -> Option<String> {
    match var {
        "FX_BROKERS" => Some("127.0.0.1:4433".into()),
        "FX_TENANT" => Some("acme".into()),
        "FX_NAMESPACE" => Some("default".into()),
        "FX_CA_FILE" => Some("/tmp/ca.pem".into()),
        "FX_SERVER_NAME" => Some("felix.local".into()),
        "FX_TOKEN_FILE" => Some("/tmp/token".into()),
        _ => None,
    }
}

#[test]
fn parses_fx_waiting_and_fx_say_cli() {
    let args = |s: &[&str]| s.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
    let Command::Waiting(w) =
        parse_waiting(&args(&["--app", "receipts", "--json"]), &env_conn).unwrap()
    else {
        panic!("expected Waiting");
    };
    assert_eq!(w.app.as_deref(), Some("receipts"));
    assert!(w.json);

    let digest = format!("sha256:{}", "a".repeat(64));
    let Command::Say(s) = parse_say(
        &args(&[
            "/app/receipts/approvals/41",
            "refuse",
            "--text",
            "no receipt",
            "--seen",
            &digest,
            "--json",
        ]),
        &env_conn,
    )
    .unwrap() else {
        panic!("expected Say");
    };
    assert_eq!(s.workload, "receipts-approvals");
    assert_eq!(s.n, 41);
    assert_eq!(s.choice, "refuse");
    assert_eq!(s.text, "no receipt");
    assert_eq!(s.seen.as_deref(), Some(digest.as_str()));
    assert!(s.json);

    assert!(
        parse_say(
            &args(&[
                "/app/receipts/approvals/41",
                "file",
                "--seen",
                "sha256:short"
            ]),
            &env_conn
        )
        .is_err()
    );
}

#[test]
fn send_say_verifies_digest_and_publishes_answer() {
    let mut state = Approvals::new();
    let q = state
        .ask(
            "w/receipts-desk",
            "c-41",
            sample_ask(),
            1_798_190_000_000_000,
        )
        .unwrap();
    let view_bytes = ViewEntry {
        at: 5,
        value: ViewValue::Payload(serde_json::to_vec(&q.encode()).unwrap()),
    }
    .encode();

    let mut log = MemLog::default();
    log.caches.insert(
        (
            names::VIEWS.to_owned(),
            views::entry_key("receipts-approvals", WAITING_VIEW, "1"),
        ),
        view_bytes,
    );
    let out_stream = names::output_stream("receipts-approvals");
    let ans_payload = serde_json::to_vec(&json!({
        "n": 1,
        "said": "file",
        "by": "p:okta|lena",
        "at": 1_798_190_100_000_000u64,
        "text": "",
        "question": q.digest,
    }))
    .unwrap();
    let rec = output::encode_addressed(
        OutputHeader {
            input_offset: 0,
            index: 0,
        },
        1,
        Addressed {
            name: "said",
            key: Some(b"w/receipts-desk/c-41"),
            payload: &ans_payload,
        },
    )
    .unwrap();
    log.put(&out_stream, 0, rec);

    let fake = FakeAnswers::new();
    let Command::Say(mut say) = parse_say(
        &[
            "/app/receipts/approvals/1".into(),
            "file".into(),
            "--seen".into(),
            format!("sha256:{}", "0".repeat(64)),
        ],
        &env_conn,
    )
    .unwrap() else {
        panic!("expected Say");
    };

    // Wrong --seen digest is refused locally before publishing (P3).
    let err = run(send_say(&log, &fake, &say)).unwrap_err();
    assert!(matches!(err, Stopped::Unasked(e) if e.to_string().contains("digest mismatch")));
    assert!(fake.published.lock().unwrap().is_empty());

    // Refuse without --text is rejected locally.
    say.seen = Some(q.digest.clone());
    say.choice = "refuse".into();
    let err = run(send_say(&log, &fake, &say)).unwrap_err();
    assert!(matches!(err, Stopped::Unasked(e) if e.to_string().contains("--text")));
    assert!(fake.published.lock().unwrap().is_empty());

    // Verify rendering of `fx waiting`.
    let waiting = run(approvals::waiting(&log, None)).unwrap();
    let rendered = waiting_text(&waiting);
    assert!(rendered.contains("/app/receipts/approvals/1"));
    assert!(rendered.contains(&q.digest));
    let json_out: Value = serde_json::from_str(&waiting_json(&waiting)).unwrap();
    assert_eq!(json_out["count"], 1);
    assert_eq!(json_out["waiting"][0]["digest"], q.digest);
}
