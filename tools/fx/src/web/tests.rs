//! Unit tests for `fx web open|close|ls` and `/web/<host>` computed path rendering.

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::web as reader_web;
use serde_json::{Value, json};

use super::*;
use crate::computed;

fn env(var: &str) -> Option<String> {
    match var {
        "FX_BROKERS" => Some("127.0.0.1:4222".to_owned()),
        "FX_TENANT" => Some("t".to_owned()),
        "FX_CA_FILE" => Some("/tmp/ca.pem".to_owned()),
        "FX_SERVER_NAME" => Some("broker.internal".to_owned()),
        "FX_TOKEN_FILE" => Some("/tmp/token".to_owned()),
        _ => None,
    }
}

fn parsed(words: &[&str]) -> Result<Command, String> {
    let args: Vec<String> = words.iter().map(|s| (*s).to_owned()).collect();
    parse(&args, &env)
}

#[test]
fn parses_web_open_for_wasm_app_and_vm_passthrough() {
    let cmd = parsed(&[
        "open",
        "receipts.example.org",
        "--app",
        "receipts",
        "--call",
        "/api/=desk:receipts:desk/web@1",
        "--live",
        "/live/totals=desk:totals",
        "--groups",
        "accounting,finance",
        "--tls",
        "acme-http01",
    ])
    .unwrap();
    let Command::Typed(given) = cmd else {
        panic!("expected Command::Typed");
    };
    let Ask::WebOpen { host, body } = given.ask else {
        panic!("expected Ask::WebOpen");
    };
    assert_eq!(host, "receipts.example.org");
    assert_eq!(body["app"], "receipts");
    assert_eq!(body["auth"], "oidc");
    assert_eq!(body["tls"], "acme-http01");
    assert_eq!(body["recorded"], true);

    // VM passthrough sets recorded: false per ADR 0030.
    let vm_cmd = parsed(&[
        "open",
        "cloud.example.org",
        "--app",
        "cloud",
        "--vm",
        "nextcloud:80",
        "--people",
    ])
    .unwrap();
    let Command::Typed(vm_given) = vm_cmd else {
        panic!("expected Command::Typed");
    };
    let Ask::WebOpen { host, body } = vm_given.ask else {
        panic!("expected Ask::WebOpen");
    };
    assert_eq!(host, "cloud.example.org");
    assert_eq!(body["pages"]["to"], "nextcloud");
    assert_eq!(body["pages"]["port"], 80);
    assert_eq!(body["recorded"], false);
}

#[test]
fn rejects_missing_who_and_bad_hosts() {
    assert!(
        parsed(&[
            "open",
            "receipts.example.org",
            "--app",
            "receipts",
            "--call",
            "/api/=desk:receipts:desk/web@1",
        ])
        .is_err()
    );
    assert!(
        parsed(&[
            "open",
            "localhost",
            "--app",
            "receipts",
            "--anyone",
            "--call",
            "/api/=desk:receipts:desk/web@1",
        ])
        .is_err()
    );
    assert!(matches!(
        parsed(&["close", "receipts.example.org"]),
        Ok(Command::Typed(g)) if matches!(g.ask, Ask::WebClose { ref host, .. } if host == "receipts.example.org")
    ));
    assert!(matches!(
        parsed(&["ls", "--json"]),
        Ok(Command::Web(list)) if list.json
    ));
}

#[test]
fn lists_open_addresses_and_surfaces_unrecorded_vm_notice() {
    let mut log = MemLog::default();
    let mk = |req: u64, kind: &str, host: &str, body: Value| {
        let payload = json!({
            "format": 1,
            "request": req,
            "type": kind,
            "key": host,
            "requester": "p:ana",
            "outcome": "granted",
            "body": body,
        });
        let bytes = serde_json::to_vec(&payload).unwrap();
        output::encode_addressed(
            OutputHeader {
                input_offset: req,
                index: 0,
            },
            1,
            Addressed::unnamed(&bytes),
        )
        .unwrap()
    };
    log.put(
        "wl.admission.out",
        0,
        mk(
            1,
            nl_web_routes::OPEN,
            "cloud.example.org",
            json!({
                "app": "cloud",
                "pages": {"to": "nextcloud", "port": 80},
                "who": {"people": true},
                "recorded": false,
            }),
        ),
    );

    let found = run(reader_web::read(&log)).unwrap();
    let text = list_text(&found);
    assert!(text.contains("/web/cloud.example.org"));
    assert!(text.contains("requests are not recorded"));

    let parsed_json: Value = serde_json::from_str(&list_json(&found)).unwrap();
    assert_eq!(
        parsed_json["addresses"]["cloud.example.org"]["recorded"],
        false
    );

    // Computed /web path works with fx ls /web/<host>.
    let asked = computed::asked("/web/cloud.example.org").unwrap().unwrap();
    let listing = run(computed::ls_any(&log, &log, &asked)).unwrap();
    assert!(listing.heading.contains("requests are not recorded"));
}
