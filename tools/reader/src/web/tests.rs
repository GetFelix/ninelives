//! Tests for folding and reading `/web/<host>` bindings from admission's output.

use felixd_core::output::{self, Addressed, OutputHeader};
use nl_web_routes::{AuthMode, TlsMode};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, run};

const OUT: &str = "wl.admission.out";

fn decision(request: u64, kind: &str, host: &str, outcome: &str, body: Value) -> Vec<u8> {
    let payload = json!({
        "format": 1,
        "request": request,
        "type": kind,
        "key": host,
        "requester": "p:ana",
        "outcome": outcome,
        "body": body,
    });
    let bytes = serde_json::to_vec(&payload).unwrap();
    let header = OutputHeader {
        input_offset: request,
        index: 0,
    };
    output::encode_addressed(header, 1, Addressed::unnamed(&bytes)).unwrap()
}

fn app_body() -> Value {
    json!({
        "app": "receipts",
        "site": format!("sha256:{}", "a".repeat(64)),
        "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
        "who": {"groups": ["accounting"]},
        "auth": "oidc",
        "tls": "acme-http01"
    })
}

fn vm_body() -> Value {
    json!({
        "app": "cloud",
        "pages": {"to": "nextcloud", "port": 80},
        "who": {"people": true},
        "auth": "oidc",
        "tls": "acme-http01",
        "recorded": false
    })
}

#[test]
fn parses_web_paths() {
    assert_eq!(parse_path("/web"), Some(Ok(WebPath::Dir)));
    assert_eq!(parse_path("/web/"), Some(Ok(WebPath::Dir)));
    assert_eq!(
        parse_path("/web/receipts.example.org"),
        Some(Ok(WebPath::Host("receipts.example.org".to_owned())))
    );
    assert_eq!(
        parse_path("/web/receipts.example.org/"),
        Some(Ok(WebPath::Host("receipts.example.org".to_owned())))
    );
    assert_eq!(
        parse_path("/web/receipts.example.org/spec"),
        Some(Ok(WebPath::HostSpec("receipts.example.org".to_owned())))
    );
    assert_eq!(parse_path("/app/receipts"), None);
    assert!(parse_path("/web/localhost").unwrap().is_err());
    assert!(
        parse_path("/web/receipts.example.org/other")
            .unwrap()
            .is_err()
    );
}

#[test]
fn folds_open_close_and_reads_web_paths() {
    let mut log = MemLog::default();
    log.put(
        OUT,
        0,
        decision(1, OPEN, "receipts.example.org", "granted", app_body()),
    );
    log.put(
        OUT,
        1,
        decision(2, OPEN, "cloud.example.org", "granted", vm_body()),
    );
    // Rejected decision is ignored.
    log.put(
        OUT,
        2,
        decision(3, CLOSE, "receipts.example.org", "rejected", json!({})),
    );
    // Granted close removes cloud.example.org, then re-open brings it back.
    log.put(
        OUT,
        3,
        decision(4, CLOSE, "cloud.example.org", "granted", json!({})),
    );
    log.put(
        OUT,
        4,
        decision(5, OPEN, "cloud.example.org", "granted", vm_body()),
    );

    let dir = run(read_path(&log, "/web")).unwrap();
    let PathRead::Dir(all) = dir else {
        panic!("expected Dir");
    };
    assert!(all.whole);
    assert_eq!(all.addresses.len(), 2);

    let PathRead::Host { address: app, .. } =
        run(read_path(&log, "/web/receipts.example.org")).unwrap()
    else {
        panic!("expected Host");
    };
    assert_eq!(app.spec.app, "receipts");
    assert_eq!(app.spec.auth, AuthMode::Oidc);
    assert_eq!(app.spec.tls, TlsMode::AcmeHttp01);
    assert!(app.is_recorded());
    assert_eq!(app.opened_at, 0);

    let PathRead::Host { address: vm, .. } =
        run(read_path(&log, "/web/cloud.example.org/spec")).unwrap()
    else {
        panic!("expected Host");
    };
    assert_eq!(vm.spec.app, "cloud");
    assert!(!vm.is_recorded());
    assert!(vm.recording_notice().contains("not recorded"));
    assert_eq!(vm.opened_at, 4);

    assert!(matches!(
        run(read_path(&log, "/web/missing.example.org")),
        Err(PathReadError::NotFound { .. })
    ));
}
