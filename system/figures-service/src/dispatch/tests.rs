#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nl_figures::notify::{DeliveryStatus, NotificationTarget, RULE_SET, TARGET_SET, TargetPolicy};
use nl_figures::report::{Report, principal};
use nl_figures::watch::Alerts;
use nl_figures::{Figure, Figures};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::*;

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const T0: u64 = 1_798_146_000_000;

struct CapturedHttp {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn spawn_mock_webhook(
    status_line: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<CapturedHttp>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end;
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = pos;
                break;
            }
        }
        let head_str = std::str::from_utf8(&raw[..head_end]).unwrap().to_owned();
        let mut lines = head_str.lines();
        let first = lines.next().unwrap();
        let mut req_parts = first.split_ascii_whitespace();
        let method = req_parts.next().unwrap().to_owned();
        let path = req_parts.next().unwrap().to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let body_start = head_end + 4;
        while raw.len() < body_start + content_len {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[body_start..body_start + content_len].to_vec();
        let resp =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        stream.write_all(resp.as_bytes()).await.unwrap();
        let _ = stream.shutdown().await;
        CapturedHttp {
            method,
            path,
            headers,
            body,
        }
    });
    (addr, handle)
}

async fn spawn_mock_smtp() -> (SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader);
        let mut log = Vec::new();
        writer.write_all(b"220 mock.smtp ESMTP\r\n").await.unwrap();
        let mut in_data = false;
        loop {
            let mut line = String::new();
            let n = lines.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
            log.push(trimmed.clone());
            if in_data {
                if trimmed == "." {
                    in_data = false;
                    writer.write_all(b"250 2.0.0 Queued\r\n").await.unwrap();
                }
                continue;
            }
            if trimmed.starts_with("EHLO") {
                writer
                    .write_all(b"250-mock.smtp\r\n250 AUTH PLAIN\r\n")
                    .await
                    .unwrap();
            } else if trimmed.starts_with("AUTH PLAIN") {
                writer.write_all(b"235 2.7.0 Auth OK\r\n").await.unwrap();
            } else if trimmed.starts_with("MAIL FROM") || trimmed.starts_with("RCPT TO") {
                writer.write_all(b"250 2.1.0 Ok\r\n").await.unwrap();
            } else if trimmed == "DATA" {
                in_data = true;
                writer
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .unwrap();
            } else if trimmed == "QUIT" {
                writer.write_all(b"221 Bye\r\n").await.unwrap();
                break;
            }
        }
        log
    });
    (addr, handle)
}

#[tokio::test]
async fn firing_vm_alert_rule_delivers_signed_json_webhook_end_to_end() {
    let (hook_addr, hook_rx) = spawn_mock_webhook("200 OK").await;
    let secret = "super-secret-hmac-key";

    let mut secrets = MapSecretResolver::new();
    secrets.insert("pager-secret", secret);
    let dispatcher = Dispatcher::new(
        TargetPolicy::allow_private_for_tests(),
        Duration::from_secs(5),
        Arc::new(secrets),
    );

    // 1. Configure Alerts engine via admission decisions: target + VM rule.
    let mut alerts = Alerts::default();
    let target_dec = json!({
        "format": 1,
        "outcome": "granted",
        "type": TARGET_SET,
        "key": "ops-pager",
        "requester": "p:ana",
        "body": {
            "kind": "webhook",
            "url": format!("http://{hook_addr}/hooks/alerts"),
            "secret_ref": "pager-secret",
            "headers": {"X-Cluster": "lab-west"},
        },
    })
    .to_string();
    alerts
        .decided_with_policy(
            target_dec.as_bytes(),
            T0,
            TargetPolicy::allow_private_for_tests(),
        )
        .unwrap();

    let rule_dec = json!({
        "format": 1,
        "outcome": "granted",
        "type": RULE_SET,
        "key": "shop-cpu-high",
        "requester": "p:ana",
        "body": {
            "metric": "cpu",
            "threshold": 800,
            "comparison": "above",
            "duration_s": 0,
            "scope": "vm/shop",
            "target_id": "ops-pager",
        },
    })
    .to_string();
    alerts.decided(rule_dec.as_bytes(), T0).unwrap();

    // 2. Place VM `shop` on `worker-1` owned by `p:ana`.
    let placement = json!({"format": 1, "host": "worker-1", "owner": "p:ana", "made": 42})
        .to_string()
        .into_bytes();
    alerts.placed(b"vm/shop", &placement, T0).unwrap();

    // 3. Machine `worker-1` reports `shop` CPU at 920 permille (> 800).
    let mut vm_figs = Figures::default();
    vm_figs.set(Figure::Cpu, Some(920));
    vm_figs.set(Figure::Mem, Some(610));
    let report = Report {
        machine: "worker-1".to_owned(),
        incarnation: INC.to_owned(),
        boot: "boot-a".to_owned(),
        up_ms: 60_000,
        span_ms: 10_000,
        ago_ms: 0,
        node: Figures::default(),
        vms: BTreeMap::from([("shop".to_owned(), vm_figs)]),
        services: BTreeMap::new(),
    };
    let pub_id = principal(ISSUER, "worker-1", INC).unwrap();
    let _ = alerts
        .reported(&report.write().unwrap(), ISSUER, &pub_id, T0 + 10_000)
        .unwrap();

    // 4. Advance alarm past Together window (30s) to emit Out::Message.
    let outputs = alerts.fired(T0 + 45_000);
    let delivery_records = dispatcher
        .dispatch_outputs(&alerts, &outputs, T0 + 45_000)
        .await;

    assert_eq!(delivery_records.len(), 1);
    let rec = &delivery_records[0];
    assert_eq!(rec.target_id, "ops-pager");
    assert_eq!(rec.kind, "webhook");
    assert_eq!(rec.status, DeliveryStatus::Delivered);
    assert_eq!(rec.http_status, Some(200));
    assert_eq!(rec.alert_count, 1);

    // 5. Assert the mock HTTP webhook receiver got the signed JSON payload.
    let captured = hook_rx.await.unwrap();
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/hooks/alerts");
    assert_eq!(
        captured.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        captured.headers.get("x-cluster").map(String::as_str),
        Some("lab-west")
    );

    let sig = captured
        .headers
        .get("x-ninelives-signature")
        .expect("HMAC signature header must be present");
    assert!(verify_hmac_sha256(secret.as_bytes(), &captured.body, sig));
    assert!(!verify_hmac_sha256(b"wrong-secret", &captured.body, sig));

    let payload: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(payload["format"], 1);
    assert_eq!(payload["target"], "ops-pager");
    let alert_items = payload["alerts"].as_array().unwrap();
    assert_eq!(alert_items.len(), 1);
    assert_eq!(alert_items[0]["rule"], "shop-cpu-high");
    assert_eq!(alert_items[0]["of"], "vm/shop");
    assert_eq!(alert_items[0]["figure"], "cpu");
    assert_eq!(alert_items[0]["value"], 920);
}

#[tokio::test]
async fn mail_target_dispatches_over_smtp_with_auth() {
    let (smtp_addr, smtp_rx) = spawn_mock_smtp().await;
    let mut secrets = MapSecretResolver::new();
    secrets.insert("smtp-creds", "alerts:hunter2");
    let dispatcher = Dispatcher::new(
        TargetPolicy::allow_private_for_tests(),
        Duration::from_secs(5),
        Arc::new(secrets),
    );
    let target = NotificationTarget::Mail {
        smtp_host: smtp_addr.ip().to_string(),
        port: smtp_addr.port(),
        from: "alerts@ninelives.example".to_owned(),
        to: vec!["oncall@ninelives.example".to_owned()],
        secret_ref: Some("smtp-creds".to_owned()),
    };
    let alerts = vec![json!({
        "event": "start",
        "rule": "vm-mem-high",
        "of": "vm/db",
        "figure": "mem",
        "value": 910,
    })];
    let rec = dispatcher
        .dispatch("oncall-mail", &target, &alerts, T0)
        .await;
    assert_eq!(rec.status, DeliveryStatus::Delivered);
    assert_eq!(rec.kind, "mail");

    let transcript = smtp_rx.await.unwrap();
    assert!(transcript.iter().any(|l| l.starts_with("AUTH PLAIN ")));
    assert!(
        transcript
            .iter()
            .any(|l| l == "MAIL FROM:<alerts@ninelives.example>")
    );
    assert!(
        transcript
            .iter()
            .any(|l| l == "RCPT TO:<oncall@ninelives.example>")
    );
    assert!(transcript.iter().any(|l| l.contains("rule=vm-mem-high")));
}

#[tokio::test]
async fn strict_dispatcher_blocks_ssrf_and_records_http_errors() {
    // 1. Strict policy blocks loopback webhook even if invoked directly.
    let strict = Dispatcher::new(
        TargetPolicy::strict(),
        Duration::from_secs(2),
        Arc::new(MapSecretResolver::new()),
    );
    let ssrf_target = NotificationTarget::Webhook {
        url: "https://127.0.0.1:9999/hook".to_owned(),
        secret_ref: None,
        headers: BTreeMap::new(),
    };
    let rec = strict
        .dispatch("evil", &ssrf_target, &[json!({"rule": "x"})], T0)
        .await;
    assert_eq!(rec.status, DeliveryStatus::Failed);
    assert!(rec.detail.unwrap().contains("ssrf_blocked"));

    // 2. HTTP 500 from webhook receiver is captured as Failed with http_status = 500.
    let (err_addr, err_rx) = spawn_mock_webhook("500 Internal Server Error").await;
    let test_disp = Dispatcher::new(
        TargetPolicy::allow_private_for_tests(),
        Duration::from_secs(5),
        Arc::new(MapSecretResolver::new()),
    );
    let target = NotificationTarget::Webhook {
        url: format!("http://{err_addr}/fail"),
        secret_ref: None,
        headers: BTreeMap::new(),
    };
    let rec = test_disp
        .dispatch("failing-hook", &target, &[json!({"rule": "x"})], T0)
        .await;
    let _ = err_rx.await.unwrap();
    assert_eq!(rec.status, DeliveryStatus::Failed);
    assert_eq!(rec.http_status, Some(500));
}
