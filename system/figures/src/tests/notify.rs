use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::json;

use crate::notify::{
    AlertRule, AlertScope, Comparison, DeliveryRecord, DeliveryStatus, NotificationTarget,
    RULE_DELETE, RULE_SET, RuleRefused, TARGET_DELETE, TARGET_SET, TargetPolicy, TargetRefused,
    is_forbidden_host, is_forbidden_ip, is_valid_email, parse_webhook_url,
};
use crate::rules::Kind;
use crate::watch::{Alerts, Out};

use super::{ISSUER, Machines, T, placed};

#[test]
fn alert_rule_roundtrip_and_validation() {
    let body = json!({
        "metric": "cpu",
        "threshold": 850,
        "comparison": "at_least",
        "duration_s": 60,
        "scope": "vm/shop",
        "target_id": "ops-pager",
        "again_s": 3600,
    });
    let rule = AlertRule::read(&body).unwrap();
    assert_eq!(rule.metric, "cpu");
    assert_eq!(rule.threshold, 850);
    assert_eq!(rule.comparison, Comparison::AtLeast);
    assert_eq!(rule.duration_s, 60);
    assert_eq!(rule.scope, AlertScope::Vm(Some("shop".to_owned())));
    assert_eq!(rule.target_id, "ops-pager");
    assert_eq!(rule.again_s, Some(3600));
    assert_eq!(AlertRule::read(&rule.to_body()).unwrap(), rule);

    let eval_rule = rule.to_rule().unwrap();
    assert_eq!(eval_rule.kind, Kind::Vm);
    assert_eq!(eval_rule.name.as_deref(), Some("shop"));
    assert_eq!(eval_rule.above, 850);
    assert!(!eval_rule.below);
    assert!(eval_rule.inclusive);
    assert_eq!(eval_rule.for_ms, 60_000);
    assert_eq!(eval_rule.tell, "ops-pager");

    // Reject unknown fields, invalid metric, service metric on VM, bad threshold.
    assert_eq!(
        AlertRule::read(&json!({
            "metric": "cpu", "threshold": 800, "scope": "vm/*", "target_id": "ops", "extra": 1
        })),
        Err(RuleRefused::Fields)
    );
    assert_eq!(
        AlertRule::read(&json!({
            "metric": "nope", "threshold": 800, "scope": "vm/*", "target_id": "ops"
        })),
        Err(RuleRefused::Metric)
    );
    assert_eq!(
        AlertRule::read(&json!({
            "metric": "broker.sync_ms", "threshold": 200, "scope": "vm/*", "target_id": "ops"
        })),
        Err(RuleRefused::Scope)
    );
    assert_eq!(
        AlertRule::read(&json!({
            "metric": "cpu", "threshold": 1000, "comparison": "above", "scope": "node/*", "target_id": "ops"
        })),
        Err(RuleRefused::Threshold)
    );
    assert_eq!(
        AlertRule::read(&json!({
            "metric": "quiet", "threshold": 120, "duration_s": 30, "scope": "node/*", "target_id": "ops"
        })),
        Err(RuleRefused::Duration)
    );
    assert_eq!(
        AlertRule::read(&json!({
            "metric": "cpu", "threshold": 500, "scope": "node/*", "target_id": "Bad Target"
        })),
        Err(RuleRefused::Target)
    );
}

#[test]
fn webhook_target_rejects_ssrf_and_accepts_public_https() {
    let ok_body = json!({
        "kind": "webhook",
        "url": "https://hooks.pager.example/v1/alerts",
        "secret_ref": "pager-hmac-key",
        "headers": {"X-Team": "platform"},
    });
    let target = NotificationTarget::read(&ok_body, TargetPolicy::strict()).unwrap();
    assert_eq!(
        NotificationTarget::read(&target.to_body(), TargetPolicy::strict()).unwrap(),
        target
    );

    // Non-HTTPS rejected in strict mode.
    assert_eq!(
        parse_webhook_url("http://hooks.pager.example/a", TargetPolicy::strict()),
        Err(TargetRefused::Url)
    );

    // Private, loopback, link-local, metadata, and IPv4-mapped IPv6 blocked in strict mode.
    for blocked in [
        "https://127.0.0.1/hook",
        "https://localhost/hook",
        "https://sub.localhost/hook",
        "https://10.0.0.5/hook",
        "https://172.16.4.1/hook",
        "https://192.168.1.10/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::1]/hook",
        "https://[::ffff:169.254.169.254]/hook",
        "https://[fe80::1]/hook",
        "https://[fc00::1]/hook",
        "https://100.64.0.1/hook",
        "https://internal-svc/hook",
        "https://svc.local/hook",
    ] {
        assert_eq!(
            parse_webhook_url(blocked, TargetPolicy::strict()),
            Err(TargetRefused::Ssrf),
            "expected SSRF block for {blocked}"
        );
    }

    // Explicitly allowed in test mode for local mock webhook receivers.
    assert!(
        parse_webhook_url(
            "http://127.0.0.1:18080/hook",
            TargetPolicy::allow_private_for_tests()
        )
        .is_ok()
    );

    // Forbidden header override rejected.
    assert_eq!(
        NotificationTarget::read(
            &json!({
                "kind": "webhook",
                "url": "https://hooks.pager.example/v1/alerts",
                "headers": {"X-NineLives-Signature": "forged"},
            }),
            TargetPolicy::strict()
        ),
        Err(TargetRefused::Headers)
    );
    assert!(is_forbidden_ip(
        "169.254.169.254".parse::<IpAddr>().unwrap()
    ));
    assert!(!is_forbidden_ip("93.184.216.34".parse::<IpAddr>().unwrap()));
    assert!(is_forbidden_host("metadata.google.internal"));
    assert!(!is_forbidden_host("hooks.pager.example"));
}

#[test]
fn mail_target_validation_and_roundtrip() {
    let ok = json!({
        "kind": "mail",
        "smtp_host": "smtp.mail.example",
        "port": 587,
        "from": "alerts@ninelives.example",
        "to": ["oncall@ninelives.example", "ops+paging@ninelives.example"],
        "secret_ref": "smtp-auth",
    });
    let target = NotificationTarget::read(&ok, TargetPolicy::strict()).unwrap();
    assert_eq!(
        NotificationTarget::read(&target.to_body(), TargetPolicy::strict()).unwrap(),
        target
    );
    assert_eq!(target.kind_name(), "mail");

    assert_eq!(
        NotificationTarget::read(
            &json!({
                "kind": "mail",
                "smtp_host": "127.0.0.1",
                "port": 25,
                "from": "alerts@ninelives.example",
                "to": ["oncall@ninelives.example"],
            }),
            TargetPolicy::strict()
        ),
        Err(TargetRefused::Ssrf)
    );
    assert_eq!(
        NotificationTarget::read(
            &json!({
                "kind": "mail",
                "smtp_host": "smtp.mail.example",
                "port": 587,
                "from": "not-an-email",
                "to": ["oncall@ninelives.example"],
            }),
            TargetPolicy::strict()
        ),
        Err(TargetRefused::Email)
    );
    assert_eq!(
        NotificationTarget::read(
            &json!({
                "kind": "mail",
                "smtp_host": "smtp.mail.example",
                "port": 587,
                "from": "alerts@ninelives.example",
                "to": [],
            }),
            TargetPolicy::strict()
        ),
        Err(TargetRefused::Recipients)
    );
    assert!(is_valid_email("oncall@getfelix.dev"));
    assert!(!is_valid_email("bad\r\n@getfelix.dev"));
    assert!(!is_valid_email("<oncall@getfelix.dev>"));
}

#[test]
fn alerts_engine_handles_typed_rule_and_target_decisions() {
    let mut alerts = Alerts::default();
    let mut machines = Machines::default();

    // Register a webhook target and a typed VM alert rule using AtLeast.
    let target_dec = json!({
        "format": 1,
        "outcome": "granted",
        "type": TARGET_SET,
        "key": "ops-hook",
        "requester": "p:ana",
        "body": {
            "kind": "webhook",
            "url": "https://hooks.pager.example/alerts",
            "secret_ref": "hook-secret",
            "headers": BTreeMap::<String, String>::new(),
        },
    })
    .to_string();
    alerts.decided(target_dec.as_bytes(), T).unwrap();
    assert!(alerts.target("ops-hook").is_some());

    let rule_dec = json!({
        "format": 1,
        "outcome": "granted",
        "type": RULE_SET,
        "key": "shop-cpu-hot",
        "requester": "p:ana",
        "body": {
            "metric": "cpu",
            "threshold": 800,
            "comparison": "at_least",
            "duration_s": 0,
            "scope": "vm/shop",
            "target_id": "ops-hook",
        },
    })
    .to_string();
    alerts.decided(rule_dec.as_bytes(), T).unwrap();

    // Place VM and send a report right at threshold 800 (triggers AtLeast).
    alerts
        .placed(b"vm/shop", &placed("worker-1", "p:ana", 1), T)
        .unwrap();
    let (raw, pub_id) = machines.report("worker-1", T + 10_000, &[], &[("shop", 800)]);
    let out = alerts.reported(&raw, ISSUER, &pub_id, T + 10_000).unwrap();
    assert!(
        out.iter()
            .any(|o| matches!(o, Out::Firing { value: Some(_), .. }))
    );

    let batch = alerts.fired(T + 50_000);
    assert!(batch.iter().any(|o| matches!(
        o,
        Out::Message { tell, value } if tell == "ops-hook" && value.contains("shop-cpu-hot")
    )));

    // Delete rule and target cleanly.
    let del_rule = json!({
        "format": 1,
        "outcome": "granted",
        "type": RULE_DELETE,
        "key": "shop-cpu-hot",
        "requester": "p:ana",
    })
    .to_string();
    let out = alerts.decided(del_rule.as_bytes(), T + 60_000).unwrap();
    assert!(
        out.iter()
            .any(|o| matches!(o, Out::Firing { value: None, .. }))
    );

    let del_target = json!({
        "format": 1,
        "outcome": "granted",
        "type": TARGET_DELETE,
        "key": "ops-hook",
        "requester": "p:ana",
    })
    .to_string();
    alerts.decided(del_target.as_bytes(), T + 60_000).unwrap();
    assert!(alerts.target("ops-hook").is_none());

    let rec = DeliveryRecord::delivered("ops-hook", "webhook", 1, Some(200), T + 50_000);
    assert_eq!(rec.status, DeliveryStatus::Delivered);
    assert!(rec.to_json().contains("\"status\":\"delivered\""));
}
