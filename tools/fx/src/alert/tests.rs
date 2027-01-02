#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use ninelives_reader::alerts::{AlertConfig, StoredRule, StoredTarget};
use ninelives_reader::figures::FiringAlert;
use nl_figures::notify::{
    AlertRule, AlertScope, Comparison, NotificationTarget, RULE_DELETE, RULE_SET, TARGET_DELETE,
    TARGET_SET,
};
use serde_json::json;

use super::*;
use crate::config::Command;

fn env(var: &str) -> Option<String> {
    match var {
        "FX_BROKERS" => Some("broker-1:9000".to_owned()),
        "FX_SERVER_NAME" => Some("broker.example".to_owned()),
        "FX_TENANT" => Some("cluster".to_owned()),
        "FX_NAMESPACE" => Some("default".to_owned()),
        "FX_CA_FILE" => Some("/tmp/ca.pem".to_owned()),
        "FX_TOKEN_FILE" => Some("/tmp/token".to_owned()),
        _ => None,
    }
}

fn parsed(line: &str) -> Result<Command, String> {
    let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    parse(&args, &env)
}

#[test]
fn parses_alert_rules_and_targets_list_commands() {
    assert!(matches!(
        parsed("rules"),
        Ok(Command::AlertList(l)) if l.kind == ListKind::Rules && !l.json
    ));
    assert!(matches!(
        parsed("rules --json"),
        Ok(Command::AlertList(l)) if l.kind == ListKind::Rules && l.json
    ));
    assert!(matches!(
        parsed("targets --json"),
        Ok(Command::AlertList(l)) if l.kind == ListKind::Targets && l.json
    ));
    assert!(parsed("rules --wait-secs 5").is_err());
}

#[test]
fn parses_rule_set_and_builds_admission_request() {
    let Command::Typed(g) = parsed(
        "rule-set shop-hot --of vm/shop --metric cpu --above 850 --for-s 60 --target ops-hook --again-s 3600",
    )
    .unwrap() else {
        panic!("expected Command::Typed");
    };
    let req = g.ask.request().unwrap();
    assert_eq!(req.kind, RULE_SET);
    assert_eq!(req.key, "shop-hot");
    assert_eq!(
        req.body,
        json!({
            "metric": "cpu",
            "threshold": 850,
            "comparison": "above",
            "duration_s": 60,
            "scope": "vm/shop",
            "target_id": "ops-hook",
            "again_s": 3600,
        })
    );

    let Command::Typed(del) = parsed("rule-delete shop-hot").unwrap() else {
        panic!("expected Command::Typed");
    };
    let req = del.ask.request().unwrap();
    assert_eq!(req.kind, RULE_DELETE);
    assert_eq!(req.key, "shop-hot");
}

#[test]
fn parses_webhook_and_mail_target_set_and_blocks_ssrf() {
    let Command::Typed(g) = parsed(
        "target-set ops-hook --webhook https://hooks.pager.example/v1/alerts --secret pager-key --header X-Team=platform",
    )
    .unwrap() else {
        panic!("expected Command::Typed");
    };
    let req = g.ask.request().unwrap();
    assert_eq!(req.kind, TARGET_SET);
    assert_eq!(req.key, "ops-hook");
    assert_eq!(req.body["kind"], "webhook");
    assert_eq!(req.body["url"], "https://hooks.pager.example/v1/alerts");
    assert_eq!(req.body["secret_ref"], "pager-key");
    assert_eq!(req.body["headers"]["X-Team"], "platform");

    // SSRF loopback URL rejected client-side before sending.
    let err = parsed("target-set bad-hook --webhook https://169.254.169.254/latest/meta-data/")
        .unwrap_err();
    assert!(err.contains("ssrf_blocked"));

    let Command::Typed(mail) = parsed(
        "target-set oncall-mail --mail-host smtp.mail.example --mail-port 587 --from alerts@ninelives.example --to oncall@ninelives.example,ops@ninelives.example",
    )
    .unwrap() else {
        panic!("expected Command::Typed");
    };
    let req = mail.ask.request().unwrap();
    assert_eq!(req.kind, TARGET_SET);
    assert_eq!(req.body["kind"], "mail");
    assert_eq!(req.body["port"], 587);
    assert_eq!(req.body["to"].as_array().unwrap().len(), 2);

    let Command::Typed(del) = parsed("target-delete ops-hook").unwrap() else {
        panic!("expected Command::Typed");
    };
    assert_eq!(del.ask.request().unwrap().kind, TARGET_DELETE);
}

#[test]
fn formats_rules_and_targets_tables() {
    let mut cfg = AlertConfig {
        rules: BTreeMap::new(),
        targets: BTreeMap::new(),
        whole: true,
    };
    cfg.rules.insert(
        "shop-hot".to_owned(),
        StoredRule {
            name: "shop-hot".to_owned(),
            owner: "p:ana".to_owned(),
            offset: 10,
            rule: AlertRule {
                metric: "cpu".to_owned(),
                threshold: 850,
                comparison: Comparison::Above,
                duration_s: 60,
                scope: AlertScope::Vm(Some("shop".to_owned())),
                target_id: "ops-hook".to_owned(),
                again_s: None,
            },
        },
    );
    cfg.targets.insert(
        "ops-hook".to_owned(),
        StoredTarget {
            name: "ops-hook".to_owned(),
            owner: "p:ana".to_owned(),
            offset: 9,
            target: NotificationTarget::Webhook {
                url: "https://hooks.pager.example/v1".to_owned(),
                secret_ref: Some("pager-key".to_owned()),
                headers: BTreeMap::new(),
            },
        },
    );
    let firing = vec![FiringAlert {
        key: "p_3aana/shop-hot/vm/shop".to_owned(),
        rule: "shop-hot".to_owned(),
        of: "vm/shop".to_owned(),
        figure: "cpu".to_owned(),
        threshold: Some(850),
        below: false,
        value: Some(920),
        since_ms: 1_000,
        at_ms: 2_000,
    }];

    let text = rules_text(&cfg, &firing);
    assert!(text.contains("shop-hot"));
    assert!(text.contains("firing (vm/shop)"));

    let t_text = targets_text(&cfg);
    assert!(t_text.contains("ops-hook"));
    assert!(t_text.contains("webhook"));
    assert!(t_text.contains("pager-key"));
}
