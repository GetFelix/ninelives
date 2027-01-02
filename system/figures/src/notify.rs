//! Typed alert rules, notification targets (`webhook` and `mail`), SSRF
//! validation, and delivery status records (#339).
//!
//! Rules and targets are stored as structured Felix admission records:
//! - `ninelives:alert/rule-set@1` / `ninelives:alert/rule-delete@1`
//! - `ninelives:alert/target-set@1` / `ninelives:alert/target-delete@1`

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::rules::{Kind, Rule, ServiceFigure, Watch};
use crate::{Figure, is_name};

/// Admission request types for structured alert rules and notification targets.
pub const RULE_SET: &str = "ninelives:alert/rule-set@1";
pub const RULE_DELETE: &str = "ninelives:alert/rule-delete@1";
pub const TARGET_SET: &str = "ninelives:alert/target-set@1";
pub const TARGET_DELETE: &str = "ninelives:alert/target-delete@1";

/// Maximum notification targets stored by the alerting engine.
pub const MAX_TARGETS: usize = 256;
/// Maximum custom HTTP headers attached to a webhook target.
pub const MAX_HEADERS: usize = 16;
/// Maximum recipients on a mail target.
pub const MAX_RECIPIENTS: usize = 32;
/// Maximum sustained duration for an alert rule (24 hours).
const MAX_DURATION_S: u64 = 86_400;
/// Allowed repeat notification interval range (10 minutes ..= 7 days).
const AGAIN_S: std::ops::RangeInclusive<u64> = 600..=604_800;
/// Maximum threshold for expiry countdown service metrics (1 year in seconds).
const MAX_EXPIRY_S: u64 = 365 * 86_400;
/// Maximum length of a webhook URL.
const MAX_URL_LEN: usize = 2048;
/// Maximum length of a credential secret reference.
const MAX_SECRET_REF_LEN: usize = 128;
/// Maximum length of a single custom header name or value.
const MAX_HEADER_NAME_LEN: usize = 64;
const MAX_HEADER_VALUE_LEN: usize = 512;

/// How a metric reading is compared against an [`AlertRule`] threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Comparison {
    Above,
    Below,
    AtLeast,
    AtMost,
}

impl Comparison {
    pub fn name(self) -> &'static str {
        match self {
            Comparison::Above => "above",
            Comparison::Below => "below",
            Comparison::AtLeast => "at_least",
            Comparison::AtMost => "at_most",
        }
    }

    pub fn named(name: &str) -> Option<Comparison> {
        match name {
            "above" => Some(Comparison::Above),
            "below" => Some(Comparison::Below),
            "at_least" => Some(Comparison::AtLeast),
            "at_most" => Some(Comparison::AtMost),
            _ => None,
        }
    }

    /// Evaluates whether `value` triggers `threshold` under this comparison.
    pub fn matches(self, value: u64, threshold: u64) -> bool {
        match self {
            Comparison::Above => value > threshold,
            Comparison::Below => value < threshold,
            Comparison::AtLeast => value >= threshold,
            Comparison::AtMost => value <= threshold,
        }
    }

    pub fn is_below(self) -> bool {
        matches!(self, Comparison::Below | Comparison::AtMost)
    }

    pub fn is_inclusive(self) -> bool {
        matches!(self, Comparison::AtLeast | Comparison::AtMost)
    }
}

/// Which machines or VMs an [`AlertRule`] watches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum AlertScope {
    /// One named machine (`Some(name)`) or all machines (`None`).
    Machine(Option<String>),
    /// One named VM (`Some(name)`) or all of the requester's VMs (`None`).
    Vm(Option<String>),
}

impl AlertScope {
    /// Parses a scope string (`node/<name>`, `node/*`, `vm/<name>`, `vm/*`).
    pub fn parse(scope: &str) -> Option<AlertScope> {
        let (kind, name) = scope.split_once('/')?;
        if name != "*" && !is_name(name) {
            return None;
        }
        let target = (name != "*").then(|| name.to_owned());
        match kind {
            "node" | "machine" => Some(AlertScope::Machine(target)),
            "vm" => Some(AlertScope::Vm(target)),
            _ => None,
        }
    }

    /// Canonical wire form (`node/*`, `node/core-1`, `vm/*`, `vm/shop`).
    pub fn as_of(&self) -> String {
        match self {
            AlertScope::Machine(Some(name)) => format!("node/{name}"),
            AlertScope::Machine(None) => "node/*".to_owned(),
            AlertScope::Vm(Some(name)) => format!("vm/{name}"),
            AlertScope::Vm(None) => "vm/*".to_owned(),
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            AlertScope::Machine(_) => Kind::Node,
            AlertScope::Vm(_) => Kind::Vm,
        }
    }

    pub fn name(&self) -> Option<&str> {
        match self {
            AlertScope::Machine(name) | AlertScope::Vm(name) => name.as_deref(),
        }
    }
}

/// Typed alert rule stored as an `ninelives:alert/rule-set@1` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRule {
    pub metric: String,
    pub threshold: u64,
    pub comparison: Comparison,
    pub duration_s: u64,
    pub scope: AlertScope,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub again_s: Option<u64>,
}

/// Why an [`AlertRule`] record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleRefused {
    Fields,
    Scope,
    Metric,
    Comparison,
    Threshold,
    Duration,
    Again,
    Target,
}

impl RuleRefused {
    pub fn word(self) -> &'static str {
        match self {
            RuleRefused::Fields => "bad_fields",
            RuleRefused::Scope => "bad_scope",
            RuleRefused::Metric => "bad_metric",
            RuleRefused::Comparison => "bad_comparison",
            RuleRefused::Threshold => "bad_threshold",
            RuleRefused::Duration => "bad_duration",
            RuleRefused::Again => "bad_again",
            RuleRefused::Target => "bad_target",
        }
    }
}

impl AlertRule {
    /// Reads and validates the body of an `ninelives:alert/rule-set@1` request.
    pub fn read(body: &Value) -> Result<AlertRule, RuleRefused> {
        let obj = body.as_object().ok_or(RuleRefused::Fields)?;
        const FIELDS: [&str; 7] = [
            "metric",
            "threshold",
            "comparison",
            "duration_s",
            "scope",
            "target_id",
            "again_s",
        ];
        if obj.keys().any(|k| !FIELDS.contains(&k.as_str())) {
            return Err(RuleRefused::Fields);
        }
        let text = |key: &str, err: RuleRefused| obj.get(key).and_then(Value::as_str).ok_or(err);
        let opt_u64 = |key: &str, err: RuleRefused| match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or(err),
        };

        let scope =
            AlertScope::parse(text("scope", RuleRefused::Scope)?).ok_or(RuleRefused::Scope)?;
        let metric_str = text("metric", RuleRefused::Metric)?;
        let watch = parse_watch(metric_str).ok_or(RuleRefused::Metric)?;
        if matches!(watch, Watch::Service(_)) && scope.kind() != Kind::Node {
            return Err(RuleRefused::Scope);
        }

        let comparison = match obj.get("comparison") {
            None => match watch {
                Watch::Service(sf) if sf.fires_below() => Comparison::Below,
                _ => Comparison::Above,
            },
            Some(v) => v
                .as_str()
                .and_then(Comparison::named)
                .ok_or(RuleRefused::Comparison)?,
        };

        let threshold = obj
            .get("threshold")
            .and_then(Value::as_u64)
            .ok_or(RuleRefused::Threshold)?;

        validate_threshold(watch, comparison, threshold)?;

        let duration_s = opt_u64("duration_s", RuleRefused::Duration)?.unwrap_or(0);
        if duration_s > MAX_DURATION_S || (watch == Watch::Quiet && duration_s != 0) {
            return Err(RuleRefused::Duration);
        }

        let again_s = opt_u64("again_s", RuleRefused::Again)?;
        if again_s.is_some_and(|s| !AGAIN_S.contains(&s)) {
            return Err(RuleRefused::Again);
        }

        let target_id = text("target_id", RuleRefused::Target)?;
        if !is_name(target_id) {
            return Err(RuleRefused::Target);
        }

        Ok(AlertRule {
            metric: metric_str.to_owned(),
            threshold,
            comparison,
            duration_s,
            scope,
            target_id: target_id.to_owned(),
            again_s,
        })
    }

    /// Encodes the rule as the JSON body of an `ninelives:alert/rule-set@1` request.
    pub fn to_body(&self) -> Value {
        let mut out = Map::new();
        out.insert("metric".to_owned(), self.metric.clone().into());
        out.insert("threshold".to_owned(), self.threshold.into());
        out.insert("comparison".to_owned(), self.comparison.name().into());
        out.insert("duration_s".to_owned(), self.duration_s.into());
        out.insert("scope".to_owned(), self.scope.as_of().into());
        out.insert("target_id".to_owned(), self.target_id.clone().into());
        if let Some(again_s) = self.again_s {
            out.insert("again_s".to_owned(), again_s.into());
        }
        Value::Object(out)
    }

    /// Converts this structured rule into the evaluator's [`Rule`] representation.
    pub fn to_rule(&self) -> Result<Rule, RuleRefused> {
        let watch = parse_watch(&self.metric).ok_or(RuleRefused::Metric)?;
        Ok(Rule {
            kind: self.scope.kind(),
            name: self.scope.name().map(str::to_owned),
            watch,
            above: self.threshold,
            below: self.comparison.is_below(),
            inclusive: self.comparison.is_inclusive(),
            for_ms: self.duration_s.saturating_mul(1000),
            tell: self.target_id.clone(),
            again_ms: self.again_s.map(|s| s.saturating_mul(1000)),
        })
    }
}

fn parse_watch(metric: &str) -> Option<Watch> {
    if metric == "quiet" {
        return Some(Watch::Quiet);
    }
    if let Some(figure) = Figure::named(metric) {
        return Some(Watch::Figure(figure));
    }
    ServiceFigure::named(metric).map(Watch::Service)
}

fn validate_threshold(
    watch: Watch,
    comparison: Comparison,
    threshold: u64,
) -> Result<(), RuleRefused> {
    match watch {
        Watch::Quiet => {
            if comparison.is_below() {
                return Err(RuleRefused::Comparison);
            }
            if !(30..=MAX_DURATION_S).contains(&threshold) {
                return Err(RuleRefused::Threshold);
            }
        }
        Watch::Figure(figure) => {
            let max = figure.max();
            let ok = match comparison {
                Comparison::Above => threshold < max,
                Comparison::AtLeast => threshold > 0 && threshold <= max,
                Comparison::Below => threshold > 0 && threshold <= max,
                Comparison::AtMost => threshold < max,
            };
            if !ok {
                return Err(RuleRefused::Threshold);
            }
        }
        Watch::Service(sf) if sf.fires_below() => {
            if !comparison.is_below() {
                return Err(RuleRefused::Comparison);
            }
            if !(1..=MAX_EXPIRY_S).contains(&threshold) {
                return Err(RuleRefused::Threshold);
            }
        }
        Watch::Service(_) => {
            if comparison.is_below() {
                if threshold == 0 {
                    return Err(RuleRefused::Threshold);
                }
            } else if threshold == u64::MAX {
                return Err(RuleRefused::Threshold);
            }
        }
    }
    Ok(())
}

/// Policy controlling whether private/loopback/metadata targets are permitted.
///
/// Production admission and dispatch ALWAYS use [`TargetPolicy::strict`].
/// Local integration tests may opt into [`TargetPolicy::allow_private_for_tests`]
/// to deliver webhooks/mail to ephemeral loopback test servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TargetPolicy {
    pub allow_private_targets: bool,
}

impl TargetPolicy {
    pub const fn strict() -> TargetPolicy {
        TargetPolicy {
            allow_private_targets: false,
        }
    }

    pub const fn allow_private_for_tests() -> TargetPolicy {
        TargetPolicy {
            allow_private_targets: true,
        }
    }
}

/// Notification target stored as an `ninelives:alert/target-set@1` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NotificationTarget {
    Webhook {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_ref: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
    Mail {
        smtp_host: String,
        port: u16,
        from: String,
        to: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_ref: Option<String>,
    },
}

/// Why a [`NotificationTarget`] record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetRefused {
    Fields,
    Kind,
    Url,
    Ssrf,
    SecretRef,
    Headers,
    Host,
    Port,
    Email,
    Recipients,
}

impl TargetRefused {
    pub fn word(self) -> &'static str {
        match self {
            TargetRefused::Fields => "bad_fields",
            TargetRefused::Kind => "bad_kind",
            TargetRefused::Url => "bad_url",
            TargetRefused::Ssrf => "ssrf_blocked",
            TargetRefused::SecretRef => "bad_secret_ref",
            TargetRefused::Headers => "bad_headers",
            TargetRefused::Host => "bad_host",
            TargetRefused::Port => "bad_port",
            TargetRefused::Email => "bad_email",
            TargetRefused::Recipients => "bad_recipients",
        }
    }
}

/// Parsed webhook URL components validated against [`TargetPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWebhookUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedWebhookUrl {
    pub fn host_header(&self) -> String {
        let is_default = (self.https && self.port == 443) || (!self.https && self.port == 80);
        let formatted_host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    pub fn dial_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl NotificationTarget {
    /// Reads and validates the body of an `ninelives:alert/target-set@1` request.
    pub fn read(body: &Value, policy: TargetPolicy) -> Result<NotificationTarget, TargetRefused> {
        let obj = body.as_object().ok_or(TargetRefused::Fields)?;
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .ok_or(TargetRefused::Kind)?;
        match kind {
            "webhook" => read_webhook(obj, policy),
            "mail" => read_mail(obj, policy),
            _ => Err(TargetRefused::Kind),
        }
    }

    /// Encodes the target as the JSON body of an `ninelives:alert/target-set@1` request.
    pub fn to_body(&self) -> Value {
        match self {
            NotificationTarget::Webhook {
                url,
                secret_ref,
                headers,
            } => {
                let mut out = Map::new();
                out.insert("kind".to_owned(), "webhook".into());
                out.insert("url".to_owned(), url.clone().into());
                if let Some(secret) = secret_ref {
                    out.insert("secret_ref".to_owned(), secret.clone().into());
                }
                if !headers.is_empty() {
                    let hdrs: Map<String, Value> = headers
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone().into()))
                        .collect();
                    out.insert("headers".to_owned(), Value::Object(hdrs));
                }
                Value::Object(out)
            }
            NotificationTarget::Mail {
                smtp_host,
                port,
                from,
                to,
                secret_ref,
            } => {
                let mut out = Map::new();
                out.insert("kind".to_owned(), "mail".into());
                out.insert("smtp_host".to_owned(), smtp_host.clone().into());
                out.insert("port".to_owned(), (*port).into());
                out.insert("from".to_owned(), from.clone().into());
                out.insert(
                    "to".to_owned(),
                    Value::Array(to.iter().map(|r| Value::String(r.clone())).collect()),
                );
                if let Some(secret) = secret_ref {
                    out.insert("secret_ref".to_owned(), secret.clone().into());
                }
                Value::Object(out)
            }
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            NotificationTarget::Webhook { .. } => "webhook",
            NotificationTarget::Mail { .. } => "mail",
        }
    }

    pub fn destination_summary(&self) -> String {
        match self {
            NotificationTarget::Webhook { url, .. } => url.clone(),
            NotificationTarget::Mail {
                smtp_host,
                port,
                to,
                ..
            } => format!("{} (via {smtp_host}:{port})", to.join(", ")),
        }
    }
}

fn read_webhook(
    obj: &Map<String, Value>,
    policy: TargetPolicy,
) -> Result<NotificationTarget, TargetRefused> {
    const FIELDS: [&str; 4] = ["kind", "url", "secret_ref", "headers"];
    if obj.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return Err(TargetRefused::Fields);
    }
    let url = obj
        .get("url")
        .and_then(Value::as_str)
        .ok_or(TargetRefused::Url)?;
    let _parsed = parse_webhook_url(url, policy)?;
    let secret_ref = read_secret_ref(obj.get("secret_ref"))?;
    let mut headers = BTreeMap::new();
    if let Some(hdrs) = obj.get("headers") {
        let map = hdrs.as_object().ok_or(TargetRefused::Headers)?;
        if map.len() > MAX_HEADERS {
            return Err(TargetRefused::Headers);
        }
        for (k, v) in map {
            let val = v.as_str().ok_or(TargetRefused::Headers)?;
            validate_header(k, val)?;
            headers.insert(k.clone(), val.to_owned());
        }
    }
    Ok(NotificationTarget::Webhook {
        url: url.trim().to_owned(),
        secret_ref,
        headers,
    })
}

fn read_mail(
    obj: &Map<String, Value>,
    policy: TargetPolicy,
) -> Result<NotificationTarget, TargetRefused> {
    const FIELDS: [&str; 6] = ["kind", "smtp_host", "port", "from", "to", "secret_ref"];
    if obj.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return Err(TargetRefused::Fields);
    }
    let smtp_host = obj
        .get("smtp_host")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or(TargetRefused::Host)?;
    validate_smtp_host(smtp_host, policy)?;

    let port_u64 = obj
        .get("port")
        .and_then(Value::as_u64)
        .ok_or(TargetRefused::Port)?;
    let port = u16::try_from(port_u64)
        .ok()
        .filter(|&p| p > 0)
        .ok_or(TargetRefused::Port)?;

    let from = obj
        .get("from")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or(TargetRefused::Email)?;
    if !is_valid_email(from) {
        return Err(TargetRefused::Email);
    }

    let to_arr = obj
        .get("to")
        .and_then(Value::as_array)
        .ok_or(TargetRefused::Recipients)?;
    if to_arr.is_empty() || to_arr.len() > MAX_RECIPIENTS {
        return Err(TargetRefused::Recipients);
    }
    let mut to = Vec::with_capacity(to_arr.len());
    for entry in to_arr {
        let addr = entry
            .as_str()
            .map(str::trim)
            .ok_or(TargetRefused::Recipients)?;
        if !is_valid_email(addr) {
            return Err(TargetRefused::Email);
        }
        to.push(addr.to_owned());
    }
    let secret_ref = read_secret_ref(obj.get("secret_ref"))?;
    Ok(NotificationTarget::Mail {
        smtp_host: smtp_host.to_owned(),
        port,
        from: from.to_owned(),
        to,
        secret_ref,
    })
}

fn read_secret_ref(val: Option<&Value>) -> Result<Option<String>, TargetRefused> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or(TargetRefused::SecretRef)?;
            if !is_valid_secret_ref(s) {
                return Err(TargetRefused::SecretRef);
            }
            Ok(Some(s.to_owned()))
        }
    }
}

/// Validates a credential reference string (no secrets are ever stored inline).
pub fn is_valid_secret_ref(s: &str) -> bool {
    (1..=MAX_SECRET_REF_LEN).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
}

/// Parses and validates a webhook URL, enforcing HTTPS and SSRF protections
/// unless `policy.allow_private_targets` is enabled for tests.
pub fn parse_webhook_url(
    raw: &str,
    policy: TargetPolicy,
) -> Result<ParsedWebhookUrl, TargetRefused> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(TargetRefused::Url);
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TargetRefused::Url);
    }
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if !policy.allow_private_targets {
            return Err(TargetRefused::Url);
        }
        (false, r)
    } else {
        return Err(TargetRefused::Url);
    };
    if rest.is_empty() {
        return Err(TargetRefused::Url);
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or_default(),
            rest.get(idx..).unwrap_or("/").to_owned(),
        ),
        None => (rest, "/".to_owned()),
    };
    // Reject fragments and embedded credentials.
    if authority.contains('@') || path_and_query.contains('#') {
        return Err(TargetRefused::Url);
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = split_authority(authority, default_port)?;
    if !is_valid_host(&host) {
        return Err(TargetRefused::Url);
    }
    if !policy.allow_private_targets && is_forbidden_host(&host) {
        return Err(TargetRefused::Ssrf);
    }
    Ok(ParsedWebhookUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), TargetRefused> {
    if authority.is_empty() {
        return Err(TargetRefused::Url);
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return Err(TargetRefused::Url);
        };
        if ip.parse::<Ipv6Addr>().is_err() {
            return Err(TargetRefused::Url);
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&n| n != 0)
                .ok_or(TargetRefused::Url)?
        } else {
            return Err(TargetRefused::Url);
        };
        return Ok((ip.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() && !host.contains(':') => {
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|&n| n != 0)
                .ok_or(TargetRefused::Url)?;
            Ok((host.to_owned(), port))
        }
        None => Ok((authority.to_owned(), default_port)),
        _ => Err(TargetRefused::Url),
    }
}

fn validate_smtp_host(host: &str, policy: TargetPolicy) -> Result<(), TargetRefused> {
    if !is_valid_host(host) {
        return Err(TargetRefused::Host);
    }
    if !policy.allow_private_targets && is_forbidden_host(host) {
        return Err(TargetRefused::Ssrf);
    }
    Ok(())
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Returns `true` when `ip` points to a loopback, private, link-local,
/// metadata, CGNAT, ULA, multicast, broadcast, or unspecified address.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local addresses (fc00::/7)
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local unicast (fe80::/10)
                || (segs[0] & 0xffc0) == 0xfe80
                // Documentation (2001:db8::/32)
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_documentation()
        // Shared / CGNAT (100.64.0.0/10)
        || (a == 100 && (64..=127).contains(&b))
        // "This network" (0.0.0.0/8)
        || a == 0
        // Benchmarking (198.18.0.0/15)
        || (a == 198 && (18..=19).contains(&b))
        // IETF protocol assignments (192.0.0.0/24)
        || (a == 192 && b == 0 && c == 0)
        // Reserved (240.0.0.0/4)
        || a >= 240
}

/// Returns `true` if `host` is a forbidden private/loopback/metadata host or IP.
pub fn is_forbidden_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return is_forbidden_ip(ip);
    }
    let lower = bare.to_ascii_lowercase();
    if lower == "localhost"
        || lower == "localhost.localdomain"
        || lower == "metadata"
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "instance-data"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
    {
        return true;
    }
    // Single-label bare hostnames have no public TLD and resolve only internally.
    !lower.contains('.')
}

/// Validates a plain email address (`local@domain`, no angle brackets or CRLF).
pub fn is_valid_email(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > 254 {
        return false;
    }
    if addr
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'<' | b'>'))
    {
        return false;
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || domain.contains('@')
        || !domain.contains('.')
        || !is_valid_host(domain)
    {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'%'))
}

fn validate_header(name: &str, value: &str) -> Result<(), TargetRefused> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN || value.len() > MAX_HEADER_VALUE_LEN {
        return Err(TargetRefused::Headers);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(TargetRefused::Headers);
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TargetRefused::Headers);
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "x-ninelives-signature"
    ) {
        return Err(TargetRefused::Headers);
    }
    Ok(())
}

/// Outcome of delivering a notification batch to a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Delivered,
    Failed,
}

/// Structured delivery status record written after dispatching a webhook or mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub format: u64,
    pub target_id: String,
    pub kind: String,
    pub alert_count: usize,
    pub status: DeliveryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub at_ms: u64,
}

impl DeliveryRecord {
    pub fn delivered(
        target_id: impl Into<String>,
        kind: impl Into<String>,
        alert_count: usize,
        http_status: Option<u16>,
        at_ms: u64,
    ) -> DeliveryRecord {
        DeliveryRecord {
            format: 1,
            target_id: target_id.into(),
            kind: kind.into(),
            alert_count,
            status: DeliveryStatus::Delivered,
            http_status,
            detail: None,
            at_ms,
        }
    }

    pub fn failed(
        target_id: impl Into<String>,
        kind: impl Into<String>,
        alert_count: usize,
        http_status: Option<u16>,
        detail: impl Into<String>,
        at_ms: u64,
    ) -> DeliveryRecord {
        DeliveryRecord {
            format: 1,
            target_id: target_id.into(),
            kind: kind.into(),
            alert_count,
            status: DeliveryStatus::Failed,
            http_status,
            detail: Some(detail.into()),
            at_ms,
        }
    }

    pub fn to_json(&self) -> String {
        json!(self).to_string()
    }
}
