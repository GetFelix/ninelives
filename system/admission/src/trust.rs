//! Per-tenant trust classes (#348): keeps untrusted tenants' VMs, volumes and
//! Wasm workloads on workers labelled for them, and stops any other tenant
//! from claiming an exclusive isolation label (`tenant=*`, `trust=*`,
//! `dedicated=*`).
//!
//! Trust classes can be configured in two ways:
//! - Dynamically by an operator through `ninelives:trust/set@1` and
//!   `ninelives:trust/delete@1` (persisted in admission's `Owners::resources`,
//!   so they replay and snapshot with the log).
//! - Statically through the `trust` guest setting (JSON map of subject to one
//!   or more exclusive labels), passed to [`crate::step_with`].
//!
//! Dynamic rules override static rules for the same subject.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use felixd_core::admission::{Allowed, Asked, Change, Refusal, Request, Resources};
use felixd_core::labels::{self as felix_labels, Labels};
use felixd_core::spec::WorkloadState;
use nl_vm_placement::body;
use nl_vm_placement::pick::{exclusive_conflict, is_exclusive_label};
use serde_json::{Map, Value, json};

use crate::invalid;
use crate::networks::nothing;

/// Sets the trust class for a principal, named tenant, namespace (`ns.<name>`),
/// or `everyone`.
pub const SET: &str = "ninelives:trust/set@1";

/// Deletes a trust class entry.
pub const DELETE: &str = "ninelives:trust/delete@1";

/// Grant required to set or delete trust classes.
pub const SET_GRANT: &str = "trust.set";

/// Refusal word when a request violates a trust class or claims an exclusive
/// isolation label (`tenant=*`, `trust=*`, `dedicated=*`) not assigned to it.
pub const REFUSED: &str = "trust_class";

/// Default rule key for any principal without a more specific trust rule.
pub const EVERYONE: &str = "everyone";

/// Prefix for a key scoped to a felixd namespace (`ns.<namespace>`).
pub const NS_PREFIX: &str = "ns.";

/// Most principals a single named trust rule may list.
const MAX_PRINCIPALS: usize = 64;
/// Longest principal string accepted in a rule or static setting.
const MAX_PRINCIPAL_LEN: usize = 256;
/// Most entries in a static `trust` guest setting.
const MAX_STATIC_RULES: usize = 256;

thread_local! {
    /// Static trust policy active for the synchronous duration of one
    /// [`crate::step_with`] call so typed rules (`vms`, `volumes`, `apps`)
    /// enforce both dynamic `owners.resources["trust"]` and static settings.
    static ACTIVE_TRUST: RefCell<TrustPolicy> = RefCell::new(TrustPolicy::default());
}

/// Static trust-class mappings configured via the `trust` guest setting or
/// passed directly to [`crate::step_with`].
///
/// Keys are subjects: `everyone`, `ns.<namespace>`, or an exact broker
/// principal (such as a 64-hex principal or `p:untrusted`). Values are
/// non-empty, conflict-free sets of exclusive isolation labels (`tenant=*`,
/// `trust=*`, `dedicated=*`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustPolicy {
    rules: BTreeMap<String, BTreeSet<String>>,
}

impl TrustPolicy {
    /// An empty policy with no static trust classes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether no static rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Adds a static rule requiring `labels` (all exclusive isolation labels)
    /// for `subject`.
    pub fn with_rule<I, S>(mut self, subject: impl Into<String>, labels: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let subject = subject.into();
        validate_subject(&subject)?;
        let set: BTreeSet<String> = labels.into_iter().map(Into::into).collect();
        validate_exclusive_set(&set)?;
        if !self.rules.contains_key(&subject) && self.rules.len() >= MAX_STATIC_RULES {
            return Err(format!("at most {MAX_STATIC_RULES} static trust rules"));
        }
        self.rules.insert(subject, set);
        Ok(self)
    }

    /// Convenience builder adding `trust=<class>` for `subject`.
    pub fn with_class(self, subject: impl Into<String>, class: &str) -> Result<Self, String> {
        self.with_rule(subject, [format!("trust={class}")])
    }

    /// Parses the `trust` guest setting: empty for none, or a JSON object
    /// mapping each subject to a single exclusive label string or an array of
    /// exclusive label strings.
    pub fn parse_setting(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let value: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("trust setting is not JSON: {e}"))?;
        let Some(entries) = value.as_object() else {
            return Err("trust setting must be a JSON object".to_owned());
        };
        if entries.len() > MAX_STATIC_RULES {
            return Err(format!("at most {MAX_STATIC_RULES} static trust rules"));
        }
        let mut policy = Self::new();
        for (subject, val) in entries {
            let labels: Vec<String> = match val {
                Value::String(one) => vec![one.clone()],
                Value::Array(many) => {
                    let mut out = Vec::with_capacity(many.len());
                    for item in many {
                        let Some(s) = item.as_str() else {
                            return Err(format!(
                                "trust rule for {subject:?} has a non-string label"
                            ));
                        };
                        out.push(s.to_owned());
                    }
                    out
                }
                _ => {
                    return Err(format!(
                        "trust rule for {subject:?} must be a label string or array of strings"
                    ));
                }
            };
            policy = policy.with_rule(subject.clone(), labels)?;
        }
        Ok(policy)
    }
}

/// Restores `ACTIVE_TRUST` even if an inner call unwinds.
struct Restore(TrustPolicy);

impl Drop for Restore {
    fn drop(&mut self) {
        let prev = std::mem::take(&mut self.0);
        ACTIVE_TRUST.set(prev);
    }
}

/// Runs `f` with `policy` installed as the active static trust policy on the
/// current thread.
pub(crate) fn with_policy<R>(policy: &TrustPolicy, f: impl FnOnce() -> R) -> R {
    let prev = ACTIVE_TRUST.replace(policy.clone());
    let _guard = Restore(prev);
    f()
}

/// One parsed `ninelives:trust/set@1` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustRule {
    labels: BTreeSet<String>,
    principals: BTreeSet<String>,
}

impl TrustRule {
    fn read(key: &str, body: &Value) -> Result<Self, String> {
        let Some(fields) = body.as_object() else {
            return Err("a trust rule is a JSON object".to_owned());
        };
        for name in fields.keys() {
            if !matches!(name.as_str(), "class" | "labels" | "principals") {
                return Err(format!(
                    "a trust rule has no field {name:?}, only class, labels, principals"
                ));
            }
        }
        let mut labels = BTreeSet::new();
        if let Some(class_val) = fields.get("class") {
            let Some(class) = class_val.as_str() else {
                return Err("class must be a string".to_owned());
            };
            let label = format!("trust={class}");
            if !exclusive_label_ok(&label) {
                return Err(format!(
                    "class {class:?} is not a valid trust class name (1 to 58 of a-z, 0-9, '-')"
                ));
            }
            labels.insert(label);
        }
        if let Some(labels_val) = fields.get("labels") {
            let Some(arr) = labels_val.as_array() else {
                return Err("labels must be an array of strings".to_owned());
            };
            if arr.len() > body::MAX_LABELS {
                return Err(format!(
                    "at most {} labels in a trust rule",
                    body::MAX_LABELS
                ));
            }
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("every entry in labels must be a string".to_owned());
                };
                if !exclusive_label_ok(s) {
                    return Err(format!(
                        "label {s:?} is not a valid exclusive isolation label (tenant=*, trust=*, or dedicated=*)"
                    ));
                }
                labels.insert(s.to_owned());
            }
        }
        validate_exclusive_set(&labels)?;

        let mut principals = BTreeSet::new();
        if let Some(principals_val) = fields.get("principals") {
            if key == EVERYONE || key.starts_with(NS_PREFIX) || is_hex_principal(key) {
                return Err(
                    "principals is only for named tenant keys, not everyone, ns.*, or a hex principal"
                        .to_owned(),
                );
            }
            let Some(arr) = principals_val.as_array() else {
                return Err("principals must be an array of strings".to_owned());
            };
            if arr.is_empty() || arr.len() > MAX_PRINCIPALS {
                return Err(format!(
                    "principals must name 1 to {MAX_PRINCIPALS} principals"
                ));
            }
            for item in arr {
                let Some(p) = item.as_str() else {
                    return Err("every entry in principals must be a string".to_owned());
                };
                validate_principal(p)?;
                principals.insert(p.to_owned());
            }
        }
        Ok(Self { labels, principals })
    }

    fn to_value(&self) -> Value {
        let mut obj = Map::new();
        let labels: Vec<Value> = self.labels.iter().cloned().map(Value::String).collect();
        obj.insert("labels".to_owned(), Value::Array(labels));
        if !self.principals.is_empty() {
            let principals: Vec<Value> =
                self.principals.iter().cloned().map(Value::String).collect();
            obj.insert("principals".to_owned(), Value::Array(principals));
        }
        Value::Object(obj)
    }

    fn from_held(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        let labels: BTreeSet<String> = obj
            .get("labels")?
            .as_array()?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let principals: BTreeSet<String> = obj
            .get("principals")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self { labels, principals })
    }
}

/// `ninelives:trust/set@1`: sets the trust class for a principal, named tenant,
/// namespace (`ns.<name>`), or `everyone`.
pub(crate) fn set(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let rule = TrustRule::read(&asked.request.key, &asked.request.body).map_err(invalid)?;
    Ok(Change::Hold(rule.to_value()).into())
}

/// `ninelives:trust/delete@1`: deletes an existing trust class entry.
pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    nothing(asked)?;
    if asked.held().is_some() {
        Ok(Change::Delete.into())
    } else {
        Err(Refusal::new("no_such", "there is no such trust class"))
    }
}

/// Checks a VM or volume's placement `on` labels against the requester's trust
/// class (combining dynamic `owners.resources["trust"]` and the active static
/// [`TrustPolicy`]).
pub(crate) fn check_asked_labels(asked: &Asked, labels: &BTreeSet<String>) -> Result<(), Refusal> {
    let exclusive = exclusive_in_set(labels);
    ACTIVE_TRUST.with_borrow(|static_policy| {
        let required = required_labels(asked.resources, static_policy, asked.requester, None)?;
        enforce(required.as_ref(), &exclusive)
    })
}

/// Checks `ninelives:vm/migrate@1`: if the requester has a trust class, the VM
/// being migrated must be tracked by admission with exclusive labels matching
/// that trust class; an unclassified requester may not migrate an exclusive VM.
pub(crate) fn check_vm_migrate(asked: &Asked) -> Result<(), Refusal> {
    ACTIVE_TRUST.with_borrow(|static_policy| {
        let required = required_labels(asked.resources, static_policy, asked.requester, None)?;
        match asked.held() {
            Some(held) => {
                let kept_exclusive = kept_vm_exclusive(&held.body);
                enforce(required.as_ref(), &kept_exclusive)
            }
            None => match required {
                Some(req) => {
                    let missing = req.iter().next().map(String::as_str).unwrap_or("trust");
                    Err(Refusal::new(
                        REFUSED,
                        format!(
                            "cannot migrate VM {} without verified trust label {missing}",
                            asked.request.key
                        ),
                    ))
                }
                None => Ok(()),
            },
        }
    })
}

/// Checks a Wasm workload item inside `app/start`, `app/update`, or `app/step`.
pub(crate) fn check_workload_value(
    resources: &Resources,
    requester: &str,
    request: &Value,
) -> Result<(), Refusal> {
    let Ok(req) = serde_json::from_value::<Request>(request.clone()) else {
        // Malformed workload items are rejected by felixd_core as Unreadable.
        return Ok(());
    };
    if req.spec.state != WorkloadState::Running {
        return Ok(());
    }
    ACTIVE_TRUST.with_borrow(|static_policy| {
        check_workload(
            resources,
            static_policy,
            requester,
            req.namespace.as_deref(),
            &req.spec.on,
        )
    })
}

/// Checks a running `felixd` Wasm workload's `spec.on` labels against the
/// requester's and target namespace's trust class.
pub(crate) fn check_workload(
    resources: &Resources,
    static_policy: &TrustPolicy,
    requester: &str,
    namespace: Option<&str>,
    on: &Labels,
) -> Result<(), Refusal> {
    let required = required_labels(resources, static_policy, requester, namespace)?;
    let exclusive = exclusive_in_map(on);
    enforce(required.as_ref(), &exclusive)
}

/// Extracts exclusive isolation labels (`tenant=*`, `trust=*`, `dedicated=*`)
/// from a VM or volume's label set.
pub(crate) fn exclusive_in_set(labels: &BTreeSet<String>) -> BTreeSet<String> {
    labels
        .iter()
        .filter(|l| is_exclusive_label(l))
        .cloned()
        .collect()
}

/// Builds the kept JSON body for a VM in `owners.resources["vm"]`: `Value::Null`
/// when no exclusive labels are present (keeping state minimal), or
/// `{"on": [...]}` when exclusive labels are present so `vm/migrate` can verify
/// them.
pub(crate) fn vm_kept_body(exclusive: &BTreeSet<String>) -> Value {
    if exclusive.is_empty() {
        Value::Null
    } else {
        let list: Vec<Value> = exclusive.iter().cloned().map(Value::String).collect();
        json!({ "on": list })
    }
}

/// Reads the exclusive labels previously recorded in `owners.resources["vm"]`.
fn kept_vm_exclusive(body: &Value) -> BTreeSet<String> {
    body.get("on")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|l| is_exclusive_label(l))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Extracts exclusive isolation labels (`tenant`, `trust`, `dedicated`) from a
/// felixd workload's `spec.on` map as `"key=value"` strings.
fn exclusive_in_map(on: &Labels) -> BTreeSet<String> {
    on.iter()
        .filter(|(k, _)| matches!(k.as_str(), "tenant" | "trust" | "dedicated"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

/// Resolves the required exclusive placement labels for `(requester, namespace)`.
///
/// Precedence:
/// 1. Dynamic principal rule(s) in `owners.resources["trust"]`, else static
///    principal rule in `static_policy`.
/// 2. Dynamic namespace rule `ns.<namespace>`, else static namespace rule.
///    If both principal and namespace rules match, their label sets are merged
///    (and conflicting values on the same exclusive prefix fail closed).
/// 3. If neither matched, dynamic `everyone` rule, else static `everyone` rule.
fn required_labels(
    resources: &Resources,
    static_policy: &TrustPolicy,
    requester: &str,
    namespace: Option<&str>,
) -> Result<Option<BTreeSet<String>>, Refusal> {
    let dynamic = resources.get("trust");
    let mut combined = BTreeSet::new();
    let mut matched = false;

    // 1. Principal match (dynamic overrides static).
    let mut dynamic_principal = false;
    if let Some(entries) = dynamic {
        for (key, held) in entries {
            if key == EVERYONE || key.starts_with(NS_PREFIX) {
                continue;
            }
            let Some(rule) = TrustRule::from_held(&held.body) else {
                continue;
            };
            let matches_principal = if rule.principals.is_empty() {
                key == requester
            } else {
                rule.principals.contains(requester)
            };
            if matches_principal {
                dynamic_principal = true;
                matched = true;
                combined.extend(rule.labels);
            }
        }
    }
    if !dynamic_principal && let Some(labels) = static_policy.rules.get(requester) {
        matched = true;
        combined.extend(labels.iter().cloned());
    }

    // 2. Namespace match (dynamic overrides static).
    if let Some(ns) = namespace {
        let ns_key = format!("{NS_PREFIX}{ns}");
        let ns_labels = dynamic
            .and_then(|entries| entries.get(&ns_key))
            .and_then(|held| TrustRule::from_held(&held.body))
            .map(|r| r.labels)
            .or_else(|| static_policy.rules.get(&ns_key).cloned());
        if let Some(labels) = ns_labels {
            matched = true;
            combined.extend(labels);
        }
    }

    if matched {
        if let Some(prefix) = exclusive_conflict(&combined) {
            return Err(Refusal::new(
                REFUSED,
                format!("conflicting {prefix} trust class rules apply to {requester}"),
            ));
        }
        return Ok(Some(combined));
    }

    // 3. Cluster-wide `everyone` fallback (dynamic overrides static).
    let fallback = dynamic
        .and_then(|entries| entries.get(EVERYONE))
        .and_then(|held| TrustRule::from_held(&held.body))
        .map(|r| r.labels)
        .or_else(|| static_policy.rules.get(EVERYONE).cloned());
    Ok(fallback)
}

/// Enforces that `requested_exclusive` matches `required`:
/// - When `required` is `Some(req)`, every required label must be present and
///   no other exclusive label may be claimed.
/// - When `required` is `None`, no exclusive label (`tenant=*`, `trust=*`,
///   `dedicated=*`) may be claimed.
fn enforce(
    required: Option<&BTreeSet<String>>,
    requested_exclusive: &BTreeSet<String>,
) -> Result<(), Refusal> {
    match required {
        Some(req) => {
            if let Some(missing) = req.iter().find(|l| !requested_exclusive.contains(*l)) {
                return Err(Refusal::new(
                    REFUSED,
                    format!("placement must include required trust label {missing}"),
                ));
            }
            if let Some(extra) = requested_exclusive.iter().find(|l| !req.contains(*l)) {
                return Err(Refusal::new(
                    REFUSED,
                    format!("placement may not claim exclusive label {extra}"),
                ));
            }
            Ok(())
        }
        None => {
            if let Some(extra) = requested_exclusive.iter().next() {
                return Err(Refusal::new(
                    REFUSED,
                    format!("placement may not claim exclusive label {extra}"),
                ));
            }
            Ok(())
        }
    }
}

/// Whether `label` is a valid exclusive isolation label (`tenant=*`, `trust=*`,
/// or `dedicated=*`) accepted by both `vm-placement` and `felixd`.
pub(crate) fn exclusive_label_ok(label: &str) -> bool {
    is_exclusive_label(label) && body::label_ok(label) && felix_labels::parse(label).is_ok()
}

fn validate_exclusive_set(labels: &BTreeSet<String>) -> Result<(), String> {
    if labels.is_empty() || labels.len() > body::MAX_LABELS {
        return Err(format!(
            "a trust rule must name 1 to {} exclusive labels",
            body::MAX_LABELS
        ));
    }
    for l in labels {
        if !exclusive_label_ok(l) {
            return Err(format!(
                "label {l:?} is not a valid exclusive isolation label (tenant=*, trust=*, or dedicated=*)"
            ));
        }
    }
    if let Some(prefix) = exclusive_conflict(labels) {
        return Err(format!("conflicting {prefix} labels in trust rule"));
    }
    Ok(())
}

fn is_hex_principal(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_principal(p: &str) -> Result<(), String> {
    if p.is_empty()
        || p.len() > MAX_PRINCIPAL_LEN
        || p.trim().is_empty()
        || p.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!("principal {p:?} is invalid"));
    }
    Ok(())
}

fn validate_subject(subject: &str) -> Result<(), String> {
    if subject == EVERYONE {
        return Ok(());
    }
    if let Some(ns) = subject.strip_prefix(NS_PREFIX) {
        return if body::vm_name_ok(ns) {
            Ok(())
        } else {
            Err(format!("namespace subject {subject:?} is invalid"))
        };
    }
    validate_principal(subject)
}

fn key_ok(key: &str) -> bool {
    if key == EVERYONE || is_hex_principal(key) {
        return true;
    }
    if let Some(ns) = key.strip_prefix(NS_PREFIX) {
        return body::vm_name_ok(ns);
    }
    body::vm_name_ok(key)
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if key_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a trust rule key is everyone, ns.<namespace>, a 64-hex principal, or a tenant name (1 to 64 of a-z, 0-9 and '-')",
        ))
    }
}
