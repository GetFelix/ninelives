//! Live access data for Mission Control and `fx` (#338, ADR 0016):
//!
//! - Decodes a Felix JWT's claims (`sub`, `iss`, `tid`, `aud`, `perms`, `groups`, `exp`)
//!   so a client can show what the caller's own token carries (never as an enforcement check).
//! - Reads live Felix RBAC policies (`GET /v1/tenants/{t}/rbac/policies`) and role
//!   assignments (`GET /v1/tenants/{t}/rbac/groupings`) from the Felix control plane.
//! - Reads live per-principal and default (`everyone`) tenant quotas and current
//!   resource usage from `system` via [`crate::quotas::Counted`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use nl_quota::{EVERYONE, Quota, Used};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::conn::Conn;
use crate::http::{self, ParsedUrl, TlsOptions};
use crate::once;
use crate::quotas::Counted;
use crate::walk::ReadError;

/// The Felix namespace where quota controllers (`vm-placement`, `ipam`) write
/// their `quota/*` and `used/*` output streams.
pub const QUOTAS_NAMESPACE: &str = "system";

/// Unverified claims read from a Felix (or OIDC) JWT payload for display and
/// client-side courtesy checks. Enforcement always happens on Felix/admission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenClaims {
    pub sub: Option<String>,
    pub iss: Option<String>,
    pub tid: Option<String>,
    pub aud: Vec<String>,
    pub perms: Vec<String>,
    pub groups: Vec<String>,
    pub exp: Option<u64>,
}

impl TokenClaims {
    /// Decodes the payload segment of a compact JWS (`header.payload.sig`).
    /// Returns `None` if the token is not a 3-part base64url JWT with a JSON object payload.
    pub fn parse(jwt: &str) -> Option<Self> {
        let mut parts = jwt.trim().split('.');
        let (_header, payload, _sig) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || payload.is_empty() {
            return None;
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .ok()?;
        let val: Value = serde_json::from_slice(&bytes).ok()?;
        let obj = val.as_object()?;
        let str_field = |key: &str| {
            obj.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let aud = match obj.get("aud") {
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        let str_list = |key: &str| -> Vec<String> {
            obj.get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Self {
            sub: str_field("sub"),
            iss: str_field("iss"),
            tid: str_field("tid"),
            aud,
            perms: str_list("perms"),
            groups: str_list("groups"),
            exp: obj.get("exp").and_then(Value::as_u64),
        })
    }

    /// Merges permissions from a second token (for example, combining
    /// `felix-broker` and `felix-controlplane` tokens for the same principal).
    pub fn merge_perms(&mut self, other: &Self) {
        for perm in &other.perms {
            if !self.perms.contains(perm) {
                self.perms.push(perm.clone());
            }
        }
        for group in &other.groups {
            if !self.groups.contains(group) {
                self.groups.push(group.clone());
            }
        }
    }
}

/// How to reach the Felix control plane HTTP API for RBAC reads.
#[derive(Clone)]
pub struct ControlPlaneConfig {
    /// `host:port`, `https://host:port`, or loopback `http://127.0.0.1:port`.
    pub address: String,
    pub tenant: String,
    /// Bearer token for `felix-controlplane` audience.
    pub bearer_token: Zeroizing<String>,
    /// Cluster CA PEM file (optional when using system roots or loopback HTTP).
    pub ca_file: Option<PathBuf>,
    /// Optional client certificate and private key PEM for mutual TLS.
    pub identity: Option<(PathBuf, PathBuf)>,
    pub timeout: Duration,
}

impl fmt::Debug for ControlPlaneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneConfig")
            .field("address", &self.address)
            .field("tenant", &self.tenant)
            .field("bearer_token", &"<redacted>")
            .field("ca_file", &self.ca_file)
            .field("has_identity", &self.identity.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// One Felix Casbin policy line (`p, subject, tenant, object, action`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacPolicy {
    pub subject: String,
    pub object: String,
    pub action: String,
}

impl RbacPolicy {
    /// Renders this rule in Felix's Casbin policy line format.
    pub fn policy_line(&self, tenant: &str) -> String {
        format!(
            "p, {}, {tenant}, {}, {}",
            self.subject, self.object, self.action
        )
    }

    /// Whether this policy grants cluster-wide or RBAC/tenant administration scope
    /// (marked "wide" per `docs/components/sign-in.md`).
    pub fn is_wide(&self) -> bool {
        self.object == "cluster:*"
            || self.action == "tenant.manage"
            || self.action.starts_with("rbac.")
    }
}

/// One Felix Casbin role assignment (`g, user, role, tenant`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacGrouping {
    pub user: String,
    pub role: String,
}

impl RbacGrouping {
    /// Renders this assignment in Felix's Casbin grouping line format.
    pub fn grouping_line(&self, tenant: &str) -> String {
        format!("g, {}, {}, {tenant}", self.user, self.role)
    }

    /// If `user` is an IdP group (`group:<issuer>#<name>`), returns `(issuer, group_name)`.
    pub fn idp_group(&self) -> Option<(&str, &str)> {
        let rest = self.user.strip_prefix("group:")?;
        let (issuer, name) = rest.rsplit_once('#')?;
        (!issuer.is_empty() && !name.is_empty()).then_some((issuer, name))
    }
}

/// A live role grouped from Felix's RBAC policies and assignments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleView {
    /// Role subject as stored in Felix (e.g. `role:viewer`).
    pub role: String,
    /// Display name without leading `role:` prefix.
    pub short_name: String,
    pub policies: Vec<RbacPolicy>,
    pub holders: Vec<String>,
    /// True if any policy in this role touches `cluster:*`, `tenant.manage`, or `rbac.*`.
    pub wide: bool,
}

/// A live group-to-role mapping parsed from `group:<issuer>#<group>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMapping {
    pub issuer: String,
    pub group: String,
    pub raw_holder: String,
    pub role: String,
    pub wide: bool,
}

/// A direct principal-to-role assignment (non-group subject).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalAssignment {
    pub principal: String,
    pub role: String,
    pub wide: bool,
}

/// Why a live RBAC read from the Felix control plane did not succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessError {
    /// Control plane rejected the token (401 or 403).
    Refused(String),
    /// Network, TLS, configuration, or response format failure.
    Failed(String),
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(msg) | Self::Failed(msg) => f.write_str(msg),
        }
    }
}

/// Complete live RBAC view for one tenant read from the Felix control plane.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RbacSnapshot {
    pub tenant: String,
    pub policies: Vec<RbacPolicy>,
    pub groupings: Vec<RbacGrouping>,
    pub roles: Vec<RoleView>,
    pub group_mappings: Vec<GroupMapping>,
    pub principal_assignments: Vec<PrincipalAssignment>,
    /// Distinct OIDC issuers referenced in `group:<issuer>#<name>` assignments.
    pub issuers: Vec<String>,
}

impl RbacSnapshot {
    /// Builds derived role views, group mappings, principal assignments, and
    /// referenced issuers from raw Felix policies and groupings.
    pub fn from_raw(
        tenant: String,
        policies: Vec<RbacPolicy>,
        groupings: Vec<RbacGrouping>,
    ) -> Self {
        let mut by_role: BTreeMap<String, Vec<RbacPolicy>> = BTreeMap::new();
        for p in &policies {
            by_role
                .entry(p.subject.clone())
                .or_default()
                .push(p.clone());
        }
        let mut holders_by_role: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for g in &groupings {
            holders_by_role
                .entry(g.role.clone())
                .or_default()
                .push(g.user.clone());
            by_role.entry(g.role.clone()).or_default();
        }

        let mut wide_roles: BTreeSet<String> = BTreeSet::new();
        let mut roles = Vec::with_capacity(by_role.len());
        for (role, role_policies) in by_role {
            let wide = role_policies.iter().any(RbacPolicy::is_wide);
            if wide {
                wide_roles.insert(role.clone());
            }
            let holders = holders_by_role.remove(&role).unwrap_or_default();
            let short_name = role.strip_prefix("role:").unwrap_or(&role).to_owned();
            roles.push(RoleView {
                role,
                short_name,
                policies: role_policies,
                holders,
                wide,
            });
        }

        let mut group_mappings = Vec::new();
        let mut principal_assignments = Vec::new();
        let mut issuers_set: BTreeSet<String> = BTreeSet::new();
        for g in &groupings {
            let wide = wide_roles.contains(&g.role);
            if let Some((issuer, group)) = g.idp_group() {
                issuers_set.insert(issuer.to_owned());
                group_mappings.push(GroupMapping {
                    issuer: issuer.to_owned(),
                    group: group.to_owned(),
                    raw_holder: g.user.clone(),
                    role: g.role.clone(),
                    wide,
                });
            } else {
                principal_assignments.push(PrincipalAssignment {
                    principal: g.user.clone(),
                    role: g.role.clone(),
                    wide,
                });
            }
        }

        Self {
            tenant,
            policies,
            groupings,
            roles,
            group_mappings,
            principal_assignments,
            issuers: issuers_set.into_iter().collect(),
        }
    }

    /// Computes every `action:object` policy reachable by `subject` directly or
    /// through any role assigned to `subject` in this snapshot.
    pub fn grants_for(&self, subject: &str) -> Vec<String> {
        let mut assigned_roles: BTreeSet<&str> = BTreeSet::new();
        assigned_roles.insert(subject);
        for g in &self.groupings {
            if g.user == subject {
                assigned_roles.insert(g.role.as_str());
            }
        }
        let mut out = Vec::new();
        for p in &self.policies {
            if assigned_roles.contains(p.subject.as_str()) {
                let grant = format!("{}:{}", p.action, p.object);
                if !out.contains(&grant) {
                    out.push(grant);
                }
            }
        }
        out
    }
}

/// Validates a Felix tenant name before placing it in a request path.
pub(crate) fn validate_tenant(tenant: &str) -> Result<(), String> {
    if tenant.is_empty()
        || tenant.starts_with('.')
        || !tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(
            "tenant may hold only letters, digits, '-', '_' and '.' (not starting with '.')"
                .to_owned(),
        );
    }
    Ok(())
}

/// Synchronously reads the tenant's RBAC policies and groupings from the Felix control plane.
pub fn read_rbac(config: &ControlPlaneConfig) -> Result<RbacSnapshot, AccessError> {
    validate_tenant(&config.tenant).map_err(AccessError::Failed)?;
    let base = ParsedUrl::parse_control_plane(&config.address).map_err(AccessError::Failed)?;
    let tls = TlsOptions {
        ca_file: config.ca_file.as_deref(),
        identity: config
            .identity
            .as_ref()
            .map(|(c, k)| (c.as_path(), k.as_path())),
        tls13_only: true,
    };

    let policies_url = base.with_path(&format!("/v1/tenants/{}/rbac/policies", config.tenant));
    let policies_resp = http::request(
        "GET",
        &policies_url,
        None,
        Some(config.bearer_token.as_str()),
        b"",
        &tls,
        config.timeout,
    )
    .map_err(AccessError::Failed)?;
    let policies =
        parse_policies_response(policies_resp.status, &policies_resp.body, &config.tenant)?;

    let groupings_url = base.with_path(&format!("/v1/tenants/{}/rbac/groupings", config.tenant));
    let groupings_resp = http::request(
        "GET",
        &groupings_url,
        None,
        Some(config.bearer_token.as_str()),
        b"",
        &tls,
        config.timeout,
    )
    .map_err(AccessError::Failed)?;
    let groupings =
        parse_groupings_response(groupings_resp.status, &groupings_resp.body, &config.tenant)?;

    Ok(RbacSnapshot::from_raw(
        config.tenant.clone(),
        policies,
        groupings,
    ))
}

/// Async wrapper around [`read_rbac`] running on a dedicated worker thread so it
/// never blocks the async executor or UI event loop.
pub async fn read_rbac_async(config: ControlPlaneConfig) -> Result<RbacSnapshot, AccessError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("nl-rbac-read".to_owned())
        .spawn(move || {
            let _ = tx.send(read_rbac(&config));
        })
        .map_err(|e| AccessError::Failed(format!("failed to start RBAC reader thread: {e}")))?;
    rx.await
        .map_err(|_| AccessError::Failed("RBAC reader thread ended unexpectedly".to_owned()))?
}

fn check_rbac_status(
    status: u16,
    body: &[u8],
    tenant: &str,
    what: &str,
) -> Result<(), AccessError> {
    match status {
        200 => Ok(()),
        401 => Err(AccessError::Refused(
            "Control plane rejected the token (401): it expired or was revoked.".to_owned(),
        )),
        403 => Err(AccessError::Refused(format!(
            "Needs rbac.view on tenant:{tenant} (Felix) to read {what}."
        ))),
        404 => Err(AccessError::Failed(format!(
            "Control plane has no tenant {tenant} (404)."
        ))),
        _ => {
            let preview =
                String::from_utf8_lossy(body.get(..body.len().min(160)).unwrap_or_default());
            Err(AccessError::Failed(format!(
                "Control plane answered {status} reading {what}: {preview}"
            )))
        }
    }
}

fn parse_policies_response(
    status: u16,
    body: &[u8],
    tenant: &str,
) -> Result<Vec<RbacPolicy>, AccessError> {
    check_rbac_status(status, body, tenant, "RBAC policies")?;
    let items = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| match v {
            Value::Array(arr) => Some(arr),
            _ => None,
        })
        .ok_or_else(|| {
            AccessError::Failed(
                "Control plane RBAC policies response is not a JSON array".to_owned(),
            )
        })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let field = |k: &str| item.get(k).and_then(Value::as_str).map(str::to_owned);
        let (Some(subject), Some(object), Some(action)) =
            (field("subject"), field("object"), field("action"))
        else {
            return Err(AccessError::Failed(
                "Control plane listed a policy missing subject, object, or action".to_owned(),
            ));
        };
        out.push(RbacPolicy {
            subject,
            object,
            action,
        });
    }
    Ok(out)
}

fn parse_groupings_response(
    status: u16,
    body: &[u8],
    tenant: &str,
) -> Result<Vec<RbacGrouping>, AccessError> {
    check_rbac_status(status, body, tenant, "RBAC groupings")?;
    let items = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| match v {
            Value::Array(arr) => Some(arr),
            _ => None,
        })
        .ok_or_else(|| {
            AccessError::Failed(
                "Control plane RBAC groupings response is not a JSON array".to_owned(),
            )
        })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let field = |k: &str| item.get(k).and_then(Value::as_str).map(str::to_owned);
        let (Some(user), Some(role)) = (field("user"), field("role")) else {
            return Err(AccessError::Failed(
                "Control plane listed a grouping missing user or role".to_owned(),
            ));
        };
        out.push(RbacGrouping { user, role });
    }
    Ok(out)
}

/// One principal's (or `everyone`'s) quota limits and current resource usage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaRow {
    pub principal: String,
    pub custom_quota: bool,
    pub quota: Quota,
    pub used: Used,
}

/// Snapshot of tenant quotas and resource usage folded from `vm-placement` and `ipam`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuotasSnapshot {
    pub default_quota: Option<Quota>,
    pub rows: Vec<QuotaRow>,
    /// True when both controller streams were read from offset 0.
    pub whole: bool,
}

impl QuotasSnapshot {
    /// Builds a display-ready quota snapshot from [`Counted`].
    pub fn from_counted(counted: &Counted) -> Self {
        let default_quota = counted.quotas.get(EVERYONE).copied();
        let mut principals: BTreeSet<&str> = BTreeSet::new();
        for who in counted.quotas.keys() {
            if who != EVERYONE {
                principals.insert(who.as_str());
            }
        }
        for who in counted.used.keys() {
            principals.insert(who.as_str());
        }
        let mut rows = Vec::with_capacity(principals.len());
        for who in principals {
            let (quota, custom_quota) = counted.quota_of(who);
            let used = counted.used.get(who).copied().unwrap_or_default();
            rows.push(QuotaRow {
                principal: who.to_owned(),
                custom_quota,
                quota,
                used,
            });
        }
        Self {
            default_quota,
            rows,
            whole: counted.whole,
        }
    }
}

/// Connects to the cluster once and reads live quotas and usage from `system`.
pub async fn read_quotas_once(conn: &Conn, within: Duration) -> Result<QuotasSnapshot, ReadError> {
    let until = once::connect(conn, within)
        .await
        .map_err(ReadError::Failed)?;
    let system = until.beside(QUOTAS_NAMESPACE);
    let counted = Counted::read(&system).await?;
    Ok(QuotasSnapshot::from_counted(&counted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_jwt(payload_json: &str) -> String {
        let enc = |s: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!(
            "{}.{}.{}",
            enc(br#"{"alg":"EdDSA","typ":"JWT"}"#),
            enc(payload_json.as_bytes()),
            enc(b"sig")
        )
    }

    #[test]
    fn parses_felix_token_claims_and_merges_perms() {
        let broker_jwt = fake_jwt(
            r#"{"sub":"abc123","iss":"https://idp.example","tid":"getfelix","aud":"felix-broker","perms":["stream.subscribe:stream:getfelix/*/*","cache.read:cache:getfelix/*/*"],"groups":["engineering"],"exp":1900000000}"#,
        );
        let cp_jwt = fake_jwt(
            r#"{"sub":"abc123","iss":"https://idp.example","tid":"getfelix","aud":["felix-controlplane"],"perms":["rbac.view:tenant:getfelix","cache.read:cache:getfelix/*/*"],"exp":1900000000}"#,
        );
        let mut claims = TokenClaims::parse(&broker_jwt).unwrap_or_default();
        let cp_claims = TokenClaims::parse(&cp_jwt).unwrap_or_default();
        assert_eq!(claims.sub.as_deref(), Some("abc123"));
        assert_eq!(claims.tid.as_deref(), Some("getfelix"));
        assert_eq!(claims.aud, vec!["felix-broker"]);
        assert_eq!(claims.groups, vec!["engineering"]);
        claims.merge_perms(&cp_claims);
        assert_eq!(
            claims.perms,
            vec![
                "stream.subscribe:stream:getfelix/*/*",
                "cache.read:cache:getfelix/*/*",
                "rbac.view:tenant:getfelix",
            ]
        );
    }

    #[test]
    fn rbac_snapshot_groups_roles_marks_wide_and_extracts_issuers() {
        let policies = vec![
            RbacPolicy {
                subject: "role:viewer".into(),
                object: "stream:acme/*/*".into(),
                action: "stream.subscribe".into(),
            },
            RbacPolicy {
                subject: "role:tenant-admin".into(),
                object: "tenant:acme".into(),
                action: "rbac.view".into(),
            },
            RbacPolicy {
                subject: "role:machine-op".into(),
                object: "cluster:*".into(),
                action: "node.view".into(),
            },
        ];
        let groupings = vec![
            RbacGrouping {
                user: "group:https://idp.example#eng".into(),
                role: "role:viewer".into(),
            },
            RbacGrouping {
                user: "group:https://idp.example#admins".into(),
                role: "role:tenant-admin".into(),
            },
            RbacGrouping {
                user: "deadbeef".into(),
                role: "role:machine-op".into(),
            },
        ];
        let snap = RbacSnapshot::from_raw("acme".into(), policies, groupings);
        assert_eq!(snap.issuers, vec!["https://idp.example"]);
        assert_eq!(snap.group_mappings.len(), 2);
        assert_eq!(snap.principal_assignments.len(), 1);
        assert!(
            snap.roles
                .iter()
                .any(|r| r.role == "role:tenant-admin" && r.wide)
        );
        assert!(
            snap.roles
                .iter()
                .any(|r| r.role == "role:machine-op" && r.wide)
        );
        assert!(
            snap.roles
                .iter()
                .any(|r| r.role == "role:viewer" && !r.wide)
        );
        assert_eq!(
            snap.grants_for("group:https://idp.example#eng"),
            vec!["stream.subscribe:stream:acme/*/*"]
        );
    }

    #[test]
    fn quotas_snapshot_folds_everyone_and_per_principal_limits_and_usage() {
        use crate::testing::{MemLog, run};
        use felixd_core::output::{self, Addressed, OutputHeader};

        let out = |step: u64, key: &str, value: &str| {
            let header = OutputHeader {
                input_offset: step,
                index: 0,
            };
            let addressed = Addressed {
                name: "out",
                key: Some(key.as_bytes()),
                payload: value.as_bytes(),
            };
            output::encode_addressed(header, 2, addressed).unwrap_or_default()
        };

        let mut log = MemLog::default();
        log.put(
            "wl.vm-placement.out",
            0,
            out(
                1,
                "quota/everyone",
                r#"{"format":1,"vms":4,"vcpus":16,"memory_mib":16384,"networks":2}"#,
            ),
        );
        log.put(
            "wl.vm-placement.out",
            1,
            out(2, "quota/ada", r#"{"format":1,"vms":8,"vcpus":32}"#),
        );
        log.put(
            "wl.vm-placement.out",
            2,
            out(
                3,
                "used/ada",
                r#"{"format":1,"vms":2,"vcpus":4,"memory_mib":4096,"volumes":2,"volumes_gib":40}"#,
            ),
        );
        log.put(
            "wl.ipam.out",
            0,
            out(1, "used/ada", r#"{"format":1,"networks":1}"#),
        );
        log.put(
            "wl.ipam.out",
            1,
            out(2, "used/sam", r#"{"format":1,"networks":1}"#),
        );

        let counted = run(Counted::read(&log));
        assert!(counted.is_ok());
        let Ok(counted) = counted else { return };
        let snap = QuotasSnapshot::from_counted(&counted);
        assert!(snap.whole);
        assert_eq!(snap.default_quota.and_then(|q| q.vms), Some(4));
        assert_eq!(snap.rows.len(), 2);
        let ada = snap.rows.iter().find(|r| r.principal == "ada");
        assert!(ada.is_some());
        if let Some(ada) = ada {
            assert!(ada.custom_quota);
            assert_eq!(ada.quota.vms, Some(8));
            assert_eq!(ada.used.vms, 2);
            assert_eq!(ada.used.networks, 1);
        }
        let sam = snap.rows.iter().find(|r| r.principal == "sam");
        assert!(sam.is_some());
        if let Some(sam) = sam {
            assert!(!sam.custom_quota);
            assert_eq!(sam.quota.networks, Some(2));
            assert_eq!(sam.used.networks, 1);
        }
    }
}
