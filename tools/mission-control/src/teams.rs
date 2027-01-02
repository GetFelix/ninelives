//! The sample's team side (decision 0016): who is signed in, the tenants they
//! can switch to, the tenant's roles and who holds them, and the records the
//! Audit page reads. Like `data`, all of it is made up and the shell says so.

use crate::access::{self, Scope, Template};
use crate::audit::{ChainBadge, Entry, Outcome, Read, Source, StreamIntegrity, Verification};

/// The identity provider the sample tenants trust.
pub(crate) const ISSUER: &str = "https://login.getfelix.dev";

/// 14:05:00 on the sample's day, in milliseconds since the epoch, so audit
/// times line up with the rest of the sample (2026-12-19 14:05:00 UTC).
pub(crate) const NOW_MS: u64 = 1_797_689_100_000;

/// `NOW_MS` less `s` seconds.
fn ago(s: u64) -> u64 {
    NOW_MS.saturating_sub(s.saturating_mul(1000))
}

/// A tenant the person can switch to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Tenant {
    pub(crate) id: &'static str,
    pub(crate) about: &'static str,
    /// The operator tenant is the only one whose roles reach cluster scope.
    pub(crate) operator: bool,
    pub(crate) workloads: u32,
}

pub(crate) fn tenants() -> Vec<Tenant> {
    vec![
        Tenant {
            id: "getfelix",
            about: "operator tenant: machines, felixd, admission",
            operator: true,
            workloads: 10,
        },
        Tenant {
            id: "acme-plant",
            about: "line 4 vision and sensors",
            operator: false,
            workloads: 6,
        },
        Tenant {
            id: "lab",
            about: "experiments",
            operator: false,
            workloads: 3,
        },
    ]
}

/// The scope the sample's grants name.
pub(crate) fn scope(tenant: &str) -> Scope {
    Scope {
        tenant: tenant.to_string(),
        felixd_ns: "felixd".to_string(),
    }
}

/// Who holds a role: an IdP group (Felix prefixes it with the issuer) or one
/// subject.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Assignment {
    pub(crate) role: &'static str,
    pub(crate) holder: String,
    pub(crate) members: u32,
    pub(crate) added: &'static str,
}

impl Assignment {
    /// The grouping line Felix stores.
    pub(crate) fn grouping(&self, tenant: &str) -> String {
        format!("g, {}, role:{}, {tenant}", self.holder, self.role)
    }
}

fn group(name: &str) -> String {
    format!("group:{ISSUER}#{name}")
}

pub(crate) fn assignments() -> Vec<Assignment> {
    vec![
        Assignment {
            role: "tenant-admin",
            holder: group("platform-leads"),
            members: 2,
            added: "Dec 2",
        },
        Assignment {
            role: "machine-operator",
            holder: group("platform-oncall"),
            members: 4,
            added: "Dec 2",
        },
        Assignment {
            role: "operator",
            holder: group("platform"),
            members: 9,
            added: "Dec 2",
        },
        Assignment {
            role: "viewer",
            holder: group("engineering"),
            members: 41,
            added: "Dec 3",
        },
        Assignment {
            role: "auditor",
            holder: "sam@getfelix.dev".to_string(),
            members: 1,
            added: "Dec 18",
        },
    ]
}

/// The role the sample signs in with. The user menu switches it to preview
/// what each role sees; a real build reads the token instead.
pub(crate) const DEFAULT_ROLE: &str = "machine-operator";

/// The template a role id names, for the sample tenant.
pub(crate) fn template(tenant: &str, role: &str) -> Option<Template> {
    access::templates(&scope(tenant))
        .into_iter()
        .find(|t| t.id == role)
}

/// What the signed-in person's grants are in the sample: the role's
/// template, less any cluster-scope grant outside the operator tenant, since
/// Felix lets cluster scope reach a token only through the operator tenant.
///
/// The grants go through the same parsing a real token's `perms` claim and
/// admission's grant records will, so a grant the parser refuses never
/// reaches a page.
pub(crate) fn grants(tenant: &str, role: &str) -> access::Grants {
    let operator = tenants().iter().any(|t| t.id == tenant && t.operator);
    let kept = template(tenant, role)
        .map(|t| t.grants)
        .unwrap_or_default()
        .into_iter()
        .filter(|g| operator || g.object != access::CLUSTER)
        .filter_map(|g| access::Grant::parse(g.source, &g.to_string()).ok())
        .collect();
    access::Grants::new(kept)
}

/// Live authenticated session on a real cluster (populated from OIDC PKCE
/// sign-in or the active Felix token on desktop; always `None` in web builds).
/// Control-plane tokens live in memory only and are dropped on disconnect (I6).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct LiveSession {
    pub(crate) principal_id: Option<String>,
    pub(crate) display_name: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) issuer: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) control_plane: Option<String>,
    pub(crate) control_plane_token: Option<String>,
    pub(crate) token_exp: Option<u64>,
    pub(crate) grants: Vec<access::Grant>,
}

/// Sample tenant quota rows for the Access page's Quotas tab in sample mode.
pub(crate) fn sample_quotas() -> (access::LiveQuotaRow, Vec<access::LiveQuotaRow>) {
    let default_row = access::LiveQuotaRow {
        principal: "everyone".to_string(),
        custom: false,
        vms_used: 0,
        vms_limit: Some(6),
        vcpus_used: 0,
        vcpus_limit: Some(24),
        memory_mib_used: 0,
        memory_mib_limit: Some(32_768),
        volumes_used: 0,
        volumes_limit: Some(12),
        volumes_gib_used: 0,
        volumes_gib_limit: Some(500),
        networks_used: 0,
        networks_limit: Some(4),
    };
    let rows = vec![
        access::LiveQuotaRow {
            principal: "gabriel@getfelix.dev".to_string(),
            custom: true,
            vms_used: 3,
            vms_limit: Some(12),
            vcpus_used: 12,
            vcpus_limit: Some(48),
            memory_mib_used: 16_384,
            memory_mib_limit: Some(65_536),
            volumes_used: 4,
            volumes_limit: Some(20),
            volumes_gib_used: 180,
            volumes_gib_limit: Some(1_000),
            networks_used: 2,
            networks_limit: Some(6),
        },
        access::LiveQuotaRow {
            principal: "priya@getfelix.dev".to_string(),
            custom: false,
            vms_used: 2,
            vms_limit: Some(6),
            vcpus_used: 6,
            vcpus_limit: Some(24),
            memory_mib_used: 8_192,
            memory_mib_limit: Some(32_768),
            volumes_used: 2,
            volumes_limit: Some(12),
            volumes_gib_used: 64,
            volumes_gib_limit: Some(500),
            networks_used: 1,
            networks_limit: Some(4),
        },
    ];
    (default_row, rows)
}

/// One person's session: the tenant their token names, the role the sample
/// previews, and what they have picked on the pages. Switching tenants
/// starts over, so nothing picked in one tenant shows in another (I8).
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Session {
    pub(crate) who: &'static str,
    pub(crate) tenant: String,
    pub(crate) role: String,
    /// Machines ticked in the Machines table.
    pub(crate) selected: Vec<String>,
    /// Live cluster identity & grants when connected on desktop (I2: `None` on web).
    pub(crate) live: Option<LiveSession>,
}

impl Session {
    pub(crate) fn new() -> Session {
        Session {
            who: "gabriel@getfelix.dev",
            tenant: "getfelix".to_string(),
            role: DEFAULT_ROLE.to_string(),
            selected: Vec::new(),
            live: None,
        }
    }

    /// Creates a session initialized from a live cluster / OIDC connection.
    #[cfg_attr(not(any(test, all(feature = "desktop", unix))), allow(dead_code))]
    pub(crate) fn from_live(tenant: String, live: LiveSession) -> Session {
        Session {
            who: "gabriel@getfelix.dev",
            tenant,
            role: "live token".to_string(),
            selected: Vec::new(),
            live: Some(live),
        }
    }

    /// Best human-readable identity for display in the top bar and Access page.
    pub(crate) fn display_who(&self) -> String {
        if let Some(live) = &self.live {
            if let Some(email) = &live.email {
                return email.clone();
            }
            if let Some(name) = &live.display_name {
                return name.clone();
            }
            if let Some(pid) = &live.principal_id {
                return crate::feed::short_principal(pid);
            }
        }
        self.who.to_string()
    }

    /// Exchange for another tenant: drop everything of the old one.
    pub(crate) fn switch_tenant(&mut self, tenant: &str) {
        if tenant == self.tenant {
            return;
        }
        *self = Session {
            tenant: tenant.to_string(),
            role: self.role.clone(),
            ..Session::new()
        };
    }

    pub(crate) fn grants(&self) -> access::Grants {
        if let Some(live) = &self.live {
            return access::Grants::new(live.grants.clone());
        }
        grants(&self.tenant, &self.role)
    }

    pub(crate) fn scope(&self) -> Scope {
        scope(&self.tenant)
    }

    /// `Ok`, or the grant `act` lacks, phrased for a disabled control.
    pub(crate) fn may(&self, act: &access::Act) -> Result<(), String> {
        self.grants()
            .check(&act.needs(&self.scope()))
            .map_err(|need| format!("Needs {need}"))
    }
}

/// The sample's audit timeline and what was read from each source. The
/// control plane had trimmed records 1 to 10,000 before this read, which the
/// export reports.
pub(crate) fn audit() -> (Vec<Read>, Vec<Entry>) {
    let read = |source, wanted, oldest, first, last| Read {
        source,
        wanted,
        oldest,
        first,
        last: Some(last),
    };
    let reads = vec![
        read(Source::ControlPlane, 1, 10_001, 10_001, 10_418),
        read(Source::Intake, 1_038, 0, 1_038, 1_044),
        read(Source::NodeOps, 1, 0, 1, 3),
        read(Source::Plugins, 1, 0, 1, 4),
        read(Source::Issuer, 0, 0, 0, 58),
        read(Source::Boots, 0, 0, 0, 12),
    ];
    let x = |source, seq, s, who: &str, what: &str, object: &str, outcome, detail: &str| Entry {
        source,
        seq,
        at_ms: ago(s),
        who: who.to_string(),
        what: what.to_string(),
        object: object.to_string(),
        outcome,
        detail: detail.to_string(),
        why: None,
        verification: match source {
            Source::Issuer | Source::Boots => Some(Verification::Verified),
            _ => None,
        },
    };
    use Outcome::*;
    use Source::*;
    let entries = vec![
        x(
            Boots,
            12,
            1_500,
            "core-1",
            "boot conformance",
            "core-1",
            Done,
            "image 0.1.0-preview.4 · 11 filters · privilege drop ok · ptrace=2 · chained",
        ),
        x(
            ControlPlane,
            10_402,
            1_520,
            "gabriel@getfelix.dev",
            "token exchange",
            "tenant:getfelix",
            Done,
            "idp_token from login.getfelix.dev",
        ),
        x(
            Issuer,
            57,
            1_480,
            "gabriel@getfelix.dev",
            "issue join token",
            "role worker",
            Done,
            "expires in 1 h, single use · secret hash redacted (L2)",
        ),
        x(
            Plugins,
            3,
            1_460,
            "gabriel@getfelix.dev",
            "enable",
            "ninelives:storage-local",
            Done,
            "adds volume/provider@1; no new grants given to anyone",
        ),
        x(
            Plugins,
            4,
            1_300,
            "lee@getfelix.dev",
            "install",
            "acme:gpu-pass",
            Refused,
            "publisher acme is not trusted; plugin.install alone cannot add it",
        ),
        x(
            NodeOps,
            2,
            1_430,
            "priya@getfelix.dev",
            "drain",
            "node:worker-2",
            Done,
            "drains mark set, return at 14:30",
        ),
        x(
            ControlPlane,
            10_407,
            1_200,
            "unknown",
            "POST /v1/tenants/{tenant_id}/rbac/groupings",
            "tenant:getfelix",
            Refused,
            "invalid_token",
        ),
        x(
            ControlPlane,
            10_409,
            1_140,
            "lee@getfelix.dev",
            "POST /v1/tenants/getfelix/rbac/policies",
            "role:auditor",
            Done,
            "added 5 policy lines from the Auditor template",
        ),
        x(
            ControlPlane,
            10_410,
            1_130,
            "lee@getfelix.dev",
            "POST /v1/tenants/getfelix/rbac/groupings",
            "role:auditor",
            Done,
            "sam@getfelix.dev",
        ),
        x(
            Intake,
            1_039,
            900,
            "jo@acme.example",
            "submit",
            "cam-dedupe",
            Done,
            "admitted; module_missing on start",
        ),
        x(
            NodeOps,
            3,
            640,
            "priya@getfelix.dev",
            "reboot",
            "node:core-2",
            Refused,
            "would leave 1 of 3 core machines while worker-2 is drained",
        ),
        x(
            ControlPlane,
            10_416,
            420,
            "jo@acme.example",
            "token exchange",
            "tenant:getfelix",
            Refused,
            "no permissions for this tenant",
        ),
        x(
            Intake,
            1_042,
            300,
            "gabriel@getfelix.dev",
            "stop",
            "orders-fold",
            Refused,
            "stream.publish on sys.intake missing",
        ),
        x(
            Intake,
            1_043,
            20,
            "gabriel@getfelix.dev",
            "submit",
            "line-4-vision",
            Done,
            "accepted, spec @318",
        ),
        x(
            ControlPlane,
            10_418,
            5,
            "gabriel@getfelix.dev",
            "token refresh",
            "tenant:getfelix",
            Done,
            "permissions re-read",
        ),
        x(
            Intake,
            1_044,
            2,
            "jo@acme.example",
            "submit",
            "cam-dedupe",
            Waiting,
            "admission has not answered yet",
        ),
    ];
    (reads, crate::audit::merge(entries))
}

/// Sample stream-level verification summaries for the signed security streams.
pub(crate) fn audit_integrity() -> Vec<StreamIntegrity> {
    vec![
        StreamIntegrity {
            source: Source::Issuer,
            stream: "security.registry".to_string(),
            badge: ChainBadge::Verified,
            summary: "59 verified · head current at #58".to_string(),
            alerts: Vec::new(),
        },
        StreamIntegrity {
            source: Source::Boots,
            stream: "security.boots".to_string(),
            badge: ChainBadge::Verified,
            summary: "13 boot records verified".to_string(),
            alerts: Vec::new(),
        },
    ]
}

/// The page's clock for an audit time, as `HH:MM:SS` in UTC.
pub(crate) fn hms(at_ms: u64) -> String {
    let s = (at_ms / 1000) % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_14_05() {
        assert_eq!(hms(NOW_MS), "14:05:00");
        assert_eq!(hms(ago(20)), "14:04:40");
    }

    #[test]
    fn every_assigned_role_is_a_template() {
        for a in assignments() {
            assert!(template("getfelix", a.role).is_some(), "{}", a.role);
            assert!(a.grouping("getfelix").starts_with("g, "));
        }
        assert!(template("getfelix", DEFAULT_ROLE).is_some());
    }

    /// I8: switching tenants drops what was picked in the old one.
    #[test]
    fn switching_tenants_starts_over() {
        let mut s = Session::new();
        s.selected = vec!["worker-1".into()];
        s.role = "operator".into();
        s.switch_tenant("acme-plant");
        assert_eq!(s.tenant, "acme-plant");
        assert!(s.selected.is_empty());
        // The role is a preview setting, not tenant data, so it stays.
        assert_eq!(s.role, "operator");
        // Switching to the same tenant keeps the page as it is.
        s.selected = vec!["x".into()];
        s.switch_tenant("acme-plant");
        assert_eq!(s.selected, ["x"]);
    }

    #[test]
    fn cluster_scope_only_in_the_operator_tenant() {
        use access::Act;
        let mut s = Session::new();
        assert!(s.may(&Act::Datacenter).is_ok());
        s.switch_tenant("lab");
        assert_eq!(
            s.may(&Act::Datacenter).unwrap_err(),
            "Needs node.view on cluster:* (Felix)"
        );
    }

    #[test]
    fn exactly_one_operator_tenant() {
        assert_eq!(tenants().iter().filter(|t| t.operator).count(), 1);
    }

    #[test]
    fn the_sample_audit_tells_one_story() {
        let (reads, entries) = audit();
        // Every record sits inside what was read from its source.
        for e in &entries {
            let r = reads.iter().find(|r| r.source == e.source).unwrap();
            assert!(e.seq >= r.first && Some(e.seq) <= r.last, "{e:?}");
        }
        // Only the control plane has a gap.
        let gaps: Vec<_> = reads.iter().filter(|r| r.gap().is_some()).collect();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].source, Source::ControlPlane);
    }

    #[test]
    fn default_session_can_watch_and_see_tenant_audit_records() {
        use access::Act;
        let s = Session::new();
        assert!(s.may(&Act::Watch).is_ok());
        assert!(s.may(&Act::Datacenter).is_ok());
        assert!(s.may(&Act::ControlPlaneAudit).is_err());
        let (_, entries) = audit();
        let visible = entries
            .iter()
            .filter(|e| e.source != Source::ControlPlane)
            .count();
        assert!(visible > 0);
    }
}
