//! What a person may do, read from their grants, so the pages can grey out
//! what they cannot do and name the grant they lack (decision 0016).
//!
//! This is never the check that counts. Felix, admission and the issuer
//! refuse a request on their own; this only keeps the screen honest about
//! what they would say. The matching follows Felix's documented rules
//! (docs/auth.md, "RBAC Model") in this crate's own code, since felix-authz
//! is AGPL and unpublished:
//!
//! - a grant is `action:object`, split at the first colon;
//! - `*` in an object matches any run of characters, `/` included;
//! - `stream.subscribe` also grants `group.consume`, and `stream.manage`
//!   also grants `group.manage` and `stream.trim`;
//! - an action over the cluster counts only from a grant over exactly
//!   `cluster:*`, so no wildcard a tenant admin can write reaches it.
//!
//! Admission's grants (0014's machine operations) are kept apart, tagged with
//! their source, because they are checked by admission and not by Felix.

use std::fmt;

/// The object cluster-scoped actions are granted over.
pub(crate) const CLUSTER: &str = "cluster:*";

/// Who checks a grant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Source {
    /// In the Felix token; Felix's brokers and control plane check it.
    Felix,
    /// In admission's grant records; admission checks it (0014).
    Admission,
}

impl Source {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Source::Felix => "Felix",
            Source::Admission => "admission",
        }
    }
}

/// One grant: an action over an object pattern.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Grant {
    pub(crate) source: Source,
    pub(crate) action: String,
    pub(crate) object: String,
}

/// Why a grant string was not understood.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum ParseError {
    NoColon,
    EmptyAction,
    EmptyObject,
    /// Not an action Felix or admission knows. Kept as an error rather than
    /// ignored, so a typo in a policy shows instead of silently granting
    /// nothing.
    UnknownAction(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::NoColon => f.write_str("a grant is action:object"),
            ParseError::EmptyAction => f.write_str("the action is empty"),
            ParseError::EmptyObject => f.write_str("the object is empty"),
            ParseError::UnknownAction(a) => write!(f, "unknown action {a}"),
        }
    }
}

/// Felix's actions (felix-authz's vocabulary, plus the control plane's
/// `audit.view`).
const FELIX_ACTIONS: [&str; 18] = [
    "rbac.view",
    "rbac.policy.manage",
    "rbac.assignment.manage",
    "tenant.manage",
    "ns.manage",
    "stream.manage",
    "cache.manage",
    "stream.create",
    "stream.publish",
    "stream.subscribe",
    "stream.trim",
    "cache.read",
    "cache.write",
    "group.consume",
    "group.manage",
    "node.view",
    "node.manage",
    "token.delegate",
];

/// The control plane's audit read, which felix-authz does not list.
const AUDIT_VIEW: &str = "audit.view";

/// Admission's base grant names: machine operations (0014) and plugin
/// management (0015). Enabled plugins add their own, so admission's grants
/// are checked by shape (`noun.verb`, lower case) rather than against this
/// list; the list is what the base policy guarantees.
pub(crate) const ADMISSION_BASE: [&str; 7] = [
    "node.reboot",
    "node.poweroff",
    "node.power",
    "node.reimage",
    "plugin.install",
    "plugin.upgrade",
    "plugin.remove",
];

/// Whether `action` has the shape of an admission grant name: two or more
/// lower-case parts of letters, digits and `-`, joined by `.`.
fn admission_shaped(action: &str) -> bool {
    let parts: Vec<&str> = action.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            p.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

impl Grant {
    /// Parse `action:object` for `source`.
    pub(crate) fn parse(source: Source, text: &str) -> Result<Grant, ParseError> {
        let (action, object) = text.trim().split_once(':').ok_or(ParseError::NoColon)?;
        if action.is_empty() {
            return Err(ParseError::EmptyAction);
        }
        if object.is_empty() {
            return Err(ParseError::EmptyObject);
        }
        let known = match source {
            Source::Felix => FELIX_ACTIONS.contains(&action) || action == AUDIT_VIEW,
            // A plugin's grant name must not pass for one of Felix's, which
            // would read as the same power to a person looking at the list.
            Source::Admission => {
                admission_shaped(action) && !FELIX_ACTIONS.contains(&action) && action != AUDIT_VIEW
            }
        };
        if !known {
            return Err(ParseError::UnknownAction(action.to_string()));
        }
        Ok(Grant {
            source,
            action: action.to_string(),
            object: object.to_string(),
        })
    }

    fn new(source: Source, action: &str, object: impl Into<String>) -> Grant {
        Grant {
            source,
            action: action.to_string(),
            object: object.into(),
        }
    }

    /// Whether this grant allows `need`.
    fn allows(&self, need: &Need) -> bool {
        if self.source != need.source || !implies(&self.action, &need.action) {
            return false;
        }
        if need.object == CLUSTER {
            self.object == CLUSTER
        } else {
            wildcard(&self.object, &need.object)
        }
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.action, self.object)
    }
}

/// Whether a grant of `granted` allows `wanted`.
fn implies(granted: &str, wanted: &str) -> bool {
    granted == wanted
        || matches!(
            (wanted, granted),
            ("group.consume", "stream.subscribe")
                | ("group.manage" | "stream.trim", "stream.manage")
        )
}

/// Glob match where `*` is any run of characters, `/` included, and nothing
/// else is special. Literal pieces are matched leftmost, which is exact for a
/// pattern whose only wildcard is `*`.
pub(crate) fn wildcard(pattern: &str, value: &str) -> bool {
    let mut pieces = pattern.split('*');
    let Some(first) = pieces.next() else {
        return value.is_empty();
    };
    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };
    let middle: Vec<&str> = pieces.collect();
    let Some((last, between)) = middle.split_last() else {
        // No `*` at all: the whole value is the first piece.
        return rest.is_empty();
    };
    for piece in between {
        match rest.split_once(piece) {
            Some((_, after)) => rest = after,
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// One thing a control needs: an action over a concrete object.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Need {
    pub(crate) source: Source,
    pub(crate) action: String,
    pub(crate) object: String,
}

impl Need {
    pub(crate) fn felix(action: &str, object: impl Into<String>) -> Need {
        Need {
            source: Source::Felix,
            action: action.to_string(),
            object: object.into(),
        }
    }

    pub(crate) fn admission(action: &str, object: impl Into<String>) -> Need {
        Need {
            source: Source::Admission,
            action: action.to_string(),
            object: object.into(),
        }
    }
}

impl fmt::Display for Need {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} on {} ({})",
            self.action,
            self.object,
            self.source.name()
        )
    }
}

/// A person's grants: what their Felix token carries and what admission
/// has granted them.
#[derive(Clone, PartialEq, Debug, Default)]
pub(crate) struct Grants {
    grants: Vec<Grant>,
}

impl Grants {
    pub(crate) fn new(grants: Vec<Grant>) -> Grants {
        Grants { grants }
    }

    /// Every grant, for the Access page's "your access" list.
    pub(crate) fn all(&self) -> &[Grant] {
        &self.grants
    }

    /// `Ok` when every need is allowed; otherwise the first need no grant
    /// allows, which is what a greyed-out control names.
    pub(crate) fn check(&self, needs: &[Need]) -> Result<(), Need> {
        match needs
            .iter()
            .find(|need| !self.grants.iter().any(|g| g.allows(need)))
        {
            Some(missing) => Err(missing.clone()),
            None => Ok(()),
        }
    }
}

/// Where a tenant's felixd streams and caches live, which the needs below
/// name. The sample cluster's are `getfelix/felixd`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Scope {
    pub(crate) tenant: String,
    pub(crate) felixd_ns: String,
}

impl Scope {
    fn stream(&self, name: &str) -> String {
        format!("stream:{}/{}/{}", self.tenant, self.felixd_ns, name)
    }

    fn cache(&self, name: &str) -> String {
        format!("cache:{}/{}/{}", self.tenant, self.felixd_ns, name)
    }

    fn tenant_object(&self) -> String {
        format!("tenant:{}", self.tenant)
    }
}

/// What a control does, and so what it needs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Act {
    /// See the tenant's workloads, records and requests.
    Watch,
    /// Submit a spec through intake (Run).
    Submit,
    /// Send a stop request for one workload.
    Stop,
    /// Drain a machine or return it (0014: a mark in felixd's `drains`).
    Drain(String),
    /// Reboot a machine (0014: a `sys.nodeops` request admission checks).
    Reboot(String),
    /// Power a machine off (0014).
    PowerOff(String),
    /// See machines and the tenant catalog (cluster scope).
    Datacenter,
    /// See the tenant's roles and who has them.
    ViewRoles,
    /// Change a role's policy lines.
    EditRoles,
    /// Change who has a role.
    Assign,
    /// Read the control plane's audit log (cluster scope).
    ControlPlaneAudit,
    /// A plugin's action: a request on intake that admission checks against
    /// the grant the plugin declares, on `<noun>:<name>`.
    Plugin { grant: String, object: String },
}

impl Act {
    pub(crate) fn needs(&self, scope: &Scope) -> Vec<Need> {
        let machine = |id: &str| format!("node:{id}");
        match self {
            Act::Watch => vec![
                Need::felix("stream.subscribe", scope.stream("sys.intake")),
                Need::felix("cache.read", scope.cache("workloads")),
            ],
            Act::Submit => vec![Need::felix("stream.publish", scope.stream("sys.intake"))],
            Act::Stop => vec![Need::felix("stream.publish", scope.stream("sys.intake"))],
            Act::Drain(_) => vec![
                Need::felix("node.view", CLUSTER),
                Need::felix("cache.write", scope.cache("drains")),
            ],
            Act::Reboot(id) => vec![
                Need::felix("stream.publish", scope.stream("sys.nodeops")),
                Need::admission("node.reboot", machine(id)),
            ],
            Act::PowerOff(id) => vec![
                Need::felix("stream.publish", scope.stream("sys.nodeops")),
                Need::admission("node.poweroff", machine(id)),
            ],
            Act::Datacenter => vec![Need::felix("node.view", CLUSTER)],
            Act::ViewRoles => vec![Need::felix("rbac.view", scope.tenant_object())],
            Act::EditRoles => vec![Need::felix("rbac.policy.manage", scope.tenant_object())],
            Act::Assign => vec![Need::felix("rbac.assignment.manage", scope.tenant_object())],
            Act::ControlPlaneAudit => vec![Need::felix(AUDIT_VIEW, CLUSTER)],
            Act::Plugin { grant, object } => vec![
                Need::felix("stream.publish", scope.stream("sys.intake")),
                Need::admission(grant, object.clone()),
            ],
        }
    }
}

/// A role template: a starting point a tenant admin applies as ordinary
/// Felix policy lines (and, for machine operators, admission grants).
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Template {
    pub(crate) id: &'static str,
    pub(crate) name: &'static str,
    pub(crate) about: &'static str,
    pub(crate) grants: Vec<Grant>,
}

impl Template {
    /// The grants as the policy lines Felix stores (`p, role, tenant,
    /// object, action`) and admission's grant lines, in that order.
    pub(crate) fn policy_lines(&self, scope: &Scope) -> Vec<String> {
        self.grants
            .iter()
            .map(|g| match g.source {
                Source::Felix => format!(
                    "p, role:{}, {}, {}, {}",
                    self.id, scope.tenant, g.object, g.action
                ),
                Source::Admission => format!("admission: role:{} may {}", self.id, g),
            })
            .collect()
    }
}

/// The five templates of the design's Roles table, for `scope`, and the
/// sample VM plugin's VM operator.
pub(crate) fn templates(scope: &Scope) -> Vec<Template> {
    let t = &scope.tenant;
    let f = |action: &str, object: String| Grant::new(Source::Felix, action, object);
    let viewer = vec![
        f("stream.subscribe", format!("stream:{t}/*/*")),
        f("cache.read", format!("cache:{t}/*/*")),
    ];
    let mut operator = viewer.clone();
    operator.push(f("stream.publish", scope.stream("sys.intake")));
    let mut machine_operator = viewer.clone();
    machine_operator.extend([
        f("node.view", CLUSTER.to_string()),
        f("cache.write", scope.cache("drains")),
        f("stream.publish", scope.stream("sys.nodeops")),
        Grant::new(Source::Admission, "node.reboot", "node:*"),
        Grant::new(Source::Admission, "node.poweroff", "node:*"),
        Grant::new(Source::Admission, "node.power", "node:*"),
    ]);
    // The sample's enabled VM plugin declares these grant names; a plugin
    // adds names, and a tenant admin gives them to a role like any other.
    let mut vm_operator = operator.clone();
    for grant in [
        "vm.create",
        "vm.start",
        "vm.stop",
        "vm.delete",
        "vm.console",
    ] {
        vm_operator.push(Grant::new(Source::Admission, grant, "vm:*"));
    }
    let tenant_admin = vec![
        f("tenant.manage", scope.tenant_object()),
        f("rbac.view", scope.tenant_object()),
        f("rbac.policy.manage", scope.tenant_object()),
        f("rbac.assignment.manage", scope.tenant_object()),
    ];
    let mut auditor = viewer.clone();
    auditor.push(f("rbac.view", scope.tenant_object()));
    auditor.push(f(AUDIT_VIEW, CLUSTER.to_string()));
    vec![
        Template {
            id: "viewer",
            name: "Viewer",
            about: "See every program, record and request in the tenant",
            grants: viewer,
        },
        Template {
            id: "operator",
            name: "Operator",
            about: "Viewer, plus submit and stop work",
            grants: operator,
        },
        Template {
            id: "vm-operator",
            name: "VM operator",
            about: "Operator, plus create, start, stop, delete and open the console of VMs (the vm-qemu plugin's grants)",
            grants: vm_operator,
        },
        Template {
            id: "machine-operator",
            name: "Machine operator",
            about: "Viewer, plus drain, reboot and power machines, in the operator tenant",
            grants: machine_operator,
        },
        Template {
            id: "tenant-admin",
            name: "Tenant admin",
            about: "Manage the tenant's roles, assignments and identity providers",
            grants: tenant_admin,
        },
        Template {
            id: "auditor",
            name: "Auditor",
            about: "Read everything and export the audit, change nothing",
            grants: auditor,
        },
    ]
}

/// Parses raw `action:object` grant strings from a live Felix token's `perms`
/// claim through [`Grant::parse`], dropping any malformed or unknown grant
/// (ADR 0016 rule 2).
#[cfg_attr(not(any(test, all(feature = "desktop", unix))), allow(dead_code))]
pub(crate) fn parse_live_grants(perms: &[String]) -> Vec<Grant> {
    perms
        .iter()
        .filter_map(|p| Grant::parse(Source::Felix, p).ok())
        .collect()
}

/// Whether a policy touches cluster scope or tenant/RBAC administration
/// (`docs/components/sign-in.md`: marked wide on the Access page).
pub(crate) fn is_wide_grant(action: &str, object: &str) -> bool {
    object == CLUSTER || action == "tenant.manage" || action.starts_with("rbac.")
}

impl Template {
    /// Whether this role template carries any wide grant (`cluster:*`,
    /// `tenant.manage`, or `rbac.*`).
    pub(crate) fn is_wide(&self) -> bool {
        self.grants
            .iter()
            .any(|g| is_wide_grant(&g.action, &g.object))
    }
}

/// One live Felix RBAC role grouped from control-plane policies and assignments.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LiveRole {
    pub(crate) role: String,
    pub(crate) short_name: String,
    pub(crate) holders: Vec<String>,
    pub(crate) policy_lines: Vec<String>,
    pub(crate) wide: bool,
}

/// One live IdP group -> Felix role mapping (`group:<issuer>#<group>`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LiveGroupMapping {
    pub(crate) issuer: String,
    pub(crate) group: String,
    pub(crate) raw_holder: String,
    pub(crate) role: String,
    pub(crate) grouping_line: String,
    pub(crate) wide: bool,
}

/// One live direct principal -> Felix role assignment.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LivePrincipalAssignment {
    pub(crate) principal: String,
    pub(crate) role: String,
    pub(crate) grouping_line: String,
    pub(crate) wide: bool,
}

/// Result of reading live Felix RBAC from the control plane.
#[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum LiveRbacState {
    /// Control-plane address was not configured for this connection.
    NotConfigured,
    /// Control plane rejected the token (e.g. missing `rbac.view`).
    Refused(String),
    /// Network, TLS, or response error.
    Failed(String),
    /// Live RBAC policies and groupings loaded from the control plane.
    Ready {
        roles: Vec<LiveRole>,
        group_mappings: Vec<LiveGroupMapping>,
        principal_assignments: Vec<LivePrincipalAssignment>,
        issuers: Vec<String>,
    },
}

/// One principal's (or `everyone`'s) quota limits and current resource usage.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LiveQuotaRow {
    pub(crate) principal: String,
    pub(crate) custom: bool,
    pub(crate) vms_used: u64,
    pub(crate) vms_limit: Option<u64>,
    pub(crate) vcpus_used: u64,
    pub(crate) vcpus_limit: Option<u64>,
    pub(crate) memory_mib_used: u64,
    pub(crate) memory_mib_limit: Option<u64>,
    pub(crate) volumes_used: u64,
    pub(crate) volumes_limit: Option<u64>,
    pub(crate) volumes_gib_used: u64,
    pub(crate) volumes_gib_limit: Option<u64>,
    pub(crate) networks_used: u64,
    pub(crate) networks_limit: Option<u64>,
}

/// Result of reading live tenant quotas and usage from `system` (`vm-placement` + `ipam`).
#[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum LiveQuotasState {
    Refused(String),
    Failed(String),
    Ready {
        default_row: Option<LiveQuotaRow>,
        rows: Vec<LiveQuotaRow>,
        whole: bool,
    },
}

/// Complete live Access page snapshot for a connected desktop cluster.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LiveAccessData {
    pub(crate) tenant: String,
    pub(crate) principal_id: Option<String>,
    pub(crate) display_name: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) issuer: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) control_plane: Option<String>,
    pub(crate) token_exp: Option<u64>,
    pub(crate) grants: Vec<Grant>,
    pub(crate) rbac: LiveRbacState,
    pub(crate) quotas: LiveQuotasState,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            tenant: "getfelix".into(),
            felixd_ns: "felixd".into(),
        }
    }

    fn template(id: &str) -> Grants {
        templates(&scope())
            .into_iter()
            .find(|t| t.id == id)
            .map(|t| Grants::new(t.grants))
            .unwrap()
    }

    fn may(grants: &Grants, act: Act) -> bool {
        grants.check(&act.needs(&scope())).is_ok()
    }

    #[test]
    fn wildcard_follows_felix() {
        assert!(wildcard("stream:t/*/*", "stream:t/ns/s"));
        // `*` crosses `/`, as Felix's does.
        assert!(wildcard("stream:t/*", "stream:t/ns/s"));
        assert!(wildcard("*", ""));
        assert!(wildcard("a*b*c", "abc"));
        assert!(wildcard("a*b*c", "a-b-b-c"));
        assert!(!wildcard("a*b*c", "a-c"));
        assert!(!wildcard("stream:t/*/*", "stream:u/ns/s"));
        assert!(!wildcard("stream:t/ns/s", "stream:t/ns/s2"));
        assert!(!wildcard("abc", "ab"));
        // Prefix and suffix must not overlap.
        assert!(!wildcard("ab*ba", "aba"));
        assert!(wildcard("ab*ba", "abba"));
    }

    #[test]
    fn parse_refuses_what_felix_would() {
        assert_eq!(
            Grant::parse(Source::Felix, "nope"),
            Err(ParseError::NoColon)
        );
        assert_eq!(
            Grant::parse(Source::Felix, ":stream:t/a/b"),
            Err(ParseError::EmptyAction)
        );
        assert_eq!(
            Grant::parse(Source::Felix, "stream.publish:"),
            Err(ParseError::EmptyObject)
        );
        assert_eq!(
            Grant::parse(Source::Felix, "stream.pubish:stream:t/a/b"),
            Err(ParseError::UnknownAction("stream.pubish".into()))
        );
        // Admission's actions are not Felix's, and the reverse.
        assert!(Grant::parse(Source::Felix, "node.reboot:node:w1").is_err());
        assert!(Grant::parse(Source::Admission, "stream.publish:stream:t/a/b").is_err());
        assert!(Grant::parse(Source::Admission, "node.manage:node:w1").is_err());
        // Plugins add admission grant names of their own (0015).
        for base in ADMISSION_BASE {
            assert!(Grant::parse(Source::Admission, &format!("{base}:node:*")).is_ok());
        }
        assert!(Grant::parse(Source::Admission, "vm.create:vm:*").is_ok());
        assert!(Grant::parse(Source::Admission, "gpu-pass.attach:node:gpu-1").is_ok());
        for bad in [
            "vm:x",
            "VM.create:x",
            "vm..create:x",
            "vm.cr eate:x",
            ".vm:x",
            "vm.:x",
        ] {
            assert!(Grant::parse(Source::Admission, bad).is_err(), "{bad}");
        }
        // The object keeps its own colons.
        let g = Grant::parse(Source::Felix, "stream.publish:stream:t/a/b").unwrap();
        assert_eq!(g.object, "stream:t/a/b");
        assert_eq!(g.to_string(), "stream.publish:stream:t/a/b");
    }

    #[test]
    fn implications() {
        let g = |text: &str| Grants::new(vec![Grant::parse(Source::Felix, text).unwrap()]);
        let consume = [Need::felix("group.consume", "stream:t/a/b")];
        let manage = [Need::felix("group.manage", "stream:t/a/b")];
        let trim = [Need::felix("stream.trim", "stream:t/a/b")];
        assert!(g("stream.subscribe:stream:t/a/b").check(&consume).is_ok());
        assert!(g("stream.subscribe:stream:t/a/b").check(&manage).is_err());
        assert!(g("stream.manage:stream:t/a/b").check(&manage).is_ok());
        assert!(g("stream.manage:stream:t/a/b").check(&trim).is_ok());
        // Publishing does not let you hide history.
        assert!(g("stream.publish:stream:t/a/b").check(&trim).is_err());
    }

    /// I7: cluster scope only from a grant over exactly `cluster:*`.
    #[test]
    fn cluster_scope_is_an_island() {
        let need = [Need::felix("node.view", CLUSTER)];
        for pattern in ["node.view:*", "node.view:cluster*", "node.view:c*"] {
            let grants = Grants::new(vec![Grant::parse(Source::Felix, pattern).unwrap()]);
            assert!(
                grants.check(&need).is_err(),
                "{pattern} reached the cluster"
            );
        }
        let grants = Grants::new(vec![
            Grant::parse(Source::Felix, "node.view:cluster:*").unwrap(),
        ]);
        assert!(grants.check(&need).is_ok());
    }

    #[test]
    fn sources_do_not_mix() {
        // A Felix grant never satisfies an admission need with the same
        // object, and the reverse.
        let felix = Grants::new(vec![Grant::new(Source::Felix, "node.manage", "node:*")]);
        assert!(
            felix
                .check(&[Need::admission("node.reboot", "node:w1")])
                .is_err()
        );
        let adm = Grants::new(vec![Grant::new(Source::Admission, "node.reboot", "node:*")]);
        assert!(adm.check(&[Need::felix("node.reboot", "node:w1")]).is_err());
    }

    /// I6: each template allows what its row in the design says, and not
    /// what it does not.
    #[test]
    fn templates_do_what_the_design_says() {
        let w = || "worker-1".to_string();
        let viewer = template("viewer");
        assert!(may(&viewer, Act::Watch));
        for act in [
            Act::Submit,
            Act::Stop,
            Act::Drain(w()),
            Act::Reboot(w()),
            Act::Datacenter,
            Act::ViewRoles,
            Act::EditRoles,
            Act::ControlPlaneAudit,
        ] {
            assert!(!may(&viewer, act.clone()), "viewer may {act:?}");
        }

        let operator = template("operator");
        assert!(may(&operator, Act::Submit) && may(&operator, Act::Stop));
        assert!(!may(&operator, Act::Drain(w())));

        let machines = template("machine-operator");
        for act in [
            Act::Watch,
            Act::Drain(w()),
            Act::Reboot(w()),
            Act::PowerOff(w()),
            Act::Datacenter,
        ] {
            assert!(
                may(&machines, act.clone()),
                "machine operator may not {act:?}"
            );
        }
        assert!(!may(&machines, Act::Submit));
        assert!(!may(&machines, Act::Stop));
        assert!(!may(&machines, Act::ControlPlaneAudit));
        // Never Felix's broker-membership action.
        assert!(
            !machines
                .all()
                .iter()
                .any(|g| g.source == Source::Felix && g.action == "node.manage")
        );

        let admin = template("tenant-admin");
        assert!(may(&admin, Act::ViewRoles) && may(&admin, Act::EditRoles));
        assert!(may(&admin, Act::Assign));
        // A tenant admin never reaches cluster scope.
        assert!(!may(&admin, Act::Datacenter));
        assert!(!may(&admin, Act::ControlPlaneAudit));

        let auditor = template("auditor");
        assert!(may(&auditor, Act::Watch) && may(&auditor, Act::ViewRoles));
        assert!(may(&auditor, Act::ControlPlaneAudit));
        for act in [
            Act::Submit,
            Act::Stop,
            Act::EditRoles,
            Act::Assign,
            Act::Drain(w()),
        ] {
            assert!(!may(&auditor, act.clone()), "auditor may {act:?}");
        }
    }

    #[test]
    fn a_refusal_names_the_missing_grant() {
        let viewer = template("viewer");
        let missing = viewer.check(&Act::Submit.needs(&scope())).unwrap_err();
        assert_eq!(
            missing.to_string(),
            "stream.publish on stream:getfelix/felixd/sys.intake (Felix)"
        );
        // A reboot names the admission grant when the Felix half is there.
        let mut grants = viewer.all().to_vec();
        grants.push(Grant::new(
            Source::Felix,
            "stream.publish",
            "stream:getfelix/felixd/sys.nodeops",
        ));
        let missing = Grants::new(grants)
            .check(&Act::Reboot("core-2".into()).needs(&scope()))
            .unwrap_err();
        assert_eq!(
            missing.to_string(),
            "node.reboot on node:core-2 (admission)"
        );
    }

    #[test]
    fn templates_render_as_policy_lines() {
        let s = scope();
        let lines = templates(&s)
            .into_iter()
            .find(|t| t.id == "operator")
            .unwrap()
            .policy_lines(&s);
        assert_eq!(
            lines,
            [
                "p, role:operator, getfelix, stream:getfelix/*/*, stream.subscribe",
                "p, role:operator, getfelix, cache:getfelix/*/*, cache.read",
                "p, role:operator, getfelix, stream:getfelix/felixd/sys.intake, stream.publish",
            ]
        );
        // Every template line parses back as the grant it came from.
        for t in templates(&s) {
            for g in &t.grants {
                assert_eq!(&Grant::parse(g.source, &g.to_string()).unwrap(), g);
            }
        }
    }

    #[test]
    fn live_grants_filter_unknown_and_wide_marks_sensitive_scopes() {
        let parsed = parse_live_grants(&[
            "stream.subscribe:stream:getfelix/*/*".to_string(),
            "not-a-grant".to_string(),
            "unknown.action:stream:getfelix/*/*".to_string(),
            "rbac.view:tenant:getfelix".to_string(),
        ]);
        assert_eq!(parsed.len(), 2);
        assert!(is_wide_grant("node.view", CLUSTER));
        assert!(is_wide_grant("tenant.manage", "tenant:getfelix"));
        assert!(is_wide_grant("rbac.policy.manage", "tenant:getfelix"));
        assert!(!is_wide_grant("stream.subscribe", "stream:getfelix/*/*"));
    }
}
