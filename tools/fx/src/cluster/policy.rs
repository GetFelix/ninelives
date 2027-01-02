//! RBAC policy separation and control-machine placement verification for
//! `fx cluster` (#273, decision 0019).
//!
//! System programs (`felixd-system`, running on `core` control machines only)
//! hold grants strictly in the `system` / `system.sys` namespaces. Tenant
//! workers (`felixd` in `default`, plus per-plugin driver roles) hold zero
//! write/manage grants in `system` or `system.sys`, zero `sys.*` control-stream
//! publish rights, zero system workload lease rights, and zero system-only
//! grants (`system.lease`, `admission.write`, `vm.place`, `storage.place`,
//! `network.place`).

use std::ffi::OsString;

use felixd_core::grants::{Role as FelixdRole, driver_policies, role_policies};

use crate::controlplane::Policy;

/// Canonical namespace where NineLives' system programs run (decision 0019).
pub(crate) const SYSTEM_NAMESPACE: &str = super::SYSTEM;

/// Companion system-stream namespace for [`SYSTEM_NAMESPACE`].
pub(crate) const SYSTEM_SYS_NAMESPACE: &str = "system.sys";

/// Default tenant namespace for ordinary worker workloads.
pub(crate) const WORKER_NAMESPACE: &str = super::NAMESPACE;

/// Control-machine placement constraint applied to every system program spec
/// started by `fx cluster init` in `system`.
pub(crate) const CONTROL_NODE_LABEL: &str = "role=core";

/// Dedicated grant authorizing control-plane / scheduler principals to manage
/// system programs and leases (#273).
pub(crate) const SYSTEM_LEASE_GRANT: &str = "system.lease";

/// System-only grants that no tenant or worker role may hold (#273).
pub(crate) const SYSTEM_ONLY_GRANTS: &[&str] = &[
    SYSTEM_LEASE_GRANT,
    "admission.write",
    "vm.place",
    "storage.place",
    "network.place",
];

/// Felix RBAC subject for core machines' `felixd-system` node role.
pub(crate) const SYSTEM_NODE_ROLE: &str = "role:felixd.system.node";

/// Felix RBAC subject for core machines' `felixd-system` admission role.
pub(crate) const SYSTEM_ADMISSION_ROLE: &str = "role:felixd.system.admission";

/// Felix RBAC subject for cluster operators.
pub(crate) const OPERATOR_ROLE: &str = "role:ninelives.operator";

/// Distinct, non-overlapping RBAC policy sets for the system tenant/namespace
/// (core control machines only) vs. tenant workers (worker/compute machines).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoleSeparation {
    /// Policies granted to `felixd-system` (core machines only) and control-plane
    /// system-lease holders in `system` / `system.sys`.
    pub(crate) system_policies: Vec<Policy>,
    /// Policies granted to tenant worker nodes (`default`) and worker drivers.
    pub(crate) worker_policies: Vec<Policy>,
}

fn from_felixd(policy: felixd_core::grants::Policy) -> Policy {
    Policy {
        subject: policy.subject,
        object: policy.object,
        action: policy.action,
    }
}

/// Builds the canonical separated RBAC policies for a NineLives cluster tenant:
/// - `system_policies`: `role:felixd.system.node`, `role:felixd.system.admission`,
///   and the dedicated `system.lease` grant for control-plane principals.
/// - `worker_policies`: `role:felixd.default.node`, `role:felixd.default.submitter`,
///   and all worker plugin driver roles (`role:felixd.default.driver-*`).
pub(crate) fn cluster_role_policies(tenant: &str) -> RoleSeparation {
    let mut system_policies: Vec<Policy> =
        role_policies(FelixdRole::Node, tenant, SYSTEM_NAMESPACE)
            .into_iter()
            .chain(role_policies(
                FelixdRole::Admission,
                tenant,
                SYSTEM_NAMESPACE,
            ))
            .map(from_felixd)
            .collect();

    // Dedicated `system.lease` grant held only by control-plane principals
    // (operators / system admission), never by worker or tenant roles.
    let system_lease_obj =
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/ask.{SYSTEM_LEASE_GRANT}=.*");
    for subject in [OPERATOR_ROLE, SYSTEM_ADMISSION_ROLE] {
        system_policies.push(Policy {
            subject: subject.to_owned(),
            object: system_lease_obj.clone(),
            action: "stream.publish".to_owned(),
        });
    }

    // Worker/tenant roles in `default`: node and tenant submitter roles (all
    // non-admission, non-viewer roles from `FelixdRole::ALL`), plus per-plugin
    // driver roles.
    let mut worker_policies: Vec<Policy> = FelixdRole::ALL
        .into_iter()
        .filter(|role| !matches!(role, FelixdRole::Admission | FelixdRole::Viewer))
        .flat_map(|role| role_policies(role, tenant, WORKER_NAMESPACE))
        .map(from_felixd)
        .collect();

    for plugin in crate::controlplane::driver_plugins() {
        worker_policies.extend(
            driver_policies(tenant, WORKER_NAMESPACE, plugin)
                .into_iter()
                .map(from_felixd),
        );
    }

    RoleSeparation {
        system_policies,
        worker_policies,
    }
}

/// Whether `action` mutates streams, caches, RBAC, or tenant state.
fn is_write_action(action: &str) -> bool {
    matches!(
        action,
        "stream.publish"
            | "stream.manage"
            | "stream.create"
            | "stream.trim"
            | "cache.write"
            | "tenant.manage"
    ) || action.starts_with("rbac.")
}

/// Felix wildcard matcher (`*` matches any sequence of bytes).
fn wildcard_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == value,
        Some((prefix, rest)) => value.strip_prefix(prefix).is_some_and(|tail| {
            (0..=tail.len()).any(|i| tail.get(i..).is_some_and(|s| wildcard_matches(rest, s)))
        }),
    }
}

/// Verifies strict RBAC separation between system-tenant (`felixd-system` on
/// core machines only) and tenant-worker policies (#273):
/// 1. System policies include both `role:felixd.system.node` and
///    `role:felixd.system.admission`, and never grant `stream.trim` (T28) or
///    wide publish (`stream:{tenant}/system/*`).
/// 2. No worker policy uses a `role:felixd.system.*` subject.
/// 3. No worker policy grants any write/publish/manage/create/trim right in
///    `system` or `system.sys` (streams or caches), nor any `sys.*` control
///    stream in `system.sys`, nor any system workload lease/epoch/node cache.
/// 4. No worker policy holds any system-only grant (`SYSTEM_ONLY_GRANTS`).
/// 5. Zero overlap between worker write/manage `(object, action)` grants and
///    system write/manage `(object, action)` grants.
pub(crate) fn verify_policy_separation(
    tenant: &str,
    separation: &RoleSeparation,
) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();

    let has_sys_node = separation
        .system_policies
        .iter()
        .any(|p| p.subject == SYSTEM_NODE_ROLE);
    let has_sys_admission = separation
        .system_policies
        .iter()
        .any(|p| p.subject == SYSTEM_ADMISSION_ROLE);
    if !has_sys_node {
        violations.push(format!("system policies missing {SYSTEM_NODE_ROLE}"));
    }
    if !has_sys_admission {
        violations.push(format!("system policies missing {SYSTEM_ADMISSION_ROLE}"));
    }

    let wide_system_publish = format!("stream:{tenant}/{SYSTEM_NAMESPACE}/*");
    let sys_stream_prefix = format!("stream:{tenant}/{SYSTEM_NAMESPACE}/");
    let sys_sys_stream_prefix = format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/");
    let sys_cache_prefix = format!("cache:{tenant}/{SYSTEM_NAMESPACE}/");
    let sys_sys_cache_prefix = format!("cache:{tenant}/{SYSTEM_SYS_NAMESPACE}/");

    for sp in &separation.system_policies {
        if sp.action == "stream.trim" {
            violations.push(format!(
                "system policy {} grants forbidden stream.trim on {}",
                sp.subject, sp.object
            ));
        }
        if sp.action == "stream.publish" && sp.object == wide_system_publish {
            violations.push(format!(
                "system policy {} grants forbidden wide publish on {}",
                sp.subject, sp.object
            ));
        }
    }

    let protected_system_targets = [
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/sys.intake"),
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/sys.specs"),
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/sys.facts"),
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/sys.grants"),
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/sys.revocations"),
        format!("stream:{tenant}/{SYSTEM_SYS_NAMESPACE}/sys.names.in"),
        format!("stream:{tenant}/{SYSTEM_NAMESPACE}/wl.admission.out"),
        format!("stream:{tenant}/{SYSTEM_NAMESPACE}/wl.vm-placement.out"),
        format!("stream:{tenant}/{SYSTEM_NAMESPACE}/wl.ipam.out"),
        format!("stream:{tenant}/{SYSTEM_NAMESPACE}/wl.vm-ha.out"),
        format!("cache:{tenant}/{SYSTEM_NAMESPACE}/leases"),
        format!("cache:{tenant}/{SYSTEM_NAMESPACE}/epochs"),
        format!("cache:{tenant}/{SYSTEM_NAMESPACE}/nodes"),
        format!("cache:{tenant}/{SYSTEM_NAMESPACE}/workloads"),
        format!("cache:{tenant}/{SYSTEM_NAMESPACE}/views"),
    ];

    for wp in &separation.worker_policies {
        if wp.subject.starts_with("role:felixd.system.") {
            violations.push(format!(
                "worker policy carries system role subject {}",
                wp.subject
            ));
        }
        if wp.action == "stream.trim" {
            violations.push(format!(
                "worker policy {} grants forbidden stream.trim on {}",
                wp.subject, wp.object
            ));
        }
        for grant in SYSTEM_ONLY_GRANTS {
            let ask_marker = format!("/ask.{grant}=");
            if wp.object.contains(&ask_marker) {
                violations.push(format!(
                    "worker policy {} grants system-only grant {grant} on {}",
                    wp.subject, wp.object
                ));
            }
        }
        if is_write_action(&wp.action) {
            if wp.object.starts_with(&sys_stream_prefix)
                || wp.object.starts_with(&sys_sys_stream_prefix)
                || wp.object.starts_with(&sys_cache_prefix)
                || wp.object.starts_with(&sys_sys_cache_prefix)
            {
                violations.push(format!(
                    "worker policy {} grants {} on system-tenant object {}",
                    wp.subject, wp.action, wp.object
                ));
            }
            for target in &protected_system_targets {
                if wildcard_matches(&wp.object, target) {
                    violations.push(format!(
                        "worker policy {} ({} on {}) matches protected system target {target}",
                        wp.subject, wp.action, wp.object
                    ));
                }
            }
            for sp in &separation.system_policies {
                if is_write_action(&sp.action)
                    && sp.action == wp.action
                    && (wildcard_matches(&wp.object, &sp.object)
                        || wildcard_matches(&sp.object, &wp.object))
                {
                    violations.push(format!(
                        "worker policy {} ({} on {}) overlaps system policy {} ({} on {})",
                        wp.subject, wp.action, wp.object, sp.subject, sp.action, sp.object
                    ));
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Verifies that a `felixd run` command line for a system program targets the
/// `system` namespace, pins placement exclusively to control (`core`) machines
/// via `--on role=core`, forbids worker/untrusted placement labels, and never
/// passes `--grant-trim` or `--grant-wide-publish`.
pub(crate) fn verify_system_program_args(args: &[OsString]) -> Result<(), String> {
    let mut namespace: Option<&str> = None;
    let mut on_labels: Vec<&str> = Vec::new();

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let s = arg.to_string_lossy();
        if s == "--grant-trim" || s == "--grant-wide-publish" {
            return Err(format!("forbidden grant flag {s} on system program"));
        }
        if s == "--namespace"
            && let Some(val) = args.get(i.saturating_add(1)).and_then(|v| v.to_str())
        {
            namespace = Some(val);
            i = i.saturating_add(2);
            continue;
        }
        if s == "--on"
            && let Some(val) = args.get(i.saturating_add(1)).and_then(|v| v.to_str())
        {
            on_labels.push(val);
            i = i.saturating_add(2);
            continue;
        }
        i = i.saturating_add(1);
    }

    if namespace != Some(SYSTEM_NAMESPACE) {
        return Err(format!(
            "system program must target --namespace {SYSTEM_NAMESPACE}, got {namespace:?}"
        ));
    }
    if !on_labels.contains(&CONTROL_NODE_LABEL) {
        return Err(format!(
            "system program must pin placement with --on {CONTROL_NODE_LABEL}, got {on_labels:?}"
        ));
    }
    for label in &on_labels {
        if let Some((k, v)) = label.split_once('=')
            && ((k == "role" && v != "core")
                || (k == "control-plane" && v != "true")
                || matches!(k, "trust" | "tenant" | "dedicated"))
        {
            return Err(format!(
                "system program carries forbidden non-control placement label {label}"
            ));
        }
    }
    Ok(())
}
