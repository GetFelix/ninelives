//! System-tenant and control-machine-only isolation (#273, decision 0019).
//!
//! NineLives' control programs (`vm-placement`, `ipam`, `vm-ha`, `volume-copies`,
//! `vm-backup`, `images`, `library`, `figures`, `alerts`, `tunnel`, `apps`,
//! `names`, `models`, `approvals`, `web`, alongside felixd's `admission` and
//! `scheduler`) run in the dedicated `system` namespace (`system.sys` for system
//! streams) exclusively on `core` control machines via `felixd-system`.
//!
//! This module enforces the admission half of #273:
//! - Reserves canonical system program IDs (`SYSTEM_PROGRAM_IDS`, `sys-*`,
//!   `sys.*`), the `system` / `*.sys` namespaces, `sys.*` control streams, and
//!   system-only grants (`SYSTEM_ONLY_GRANTS`).
//! - Rejects unconditionally any non-system principal trying to create, update,
//!   stop, or remove a system program, target a system namespace, attach to
//!   `sys.*` streams, claim control-machine placement, or claim system-only
//!   grants.
//! - Requires every running system program spec to bind strictly to control
//!   machines (`role=core` or `control-plane=true`) and forbids worker,
//!   compute, storage, edge, or tenant-isolation (`trust=*`, `tenant=*`,
//!   `dedicated=*`) placement labels on system programs.
//! - Requires a dedicated `system.lease` grant (held by a control-plane or
//!   scheduler-authorized principal, never through an IdP group) on every
//!   system program request, preventing worker self-service takeover at the
//!   NineLives admission and policy layer (while upstream `felixd#74` tracks
//!   per-lease cache-write hardening for `leases`/`epochs`).

use felixd_core::admission::{Refusal, Request, grant_object};
use felixd_core::labels::Labels;
use felixd_core::names;
use felixd_core::rules::Rules;
use felixd_core::spec::WorkloadState;
use serde_json::Value;

/// Canonical namespace where NineLives' system programs run (decision 0019).
/// Only core machines' `felixd-system` agents hold `role:felixd.system.node`.
pub const SYSTEM_NAMESPACE: &str = "system";

/// Companion system-stream namespace for [`SYSTEM_NAMESPACE`].
pub const SYSTEM_SYS_NAMESPACE: &str = "system.sys";

/// Default tenant namespace for ordinary user workloads.
pub const DEFAULT_NAMESPACE: &str = "default";

/// Reserved prefix for felixd/NineLives system control streams (`sys.*`).
pub const SYSTEM_STREAM_PREFIX: &str = names::SYSTEM_PREFIX;

/// Reserved workload ID prefix for system programs (`sys-*`).
pub const SYSTEM_PROGRAM_PREFIX: &str = "sys-";

/// Placement label key pinning a system program to control machines (`role=core`).
pub const CONTROL_ROLE_KEY: &str = "role";

/// Placement label value for control machines (`role=core`).
pub const CONTROL_ROLE_VALUE: &str = "core";

/// Alternative/companion placement label key (`control-plane=true`).
/// Note: `felixd_core::labels` keys permit `a-z`, `0-9`, `-`, `.`, `/` (no `_`).
pub const CONTROL_PLANE_KEY: &str = "control-plane";

/// Placement label value for [`CONTROL_PLANE_KEY`].
pub const CONTROL_PLANE_VALUE: &str = "true";

/// Refusal word returned when a request violates system-tenant or
/// control-machine-only isolation (#273).
pub const REFUSED: &str = "system_tenant";

/// Dedicated grant authorizing a control-plane / scheduler principal to submit,
/// update, or manage system program specs and leases (#273).
pub const SYSTEM_LEASE_GRANT: &str = "system.lease";

/// System-only grants that no tenant workload or non-system principal may hold
/// or claim (#273). Excluded from user-facing `fx grant` actions.
pub const SYSTEM_ONLY_GRANTS: &[&str] = &[
    SYSTEM_LEASE_GRANT,
    "admission.write",
    "vm.place",
    "storage.place",
    "network.place",
];

/// Canonical registry of reserved system program IDs (#273).
/// No tenant workload may impersonate, create, update, or replace any of these.
pub const SYSTEM_PROGRAM_IDS: &[&str] = &[
    names::ADMISSION,
    names::SCHEDULER,
    names::NAME_SERVICE,
    "ipam",
    "vm-placement",
    "volume-copies",
    "vm-ha",
    "vm-backup",
    "images",
    "library",
    "figures",
    "alerts",
    "tunnel",
    "apps",
    "models",
    "approvals",
    "web",
];

/// Whether `id` names a reserved system program or uses a reserved `sys.` /
/// `sys-` prefix.
#[must_use]
pub fn is_system_program(id: &str) -> bool {
    SYSTEM_PROGRAM_IDS.contains(&id)
        || id.starts_with(SYSTEM_STREAM_PREFIX)
        || id.starts_with(SYSTEM_PROGRAM_PREFIX)
}

/// Whether `namespace` is the canonical `system` namespace or any `*.sys`
/// control-stream namespace.
#[must_use]
pub fn is_system_namespace(namespace: &str) -> bool {
    namespace == SYSTEM_NAMESPACE
        || namespace == SYSTEM_SYS_NAMESPACE
        || namespace.ends_with(".sys")
}

/// Whether `stream` is a reserved `sys.*` control stream.
#[must_use]
pub fn is_system_stream(stream: &str) -> bool {
    stream.starts_with(SYSTEM_STREAM_PREFIX)
}

/// Whether `grant` is reserved strictly for system/control-plane principals.
#[must_use]
pub fn is_system_only_grant(grant: &str) -> bool {
    SYSTEM_ONLY_GRANTS.contains(&grant)
}

/// Whether `on` carries an explicit control-machine placement label
/// (`role=core` or `control-plane=true`).
#[must_use]
pub fn claims_control_placement(on: &Labels) -> bool {
    on.get(CONTROL_ROLE_KEY).map(String::as_str) == Some(CONTROL_ROLE_VALUE)
        || on.get(CONTROL_PLANE_KEY).map(String::as_str) == Some(CONTROL_PLANE_VALUE)
}

/// Whether `requester` holds the dedicated [`SYSTEM_LEASE_GRANT`] for `id` in
/// admission's copy of the tenant's Felix rules (directly or via an explicit
/// role assignment, never via an IdP group).
#[must_use]
pub fn holds_system_lease(rules: Option<&Rules>, requester: &str, id: &str) -> bool {
    let Some(rules) = rules else {
        return false;
    };
    let sys = names::system_namespace(&rules.namespace);
    let bare = format!(
        "stream:{}/{sys}/{}",
        rules.tenant,
        grant_object(SYSTEM_LEASE_GRANT, id)
    );
    let qualified = format!(
        "stream:{}/{sys}/{}",
        rules.tenant,
        grant_object(SYSTEM_LEASE_GRANT, &format!("{SYSTEM_NAMESPACE}_{id}"))
    );
    rules.holds(requester, "stream.publish", &bare)
        || rules.holds(requester, "stream.publish", &qualified)
}

/// Verifies that a system program's `spec.on` labels constrain execution
/// strictly to control machines (`role=core` or `control-plane=true`) and never
/// allow worker, compute, storage, edge, or tenant-isolated (`trust=*`,
/// `tenant=*`, `dedicated=*`) nodes.
pub fn check_control_placement(id: &str, on: &Labels) -> Result<(), Refusal> {
    check_no_forbidden_system_labels(id, on)?;
    if !claims_control_placement(on) {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "system program {id} must pin placement to control machines ({CONTROL_ROLE_KEY}={CONTROL_ROLE_VALUE} or {CONTROL_PLANE_KEY}={CONTROL_PLANE_VALUE})"
            ),
        ));
    }
    Ok(())
}

/// Rejects labels on a system program that would target non-control nodes or
/// tenant/untrusted worker pools.
fn check_no_forbidden_system_labels(id: &str, on: &Labels) -> Result<(), Refusal> {
    if let Some(role) = on.get(CONTROL_ROLE_KEY)
        && role != CONTROL_ROLE_VALUE
    {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "system program {id} may not run on {CONTROL_ROLE_KEY}={role}; only {CONTROL_ROLE_KEY}={CONTROL_ROLE_VALUE} control machines are permitted"
            ),
        ));
    }
    if let Some(cp) = on.get(CONTROL_PLANE_KEY)
        && cp != CONTROL_PLANE_VALUE
    {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "system program {id} may not set {CONTROL_PLANE_KEY}={cp}; control-machine placement is required"
            ),
        ));
    }
    for key in ["trust", "tenant", "dedicated"] {
        if let Some(val) = on.get(key) {
            return Err(Refusal::new(
                REFUSED,
                format!(
                    "system program {id} may not target tenant/worker isolation label {key}={val}; control machines only"
                ),
            ));
        }
    }
    Ok(())
}

/// Rejects any workload spec attempting to claim a system-only grant as an
/// effect kind or credential.
fn check_no_system_only_grants(id: &str, request: &Request) -> Result<(), Refusal> {
    for kind in &request.spec.effects.kinds {
        if is_system_only_grant(kind) {
            return Err(Refusal::new(
                REFUSED,
                format!("workload {id} may not claim system-only grant {kind}"),
            ));
        }
    }
    for cred in &request.spec.effects.credentials {
        if is_system_only_grant(cred) {
            return Err(Refusal::new(
                REFUSED,
                format!("workload {id} may not claim system-only grant {cred}"),
            ));
        }
    }
    Ok(())
}

/// Enforces system-tenant and control-machine-only isolation for a standalone
/// `felixd` workload [`Request`] on `sys.intake`.
///
/// Returns `Ok(true)` when the request is an authorized system program request
/// (so caller may grant its [`crate::PROGRAMS`] profile and skip tenant trust
/// class checks), or `Ok(false)` for an ordinary tenant workload that passed
/// all boundary checks.
pub(crate) fn check_workload_request(
    rules: Option<&Rules>,
    requester: &str,
    request: &Request,
) -> Result<bool, Refusal> {
    let id = request.id.as_str();
    let authorized = holds_system_lease(rules, requester, id);

    if is_system_program(id) {
        if let Some(ns) = request.namespace.as_deref()
            && ns != SYSTEM_NAMESPACE
        {
            return Err(Refusal::new(
                REFUSED,
                format!(
                    "system program {id} may run only in namespace {SYSTEM_NAMESPACE}, not {ns}"
                ),
            ));
        }
        if !authorized {
            return Err(Refusal::new(
                REFUSED,
                format!(
                    "principal {requester} may not create, update, or stop system program {id} without {SYSTEM_LEASE_GRANT}"
                ),
            ));
        }
        if request.spec.state == WorkloadState::Running {
            check_control_placement(id, &request.spec.on)?;
        } else {
            check_no_forbidden_system_labels(id, &request.spec.on)?;
        }
        check_no_system_only_grants(id, request)?;
        return Ok(true);
    }

    // Non-system (tenant) workload checks.
    if let Some(ns) = request.namespace.as_deref()
        && is_system_namespace(ns)
        && !authorized
    {
        return Err(Refusal::new(
            REFUSED,
            format!("tenant workload {id} may not target system namespace {ns}"),
        ));
    }

    if request.spec.state == WorkloadState::Running {
        for input in &request.spec.inputs {
            if is_system_stream(input) {
                return Err(Refusal::new(
                    REFUSED,
                    format!("tenant workload {id} may not attach to system stream {input}"),
                ));
            }
        }
    }
    if is_system_stream(&request.spec.output) {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "tenant workload {id} may not write to system stream {}",
                request.spec.output
            ),
        ));
    }

    if claims_control_placement(&request.spec.on) && !authorized {
        return Err(Refusal::new(
            REFUSED,
            format!("tenant workload {id} may not claim control-machine placement"),
        ));
    }

    check_no_system_only_grants(id, request)?;
    Ok(false)
}

/// Enforces system-tenant isolation for a Wasm workload item inside a tenant app
/// request (`app/start`, `app/update`, `app/copy`, `app/step`). Apps may never
/// impersonate system programs, target `system`/`*.sys`, attach to `sys.*`,
/// claim control-machine placement, or claim system-only grants.
pub(crate) fn check_tenant_app_workload(id: &str, request: &Value) -> Result<(), Refusal> {
    if is_system_program(id) {
        return Err(Refusal::new(
            REFUSED,
            format!("app workload {id} may not impersonate system program {id}"),
        ));
    }
    let Ok(req) = serde_json::from_value::<Request>(request.clone()) else {
        return Ok(());
    };
    if is_system_program(&req.id) {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "app workload {} may not impersonate system program {}",
                req.id, req.id
            ),
        ));
    }
    if let Some(ns) = req.namespace.as_deref()
        && is_system_namespace(ns)
    {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "app workload {} may not target system namespace {ns}",
                req.id
            ),
        ));
    }
    for input in &req.spec.inputs {
        if is_system_stream(input) {
            return Err(Refusal::new(
                REFUSED,
                format!(
                    "app workload {} may not attach to system stream {input}",
                    req.id
                ),
            ));
        }
    }
    if is_system_stream(&req.spec.output) {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "app workload {} may not write to system stream {}",
                req.id, req.spec.output
            ),
        ));
    }
    if claims_control_placement(&req.spec.on) {
        return Err(Refusal::new(
            REFUSED,
            format!(
                "app workload {} may not claim control-machine placement",
                req.id
            ),
        ));
    }
    check_no_system_only_grants(&req.id, &req)?;
    Ok(())
}
