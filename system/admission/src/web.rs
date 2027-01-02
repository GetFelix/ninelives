//! Requests to open and close web addresses (`ninelives:web/open@1` and
//! `ninelives:web/close@1`; docs/components/web-gateway.md, ADR 0030, #548).
//!
//! Each open address is keyed by its full RFC 1123 lowercase host name.
//! Opening requires `web.open` on the host name and `app.update` on the target
//! app; closing requires `web.close` on the host name and `app.update` on the
//! app that currently holds it. A host name held by another app is refused as
//! `exists`. VM pass-through (`pages`) is allowed only for VMs (never Wasm
//! workloads, refused as `not_a_vm`) and requires explicit `"recorded": false`
//! per ADR 0030.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_web_routes::{APP_UPDATE_GRANT, CLOSE, CloseSpec, OPEN, OpenSpec, Target, valid_host};
use serde_json::Value;

use crate::invalid;

pub(crate) const OPEN_KIND: &str = OPEN;
pub(crate) const CLOSE_KIND: &str = CLOSE;
pub(crate) const OPEN_GRANT: &str = "web.open";
pub(crate) const CLOSE_GRANT: &str = "web.close";
pub(crate) const ALSO: &[&str] = &[APP_UPDATE_GRANT];

/// Decides `ninelives:web/open@1`.
pub(crate) fn open(asked: &Asked) -> Result<Allowed, Refusal> {
    let host = asked.request.key.as_str();
    if !valid_host(host) {
        return Err(invalid(format!(
            "{host:?} is not a valid RFC 1123 lowercase host name"
        )));
    }
    let spec = OpenSpec::parse(&asked.request.body).map_err(invalid)?;

    // Require `app.update` on the target app alongside `web.open` on the host.
    asked.holds(APP_UPDATE_GRANT, &spec.app)?;

    // Refuse if another app already holds this host name.
    if let Some(existing) = asked.held()
        && let Some(holder) = existing.body.get("app").and_then(Value::as_str)
        && holder != spec.app
    {
        return Err(Refusal::new(
            "exists",
            format!("host {host} is already held by app {holder}"),
        ));
    }

    // Validate target kind against known apps, workloads, and VMs (ADR 0030 / W8).
    check_target(asked, &spec)?;

    Ok(Change::Hold(spec.to_value()).into())
}

/// Decides `ninelives:web/close@1`.
pub(crate) fn close(asked: &Asked) -> Result<Allowed, Refusal> {
    let host = asked.request.key.as_str();
    if !valid_host(host) {
        return Err(invalid(format!(
            "{host:?} is not a valid RFC 1123 lowercase host name"
        )));
    }
    let _ = CloseSpec::parse(&asked.request.body).map_err(invalid)?;

    let Some(existing) = asked.held() else {
        return Err(Refusal::new(
            "no_such",
            format!("no open web address for host {host}"),
        ));
    };
    if let Some(app) = existing.body.get("app").and_then(Value::as_str) {
        asked.holds(APP_UPDATE_GRANT, app)?;
    }

    Ok(Change::Delete.into())
}

/// Enforces W8 and ADR 0030 target rules:
/// - `pages` may only target a VM (never a Wasm workload -> `not_a_vm`).
/// - `calls` and `live` targets may not name a VM (`not_a_workload`).
fn check_target(asked: &Asked, spec: &OpenSpec) -> Result<(), Refusal> {
    let app_programs = asked
        .other("app", &spec.app)
        .and_then(|held| held.body.get("programs"))
        .and_then(Value::as_object);

    match &spec.target {
        Target::Pages(pages) => {
            let full = format!("{}-{}", spec.app, pages.to);
            // Direct check against registered Wasm workloads.
            if asked.workload_owner(&full).is_some() || asked.workload_owner(&pages.to).is_some() {
                return Err(Refusal::new(
                    "not_a_vm",
                    format!(
                        "{} is a Wasm workload; VM pass-through (\"pages\") is for VMs only (ADR 0030)",
                        pages.to
                    ),
                ));
            }
            // If the app is known to admission, verify the target is a VM of that app.
            if let Some(programs) = app_programs {
                let entry = programs.get(&full).or_else(|| programs.get(&pages.to));
                match entry {
                    Some(item) if item.get("workload").is_some() => {
                        return Err(Refusal::new(
                            "not_a_vm",
                            format!(
                                "{} is a Wasm workload of app {}; \"pages\" is for VMs only (ADR 0030)",
                                pages.to, spec.app
                            ),
                        ));
                    }
                    Some(item)
                        if item.get("type").and_then(Value::as_str)
                            == Some("ninelives:vm/create@1") => {}
                    Some(_) | None => {
                        return Err(Refusal::new(
                            "not_a_vm",
                            format!(
                                "app {} has no VM named {} for \"pages\" pass-through",
                                spec.app, pages.to
                            ),
                        ));
                    }
                }
            }
            Ok(())
        }
        Target::App { calls, live, .. } => {
            for call in calls {
                let full = format!("{}-{}", spec.app, call.to);
                if is_vm_target(asked, app_programs, &call.to, &full) {
                    return Err(Refusal::new(
                        "not_a_workload",
                        format!(
                            "{} is a VM; call routes target Wasm workloads only",
                            call.to
                        ),
                    ));
                }
            }
            for lv in live {
                let full = format!("{}-{}", spec.app, lv.program);
                if is_vm_target(asked, app_programs, &lv.program, &full) {
                    return Err(Refusal::new(
                        "not_a_workload",
                        format!(
                            "{} is a VM; live views target Wasm workloads only",
                            lv.program
                        ),
                    ));
                }
            }
            Ok(())
        }
    }
}

fn is_vm_target(
    asked: &Asked,
    app_programs: Option<&serde_json::Map<String, Value>>,
    short: &str,
    full: &str,
) -> bool {
    if asked.other("vm", full).is_some() || asked.other("vm", short).is_some() {
        return true;
    }
    if let Some(programs) = app_programs {
        let entry = programs.get(full).or_else(|| programs.get(short));
        if entry.and_then(|v| v.get("type")).and_then(Value::as_str)
            == Some("ninelives:vm/create@1")
        {
            return true;
        }
    }
    false
}
