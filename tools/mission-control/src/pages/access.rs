//! Access: the tenant's roles, who holds them, what you can do and why not,
//! tenant quotas, and how OIDC sign-in works (#338, decision 0016). Roles are
//! Felix roles; this page reads live RBAC policies, groupings, token grants,
//! and tenant quotas on a connected desktop cluster, and Felix decides.

use dioxus::prelude::*;

use super::PageHead;
use crate::access::{
    self, Act, Grants, LiveAccessData, LiveQuotaRow, LiveQuotasState, LiveRbacState, Scope, Source,
};
use crate::connect::{self, First, Form};
use crate::feed::{Place, short_principal, stamp};
use crate::teams::{self, LiveSession, Session};
use crate::ui::{Panel, Scroll};

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Roles,
    Holders,
    Mine,
    Quotas,
    SignIn,
}

const TABS: [(Tab, &str); 5] = [
    (Tab::Roles, "Roles"),
    (Tab::Holders, "Who has them"),
    (Tab::Mine, "Your access"),
    (Tab::Quotas, "Quotas"),
    (Tab::SignIn, "Sign-in"),
];

/// What a person might want to do, for the "Your access" checklist.
fn checklist() -> Vec<(&'static str, Act)> {
    let w = || "worker-1".to_string();
    vec![
        ("See programs, records and requests", Act::Watch),
        ("Submit work on Run", Act::Submit),
        ("Stop a program", Act::Stop),
        ("See machines (Datacenter)", Act::Datacenter),
        ("Drain a machine", Act::Drain(w())),
        ("Reboot a machine", Act::Reboot(w())),
        ("Power off a machine", Act::PowerOff(w())),
        ("See roles and who has them", Act::ViewRoles),
        ("Change a role's grants", Act::EditRoles),
        ("Give someone a role", Act::Assign),
        ("Read the control plane's audit log", Act::ControlPlaneAudit),
    ]
}

fn format_usage(used: u64, limit: Option<u64>) -> String {
    match limit {
        Some(lim) => format!("{used} / {lim}"),
        None => format!("{used} / ∞"),
    }
}

fn format_limit(limit: Option<u64>) -> String {
    match limit {
        Some(lim) => lim.to_string(),
        None => "unlimited".to_string(),
    }
}

#[component]
pub(crate) fn Access() -> Element {
    let on = use_context::<First>().cluster;
    let session = use_context::<Signal<Session>>();
    let place = use_context::<Place>();
    let cluster = on.peek().is_some();
    let tenant = place.tenant(&session.read()).to_string();

    rsx! {
        PageHead {
            title: "Access".to_string(),
            lede: format!(
                "Who can do what in {tenant}. Roles are Felix roles, groups come from your OIDC identity provider, and quotas come from system controllers; mission control shows them and Felix decides.",
            ),
        }
        if cluster {
            OnCluster {}
        } else {
            OnSample {}
        }
    }
}

#[component]
fn OnSample() -> Element {
    let session = use_context::<Signal<Session>>();
    let mut tab = use_signal(|| Tab::Roles);
    let mut apply = use_signal(|| None::<&'static str>);

    let s = session.read().clone();
    let scope = s.scope();
    let templates = access::templates(&scope);
    let assignments = teams::assignments();
    let (default_quota, quota_rows) = teams::sample_quotas();
    let can_view = s.may(&Act::ViewRoles);
    let can_edit = s.may(&Act::EditRoles);
    let can_assign = s.may(&Act::Assign);
    let current = if can_view.is_err() && matches!(tab(), Tab::Roles | Tab::Holders) {
        Tab::Mine
    } else {
        tab()
    };

    rsx! {
        nav { class: "tabbar", "aria-label": "Access",
            for (t , label) in TABS {
                a {
                    key: "{label}",
                    href: "#",
                    class: if current == t { "on" } else { "" },
                    "aria-current": if current == t { "page" } else { "false" },
                    onclick: move |e| {
                        e.prevent_default();
                        tab.set(t);
                    },
                    {label}
                }
            }
        }
        if let (Err(why), Tab::Mine) = (can_view.clone(), current) {
            if tab() != Tab::Mine {
                p { class: "callout calm", "Roles and holders are hidden: {why}. Here is what your own token allows." }
            }
        }
        match current {
            Tab::Roles => rsx! {
                div { class: "cols-even",
                    for t in templates.iter().cloned() {
                        Panel {
                            key: "{t.id}",
                            title: t.name.to_string(),
                            meta: format!("role:{}", t.id),
                            if t.is_wide() {
                                p { style: "margin-top:0",
                                    span { class: "chip warn", "Wide scope (cluster / RBAC / tenant)" }
                                }
                            }
                            p { class: "note", style: "margin-top:0", "{t.about}." }
                            p { class: "xs muted",
                                "Held by: "
                                {
                                    let holders: Vec<String> = assignments
                                        .iter()
                                        .filter(|a| a.role == t.id)
                                        .map(|a| a.holder.rsplit('#').next().unwrap_or(&a.holder).to_string())
                                        .collect();
                                    if holders.is_empty() { "nobody yet".to_string() } else { holders.join(", ") }
                                }
                            }
                            pre { class: "code", {t.policy_lines(&scope).join("\n")} }
                            div { class: "actions", style: "margin-top:var(--space-3)",
                                button {
                                    class: if can_edit.is_ok() { "btn" } else { "btn off" },
                                    disabled: can_edit.is_err(),
                                    title: can_edit.clone().err().unwrap_or_else(|| "Preview the policy lines this adds".to_string()),
                                    onclick: move |_| apply.set(Some(t.id)),
                                    "Apply to {s.tenant}…"
                                }
                                if let Err(why) = can_edit.clone() {
                                    span { class: "xs muted", "{why}" }
                                }
                            }
                            if apply() == Some(t.id) {
                                div { class: "tile", style: "margin-top:var(--space-3)",
                                    p { class: "label", "Would send to Felix's RBAC API" }
                                    pre { class: "code",
                                        {t.policy_lines(&scope).iter().map(|l| format!("+ {l}")).collect::<Vec<_>>().join("\n")}
                                    }
                                    div { class: "actions",
                                        button {
                                            class: "btn off",
                                            disabled: true,
                                            title: "Sending is off in this build",
                                            "Send"
                                        }
                                        button { class: "btn", onclick: move |_| apply.set(None), "Close" }
                                        span { class: "xs muted", "Felix refuses any line outside your own scope." }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            Tab::Holders => rsx! {
                Panel {
                    title: "Admission's grant names".to_string(),
                    meta: "base policy; enabled plugins add their own".to_string(),
                    p { class: "note", style: "margin-top:0",
                        "These are checked by admission, not Felix. Enabling a plugin adds its names (such as vm.create) but gives them to nobody; add them to a role here."
                    }
                    div { class: "actions",
                        for name in access::ADMISSION_BASE {
                            span { key: "{name}", class: "chip new mono", "{name}" }
                        }
                    }
                }
                Panel {
                    title: "Who has each role".to_string(),
                    meta: format!("groups from {}", teams::ISSUER),
                    Scroll { label: "Who has each role",
                        table { class: "table dense",
                            thead {
                                tr {
                                    th { "Holder" }
                                    th { "Role" }
                                    th { class: "num", "Members" }
                                    th { "Since" }
                                    th { class: "opt", "Felix grouping" }
                                }
                            }
                            tbody {
                                for a in assignments.iter() {
                                    tr { key: "{a.holder}{a.role}",
                                        td { class: "strong",
                                            {a.holder.rsplit('#').next().unwrap_or(&a.holder).to_string()}
                                            if a.holder.starts_with("group:") {
                                                span { class: "chip", style: "margin-left:var(--space-2)", "group" }
                                            }
                                        }
                                        td { "{a.role}" }
                                        td { class: "num", "{a.members}" }
                                        td { class: "muted", "{a.added}" }
                                        td { class: "mono xs muted opt", {a.grouping(&s.tenant)} }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "actions", style: "margin-top:var(--space-3)",
                        button {
                            class: if can_assign.is_ok() { "btn" } else { "btn off" },
                            disabled: can_assign.is_err(),
                            title: can_assign.clone().err().unwrap_or_else(|| "Give a group or person a role".to_string()),
                            "Give a role…"
                        }
                        span { class: "xs muted",
                            "Members are counted by your identity provider. Felix names each group with its issuer, so another provider cannot claim these groups."
                        }
                    }
                }
            },
            Tab::Mine => rsx! {
                div { class: "cols",
                    Panel { title: "What you can do".to_string(), meta: format!("as {} in {}", s.role, s.tenant),
                        Scroll { label: "What you can do",
                            table { class: "table dense wraps",
                                tbody {
                                    for (label , act) in checklist() {
                                        tr { key: "{label}",
                                            td { "{label}" }
                                            td {
                                                match s.may(&act) {
                                                    Ok(()) => rsx! {
                                                        span { class: "chip ok", "yes" }
                                                    },
                                                    Err(why) => rsx! {
                                                        span { class: "chip", "no" }
                                                        span { class: "xs muted", " {why}" }
                                                    },
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Panel { title: "Your grants".to_string(), meta: "from your token and admission".to_string(),
                        ul { class: "plain",
                            for g in s.grants().all().iter() {
                                li { key: "{g}",
                                    span { class: if g.source == Source::Felix { "chip" } else { "chip new" }, "{g.source.name()}" }
                                    span { class: "mono xs", style: "overflow-wrap:anywhere", " {g}" }
                                }
                            }
                        }
                        p { class: "note",
                            "Greying out a button is a courtesy. Felix, admission and the issuer refuse the request on their own."
                        }
                    }
                }
            },
            Tab::Quotas => rsx! {
                QuotaPanels {
                    default_row: Some(default_quota),
                    rows: quota_rows,
                    whole: true,
                    tenant: s.tenant.clone(),
                }
            },
            Tab::SignIn => rsx! {
                div { class: "cols-even",
                    Panel { title: "Identity provider".to_string(), meta: "trusted by the tenant in Felix".to_string(),
                        dl { class: "kv",
                            dt { "Issuer" }
                            dd { class: "mono", "{teams::ISSUER}" }
                            dt { "Groups claim" }
                            dd { class: "mono", "groups" }
                            dt { "Group names in Felix" }
                            dd { class: "mono xs", "group:{teams::ISSUER}#<name>" }
                            dt { "Mission control's client" }
                            dd { "public client, authorization code with PKCE (S256), no secret" }
                            dt { "Redirects" }
                            dd { class: "mono xs", "http://127.0.0.1:<port>/cb (desktop loopback)" }
                        }
                    }
                    Panel { title: "Your session".to_string(), meta: "nothing kept on a server".to_string(),
                        dl { class: "kv",
                            dt { "Exchange" }
                            dd { "IdP token for a Felix token at the control plane, narrowed to what these pages use" }
                            dt { "Web" }
                            dd { "sample data only; no network client (I2)" }
                            dt { "Desktop" }
                            dd { "short-lived broker token in 0600 file; ID and refresh tokens never touch disk (I6)" }
                            dt { "Tenants" }
                            dd { "one token per tenant; switching exchanges again and drops the old one" }
                            dt { "Second factor" }
                            dd { "your identity provider's" }
                        }
                    }
                }
            },
        }
    }
}

#[component]
fn OnCluster() -> Element {
    let on = use_context::<First>().cluster;
    let session = use_context::<Signal<Session>>();
    let mut tab = use_signal(|| Tab::Roles);
    let mut reading = use_signal(|| true);

    let live_session = session.read().live.clone();
    let mut found = use_resource(move || {
        let form = on();
        let live = live_session.clone();
        async move {
            let data = read_live(form, live).await;
            reading.set(false);
            data
        }
    });

    let known = found.read();
    let current = tab();

    rsx! {
        div { class: "actions", style: "margin:0 0 var(--space-4);align-items:center",
            button {
                class: "btn",
                disabled: reading(),
                onclick: move |_| {
                    reading.set(true);
                    found.restart();
                },
                "Read again"
            }
            span { class: "muted xs", role: "status",
                if reading() {
                    "Reading live RBAC, token grants and tenant quotas…"
                }
            }
        }
        nav { class: "tabbar", "aria-label": "Access",
            for (t , label) in TABS {
                a {
                    key: "{label}",
                    href: "#",
                    class: if current == t { "on" } else { "" },
                    "aria-current": if current == t { "page" } else { "false" },
                    onclick: move |e| {
                        e.prevent_default();
                        tab.set(t);
                    },
                    {label}
                }
            }
        }
        match &*known {
            None => rsx! {
                p { class: "callout calm", role: "status", "Reading live access data from the cluster…" }
            },
            Some(Err(why)) => rsx! {
                p { class: "callout", role: "status", "{why}" }
            },
            Some(Ok(data)) => rsx! {
                LiveAccessView { data: data.clone(), current }
            },
        }
    }
}

#[component]
fn LiveAccessView(data: LiveAccessData, current: Tab) -> Element {
    let scope = Scope {
        tenant: data.tenant.clone(),
        felixd_ns: "felixd".to_string(),
    };
    let live_grants = Grants::new(data.grants.clone());
    let templates = access::templates(&scope);
    let who_label = data
        .email
        .as_deref()
        .or(data.display_name.as_deref())
        .map(str::to_string)
        .or_else(|| data.principal_id.as_deref().map(short_principal))
        .unwrap_or_else(|| "active token".to_string());

    match current {
        Tab::Roles => rsx! {
            match &data.rbac {
                LiveRbacState::NotConfigured => rsx! {
                    p { class: "callout calm",
                        "Control plane address is not set (FX_CONTROL_PLANE). Sign in with OIDC or set FX_CONTROL_PLANE to read live Felix RBAC policies and role assignments."
                    }
                },
                LiveRbacState::Refused(why) => rsx! {
                    p { class: "callout calm",
                        "Live RBAC policies are hidden: {why} Check the Your access tab to see what your own token allows."
                    }
                },
                LiveRbacState::Failed(why) => rsx! {
                    p { class: "callout", "Could not read live RBAC policies: {why}" }
                },
                LiveRbacState::Ready { roles, .. } => rsx! {
                    if roles.is_empty() {
                        p { class: "callout calm", "No RBAC policies returned for tenant {data.tenant} yet." }
                    } else {
                        div { class: "cols-even",
                            for role in roles.iter() {
                                Panel {
                                    key: "{role.role}",
                                    title: role.short_name.clone(),
                                    meta: role.role.clone(),
                                    if role.wide {
                                        p { style: "margin-top:0",
                                            span { class: "chip warn", "Wide scope (cluster / RBAC / tenant)" }
                                        }
                                    }
                                    p { class: "xs muted",
                                        "Held by: "
                                        if role.holders.is_empty() {
                                            "nobody assigned yet"
                                        } else {
                                            {role.holders.iter().map(|h| {
                                                if let Some(group) = h.rsplit_once('#').map(|(_, g)| g) {
                                                    format!("group:{group}")
                                                } else {
                                                    short_principal(h)
                                                }
                                            }).collect::<Vec<_>>().join(", ")}
                                        }
                                    }
                                    if role.policy_lines.is_empty() {
                                        p { class: "xs muted", "No policy lines attached." }
                                    } else {
                                        pre { class: "code", {role.policy_lines.join("\n")} }
                                    }
                                }
                            }
                        }
                    }
                },
            }
            Panel {
                title: "NineLives role templates".to_string(),
                meta: format!("reference policy lines for {}", data.tenant),
                p { class: "note", style: "margin-top:0",
                    "Templates are ordinary Felix policy lines you can apply with fx grant or the Felix RBAC API."
                }
                div { class: "cols-even",
                    for t in templates.iter() {
                        div { key: "{t.id}", class: "tile",
                            p { class: "label", "{t.name} (role:{t.id})" }
                            p { class: "xs muted", style: "margin-top:0", "{t.about}." }
                            pre { class: "code", {t.policy_lines(&scope).join("\n")} }
                        }
                    }
                }
            }
        },
        Tab::Holders => rsx! {
            Panel {
                title: "Admission's grant names".to_string(),
                meta: "base policy; enabled plugins add their own".to_string(),
                p { class: "note", style: "margin-top:0",
                    "Admission checks these grants by principal after a person signs in; IdP groups map to Felix and felixd roles."
                }
                div { class: "actions",
                    for name in access::ADMISSION_BASE {
                        span { key: "{name}", class: "chip new mono", "{name}" }
                    }
                }
            }
            match &data.rbac {
                LiveRbacState::NotConfigured => rsx! {
                    p { class: "callout calm",
                        "Set FX_CONTROL_PLANE or sign in with OIDC to list live group mappings and principal role assignments."
                    }
                },
                LiveRbacState::Refused(why) => rsx! {
                    p { class: "callout calm", "Live role holders are hidden: {why}" }
                },
                LiveRbacState::Failed(why) => rsx! {
                    p { class: "callout", "Could not read live role holders: {why}" }
                },
                LiveRbacState::Ready { group_mappings, principal_assignments, issuers, .. } => rsx! {
                    Panel {
                        title: "IdP group mappings".to_string(),
                        meta: if issuers.is_empty() {
                            "no IdP groups mapped yet".to_string()
                        } else {
                            format!("{} issuer(s)", issuers.len())
                        },
                        if group_mappings.is_empty() {
                            p { class: "note", "No IdP groups are mapped to Felix roles in {data.tenant} yet." }
                        } else {
                            Scroll { label: "IdP group mappings",
                                table { class: "table dense",
                                    thead {
                                        tr {
                                            th { "Group" }
                                            th { "Issuer" }
                                            th { "Role" }
                                            th { class: "opt", "Felix grouping" }
                                        }
                                    }
                                    tbody {
                                        for m in group_mappings.iter() {
                                            tr { key: "{m.raw_holder}{m.role}",
                                                td { class: "strong",
                                                    "{m.group}"
                                                    span { class: "chip", style: "margin-left:var(--space-2)", "group" }
                                                    if m.wide {
                                                        span { class: "chip warn", style: "margin-left:var(--space-2)", "wide" }
                                                    }
                                                }
                                                td { class: "mono xs muted", style: "overflow-wrap:anywhere", "{m.issuer}" }
                                                td { class: "mono xs", "{m.role}" }
                                                td { class: "mono xs muted opt", style: "overflow-wrap:anywhere", "{m.grouping_line}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Panel {
                        title: "Direct principal assignments".to_string(),
                        meta: format!("{} assignment(s)", principal_assignments.len()),
                        if principal_assignments.is_empty() {
                            p { class: "note", "No direct principal assignments in {data.tenant}." }
                        } else {
                            Scroll { label: "Direct principal assignments",
                                table { class: "table dense",
                                    thead {
                                        tr {
                                            th { "Principal" }
                                            th { "Role" }
                                            th { class: "opt", "Felix grouping" }
                                        }
                                    }
                                    tbody {
                                        for a in principal_assignments.iter() {
                                            tr { key: "{a.principal}{a.role}",
                                                td { class: "mono xs strong", title: "{a.principal}",
                                                    {short_principal(&a.principal)}
                                                    if a.wide {
                                                        span { class: "chip warn", style: "margin-left:var(--space-2)", "wide" }
                                                    }
                                                }
                                                td { class: "mono xs", "{a.role}" }
                                                td { class: "mono xs muted opt", style: "overflow-wrap:anywhere", "{a.grouping_line}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            }
        },
        Tab::Mine => rsx! {
            div { class: "cols",
                Panel {
                    title: "What you can do".to_string(),
                    meta: format!("as {who_label} in {}", data.tenant),
                    Scroll { label: "What you can do",
                        table { class: "table dense wraps",
                            tbody {
                                for (label , act) in checklist() {
                                    tr { key: "{label}",
                                        td { "{label}" }
                                        td {
                                            match live_grants.check(&act.needs(&scope)) {
                                                Ok(()) => rsx! {
                                                    span { class: "chip ok", "yes" }
                                                },
                                                Err(need) => rsx! {
                                                    span { class: "chip", "no" }
                                                    span { class: "xs muted", " Needs {need}" }
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Panel {
                    title: "Your live token grants".to_string(),
                    meta: format!("{} grant(s) in token perms", data.grants.len()),
                    if data.grants.is_empty() {
                        p { class: "note",
                            "No Felix grants were decoded from the active token's perms claim. Felix still enforces the token's server-side grants."
                        }
                    } else {
                        ul { class: "plain",
                            for g in data.grants.iter() {
                                li { key: "{g}",
                                    span { class: if g.source == Source::Felix { "chip" } else { "chip new" }, "{g.source.name()}" }
                                    span { class: "mono xs", style: "overflow-wrap:anywhere", " {g}" }
                                }
                            }
                        }
                    }
                    p { class: "note",
                        "Every check that counts happens on Felix, admission and the issuer."
                    }
                }
            }
        },
        Tab::Quotas => rsx! {
            match &data.quotas {
                LiveQuotasState::Refused(why) => rsx! {
                    p { class: "callout calm", "Live tenant quotas could not be read: {why}" }
                },
                LiveQuotasState::Failed(why) => rsx! {
                    p { class: "callout", "Reading live tenant quotas failed: {why}" }
                },
                LiveQuotasState::Ready { default_row, rows, whole } => rsx! {
                    QuotaPanels {
                        default_row: default_row.clone(),
                        rows: rows.clone(),
                        whole: *whole,
                        tenant: data.tenant.clone(),
                    }
                },
            }
        },
        Tab::SignIn => rsx! {
            div { class: "cols-even",
                Panel {
                    title: "Active identity".to_string(),
                    meta: format!("tenant {}", data.tenant),
                    dl { class: "kv",
                        dt { "Signed in as" }
                        dd { class: "strong", "{who_label}" }
                        if let Some(pid) = &data.principal_id {
                            dt { "Felix principal" }
                            dd { class: "mono xs", style: "overflow-wrap:anywhere", "{pid}" }
                        }
                        dt { "Issuer" }
                        dd { class: "mono xs", style: "overflow-wrap:anywhere",
                            {data.issuer.as_deref().unwrap_or("token file (no OIDC issuer)")}
                        }
                        dt { "IdP groups" }
                        dd {
                            if data.groups.is_empty() {
                                span { class: "muted", "none in token" }
                            } else {
                                for g in data.groups.iter() {
                                    span { key: "{g}", class: "chip", style: "margin-right:var(--space-1)", "{g}" }
                                }
                            }
                        }
                        if let Some(exp) = data.token_exp {
                            dt { "Token expires" }
                            dd { class: "mono xs", {stamp(exp.saturating_mul(1_000))} }
                        }
                    }
                    div { class: "actions", style: "margin-top:var(--space-3)",
                        button {
                            class: "btn",
                            r#type: "button",
                            onclick: move |_| connect::again(),
                            "Switch cluster or sign in with OIDC…"
                        }
                    }
                }
                Panel {
                    title: "Control plane & OIDC flow".to_string(),
                    meta: "public client · PKCE S256".to_string(),
                    dl { class: "kv",
                        dt { "Control plane" }
                        dd { class: "mono xs", style: "overflow-wrap:anywhere",
                            {data.control_plane.as_deref().unwrap_or("not configured (set FX_CONTROL_PLANE)")}
                        }
                        dt { "Callback" }
                        dd { class: "mono xs", "http://127.0.0.1:<ephemeral>/cb" }
                        dt { "Token hygiene" }
                        dd { "ID tokens and refresh tokens are never written to disk (I6); broker token stored 0600" }
                        dt { "Second factor" }
                        dd { "enforced by your identity provider" }
                    }
                }
            }
        },
    }
}

#[component]
fn QuotaPanels(
    default_row: Option<LiveQuotaRow>,
    rows: Vec<LiveQuotaRow>,
    whole: bool,
    tenant: String,
) -> Element {
    rsx! {
        if !whole {
            p { class: "callout calm",
                "One of the quota controller streams was trimmed before this read; principals whose resources have not changed recently may be omitted."
            }
        }
        Panel {
            title: "Default quota (everyone)".to_string(),
            meta: format!("system controllers in {tenant}"),
            if let Some(def) = default_row {
                dl { class: "kv",
                    dt { "VMs" }
                    dd { class: "mono", {format_limit(def.vms_limit)} }
                    dt { "vCPUs" }
                    dd { class: "mono", {format_limit(def.vcpus_limit)} }
                    dt { "Memory (MiB)" }
                    dd { class: "mono", {format_limit(def.memory_mib_limit)} }
                    dt { "Volumes" }
                    dd { class: "mono", {format_limit(def.volumes_limit)} }
                    dt { "Storage (GiB)" }
                    dd { class: "mono", {format_limit(def.volumes_gib_limit)} }
                    dt { "Networks" }
                    dd { class: "mono", {format_limit(def.networks_limit)} }
                }
            } else {
                p { class: "note", style: "margin-top:0",
                    "No default quota (quota/everyone) is set yet; workloads without a per-principal quota are unrestricted."
                }
            }
        }
        Panel {
            title: "Principal usage and quotas".to_string(),
            meta: "from vm-placement and ipam".to_string(),
            if rows.is_empty() {
                p { class: "note", style: "margin-top:0", "No principal usage or custom quotas recorded yet." }
            } else {
                Scroll { label: "Principal usage and quotas",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Principal" }
                                th { "Policy" }
                                th { class: "num", "VMs" }
                                th { class: "num", "vCPUs" }
                                th { class: "num", "Memory MiB" }
                                th { class: "num", "Volumes" }
                                th { class: "num", "Storage GiB" }
                                th { class: "num", "Networks" }
                            }
                        }
                        tbody {
                            for row in rows.iter() {
                                tr { key: "{row.principal}",
                                    td { class: "mono xs strong", title: "{row.principal}",
                                        {short_principal(&row.principal)}
                                    }
                                    td {
                                        if row.custom {
                                            span { class: "chip new", "custom" }
                                        } else {
                                            span { class: "chip", "default" }
                                        }
                                    }
                                    td { class: "num mono xs", {format_usage(row.vms_used, row.vms_limit)} }
                                    td { class: "num mono xs", {format_usage(row.vcpus_used, row.vcpus_limit)} }
                                    td { class: "num mono xs", {format_usage(row.memory_mib_used, row.memory_mib_limit)} }
                                    td { class: "num mono xs", {format_usage(row.volumes_used, row.volumes_limit)} }
                                    td { class: "num mono xs", {format_usage(row.volumes_gib_used, row.volumes_gib_limit)} }
                                    td { class: "num mono xs", {format_usage(row.networks_used, row.networks_limit)} }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Reads live RBAC, token grants, and quotas on desktop (I2: web build never calls network I/O).
async fn read_live(on: Option<Form>, live: Option<LiveSession>) -> Result<LiveAccessData, String> {
    match on {
        #[cfg(all(feature = "desktop", unix))]
        Some(form) => Ok(crate::accessing::read_access(&form, live.as_ref()).await),
        _ => {
            let _ = live;
            Err("Only the desktop app reads live access data from a cluster.".to_string())
        }
    }
}
