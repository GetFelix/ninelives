//! Access: the tenant's roles, who holds them, what you can do and why not,
//! and how sign-in works (decision 0016). Roles are Felix roles; this page
//! reads them and previews changes, and Felix decides.

use dioxus::prelude::*;

use super::PageHead;
use crate::access::{self, Act, Source};
use crate::teams::{self, Session};
use crate::ui::{Panel, Scroll};

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Roles,
    Holders,
    Mine,
    SignIn,
}

const TABS: [(Tab, &str); 4] = [
    (Tab::Roles, "Roles"),
    (Tab::Holders, "Who has them"),
    (Tab::Mine, "Your access"),
    (Tab::SignIn, "Sign-in"),
];

/// What a person might want to do, for the "Your access" checklist.
fn checklist() -> Vec<(&'static str, Act)> {
    let w = || "worker-1".to_string();
    vec![
        ("See workloads, records and requests", Act::Watch),
        ("Submit work on Run", Act::Submit),
        ("Stop a workload", Act::Stop),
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

#[component]
pub(crate) fn Access() -> Element {
    let session = use_context::<Signal<Session>>();
    let mut tab = use_signal(|| Tab::Roles);
    let mut apply = use_signal(|| None::<&'static str>);

    let s = session.read().clone();
    let scope = s.scope();
    let templates = access::templates(&scope);
    let assignments = teams::assignments();
    let can_view = s.may(&Act::ViewRoles);
    let can_edit = s.may(&Act::EditRoles);
    let can_assign = s.may(&Act::Assign);
    let current = if can_view.is_err() && matches!(tab(), Tab::Roles | Tab::Holders) {
        Tab::Mine
    } else {
        tab()
    };

    rsx! {
        PageHead {
            title: "Access".to_string(),
            lede: format!(
                "Who can do what in {}. Roles are Felix roles and people come from your identity provider; mission control shows them and previews changes, and Felix decides.",
                s.tenant,
            ),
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
                            dd { class: "mono xs", "https://mc.example/callback, http://127.0.0.1/callback (desktop)" }
                        }
                    }
                    Panel { title: "Your session".to_string(), meta: "nothing kept on a server".to_string(),
                        dl { class: "kv",
                            dt { "Exchange" }
                            dd { "IdP token for a Felix token at the control plane, narrowed to what these pages use" }
                            dt { "Web" }
                            dd { "tokens in memory only; a reload signs in again through the IdP's session" }
                            dt { "Desktop, phone" }
                            dd { "refresh token in the platform's key store" }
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
