//! The desktop app's first screen: one field for each setting `fx` takes, and
//! a check that says beside the field what is wrong with it.
//!
//! The settings name files. What the token and key files hold is never shown,
//! kept or logged. The web build shows this screen only to the page check, at
//! `?state=connect`, and its check does nothing: it has no network client (I2).

use dioxus::core::Task;
use dioxus::prelude::*;

use crate::feed::{Feed, Place};
use crate::{LOGO_DARK, LOGO_LIGHT};

/// One setting as the form shows it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Field {
    /// The variable `fx` and this app read it from.
    pub(crate) var: &'static str,
    pub(crate) label: &'static str,
    pub(crate) hint: &'static str,
    pub(crate) required: bool,
}

const fn field(
    var: &'static str,
    label: &'static str,
    hint: &'static str,
    required: bool,
) -> Field {
    Field {
        var,
        label,
        hint,
        required,
    }
}

/// The settings, in `fx`'s order. A test in the desktop build holds them to
/// the reader's.
pub(crate) const FIELDS: [Field; 9] = [
    field(
        "FX_BROKERS",
        "Brokers",
        "Felix brokers as host:port, with commas between them.",
        true,
    ),
    field(
        "FX_SERVER_NAME",
        "Server name",
        "The name in the brokers' certificate.",
        true,
    ),
    field("FX_TENANT", "Tenant", "The Felix tenant to read.", true),
    field(
        "FX_NAMESPACE",
        "Namespace",
        "The namespace programs run in. Left empty, it is default.",
        false,
    ),
    field(
        "FX_TOKEN_FILE",
        "Token file",
        "Path to your Felix token. Only you may be able to read the file.",
        true,
    ),
    field(
        "FX_CA_FILE",
        "CA file",
        "Path to the certificate that signed the brokers'.",
        true,
    ),
    field(
        "FX_CERT_FILE",
        "Client certificate file",
        "Path to your certificate, if the brokers ask for one.",
        false,
    ),
    field(
        "FX_KEY_FILE",
        "Client key file",
        "Path to that certificate's key. Only you may be able to read the file.",
        false,
    ),
    field(
        "FX_TIMEOUT_SECS",
        "Timeout",
        "Seconds to wait for an answer, 1 to 3600. Left empty, it is 30.",
        false,
    ),
];

/// How the check stands.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Check {
    /// Not run since the settings last changed.
    Ready,
    Running,
    /// What is wrong, by the setting's variable.
    Failed(Vec<(&'static str, String)>),
    /// It read from the cluster. `said` is as whom, and what went wrong with
    /// keeping the settings if they were not `kept`.
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Passed {
        said: String,
        kept: bool,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Form {
    /// In the order of [`FIELDS`].
    pub(crate) values: Vec<String>,
    pub(crate) check: Check,
    /// Check at once, without a press.
    pub(crate) begin: bool,
    /// Fixed answers for the page check.
    pub(crate) sample: bool,
}

impl Form {
    /// A form with what `get` gives for each variable.
    pub(crate) fn of(get: impl Fn(&str) -> Option<String>) -> Form {
        Form {
            values: FIELDS
                .iter()
                .map(|f| get(f.var).unwrap_or_default())
                .collect(),
            check: Check::Ready,
            begin: false,
            sample: false,
        }
    }

    /// The value for a variable, `None` when it is empty.
    #[cfg_attr(not(any(test, all(feature = "desktop", unix))), allow(dead_code))]
    pub(crate) fn get(&self, var: &str) -> Option<String> {
        FIELDS
            .iter()
            .zip(&self.values)
            .find(|(f, _)| f.var == var)
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    /// The cluster these settings name.
    pub(crate) fn place(&self) -> Place {
        let get = |var| self.get(var).unwrap_or_default();
        Place::Cluster {
            name: get("FX_SERVER_NAME"),
            tenant: get("FX_TENANT"),
            namespace: self
                .get("FX_NAMESPACE")
                .unwrap_or_else(|| "default".to_string()),
        }
    }

    /// What is wrong with a variable.
    fn fault(&self, var: &str) -> Option<&str> {
        match &self.check {
            Check::Failed(all) => all.iter().find(|(v, _)| *v == var).map(|(_, why)| &**why),
            _ => None,
        }
    }

    /// Every required setting has a value.
    #[cfg_attr(not(any(test, all(feature = "desktop", unix))), allow(dead_code))]
    pub(crate) fn complete(&self) -> bool {
        FIELDS
            .iter()
            .filter(|f| f.required)
            .all(|f| self.get(f.var).is_some())
    }

    #[cfg_attr(all(feature = "desktop", unix), allow(dead_code))]
    fn sample() -> Form {
        let mut form = Form::of(|var| {
            Some(
                match var {
                    "FX_BROKERS" => "10.0.0.11:7443, 10.0.0.12:7443",
                    "FX_SERVER_NAME" => "brokers.lab-west",
                    "FX_TENANT" => "getfelix",
                    "FX_TOKEN_FILE" => "/home/sam/felix/token",
                    _ => return None,
                }
                .to_string(),
            )
        });
        form.sample = true;
        form.check = Check::Failed(vec![
            (
                "FX_TOKEN_FILE",
                "/home/sam/felix/token can be read or written by others; chmod 600 it".to_string(),
            ),
            ("FX_CA_FILE", "This is required.".to_string()),
        ]);
        form
    }
}

/// Whether this build can connect to a cluster.
pub(crate) const CONNECTS: bool = cfg!(all(feature = "desktop", unix));

/// The first screen, while it is open, and as it was left.
#[derive(Clone, Copy)]
pub(crate) struct First {
    pub(crate) open: Signal<Option<Form>>,
    pub(crate) last: Signal<Option<Form>>,
    /// The cluster the console is open on, `None` for the sample.
    pub(crate) cluster: Signal<Option<Form>>,
}

/// On to the console, on the cluster the form names or on the sample.
pub(crate) fn leave(mut form: Form, on_sample: bool) {
    let First {
        mut open,
        mut last,
        mut cluster,
    } = consume_context();
    // The check ends with the screen.
    if form.check == Check::Running {
        form.check = Check::Ready;
    }
    form.begin = false;
    cluster.set((!on_sample).then(|| form.clone()));
    last.set(Some(form));
    open.set(None);
}

/// Back to the first screen from the console, as it was left.
pub(crate) fn again() {
    let First { mut open, last, .. } = consume_context();
    let form = last.peek().clone();
    open.set(form);
}

/// The first screen, or `None` to open the console at once.
#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn first() -> Option<Form> {
    (crate::page::asked_state().as_deref() == Some("connect")).then(Form::sample)
}

/// The first screen, with the settings from the environment or the last check
/// that passed.
#[cfg(all(feature = "desktop", unix))]
pub(crate) fn first() -> Option<Form> {
    Some(crate::live::settings())
}

#[cfg(not(all(feature = "desktop", unix)))]
async fn run(form: Form) -> Check {
    form.check
}

#[cfg(all(feature = "desktop", unix))]
async fn run(form: Form) -> Check {
    crate::live::check(&form).await
}

/// A feed that follows the cluster a form names.
#[cfg(all(feature = "desktop", unix))]
pub(crate) fn follow(form: Form) -> Feed {
    let feed = Feed {
        reads_up_to: Some(ninelives_reader::formats::NEWEST),
        ..Feed::unread()
    };
    crate::follow::begin(form, feed);
    feed
}

/// A local cluster configuration discovered on the host (desktop build only).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct DiscoveredCluster {
    pub(crate) title: String,
    pub(crate) badge: String,
    pub(crate) ready: bool,
    pub(crate) source: String,
    pub(crate) summary: String,
    pub(crate) form: Form,
}

#[cfg(all(feature = "desktop", unix))]
fn discover() -> Vec<DiscoveredCluster> {
    crate::live::discover_clusters()
}

#[cfg(not(all(feature = "desktop", unix)))]
fn discover() -> Vec<DiscoveredCluster> {
    Vec::new()
}

/// Never called: only the desktop build's check can pass.
#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn follow(_: Form) -> Feed {
    Feed::unread()
}

#[component]
pub(crate) fn Connect(form: Form) -> Element {
    let discovered = use_hook(discover);
    let has_discovered = !discovered.is_empty();
    let initial_manual_open = !has_discovered || matches!(form.check, Check::Failed(_));
    let mut form = use_signal(|| form);
    let mut form_rev = use_signal(|| 0u32);
    let mut manual_open = use_signal(|| initial_manual_open);
    let mut task = use_signal(|| None::<Task>);
    let mut stop = move || {
        if let Some(t) = task.write().take() {
            t.cancel();
        }
    };
    let mut begin = move || {
        stop();
        let asked = form.peek().clone();
        form.write().check = Check::Running;
        let running = spawn(async move {
            let answer = run(asked).await;
            // Nothing more to say, so straight on to the cluster.
            let on = matches!(answer, Check::Passed { kept: true, .. });
            if matches!(answer, Check::Failed(_)) {
                manual_open.set(true);
            }
            form.write().check = answer;
            if on {
                let passed = form.peek().clone();
                leave(passed, false);
            }
        });
        task.set(Some(running));
    };
    use_hook(|| {
        crate::page::name("Connect to a cluster");
        let now = form.peek().begin;
        if now {
            begin();
        }
    });
    let f = form.read();
    let running = f.check == Check::Running;
    let rev = form_rev();
    rsx! {
        main { class: "connect",
            img { class: "logo logo-dark", src: LOGO_DARK, alt: "NineLives" }
            img { class: "logo logo-light", src: LOGO_LIGHT, alt: "NineLives" }
            h1 { "Connect to a cluster" }
            if f.sample {
                p { span { class: "chip new", "Sample data" } }
            }
            p {
                "Mission control reads the cluster as you, with your own Felix token. These are the settings fx uses. The app keeps the paths, and never what is in the token or key file."
            }
            if has_discovered {
                div { class: "connect-discovered-list",
                    for cluster in discovered.iter() {
                        {
                            let target_form = cluster.form.clone();
                            rsx! {
                                section {
                                    key: "{cluster.source}",
                                    class: "panel connect-discovered",
                                    "aria-label": "{cluster.title}",
                                    div { class: "connect-discovered-head",
                                        span {
                                            class: if cluster.ready { "t-dot ok" } else { "t-dot dim" },
                                            "aria-hidden": "true",
                                        }
                                        span { class: "strong", "{cluster.badge}" }
                                    }
                                    p { class: "mono xs muted", style: "margin:var(--space-1) 0 var(--space-1)", "{cluster.summary}" }
                                    p { class: "mono xs dim", style: "margin:0 0 var(--space-3)", "{cluster.source}" }
                                    div { class: "acts",
                                        button {
                                            r#type: "button",
                                            class: "btn primary",
                                            disabled: running,
                                            onclick: move |_| {
                                                stop();
                                                form.set(target_form.clone());
                                                form_rev.set(form_rev().wrapping_add(1));
                                                begin();
                                            },
                                            if running { "Connecting…" } else { "Connect to {cluster.title}" }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "btn",
                                            onclick: move |_| {
                                                let now = form.peek().clone();
                                                leave(now, true);
                                            },
                                            "Open the sample cluster"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if has_discovered {
                details {
                    class: "connect-manual",
                    open: manual_open(),
                    ontoggle: move |_| manual_open.toggle(),
                    summary { "Manual / Custom Cluster" }
                    form {
                        onsubmit: move |e| {
                            e.prevent_default();
                            begin();
                        },
                        for (i, field) in FIELDS.into_iter().enumerate() {
                            Setting {
                                key: "{rev}-{field.var}",
                                field,
                                value: f.values.get(i).cloned().unwrap_or_default(),
                                fault: f.fault(field.var).map(str::to_string),
                                onchange: move |text: String| {
                                    // The check that runs is of the old settings.
                                    stop();
                                    let mut form = form.write();
                                    if let Some(v) = form.values.get_mut(i) {
                                        *v = text;
                                    }
                                    // A fault goes when its setting changes.
                                    if let Check::Failed(all) = &mut form.check {
                                        all.retain(|(v, _)| *v != field.var);
                                    } else {
                                        form.check = Check::Ready;
                                    }
                                },
                            }
                        }
                        div { class: "acts",
                            if running {
                                button {
                                    class: "btn primary",
                                    r#type: "button",
                                    onclick: move |_| {
                                        stop();
                                        form.write().check = Check::Ready;
                                    },
                                    "Stop checking"
                                }
                            } else if matches!(f.check, Check::Passed { .. }) {
                                button {
                                    class: "btn primary",
                                    r#type: "button",
                                    onclick: move |_| {
                                        let passed = form.peek().clone();
                                        leave(passed, false);
                                    },
                                    "Open the cluster"
                                }
                            } else {
                                button { class: "btn primary", r#type: "submit", "Check the connection" }
                            }
                            button {
                                class: "btn",
                                r#type: "button",
                                onclick: move |_| {
                                    let now = form.peek().clone();
                                    leave(now, true);
                                },
                                "Open the sample cluster"
                            }
                        }
                    }
                }
            } else {
                form {
                    onsubmit: move |e| {
                        e.prevent_default();
                        begin();
                    },
                    for (i, field) in FIELDS.into_iter().enumerate() {
                        Setting {
                            key: "{rev}-{field.var}",
                            field,
                            value: f.values.get(i).cloned().unwrap_or_default(),
                            fault: f.fault(field.var).map(str::to_string),
                            onchange: move |text: String| {
                                // The check that runs is of the old settings.
                                stop();
                                let mut form = form.write();
                                if let Some(v) = form.values.get_mut(i) {
                                    *v = text;
                                }
                                // A fault goes when its setting changes.
                                if let Check::Failed(all) = &mut form.check {
                                    all.retain(|(v, _)| *v != field.var);
                                } else {
                                    form.check = Check::Ready;
                                }
                            },
                        }
                    }
                    div { class: "acts",
                        if running {
                            button {
                                class: "btn primary",
                                r#type: "button",
                                onclick: move |_| {
                                    stop();
                                    form.write().check = Check::Ready;
                                },
                                "Stop checking"
                            }
                        } else if matches!(f.check, Check::Passed { .. }) {
                            button {
                                class: "btn primary",
                                r#type: "button",
                                onclick: move |_| {
                                    let passed = form.peek().clone();
                                    leave(passed, false);
                                },
                                "Open the cluster"
                            }
                        } else {
                            button { class: "btn primary", r#type: "submit", "Check the connection" }
                        }
                        button {
                            class: "btn",
                            r#type: "button",
                            onclick: move |_| {
                                let now = form.peek().clone();
                                leave(now, true);
                            },
                            "Open the sample cluster"
                        }
                    }
                }
            }
            div { role: "status", style: "margin-top:var(--space-3)",
                match &f.check {
                    Check::Running => rsx! {
                        div { class: "callout calm", "Checking the connection…" }
                    },
                    Check::Failed(all) if !all.is_empty() => rsx! {
                        div { class: "callout",
                            span { class: "strong", "Not connected." }
                            " Look at the settings marked above."
                        }
                    },
                    Check::Passed { said, .. } => rsx! {
                        div { class: "callout calm",
                            span { class: "strong", "Connected." }
                            " {said}"
                        }
                    },
                    _ => rsx! {},
                }
            }
        }
    }
}

#[component]
fn Setting(
    field: Field,
    value: String,
    #[props(!optional)] fault: Option<String>,
    onchange: EventHandler<String>,
) -> Element {
    let Field {
        var, label, hint, ..
    } = field;
    let about = if fault.is_some() {
        format!("{var}-hint {var}-fault")
    } else {
        format!("{var}-hint")
    };
    rsx! {
        div { class: "setting",
            label { r#for: var,
                {label}
                if !field.required {
                    span { class: "muted", " (optional)" }
                }
            }
            input {
                class: "input",
                id: var,
                // Not `value`, which would undo fast typing (see the search
                // field in shell.rs).
                initial_value: value,
                spellcheck: "false",
                autocomplete: "off",
                "autocapitalize": "off",
                "aria-describedby": about,
                "aria-invalid": if fault.is_some() { "true" } else { "false" },
                "aria-required": if field.required { "true" } else { "false" },
                oninput: move |e| onchange.call(e.value()),
            }
            span { class: "hint", id: "{var}-hint", {hint} }
            if let Some(why) = &fault {
                span { class: "fault", id: "{var}-fault", "{why}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_is_complete_with_the_required_settings() {
        let mut form = Form::of(|_| None);
        assert!(!form.complete());
        for (f, v) in FIELDS.iter().zip(form.values.iter_mut()) {
            if f.required {
                *v = " x ".to_string();
            }
        }
        assert!(form.complete());
        assert_eq!(form.get("FX_TENANT").as_deref(), Some("x"));
        assert_eq!(form.get("FX_NAMESPACE"), None);
    }

    #[test]
    fn a_screen_with_a_form_starts_no_check_unless_asked() {
        assert!(!Form::of(|_| Some("x".to_string())).begin);
        assert!(!Form::sample().begin);
    }

    #[test]
    fn a_fault_is_shown_at_its_own_setting() {
        let form = Form::sample();
        assert!(form.fault("FX_TOKEN_FILE").is_some());
        assert!(form.fault("FX_CA_FILE").is_some());
        assert_eq!(form.fault("FX_BROKERS"), None);
    }
}
