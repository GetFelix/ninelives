//! What the pages of a cluster's volumes, virtual machines and networks have in
//! common.

use dioxus::prelude::*;

use crate::Route;
use crate::data::thousands;
use crate::feed::{Host, Place, Read};
use crate::volumes::kept::NAMESPACE;

/// The machines, as they were last read.
#[derive(Default)]
pub(super) struct Machines {
    /// They were read. Until then nothing is known of any.
    pub(super) read: bool,
    all: Vec<String>,
    /// Those that do not report.
    pub(super) down: Vec<String>,
}

impl Machines {
    pub(super) fn of(read: &Read<Vec<Host>>) -> Machines {
        let Some(hosts) = read.value() else {
            return Machines::default();
        };
        let lost = hosts.iter().filter(|m| m.lost);
        Machines {
            read: true,
            all: hosts.iter().map(|m| m.id.clone()).collect(),
            down: lost.map(|m| m.id.clone()).collect(),
        }
    }

    /// Whether the machines were read and `host` is not one of them, which
    /// does not say that it is down.
    pub(super) fn unlisted(&self, host: Option<&str>) -> bool {
        self.read && !self.lists(host)
    }

    /// Whether `host` is none, or one of the machines that were read.
    pub(super) fn lists(&self, host: Option<&str>) -> bool {
        host.is_none_or(|host| self.all.iter().any(|id| id == host))
    }
}

/// A length in the largest unit that gives it in full.
pub(super) fn size(bytes: u64) -> String {
    for (unit, name) in [(1 << 30, "GiB"), (1 << 20, "MiB")] {
        if bytes >= unit && bytes.is_multiple_of(unit) {
            let n = bytes.checked_div(unit).unwrap_or(0);
            return format!("{} {name}", thousands(n));
        }
    }
    format!("{} bytes", thousands(bytes))
}

/// Whether Why finds a decision about one of these. It reads the namespace
/// connected to, and in another one the same offset is another decision.
fn why_reads(place: &Place) -> bool {
    matches!(place, Place::Cluster { namespace, .. } if namespace == NAMESPACE)
}

/// A record that led to this, as a link to Why where Why reads it.
#[component]
pub(super) fn Led(from: String) -> Element {
    let reads = why_reads(&use_context::<Place>());
    rsx! {
        span { class: "mono",
            if reads {
                Link { to: Route::Why { from: from.clone() }, "{from}" }
            } else {
                "{from} in {NAMESPACE}"
            }
        }
    }
}

/// How to follow the same record in a terminal, where Why does not read it.
#[component]
pub(super) fn WhyByFx(from: String) -> Element {
    if why_reads(&use_context::<Place>()) {
        return rsx! {};
    }
    let cmd = format!("fx why {from} --namespace {NAMESPACE}");
    rsx! {
        p { class: "note",
            "In a terminal, this follows the decision that made it: "
            span { class: "fx-inline",
                code { class: "mono", "{cmd}" }
                crate::copy::CopyButton {
                    text: cmd,
                    compact: true,
                    aria_label: Some("Copy fx why command".to_string()),
                }
            }
        }
    }
}

/// A link to the machine something is on, or a word that it is kept on two or
/// on a storage box.
#[component]
pub(super) fn OnMachine(
    #[props(!optional)] host: Option<String>,
    #[props(default)] twice: bool,
    storage: Option<String>,
    unlisted: bool,
) -> Element {
    if twice {
        return rsx! { "two machines" };
    }
    let Some(host) = host else {
        if let Some(storage) = storage {
            return rsx! { "none, it is on {storage}" };
        }
        return rsx! {
            span { class: "muted", "none yet" }
        };
    };
    rsx! {
        Link { class: "mono", to: Route::Node { id: host.clone() }, "{host}" }
        if let Some(storage) = storage {
            ", on {storage}"
        }
        if unlisted {
            span { class: "muted", " (not listed)" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_is_given_in_full() {
        assert_eq!(size(200 << 30), "200 GiB");
        assert_eq!(size(3 << 29), "1,536 MiB");
        assert_eq!(size((1 << 30) + 1), "1,073,741,825 bytes");
        assert_eq!(size(0), "0 bytes");
    }

    #[test]
    fn a_decision_leads_to_why_only_where_why_reads_it() {
        let on = |namespace: &str| Place::Cluster {
            name: "lab".to_string(),
            tenant: "acme".to_string(),
            namespace: namespace.to_string(),
        };
        assert!(why_reads(&on(NAMESPACE)));
        assert!(!why_reads(&on("default")));
        assert!(!why_reads(&Place::Sample));
    }
}
