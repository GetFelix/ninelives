//! A cluster's machines: what each one's entry in `nodes` says, its mark in
//! `drains` and the leases naming it. It reads only.

use dioxus::prelude::*;

use crate::Route;
use crate::feed::{Feed, Host, Report, utc};
use crate::pages::PageHead;
use crate::rows::{self, ShowMore};
use crate::ui::{ReadNotice, Scroll};
use crate::view::View;

/// Said once on each machine page.
pub(crate) const MISSING: &str = "A cluster keeps no CPU, memory or disk use, image version, \
    lease history or report time. Drain, reboot, power off and revoke come later.";

/// How a machine stands: its rank, the lowest needing a person most, its
/// dot and its word.
pub(crate) fn state(m: &Host) -> (u8, &'static str, &'static str) {
    match &m.report {
        _ if m.lost => (0, "bad", "stopped reporting"),
        Report::Unreadable(_) => (1, "bad", "not readable"),
        Report::Read(says) if says.blocked => (2, "warn", "takes no work"),
        _ if m.draining => (3, "warn", "draining"),
        _ => (4, "ok", "reporting"),
    }
}

/// When the machine's entry was last there. `stale` is an old list.
pub(crate) fn last_seen(m: &Host, stale: bool) -> String {
    match &m.report {
        Report::Gone { seen: Some(at) } => utc(*at),
        Report::Gone { seen: None } => "not since this app opened".to_string(),
        _ if stale => "when last read".to_string(),
        _ => "in the latest read".to_string(),
    }
}

/// The programs it holds, out of how many it takes when it says.
fn programs(m: &Host) -> String {
    match &m.report {
        Report::Read(says) => format!("{} of {}", m.holds, says.max),
        _ => m.holds.to_string(),
    }
}

/// Those needing attention first, then by id.
fn sort(rows: &mut [Host]) {
    rows.sort_by(|a, b| state(a).0.cmp(&state(b).0).then_with(|| a.id.cmp(&b.id)));
}

/// Whether the machine matches every word of the filter.
fn keeps(m: &Host, filter: &str) -> bool {
    let says = match &m.report {
        Report::Read(says) => format!("{} {}", says.version, says.labels.join(" ")),
        _ => String::new(),
    };
    let hay = format!("{} {} {says}", m.id, state(m).2).to_lowercase();
    filter
        .to_lowercase()
        .split_whitespace()
        .all(|w| hay.contains(w))
}

/// How many there are, and how many are in each state that needs a look.
fn summary(all: &[Host]) -> String {
    let mut out = match all.len() {
        1 => "1 machine".to_string(),
        n => format!("{n} machines"),
    };
    for (rank, word) in [
        (0, "stopped reporting"),
        (1, "not readable"),
        (2, "taking no work"),
        (3, "draining"),
    ] {
        let n = all.iter().filter(|m| state(m).0 == rank).count();
        if n > 0 {
            out.push_str(&format!(", {n} {word}"));
        }
    }
    out.push('.');
    out
}

#[component]
pub(crate) fn Machines(view: View) -> Element {
    let nav = use_navigator();
    let mut asked = use_signal(|| rows::PAGE);
    let feed = use_context::<Feed>();
    let read = feed.machines.read();
    let notice = read.notice("machines");
    let known = read.value().is_some();
    let stale = read.stale();
    let mut all = read.value().cloned().unwrap_or_default();
    drop(read);
    sort(&mut all);
    let lede = if known && !all.is_empty() {
        summary(&all)
    } else {
        "Every machine that reports to the cluster.".to_string()
    };
    let shown: Vec<Host> = all
        .iter()
        .filter(|m| keeps(m, &view.filter))
        .cloned()
        .collect();
    let drawn = rows::drawn(shown.len(), asked());

    rsx! {
        PageHead { title: "Machines".to_string(), lede }
        ReadNotice { notice }
        if !all.is_empty() {
            div { class: "toolbar",
                input {
                    class: "input filter",
                    r#type: "search",
                    placeholder: "Filter: name, state, label…",
                    "aria-label": "Filter machines",
                    value: "{view.filter}",
                    oninput: {
                        let view = view.clone();
                        move |e: FormEvent| {
                            let view = View { filter: e.value(), ..view.clone() };
                            asked.set(rows::PAGE);
                            nav.replace(Route::Machines { view });
                        }
                    },
                }
            }
            section { class: "panel flush",
                Scroll { label: "Machines",
                    table { class: "table dense sticky",
                        thead {
                            tr {
                                th { "State" }
                                th { "Machine" }
                                th { "Programs" }
                                th { class: "opt", "Labels" }
                                th { class: "opt", "Version" }
                                th { class: "opt", "Last seen" }
                            }
                        }
                        tbody {
                            for m in shown.iter().take(drawn) {
                                tr { key: "{m.id}",
                                    td {
                                        span { class: if stale { "t-dot dim" } else { "t-dot {state(m).1}" } }
                                        span { class: if state(m).1 == "bad" { "bad" } else { "" }, " {state(m).2}" }
                                    }
                                    td {
                                        Link { class: "mono strong", to: Route::Node { id: m.id.clone() }, "{m.id}" }
                                    }
                                    td { class: "mono", "{programs(m)}" }
                                    td { class: "opt mono",
                                        if let Report::Read(says) = &m.report {
                                            {says.labels.join(", ")}
                                        } else {
                                            "–"
                                        }
                                    }
                                    td { class: "opt mono",
                                        if let Report::Read(says) = &m.report {
                                            "{says.version}"
                                        } else {
                                            "–"
                                        }
                                    }
                                    td { class: "opt muted", "{last_seen(m, stale)}" }
                                }
                            }
                        }
                    }
                }
                ShowMore {
                    shown: drawn,
                    all: shown.len(),
                    onmore: move |_| asked.set(rows::after(drawn)),
                }
                if shown.is_empty() {
                    p { class: "note", style: "padding:var(--space-3)", "No machine matches “{view.filter}”." }
                }
            }
        }
        p { class: "note", {MISSING} }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;

    /// Sample machines: core-1 as it is, one draining, one unreadable and the
    /// lost one.
    fn four() -> Vec<Host> {
        let all = data::hosts();
        let of = |id: &str| all.iter().find(|m| m.id == id).cloned().unwrap();
        let mut draining = of("core-2");
        draining.draining = true;
        let mut unread = of("core-3");
        unread.report = Report::Unreadable("a newer format".to_string());
        vec![of("core-1"), draining, unread, of("worker-2")]
    }

    #[test]
    fn what_needs_someone_is_first() {
        let mut ms = four();
        sort(&mut ms);
        let ids: Vec<&str> = ms.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["worker-2", "core-3", "core-2", "core-1"]);
    }

    #[test]
    fn the_counts_name_each_state() {
        assert_eq!(
            summary(&four()),
            "4 machines, 1 stopped reporting, 1 not readable, 1 draining."
        );
        assert_eq!(summary(&four()[..1]), "1 machine.");
    }

    #[test]
    fn the_filter_matches_state_and_label() {
        let ms = four();
        let hit = |f: &str| ms.iter().filter(|m| keeps(m, f)).count();
        assert_eq!(hit("stopped worker"), 1);
        assert_eq!(hit("arch=x86_64"), 2);
        assert_eq!(hit(""), 4);
    }

    #[test]
    fn a_lost_machine_says_when_it_was_seen_and_not_how_many_it_takes() {
        let mut lost = four().remove(3);
        lost.report = Report::Gone { seen: None };
        lost.holds = 2;
        assert_eq!(last_seen(&lost, false), "not since this app opened");
        assert_eq!(programs(&lost), "2");
    }
}
