//! A cluster's volumes, from the records of them.

use dioxus::prelude::*;

use super::change::{Came, Opened, Opening, Opens, Picks, use_opening};
use super::link;
use super::shared::{Led, Machines, OnMachine, WhyByFx, size};
use crate::Route;
use crate::changes::{Ask, Noun};
use crate::feed::Feed;
use crate::pages::PageHead;
use crate::plugins::dot;
use crate::ui::{Panel, ReadNotice, Scroll};
use crate::vms::{self, Vm};
use crate::volumes::kept::{Entry, Kept, Record};

/// Said once on each of these pages.
const MISSING: &str = "Not available yet: the room a volume uses, its snapshots, the VM it was \
    made for, its history, and whether a VM it was detached from still has it open.";

/// How a volume stands: its rank, the lowest needing a person most, its dot
/// and its word.
fn state(e: &Entry, machines: &Machines) -> (u8, &'static str, &'static str) {
    let Ok(record) = &e.record else {
        return (2, "bad", "not readable");
    };
    let state = record.state(&machines.down);
    let word = state.word();
    if record.refused.is_some() {
        return (0, "bad", word);
    }
    match state {
        crate::volumes::State::MachineDown(_) => (1, dot(word), word),
        // Whether its machine is up is not known, so nor is whether it is well.
        _ if !machines.lists(record.host.as_deref()) => (3, "dim", word),
        _ => (3, dot(word), word),
    }
}

/// What is wrong with it, where its state does not say.
fn problem(e: &Entry) -> Option<String> {
    match &e.record {
        Err(why) => Some(format!("This build cannot read its record: {why}")),
        Ok(record) => {
            let why = record.refused.as_ref()?;
            Some(format!("{} says: {why}", machine(record)))
        }
    }
}

/// The volume's machine, to begin a sentence with.
fn machine(record: &Record) -> &str {
    record.host.as_deref().unwrap_or("Its machine")
}

/// Those needing attention first, then by name.
fn sort(rows: &mut [Entry], machines: &Machines) {
    let rank = |e: &Entry| state(e, machines).0;
    rows.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
}

/// How many there are, and how many have what needs a look.
fn summary(all: &[Entry], machines: &Machines) -> String {
    let mut out = match all.len() {
        1 => "1 volume".to_string(),
        n => format!("{n} volumes"),
    };
    let refused = |e: &&Entry| e.record.as_ref().is_ok_and(|r| r.refused.is_some());
    let word = |due: &'static str| move |e: &&Entry| state(e, machines).2 == due;
    for (n, what) in [
        (all.iter().filter(refused).count(), "with a problem"),
        (
            all.iter().filter(word("machine down")).count(),
            "on a machine that is down",
        ),
        (
            all.iter().filter(word("not readable")).count(),
            "not readable",
        ),
    ] {
        if n > 0 {
            out.push_str(&format!(", {n} {what}"));
        }
    }
    out.push('.');
    out
}

/// The decision that made it, as fx writes it.
fn decision(record: &Record) -> String {
    format!("/proc/admission@{}", record.made)
}

/// The volumes and the machines, with what to say of each read. The machines'
/// matter only once there is a volume.
struct Look {
    volumes: Option<Kept>,
    volumes_stale: bool,
    machines: Machines,
    notices: Vec<crate::feed::Notice>,
}

fn look(feed: &Feed) -> Look {
    let read = feed.volumes.read();
    let hosts = feed.machines.read();
    let volumes = read.value().cloned();
    let any = volumes.as_ref().is_some_and(|k| !k.volumes.is_empty());
    let late = hosts.notice("machines").filter(|_| any && !hosts.current());
    Look {
        volumes_stale: read.stale(),
        machines: Machines::of(&hosts),
        notices: read.notice("volumes").into_iter().chain(late).collect(),
        volumes,
    }
}

/// What the pages say below the volumes: what is not known, and why.
#[component]
fn Notes(left_out: Vec<String>, machines_read: bool) -> Element {
    rsx! {
        for note in left_out {
            p { key: "{note}", class: "note", "{note}" }
        }
        if !machines_read {
            p { class: "note", "Whether a volume's machine is up is not known, as the machines are not read." }
        }
        p { class: "note", {MISSING} }
    }
}

#[component]
pub(super) fn Volumes() -> Element {
    let look = look(&use_context::<Feed>());
    let kept = look.volumes.clone().unwrap_or_default();
    let (machines, stale) = (&look.machines, look.volumes_stale);
    let mut all = kept.volumes.clone();
    sort(&mut all, machines);
    let lede = if all.is_empty() {
        "Every volume of the cluster.".to_string()
    } else {
        summary(&all, machines)
    };
    let problems = all.iter().any(|e| problem(e).is_some());
    let nothing_read = look.volumes.is_some() && all.is_empty() && !kept.left_out().is_empty();
    rsx! {
        PageHead {
            title: "Volumes".to_string(),
            lede,
            actions: rsx! {
                Link { class: "btn", to: Route::Create { noun: "volume".to_string() }, "Make one" }
            },
        }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        if nothing_read {
            p { "No volume was found in what was read." }
        }
        if !all.is_empty() {
            section { class: "panel flush",
                Scroll { label: "Volumes",
                    table { class: "table fitted sticky",
                        thead {
                            tr {
                                th { "State" }
                                th { "Volume" }
                                th { "Size" }
                                th { "Machine" }
                                th { "Attached to" }
                                th { class: "opt", "Owner" }
                                if problems {
                                    th { class: "rest", "Problem" }
                                }
                            }
                        }
                        tbody {
                            for e in all.iter() {
                                tr { key: "{e.name}",
                                    td {
                                        span { class: if stale { "t-dot dim" } else { "t-dot {state(e, machines).1}" } }
                                        span { class: if state(e, machines).1 == "bad" { "bad" } else { "" }, " {state(e, machines).2}" }
                                    }
                                    td {
                                        Link { class: "mono strong", to: link("volume", &e.name), "{e.name}" }
                                    }
                                    if let Ok(r) = &e.record {
                                        td { class: "mono", "{size(r.length)}" }
                                        td { OnMachine { host: r.host.clone(), unlisted: machines.unlisted(r.host.as_deref()) } }
                                        td {
                                            if let Some(name) = &r.vm {
                                                Link { class: "mono", to: link("vm", name), "{name}" }
                                            } else {
                                                span { class: "muted", "no VM" }
                                            }
                                        }
                                        td { class: "opt", "{r.owner}" }
                                    } else {
                                        td { "–" }
                                        td { "–" }
                                        td { "–" }
                                        td { class: "opt", "–" }
                                    }
                                    if problems {
                                        td { class: "rest", {problem(e).unwrap_or_default()} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Notes {
            left_out: kept.left_out(),
            machines_read: all.is_empty() || machines.read,
        }
    }
}

/// What can be asked for a volume: to give it to a VM, or to take it back from
/// the one that has it.
fn hand(name: &str, record: &Record) -> Option<(Ask, &'static str)> {
    let volume = name.to_string();
    match (&record.vm, record.deleting) {
        (_, true) => None,
        (Some(vm), _) => {
            let vm = vm.clone();
            Some((Ask::Detach { volume, vm }, "Detach"))
        }
        (None, _) => Some((
            Ask::Attach {
                volume,
                vm: String::new(),
                serial: String::new(),
                restart: false,
            },
            "Attach",
        )),
    }
}

/// The VMs that can have a volume with this record, and those wanted on.
#[component]
fn Changes(record: Record, opening: Opening) -> Element {
    let feed = use_context::<Feed>();
    let (placed, runs) = (feed.placed.read(), feed.runs.read());
    let all = vms::joined(placed.value(), runs.value());
    let near = |vm: &&Vm| {
        let host = record.host.as_deref();
        (host.is_none() || vm.host().is_none() || vm.host() == host) && vm.may_have(&record.owner)
    };
    let on = |vm: &&Vm| {
        let wants = vm.run.as_ref().and_then(vms::Run::wants);
        wants.is_some_and(|w| w.on)
    };
    let named = |vm: &Vm| vm.name.clone();
    let picks = Picks {
        names: all.iter().filter(near).map(named).collect(),
        whole: placed.current()
            && runs.current()
            && vms::left_out(placed.value(), runs.value()).is_empty(),
    };
    let running = all.iter().filter(on).map(named).collect();
    rsx! {
        Opened { opening, noun: Noun::Volume, picks, running }
    }
}

#[component]
pub(super) fn Volume(name: String) -> Element {
    let look = look(&use_context::<Feed>());
    let kept = look.volumes.clone().unwrap_or_default();
    let found = kept.volumes.iter().find(|e| e.name == name).cloned();
    let opening = use_opening(Noun::Volume, &name);
    let ask = found
        .as_ref()
        .and_then(|e| hand(&name, e.record.as_ref().ok()?));
    let back = rsx! {
        if let Some((ask, label)) = ask {
            Opens { opening, ask, label }
        }
        Link { class: "btn", to: Route::Resources { noun: "volume".to_string() }, "All volumes" }
    };
    let (machines, stale) = (&look.machines, look.volumes_stale);
    rsx! {
        PageHead { title: name.clone(), lede: "One volume.".to_string(), actions: back }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        if let Some(Entry { record: Ok(r), .. }) = &found {
            Changes { record: r.clone(), opening }
        }
        Came { noun: Noun::Volume, name: name.clone() }
        match &found {
            None if look.volumes.is_none() => rsx! {},
            None => rsx! {
                Panel { title: "No such volume".to_string(),
                    p { style: "margin:0",
                        if stale {
                            "“{name}” was not in the list when it was last read."
                        } else if kept.left_out().is_empty() {
                            "There is no volume called “{name}”. One that was deleted leaves the list."
                        } else {
                            "“{name}” is not among the volumes that were read."
                        }
                    }
                }
            },
            Some(Entry { record: Err(why), .. }) => rsx! {
                Panel { title: "Not readable".to_string(),
                    p { "This build cannot read what the cluster keeps of it: {why}" }
                    p { style: "margin-bottom:0",
                        "In a terminal, this shows the record: "
                        code { class: "mono", "fx cat /vol/{name}" }
                    }
                }
            },
            Some(e @ Entry { record: Ok(r), .. }) => rsx! {
                if let Some(why) = &r.refused {
                    div {
                        class: "callout",
                        role: "status",
                        style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
                        span { class: "strong", "{machine(r)} cannot do what was asked for this volume." }
                        " It says: {why}"
                    }
                }
                Panel { title: "Summary".to_string(),
                    dl { class: "kv",
                        dt { "State" }
                        dd {
                            span { class: if stale { "t-dot dim" } else { "t-dot {state(e, machines).1}" } }
                            " {state(e, machines).2}"
                            p { style: "margin:0", "{r.state(&machines.down).means()}" }
                        }
                        dt { "Size" }
                        dd { class: "mono", "{size(r.length)}" }
                        dt { "Machine" }
                        dd { OnMachine { host: r.host.clone(), unlisted: machines.unlisted(r.host.as_deref()) } }
                        dt { "Attached to" }
                        dd {
                            if let Some(name) = &r.vm {
                                Link { class: "mono", to: link("vm", name), "{name}" }
                            } else {
                                "no VM"
                            }
                        }
                        dt { "Owner" }
                        dd { "{r.owner}" }
                        dt { "Image" }
                        dd { class: "mono", {r.image.clone().unwrap_or_else(|| "none".to_string())} }
                        dt { "File" }
                        dd { class: "mono", "{r.id}" }
                        dt { "Decision" }
                        dd { Led { from: decision(r) } }
                    }
                    if machines.unlisted(r.host.as_deref()) {
                        p { class: "note", "{machine(r)} is not in the list of machines, so whether it is up is not known." }
                    }
                    WhyByFx { from: decision(r) }
                }
            },
        }
        Notes {
            left_out: kept.left_out(),
            machines_read: machines.read || !matches!(&found, Some(Entry { record: Ok(r), .. }) if r.host.is_some()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;
    use crate::feed::{Problem, Read};
    use crate::volumes::kept;

    fn read() -> Machines {
        Machines::of(&Read::Ready {
            value: data::hosts(),
            at: 0,
        })
    }

    fn named(name: &str) -> Entry {
        let all = kept::sample().volumes;
        all.into_iter().find(|e| e.name == name).unwrap()
    }

    #[test]
    fn a_volume_is_given_or_taken_back_and_neither_once_it_goes() {
        let label = |name: &str| {
            let entry = named(name);
            hand(name, &entry.record.unwrap()).map(|(_, label)| label)
        };
        assert_eq!(label("reports"), Some("Attach"));
        assert_eq!(label("ledger"), Some("Detach"));
        assert_eq!(label("attic"), None);
    }

    #[test]
    fn what_needs_someone_is_first() {
        let mut all = kept::sample().volumes;
        sort(&mut all, &read());
        let names: Vec<&str> = all.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "photos",
                "ci-data",
                "mail",
                "attic",
                "cold-store",
                "ledger",
                "reports"
            ]
        );
        assert_eq!(
            summary(&all, &read()),
            "7 volumes, 1 with a problem, 1 on a machine that is down, 1 not readable."
        );
        assert_eq!(summary(&[named("ledger")], &read()), "1 volume.");
    }

    #[test]
    fn a_problem_on_a_machine_that_is_down_counts_as_both() {
        let mut both = named("ci-data");
        both.record.as_mut().unwrap().refused = Some("no room".to_string());
        assert_eq!(state(&both, &read()), (0, "bad", "machine down"));
        assert_eq!(
            summary(&[both], &read()),
            "1 volume, 1 with a problem, 1 on a machine that is down."
        );
    }

    #[test]
    fn machines_that_were_not_read_are_not_called_down_or_well() {
        let unread = Machines::of(&Read::Loading.then(
            Err(Problem::Failed {
                why: "closed".to_string(),
            }),
            0,
        ));
        for name in ["ci-data", "ledger"] {
            assert_eq!(state(&named(name), &unread), (3, "dim", "attached"));
        }
        assert!(!unread.unlisted(Some("worker-2")));
        assert_eq!(state(&named("ledger"), &read()), (3, "ok", "attached"));
    }

    #[test]
    fn a_machine_that_is_not_in_the_list_is_not_called_down() {
        let mut far = named("ledger");
        far.record.as_mut().unwrap().host = Some("worker-9".to_string());
        assert!(read().unlisted(Some("worker-9")));
        assert_eq!(state(&far, &read()), (3, "dim", "attached"));
        // One that is on no machine misses none.
        assert!(!read().unlisted(None));
    }

    #[test]
    fn a_problem_says_who_has_it_and_a_state_is_none() {
        assert_eq!(
            problem(&named("photos")).as_deref(),
            Some("worker-1 says: too little room: 120 GiB asked for, 64 GiB free")
        );
        assert!(problem(&named("mail")).unwrap().contains("format 2"));
        for name in ["ci-data", "attic", "cold-store"] {
            assert_eq!(problem(&named(name)), None, "{name}");
        }
        let record = named("ledger").record.unwrap();
        assert_eq!(decision(&record), "/proc/admission@230");
    }
}
