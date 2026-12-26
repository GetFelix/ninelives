//! A cluster's virtual machines, from the records of them.

use dioxus::prelude::*;

use super::change::{Came, Opened, Opening, Opens, Picks, use_opening};
use super::link;
use super::shared::{Led, Machines, OnMachine, WhyByFx, size};
use crate::Route;
use crate::changes::{Ask, Noun};
use crate::data::thousands;
use crate::feed::{Feed, Notice};
use crate::networks::Lease;
use crate::pages::PageHead;
use crate::ui::{Panel, ReadNotice, Scroll};
use crate::vms::{self, Record, Stand, Vm, Wants};
use crate::volumes::kept::Kept;

/// Said once on each of these pages.
const MISSING: &str = "Not available yet: how much of its CPU and memory a virtual machine uses, \
    its console and its history. No record that is read here holds them.";

/// The virtual machines and what is known of how they run and of the machines
/// they are on.
struct Look {
    /// Every one that was found. `None` when neither read gave anything.
    vms: Option<Vec<Vm>>,
    /// How they run was read.
    runs: bool,
    stale: bool,
    /// Both reads are there and not old, so what neither tells of is not there.
    current: bool,
    machines: Machines,
    left_out: Vec<String>,
    notices: Vec<Notice>,
}

fn look(feed: &Feed) -> Look {
    let (placed, runs) = (feed.placed.read(), feed.runs.read());
    let hosts = feed.machines.read();
    let known = placed.value().is_some() || runs.value().is_some();
    let all = vms::joined(placed.value(), runs.value());
    let late = hosts
        .notice("machines")
        .filter(|_| !all.is_empty() && !hosts.current());
    // Each read says what it could not give. Only the first says that there is
    // none, when both agree.
    let first = placed
        .notice("virtual machines")
        .filter(|_| all.is_empty() || !placed.current());
    let second = runs
        .notice("states of virtual machines")
        .filter(|_| !runs.current());
    Look {
        runs: runs.value().is_some(),
        stale: placed.stale() || runs.stale(),
        current: placed.current() && runs.current(),
        machines: Machines::of(&hosts),
        left_out: vms::left_out(placed.value(), runs.value()),
        notices: first.into_iter().chain(second).chain(late).collect(),
        vms: known.then_some(all),
    }
}

/// How `vm` stands. A machine that is not listed may be down, so nothing on it
/// is called well.
fn stand(vm: &Vm, runs: bool, machines: &Machines) -> Stand {
    let mut stand = vm.stand(runs, &machines.down);
    if stand.dot == "ok" && !machines.lists(vm.host()) {
        stand.dot = "dim";
    }
    stand
}

/// What is wrong with it, where its state does not say.
fn problem(vm: &Vm) -> Option<String> {
    if let Some(Err(why)) = &vm.record {
        return Some(format!("This build cannot read its record: {why}"));
    }
    let host = vm.host().unwrap_or("Its machine");
    vm.refused().map(|why| format!("{host} says: {why}"))
}

/// Those needing attention first, then by name.
fn sort(rows: &mut [Vm], runs: bool, machines: &Machines) {
    let rank = |v: &Vm| stand(v, runs, machines).rank;
    rows.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
}

/// How many there are, and how many have what needs a look.
fn summary(all: &[Vm], runs: bool, machines: &Machines) -> String {
    let mut out = match all.len() {
        1 => "1 virtual machine".to_string(),
        n => format!("{n} virtual machines"),
    };
    let word = |due: &'static str| move |v: &&Vm| stand(v, runs, machines).word == due;
    for (n, what) in [
        (all.iter().filter(word("running")).count(), "running"),
        (
            all.iter().filter(|v| v.refused().is_some()).count(),
            "with a problem",
        ),
        (all.iter().filter(word("crashed")).count(), "crashed"),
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

/// Memory as people write it.
fn memory(mib: u64) -> String {
    mib.checked_mul(1 << 20)
        .map_or_else(|| format!("{} MiB", thousands(mib)), size)
}

fn wants(vm: &Vm) -> Option<&Wants> {
    vm.run.as_ref()?.wants()
}

#[component]
fn State(stand: Stand, stale: bool) -> Element {
    rsx! {
        span { class: if stale { "t-dot dim" } else { "t-dot {stand.dot}" } }
        span { class: if stand.dot == "bad" { "bad" } else { "" }, " {stand.word}" }
    }
}

/// What the pages say below the rest: what is not known, and why.
#[component]
fn Notes(left_out: Vec<String>, machines_read: bool) -> Element {
    rsx! {
        for note in left_out {
            p { key: "{note}", class: "note", "{note}" }
        }
        if !machines_read {
            p { class: "note", "Whether the machine under a virtual machine is up is not known, as the machines are not read." }
        }
        p { class: "note", {MISSING} }
    }
}

#[component]
pub(super) fn Vms() -> Element {
    let look = look(&use_context::<Feed>());
    let (machines, runs, stale) = (&look.machines, look.runs, look.stale);
    let mut all = look.vms.clone().unwrap_or_default();
    sort(&mut all, runs, machines);
    let lede = if all.is_empty() {
        "Every virtual machine of the cluster.".to_string()
    } else {
        summary(&all, runs, machines)
    };
    let problems = all.iter().any(|v| problem(v).is_some());
    let nothing_read = look.vms.is_some() && all.is_empty() && !look.left_out.is_empty();
    rsx! {
        PageHead {
            title: "Virtual machines".to_string(),
            lede,
            actions: rsx! {
                Link { class: "btn", to: Route::Create { noun: "vm".to_string() }, "Make one" }
            },
        }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        if nothing_read {
            p { "No virtual machine was found in what was read." }
        }
        if !all.is_empty() {
            section { class: "panel flush",
                Scroll { label: "Virtual machines",
                    table { class: "table fitted sticky",
                        thead {
                            tr {
                                th { "State" }
                                th { "Name" }
                                th { "Machine" }
                                th { "vCPUs" }
                                th { "Memory" }
                                th { class: "opt", "Owner" }
                                if problems {
                                    th { class: "rest", "Problem" }
                                }
                            }
                        }
                        tbody {
                            for v in all.iter() {
                                tr { key: "{v.name}",
                                    td {
                                        State { stand: stand(v, runs, machines), stale }
                                    }
                                    td {
                                        Link { class: "mono strong", to: link("vm", &v.name), "{v.name}" }
                                    }
                                    td {
                                        if let Some(host) = v.host() {
                                            OnMachine { host: Some(host.to_string()), unlisted: machines.unlisted(Some(host)) }
                                        } else {
                                            "–"
                                        }
                                    }
                                    td { class: "mono",
                                        {wants(v).map_or_else(|| "–".to_string(), |w| w.vcpus.to_string())}
                                    }
                                    td { class: "mono",
                                        {wants(v).map_or_else(|| "–".to_string(), |w| memory(w.memory_mib))}
                                    }
                                    td { class: "opt",
                                        {v.record().map_or("–", |r| r.owner.as_str()).to_string()}
                                    }
                                    if problems {
                                        td { class: "rest", {problem(v).unwrap_or_default()} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Notes { left_out: look.left_out.clone(), machines_read: all.is_empty() || machines.read }
    }
}

#[component]
pub(super) fn One(name: String) -> Element {
    let feed = use_context::<Feed>();
    let look = look(&feed);
    let all = look.vms.clone().unwrap_or_default();
    let found = all.into_iter().find(|v| v.name == name);
    let opening = use_opening(Noun::Vm, &name);
    let back = rsx! {
        if let Some(vm) = &found {
            Buttons { vm: vm.clone(), opening }
        }
        Link { class: "btn", to: Route::Resources { noun: "vm".to_string() }, "All virtual machines" }
    };
    rsx! {
        PageHead { title: name.clone(), lede: "One virtual machine.".to_string(), actions: back }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        if let Some(vm) = &found {
            Changes { vm: vm.clone(), opening }
        }
        // It outlives the VM's page: what was asked may be why it is gone.
        Came { noun: Noun::Vm, name: name.clone() }
        match &found {
            None if look.vms.is_none() => rsx! {},
            None => rsx! {
                Panel { title: "No such virtual machine".to_string(),
                    p { style: "margin:0",
                        if look.stale {
                            "“{name}” was not in the list when it was last read."
                        } else if look.current && look.left_out.is_empty() {
                            "There is no virtual machine called “{name}”. One that was deleted leaves the list."
                        } else {
                            "“{name}” is not among the virtual machines that were read."
                        }
                    }
                }
            },
            Some(vm) => rsx! {
                Found {
                    vm: vm.clone(),
                    stand: stand(vm, look.runs, &look.machines),
                    stale: look.stale,
                    unlisted: look.machines.unlisted(vm.host()),
                }
                Disks { vm: vm.clone() }
                Cards { vm: vm.clone() }
            },
        }
        Notes {
            left_out: look.left_out.clone(),
            machines_read: look.machines.read || found.as_ref().is_none_or(|v| v.host().is_none()),
        }
    }
}

/// What to ask of its power: a stop or a restart if it is wanted on, a start if
/// not, and a stop or a start when that is not known.
fn powers(vm: &Vm) -> Vec<(Ask, &'static str)> {
    let on = wants(vm).map(|w| w.on);
    let vm = || vm.name.clone();
    let mut out = Vec::new();
    if on != Some(false) {
        out.push((Ask::Stop { vm: vm() }, "Stop"));
    }
    out.push(match on {
        Some(true) => (Ask::Restart { vm: vm() }, "Restart"),
        _ => (Ask::Start { vm: vm() }, "Start"),
    });
    out
}

#[component]
fn Buttons(vm: Vm, opening: Opening) -> Element {
    let attach = Ask::Attach {
        volume: String::new(),
        vm: vm.name.clone(),
        serial: String::new(),
        restart: false,
    };
    let detach = Ask::Detach {
        volume: String::new(),
        vm: vm.name.clone(),
    };
    rsx! {
        // By place, so that the one that was pressed keeps the focus when what
        // is wanted turns about.
        for (i , (ask , label)) in powers(&vm).into_iter().enumerate() {
            Opens { key: "{i}", opening, ask, label }
        }
        Opens { opening, ask: attach, label: "Attach a volume" }
        Opens { opening, ask: detach, label: "Detach a volume" }
    }
}

/// The volumes that `vm` can be given: those of its owner that no VM has, on its
/// machine or on none yet.
fn free(vm: &Vm, volumes: &Kept) -> Vec<String> {
    let near = |host: Option<&str>| host.is_none() || vm.host().is_none() || host == vm.host();
    let can = volumes.volumes.iter().filter(|e| {
        let record = e.record.as_ref();
        record.is_ok_and(|r| {
            r.vm.is_none() && !r.deleting && near(r.host.as_deref()) && vm.may_have(&r.owner)
        })
    });
    can.map(|e| e.name.clone()).collect()
}

/// The volumes that can be taken from `vm`: all but the one it boots from.
fn has(vm: &Vm, volumes: &Kept) -> Vec<String> {
    let boots = |id: &str| wants(vm).is_some_and(|w| w.disks.iter().any(|d| d.boot && d.id == id));
    let its = volumes.volumes.iter().filter(|e| {
        let record = e.record.as_ref();
        record.is_ok_and(|r| r.vm.as_deref() == Some(vm.name.as_str()) && !boots(&r.id))
    });
    its.map(|e| e.name.clone()).collect()
}

/// The volumes that `vm` has and is not handed yet: a start before it is leaves
/// them out.
fn late(vm: &Vm, volumes: &Kept) -> Vec<String> {
    let rows = disks(vm, Some(volumes)).into_iter();
    rows.filter(|r| r.says == NOT_YET)
        .filter_map(|r| r.volume)
        .collect()
}

#[component]
fn Changes(vm: Vm, opening: Opening) -> Element {
    let feed = use_context::<Feed>();
    let read = feed.volumes.read();
    let kept = read.value().cloned().unwrap_or_default();
    let names = match opening.shown() {
        Some(Ask::Detach { .. }) => has(&vm, &kept),
        _ => free(&vm, &kept),
    };
    let picks = Picks {
        names,
        whole: read.current() && kept.left_out().is_empty(),
    };
    let on = wants(&vm).is_some_and(|w| w.on);
    let running: Vec<String> = on.then(|| vm.name.clone()).into_iter().collect();
    rsx! {
        Opened { opening, noun: Noun::Vm, picks, running, late: late(&vm, &kept) }
    }
}

/// The decision that made it, as fx writes it.
fn decision(record: &Record) -> String {
    format!("/proc/admission@{}", record.made)
}

/// What the VM is and how it stands.
#[component]
fn Found(vm: Vm, stand: Stand, stale: bool, unlisted: bool) -> Element {
    let host = vm.host().unwrap_or("Its machine").to_string();
    let changed = vm.run.as_ref().is_some_and(vms::Run::changed);
    rsx! {
        if let Some(why) = vm.refused() {
            div {
                class: "callout",
                role: "status",
                style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
                span { class: "strong", "{host} cannot do what was asked for this virtual machine." }
                " It says: {why}"
            }
        }
        if let Some(Err(why)) = &vm.record {
            div {
                class: "callout",
                role: "status",
                style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
                span { class: "strong", "This build cannot read where it is." }
                " {why}"
            }
        }
        Panel { title: "Summary".to_string(),
            dl { class: "kv",
                dt { "State" }
                dd {
                    State { stand: stand.clone(), stale }
                    if !stand.means.is_empty() {
                        p { style: "margin:0", "{stand.means}" }
                    }
                    if changed {
                        p { style: "margin:0", "What is wanted of it changed after it started, such as its disks, its size or an address. It takes that at its next start, if not sooner." }
                    }
                }
                dt { "Machine" }
                dd {
                    if vm.host().is_some() {
                        OnMachine { host: vm.host().map(str::to_string), unlisted }
                    } else {
                        "not known"
                    }
                }
                if let Some(w) = wants(&vm) {
                    dt { "vCPUs" }
                    dd { class: "mono", "{w.vcpus}" }
                    dt { "Memory" }
                    dd { class: "mono", {memory(w.memory_mib)} }
                }
                if let Some(r) = vm.record() {
                    dt { "Owner" }
                    dd { "{r.owner}" }
                    dt { "Decision" }
                    dd { Led { from: decision(r) } }
                }
            }
            if unlisted {
                p { class: "note", "{host} is not in the list of machines, so whether it is up is not known." }
            }
            if let Some(r) = vm.record() {
                WhyByFx { from: decision(r) }
            }
        }
    }
}

/// What is said of a disk that it is given and that is not in its entry yet.
const NOT_YET: &str = "not handed over yet";

/// A disk of the VM, as the volumes and the VM's own entry say.
#[derive(Clone, PartialEq, Debug)]
struct Row {
    /// The volume's name, once its record is found.
    volume: Option<String>,
    /// Its file's id.
    id: String,
    size: Option<u64>,
    says: String,
}

/// The VM's disks: the volumes that `vm-placement` gave it, and those its
/// entry names. The entry follows once a volume was handed to its machine.
fn disks(vm: &Vm, volumes: Option<&Kept>) -> Vec<Row> {
    let listed = wants(vm).map_or(&[][..], |w| w.disks.as_slice());
    let says = |id: &str| match listed.iter().find(|d| d.id == id) {
        Some(d) => {
            let mut words: Vec<String> = Vec::new();
            words.extend(d.boot.then(|| "it boots from this".to_string()));
            words.extend(d.read_only.then(|| "read only".to_string()));
            words.extend(d.serial.as_ref().map(|s| format!("serial {s}")));
            words.join(", ")
        }
        None if wants(vm).is_none() => "being made ready".to_string(),
        None => NOT_YET.to_string(),
    };
    let mut rows = Vec::new();
    for e in volumes.map_or(&[][..], |k| k.volumes.as_slice()) {
        let Ok(r) = &e.record else { continue };
        if r.vm.as_deref() == Some(vm.name.as_str()) {
            rows.push(Row {
                volume: Some(e.name.clone()),
                id: r.id.clone(),
                size: Some(r.length),
                says: says(&r.id),
            });
        }
    }
    for d in listed {
        if rows.iter().all(|r| r.id != d.id) {
            let known = volumes.into_iter().flat_map(|k| &k.volumes);
            let named = known
                .filter(|e| e.record.as_ref().is_ok_and(|r| r.id == d.id))
                .map(|e| e.name.clone())
                .next();
            let detached = named.is_some();
            rows.push(Row {
                volume: named,
                id: d.id.clone(),
                size: None,
                says: if detached {
                    "detached, and still in what it was last given".to_string()
                } else {
                    says(&d.id)
                },
            });
        }
    }
    // The one it boots from first, as it was described.
    rows.sort_by_key(|r| {
        listed
            .iter()
            .position(|d| d.id == r.id)
            .unwrap_or(usize::MAX)
    });
    rows
}

#[component]
fn Disks(vm: Vm) -> Element {
    let feed = use_context::<Feed>();
    let read = feed.volumes.read();
    let notice = read.notice("volumes").filter(|_| !read.current());
    let rows = disks(&vm, read.value());
    let known = read.value().is_some() || wants(&vm).is_some();
    rsx! {
        Panel { title: "Disks".to_string(),
            // The same records say where it is, so a notice above says why.
            if notice.is_some() && read.value().is_none() {
                p { class: "note", "The names and the sizes of its volumes are not read." }
            }
            if rows.is_empty() {
                p { class: "note",
                    if known { "No disk of it was found." } else { "Its disks are not known." }
                }
            } else {
                Scroll { label: "Disks",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Volume" }
                                th { "Size" }
                                th { "File" }
                                th { "For the virtual machine" }
                            }
                        }
                        tbody {
                            for r in rows {
                                tr { key: "{r.id}",
                                    td {
                                        if let Some(name) = &r.volume {
                                            Link { class: "mono strong", to: link("volume", name), "{name}" }
                                        } else {
                                            span { class: "muted", "not known" }
                                        }
                                    }
                                    td { class: "mono", {r.size.map_or_else(|| "–".to_string(), size)} }
                                    td { class: "mono", "{r.id}" }
                                    td { "{r.says}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// How many cards the VM has that no address record tells of.
fn unleased(vm: &Vm, leases: usize) -> usize {
    wants(vm).map_or(0, |w| w.cards.len().saturating_sub(leases))
}

#[component]
fn Cards(vm: Vm) -> Element {
    let feed = use_context::<Feed>();
    let read = feed.networks.read();
    let notice = read.notice("networks").filter(|_| !read.current());
    let leases: Vec<Lease> = read
        .value()
        .map(|k| k.of(&vm.name).cloned().collect())
        .unwrap_or_default();
    let without = unleased(&vm, leases.len());
    rsx! {
        Panel { title: "Network cards".to_string(),
            ReadNotice { notice }
            if !leases.is_empty() {
                Scroll { label: "Network cards",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Card" }
                                th { "Network" }
                                th { "Address" }
                                th { "MAC" }
                            }
                        }
                        tbody {
                            for l in leases.iter() {
                                tr { key: "{l.card}",
                                    td { class: "mono", "{l.card}" }
                                    td {
                                        Link { class: "mono", to: link("network", &l.network), "{l.network}" }
                                    }
                                    td { class: if l.refused.is_some() { "bad" } else { "mono" }, "{l.address()}" }
                                    td { class: "mono",
                                        {l.leased.as_ref().map_or("–", |(mac, _)| mac.as_str()).to_string()}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if read.value().is_some() {
                match (leases.len(), without) {
                    (0, 0) if wants(&vm).is_some() => rsx! {
                        p { class: "note", "It has no network card." }
                    },
                    (0, 0) => rsx! {
                        p { class: "note", "No card of it was found." }
                    },
                    (_, 0) => rsx! {},
                    (_, 1) => rsx! {
                        p { class: "note", "1 card has no address record yet." }
                    },
                    (_, n) => rsx! {
                        p { class: "note", "{n} cards have no address record yet." }
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;
    use crate::feed::Read;
    use crate::volumes::kept;

    fn read() -> Machines {
        Machines::of(&Read::Ready {
            value: data::hosts(),
            at: 0,
        })
    }

    fn all() -> Vec<Vm> {
        let (placed, runs) = vms::sample();
        vms::joined(Some(&placed), Some(&runs))
    }

    fn named(name: &str) -> Vm {
        all().into_iter().find(|v| v.name == name).unwrap()
    }

    #[test]
    fn what_needs_someone_is_first() {
        let mut all = all();
        sort(&mut all, true, &read());
        let names: Vec<&str> = all.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["files", "ci", "legacy", "batch", "db", "web"]);
        assert_eq!(
            summary(&all, true, &read()),
            "6 virtual machines, 2 running, 1 with a problem, 1 on a machine that is down, 1 not readable."
        );
        assert_eq!(
            summary(&[named("batch")], true, &read()),
            "1 virtual machine."
        );
    }

    #[test]
    fn a_problem_says_who_has_it_and_a_state_is_none() {
        assert_eq!(
            problem(&named("files")).as_deref(),
            Some("worker-1 says: its disk photos: too little room: 120 GiB asked for, 64 GiB free")
        );
        assert!(problem(&named("legacy")).unwrap().contains("format 2"));
        for name in ["ci", "db", "batch"] {
            assert_eq!(problem(&named(name)), None, "{name}");
        }
    }

    #[test]
    fn a_vm_on_a_machine_that_is_not_listed_is_not_called_well() {
        assert_eq!(stand(&named("web"), true, &read()).dot, "ok");
        let unread = Machines::default();
        assert_eq!(stand(&named("web"), true, &unread).dot, "dim");
        assert_eq!(stand(&named("ci"), true, &unread).word, "running");
    }

    #[test]
    fn disks_are_the_volumes_it_has_and_those_its_entry_names() {
        let kept = kept::sample();
        let db = disks(&named("db"), Some(&kept));
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].volume.as_deref(), Some("ledger"));
        assert_eq!(db[0].says, "it boots from this, serial disk0");
        // Given to it, and its machine does not have it yet.
        let files = disks(&named("files"), Some(&kept));
        assert_eq!(files[0].volume.as_deref(), Some("photos"));
        assert_eq!(files[0].says, "being made ready");
        let mut two = named("db");
        two.run
            .as_mut()
            .unwrap()
            .wants
            .as_mut()
            .unwrap()
            .disks
            .clear();
        assert_eq!(disks(&two, Some(&kept))[0].says, "not handed over yet");
        // Without the volumes there are only the files.
        let bare = disks(&named("db"), None);
        assert_eq!((bare[0].volume.clone(), bare[0].id.as_str()), (None, "ve6"));
    }

    #[test]
    fn a_volume_that_was_detached_is_said_to_be() {
        let mut kept = kept::sample();
        for e in &mut kept.volumes {
            if let Ok(r) = &mut e.record {
                r.vm = None;
            }
        }
        let db = disks(&named("db"), Some(&kept));
        assert_eq!(db[0].volume.as_deref(), Some("ledger"));
        assert!(db[0].says.starts_with("detached"));
    }

    #[test]
    fn only_what_is_not_so_is_asked_of_its_power() {
        let labels = |name: &str| {
            let all = powers(&named(name)).into_iter();
            all.map(|(_, label)| label).collect::<Vec<_>>()
        };
        assert_eq!(labels("db"), ["Stop", "Restart"]);
        assert_eq!(labels("batch"), ["Start"]);
        // What is wanted of it was not read.
        assert_eq!(labels("files"), ["Stop", "Start"]);
    }

    #[test]
    fn a_vm_is_offered_the_volumes_it_can_have() {
        let kept = kept::sample();
        // On its machine, and on none yet. Not the one that is being deleted.
        assert_eq!(free(&named("db"), &kept), ["cold-store", "reports"]);
        assert_eq!(free(&named("ci"), &kept), ["cold-store"]);
        // It boots from its only one.
        assert_eq!(has(&named("db"), &kept), [""; 0]);
        assert_eq!(has(&named("files"), &kept), ["photos"]);
    }

    #[test]
    fn a_vm_is_not_offered_the_volumes_of_somebody_else() {
        let mut kept = kept::sample();
        for e in &mut kept.volumes {
            if e.name == "reports" {
                e.record.as_mut().unwrap().owner = "bob".to_string();
            }
        }
        assert_eq!(free(&named("db"), &kept), ["cold-store"]);
    }

    #[test]
    fn a_volume_that_is_not_handed_over_is_named_before_a_start() {
        let mut kept = kept::sample();
        let mut db = named("db");
        assert_eq!(late(&db, &kept), [""; 0]);
        for e in &mut kept.volumes {
            if e.name == "reports" {
                e.record.as_mut().unwrap().vm = Some("db".to_string());
            }
        }
        assert_eq!(late(&db, &kept), ["reports"]);
        // Before its entry is written there is nothing to compare with.
        db.run = None;
        assert_eq!(late(&db, &kept), [""; 0]);
    }

    #[test]
    fn a_card_with_no_address_record_is_counted() {
        assert_eq!(unleased(&named("db"), 2), 0);
        assert_eq!(unleased(&named("db"), 1), 1);
        assert_eq!(unleased(&named("files"), 0), 0);
    }

    #[test]
    fn memory_is_in_the_unit_people_use() {
        assert_eq!(memory(8192), "8 GiB");
        assert_eq!(memory(1536), "1,536 MiB");
        assert_eq!(memory(u64::MAX), format!("{} MiB", thousands(u64::MAX)));
    }
}
