//! What the sample shows of the forms. The page check asks for each state by
//! address (`?state=ask-vm-refused`), so it can look at them without a
//! cluster. Nothing here is sent.

use super::form::{self, Disk, Form, Part};
use super::{Ask, Last, Noun, Plan, Sent, Step};
use crate::feed::Place;

pub(super) fn asked() -> Option<String> {
    let state = crate::page::asked_state()?;
    state.strip_prefix("ask-").map(str::to_string)
}

/// A form that is filled in.
pub(crate) fn form(noun: Noun) -> Form {
    let mut form = Form::new(noun);
    let fields: &[(&str, &str)] = match noun {
        Noun::Volume => &[(form::NAME, "invoices"), (form::SIZE, "100")],
        Noun::Network => &[
            (form::NAME, "printers"),
            (form::SUBNET, "10.30.0.0/24"),
            (form::POOL, "10.30.0.100-10.30.0.199"),
        ],
        Noun::Vm => &[
            (form::NAME, "mail-2"),
            (form::VCPUS, "2"),
            (form::MEMORY, "4GiB"),
            (form::NETWORKS, "backend"),
        ],
    };
    for (place, text) in fields {
        form.set(place, text);
    }
    if noun == Noun::Vm {
        let disk = Disk::default();
        form.set(&disk.place(Part::Size), "40");
        form.set(&disk.place(Part::Image), "getfelix/debian-13");
    }
    form
}

fn attach(restart: bool) -> Ask {
    Ask::Attach {
        volume: "reports".to_string(),
        vm: "db".to_string(),
        serial: String::new(),
        restart,
    }
}

/// What is open.
pub(super) fn opened(shown: &str) -> Option<Ask> {
    let vm = "db".to_string();
    Some(match shown {
        "attach" => attach(false),
        "attach-restart" => attach(true),
        "stop" => Ask::Stop { vm },
        "restart" => Ask::Restart { vm },
        "start" => Ask::Start {
            vm: "batch".to_string(),
        },
        "detach" => Ask::Detach {
            volume: String::new(),
            vm,
        },
        _ => return None,
    })
}

/// The requests of what the sample asks for, as the desktop build makes them.
/// Its tests hold these to that.
pub(crate) fn plan(ask: &Ask) -> Option<Plan> {
    let requests: &[&str] = match ask {
        Ask::Make(form) if *form == self::form(form.noun) => match form.noun {
            Noun::Volume => &[include_str!("sample/volume.json")],
            Noun::Network => &[include_str!("sample/network.json")],
            Noun::Vm => &[include_str!("sample/vm.json")],
        },
        Ask::Stop { vm } if vm == "db" => &[include_str!("sample/stop.json")],
        Ask::Restart { vm } if vm == "db" => &[include_str!("sample/restart.json")],
        Ask::Start { vm } if vm == "batch" => &[include_str!("sample/start.json")],
        ask if *ask == attach(false) => &[include_str!("sample/attach.json")],
        ask if *ask == attach(true) => &[
            include_str!("sample/attach.json"),
            include_str!("sample/restart.json"),
        ],
        _ => return None,
    };
    Some(Plan {
        ask: ask.clone(),
        requests: requests.iter().map(|r| r.trim_end().to_string()).collect(),
        ready: None,
    })
}

fn did(by: &str, outcome: &str, host: Option<&str>) -> Sent {
    Sent::Did {
        by: by.to_string(),
        outcome: outcome.to_string(),
        host: host.map(str::to_string),
        decision: "/proc/admission@512".to_string(),
        answer: format!(
            "/proc/{}@688",
            if by == "vm-placement" { by } else { "ipam" }
        ),
        passed: Vec::new(),
    }
}

fn refused(by: &str, word: &str, reason: &str, passed: &[(&str, &str)]) -> Sent {
    Sent::Refused {
        by: by.to_string(),
        word: word.to_string(),
        reason: reason.to_string(),
        decision: "/proc/admission@512".to_string(),
        answer: (by == "vm-placement").then(|| "/proc/vm-placement@688".to_string()),
        passed: passed
            .iter()
            .map(|(host, why)| (host.to_string(), why.to_string()))
            .collect(),
    }
}

/// What the last request came to.
pub(super) fn last(shown: &str) -> Option<Last> {
    let make = |noun| Ask::Make(form(noun));
    let placed = "vm-placement";
    let changed = || did(placed, "changed", None);
    let (ask, steps, over) = match shown {
        "volume-asking" => (make(Noun::Volume), Vec::new(), false),
        "volume-made" => (
            make(Noun::Volume),
            vec![(Step::First, did(placed, "made", None))],
            true,
        ),
        "network-made" => (
            make(Noun::Network),
            vec![(Step::First, did("the address controller", "made", None))],
            true,
        ),
        "network-refused" => (
            make(Noun::Network),
            vec![(
                Step::First,
                refused(
                    "admission",
                    "no_grant",
                    "You have no network.create on network:printers.",
                    &[],
                ),
            )],
            true,
        ),
        "vm-refused" => (
            make(Noun::Vm),
            vec![(
                Step::First,
                refused(
                    placed,
                    "no_room",
                    "No machine can take it.",
                    &[
                        ("worker-1", "it has 2 GiB of memory free"),
                        ("worker-3", "it has 31 GiB of disk free"),
                    ],
                ),
            )],
            true,
        ),
        "vm-maybe" => (
            make(Noun::Vm),
            vec![(
                Step::First,
                Sent::Maybe("No answer within 5 seconds.".to_string()),
            )],
            true,
        ),
        "vm-made" => (
            make(Noun::Vm),
            vec![(Step::First, did(placed, "placed", Some("worker-3")))],
            true,
        ),
        "attached" => (attach(false), vec![(Step::First, changed())], true),
        "restarting" => (attach(true), vec![(Step::First, changed())], false),
        "restarted" => (
            attach(true),
            vec![(Step::First, changed()), (Step::Restart, changed())],
            true,
        ),
        "not-restarted" => (
            attach(true),
            vec![
                (Step::First, changed()),
                (
                    Step::Restart,
                    refused(
                        "admission",
                        "no_grant",
                        "You have no vm.stop on vm:db.",
                        &[],
                    ),
                ),
            ],
            true,
        ),
        _ => return None,
    };
    Some(Last {
        place: Place::Sample,
        ask,
        steps,
        over,
    })
}
