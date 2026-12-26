//! Makes, starts, stops, attaches and detaches on a cluster, as the person
//! using the app. In the desktop build only. With src/starting.rs and
//! src/running.rs, the only files that name `ninelives-start` (I2). What is
//! checked and what is sent is that crate's, as it is for `fx vm`, `fx volume`
//! and `fx network`.

use std::rc::Rc;
use std::time::Duration;

use ninelives_reader::felix::Felix;
use ninelives_start::describe::{self, Flags};
use ninelives_start::given;
use ninelives_start::restart::{self, Halted, Restart, Waits};
use ninelives_start::typed::{self, CONTROL, Request, Settled};
pub(crate) use ninelives_start::vm::Known;
use ninelives_start::vm::{self, Change};
use ninelives_start::{Stopped, connect as as_writer};

use crate::changes::form::{self, Form, Part};
use crate::changes::{Ask, Faults, Noun, Plan, Sent, Step};
use crate::connect;
use crate::follow::{cut, hides};
use crate::starting::sentence;

/// How long to wait for the answers to one request.
const WAIT: Duration = Duration::from_secs(30);
const WAITS: Waits = Waits {
    answer: WAIT,
    // Its machine ends it after two minutes if it does not power down.
    off: Duration::from_secs(180),
    disk: Duration::from_secs(180),
};
/// The pause in typing after which the cluster is asked.
const PAUSE: Duration = Duration::from_millis(400);
/// The most characters shown of a word or a name from the cluster.
const MOST: usize = 80;
/// The same of what is wrong.
const LONG: usize = 400;

/// What is sent for a plan.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Ready {
    One(Request),
    Restart(Restart),
}

/// Text that is put in a sentence of the page's, without its flag's name.
type Checked<T = ()> = Result<T, String>;

/// What is wrong with what was asked for, as far as can be said without the
/// cluster. The checks are fx's.
pub(crate) fn faults(ask: &Ask) -> Faults {
    let mut out = Faults::new();
    let mut hold = |place: &str, checked: Checked| {
        if let Err(why) = checked {
            out.insert(place.to_string(), cut(&why, LONG));
        }
    };
    let vm = |name: &str| needed(name, "", |n| given::vm_name(n).map(drop));
    let volume = |name: &str| needed(name, "", |n| given::volume_name(n).map(drop));
    match ask {
        Ask::Start { vm: name } | Ask::Stop { vm: name } => hold(form::VM, vm(name)),
        Ask::Attach {
            volume: v,
            vm: name,
            serial,
            ..
        } => {
            hold(form::VOLUME, volume(v));
            hold(form::VM, vm(name));
            if !serial.is_empty() {
                hold(form::SERIAL, given::serial("this", serial));
            }
        }
        Ask::Detach {
            volume: v,
            vm: name,
        } => {
            hold(form::VOLUME, volume(v));
            hold(form::VM, vm(name));
        }
        Ask::Make(form) => {
            for (place, why) in filled(form) {
                out.insert(place, cut(&why, LONG));
            }
            // What is wrong with no one field shows once each is right.
            if out.is_empty()
                && let Err(why) = make(form)
            {
                let (place, why) = match why.strip_prefix("on is ") {
                    Some(why) => (form::LABELS, format!("holds {why}")),
                    None => (form::WHOLE, why),
                };
                out.insert(place.to_string(), cut(&why, LONG));
            }
        }
    }
    out
}

/// `text` as it has to be, or that it is needed.
fn needed(text: &str, such: &str, check: impl Fn(&str) -> Checked) -> Checked {
    if text.is_empty() {
        return Err(format!("is needed{such}"));
    }
    check(text)
}

/// What is wrong with each field of a form.
fn filled(form: &Form) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut hold = |place: &str, checked: Checked| {
        if let Err(why) = checked {
            found.push((place.to_string(), why));
        }
    };
    let name = form.name();
    let labels = || {
        let all = form.words(form::LABELS);
        all.iter().try_for_each(|l| given::machine_or_label(l))
    };
    match form.noun {
        Noun::Volume => {
            hold(
                form::NAME,
                needed(name, "", |n| given::volume_name(n).map(drop)),
            );
            hold(form::SIZE, size(form.text(form::SIZE)));
            if let Some(image) = form.given(form::IMAGE) {
                hold(form::IMAGE, given::image("this", image));
            }
            if let Some(machine) = form.given(form::MACHINE) {
                hold(form::MACHINE, given::machine_or_label(machine));
            }
            hold(form::LABELS, labels());
        }
        Noun::Network => {
            hold(
                form::NAME,
                needed(name, "", |n| given::network_name(n).map(drop)),
            );
            hold(
                form::SUBNET,
                needed(form.text(form::SUBNET), ", such as 10.20.0.0/24", |t| {
                    given::cidr("the range", t).map(drop)
                }),
            );
            hold(
                form::POOL,
                needed(
                    form.text(form::POOL),
                    ", such as 10.20.0.100-10.20.0.199",
                    |t| given::pool("this", t).map(drop),
                ),
            );
            if let Some(gateway) = form.given(form::GATEWAY) {
                hold(form::GATEWAY, given::address("this", gateway).map(drop));
            }
            let servers = form.words(form::DNS);
            hold(form::DNS, given::dns("a DNS server", &servers).map(drop));
            if let Some(vlan) = form.given(form::VLAN).filter(|_| !form.lan) {
                hold(form::VLAN, given::vlan("this", vlan).map(drop));
            }
        }
        Noun::Vm => {
            hold(
                form::NAME,
                needed(name, "", |n| given::vm_name(n).map(drop)),
            );
            hold(
                form::VCPUS,
                needed(form.text(form::VCPUS), "", |t| {
                    describe::vcpus("this", t).map(drop)
                }),
            );
            hold(
                form::MEMORY,
                needed(form.text(form::MEMORY), ", such as 2GiB or 2048MiB", |t| {
                    describe::memory("the memory", t).map(drop)
                }),
            );
            for disk in &form.disks {
                if disk.there {
                    let place = disk.place(Part::Volume);
                    let volume = form.text(&place);
                    let named = |n: &str| given::volume_name(n).map(drop);
                    hold(&place, needed(volume, "", named));
                    continue;
                }
                let place = disk.place(Part::Size);
                hold(&place, size(form.text(&place)));
                let place = disk.place(Part::Image);
                if let Some(image) = form.given(&place) {
                    hold(&place, given::image("this", image));
                }
                let place = disk.place(Part::Name);
                if let Some(name) = form.given(&place) {
                    hold(&place, given::volume_name(name).map(drop));
                }
            }
            let cards = form.words(form::NETWORKS);
            let cards = cards.iter().try_for_each(|n| {
                let card = describe::nic("the network", n);
                card.map(drop)
            });
            hold(form::NETWORKS, cards);
            hold(form::LABELS, labels());
            let told = form.given(form::HOST_NAME).is_some() || !form.keys().is_empty();
            if told && form.given(form::USER).is_none() {
                let why = "is needed: the public keys and the host name are told to cloud-init \
                           with the user it makes";
                hold(form::USER, Err(why.to_string()));
            }
            if let Some(host) = form.given(form::HOST_NAME) {
                hold(form::HOST_NAME, describe::host_name("this", host));
            }
            // It would be in the request, which stays in the log.
            if form.typed(form::KEYS).contains("PRIVATE KEY") {
                let why = "holds a private key. Take it out and give the public one, from the \
                           file that ends in .pub";
                hold(form::KEYS, Err(why.to_string()));
            }
        }
    }
    found
}

fn size(text: &str) -> Checked {
    needed(text, ": its size in GiB, such as 100", |t| {
        given::gib("the size", t).map(drop)
    })
}

/// The request that makes what a form describes.
fn make(form: &Form) -> Checked<Request> {
    let name = form.name();
    match form.noun {
        Noun::Volume => Ok(given::volume_create(
            &given::volume_name(name)?,
            given::gib("the size", form.text(form::SIZE))?,
            form.given(form::IMAGE),
            form.given(form::MACHINE),
            &form.words(form::LABELS),
        )),
        Noun::Network => {
            let network = given::Network {
                lan: form.lan,
                subnet: given::cidr("the range", form.text(form::SUBNET))?,
                pool: given::pool("this", form.text(form::POOL))?,
                gateway: form
                    .given(form::GATEWAY)
                    .map(|g| given::address("this", g))
                    .transpose()?,
                dns: given::dns("a DNS server", &form.words(form::DNS))?,
                vlan: form
                    .given(form::VLAN)
                    .filter(|_| !form.lan)
                    .map(|v| given::vlan("this", v))
                    .transpose()?,
            };
            let name = given::network_name(name)?;
            Ok(given::request("network/create", &name, network.body()?))
        }
        Noun::Vm => {
            let name = given::vm_name(name)?;
            let one = |place: &str| form.given(place).map(str::to_string);
            let keys = form.keys();
            let flags = Flags {
                vcpus: one(form::VCPUS),
                memory: one(form::MEMORY),
                image: None,
                user: one(form::USER),
                host_name: one(form::HOST_NAME),
                disks: form.disks.iter().map(|d| form.disk(d)).collect(),
                networks: form.words(form::NETWORKS),
                labels: form.words(form::LABELS),
                ssh_keys: if keys.is_empty() {
                    Vec::new()
                } else {
                    vec![String::new()]
                },
            };
            let body = describe::described(&name, &flags, |_| Ok(keys.clone()))?;
            describe::check(&body)?;
            Ok(given::request("vm/create", &name, body))
        }
    }
}

/// The plan of what needs nothing from the cluster first.
pub(crate) fn made(ask: &Ask) -> Option<Plan> {
    if !faults(ask).is_empty() {
        return None;
    }
    let request = match ask {
        Ask::Make(form) => make(form).ok()?,
        Ask::Start { vm } => given::vm_start(vm),
        Ask::Stop { vm } => given::vm_stop(vm),
        Ask::Attach { .. } | Ask::Detach { .. } => return None,
    };
    Some(one(ask, request))
}

/// The request as it is sent, laid out for a person. A VM's description
/// comes from the log, so what would turn or hide the text is written as JSON
/// escapes it, which is still the same request.
fn laid(request: &Request) -> String {
    let mut out = String::new();
    for c in request.shown().chars() {
        if c == '\n' || !hides(c) {
            out.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0; 2]) {
            out.push_str(&format!("\\u{unit:04x}"));
        }
    }
    out
}

fn one(ask: &Ask, request: Request) -> Plan {
    Plan {
        ask: ask.clone(),
        requests: vec![laid(&request)],
        ready: Some(Ready::One(request)),
    }
}

/// What a change of `vm` is made from. What was read before is not read again.
/// It reads only.
pub(crate) async fn look(
    on: connect::Form,
    vm: String,
    had: Option<Rc<Known>>,
) -> Result<Rc<Known>, String> {
    tokio::time::sleep(PAUSE).await;
    let conn = crate::live::conn(&on)
        .map_err(|_| "The connection's settings are not complete.".to_string())?;
    let reader = Felix::connect(&conn)
        .await
        .map_err(|why| sentence(&format!("{why:#}")))?;
    let volumes = had.map(|had| had.volumes.clone());
    let known = Known::read(&reader.beside(CONTROL), &vm, volumes).await;
    known.map(Rc::new).map_err(|why| sentence(&why))
}

/// The VM and what an attach or a detach changes of it.
fn change(ask: &Ask) -> Option<(&str, Change)> {
    match ask {
        Ask::Attach {
            volume, vm, serial, ..
        } => {
            let change = Change::AttachVolume {
                volume: volume.clone(),
                serial: Some(serial.clone()).filter(|s| !s.is_empty()),
            };
            Some((vm, change))
        }
        Ask::Detach { volume, vm } => Some((vm, Change::DetachVolume(volume.clone()))),
        _ => None,
    }
}

/// An attach or a detach is the VM's description whole, with one disk more or
/// less, so it is made from the one admission granted last. It reads nothing,
/// so it can be made anew at each key.
pub(crate) fn planned(known: &Known, ask: &Ask) -> Result<Plan, String> {
    let Some((vm, change)) = change(ask) else {
        return Err("There is nothing to look at for this.".to_string());
    };
    let Ask::Attach {
        volume,
        serial,
        restart: true,
        ..
    } = ask
    else {
        let request = known.changed(vm, &change);
        return request
            .map(|request| one(ask, request))
            .map_err(|why| sentence(&why));
    };
    let serial = Some(serial.clone()).filter(|s| !s.is_empty());
    let request =
        restart::shown(vm, volume, serial.as_deref(), known).map_err(|why| sentence(&why))?;
    let on = |request: Request, seen| Request { seen, ..request };
    Ok(Plan {
        ask: ask.clone(),
        requests: vec![
            laid(&on(given::vm_stop(vm), request.seen)),
            // The `if` of these is the place of the one before, which is known
            // once that is sent.
            laid(&on(request.clone(), None)),
            laid(&given::vm_start(vm)),
        ],
        ready: Some(Ready::Restart(Restart {
            vm: vm.to_string(),
            volume: volume.clone(),
            serial,
            shown: request,
        })),
    })
}

/// Sends what `plan` holds, each request once, and tells what came of each.
pub(crate) async fn send(on: connect::Form, plan: Plan, mut tell: impl FnMut(Step, Sent)) {
    let first = match plan.ready {
        Some(Ready::Restart(_)) => Step::Look,
        _ => Step::Only,
    };
    let Some(ready) = plan.ready else {
        return tell(first, Sent::Kept("There is nothing to send.".to_string()));
    };
    let Ok(conn) = crate::live::conn(&on) else {
        let why = "The connection's settings are not complete.";
        return tell(first, Sent::Kept(why.to_string()));
    };
    let (reader, intake) = match as_writer(&conn).await {
        Ok(both) => both,
        Err(why) => return tell(first, Sent::Kept(sentence(&format!("{why:#}")))),
    };
    let control = reader.beside(CONTROL);
    match ready {
        Ready::One(request) => {
            // The form can have been open for long. A restart looks by itself.
            if let Some((vm, change)) = change(&plan.ask)
                && let Err(why) = vm::still(&control, vm, &change, &request).await
            {
                let why = format!("{} Open the form again.", sentence(&why));
                return tell(Step::Only, Sent::Kept(why));
            }
            let sent = typed::send(&control, &intake, &request, WAIT).await;
            tell(
                Step::Only,
                sent.map_or_else(stopped, |sent| answered(&sent)),
            );
        }
        Ready::Restart(asked) => {
            let done = |at, sent: Option<&typed::Sent>| {
                tell(step(at), sent.map_or(Sent::Seen, answered));
            };
            let ended = restart::attach(&control, &reader, &intake, &asked, WAITS, done).await;
            if let Err((at, why)) = ended.map_err(halted)
                && let Some(why) = why
            {
                tell(at, why);
            }
        }
    }
}

fn step(step: restart::Step) -> Step {
    match step {
        restart::Step::Look => Step::Look,
        restart::Step::Stop => Step::Stop,
        restart::Step::Off => Step::Off,
        restart::Step::Attach => Step::Attach,
        restart::Step::Disk => Step::Disk,
        restart::Step::Start => Step::Start,
    }
}

/// The step it ended at, and why, unless that was told of it already.
fn halted(why: Halted) -> (Step, Option<Sent>) {
    match why {
        Halted::Settled(at) => (step(at), None),
        Halted::Stopped(at, why) => (step(at), Some(stopped(why))),
        Halted::Seen(at, why) => (step(at), Some(Sent::Waited(sentence(&why)))),
        Halted::Started(at) => (step(at), Some(Sent::Taken)),
    }
}

fn stopped(why: Stopped) -> Sent {
    match why {
        Stopped::Unasked(why) => Sent::Kept(sentence(&format!("{why:#}"))),
        Stopped::MayHaveAsked { why, .. } => Sent::Maybe(sentence(&format!("{why:#}"))),
        Stopped::Unsettled { why, .. } => Sent::Unsettled(sentence(&format!("{why:#}"))),
    }
}

/// What admission and the controller answered.
fn answered(sent: &typed::Sent) -> Sent {
    let by = match sent.controller {
        "ipam" => "the address controller",
        by => by,
    };
    let at = |decision: u64| format!("/proc/admission@{decision}");
    match &sent.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => Sent::Refused {
            by: "admission".to_string(),
            word: cut(word.as_deref().unwrap_or(reason), MOST),
            reason: sentence(detail),
            decision: at(*decision),
            answer: None,
            passed: Vec::new(),
        },
        Settled::Granted {
            decision,
            answer: None,
        } => Sent::Unanswered {
            by: by.to_string(),
            decision: at(*decision),
        },
        Settled::Granted {
            decision,
            answer: Some(answer),
        } => {
            let its = format!("/proc/{}@{}", sent.controller, answer.at);
            let all = answer.passed().into_iter();
            let passed = all.map(|(host, why)| (cut(host, MOST), cut(why, LONG)));
            let passed = passed.collect();
            if answer.outcome == "refused" {
                return Sent::Refused {
                    by: by.to_string(),
                    word: cut(answer.word.as_deref().unwrap_or("no word given"), MOST),
                    reason: sentence(answer.reason.as_deref().unwrap_or("It gave no reason")),
                    decision: at(*decision),
                    answer: Some(its),
                    passed,
                };
            }
            Sent::Did {
                by: by.to_string(),
                outcome: cut(&answer.outcome, MOST),
                host: answer.host().map(|h| cut(h, MOST)),
                decision: at(*decision),
                answer: its,
                passed,
            }
        }
    }
}

#[cfg(test)]
mod tests;
