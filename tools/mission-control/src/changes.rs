//! Changing a cluster's virtual machines, volumes and networks, as `fx vm`,
//! `fx volume` and `fx network` do: what a person asks for, what is sent for
//! it, and what became of it. The desktop build asks the cluster
//! (src/changing.rs). The web build sends nothing (I2), so there the pages only
//! show what would be sent.

// Only the desktop build makes most of these; the pages show them all.
#![cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]

pub(crate) mod form;
pub(crate) mod said;
mod sample;

use std::collections::BTreeMap;
use std::rc::Rc;

use dioxus::prelude::*;

use crate::connect;
use crate::feed::Place;
use form::Form;

/// What can be made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Noun {
    Vm,
    Volume,
    Network,
}

impl Noun {
    pub(crate) fn named(noun: &str) -> Option<Noun> {
        Some(match noun {
            "vm" => Noun::Vm,
            "volume" => Noun::Volume,
            "network" => Noun::Network,
            _ => return None,
        })
    }

    /// As its page's address has it.
    pub(crate) fn noun(self) -> &'static str {
        match self {
            Noun::Vm => "vm",
            Noun::Volume => "volume",
            Noun::Network => "network",
        }
    }

    pub(crate) fn words(self) -> &'static str {
        match self {
            Noun::Vm => "virtual machine",
            Noun::Volume => "volume",
            Noun::Network => "network",
        }
    }
}

/// What a person asks for.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Ask {
    Make(Form),
    Start {
        vm: String,
    },
    Stop {
        vm: String,
    },
    Attach {
        volume: String,
        vm: String,
        /// What the guest sees the disk by. The cluster names it if empty.
        serial: String,
        /// Stop the VM, attach, and start it again, in place of waiting for
        /// its next start.
        restart: bool,
    },
    Detach {
        volume: String,
        vm: String,
    },
}

impl Ask {
    /// Whether it is about `name`, for the page of that thing.
    pub(crate) fn is_of(&self, noun: Noun, name: &str) -> bool {
        match (self, noun) {
            (Ask::Make(form), _) => form.noun == noun && form.name() == name,
            (Ask::Start { vm } | Ask::Stop { vm }, Noun::Vm) => vm == name,
            (Ask::Attach { vm, .. } | Ask::Detach { vm, .. }, Noun::Vm) => vm == name,
            (Ask::Attach { volume, .. } | Ask::Detach { volume, .. }, Noun::Volume) => {
                volume == name
            }
            _ => false,
        }
    }

    /// Whether it makes one of these, for the list of them.
    pub(crate) fn makes(&self, noun: Noun) -> bool {
        matches!(self, Ask::Make(form) if form.noun == noun)
    }

    /// The VM whose description the request is made from, for one that is made
    /// from what the cluster keeps.
    pub(crate) fn reads(&self) -> Option<&str> {
        match self {
            Ask::Attach { vm, .. } | Ask::Detach { vm, .. } => Some(vm),
            Ask::Make(_) | Ask::Start { .. } | Ask::Stop { .. } => None,
        }
    }

    /// The `fx` commands that send the same, in order.
    pub(crate) fn commands(&self) -> Vec<String> {
        let q = crate::library::form::quoted;
        match self {
            Ask::Make(form) => vec![form.command()],
            Ask::Start { vm } => vec![format!("fx vm start {}", q(vm))],
            Ask::Stop { vm } => vec![format!("fx vm stop {}", q(vm))],
            Ask::Attach {
                volume,
                vm,
                serial,
                restart,
            } => {
                let mut attach = format!("fx volume attach {} {}", q(volume), q(vm));
                if !serial.is_empty() {
                    attach.push_str(&format!(" --serial {}", q(serial)));
                }
                if !restart {
                    return vec![attach];
                }
                vec![
                    format!("fx vm stop {}", q(vm)),
                    attach,
                    format!("fx vm start {}", q(vm)),
                ]
            }
            Ask::Detach { volume, vm } => {
                vec![format!("fx volume detach {} {}", q(volume), q(vm))]
            }
        }
    }
}

/// What is wrong, by the place of the field, and by [`form::WHOLE`] what is
/// wrong with no one field.
pub(crate) type Faults = BTreeMap<String, String>;

/// What is sent for `ask`, once a person has seen it.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Plan {
    pub(crate) ask: Ask,
    /// Each request as it is published, in order.
    pub(crate) requests: Vec<String>,
    /// The same, for what sends them. The sample has nothing to send.
    pub(crate) ready: Option<Ready>,
}

/// One step of what was asked for. Only an attach with a restart has several.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Step {
    /// The one request, where there is only one.
    Only,
    /// What is there is looked at before anything is sent.
    Look,
    Stop,
    /// The VM is seen to be off.
    Off,
    Attach,
    /// The VM's machine has the volume ready for it.
    Disk,
    Start,
}

/// What became of a step.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Sent {
    /// Admission or the controller said no. Nothing changed.
    Refused {
        /// Who said no.
        by: String,
        word: String,
        reason: String,
        /// Where the answers are, as paths in `system`.
        decision: String,
        answer: Option<String>,
        /// The machines that could not take it, and why.
        passed: Vec<(String, String)>,
    },
    /// The controller did it, or began to.
    Did {
        by: String,
        /// In the controller's word, such as `placed`.
        outcome: String,
        host: Option<String>,
        decision: String,
        answer: String,
        passed: Vec<(String, String)>,
    },
    /// Admission accepted it, and the controller has not answered.
    Unanswered { by: String, decision: String },
    /// What was waited for came true.
    Seen,
    /// It did not, and why. Nothing was sent for this step.
    Waited(String),
    /// Somebody else started the VM meanwhile.
    Taken,
    /// Nothing was sent, and why.
    Kept(String),
    /// It is not known whether the request arrived.
    Maybe(String),
    /// The request arrived, and admission has not answered.
    Unsettled(String),
}

/// The last thing this window asked for, and what became of it.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Last {
    /// The cluster it was sent to.
    pub(crate) place: Place,
    pub(crate) ask: Ask,
    /// The steps that are over, in order.
    pub(crate) steps: Vec<(Step, Sent)>,
    /// Nothing more is sent or waited for.
    pub(crate) over: bool,
}

/// Whether the last one is not over, so the next has to wait.
fn waits(last: Option<&Last>) -> bool {
    last.is_some_and(|l| !l.over)
}

/// Sends one thing at a time, and never one by itself. The app holds it, not
/// the page or the console: a person who goes elsewhere meanwhile still finds
/// the answer.
#[derive(Clone, Copy)]
pub(crate) struct Changer {
    pub(crate) last: Signal<Option<Last>>,
    pub(crate) send: Callback<Plan>,
    /// The state the page check asked the sample for. Read once: the router
    /// writes the address anew without it.
    pub(crate) shown: Signal<Option<String>>,
}

impl Changer {
    pub(crate) fn asking(&self) -> bool {
        waits(self.last.read().as_ref())
    }

    /// Drops the last answer, once there is one.
    pub(crate) fn forget(&mut self) {
        if !waits(self.last.peek().as_ref()) {
            self.last.set(None);
        }
    }
}

/// Notes that `ask` is sent to `place`, unless the one before is not over.
fn begin(last: &mut Option<Last>, place: Place, ask: Ask) -> bool {
    if waits(last.as_ref()) {
        return false;
    }
    *last = Some(Last {
        place,
        ask,
        steps: Vec::new(),
        over: false,
    });
    true
}

/// A changer for the cluster `on` names when something is sent. For the app
/// alone.
pub(crate) fn use_changer(on: Signal<Option<connect::Form>>) -> Changer {
    let shown = use_signal(sample::asked);
    let mut last = use_signal(|| shown.peek().as_deref().and_then(sample::last));
    // A callback's tasks belong to the scope it was made in, the app's.
    let send = use_callback(move |plan: Plan| {
        let Some(on) = on.peek().clone() else {
            return;
        };
        let mut now = last.peek().clone();
        if !begin(&mut now, on.place(), plan.ask.clone()) {
            return;
        }
        last.set(now);
        spawn(async move {
            let tell = |step, sent| {
                if let Some(last) = last.write().as_mut() {
                    last.steps.push((step, sent));
                }
            };
            send(on, plan, tell).await;
            if let Some(last) = last.write().as_mut() {
                last.over = true;
            }
        });
    });
    Changer { last, send, shown }
}

/// What the cluster was read for before an attach or a detach is sent.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Look {
    /// What was filled in is not to be asked for yet.
    Nothing,
    Looking,
    Found(Box<Plan>),
    /// It cannot be asked for, or not be read, and why. Nothing was sent.
    Cannot(String),
}

/// What is to be sent for `ask`, and the turn, which reads the cluster again
/// when it is raised. What the request is made from is read once for each VM,
/// and not again as the rest is filled in: it can be a million records. The
/// request names what was read as its `if`, so an old one is refused.
pub(crate) fn use_plan(ask: ReadSignal<Option<Ask>>) -> (Look, Signal<u32>) {
    let on = use_context::<connect::First>().cluster;
    let turn = use_signal(|| 0_u32);
    let mut kept = use_signal(|| None::<Rc<Known>>);
    let vm = use_memo(move || {
        let ask = ask()?;
        let vm = ask.reads()?.to_string();
        (!faults(&ask).contains_key(form::VM)).then_some(vm)
    });
    let read = use_resource(move || {
        let (vm, turn, on) = (vm(), turn(), on.peek().clone());
        async move {
            let vm = vm?;
            let had = kept.peek().clone();
            let found = look(on?, vm.clone(), had).await;
            if let Ok(known) = &found {
                kept.set(Some(known.clone()));
            }
            Some((vm, turn, found))
        }
    });
    let found = |plan| Look::Found(Box::new(plan));
    let look = match ask().filter(|ask| faults(ask).is_empty()) {
        None => Look::Nothing,
        // Nothing is read for these, or there is only the sample.
        Some(ask) if ask.reads().is_none() => made(&ask).map_or(Look::Nothing, found),
        Some(ask) if on.peek().is_none() => sample::plan(&ask).map_or(Look::Nothing, found),
        Some(ask) => match &*read.read() {
            Some(Some((of, at, known))) if Some(of.as_str()) == ask.reads() && *at == turn() => {
                let plan = known.as_ref().map_err(Clone::clone);
                match plan.and_then(|known| planned(known, &ask)) {
                    Ok(plan) => found(plan),
                    Err(why) => Look::Cannot(why),
                }
            }
            _ => Look::Looking,
        },
    };
    (look, turn)
}

/// What the page check asks the sample to have open, and filled in.
pub(crate) fn opened(shown: Option<&str>) -> Option<Ask> {
    sample::opened(shown?)
}

/// The form to begin with: what was sent last if it was not done, so that it
/// need not be typed again, or else an empty one.
pub(crate) fn begun(noun: Noun, last: Option<&Last>, shown: Option<&str>) -> Form {
    if let Some(Last {
        ask: Ask::Make(form),
        ..
    }) = last.filter(|l| l.ask.makes(noun) && !said::made(l))
    {
        return form.clone();
    }
    match shown {
        Some(_) => sample::form(noun),
        None => Form::new(noun),
    }
}

#[cfg(all(feature = "desktop", unix))]
use crate::changing::{Known, look, planned, send};
#[cfg(all(feature = "desktop", unix))]
pub(crate) use crate::changing::{Ready, faults, made};

/// Only the desktop build has something to send.
#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) type Ready = ();
#[cfg(not(all(feature = "desktop", unix)))]
type Known = ();

/// What is wrong with what was filled in is said by the code that sends it,
/// which this build has not got.
#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn faults(_: &Ask) -> Faults {
    Faults::new()
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn made(ask: &Ask) -> Option<Plan> {
    sample::plan(ask)
}

#[cfg(not(all(feature = "desktop", unix)))]
async fn look(_: connect::Form, _: String, _: Option<Rc<Known>>) -> Result<Rc<Known>, String> {
    Err("This build reads no cluster.".to_string())
}

#[cfg(not(all(feature = "desktop", unix)))]
fn planned(_: &Known, _: &Ask) -> Result<Plan, String> {
    Err("This build reads no cluster.".to_string())
}

#[cfg(not(all(feature = "desktop", unix)))]
async fn send(_: connect::Form, _: Plan, mut tell: impl FnMut(Step, Sent)) {
    tell(
        Step::Only,
        Sent::Kept("This build sends nothing.".to_string()),
    );
}

#[cfg(all(test, feature = "desktop", unix))]
pub(crate) use sample::{form as sample_form, plan as sample_plan};

#[cfg(test)]
mod tests;
