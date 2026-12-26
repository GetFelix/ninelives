use super::said::{going, said};
use super::*;

const WHY: &str = "Why.";

fn did(by: &str, outcome: &str, host: Option<&str>) -> Sent {
    Sent::Did {
        by: by.to_string(),
        outcome: outcome.to_string(),
        host: host.map(str::to_string),
        decision: "/proc/admission@8".to_string(),
        answer: format!("/proc/{by}@9"),
        passed: Vec::new(),
    }
}

fn refused() -> Sent {
    Sent::Refused {
        by: "vm-placement".to_string(),
        word: "attached".to_string(),
        reason: "It is web's.".to_string(),
        decision: "/proc/admission@8".to_string(),
        answer: Some("/proc/vm-placement@9".to_string()),
        passed: Vec::new(),
    }
}

fn silent() -> Sent {
    Sent::Unanswered {
        by: "vm-placement".to_string(),
        decision: "/proc/admission@8".to_string(),
    }
}

/// Each way in which it is not known whether a request counts.
fn unknown() -> [Sent; 3] {
    [
        silent(),
        Sent::Maybe(WHY.to_string()),
        Sent::Unsettled(WHY.to_string()),
    ]
}

fn last(ask: Ask, steps: Vec<(Step, Sent)>, over: bool) -> Last {
    Last {
        place: Place::Sample,
        ask,
        steps,
        over,
    }
}

fn attach(restart: bool) -> Ask {
    Ask::Attach {
        volume: "logs".to_string(),
        vm: "db".to_string(),
        serial: String::new(),
        restart,
    }
}

fn stop() -> Ask {
    Ask::Stop {
        vm: "db".to_string(),
    }
}

fn named(noun: Noun, name: &str) -> Ask {
    let mut form = Form::new(noun);
    form.set(form::NAME, name);
    Ask::Make(form)
}

/// The title and the rest of how `sent` is told of.
fn told(ask: Ask, sent: Sent) -> (bool, String, String) {
    let said = said(&last(ask, vec![(Step::First, sent)], true)).unwrap();
    (said.fine, said.title, said.detail)
}

#[test]
fn a_request_waits_until_the_one_before_it_is_over() {
    let mut now = None;
    assert!(begin(&mut now, Place::Sample, stop()));
    let first = now.clone();
    assert!(!begin(&mut now, Place::Sample, attach(false)));
    assert_eq!(now, first);
    // Between two steps it is not over either.
    now.as_mut().unwrap().steps.push((Step::First, silent()));
    assert!(!begin(&mut now, Place::Sample, attach(false)));
    now.as_mut().unwrap().over = true;
    assert!(begin(&mut now, Place::Sample, attach(false)));
    let now = now.unwrap();
    assert_eq!(
        (now.ask, now.steps, now.over),
        (attach(false), vec![], false)
    );
}

#[test]
fn an_answer_is_shown_on_the_pages_of_what_it_is_about() {
    assert!(attach(true).is_of(Noun::Vm, "db"));
    assert!(attach(true).is_of(Noun::Volume, "logs"));
    assert!(!attach(true).is_of(Noun::Volume, "db"));
    assert!(!attach(true).is_of(Noun::Network, "db"));
    assert!(stop().is_of(Noun::Vm, "db") && !stop().is_of(Noun::Vm, "web"));
    let made = named(Noun::Network, "lab");
    assert!(made.is_of(Noun::Network, "lab") && !made.is_of(Noun::Volume, "lab"));
    assert!(made.makes(Noun::Network) && !made.makes(Noun::Vm));
}

#[test]
fn a_command_is_shown_only_where_fx_has_one() {
    let restart = Ask::Restart {
        vm: "db".to_string(),
    };
    assert_eq!(restart.command(), None);
    let attaches = Some("fx volume attach logs db".to_string());
    assert_eq!(attach(false).command(), attaches);
    // fx has none for its second request.
    assert_eq!(attach(true).command(), attaches);
    let with_serial = Ask::Attach {
        volume: "logs".to_string(),
        vm: "db".to_string(),
        serial: "l1".to_string(),
        restart: false,
    };
    assert_eq!(
        with_serial.command().as_deref(),
        Some("fx volume attach logs db --serial l1")
    );
    let detach = Ask::Detach {
        volume: "logs".to_string(),
        vm: "db".to_string(),
    };
    assert_eq!(
        detach.command().as_deref(),
        Some("fx volume detach logs db")
    );
}

#[test]
fn what_was_done_says_what_comes_next() {
    let placement = "vm-placement";
    let (fine, title, rest) = told(
        named(Noun::Vm, "db"),
        did(placement, "placed", Some("node-1")),
    );
    assert!(fine);
    assert_eq!(title, "db is on node-1.");
    assert!(rest.contains("then it starts"));
    let (_, title, rest) = told(named(Noun::Volume, "logs"), did(placement, "made", None));
    assert_eq!(title, "logs is made.");
    assert!(rest.contains("on no machine yet"));
    let (_, title, _) = told(
        named(Noun::Volume, "logs"),
        did(placement, "made", Some("node-1")),
    );
    assert_eq!(title, "logs is made, on node-1.");
    let (fine, title, rest) = told(named(Noun::Network, "lab"), did("ipam", "made", None));
    assert_eq!(
        (fine, title.as_str(), rest.as_str()),
        (true, "lab is made.", "")
    );
    let (_, title, rest) = told(stop(), did(placement, "changed", None));
    assert_eq!(title, "db is asked to stop.");
    assert!(rest.contains("two minutes"));
    let restart = Ask::Restart {
        vm: "db".to_string(),
    };
    let (fine, title, rest) = told(restart, did(placement, "changed", None));
    assert!(fine);
    assert_eq!(title, "db is asked to restart.");
    assert!(rest.contains("two minutes") && rest.contains("runs on until that is"));
    let (_, title, rest) = told(attach(false), did(placement, "changed", None));
    assert_eq!(title, "logs is attached to db.");
    assert!(rest.starts_with("db has logs from its next start, or sooner if"));
    // An outcome of a later release is told as it is.
    let (_, title, _) = told(stop(), did(placement, "queued", None));
    assert_eq!(title, "vm-placement answered: queued.");
}

#[test]
fn a_vm_with_an_address_of_its_own_says_where_to_see_whether_it_has_it() {
    let Ask::Make(mut form) = named(Noun::Vm, "db") else {
        return;
    };
    let placed = || did("vm-placement", "placed", Some("node-1"));
    form.set(form::NETWORKS, "lab");
    let (_, _, rest) = told(Ask::Make(form.clone()), placed());
    assert!(!rest.contains("Network cards"));
    form.set(form::NETWORKS, "lab=10.0.0.4");
    let (_, _, rest) = told(Ask::Make(form), placed());
    assert!(rest.contains("Network cards"));
}

#[test]
fn a_refusal_says_who_refused_its_word_and_its_reason() {
    let last = last(stop(), vec![(Step::First, refused())], true);
    let said = said(&last).unwrap();
    assert!(!said.fine);
    assert_eq!(said.title, "vm-placement refused to stop db: attached.");
    assert_eq!(said.detail, "It is web's. Nothing was changed.");
    assert_eq!(
        said.answers,
        [
            (
                "Admission's answer".to_string(),
                "/proc/admission@8".to_string()
            ),
            (
                "vm-placement's answer".to_string(),
                "/proc/vm-placement@9".to_string()
            ),
        ]
    );
    let grant = Sent::Refused {
        by: "admission".to_string(),
        word: "no_grant".to_string(),
        reason: WHY.to_string(),
        decision: "/proc/admission@8".to_string(),
        answer: None,
        passed: Vec::new(),
    };
    let (_, title, _) = told(named(Noun::Volume, "logs"), grant);
    assert_eq!(
        title,
        "Admission refused to make the volume logs: no_grant."
    );
}

#[test]
fn a_request_whose_answer_is_lost_may_have_been_sent() {
    for sent in unknown() {
        let (fine, title, rest) = told(named(Noun::Volume, "logs"), sent.clone());
        assert!(!fine);
        assert!(!title.contains("not sent"), "{title}");
        assert!(
            rest.contains("Look for logs among the volumes before you ask again"),
            "{rest}"
        );
        let (_, _, rest) = told(stop(), sent);
        assert!(rest.contains("Look at db's page before you ask again"));
    }
    let (_, title, _) = told(stop(), Sent::Maybe(WHY.to_string()));
    assert_eq!(title, "The request to stop db may have been sent.");
    let (_, title, rest) = told(stop(), Sent::Kept(WHY.to_string()));
    assert_eq!(title, "The request to stop db was not sent.");
    assert_eq!(rest, WHY);
}

/// How an attach with a restart that ended with `sent` for its first request, or
/// for its second, is told of.
fn ended(step: Step, sent: Sent) -> String {
    let mut steps = vec![(Step::First, did("vm-placement", "changed", None))];
    if step == Step::First {
        steps.clear();
    }
    steps.push((step, sent));
    let said = said(&last(attach(true), steps, true)).unwrap();
    assert!(!said.fine, "{step:?}");
    format!("{} {}", said.title, said.detail)
}

/// Admission's word for a request about what somebody else changed.
fn changed_since() -> Sent {
    Sent::Refused {
        by: "admission".to_string(),
        word: "changed_since".to_string(),
        reason: WHY.to_string(),
        decision: "/proc/admission@8".to_string(),
        answer: None,
        passed: Vec::new(),
    }
}

/// The VM was not asked for anything then, so it is as it was.
#[test]
fn an_attach_that_fails_says_that_the_vm_was_not_restarted() {
    for sent in [refused(), changed_since()] {
        let text = ended(Step::First, sent);
        assert!(
            text.contains("Nothing was changed.") && text.ends_with("db was not asked to restart."),
            "{text}"
        );
    }
    let text = ended(Step::First, Sent::Kept(WHY.to_string()));
    assert_eq!(
        text,
        "The request to attach logs to db was not sent. Why. db was not asked to restart."
    );
    for sent in unknown() {
        let text = ended(Step::First, sent);
        assert!(!text.contains("Nothing was changed"), "{text}");
        assert!(text.contains("Look at db's page before you ask again"));
        assert!(
            text.ends_with(
                "db was not asked to restart. If logs is under Disks there, press Restart to give it to db now."
            ),
            "{text}"
        );
    }
    // An outcome of a later release is not taken for a yes.
    let text = ended(Step::First, did("vm-placement", "queued", None));
    assert!(text.starts_with("vm-placement answered: queued."));
    assert!(text.contains("db was not asked to restart"));
}

#[test]
fn a_restart_that_fails_says_that_the_attach_was_done() {
    let next = "db has logs from its next start, or sooner if its machine can give it";
    let no_grant = Sent::Refused {
        by: "admission".to_string(),
        word: "no_grant".to_string(),
        reason: WHY.to_string(),
        decision: "/proc/admission@8".to_string(),
        answer: None,
        passed: Vec::new(),
    };
    let text = ended(Step::Restart, no_grant);
    assert!(
        text.starts_with(
            "logs is attached to db, and admission refused to restart it: no_grant. Why. The restart changed nothing."
        ),
        "{text}"
    );
    assert!(text.contains(next), "{text}");
    let text = ended(Step::Restart, Sent::Kept(WHY.to_string()));
    assert!(text.starts_with("logs is attached to db, and the restart was not sent. Why."));
    assert!(text.contains(next) && text.contains("press Restart"));

    // It may have been stopped, or the volume taken from it.
    let text = ended(Step::Restart, changed_since());
    assert!(text.contains("somebody else asked for something about db meanwhile"));
    assert!(text.contains("what is wanted of it now") && !text.contains(next));

    for sent in unknown() {
        let text = ended(Step::Restart, sent);
        assert!(text.starts_with("logs is attached to db, and the restart "));
        assert!(!text.contains("changed nothing"), "{text}");
        assert!(text.contains("The restart may still come."), "{text}");
        assert!(text.contains("would restart it once more"), "{text}");
    }
    let text = ended(Step::Restart, did("vm-placement", "queued", None));
    assert!(text.contains("vm-placement answered the restart: queued."));
}

/// Nobody looked at the VM after its attach.
#[test]
fn no_state_is_claimed_that_was_not_seen() {
    for step in [Step::First, Step::Restart] {
        let all = [refused(), changed_since(), Sent::Kept(WHY.to_string())];
        for sent in all.into_iter().chain(unknown()) {
            let text = ended(step, sent);
            for claim in ["db is off", "db runs", "is stopped"] {
                assert!(!text.contains(claim), "{step:?}: {text}");
            }
        }
    }
    // By itself, the form that is opened again is made of what is there now.
    let (_, _, rest) = told(attach(false), changed_since());
    assert!(rest.contains("Open it again"), "{rest}");
}

/// A start before that is granted too, and the VM runs without the disk.
#[test]
fn an_attach_says_when_the_vm_can_be_started() {
    let (_, _, rest) = told(attach(false), did("vm-placement", "changed", None));
    assert!(rest.contains("Disks on db's page lists it without “not handed over yet”"));
}

#[test]
fn an_attach_and_a_restart_that_are_done_show_every_answer() {
    let changed = || did("vm-placement", "changed", None);
    let mut now = last(attach(true), Vec::new(), false);
    assert!(going(&now).unwrap().starts_with("Step 1 of 2: attaching"));
    now.steps.push((Step::First, changed()));
    assert_eq!(said(&now), None);
    assert!(going(&now).unwrap().starts_with("Step 2 of 2: logs is"));
    now.steps.push((Step::Restart, changed()));
    now.over = true;
    assert_eq!(going(&now), None);
    let said = said(&now).unwrap();
    assert!(said.fine);
    assert_eq!(
        said.title,
        "logs is attached to db, and db is asked to restart."
    );
    // `vm-placement` holds the restart back for as long as the disk is not there.
    assert!(said.detail.contains("Until then db runs on"));
    assert!(said.detail.contains("at the top of db's page"));
    let whose: Vec<&str> = said.answers.iter().map(|(w, _)| w.as_str()).collect();
    assert_eq!(
        whose,
        [
            "Admission's answer to the attach",
            "vm-placement's answer to the attach",
            "Admission's answer to the restart",
            "vm-placement's answer to the restart",
        ]
    );
}

/// What was filled in is there again after a refusal, and gone once it was
/// made.
#[test]
fn a_form_that_was_refused_need_not_be_typed_again() {
    let ask = named(Noun::Volume, "logs");
    let again = |noun, sent| {
        let last = last(ask.clone(), vec![(Step::First, sent)], true);
        begun(noun, Some(&last), None).name().to_string()
    };
    assert_eq!(again(Noun::Volume, refused()), "logs");
    assert_eq!(again(Noun::Network, refused()), "");
    assert_eq!(again(Noun::Volume, did("vm-placement", "made", None)), "");
    assert_eq!(begun(Noun::Vm, None, None), Form::new(Noun::Vm));
}

#[test]
fn a_disk_that_is_taken_away_takes_its_fields() {
    let mut form = Form::new(Noun::Vm);
    form.add_disk();
    let size = |form: &Form, n: usize| form.disks[n].place(form::Part::Size);
    let second = size(&form, 1);
    form.set(&second, "9");
    let id = form.disks[1].id;
    form.drop_disk(id);
    form.add_disk();
    assert_eq!(form.text(&size(&form, 1)), "");
}

#[test]
fn a_fault_is_said_once_the_person_left_the_field() {
    let mut filling = form::Filling::of(Form::new(Noun::Volume));
    let mut faults = Faults::new();
    faults.insert(form::NAME.to_string(), "is needed".to_string());
    assert_eq!(filling.said(&faults, form::NAME), None);
    filling.see(form::NAME);
    assert!(filling.said(&faults, form::NAME).is_some());
    let mut tried = form::Filling::of(Form::new(Noun::Volume));
    tried.tried = true;
    assert!(tried.said(&faults, form::NAME).is_some());
}

#[test]
fn every_state_the_page_check_asks_for_is_there() {
    let pages = include_str!("../../../../scripts/mission_control_pages.py");
    let mut seen = 0;
    for rest in pages.split("?state=ask-").skip(1) {
        let state = rest.split('"').next().unwrap_or_default();
        // `filled` is a form with nothing sent.
        let there = sample::last(state).is_some() || sample::opened(state).is_some();
        assert!(there || state == "filled", "{state}");
        seen += 1;
    }
    assert!(seen > 10, "{seen}");
}
