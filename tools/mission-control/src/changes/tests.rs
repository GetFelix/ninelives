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
    let said = said(&last(ask, vec![(Step::Only, sent)], true)).unwrap();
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
    now.as_mut().unwrap().steps.push((Step::Stop, silent()));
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
fn a_restart_is_three_commands_and_the_rest_are_one() {
    assert_eq!(
        attach(true).commands(),
        [
            "fx vm stop db",
            "fx volume attach logs db",
            "fx vm start db"
        ]
    );
    let with_serial = Ask::Attach {
        volume: "logs".to_string(),
        vm: "db".to_string(),
        serial: "l1".to_string(),
        restart: false,
    };
    assert_eq!(
        with_serial.commands(),
        ["fx volume attach logs db --serial l1"]
    );
    let detach = Ask::Detach {
        volume: "logs".to_string(),
        vm: "db".to_string(),
    };
    assert_eq!(detach.commands(), ["fx volume detach logs db"]);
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
    let (_, title, rest) = told(attach(false), did(placement, "changed", None));
    assert_eq!(title, "logs is attached to db.");
    assert!(rest.starts_with("db sees it from its next start."));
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
    let last = last(stop(), vec![(Step::Only, refused())], true);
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

/// How a restart that ended at `step` with `sent` is told of.
fn ended(step: Step, sent: Sent) -> String {
    let said = said(&last(attach(true), vec![(step, sent)], true)).unwrap();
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

/// Where the page says that a disk is handed over.
const HANDED: &str = "Disks on db's page no longer says “not handed over yet” beside it";

/// At each step: which it was, how the VM is left, and what to press next.
#[test]
fn a_restart_that_stops_says_where_and_what_to_press() {
    let waited = || Sent::Waited(WHY.to_string());
    let kept = || Sent::Kept(WHY.to_string());

    for sent in [waited(), kept()] {
        let text = ended(Step::Look, sent);
        assert!(text.starts_with("db was not restarted. Why. Nothing was sent."));
        assert!(text.contains("db is as it was"));
    }

    for sent in [refused(), kept()] {
        let text = ended(Step::Stop, sent);
        assert!(text.contains("step 1 of 3. It changed nothing: logs is not attached"));
        assert!(text.contains("for the next start"));
    }
    for sent in unknown() {
        let text = ended(Step::Stop, sent);
        assert!(!text.contains("changed nothing"), "{text}");
        assert!(text.contains("If it goes off, attach logs"), "{text}");
        assert!(text.contains(HANDED), "{text}");
    }

    let text = ended(Step::Off, waited());
    assert!(text.starts_with("db was asked to stop, and was not seen to be off. Why."));
    assert!(text.contains("Once it is off, attach logs") && text.contains(HANDED));
    let text = ended(Step::Off, Sent::Taken);
    assert!(text.starts_with("Somebody else started db."));
    assert!(text.contains("logs is not attached"));

    for sent in [refused(), kept(), waited()] {
        let text = ended(Step::Attach, sent);
        assert!(text.contains("step 2 of 3. db was off before it, and logs is not attached"));
        assert!(
            text.contains("press Start to run it without logs"),
            "{text}"
        );
        assert!(text.contains(HANDED), "{text}");
    }
    for sent in unknown() {
        let text = ended(Step::Attach, sent);
        assert!(!text.contains("logs is not attached"), "{text}");
        assert!(text.contains(HANDED), "{text}");
    }

    let text = ended(Step::Disk, waited());
    assert!(text.starts_with("logs is attached, and db does not have it ready. Why."));
    assert!(text.contains("db was last seen off") && text.contains(HANDED));
    let text = ended(Step::Disk, Sent::Taken);
    assert!(text.contains("logs is attached, and db sees it from its next start"));

    for sent in [refused(), kept()] {
        let text = ended(Step::Start, sent);
        assert!(text.contains("step 3 of 3. db was off before it, with logs attached"));
        assert!(text.contains("press Start"));
    }
    for sent in unknown() {
        let text = ended(Step::Start, sent);
        assert!(text.contains("If it stays off, press Start"));
    }
}

/// Nobody looked after such a refusal, and the VM may have been started by it.
#[test]
fn no_state_is_claimed_that_was_not_seen_after_the_refusal() {
    for step in [Step::Stop, Step::Attach, Step::Start] {
        let all = [refused(), changed_since(), Sent::Kept(WHY.to_string())];
        for sent in all.into_iter().chain(unknown()) {
            let text = ended(step, sent);
            for claim in ["db is off", "db runs", "as before"] {
                assert!(!text.contains(claim), "{step:?}: {text}");
            }
            assert!(text.contains("on its page"), "{step:?}: {text}");
        }
    }
}

#[test]
fn a_request_of_somebody_else_is_said_to_be_the_reason() {
    for (step, not) in [
        (Step::Stop, "it was not stopped"),
        (Step::Attach, "logs was not attached"),
        (Step::Start, "it was not started"),
    ] {
        let text = ended(step, changed_since());
        let title = format!("Somebody else asked for something about db meanwhile, so {not}.");
        assert!(text.starts_with(&title), "{text}");
    }
    // By itself, the form that is opened again is made of what is there now.
    let (_, _, rest) = told(attach(false), changed_since());
    assert!(rest.contains("Open it again"), "{rest}");
}

/// A start before that is granted too, and the VM runs without the disk.
#[test]
fn an_attach_says_when_the_vm_can_be_started() {
    let (_, _, rest) = told(attach(false), did("vm-placement", "changed", None));
    assert!(rest.contains("sees it from its next start"));
    assert!(rest.contains(HANDED), "{rest}");
}

#[test]
fn a_restart_that_is_done_shows_every_answer() {
    let changed = || did("vm-placement", "changed", None);
    let steps = vec![
        (Step::Look, Sent::Seen),
        (Step::Stop, changed()),
        (Step::Off, Sent::Seen),
        (Step::Attach, changed()),
        (Step::Disk, Sent::Seen),
        (Step::Start, changed()),
    ];
    let mut now = last(attach(true), Vec::new(), false);
    let mut heard = vec![going(&now).unwrap()];
    for step in &steps {
        now.steps.push(step.clone());
        assert_eq!(said(&now), None);
        heard.push(going(&now).unwrap());
    }
    heard.dedup();
    let steps: Vec<&str> = heard.iter().filter_map(|h| h.get(..11)).collect();
    assert_eq!(
        steps,
        [
            "Looking at ",
            "Step 1 of 3",
            "Step 1 of 3",
            "Step 2 of 3",
            "Step 2 of 3",
            "Step 3 of 3"
        ]
    );
    now.over = true;
    assert_eq!(going(&now), None);
    let said = said(&now).unwrap();
    assert!(said.fine);
    assert_eq!(said.title, "db is asked to start, with logs.");
    let whose: Vec<&str> = said.answers.iter().map(|(w, _)| w.as_str()).collect();
    assert_eq!(
        whose,
        [
            "Admission's answer to the stop",
            "vm-placement's answer to the stop",
            "Admission's answer to the attach",
            "vm-placement's answer to the attach",
            "Admission's answer to the start",
            "vm-placement's answer to the start",
        ]
    );
}

/// What was filled in is there again after a refusal, and gone once it was
/// made.
#[test]
fn a_form_that_was_refused_need_not_be_typed_again() {
    let ask = named(Noun::Volume, "logs");
    let again = |noun, sent| {
        let last = last(ask.clone(), vec![(Step::Only, sent)], true);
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
