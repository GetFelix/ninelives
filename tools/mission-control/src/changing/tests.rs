use ninelives_reader::testing::{MemLog, run};
use ninelives_start::typed::Answer;

use super::*;
use crate::changes::form::{
    DNS, Disk, GATEWAY, HOST_NAME, IMAGE, KEYS, LABELS, MACHINE, MEMORY, NAME, NETWORKS, POOL,
    SERIAL, SIZE, SUBNET, USER, VCPUS, VLAN, VM, VOLUME, WHOLE,
};
use crate::changes::{opened, sample_form};

/// A form of `noun` with these fields.
fn form(noun: Noun, fields: &[(&str, &str)]) -> Form {
    let mut form = Form::new(noun);
    for (place, text) in fields {
        form.set(place, text);
    }
    form
}

/// What is published for `ask`, without the spaces it is shown with.
fn sent(ask: &Ask) -> String {
    let plan = made(ask).unwrap_or_else(|| panic!("{:?}", faults(ask)));
    let Some(Ready::One(request)) = &plan.ready else {
        panic!("one request");
    };
    assert_eq!(plan.requests, [request.shown()]);
    String::from_utf8(request.encode()).unwrap()
}

fn wrong(ask: &Ask) -> Vec<String> {
    assert_eq!(made(ask), None, "it is sent with a fault");
    faults(ask).into_keys().collect()
}

#[test]
fn a_volume_is_asked_for_as_fx_asks_for_it() {
    let least = form(Noun::Volume, &[(NAME, "logs"), (SIZE, "100")]);
    assert_eq!(
        sent(&Ask::Make(least.clone())),
        r#"{"body":{"size_gib":100},"format":2,"key":"logs","type":"ninelives:volume/create@1"}"#
    );
    assert_eq!(least.command(), "fx volume create logs \\\n  --size 100");
    let most = form(
        Noun::Volume,
        &[
            (NAME, " logs "),
            (SIZE, "100GiB"),
            (IMAGE, "lib/debian-13"),
            (MACHINE, "node-2"),
            (LABELS, "ssd, rack-1"),
        ],
    );
    assert_eq!(
        sent(&Ask::Make(most.clone())),
        r#"{"body":{"image":"lib/debian-13","on":{"labels":["ssd","rack-1"],"machine":"node-2"},"size_gib":100},"format":2,"key":"logs","type":"ninelives:volume/create@1"}"#
    );
    assert_eq!(
        most.command(),
        "fx volume create logs \\\n  --size 100GiB \\\n  --image lib/debian-13 \\\n  \
         --machine node-2 \\\n  --label ssd \\\n  --label rack-1"
    );
}

#[test]
fn a_network_is_asked_for_as_fx_asks_for_it() {
    let least = [
        (NAME, "office"),
        (SUBNET, "10.20.0.0/24"),
        (POOL, "10.20.0.100-10.20.0.199"),
    ];
    let mut net = form(Noun::Network, &least);
    assert_eq!(
        sent(&Ask::Make(net.clone())),
        r#"{"body":{"kind":"private","pool":["10.20.0.100","10.20.0.199"],"subnet":"10.20.0.0/24"},"format":2,"key":"office","type":"ninelives:network/create@1"}"#
    );
    for (place, text) in [
        (GATEWAY, "10.20.0.1"),
        (DNS, "10.20.0.1 10.20.0.2"),
        (VLAN, "40"),
    ] {
        net.set(place, text);
    }
    assert_eq!(
        sent(&Ask::Make(net.clone())),
        r#"{"body":{"dns":["10.20.0.1","10.20.0.2"],"gateway":"10.20.0.1","kind":"private","pool":["10.20.0.100","10.20.0.199"],"subnet":"10.20.0.0/24","vlan":40},"format":2,"key":"office","type":"ninelives:network/create@1"}"#
    );
    assert_eq!(
        net.command(),
        "fx network create office \\\n  --subnet 10.20.0.0/24 \\\n  \
         --pool 10.20.0.100-10.20.0.199 \\\n  --gateway 10.20.0.1 \\\n  --dns 10.20.0.1 \\\n  \
         --dns 10.20.0.2 \\\n  --vlan 40"
    );
    // The field is gone on a LAN, and so is what was typed in it.
    net.lan = true;
    let lan = sent(&Ask::Make(net.clone()));
    assert!(lan.contains(r#""kind":"lan""#) && !lan.contains("vlan"));
    assert!(net.command().ends_with("--lan"), "{}", net.command());
}

/// A VM with a new disk, a volume that is there, and all else.
fn vm() -> Form {
    let mut vm = form(
        Noun::Vm,
        &[
            (NAME, "db"),
            (VCPUS, "2"),
            (MEMORY, "4GiB"),
            (NETWORKS, "office=10.20.0.40 lab"),
            (LABELS, "ssd"),
            (USER, "ann"),
            (HOST_NAME, "db-1"),
            (KEYS, "# mine\nssh-ed25519 AAAA ann\n\n"),
        ],
    );
    let first = Disk::default();
    vm.set(&first.place(Part::Size), "20");
    vm.set(&first.place(Part::Image), "lib/debian-13");
    vm.set(&first.place(Part::Name), "db-root");
    vm.add_disk();
    vm.disks[1].there = true;
    let second = vm.disks[1].place(Part::Volume);
    vm.set(&second, "pgdata");
    vm
}

#[test]
fn a_vm_is_asked_for_as_fx_asks_for_it() {
    assert_eq!(
        sent(&Ask::Make(vm())),
        r#"{"body":{"cloud_init":{"host_name":"db-1","ssh_keys":["ssh-ed25519 AAAA ann"],"user":"ann"},"disks":[{"boot":true,"image":"lib/debian-13","name":"db-root","size_gib":20},{"volume":"pgdata"}],"memory_mib":4096,"nics":[{"address":"10.20.0.40","network":"office"},{"network":"lab"}],"on":["ssd"],"vcpus":2},"format":2,"key":"db","type":"ninelives:vm/create@1"}"#
    );
    assert_eq!(
        vm().command(),
        "fx vm create db \\\n  --vcpus 2 \\\n  --memory 4GiB \\\n  \
         --disk new:20,image=lib/debian-13,name=db-root \\\n  --disk pgdata \\\n  \
         --network office=10.20.0.40 \\\n  --network lab \\\n  --label ssd \\\n  --user ann \\\n  \
         --host-name db-1 \\\n  --ssh-key keys.pub"
    );
    assert!(vm().beside().unwrap().contains("keys.pub"));
}

#[test]
fn what_is_needed_has_no_value_until_a_person_gives_it() {
    let empty = |noun| wrong(&Ask::Make(Form::new(noun)));
    let disk = Disk::default().place(Part::Size);
    assert_eq!(empty(Noun::Vm), [disk.as_str(), MEMORY, NAME, VCPUS]);
    assert_eq!(empty(Noun::Volume), [NAME, SIZE]);
    assert_eq!(empty(Noun::Network), [NAME, POOL, SUBNET]);
}

#[test]
fn each_fault_is_at_its_field_and_nothing_is_sent_with_one() {
    let with = |place: &str, text: &str| {
        let mut vm = vm();
        vm.set(place, text);
        Ask::Make(vm)
    };
    let disk = |part| Disk::default().place(part);
    for (place, text) in [
        (NAME, "Db"),
        (VCPUS, "0"),
        (MEMORY, "3 GiB"),
        (NETWORKS, "office=there"),
        (LABELS, "a b_c"),
        (HOST_NAME, "a.b"),
        (USER, ""),
        (&disk(Part::Size), "20GB"),
        (&disk(Part::Image), "debian"),
        (&disk(Part::Name), "Root"),
    ] {
        assert_eq!(wrong(&with(place, text)), [place], "{text}");
    }
    // What is wrong with the whole.
    assert_eq!(wrong(&with(&disk(Part::Name), "pgdata")), [WHOLE]);
    assert_eq!(wrong(&with(LABELS, &"a ".repeat(100))), [LABELS]);

    let net = |place: &str, text: &str| {
        let mut net = form(
            Noun::Network,
            &[
                (NAME, "lab"),
                (SUBNET, "10.0.0.0/24"),
                (POOL, "10.0.0.2-10.0.0.9"),
            ],
        );
        net.set(place, text);
        Ask::Make(net)
    };
    for (place, text) in [
        (NAME, "lab-"),
        (SUBNET, "10.0.0.0"),
        (POOL, "10.0.0.2"),
        (GATEWAY, "router"),
        (DNS, "1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4"),
        (VLAN, "4095"),
    ] {
        assert_eq!(wrong(&net(place, text)), [place], "{text}");
    }
    let attach = |volume: &str, vm: &str, serial: &str| Ask::Attach {
        volume: volume.to_string(),
        vm: vm.to_string(),
        serial: serial.to_string(),
        restart: false,
    };
    assert_eq!(wrong(&attach("", "", "a b")), [SERIAL, VM, VOLUME]);
    assert!(faults(&attach("logs", "db", "")).is_empty());
}

/// A request stays in the log, so a private key must not get into one.
#[test]
fn a_private_key_is_never_part_of_a_request() {
    let mut vm = vm();
    let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n";
    vm.set(KEYS, key);
    assert_eq!(wrong(&Ask::Make(vm.clone())), [KEYS]);
    assert!(!vm.command().contains("b3BlbnNzaA"));
    assert!(!faults(&Ask::Make(vm))[KEYS].contains("b3BlbnNzaA"));
}

#[test]
fn a_start_and_a_stop_are_fxs() {
    let vm = "db".to_string();
    assert_eq!(
        sent(&Ask::Start { vm: vm.clone() }),
        r#"{"body":{},"format":2,"key":"db","type":"ninelives:vm/start@1"}"#
    );
    assert_eq!(
        sent(&Ask::Stop { vm }),
        r#"{"body":{"how":"clean"},"format":2,"key":"db","type":"ninelives:vm/stop@1"}"#
    );
}

/// `system`, with VM `db` made by the request at 6, and its volumes.
fn system() -> MemLog {
    let mut log = MemLog::default();
    let granted = br#"{"format":1,"request":6,"outcome":"granted","type":"ninelives:vm/create@1","key":"db","body":{"vcpus":1,"memory_mib":512,"disks":[{"size_gib":8,"boot":true},{"volume":"pgdata"}]}}"#;
    log.put("wl.admission.out", 0, keyed("vm/db", granted));
    for (at, name, id) in [(0, "db-disk0", "v0-d0"), (1, "pgdata", "v3")] {
        let record = format!(
            r#"{{"format":1,"id":"{id}","length":1,"owner":"ann","made":0,"host":"node-a","vm":"db"}}"#
        );
        let key = format!("volume/{name}");
        log.put("wl.vm-placement.out", at, keyed(&key, record.as_bytes()));
    }
    log
}

fn keyed(key: &str, payload: &[u8]) -> Vec<u8> {
    ninelives_reader::testing::drivers::keyed_out(0, "out", key, payload)
}

#[test]
fn an_attach_and_a_detach_are_the_vm_whole_on_what_was_read() {
    let log = system();
    let (volume, vm) = ("logs".to_string(), "db".to_string());
    let known = run(Known::read(&log, "db", None)).unwrap();
    let one = |ask: &Ask| {
        let plan = planned(&known, ask).unwrap();
        let Some(Ready::One(request)) = &plan.ready else {
            panic!("one request");
        };
        assert_eq!(plan.requests, [request.shown()]);
        String::from_utf8(request.encode()).unwrap()
    };
    let attach = |restart| Ask::Attach {
        volume: volume.clone(),
        vm: vm.clone(),
        serial: "logs".to_string(),
        restart,
    };
    assert_eq!(
        one(&attach(false)),
        r#"{"body":{"disks":[{"boot":true,"volume":"db-disk0"},{"volume":"pgdata"},{"serial":"logs","volume":"logs"}],"memory_mib":512,"vcpus":1},"format":2,"if":6,"key":"db","type":"ninelives:vm/reconfigure@1"}"#
    );
    let detach = |volume: &str| Ask::Detach {
        volume: volume.to_string(),
        vm: vm.clone(),
    };
    assert_eq!(
        one(&detach("pgdata")),
        r#"{"body":{"disks":[{"boot":true,"volume":"db-disk0"}],"memory_mib":512,"vcpus":1},"format":2,"if":6,"key":"db","type":"ninelives:vm/reconfigure@1"}"#
    );
    let boot = planned(&known, &detach("db-disk0")).unwrap_err();
    assert!(boot.contains("boot disk"), "{boot}");

    // What would be refused after the stop is said before anything is sent.
    let none = planned(&known, &attach(true)).unwrap_err();
    assert!(none.contains("No record of the volume logs"), "{none}");

    // With a restart each request is shown with the `if` that is known, and is
    // made from what was read since.
    let mut log = log;
    let logs = br#"{"format":1,"id":"v9","length":1,"owner":"ann","made":0}"#;
    log.put("wl.vm-placement.out", 2, keyed("volume/logs", logs));
    let known = run(Known::read(&log, "db", Some(known.volumes))).unwrap();
    let plan = planned(&known, &attach(true)).unwrap();
    let [stop, change, start] = plan.requests.as_slice() else {
        panic!("{:?}", plan.requests);
    };
    assert!(stop.contains("vm/stop@1") && stop.contains(r#""if": 6"#));
    assert!(start.contains("vm/start@1") && !start.contains(r#""if""#));
    assert!(change.contains("vm/reconfigure@1") && !change.contains(r#""if""#));
    let Some(Ready::Restart(asked)) = plan.ready else {
        panic!("a restart");
    };
    assert_eq!(asked.shown.seen, Some(6));
    assert_eq!((asked.vm, asked.volume), (vm.clone(), volume.clone()));
    assert_eq!(asked.serial.as_deref(), Some("logs"));
}

#[test]
fn text_that_turns_or_hides_is_shown_escaped_and_is_the_same_request() {
    let body = r#"{"labels":["a\u202eb\udb40\udc41"]}"#.parse().unwrap();
    let request = given::request("vm/reconfigure", "db", body);
    let shown = laid(&request);
    assert!(shown.contains(r"a\u202eb\udb40\udc41"), "{shown}");
    assert!(shown.chars().all(|c| c == '\n' || !hides(c)));
    assert!(shown.lines().count() > 5);
}

/// The web build has no code that makes a request, so the sample's are files.
#[test]
fn the_samples_requests_are_what_would_be_sent() {
    for noun in [Noun::Volume, Noun::Network, Noun::Vm] {
        let ask = Ask::Make(sample_form(noun));
        let real = made(&ask).unwrap();
        let shown = crate::changes::sample_plan(&ask).unwrap();
        assert_eq!(shown.requests, real.requests);
    }
    for state in ["stop", "start"] {
        let ask = opened(Some(state)).unwrap();
        let shown = crate::changes::sample_plan(&ask).unwrap();
        assert_eq!(shown.requests, made(&ask).unwrap().requests, "{state}");
    }
    for state in ["attach", "restart"] {
        let ask = opened(Some(state)).unwrap();
        let shown = crate::changes::sample_plan(&ask).unwrap();
        assert!(faults(&ask).is_empty(), "{state}");
        let commands = ask.commands().len();
        assert_eq!(shown.requests.len(), commands, "{state}");
        let attaches = shown
            .requests
            .iter()
            .find(|r| r.contains("vm/reconfigure@1"));
        // One is sent on what was read, and one on the stop before it.
        let named = attaches.unwrap().contains(r#""if""#);
        assert_eq!(named, state == "attach");
        // So is the stop of a restart. A stop by itself is sent as fx sends it.
        let stops = shown.requests.iter().filter(|r| r.contains("vm/stop@1"));
        assert!(stops.clone().all(|r| r.contains(r#""if""#)));
        assert_eq!(stops.count(), usize::from(state == "restart"));
    }
}

fn granted(controller: &'static str, json: &str) -> typed::Sent {
    let mut answer = Answer {
        at: 9,
        outcome: String::new(),
        word: None,
        reason: None,
        json: json.parse().unwrap(),
    };
    let text = |field: &str| Some(answer.json.get(field)?.as_str()?.to_string());
    let (outcome, word, reason) = (text("outcome"), text("word"), text("reason"));
    answer.outcome = outcome.unwrap();
    answer.word = word;
    answer.reason = reason;
    typed::Sent {
        request: 7,
        controller,
        settled: Settled::Granted {
            decision: 8,
            answer: Some(answer),
        },
    }
}

#[test]
fn an_answer_says_who_gave_it_and_where_it_is() {
    let refused = typed::Sent {
        request: 7,
        controller: "vm-placement",
        settled: Settled::Refused {
            decision: 8,
            reason: "refused".to_string(),
            word: Some("changed_since".to_string()),
            detail: "it was changed\u{202e} at 5".to_string(),
        },
    };
    assert_eq!(
        answered(&refused),
        Sent::Refused {
            by: "admission".to_string(),
            word: "changed_since".to_string(),
            reason: "It was changed\u{fffd} at 5.".to_string(),
            decision: "/proc/admission@8".to_string(),
            answer: None,
            passed: Vec::new(),
        }
    );
    let no_room = r#"{"outcome":"refused","word":"no_room","reason":"no machine can take it","passed":[{"host":"node-1","reason":"1 GiB free"}]}"#;
    assert_eq!(
        answered(&granted("vm-placement", no_room)),
        Sent::Refused {
            by: "vm-placement".to_string(),
            word: "no_room".to_string(),
            reason: "No machine can take it.".to_string(),
            decision: "/proc/admission@8".to_string(),
            answer: Some("/proc/vm-placement@9".to_string()),
            passed: vec![("node-1".to_string(), "1 GiB free".to_string())],
        }
    );
    assert_eq!(
        answered(&granted("ipam", r#"{"outcome":"made"}"#)),
        Sent::Did {
            by: "the address controller".to_string(),
            outcome: "made".to_string(),
            host: None,
            decision: "/proc/admission@8".to_string(),
            answer: "/proc/ipam@9".to_string(),
            passed: Vec::new(),
        }
    );
    let silent = typed::Sent {
        settled: Settled::Granted {
            decision: 8,
            answer: None,
        },
        ..refused
    };
    assert_eq!(
        answered(&silent),
        Sent::Unanswered {
            by: "vm-placement".to_string(),
            decision: "/proc/admission@8".to_string(),
        }
    );
}

#[test]
fn an_answer_that_was_lost_is_never_said_to_be_nothing() {
    let lost = || std::io::Error::other("no answer").into();
    let why = "No answer.".to_string();
    let maybe = Stopped::MayHaveAsked {
        asked_at: 7,
        why: lost(),
    };
    assert_eq!(stopped(maybe), Sent::Maybe(why.clone()));
    let unsettled = Stopped::Unsettled {
        request: 7,
        why: lost(),
    };
    assert_eq!(stopped(unsettled), Sent::Unsettled(why.clone()));
    assert_eq!(stopped(Stopped::Unasked(lost())), Sent::Kept(why.clone()));

    // A step whose answer was told is not told again.
    let at = restart::Step::Attach;
    assert_eq!(halted(Halted::Settled(at)), (Step::Attach, None));
    let not = Halted::Stopped(at, Stopped::Unasked(lost()));
    assert_eq!(halted(not), (Step::Attach, Some(Sent::Kept(why.clone()))));
    let seen = Halted::Seen(restart::Step::Off, "no answer".to_string());
    assert_eq!(halted(seen), (Step::Off, Some(Sent::Waited(why))));
    let taken = Halted::Started(restart::Step::Disk);
    assert_eq!(halted(taken), (Step::Disk, Some(Sent::Taken)));
}
