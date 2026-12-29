//! `fx credential`'s words, what it reads and what it prints. The sending is
//! tested in `ninelives-start` against the core machines' own code.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use felixd_core::revocations::Grant;
use ninelives_reader::credentials::{NAMESPACE, Refused, state_key};
use nl_credentials_service::rules::Rules;

use super::*;
use crate::config::parse as parse_all;
use crate::controlplane::{DriverLog, Grouping, Policy};

fn env(var: &str) -> Option<String> {
    let value = match var {
        "FX_BROKERS" => "10.0.0.1:7000",
        "FX_SERVER_NAME" => "felix.example",
        "FX_TENANT" => "t1",
        "FX_TOKEN_FILE" => "/tmp/token",
        "FX_CA_FILE" => "/tmp/ca.pem",
        "FX_CREDENTIALS_ROOT" => "/tmp/credentials.pem",
        _ => return None,
    };
    Some(value.to_owned())
}

fn words(words: &str) -> Vec<String> {
    let all = std::iter::once("credential").chain(words.split_whitespace());
    all.map(str::to_owned).collect()
}

fn given(text: &str) -> Result<Given, String> {
    match parse_all(&words(text), &env)? {
        Command::Credential(given) => Ok(*given),
        other => panic!("{other:?}"),
    }
}

fn wrong(text: &str) -> String {
    given(text).unwrap_err()
}

fn targets(all: &[Target]) -> Targets {
    Targets::new(all.to_vec()).unwrap()
}

#[test]
fn what_is_asked() {
    let set = given("set nas-login --for iscsi=10.0.0.5:3260 --wait-secs 5 --json").unwrap();
    let nas = Target::Iscsi("10.0.0.5:3260".parse().unwrap());
    let expected = Ask::Set {
        name: "nas-login".to_owned(),
        targets: targets(std::slice::from_ref(&nas)),
        note: String::new(),
        root: "/tmp/credentials.pem".into(),
    };
    assert_eq!(set.ask, expected);
    assert_eq!((set.wait, set.json), (Duration::from_secs(5), true));

    let two = "set s3 --for bucket=https://s3.example/a --for bucket=https://s3.example/b \
               --note rotated --credentials-root /etc/root.pem";
    let Ask::Set {
        targets,
        note,
        root,
        ..
    } = given(two).unwrap().ask
    else {
        panic!();
    };
    assert_eq!(targets.as_slice().len(), 2);
    assert_eq!((note.as_str(), root), ("rotated", "/etc/root.pem".into()));

    let make = given("make images --for cluster=images-key").unwrap().ask;
    let key = Target::cluster("images-key").unwrap();
    let expected = Ask::Make {
        name: "images".to_owned(),
        targets: Targets::new(vec![key]).unwrap(),
        bytes: 32,
    };
    assert_eq!(make, expected);
    let end = given("end s3 --version 2").unwrap().ask;
    let name = "s3".to_owned();
    assert_eq!(end, Ask::End { name, version: 2 });
    let name = "s3".to_owned();
    let ssh = given("set vm-ca --for ssh=web-1").unwrap().ask;
    let ssh_target = Target::ssh("web-1").unwrap();
    assert_eq!(
        ssh,
        Ask::Set {
            name: "vm-ca".to_owned(),
            targets: Targets::new(vec![ssh_target]).unwrap(),
            note: String::new(),
            root: "/tmp/credentials.pem".into(),
        }
    );
    assert_eq!(for_text(&json!([{"ssh": "web-1"}])), "ssh=web-1");
    assert_eq!(given("rm s3").unwrap().ask, Ask::Remove { name });
    assert_eq!(given("ls").unwrap().ask, Ask::List);
}

#[test]
fn what_is_not_taken() {
    for (text, why) in [
        ("", "give fx credential set"),
        ("set", "give fx credential set"),
        ("set nas", "give --for"),
        ("set NAS --for iscsi=10.0.0.5:3260", "1 to 64 of a-z"),
        ("set nas --value x", "not given as an argument"),
        (
            "set nas hunter2 --for iscsi=10.0.0.5:3260",
            "give fx credential set",
        ),
        ("set nas --for nas.example:3260", "write it like"),
        ("set nas --for iscsi=nas.example:3260", "iscsi=<ip>"),
        ("set s3 --for bucket=http://s3.example/a", "bucket=https"),
        (
            "set s3 --for bucket=https://s3.example/a/",
            "with no / at its end",
        ),
        ("set api --for web=https://api.example/v1", "up to a /"),
        ("set k --for cluster=images-key", "made there and never set"),
        ("make k --for cluster=images-key --bytes 8", "16 to 64"),
        (
            "make k --for cluster=images-key --note x",
            "--note is not for",
        ),
        ("end s3", "--version"),
        ("end s3 --version 0", "from 1"),
        ("rm s3 --version 1", "--version is not for fx credential rm"),
        (
            "ls --for iscsi=10.0.0.5:3260",
            "--for is not for fx credential ls",
        ),
        ("ls --yes", "--yes is not for"),
        ("ls --wait-secs 3", "--wait-secs is not for"),
        ("show s3", "give fx credential set"),
        ("ls --tail", "unknown flag"),
    ] {
        assert!(wrong(text).contains(why), "{text}: {}", wrong(text));
    }
    // No default for what says whose keys to seal to.
    let no_root = |var: &str| env(var).filter(|_| var != "FX_CREDENTIALS_ROOT");
    let set = words("set nas --for iscsi=10.0.0.5:3260");
    let why = parse_all(&set, &no_root).unwrap_err();
    assert!(why.contains("--credentials-root"), "{why}");
}

fn read(value: &[u8]) -> Vec<u8> {
    piped(value).unwrap().as_bytes().to_vec()
}

#[test]
fn a_value_from_standard_input() {
    assert_eq!(read(b"hunter2\n"), b"hunter2");
    assert_eq!(read(b"hunter2\r\n"), b"hunter2");
    assert_eq!(read(b"hunter2"), b"hunter2");
    assert_eq!(read(b"two\nlines\n\n"), b"two\nlines\n");
    // Bytes that are no text are a key, and its last one may be anything.
    assert_eq!(read(b"\xff\x01\n"), b"\xff\x01\n");
    assert!(piped(b"\n").is_err());
    assert!(piped(b"").is_err());
    assert!(piped(&[b'x'; MAX_VALUE]).is_ok());
    assert!(piped(&[b'x'; MAX_VALUE + 1]).is_err());
}

fn typed(keys: &[u8]) -> Result<Vec<u8>, String> {
    let mut keys = keys.iter().copied();
    line(&mut || Ok(keys.next())).map(|line| line.to_vec())
}

#[test]
fn a_value_from_the_terminal() {
    assert_eq!(typed(b"hunter2\nmore").unwrap(), b"hunter2");
    assert_eq!(typed(b"huj\x7fnter2\r").unwrap(), b"hunter2");
    assert_eq!(typed("a\u{e9}\u{8}b\n".as_bytes()).unwrap(), b"ab");
    assert_eq!(typed(b"\x7f\x7fa\n").unwrap(), b"a");
    assert_eq!(typed(b"wrong\x15right\n").unwrap(), b"right");
    assert!(typed(b"hun\x03").unwrap_err().contains("stopped"));
    assert!(typed(b"hun").unwrap_err().contains("nothing was given"));
    assert!(typed(&[b'x'; MAX_VALUE + 1]).unwrap_err().contains("8 KiB"));
}

fn told(state: &str, held: &[&str], missing: &[&str]) -> Vec<u8> {
    json!({
        "format": 1, "type": "credential.version", "state": state,
        "in": held, "missing": missing, "set_by": "a11ce",
        "for": [{"bucket": "https://s3.example/a"}],
    })
    .to_string()
    .into_bytes()
}

fn list(states: &[(&str, u32, &str, Vec<u8>)]) -> Credentials {
    let key = |name: &str, version, node: &str| {
        state_key(&format!("t1/{NAMESPACE}/{name}"), version, node)
    };
    let entries = states
        .iter()
        .map(|(name, version, node, raw)| (key(name, *version, node), raw.clone()));
    Credentials::of(&entries.collect(), "t1", NAMESPACE)
}

#[test]
fn a_list_shows_no_value_and_who_still_gives_one_out() {
    assert_eq!(list_text(&list(&[])), "no credentials\n");
    let all = list(&[
        ("s3", 1, "core-1", told("ended", &["core-1"], &["core-3"])),
        (
            "s3",
            2,
            "core-1",
            told("in_use", &["core-1", "core-2"], &[]),
        ),
        ("nas", 1, "core-2", told("waits", &["core-2"], &[])),
    ]);
    assert_eq!(
        list_text(&all),
        "nas\n  \
         version 1: waiting, for bucket=https://s3.example/a, set by a11ce, on core-2\n\
         s3\n  \
         version 1: ended, for bucket=https://s3.example/a, set by a11ce\n    \
         still given out by core-3, until it hears of the end\n  \
         version 2: in use, for bucket=https://s3.example/a, set by a11ce, on core-1, core-2\n"
    );
    let json: Value = serde_json::from_str(&list_json(&all)).unwrap();
    assert_eq!(
        json["credentials"][1]["versions"][0]["missing"][0],
        "core-3"
    );
    assert_eq!(json["credentials"][1]["versions"][1]["state"], "in use");
}

fn version(raw: Vec<u8>) -> Version {
    let all = list(&[("s3", 1, "core-1", raw)]);
    all.0["s3"][&1].clone()
}

#[test]
fn what_a_request_came_to() {
    let refusal = Refused {
        machine: "core-1".to_owned(),
        word: "no_grant".to_owned(),
        reason: "it takes credential.set".to_owned(),
    };
    let ended = version(told("ended", &["core-1"], &[]));
    let partly = version(told("ended", &["core-1"], &["core-3"]));
    let used = version(told("in_use", &["core-1", "core-2"], &[]));
    let make = given("make k --for cluster=images-key").unwrap().ask;
    let end = given("end s3 --version 1").unwrap().ask;
    let rm = given("rm s3").unwrap().ask;
    let refused = Came::Refused {
        reason: "rejected".to_owned(),
        word: Some("no_grant".to_owned()),
        detail: "it takes credential.set".to_owned(),
    };
    let not_yet = Came::NotYet {
        version: Version::default(),
        refused: vec![refusal.clone()],
    };
    for (ask, came, exits, says) in [
        (
            &make,
            Came::Done(used.clone()),
            0,
            "in use, on 2 core machines",
        ),
        (&end, Came::Done(ended.clone()), 0, "s3 version 1 has ended"),
        (
            &rm,
            Came::Done(ended),
            0,
            "every version of s3, up to 1, has ended",
        ),
        (&rm, Came::Done(partly), 2, "still given out by core-3"),
        (&make, Came::Lost(used), 1, "somebody else"),
        (&make, refused, 1, "refused by admission: no_grant"),
        (&make, Came::NotTaken(vec![refusal]), 1, "core-1: no_grant"),
        (
            &make,
            not_yet,
            2,
            "no core machine has told of it after 60 seconds",
        ),
    ] {
        let sent = Sent {
            request: 7,
            version: 1,
            came,
        };
        let text = text(ask, "s3", &sent, Duration::from_secs(60));
        assert!(text.contains(says), "{text}");
        assert_eq!(code(&sent), exits, "{text}");
        let json: Value = serde_json::from_str(&json(ask, "s3", &sent)).unwrap();
        assert_eq!(json["intake"], 7);
    }
}

#[derive(Default)]
struct Fake {
    rules: Vec<Policy>,
    refuses: bool,
}

impl Grants for Fake {
    fn add_rule(&mut self, rule: &Policy) -> Result<(), String> {
        if self.refuses {
            return Err("the control plane refused the grant (403)".to_owned());
        }
        self.rules.push(rule.clone());
        Ok(())
    }

    fn add_grouping(&mut self, _: &Grouping) -> Result<(), String> {
        panic!("the role has no members");
    }

    fn make_log(&mut self, _: &DriverLog) -> Result<(), String> {
        panic!("it has no log");
    }
}

/// The key on the line that is indented.
fn shown(text: &str) -> SealingKey {
    let key = text.lines().find_map(|l| l.strip_prefix("  ")).unwrap();
    SealingKey::from_paper(key).unwrap()
}

#[test]
fn the_recovery_key_is_the_one_that_the_core_machines_read() {
    let (mut grants, mut text) = (Fake::default(), String::new());
    recovery_key("t1", &mut grants, &mut |t| {
        text.push_str(t);
        Ok(())
    })
    .unwrap();
    let grant = |rule: &Policy| Grant {
        subject: rule.subject.clone(),
        object: rule.object.clone(),
        action: rule.action.clone(),
    };
    let all: Vec<_> = grants.rules.iter().map(grant).collect();
    let rules = Rules::new("t1", NAMESPACE, &all, &[]);
    assert_eq!(rules.recovery(), [shown(&text).public()]);
    assert_eq!(rules.cores(), BTreeSet::new());
    // The private half is in no rule.
    let paper = shown(&text).to_paper();
    let secret = paper.strip_prefix("nl-recovery-").unwrap().replace('-', "");
    assert!(!grants.rules[0].object.contains(&secret[..64]));
}

#[test]
fn a_recovery_key_that_nobody_saw_is_not_used() {
    let mut grants = Fake::default();
    let closed = std::io::Error::other("closed");
    let mut closed = Some(closed);
    let why = recovery_key("t1", &mut grants, &mut |_| Err(closed.take().unwrap()));
    assert!(why.unwrap_err().contains("not used"));
    assert_eq!(grants.rules, []);
    grants.refuses = true;
    let why = recovery_key("t1", &mut grants, &mut |_| Ok(()));
    assert!(why.unwrap_err().contains("throw it away"));
}

#[test]
fn the_recovery_key_is_made_only_with_yes() {
    let given = |more: &str| {
        let args = words(&format!("recovery-key {more}"));
        parse_all(&args, &|var| match var {
            "FX_CONTROL_PLANE" => Some("cp.example:8443".to_owned()),
            _ => env(var),
        })
    };
    let Ok(Command::RecoveryKey(asked)) = given("") else {
        panic!();
    };
    assert!(!asked.yes);
    let text = recovery_preview(&asked.control_plane);
    assert!(text.contains("tenant t1") && text.contains("cp.example:8443"));
    assert!(matches!(given("--yes"), Ok(Command::RecoveryKey(k)) if k.yes));
    assert!(given("--json").is_err());
    assert!(given("--for cluster=images-key").is_err());
    assert!(parse_all(&words("recovery-key"), &env).is_err());
}
