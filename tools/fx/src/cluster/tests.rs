#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::VecDeque;

use ninelives_join::wire::admin::{Answer, Command, Outcome};

use super::*;
use crate::tokens::tests::{FakeFelix, FakeIssuer, jwt, scratch, tokens};

const NOW: u64 = 1_900_000_000;
const ISS: &str = "issuer.cluster.example";

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// Every setting but the command's own, as flags.
fn settings() -> Vec<&'static str> {
    vec![
        "--issuer",
        "10.0.0.2:7443",
        "--issuer-name",
        ISS,
        "--issuer-root",
        "ab",
        "--operator-cert",
        "/home/ana/op.pem",
        "--operator-key",
        "/home/ana/op.key",
        "--control-plane",
        "cp.cluster.example:8443",
        "--tenant",
        "cluster",
        "--ca-file",
        "/home/ana/cluster.pem",
        "--token-dir",
        "/home/ana/tokens",
    ]
}

fn parse_words(words: &[&str]) -> Result<Cluster, String> {
    let mut all = args(words);
    let root = "ab".repeat(32);
    all.extend(settings().into_iter().map(|s| {
        if s == "ab" {
            root.clone()
        } else {
            s.to_owned()
        }
    }));
    parse(&all, &|_| None)
}

fn init_words(extra: &[&str]) -> Vec<&'static str> {
    let mut words = vec![
        "init",
        "--felixd",
        "/opt/felixd",
        "--admission",
        "/opt/admission.wasm",
        "--brokers",
        "10.0.0.21:5000",
        "--server-name",
        "broker.issuer.cluster.example",
    ];
    for e in extra {
        words.push(Box::leak((*e).to_owned().into_boxed_str()));
    }
    words
}

#[test]
fn token_takes_an_audience_and_the_minting_settings() {
    let c = parse_words(&["token", "--audience", "controlplane"]).unwrap();
    assert_eq!(c.ask, Ask::Token(Audience::ControlPlane));
    assert_eq!(c.control_plane.token_file, None);
    assert_eq!(c.control_plane.address, "cp.cluster.example:8443");
    assert_eq!(c.token_dir, PathBuf::from("/home/ana/tokens"));
    // The client certificate comes from nl-people, at run time.
    assert_eq!(c.control_plane.identity, None);
    assert_eq!(c.issuer.people, ["10.0.0.2:7444"]);
    assert!(parse_words(&["token"]).unwrap_err().contains("--audience"));
    assert!(
        parse_words(&["token", "--audience", "felix"])
            .unwrap_err()
            .contains("controlplane or broker")
    );
    assert!(
        parse_words(&["token", "--audience", "broker", "--yes"])
            .unwrap_err()
            .contains("fx cluster init")
    );
    assert!(
        parse_words(&["token", "--audience", "broker", "--token-file", "/t"])
            .unwrap_err()
            .contains("--token-dir")
    );
    assert!(
        parse_words(&["token", "--audience", "broker", "--felixd", "/f"])
            .unwrap_err()
            .contains("fx cluster init")
    );
}

#[test]
fn the_client_certificate_comes_from_nl_people_never_the_settings() {
    for flag in ["--cert-file", "--key-file"] {
        let error = parse_words(&["token", "--audience", "broker", flag, "/home/ana/felix.pem"])
            .unwrap_err();
        assert!(error.contains("nl-people"), "{error}");
    }
    // A person's certificate in the environment is not read.
    let mut all = args(&["token", "--audience", "broker"]);
    let root = "ab".repeat(32);
    all.extend(settings().into_iter().map(|s| {
        if s == "ab" {
            root.clone()
        } else {
            s.to_owned()
        }
    }));
    let env = |var: &str| match var {
        "FX_CERT_FILE" => Some("/home/ana/felix.pem".to_owned()),
        "FX_KEY_FILE" => Some("/home/ana/felix.key".to_owned()),
        _ => None,
    };
    let c = parse(&all, &env).unwrap();
    assert_eq!(c.control_plane.identity, None);
    // With it from nl-people: that certificate and the operator's own key.
    let cp = with_certificate(&c, PathBuf::from("/home/ana/tokens/cluster/operator.pem"));
    assert_eq!(
        cp.identity,
        Some((
            PathBuf::from("/home/ana/tokens/cluster/operator.pem"),
            PathBuf::from("/home/ana/op.key")
        ))
    );
    // --people moves nl-people from the issuer's hosts.
    let c = parse_words(&[
        "token",
        "--audience",
        "broker",
        "--people",
        "10.0.0.3:7444,10.0.0.4:7444",
    ])
    .unwrap();
    assert_eq!(c.issuer.people, ["10.0.0.3:7444", "10.0.0.4:7444"]);
    assert!(
        parse_words(&["token", "--audience", "broker", "--people", "nowhere"])
            .unwrap_err()
            .contains("nl-people address")
    );
}

#[test]
fn the_token_directory_defaults_to_the_state_directory() {
    let mut all = args(&["token", "--audience", "broker"]);
    let root = "ab".repeat(32);
    let mut skip = false;
    for s in settings() {
        if skip {
            skip = false;
            continue;
        }
        if s == "--token-dir" {
            skip = true;
            continue;
        }
        all.push(if s == "ab" {
            root.clone()
        } else {
            s.to_owned()
        });
    }
    let env = |k: &str| (k == "HOME").then(|| "/home/ana".to_owned());
    let c = parse(&all, &env).unwrap();
    assert_eq!(
        c.token_dir,
        PathBuf::from("/home/ana/.local/state/ninelives-fx")
    );
    assert!(parse(&all, &|_| None).unwrap_err().contains("--token-dir"));
}

#[test]
fn init_takes_felixd_admission_and_the_brokers() {
    let c = parse_words(&init_words(&[])).unwrap();
    let Ask::Init(init) = &c.ask else {
        panic!("not init")
    };
    assert_eq!(init.namespace, "default");
    assert_eq!(init.replication, None);
    assert!(!init.yes);
    let c = parse_words(&init_words(&[
        "--yes",
        "--replication-factor",
        "1",
        "--namespace",
        "system",
    ]))
    .unwrap();
    let Ask::Init(init) = &c.ask else {
        panic!("not init")
    };
    assert!(init.yes);
    assert_eq!(init.replication, Some(1));
    assert_eq!(init.namespace, "system");
    for (bad, says) in [
        (&["--server-name", "localhost"][..], "--server-name"),
        (&["--replication-factor", "0"][..], "1 to 7"),
        (
            &["--audience", "broker"][..],
            "--audience is for fx cluster token",
        ),
        (&["--grant-trim"][..], "unknown word"),
        (&["--namespace", "Default"][..], "--namespace"),
    ] {
        let mut words = init_words(&[]);
        if bad[0] == "--server-name" {
            // Replace the good one.
            words.truncate(words.len() - 2);
        }
        words.extend(bad.iter().copied());
        let error = parse_words(&words).unwrap_err();
        assert!(error.contains(says), "{bad:?}: {error}");
    }
    let mut words = init_words(&[]);
    words.truncate(3);
    assert!(parse_words(&words).unwrap_err().contains("--admission"));
}

fn cluster(init: Init) -> (Cluster, Init) {
    let mut c = parse_words(&init_words(&[])).unwrap();
    c.ask = Ask::Init(Box::new(init.clone()));
    (c, init)
}

fn an_init(dir: &Path) -> Init {
    let felixd = dir.join("felixd");
    let admission = dir.join("admission.wasm");
    std::fs::write(&felixd, b"felixd program").unwrap();
    std::fs::write(&admission, b"\0asm module").unwrap();
    Init {
        felixd,
        admission,
        brokers: "10.0.0.21:5000,10.0.0.22:5000".to_owned(),
        server_name: "broker.issuer.cluster.example".to_owned(),
        namespace: "default".to_owned(),
        replication: Some(1),
        yes: true,
    }
}

#[derive(Default)]
struct FakeRunner {
    ran: Vec<(PathBuf, Vec<OsString>)>,
    exit: Option<Exit>,
}

impl Runner for FakeRunner {
    fn run(&mut self, program: &Path, args: &[OsString]) -> Result<Exit, String> {
        self.ran.push((program.to_owned(), args.to_vec()));
        Ok(self.exit.unwrap_or(Exit::Code(0)))
    }
}

#[test]
fn init_gets_both_tokens_and_runs_felixd_init_once_with_files_only() {
    let dir = scratch("init");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(an_init(&dir));
    let c = Cluster {
        control_plane: with_certificate(&c, PathBuf::from("/home/ana/tokens/cluster/operator.pem")),
        ..c
    };
    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = FakeIssuer::default();
    let mut felix = FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 900, "cp"), "id.cp")))
        .then(Ok(tokens(&jwt(NOW + 900, "broker"), "id.broker")));
    let mut runner = FakeRunner::default();
    let exit = super::init(&c, &init, &store, &mut issuer, &mut felix, &mut runner, NOW).unwrap();
    assert_eq!(exit, Exit::Code(0));
    assert_eq!(issuer.asked, 2);
    let audiences: Vec<Audience> = felix.exchanges.iter().map(|(_, a)| *a).collect();
    assert_eq!(audiences, [Audience::ControlPlane, Audience::Broker]);
    assert_eq!(runner.ran.len(), 1);
    let (program, given) = &runner.ran[0];
    assert_eq!(program, &init.felixd);
    let given: Vec<String> = given
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let tokens = dir.join("tokens/cluster");
    let expected = [
        "init".to_owned(),
        "--brokers".to_owned(),
        "10.0.0.21:5000,10.0.0.22:5000".to_owned(),
        "--server-name".to_owned(),
        "broker.issuer.cluster.example".to_owned(),
        "--tenant".to_owned(),
        "cluster".to_owned(),
        "--namespace".to_owned(),
        "default".to_owned(),
        "--token-file".to_owned(),
        tokens.join("broker.jwt").display().to_string(),
        "--ca-file".to_owned(),
        "/home/ana/cluster.pem".to_owned(),
        "--client-cert-file".to_owned(),
        "/home/ana/tokens/cluster/operator.pem".to_owned(),
        "--client-key-file".to_owned(),
        "/home/ana/op.key".to_owned(),
        "--controlplane-url".to_owned(),
        "https://cp.cluster.example:8443".to_owned(),
        "--controlplane-ca-file".to_owned(),
        "/home/ana/cluster.pem".to_owned(),
        "--controlplane-client-cert-file".to_owned(),
        "/home/ana/tokens/cluster/operator.pem".to_owned(),
        "--controlplane-client-key-file".to_owned(),
        "/home/ana/op.key".to_owned(),
        "--controlplane-token-file".to_owned(),
        tokens.join("controlplane.jwt").display().to_string(),
        "--replication-factor".to_owned(),
        "1".to_owned(),
        "--grant-driver".to_owned(),
        "vm-qemu".to_owned(),
        "--grant-driver".to_owned(),
        "storage-local".to_owned(),
        "--grant-driver".to_owned(),
        "vm-backup".to_owned(),
        "--grant-driver".to_owned(),
        "storage-replicated".to_owned(),
        init.admission.display().to_string(),
    ];
    assert_eq!(given, expected);
    // No token on the command line, and no grant but the drivers'.
    assert!(!given.iter().any(|a| a.contains(&jwt(NOW + 900, "cp"))));
    assert!(
        !given
            .iter()
            .any(|a| a.starts_with("--grant") && a != "--grant-driver")
    );
}

#[test]
fn init_runs_nothing_when_a_token_cannot_be_had() {
    let dir = scratch("init-refused");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(an_init(&dir));
    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = FakeIssuer {
        refuse: true,
        ..FakeIssuer::default()
    };
    let mut felix = FakeFelix::default();
    let mut runner = FakeRunner::default();
    assert!(super::init(&c, &init, &store, &mut issuer, &mut felix, &mut runner, NOW).is_err());
    assert!(runner.ran.is_empty());
}

#[test]
fn a_preview_names_what_would_run_and_the_files_hashes() {
    let dir = scratch("preview");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(an_init(&dir));
    let text = preview(&c, &init).unwrap();
    assert!(text.contains("cp.cluster.example:8443"), "{text}");
    assert!(text.contains("never --grant-trim"), "{text}");
    assert!(text.contains(&format!(
        "felixd sha256 {}",
        crate::issuer::sha256_hex(b"felixd program")
    )));
    assert!(text.contains(&format!(
        "admission sha256 {}",
        crate::issuer::sha256_hex(b"\0asm module")
    )));
    let mut missing = init.clone();
    missing.admission = dir.join("nothing.wasm");
    assert!(preview(&c, &missing).unwrap_err().contains("nothing.wasm"));
}

#[test]
fn a_real_process_gets_an_empty_environment_and_the_args() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("process");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("seen");
    let program = dir.join("felixd");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\nenv > '{0}.env'\necho \"$@\" > '{0}'\nexit 3\n",
            out.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let exit = Process
        .run(&program, &["init".into(), "--tenant".into(), "t".into()])
        .unwrap();
    assert_eq!(exit, Exit::Code(3));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "init --tenant t\n");
    let env = std::fs::read_to_string(dir.join("seen.env")).unwrap();
    assert!(
        !env.lines()
            .any(|l| l.starts_with("FELIX") || l.starts_with("HOME=")),
        "{env}"
    );
    assert!(Process.run(&dir.join("absent"), &[]).is_err());
}

/// Answers Admin commands in order and keeps them.
struct Script {
    answers: VecDeque<Result<Answer, String>>,
    asked: Vec<Command>,
}

impl Link for Script {
    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        self.asked.push(command.clone());
        self.answers.pop_front().unwrap()
    }
}

fn script(answers: Vec<Result<Answer, String>>) -> Script {
    Script {
        answers: answers.into(),
        asked: Vec::new(),
    }
}

/// nl-people's side of a removal.
struct FakePeople {
    asked: Vec<Command>,
    answer: Result<Answer, String>,
}

impl Default for FakePeople {
    fn default() -> Self {
        Self {
            asked: Vec::new(),
            answer: Ok(Answer::bare(Outcome::Done)),
        }
    }
}

impl crate::people::People for FakePeople {
    fn certify(&mut self) -> Result<crate::people::Chain, String> {
        Err("not asked here".to_owned())
    }

    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        self.asked.push(command.clone());
        self.answer.clone()
    }
}

#[derive(Default)]
struct FakeControlPlane {
    revoked: Vec<String>,
    answer: Option<Result<Revoked, String>>,
}

impl ControlPlane for FakeControlPlane {
    fn revoke(&mut self, principal: &str) -> Result<Revoked, String> {
        self.revoked.push(principal.to_owned());
        self.answer.clone().unwrap_or(Ok(Revoked::Ended(2)))
    }

    fn left(&mut self, node: &str) -> Result<(), String> {
        panic!("{node} is no operator");
    }
}

#[test]
fn removing_an_operator_takes_them_off_the_list_then_revokes_them_in_felix() {
    let mut link = script(vec![Ok(Answer::bare(Outcome::Done))]);
    let mut cp = FakeControlPlane::default();
    let removed = remove_operator(&mut link, &mut FakePeople::default(), &mut cp, ISS, "bo");
    assert_eq!(
        link.asked,
        [Command::RemoveOperator {
            name: "bo".to_owned()
        }]
    );
    // sha256("issuer.cluster.example|op/bo"), Felix's principal id.
    let id = crate::controlplane::principal_id(ISS, "op/bo");
    assert_eq!(operator_principal(ISS, "bo"), id);
    assert_eq!(id.len(), 64);
    assert_eq!(cp.revoked, [id]);
    let (text, code) = removed_text("bo", &removed);
    assert_eq!(code, 0);
    assert!(
        text.contains("removed operator bo from the issuer"),
        "{text}"
    );
    assert!(
        text.contains("removed operator bo from nl-people"),
        "{text}"
    );
    assert!(text.contains("2 refresh chains ended"), "{text}");
}

#[test]
fn an_operator_removed_already_is_still_revoked() {
    let mut link = script(vec![Ok(Answer::bare(Outcome::NotFound))]);
    let mut cp = FakeControlPlane::default();
    let removed = remove_operator(&mut link, &mut FakePeople::default(), &mut cp, ISS, "bo");
    assert_eq!(removed.issuer, Ok(false));
    assert_eq!(cp.revoked.len(), 1);
    assert_eq!(removed_text("bo", &removed).1, 0);
}

#[test]
fn a_refused_removal_revokes_nothing() {
    let mut link = script(vec![Ok(Answer::bare(Outcome::Refused))]);
    let mut cp = FakeControlPlane::default();
    let removed = remove_operator(&mut link, &mut FakePeople::default(), &mut cp, ISS, "ana");
    assert!(cp.revoked.is_empty());
    let (text, code) = removed_text("ana", &removed);
    assert_eq!(code, 1);
    assert!(text.contains("cannot remove themselves"), "{text}");
    // A lost connection revokes nothing either, and says to run it again.
    let mut link = script(vec![Err("the connection to the issuer failed".to_owned())]);
    let removed = remove_operator(&mut link, &mut FakePeople::default(), &mut cp, ISS, "bo");
    assert!(cp.revoked.is_empty());
    let (text, code) = removed_text("bo", &removed);
    assert_eq!(code, 2);
    assert!(text.contains("run it again"), "{text}");
}

#[test]
fn a_failed_revocation_says_the_chains_still_work() {
    let mut link = script(vec![Ok(Answer::bare(Outcome::Done))]);
    let mut cp = FakeControlPlane {
        answer: Some(Err("could not reach the control plane".to_owned())),
        ..FakeControlPlane::default()
    };
    let removed = remove_operator(&mut link, &mut FakePeople::default(), &mut cp, ISS, "bo");
    let (text, code) = removed_text("bo", &removed);
    assert_eq!(code, 2);
    assert!(text.contains("still work"), "{text}");
    let mut link = script(vec![Ok(Answer::bare(Outcome::Done))]);
    let mut cp = FakeControlPlane {
        answer: Some(Ok(Revoked::Partly)),
        ..FakeControlPlane::default()
    };
    let removed = remove_operator(&mut link, &mut FakePeople::default(), &mut cp, ISS, "bo");
    assert_eq!(removed_text("bo", &removed).1, 2);
}

#[test]
fn a_remove_preview_names_the_principal() {
    let text = preview_revoke(ISS, "bo", None);
    assert!(text.contains(&operator_principal(ISS, "bo")), "{text}");
    assert!(text.contains("--control-plane"), "{text}");
}

#[test]
fn i13_only_this_module_starts_a_process() {
    fn code(source: &str) -> String {
        source.split("#[cfg(test)]").next().unwrap().to_owned()
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src.clone()];
    let mut seen = 0;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if !name.ends_with(".rs") || name.ends_with("tests.rs") {
                continue;
            }
            seen += 1;
            let code = code(&std::fs::read_to_string(&path).unwrap());
            let starts = code.matches("process::Command").count()
                + code.matches("std::os::unix::process").count()
                + code.matches("Command::new(").count();
            if name == "cluster.rs" {
                assert_eq!(starts, 2, "cluster.rs starts one process");
            } else {
                assert_eq!(starts, 0, "{name} starts a process");
            }
        }
    }
    assert!(seen > 15, "{seen}");
}

#[test]
fn the_program_that_runs_is_the_file_the_preview_reads() {
    // A bare name would be found on PATH when it runs, and in the current
    // directory when it is hashed; a leading dash would be a flag.
    let c = parse_words(&[
        "init",
        "--felixd",
        "felixd",
        "--admission",
        "--grant-trim",
        "--brokers",
        "10.0.0.21:5000",
        "--server-name",
        "broker.issuer.cluster.example",
    ])
    .unwrap();
    let Ask::Init(init) = c.ask else { panic!() };
    let here = std::env::current_dir().unwrap();
    assert_eq!(init.felixd, here.join("felixd"));
    assert_eq!(init.admission, here.join("--grant-trim"));
}

#[test]
fn removing_an_operator_reaches_nl_people_between_the_issuer_and_felix() {
    let mut link = script(vec![Ok(Answer::bare(Outcome::Done))]);
    let mut people = FakePeople::default();
    let mut cp = FakeControlPlane::default();
    let removed = remove_operator(&mut link, &mut people, &mut cp, ISS, "bo");
    assert_eq!(
        people.asked,
        [Command::RemoveOperator {
            name: "bo".to_owned()
        }]
    );
    assert_eq!(removed.people, Some(Ok(true)));
    // Gone from nl-people's copy already: still revoked, still fine.
    let mut link = script(vec![Ok(Answer::bare(Outcome::Done))]);
    let mut people = FakePeople {
        answer: Ok(Answer::bare(Outcome::NotFound)),
        ..FakePeople::default()
    };
    let removed = remove_operator(&mut link, &mut people, &mut cp, ISS, "bo");
    assert_eq!(removed.people, Some(Ok(false)));
    assert_eq!(removed_text("bo", &removed).1, 0);
    // nl-people out of reach: Felix still revokes, and the run says so.
    let mut link = script(vec![Ok(Answer::bare(Outcome::Done))]);
    let mut people = FakePeople {
        answer: Err("could not reach nl-people".to_owned()),
        ..FakePeople::default()
    };
    let mut cp = FakeControlPlane::default();
    let removed = remove_operator(&mut link, &mut people, &mut cp, ISS, "bo");
    assert_eq!(cp.revoked.len(), 1);
    let (text, code) = removed_text("bo", &removed);
    assert_eq!(code, 2);
    assert!(text.contains("nl-people may still"), "{text}");
    // The issuer refused: nl-people and Felix are not asked.
    let mut link = script(vec![Ok(Answer::bare(Outcome::Refused))]);
    let mut people = FakePeople::default();
    let mut cp = FakeControlPlane::default();
    let removed = remove_operator(&mut link, &mut people, &mut cp, ISS, "ana");
    assert!(people.asked.is_empty());
    assert!(cp.revoked.is_empty());
    assert_eq!(removed.people, None);
}
