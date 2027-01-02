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
        names: None,
        programs: None,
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

/// The issuer as both its callers see it: who signs assertions, and who
/// answers Admin commands.
struct Both(FakeIssuer, Script);

/// An issuer that signs, and answers the Admin commands with `answers`.
fn both(answers: Vec<Result<Answer, String>>) -> Both {
    Both(FakeIssuer::default(), script(answers))
}

impl crate::tokens::Issuer for Both {
    fn assertion(&mut self) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        self.0.assertion()
    }
}

impl Link for Both {
    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        self.1.ask(command)
    }
}

/// What was turned on, and with which token file.
type Finalized = std::rc::Rc<std::cell::RefCell<Vec<(PathBuf, String)>>>;

struct FakeSetup(PathBuf, Finalized);

impl Setup for FakeSetup {
    fn finalize(&mut self, feature: &str) -> Result<(), String> {
        let turned_on = (self.0.clone(), feature.to_owned());
        self.1.borrow_mut().push(turned_on);
        Ok(())
    }

    fn make(&mut self, namespace: &str, name: &str, what: logs::What) -> Result<(), String> {
        let made = (self.0.clone(), format!("{name} in {namespace} {what:?}"));
        self.1.borrow_mut().push(made);
        Ok(())
    }
}

fn two_tokens() -> FakeFelix {
    FakeFelix::default()
        .then(Ok(tokens(&jwt(NOW + 900, "cp"), "id.cp")))
        .then(Ok(tokens(&jwt(NOW + 900, "broker"), "id.broker")))
}

fn run_init(
    c: &Cluster,
    init: &Init,
    store: &crate::tokens::Store,
    issuer: &mut Both,
    felix: &mut FakeFelix,
    runner: &mut FakeRunner,
) -> (Result<Ended, String>, Vec<(PathBuf, String)>) {
    let finalized = Finalized::default();
    let mut open = |token: &Path| {
        let features = FakeSetup(token.to_owned(), finalized.clone());
        Ok(Box::new(features) as Box<dyn Setup>)
    };
    let kept = Kept {
        store,
        now: &|| NOW,
    };
    let ended = super::init(c, init, &kept, issuer, felix, &mut open, runner);
    let turned_on = finalized.borrow().clone();
    (ended, turned_on)
}

fn node(name: &str, role: Role, incarnation: u8, revoked: bool) -> Row {
    Row::Node {
        node: name.to_owned(),
        role,
        incarnation: [incarnation; 16],
        not_after: 1_900_000_000_000,
        revoked,
    }
}

fn nodes(rows: Vec<Row>) -> Result<Answer, String> {
    Ok(Answer {
        page: Some(ninelives_join::wire::admin::Page { rows, next: None }),
        ..Answer::bare(Outcome::Done)
    })
}

/// `system`'s init, with the programs' files there.
fn a_system_init(dir: &Path) -> Init {
    let programs = dir.join("programs");
    std::fs::create_dir_all(&programs).unwrap();
    for file in [
        "admission.wasm",
        "names.wasm",
        "ipam.wasm",
        "volume-copies.wasm",
        "vm-ha.wasm",
        "vm-placement.wasm",
        "images.wasm",
        "vm-backup.wasm",
        "tunnel.wasm",
    ] {
        std::fs::write(programs.join(file), file).unwrap();
    }
    Init {
        admission: programs.join("admission.wasm"),
        names: Some(programs.join("names.wasm")),
        programs: Some(programs),
        namespace: "system".to_owned(),
        ..an_init(dir)
    }
}

/// The values of `flag` in what a run was given.
fn values(args: &[OsString], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].to_string_lossy().into_owned())
        .collect()
}

/// A service may write only what is there, so whatever the seed lets one
/// write or read in `system` as a fixed `plg.` stream is made for it at
/// cluster init. Wildcard patterns (`plg.vm.app.*.{state,log}`) are per-VM
/// streams created with each app VM rather than at cluster init.
#[test]
fn what_the_seed_lets_the_services_use_is_made() {
    let seed = include_str!("../../../../issuer/src/seed.rs");
    let mut named: Vec<&str> = seed
        .split('"')
        .filter(|word| word.starts_with("plg.") && !word.contains([' ', '{', '*']))
        .collect();
    named.push("credentials");
    named.sort_unstable();
    named.dedup();
    let mut made: Vec<&str> = logs::OF_SERVICES.iter().map(|(name, _)| *name).collect();
    made.sort_unstable();
    assert_eq!(named, made);
}

#[test]
fn a_system_init_names_the_copiers_and_starts_the_programs() {
    let dir = scratch("init-system");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(a_system_init(&dir));
    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = both(vec![nodes(vec![
        node("core-1", Role::Core, 1, false),
        node("core-1", Role::Core, 2, true),
        node("core-2", Role::Core, 3, false),
        node("storage-1", Role::Storage, 4, false),
    ])]);
    let mut felix = two_tokens();
    let mut runner = FakeRunner::default();
    let (ended, finalized) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    let ended = ended.unwrap();
    assert_eq!(ended.exit, Exit::Code(0));
    assert_eq!(ended.last, "felixd run for tunnel");
    let (_, made) = finalized.last().unwrap();
    assert_eq!(made, "inputs.tunnel in system Stream(ForGood)");
    // What the services keep is there before the programs, for they need it;
    // then `inputs.guest-dhcp` for ipam, then `inputs.tunnel` for tunnel.
    let kept = &finalized[1..finalized.len() - 2];
    assert_eq!(kept.len(), logs::OF_SERVICES.len());
    assert_eq!(
        kept[0].1,
        "plg.credentials.says in system Stream(Seconds(604800))"
    );
    assert_eq!(
        finalized[finalized.len() - 2].1,
        "inputs.guest-dhcp in system Stream(ForGood)"
    );
    let commands: Vec<_> = runner.ran.iter().map(|(_, args)| args[0].clone()).collect();
    let runs = ["run"]
        .into_iter()
        .chain(programs::PROGRAMS.iter().map(|_| "run"));
    let all: Vec<_> = ["init"].into_iter().chain(runs).collect();
    assert_eq!(commands, all);

    // The live core machines' principals, as Felix has them: bare hashes.
    let of = |node: &str, incarnation: &str| {
        let sub = format!("nl/{node}/{}/felixd-system", incarnation.repeat(16));
        crate::controlplane::principal_id(ISS, &sub)
    };
    let started = &runner.ran[0].1;
    assert_eq!(
        values(started, "--copier"),
        [of("core-1", "01"), of("core-2", "03")]
    );
    assert_eq!(values(started, "--namespace"), ["system"]);

    let names = &runner.ran[1].1;
    assert_eq!(values(names, "--id"), ["names"]);
    assert_eq!(values(names, "--input"), ["sys.names.in"]);
    assert!(names.iter().any(|a| a == "--render"));
    assert_eq!(values(names, "--view"), ["entry"]);
    assert_eq!(values(names, "--namespace"), ["system"]);
    assert_eq!(values(names, "--replication-factor"), ["1"]);
    assert_eq!(
        names.last().unwrap(),
        &dir.join("programs/names.wasm").into_os_string()
    );

    let ipam = &runner.ran[2].1;
    assert_eq!(values(ipam, "--id"), ["ipam"]);
    assert_eq!(
        values(ipam, "--input"),
        [
            "wl.admission.out",
            "wl.vm-placement.out",
            "wl.vm-ha.out",
            "inputs.guest-dhcp",
        ]
    );
    assert_eq!(values(ipam, "--set"), ["lease-seconds=3600"]);
    assert_eq!(values(ipam, "--view"), ["out"]);
    assert_eq!(values(ipam, "--namespace"), ["system"]);
    assert_eq!(values(ipam, "--replication-factor"), ["1"]);
    let placement = &runner.ran[3].1;
    assert_eq!(values(placement, "--id"), ["vm-placement"]);
    assert_eq!(values(placement, "--set"), [format!("issuer={ISS}")]);
    assert_eq!(values(placement, "--view"), ["desired"]);
    assert_eq!(
        placement.last().unwrap(),
        &dir.join("programs/vm-placement.wasm").into_os_string()
    );
}

/// The programs' specs are those that system/controllers/README.md gives.
#[test]
fn the_programs_are_started_as_their_readme_says() {
    let readme = include_str!("../../../../system/controllers/README.md");
    let row = |name: &str| -> Vec<Vec<String>> {
        let start = format!("| {name}");
        let line = readme.lines().find(|l| l.starts_with(&start)).unwrap();
        let cells = line.trim_matches('|').split('|').skip(1);
        cells
            .map(|c| c.split('`').skip(1).step_by(2).map(str::to_owned).collect())
            .collect()
    };
    let (ids, inputs, views) = (row("| `ipam`"), row("Inputs |"), row("View |"));
    let dir = scratch("programs");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(a_system_init(&dir));
    let tokens = Tokens {
        controlplane: PathBuf::from("/t/controlplane"),
        broker: PathBuf::from("/t/broker"),
    };
    for program in &programs::PROGRAMS {
        let at = ids.iter().position(|id| id == &[program.id]).unwrap();
        let args = programs::run_args(&c, &init, &dir, &tokens, program);
        assert_eq!(values(&args, "--input"), inputs[at], "{}", program.id);
        assert_eq!(values(&args, "--view"), views[at], "{}", program.id);
    }
}

#[test]
fn a_system_init_stops_at_what_fails_and_needs_a_core_machine() {
    let dir = scratch("init-system-fails");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(a_system_init(&dir));
    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = both(vec![
        nodes(vec![node("storage-1", Role::Storage, 4, false)]),
        nodes(vec![node("core-1", Role::Core, 1, false)]),
    ]);
    let mut felix = two_tokens();
    let mut runner = FakeRunner {
        exit: Some(Exit::Code(1)),
        ..FakeRunner::default()
    };
    let (ended, finalized) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    assert!(ended.unwrap_err().contains("no core machine"));
    assert_eq!(finalized, []);
    assert!(runner.ran.is_empty());
    let (ended, _) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    let ended = ended.unwrap();
    assert_eq!(
        (ended.last.as_str(), ended.exit),
        ("felixd init", Exit::Code(1))
    );
    assert_eq!(runner.ran.len(), 1);
}

#[test]
fn programs_are_for_system_and_bring_admission() {
    let words = |extra: &[&'static str]| {
        let mut words = vec![
            "init",
            "--felixd",
            "/opt/felixd",
            "--brokers",
            "10.0.0.21:5000",
            "--server-name",
            "broker.issuer.cluster.example",
            "--programs",
            "/opt/programs",
        ];
        words.extend(extra);
        parse_words(&words)
    };
    let error = words(&[]).unwrap_err();
    assert!(error.contains("--namespace system"), "{error}");
    let init = |c: Cluster| match c.ask {
        Ask::Init(init) => *init,
        Ask::Token(_) => panic!("not init"),
    };
    let theirs = init(words(&["--namespace", "system"]).unwrap());
    assert_eq!(theirs.programs, Some(PathBuf::from("/opt/programs")));
    assert_eq!(
        theirs.admission,
        PathBuf::from("/opt/programs/admission.wasm")
    );
    assert_eq!(
        theirs.names,
        Some(PathBuf::from("/opt/programs/names.wasm"))
    );
    let given = [
        "--namespace",
        "system",
        "--admission",
        "/opt/mine.wasm",
        "--names",
        "/opt/my-names.wasm",
    ];
    let given = init(words(&given).unwrap());
    assert_eq!(given.admission, PathBuf::from("/opt/mine.wasm"));
    assert_eq!(given.names, Some(PathBuf::from("/opt/my-names.wasm")));
}

#[test]
fn default_init_with_names_starts_the_name_service() {
    assert!(
        parse_words(&[
            "token",
            "--audience",
            "broker",
            "--names",
            "/opt/names.wasm"
        ])
        .unwrap_err()
        .contains("fx cluster init")
    );
    let parsed = parse_words(&init_words(&["--names", "/opt/names.wasm"])).unwrap();
    let Ask::Init(parsed_init) = &parsed.ask else {
        panic!("not init")
    };
    assert_eq!(parsed_init.namespace, "default");
    assert_eq!(parsed_init.names, Some(PathBuf::from("/opt/names.wasm")));

    let dir = scratch("init-default-names");
    std::fs::create_dir_all(&dir).unwrap();
    let names_path = dir.join("names.wasm");
    std::fs::write(&names_path, b"\0asm names").unwrap();
    let init = Init {
        names: Some(names_path.clone()),
        ..an_init(&dir)
    };
    let (c, init) = cluster(init);
    let text = preview(&c, &init).unwrap();
    assert!(text.contains("starts the name service (names)"), "{text}");
    assert!(
        text.contains(&format!(
            "names sha256 {}",
            crate::issuer::sha256_hex(b"\0asm names")
        )),
        "{text}"
    );

    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = both(Vec::new());
    let mut felix = two_tokens();
    let mut runner = FakeRunner::default();
    let (ended, _) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    let ended = ended.unwrap();
    assert_eq!(ended.exit, Exit::Code(0));
    assert_eq!(ended.last, "felixd run for names");
    assert_eq!(runner.ran.len(), 2);
    let names = &runner.ran[1].1;
    assert_eq!(names[0], "run");
    assert_eq!(values(names, "--namespace"), ["default"]);
    assert_eq!(values(names, "--id"), ["names"]);
    assert_eq!(values(names, "--input"), ["sys.names.in"]);
    assert!(names.iter().any(|a| a == "--render"));
    assert_eq!(values(names, "--view"), ["entry"]);
    assert_eq!(names.last().unwrap(), &names_path.into_os_string());
}

#[test]
fn a_system_preview_names_each_program_and_its_hash() {
    let dir = scratch("preview-system");
    std::fs::create_dir_all(&dir).unwrap();
    let (c, init) = cluster(a_system_init(&dir));
    let text = preview(&c, &init).unwrap();
    assert!(text.contains("publisher_principal"), "{text}");
    assert!(text.contains("felixd-system"), "{text}");
    assert!(text.contains("starts the name service (names)"), "{text}");
    assert!(
        text.contains("write to for them: inputs.guest-dhcp, inputs.tunnel."),
        "{text}"
    );
    for program in [
        "names",
        "ipam",
        "vm-placement",
        "volume-copies",
        "vm-ha",
        "images",
        "vm-backup",
        "tunnel",
    ] {
        let file = format!("{program}.wasm");
        let hash = crate::issuer::sha256_hex(file.as_bytes());
        let line = format!("{program} sha256 {hash}");
        assert!(text.contains(&line), "{text}");
    }
    assert!(text.contains("plg.vm-backup.links.reply."), "{text}");
    std::fs::remove_file(dir.join("programs/ipam.wasm")).unwrap();
    assert!(preview(&c, &init).unwrap_err().contains("ipam.wasm"));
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
    let mut issuer = both(Vec::new());
    let mut felix = two_tokens();
    let mut runner = FakeRunner::default();
    let (ended, finalized) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    let ended = ended.unwrap();
    assert_eq!(ended.exit, Exit::Code(0));
    assert_eq!(ended.last, "felixd init");
    assert_eq!(issuer.0.asked, 2);
    // Only `system`'s admission is told of copiers.
    assert_eq!(issuer.1.asked, []);
    let turned_on = (
        dir.join("tokens/cluster/controlplane.jwt"),
        "publisher_principal".to_owned(),
    );
    assert_eq!(finalized, [turned_on]);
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
        "--grant-driver".to_owned(),
        "storage-box".to_owned(),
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
    let mut issuer = both(Vec::new());
    issuer.0.refuse = true;
    let mut felix = FakeFelix::default();
    let mut runner = FakeRunner::default();
    let (ended, finalized) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    assert!(ended.is_err());
    assert_eq!(finalized, []);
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

#[test]
fn optional_figures_and_alerts_start_when_present_in_programs_dir() {
    let dir = scratch("init-figures-alerts");
    std::fs::create_dir_all(&dir).unwrap();
    let init = a_system_init(&dir);
    let progs = init.programs.as_ref().unwrap();
    std::fs::write(progs.join("figures.wasm"), b"\0asm figures").unwrap();
    std::fs::write(progs.join("alerts.wasm"), b"\0asm alerts").unwrap();
    let (c, init) = cluster(init);

    let shown = preview(&c, &init).unwrap();
    assert!(shown.contains("figures, alerts"), "{shown}");
    assert!(shown.contains("inputs.tunnel, inputs.figures"), "{shown}");
    assert!(shown.contains("figures sha256 "), "{shown}");
    assert!(shown.contains("alerts sha256 "), "{shown}");

    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = both(vec![nodes(vec![node("core-1", Role::Core, 1, false)])]);
    let mut felix = two_tokens();
    let mut runner = FakeRunner::default();
    let (ended, finalized) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    let ended = ended.unwrap();
    assert_eq!(ended.exit, Exit::Code(0));
    assert_eq!(ended.last, "felixd run for alerts");
    let figures_stream_creates = finalized
        .iter()
        .filter(|(_, msg)| msg == "inputs.figures in system Stream(ForGood)")
        .count();
    assert_eq!(figures_stream_creates, 1);

    let figures_args = &runner.ran[runner.ran.len() - 2].1;
    assert_eq!(values(figures_args, "--id"), ["figures"]);
    assert_eq!(
        values(figures_args, "--input"),
        ["wl.vm-placement.out", "inputs.figures"]
    );
    assert_eq!(values(figures_args, "--set"), [format!("issuer={ISS}")]);
    assert_eq!(values(figures_args, "--view"), ["out"]);
    assert!(values(figures_args, "--effect").is_empty());

    let alerts_args = &runner.ran[runner.ran.len() - 1].1;
    assert_eq!(values(alerts_args, "--id"), ["alerts"]);
    assert_eq!(
        values(alerts_args, "--input"),
        ["wl.admission.out", "wl.vm-placement.out", "inputs.figures"]
    );
    assert_eq!(values(alerts_args, "--set"), [format!("issuer={ISS}")]);
    assert_eq!(values(alerts_args, "--view"), ["firing"]);
    assert_eq!(values(alerts_args, "--effect"), ["felixd:time/alarm@0.1.0"]);
    assert_eq!(values(alerts_args, "--on"), ["role=core"]);
    assert_eq!(values(figures_args, "--on"), ["role=core"]);
}

/// #273: verifies that RBAC policies emitted for `felixd-system` (core machines
/// only) and tenant workers (`default` + drivers) have zero overlap, zero worker
/// write grants in `system` or `system.sys`, zero worker access to system
/// workload leases or `SYSTEM_ONLY_GRANTS`, and that every system program spec
/// generated by `fx cluster init` binds exclusively to control (`role=core`)
/// nodes.
#[test]
fn system_tenant_policy_separation_and_control_node_placement_audit() {
    use crate::controlplane::Policy;

    let tenant = "cluster";
    let separation = policy::cluster_role_policies(tenant);
    assert_eq!(
        policy::verify_policy_separation(tenant, &separation),
        Ok(()),
        "canonical cluster policies must have zero worker/system overlap"
    );
    assert!(!separation.system_policies.is_empty());
    assert!(!separation.worker_policies.is_empty());

    // Negative checks: any leaked worker grant into `system`, `system.sys`,
    // system leases, system-only grants, or system roles MUST be caught.
    for leaked in [
        Policy {
            subject: "role:felixd.default.node".to_owned(),
            object: "cache:cluster/system/leases".to_owned(),
            action: "cache.write".to_owned(),
        },
        Policy {
            subject: "role:felixd.default.node".to_owned(),
            object: "cache:cluster/system/epochs".to_owned(),
            action: "cache.write".to_owned(),
        },
        Policy {
            subject: "role:felixd.default.node".to_owned(),
            object: "stream:cluster/system.sys/sys.specs".to_owned(),
            action: "stream.publish".to_owned(),
        },
        Policy {
            subject: "role:felixd.default.node".to_owned(),
            object: "stream:cluster/system/wl.vm-placement.out".to_owned(),
            action: "stream.publish".to_owned(),
        },
        Policy {
            subject: "role:felixd.default.node".to_owned(),
            object: "stream:cluster/system.sys/ask.system.lease=.*".to_owned(),
            action: "stream.publish".to_owned(),
        },
        Policy {
            subject: "role:felixd.default.driver-vm-qemu".to_owned(),
            object: "stream:cluster/system.sys/ask.vm.place=.*".to_owned(),
            action: "stream.publish".to_owned(),
        },
        Policy {
            subject: "role:felixd.system.node".to_owned(),
            object: "cache:cluster/default/leases".to_owned(),
            action: "cache.write".to_owned(),
        },
        Policy {
            subject: "role:felixd.default.node".to_owned(),
            object: "stream:cluster/*/*".to_owned(),
            action: "stream.publish".to_owned(),
        },
    ] {
        let mut tampered = separation.clone();
        tampered.worker_policies.push(leaked.clone());
        assert!(
            policy::verify_policy_separation(tenant, &tampered).is_err(),
            "tampered worker policy was not rejected: {leaked:?}"
        );
    }

    // Negative check: wide publish or trim on system policies must be caught.
    for bad_sys in [
        Policy {
            subject: policy::SYSTEM_NODE_ROLE.to_owned(),
            object: "stream:cluster/system/*".to_owned(),
            action: "stream.publish".to_owned(),
        },
        Policy {
            subject: policy::SYSTEM_NODE_ROLE.to_owned(),
            object: "stream:cluster/system/*".to_owned(),
            action: "stream.trim".to_owned(),
        },
    ] {
        let mut tampered = separation.clone();
        tampered.system_policies.push(bad_sys.clone());
        assert!(
            policy::verify_policy_separation(tenant, &tampered).is_err(),
            "tampered system policy was not rejected: {bad_sys:?}"
        );
    }

    // Every system program started by `fx cluster init --namespace system`
    // (including `names`, all required `PROGRAMS`, and optional `figures`/`alerts`)
    // MUST bind exclusively to control (`role=core`) nodes in namespace `system`.
    let dir = scratch("system-audit-placement");
    std::fs::create_dir_all(&dir).unwrap();
    let init = a_system_init(&dir);
    let progs = init.programs.as_ref().unwrap();
    std::fs::write(progs.join("figures.wasm"), b"\0asm figures").unwrap();
    std::fs::write(progs.join("alerts.wasm"), b"\0asm alerts").unwrap();
    let (c, init) = cluster(init);
    let store = crate::tokens::Store::open(&dir.join("tokens"), "cluster").unwrap();
    let mut issuer = both(vec![nodes(vec![node("core-1", Role::Core, 1, false)])]);
    let mut felix = two_tokens();
    let mut runner = FakeRunner::default();
    let (ended, _) = run_init(&c, &init, &store, &mut issuer, &mut felix, &mut runner);
    assert_eq!(ended.unwrap().exit, Exit::Code(0));

    // runner.ran[0] is `felixd init`; runner.ran[1..] are every system program `felixd run`.
    assert!(runner.ran.len() >= 1 + 1 + programs::PROGRAMS.len() + 2);
    for (_, run_args) in runner.ran.iter().skip(1) {
        assert_eq!(
            policy::verify_system_program_args(run_args),
            Ok(()),
            "system program args failed control-node check: {run_args:?}"
        );
        assert_eq!(values(run_args, "--namespace"), ["system"]);
        assert_eq!(values(run_args, "--on"), ["role=core"]);
    }

    // Placement auditor rejects missing `--on role=core`, worker labels, or
    // non-system namespaces.
    let bad_missing_on: Vec<OsString> = vec![
        "run".into(),
        "--namespace".into(),
        "system".into(),
        "--id".into(),
        "vm-placement".into(),
    ];
    assert!(policy::verify_system_program_args(&bad_missing_on).is_err());

    let bad_worker: Vec<OsString> = vec![
        "run".into(),
        "--namespace".into(),
        "system".into(),
        "--on".into(),
        "role=worker".into(),
    ];
    assert!(policy::verify_system_program_args(&bad_worker).is_err());

    let bad_untrusted: Vec<OsString> = vec![
        "run".into(),
        "--namespace".into(),
        "system".into(),
        "--on".into(),
        "role=core".into(),
        "--on".into(),
        "trust=untrusted".into(),
    ];
    assert!(policy::verify_system_program_args(&bad_untrusted).is_err());

    let bad_ns: Vec<OsString> = vec![
        "run".into(),
        "--namespace".into(),
        "default".into(),
        "--on".into(),
        "role=core".into(),
    ];
    assert!(policy::verify_system_program_args(&bad_ns).is_err());
}
