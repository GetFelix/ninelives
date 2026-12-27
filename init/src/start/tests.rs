use super::*;
use crate::config::{self, tests::VALID};
use crate::launch::{encode_go, encode_start};

fn service(name: &str) -> Service {
    config::load(VALID.as_bytes())
        .unwrap()
        .services
        .into_iter()
        .find(|s| s.name == name)
        .unwrap()
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

#[test]
fn the_child_ends_its_setup_with_seccomp_and_never_execs_in_it() {
    assert_eq!(CHILD.first(), Some(&Step::Signals));
    assert_eq!(CHILD.last(), Some(&Step::Seccomp));
    assert!(!CHILD.contains(&Step::Execve));
    // Landlock before seccomp, so the filter can forbid it.
    let at = |s| CHILD.iter().position(|c| *c == s).unwrap();
    assert!(at(Step::Landlock) < at(Step::Seccomp));
    assert!(at(Step::Capabilities) < at(Step::Landlock));
}

#[derive(Default)]
struct Fake {
    fail: Option<Step>,
    applied: Vec<Step>,
}

impl ChildOps for Fake {
    fn apply(&mut self, step: Step) -> Result<(), i32> {
        self.applied.push(step);
        if self.fail == Some(step) {
            Err(13)
        } else {
            Ok(())
        }
    }
}

#[test]
fn the_first_failing_child_step_stops_it() {
    let mut fake = Fake::default();
    assert_eq!(set_up_child(&mut fake), Ok(()));
    assert_eq!(fake.applied, CHILD);
    for step in CHILD {
        let mut fake = Fake {
            fail: Some(step),
            ..Fake::default()
        };
        assert_eq!(set_up_child(&mut fake), Err((step, 13)));
        assert_eq!(fake.applied.last(), Some(&step));
    }
}

#[test]
fn the_childs_records_read_back() {
    assert_eq!(heard(&[]), Heard::Closed);
    assert_eq!(heard(&[READY]), Heard::Ready);
    for step in CHILD.iter().copied().chain([Step::Execve]) {
        assert_eq!(
            heard(&encode_failure(step, 2)),
            Heard::Failed { step, errno: 2 }
        );
    }
    let odd = Heard::Failed {
        step: Step::Exited,
        errno: 5,
    };
    assert_eq!(heard(&[0]), odd);
    assert_eq!(heard(&[READY, READY]), odd);
    assert_eq!(heard(&[0, 2, 0, 0, 0]), odd);
    assert_eq!(heard(&encode_failure(Step::Execve, 4096)), odd);
    assert_eq!(heard(&encode_failure(Step::Execve, -1)), odd);
}

#[test]
fn a_start_builds_argv_env_from_nothing_dir_and_soft_limits() {
    let felixd = service("felixd");
    let values: Vec<(&str, &str)> = felixd.join_env.iter().map(|n| (n.as_str(), "v")).collect();
    let e = exec(&felixd, "/var/lib/ninelives", &values, None, false).unwrap();
    assert_eq!(e.path, c("/usr/lib/felixd/felixd"));
    assert_eq!(e.argv, vec![c("/usr/lib/felixd/felixd"), c("agent")]);
    assert_eq!(e.dir, c("/var/lib/ninelives/felixd"));
    assert_eq!(e.rlimits, vec![(Limit::Nofile, 65536)]);
    let env: Vec<&str> = e.env.iter().map(|s| s.to_str().unwrap()).collect();
    assert_eq!(
        env,
        [
            "FELIX_AUTH_TOKEN_FILE=/var/lib/ninelives/credentials/felixd/token",
            "FELIX_CA_FILE=/var/lib/ninelives/trust/cluster.pem",
            "FELIX_BROKERS=v",
            "FELIX_AUTH_TENANT=v",
            "FELIX_CONTROLPLANE_URL=v",
            "FELIX_SERVER_NAME=v",
            "FELIXD_NODE_ID=v",
        ]
    );
}

/// A boot that found the `env_unless` file leaves the names out, from
/// `env` and from the join's values alike; one that did not, or a service
/// without `env_unless`, keeps them all.
#[test]
fn a_start_leaves_out_the_env_unless_names_only_when_boot_found_the_file() {
    let mut felixd = service("felixd");
    let values: Vec<(&str, &str)> = felixd.join_env.iter().map(|n| (n.as_str(), "v")).collect();
    let env = |e: Exec| -> Vec<String> {
        e.env
            .iter()
            .map(|s| s.to_str().unwrap().split('=').next().unwrap().to_owned())
            .collect()
    };
    let all = env(exec(&felixd, "/var/lib/ninelives", &values, None, false).unwrap());
    // `unless` alone drops nothing from a service without `env_unless`.
    assert_eq!(
        env(exec(&felixd, "/var/lib/ninelives", &values, None, true).unwrap()),
        all
    );
    felixd.env_unless = Some(config::EnvUnless {
        file: "/var/lib/ninelives/time/off".to_owned(),
        drop: vec!["FELIX_CA_FILE".to_owned(), "FELIX_SERVER_NAME".to_owned()],
    });
    assert_eq!(
        env(exec(&felixd, "/var/lib/ninelives", &values, None, false).unwrap()),
        all
    );
    let left = env(exec(&felixd, "/var/lib/ninelives", &values, None, true).unwrap());
    assert_eq!(
        left,
        [
            "FELIX_AUTH_TOKEN_FILE",
            "FELIX_BROKERS",
            "FELIX_AUTH_TENANT",
            "FELIX_CONTROLPLANE_URL",
            "FELIXD_NODE_ID",
        ]
    );
}

#[test]
fn a_service_without_a_state_directory_starts_in_the_root() {
    let firewall = service("firewall");
    assert_eq!(firewall.state_dir, None);
    let e = exec(&firewall, "/var/lib/ninelives", &[], None, false).unwrap();
    assert_eq!(e.dir, c("/"));
    assert!(e.env.is_empty());
}

#[test]
fn the_scope_is_the_firewalls_last_argument() {
    let firewall = service("firewall");
    let plain = exec(&firewall, "/var/lib/ninelives", &[], None, false).unwrap();
    let scoped = exec(
        &firewall,
        "/var/lib/ninelives",
        &[],
        Some(crate::firewall::Scope::FirstBoot),
        false,
    )
    .unwrap();
    assert_eq!(scoped.argv.len(), plain.argv.len() + 1);
    assert_eq!(scoped.argv.last(), Some(&c("first-boot")));
    assert_eq!(scoped.path, plain.path);
}

#[test]
fn only_the_phase_0_launcher_takes_a_scope() {
    use crate::config::Role;
    use crate::firewall::Scope;
    let plain = encode_start(1, &[]).unwrap();
    let scoped = crate::launch::encode_start_with(1, &[], Some(Scope::Role(Role::Worker))).unwrap();
    let names: [&str; 0] = [];
    assert_eq!(
        Starts::default().accept(&command(&scoped), &names, false),
        Err(Bad::Scope)
    );
    assert_eq!(
        Starts::default().accept(&command(&plain), &names, true),
        Err(Bad::Scope)
    );
    assert!(matches!(
        Starts::default().accept(&command(&scoped), &names, true),
        Ok(Accepted::Start {
            scope: Some(Scope::Role(Role::Worker)),
            ..
        })
    ));
}

#[test]
fn a_nul_or_an_unknown_limit_builds_nothing() {
    let mut s = service("firewall");
    s.env.insert("A".into(), "b\0c".into());
    assert_eq!(exec(&s, "/d", &[], None, false), None);
    let mut s = service("firewall");
    s.rlimits.insert("cpu".into(), 1);
    assert_eq!(exec(&s, "/d", &[], None, false), None);
    let mut s = service("firewall");
    s.exec.clear();
    assert_eq!(exec(&s, "/d", &[], None, false), None);
}

fn command(bytes: &[u8]) -> Command<'_> {
    crate::launch::decode_command(bytes).unwrap()
}

#[test]
fn starts_take_turns_and_go_must_name_the_waiting_child() {
    let names: [&str; 0] = [];
    let mut starts = Starts::default();
    let start1 = encode_start(1, &[]).unwrap();
    let start2 = encode_start(2, &[]).unwrap();
    // go before any start.
    assert_eq!(
        starts.accept(&command(&encode_go(1)), &names, false),
        Err(Bad::Order)
    );
    assert_eq!(
        starts.accept(&command(&start1), &names, false),
        Ok(Accepted::Start {
            generation: 1,
            values: &[],
            scope: None,
        })
    );
    starts.ready(1);
    // A go for another generation.
    assert_eq!(
        starts.accept(&command(&encode_go(2)), &names, false),
        Err(Bad::Order)
    );
    assert_eq!(
        starts.accept(&command(&encode_go(1)), &names, false),
        Ok(Accepted::Go { generation: 1 })
    );
    // Once only.
    assert_eq!(
        starts.accept(&command(&encode_go(1)), &names, false),
        Err(Bad::Order)
    );
    // An old start again, then the next one.
    assert_eq!(
        starts.accept(&command(&start1), &names, false),
        Err(Bad::Generation)
    );
    assert!(starts.accept(&command(&start2), &names, false).is_ok());
}

#[test]
fn a_newer_start_abandons_the_waiting_child() {
    let names: [&str; 0] = [];
    let mut starts = Starts::default();
    let start1 = encode_start(1, &[]).unwrap();
    let start2 = encode_start(2, &[]).unwrap();
    assert!(starts.accept(&command(&start1), &names, false).is_ok());
    starts.ready(1);
    // The same start again is still refused, and leaves the child waiting.
    assert_eq!(
        starts.accept(&command(&start1), &names, false),
        Err(Bad::Generation)
    );
    assert!(starts.accept(&command(&start2), &names, false).is_ok());
    // The abandoned child never gets its go.
    assert_eq!(
        starts.accept(&command(&encode_go(1)), &names, false),
        Err(Bad::Order)
    );
}

#[test]
fn a_start_whose_child_failed_lets_the_next_start_in() {
    let names: [&str; 0] = [];
    let mut starts = Starts::default();
    let start1 = encode_start(1, &[]).unwrap();
    let start2 = encode_start(2, &[]).unwrap();
    assert!(starts.accept(&command(&start1), &names, false).is_ok());
    // No ready: the child failed its setup, so there is no go to wait for.
    assert_eq!(
        starts.accept(&command(&encode_go(1)), &names, false),
        Err(Bad::Order)
    );
    assert!(starts.accept(&command(&start2), &names, false).is_ok());
}

#[test]
fn a_start_with_the_wrong_names_is_refused() {
    let mut starts = Starts::default();
    let start = encode_start(1, &[("A", "x")]).unwrap();
    assert_eq!(
        starts.accept(&command(&start), &["B"], false),
        Err(Bad::Names)
    );
    assert!(starts.accept(&command(&start), &["A"], false).is_ok());
}
