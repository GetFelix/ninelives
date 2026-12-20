use super::*;
use crate::config::Role;
use crate::config::tests::VALID;
use crate::service::Step;

#[test]
fn the_scope_is_the_role_or_first_boot() {
    assert_eq!(
        scope(Some(RoleFile::Read(Ok(Role::Storage)))),
        Scope::Role(Role::Storage)
    );
    assert_eq!(scope(Some(RoleFile::Absent)), Scope::FirstBoot);
    // The issuer's role is the image's, known before phase 0.
    assert_eq!(
        scope(Some(RoleFile::Fixed(Role::Issuer))),
        Scope::Role(Role::Issuer)
    );
    // An invalid role runs no role-gated service, and the join never runs
    // again: the first-boot ruleset still covers what does run.
    assert_eq!(
        scope(Some(RoleFile::Read(Err("unknown role")))),
        Scope::FirstBoot
    );
    assert_eq!(scope(None), Scope::FirstBoot);
}

#[test]
fn only_exit_0_ends_phase_0_well() {
    assert_eq!(heard(Event::Exited(Exit::Code(0))), Some(Ok(())));
    assert_eq!(heard(Event::Ready), None);
    assert_eq!(heard(Event::Emptied { random: 3 }), None);
    let failed = |e| heard(e).and_then(Result::err);
    assert_eq!(
        failed(Event::Exited(Exit::Code(1))),
        Some(Ended {
            failure: Failure {
                step: "phase 0 exited non-zero",
                errno: 0
            },
            code: Some(1),
            signal: None,
        })
    );
    assert_eq!(
        failed(Event::Exited(Exit::Signal(9))),
        Some(Ended {
            failure: Failure {
                step: "phase 0 killed by a signal",
                errno: 0
            },
            code: None,
            signal: Some(9),
        })
    );
    assert_eq!(
        failed(Event::SetupFailed {
            step: Step::Execve,
            errno: 2
        }),
        Some(
            Failure {
                step: "execve",
                errno: 2
            }
            .into()
        )
    );
    assert_eq!(failed(Event::LauncherLost), Some(NO_LAUNCHER_LOST.into()));
}

const NO_LAUNCHER_LOST: Failure = Failure {
    step: "phase 0 launcher lost",
    errno: 0,
};

#[test]
fn the_example_config_has_one_phase_0_service_the_firewall() {
    let config = crate::config::load(VALID.as_bytes()).expect("VALID loads");
    let zero: Vec<_> = services(&config)
        .map(|(i, s)| (i, s.name.as_str()))
        .collect();
    assert_eq!(zero, [(0, "firewall")]);
}
