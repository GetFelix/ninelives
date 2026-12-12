use super::*;
use crate::service::Exit;

fn failed(generation: u64, step: launch::Step, errno: i32) -> Reply {
    Reply::SetupFailed {
        generation,
        step,
        errno,
    }
}

#[test]
fn a_clean_start_releases_ready_then_what_was_held() {
    let mut link = Link::new();
    assert_eq!(link.start(), Some(1));
    // The group fills while the child sets itself up: nothing to say yet.
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Check(1)
    );
    link.went(1);
    // A program that exits at once can beat the launcher's `started`.
    assert!(link.instance(Event::Exited(Exit::Code(0))).is_empty());
    assert!(link.instance(Event::Emptied { random: 7 }).is_empty());
    assert_eq!(
        link.reply(Reply::Started { generation: 1 }, false),
        Heard::Events(vec![
            Event::Ready,
            Event::Exited(Exit::Code(0)),
            Event::Emptied { random: 7 },
        ])
    );
    // Resolved: later events pass straight on.
    assert_eq!(
        link.instance(Event::Emptied { random: 1 }),
        vec![Event::Emptied { random: 1 }]
    );
}

#[test]
fn a_failed_execve_is_a_setup_failure_not_an_exit_127() {
    let mut link = Link::new();
    link.start();
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Check(1)
    );
    link.went(1);
    assert!(link.instance(Event::Exited(Exit::Code(127))).is_empty());
    assert!(link.instance(Event::Emptied { random: 3 }).is_empty());
    assert_eq!(
        link.reply(failed(1, launch::Step::Execve, 2), false),
        Heard::Events(vec![
            Event::SetupFailed {
                step: Step::Execve,
                errno: 2
            },
            Event::Emptied { random: 3 },
        ])
    );
}

/// The usual order in PID 1's loop: the launcher's answer is read before
/// the reap that SIGCHLD asks for, so the exit comes after it.
#[test]
fn a_failed_execve_reaped_after_the_answer_is_still_not_an_exit() {
    let mut link = Link::new();
    link.start();
    link.reply(Reply::Ready { generation: 1 }, true);
    link.went(1);
    assert_eq!(
        link.reply(failed(1, launch::Step::Execve, 2), false),
        Heard::Events(vec![Event::SetupFailed {
            step: Step::Execve,
            errno: 2
        }])
    );
    assert!(link.instance(Event::Exited(Exit::Code(127))).is_empty());
    assert_eq!(
        link.instance(Event::Emptied { random: 3 }),
        [Event::Emptied { random: 3 }]
    );
    // The next instance's exit is its own.
    link.start();
    link.reply(Reply::Ready { generation: 2 }, true);
    link.went(2);
    link.reply(Reply::Started { generation: 2 }, false);
    assert_eq!(
        link.instance(Event::Exited(Exit::Code(1))),
        [Event::Exited(Exit::Code(1))]
    );
}

#[test]
fn a_failure_before_ready_comes_before_the_group_empties() {
    let mut link = Link::new();
    link.start();
    assert!(link.instance(Event::Emptied { random: 5 }).is_empty());
    assert_eq!(
        link.reply(failed(1, launch::Step::Landlock, 95), false),
        Heard::Events(vec![
            Event::SetupFailed {
                step: Step::Landlock,
                errno: 95
            },
            Event::Emptied { random: 5 },
        ])
    );
}

#[test]
fn answers_out_of_turn_or_with_the_wrong_fds_break_the_link() {
    let mut link = Link::new();
    // Nothing started: neither `up` again nor an answer.
    assert_eq!(
        link.reply(Reply::Ready { generation: 0 }, true),
        Heard::Broken
    );
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Broken
    );
    link.start();
    // `ready` without the pidfd, `started` before `go`, a future start.
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, false),
        Heard::Broken
    );
    assert_eq!(
        link.reply(Reply::Started { generation: 1 }, false),
        Heard::Broken
    );
    assert_eq!(
        link.reply(Reply::Ready { generation: 2 }, true),
        Heard::Broken
    );
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Check(1)
    );
    link.went(1);
    // `ready` again, and `started` with an fd.
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Broken
    );
    assert_eq!(
        link.reply(Reply::Started { generation: 1 }, true),
        Heard::Broken
    );
}

#[test]
fn a_killed_start_lets_held_events_go_and_its_late_answers_are_stale() {
    let mut link = Link::new();
    link.start();
    assert!(link.instance(Event::Emptied { random: 2 }).is_empty());
    assert_eq!(link.kill(), vec![Event::Emptied { random: 2 }]);
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Stale
    );
    assert_eq!(
        link.reply(failed(1, launch::Step::Exited, 0), false),
        Heard::Stale
    );
    // The retry is a new generation; the old one stays stale.
    assert_eq!(link.start(), Some(2));
    assert_eq!(
        link.reply(Reply::Ready { generation: 1 }, true),
        Heard::Stale
    );
    assert_eq!(
        link.reply(Reply::Ready { generation: 2 }, true),
        Heard::Check(2)
    );
}

#[test]
fn a_lost_launcher_is_said_first_then_what_was_held() {
    let mut link = Link::new();
    link.start();
    link.reply(Reply::Ready { generation: 1 }, true);
    link.went(1);
    assert!(link.instance(Event::Exited(Exit::Signal(9))).is_empty());
    assert_eq!(
        link.lost(),
        vec![Event::LauncherLost, Event::Exited(Exit::Signal(9))]
    );
}

#[test]
fn every_launcher_step_maps_to_a_record_step() {
    assert_eq!(setup_step(launch::Step::Clone3), Step::Clone);
    assert_eq!(setup_step(launch::Step::Capabilities), Step::Ambient);
    assert_eq!(setup_step(launch::Step::Landlock), Step::Landlock);
    assert_eq!(setup_step(launch::Step::Seccomp), Step::Seccomp);
    assert_eq!(setup_step(launch::Step::Execve), Step::Execve);
    for step in [
        launch::Step::Signals,
        launch::Step::Setsid,
        launch::Step::Chdir,
        launch::Step::Exited,
    ] {
        assert_eq!(setup_step(step), Step::Other);
    }
}

#[test]
fn the_kernel_files_read_back() {
    let fdinfo = "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1057\nPid:\t4242\nNSpid:\t4242\n";
    assert_eq!(fdinfo_pid(fdinfo), Some(4242));
    assert_eq!(fdinfo_pid("Pid:\t-1\n"), None);
    assert_eq!(fdinfo_pid("Pid:\t0\n"), None);
    assert_eq!(fdinfo_pid("pos:\t0\n"), None);
    assert!(procs_contain("12\n4242\n", 4242));
    assert!(!procs_contain("42420\n", 4242));
    assert_eq!(populated("populated 1\nfrozen 0\n"), Some(true));
    assert_eq!(populated("populated 0\nfrozen 0\n"), Some(false));
    assert_eq!(populated("frozen 0\n"), None);
    assert_eq!(exit(Some(3), None), Some(Exit::Code(3)));
    assert_eq!(exit(None, Some(15)), Some(Exit::Signal(15)));
    assert_eq!(exit(None, None), None);
}
