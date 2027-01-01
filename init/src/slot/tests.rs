use super::*;
use crate::config::pool::tests::{POOL, with_pool};
use crate::config::{self, pool::Pool};

fn pool(extra: &str) -> Pool {
    let text = with_pool(&POOL.replace("args_max = 8", &format!("args_max = 8\n{extra}")));
    let c = config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    c.services.into_iter().find_map(|s| s.children).unwrap()
}

#[test]
fn a_child_runs_the_pool_s_program_with_only_the_pool_s_environment() {
    let p = pool("env = { RUST_LOG = \"warn\", NO_COLOR = \"1\" }");
    let e = exec(&p, &[b"worker", b"--slot=0"]).unwrap();
    assert_eq!(e.path.as_bytes(), b"/usr/lib/felixd/felixd");
    let argv: Vec<&[u8]> = e.argv.iter().map(|a| a.as_bytes()).collect();
    assert_eq!(
        argv,
        [&b"/usr/lib/felixd/felixd"[..], b"worker", b"--slot=0"]
    );
    let env: Vec<&[u8]> = e.env.iter().map(|a| a.as_bytes()).collect();
    assert_eq!(env, [&b"NO_COLOR=1"[..], b"RUST_LOG=warn"]);
    assert_eq!(e.oom_score_adj, 500);
    assert_eq!(e.rlimits.len(), 2);
    let none = exec(&pool(""), &[]).unwrap();
    assert!(none.env.is_empty());
    assert_eq!(none.argv.len(), 1);
}

#[test]
fn an_argument_with_a_nul_builds_nothing() {
    assert_eq!(exec(&pool(""), &[b"a\0b"]), None);
}

#[test]
fn a_failure_record_round_trips_and_anything_else_is_a_failure() {
    for step in Step::ALL {
        assert_eq!(heard(&encode_failure(step, 13)), Some((step, 13)));
    }
    assert_eq!(heard(&[]), None);
    assert_eq!(heard(&[1]), Some((Step::Execve, libc::EPROTO)));
    assert_eq!(heard(&[99, 0, 0, 0, 0]), Some((Step::Execve, libc::EPROTO)));
    assert_eq!(heard(&[0; 6]), Some((Step::Execve, libc::EPROTO)));
}

#[test]
fn notes_carry_no_text_from_a_start() {
    assert_eq!(note(3, Note::Started), "init slot 3: started\n");
    assert_eq!(note(0, Note::Exited(1)), "init slot 0: exited with 1\n");
    assert_eq!(
        note(1, Note::Killed(9)),
        "init slot 1: killed by signal 9\n"
    );
    assert_eq!(
        note(2, Note::Refused(13)),
        "init slot 2: start refused (errno 13)\n"
    );
    assert_eq!(note(2, Note::Reset), "init slot 2: emptied\n");
}

#[test]
fn a_starts_first_fd_is_stdin_and_the_rest_follow_stderr() {
    let at: Vec<i32> = (0..4).map(start_fd).collect();
    assert_eq!(at, [0, 3, 4, 5]);
    assert_eq!(start_fd(15), 17);
}

#[test]
fn the_close_on_exec_range_starts_just_past_the_last_fd_placed() {
    assert_eq!(first_unplaced(0), 3);
    // One fd, on 0: 3 is already free.
    assert_eq!(first_unplaced(1), 3);
    assert_eq!(first_unplaced(2), 4);
    assert_eq!(first_unplaced(16), 18);
}

#[test]
fn sched_core_only_ignores_missing_kernel_or_smt_support() {
    assert!(Step::ALL.contains(&Step::SchedCore));
    assert!(sched_core_unsupported(libc::EINVAL));
    assert!(sched_core_unsupported(libc::ENOSYS));
    assert!(sched_core_unsupported(libc::ENODEV));
    for err in [libc::EPERM, libc::ESRCH, libc::EACCES, libc::ENOMEM, 129] {
        assert!(!sched_core_unsupported(err), "{err}");
    }
}
