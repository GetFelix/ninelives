use super::{
    DEV_NULL, ENV_EXTRA, ENV_FD_EXTRA, ENV_FD_STDIN, ENV_FD_STDIO, ENV_WRONG, Fd, S_IFCHR, S_IFIFO,
    env_problems, fd_problems, parse,
};
use std::ffi::OsString;

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

fn pairs(a: &[(&str, &str)]) -> Vec<(String, String)> {
    a.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn vars(a: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    a.iter()
        .map(|(n, v)| (OsString::from(n), OsString::from(v)))
        .collect()
}

#[test]
fn the_arguments_are_name_value_pairs_each_name_once() {
    assert_eq!(parse(&args(&[])), Some(vec![]));
    assert_eq!(
        parse(&args(&["A=1", "B=two words", "C="])),
        Some(pairs(&[("A", "1"), ("B", "two words"), ("C", "")]))
    );
    assert_eq!(parse(&args(&["A=x=y"])), Some(pairs(&[("A", "x=y")])));
    for bad in [&["A"][..], &["=1"], &["A=1", "A=2"]] {
        assert_eq!(parse(&args(bad)), None, "{bad:?}");
    }
}

#[test]
fn the_environment_must_be_exactly_its_config() {
    let want = pairs(&[("A", "1"), ("B", "two words")]);
    assert_eq!(
        env_problems(&vars(&[("B", "two words"), ("A", "1")]), &want),
        0
    );
    assert_eq!(env_problems(&vars(&[]), &[]), 0);
    let extra = vars(&[("A", "1"), ("B", "two words"), ("PATH", "/usr/bin")]);
    assert_eq!(env_problems(&extra, &want), ENV_EXTRA);
    assert_eq!(env_problems(&vars(&[("A", "1")]), &want), ENV_WRONG);
    assert_eq!(
        env_problems(&vars(&[("A", "1"), ("B", "two")]), &want),
        ENV_WRONG
    );
    let twice = vars(&[("A", "1"), ("A", "1"), ("B", "two words")]);
    assert_eq!(env_problems(&twice, &want), ENV_EXTRA);
    assert_eq!(
        env_problems(&vars(&[("LD_PRELOAD", "x")]), &want),
        ENV_EXTRA | ENV_WRONG
    );
}

fn null(num: u32) -> Fd {
    Fd {
        num,
        mode: S_IFCHR | 0o666,
        dev: 5,
        ino: 4,
        rdev: DEV_NULL,
    }
}

fn pipe(num: u32, ino: u64) -> Fd {
    Fd {
        num,
        mode: S_IFIFO | 0o600,
        dev: 13,
        ino,
        rdev: 0,
    }
}

#[test]
fn a_service_holds_dev_null_and_one_pipe_and_nothing_more() {
    assert_eq!(fd_problems(&[null(0), pipe(1, 7), pipe(2, 7)]), 0);
    assert_eq!(
        fd_problems(&[null(0), pipe(1, 7), pipe(2, 7), pipe(3, 8)]),
        ENV_FD_EXTRA
    );
    let unknown = Fd {
        num: 9,
        ..Fd::default()
    };
    assert_eq!(
        fd_problems(&[null(0), pipe(1, 7), pipe(2, 7), unknown]),
        ENV_FD_EXTRA
    );
}

#[test]
fn stdin_is_dev_null_and_stdout_and_stderr_one_pipe() {
    let zero = Fd {
        rdev: (1 << 8) | 5,
        ..null(0)
    };
    assert_eq!(fd_problems(&[zero, pipe(1, 7), pipe(2, 7)]), ENV_FD_STDIN);
    assert_eq!(fd_problems(&[pipe(1, 7), pipe(2, 7)]), ENV_FD_STDIN);
    assert_eq!(
        fd_problems(&[pipe(0, 7), pipe(1, 7), pipe(2, 7)]),
        ENV_FD_STDIN
    );
    assert_eq!(
        fd_problems(&[null(0), pipe(1, 7), pipe(2, 8)]),
        ENV_FD_STDIO
    );
    assert_eq!(fd_problems(&[null(0), pipe(1, 7)]), ENV_FD_STDIO);
    assert_eq!(fd_problems(&[null(0), null(1), null(2)]), ENV_FD_STDIO);
    assert_eq!(fd_problems(&[]), ENV_FD_STDIN | ENV_FD_STDIO);
}

#[test]
fn env_failures_are_distinct_bits() {
    let bits = [
        ENV_EXTRA,
        ENV_WRONG,
        ENV_FD_EXTRA,
        ENV_FD_STDIN,
        ENV_FD_STDIO,
        super::ENV_UNREADABLE,
    ];
    let all = bits.iter().fold(0, |acc, b| {
        assert_eq!(acc & b, 0, "{b} overlaps");
        assert_eq!(b.count_ones(), 1);
        acc | b
    });
    assert!(all < 128, "exit status room");
}
