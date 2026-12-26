#![allow(clippy::unwrap_used)]

use super::*;

fn args(a: &[&str]) -> Result<Args, String> {
    Args::parse(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
}

#[test]
fn flags() {
    let a = args(&[
        "--state",
        "/s",
        "--room-bytes",
        "100",
        "--label",
        "rack=b",
        "--label",
        "site=x",
    ])
    .unwrap();
    assert_eq!(
        a,
        Args {
            state: "/s".into(),
            root: ROOT.into(),
            room: 100,
            labels: vec!["rack=b".to_owned(), "site=x".to_owned()],
            namespace: NAMESPACE.to_owned(),
        }
    );
    for bad in [
        &["--state", "/s"][..],
        &["--room-bytes", "1"],
        &["--state", "s", "--room-bytes", "1"],
        &["--state", "/s", "--room-bytes", "x"],
        &["--state", "/s", "--room-bytes", "1", "--label", "rack"],
        &["--state", "/s", "--state", "/t", "--room-bytes", "1"],
        &["--state", "/s", "--room-bytes", "1", "--other", "1"],
        &["--state"],
    ] {
        assert!(args(bad).is_err(), "{bad:?}");
    }
}
