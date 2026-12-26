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
            room: RoomFlag::Bytes(100),
            labels: vec!["rack=b".to_owned(), "site=x".to_owned()],
            namespace: NAMESPACE.to_owned(),
            listen: "[::]:7439".parse().unwrap(),
            advertise: None,
            vm_driver: None,
            attach: crate::disks::ATTACH.into(),
            disks: crate::disks::DISKS.into(),
            data: "/var/lib/ninelives".into(),
        }
    );
    let a = args(&[
        "--state",
        "/s",
        "--room-bytes",
        "1",
        "--listen",
        "10.0.0.2:9000",
        "--data",
        "/d",
        "--advertise",
        "10.0.0.2:9000",
    ])
    .unwrap();
    assert_eq!(
        (a.listen, a.advertise, a.data),
        (
            "10.0.0.2:9000".parse().unwrap(),
            Some(Advertise::At("10.0.0.2:9000".parse().unwrap())),
            "/d".into()
        )
    );
    let a = args(&[
        "--state",
        "/s",
        "--room-bytes",
        "1",
        "--vm-driver",
        "7",
        "--disks",
        "/d",
    ])
    .unwrap();
    assert_eq!(
        (a.vm_driver, a.attach, a.disks),
        (Some(7), crate::disks::ATTACH.into(), "/d".into())
    );
    let a = args(&[
        "--state",
        "/s",
        "--promised",
        "/run/a",
        "--beside",
        "/run/b",
        "--advertise",
        "own",
    ])
    .unwrap();
    assert_eq!(
        (a.room, a.advertise),
        (
            RoomFlag::Beside {
                own: "/run/a".into(),
                other: "/run/b".into()
            },
            Some(Advertise::Own)
        )
    );
    for bad in [
        &["--state", "/s"][..],
        &["--room-bytes", "1"],
        &["--state", "s", "--room-bytes", "1"],
        &["--state", "/s", "--room-bytes", "x"],
        &["--state", "/s", "--promised", "/a"],
        &[
            "--state",
            "/s",
            "--room-bytes",
            "1",
            "--promised",
            "/a",
            "--beside",
            "/b",
        ],
        &["--state", "/s", "--room-bytes", "1", "--label", "rack"],
        &["--state", "/s", "--state", "/t", "--room-bytes", "1"],
        &["--state", "/s", "--room-bytes", "1", "--other", "1"],
        &["--state"],
        &["--state", "/s", "--room-bytes", "1", "--listen", "here"],
        &["--state", "/s", "--room-bytes", "1", "--data", "d"],
        &[
            "--state",
            "/s",
            "--room-bytes",
            "1",
            "--advertise",
            "[::]:7439",
        ],
        &[
            "--state",
            "/s",
            "--room-bytes",
            "1",
            "--advertise",
            "10.0.0.2:0",
        ],
    ] {
        assert!(args(bad).is_err(), "{bad:?}");
    }
}
