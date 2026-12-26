#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use super::*;

fn args(line: &str) -> Result<Args, String> {
    let argv: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    Args::parse(&argv)
}

#[test]
fn the_flags() {
    let a = args("--state /var/lib/x --vm-driver 1104").unwrap();
    assert_eq!(a.attach, PathBuf::from("/run/ninelives/storage-box/attach"));
    assert_eq!(a.disks, PathBuf::from("/run/ninelives/storage-box/disks"));
    assert_eq!((a.vm_driver, a.namespace.as_str()), (1104, "default"));
    assert_eq!(a.trust, None);
    let a = args("--state /x --vm-driver 1 --trust /run/ninelives/trust").unwrap();
    assert_eq!(a.trust, Some(PathBuf::from("/run/ninelives/trust")));
    for bad in [
        "--state /x --vm-driver 1 --trust trust",
        "",
        "--state /x",
        "--vm-driver 1",
        "--state x --vm-driver 1",
        "--state /x --vm-driver me",
        "--state /x --vm-driver 1 --namespace a/b",
        "--state /x --vm-driver 1 --state /y",
        "--state /x --vm-driver 1 --password x",
        "--state /x --vm-driver",
    ] {
        assert!(args(bad).is_err(), "{bad}");
    }
}
