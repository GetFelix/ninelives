use super::*;

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_needed_and_the_defaults() {
    let a = Args::parse(&args(
        "--state /var/lib/ninelives/storage-local --vm-driver 941",
    ))
    .unwrap();
    assert_eq!(a.vm_driver, 941);
    assert_eq!(a.root, PathBuf::from(ROOT));
    assert_eq!(a.attach, PathBuf::from(ATTACH));
    assert_eq!((a.capacity, a.image_limit), (None, None));
    assert_eq!((a.namespace.as_str(), a.backup), ("default", None));
    let a = Args::parse(&args(
        "--state /s --vm-driver 941 --root /r --capacity-bytes 1000 --image-limit-bytes 10 --backup /run/b",
    ))
    .unwrap();
    assert_eq!((a.capacity, a.image_limit), (Some(1000), Some(10)));
    assert_eq!(a.backup, Some(PathBuf::from("/run/b")));
}

#[test]
fn refused() {
    for bad in [
        "",
        "--state /s",
        "--vm-driver 941",
        "--state s --vm-driver 941",
        "--state /s --vm-driver 0",
        "--state /s --vm-driver 941 --capacity-bytes -1",
        "--state /s --vm-driver 941 --root /a --root /b",
        "--state /s --vm-driver 941 --namespace a/b",
        "--state /s --vm-driver 941 --backup b",
        "--state /s --vm-driver 941 --other 1",
        "--state /s --vm-driver",
    ] {
        assert!(Args::parse(&args(bad)).is_err(), "{bad}");
    }
}

#[test]
fn sizes_from_the_filesystem() {
    const GIB: u64 = 1 << 30;
    // A 512 MiB partition: a quarter for images, 1% for records.
    let (capacity, limit) = sizes(512 << 20, None, None, 64 * GIB);
    assert_eq!(limit, 128 << 20);
    assert_eq!(
        capacity,
        (512 << 20) - (128 << 20) - (512u64 << 20).div_ceil(100)
    );
    // A 4 TiB one: storage-local's own limit for images.
    let (capacity, limit) = sizes(4096 * GIB, None, None, 64 * GIB);
    assert_eq!(limit, 64 * GIB);
    assert_eq!(capacity, 4096 * GIB - 64 * GIB - (4096 * GIB).div_ceil(100));
    // Given, taken as given.
    assert_eq!(sizes(10, Some(1000), Some(3), 64), (1000, 3));
    assert_eq!(sizes(0, None, None, 64), (0, 0));
}
