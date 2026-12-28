use super::*;

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

const BASE: &str = "--state /var/lib/ninelives/vm-driver --slots 64 --children /sys/fs/cgroup/ninelives/vm-driver/children";

#[test]
fn the_needed_and_the_defaults() {
    let a = Args::parse(&args(BASE)).unwrap();
    assert_eq!(a.slots, 64);
    assert_eq!(a.run, PathBuf::from(RUN));
    assert_eq!(a.storage, PathBuf::from(crate::volumes::SOCKET));
    assert_eq!(a.taps, PathBuf::from(crate::taps::SOCKET));
    assert_eq!(
        a.vars_template,
        PathBuf::from(nl_vm_qemu::Board::HERE.firmware_vars())
    );
    assert_eq!(a.console_proxy, None);
    assert_eq!(a.keep, Keep::default());
    assert!(a.labels.is_empty());
    assert_eq!(a.namespace, "default");
    assert_eq!(a.metrics, None);
}

#[test]
fn the_rest() {
    let a = Args::parse(&args(&format!(
        "{BASE} --console-proxy 931 --app-peer 932 --keep-vcpus 2 --keep-memory-mib 2048 --label ssd --label gpu --metrics 127.0.0.1:9105"
    )))
    .unwrap();
    assert_eq!(a.metrics, Some("127.0.0.1:9105".parse().unwrap()));
    assert_eq!((a.console_proxy, a.app_peer), (Some(931), Some(932)));
    assert_eq!(
        a.keep,
        Keep {
            vcpus: 2,
            memory_mib: 2048
        }
    );
    assert_eq!(a.labels.into_iter().collect::<Vec<_>>(), ["gpu", "ssd"]);
}

#[test]
fn refused() {
    for bad in [
        "",
        "--slots 4 --children /c",
        "--state /s --children /c",
        "--state /s --slots 4",
        "--state s --slots 4 --children /c",
        "--state /s --slots 0 --children /c",
        "--state /s --slots 70000 --children /c",
        "--state /s --slots 4 --children /c --console-proxy 0",
        "--state /s --slots 4 --children /c --keep-vcpus x",
        "--state /s --slots 4 --children /c --label a --label a",
        "--state /s --state /t --slots 4 --children /c",
        "--state /s --slots 4 --children /c --namespace a/b",
        "--state /s --slots 4 --children /c --other 1",
        "--state /s --slots 4 --children /c --metrics 0.0.0.0:9105",
        "--state /s --slots 4 --children /c --metrics 10.0.0.1:9105",
        "--state /s --slots 4 --children /c --metrics 127.0.0.1",
        "--state /s --slots 4 --children",
    ] {
        assert!(Args::parse(&args(bad)).is_err(), "{bad}");
    }
}

#[test]
fn files_it_reads() {
    assert_eq!(memory_max("max\n"), Ok(None));
    assert_eq!(memory_max("8589934592\n"), Ok(Some(8 << 30)));
    assert!(memory_max("lots").is_err());
    assert_eq!(online("0-3\n"), Ok(4));
    assert_eq!(online("0-3,6,8-9"), Ok(7));
    assert_eq!(online("0"), Ok(1));
    for bad in ["", "3-1", "a-b", "0-3,", "-1"] {
        assert!(online(bad).is_err(), "{bad}");
    }
}
