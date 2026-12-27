use super::*;

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

const BASE: &str = "--taps /run/ninelives/net-bridge/taps --epochs /run/ninelives/net-bridge/epochs --driver 921 --responder 922";

#[test]
fn the_four_needed_and_defaults() {
    let a = Args::parse(&args(BASE)).unwrap();
    assert_eq!(
        a,
        Args {
            taps: PathBuf::from("/run/ninelives/net-bridge/taps"),
            epochs: PathBuf::from("/run/ninelives/net-bridge/epochs"),
            driver: 921,
            responder: 922,
            tunnel: None,
            rules: None,
            uplink: None,
            max_learned: MAX_LEARNED_DEFAULT,
        }
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_default_is_the_devices() {
    assert_eq!(MAX_LEARNED_DEFAULT, crate::devices::MAX_LEARNED);
}

#[test]
fn the_optional_ones() {
    let a = Args::parse(&args(&format!(
        "{BASE} --tunnel 923 --rules /sys/fs/bpf --uplink mac:52:54:00:AB:cd:01 --max-learned 512"
    )))
    .unwrap();
    assert_eq!(a.tunnel, Some(923));
    assert_eq!(a.rules, Some("/sys/fs/bpf".into()));
    assert_eq!(a.uplink, Some(Uplink::Mac([0x52, 0x54, 0, 0xab, 0xcd, 1])));
    assert_eq!(a.max_learned, 512);
    let a = Args::parse(&args(&format!("{BASE} --uplink name:enp1s0"))).unwrap();
    assert_eq!(a.uplink, Some(Uplink::Name("enp1s0".into())));
}

#[test]
fn refused() {
    for bad in [
        "",
        "--taps /a --epochs /b --driver 1",
        "--taps a --epochs /b --driver 1 --responder 2",
        "--taps /a --epochs /b --driver 0 --responder 2",
        "--taps /a --epochs /b --driver 1 --responder 1",
        "--taps /a --epochs /b --driver 1 --responder 2 --tunnel 2",
        "--taps /a --epochs /b --driver x --responder 2",
        "--taps /a --taps /c --epochs /b --driver 1 --responder 2",
        "--taps /a --epochs /b --driver 1 --responder 2 --other 3",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink eth0",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink only:eth0",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink name:",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink name:a/b",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink name:averyveryverylongname",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink mac:52:54:00:ab:cd",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink mac:52:54:00:ab:cd:1",
        "--taps /a --epochs /b --driver 1 --responder 2 --uplink mac:52:54:00:ab:cd:01:02",
        "--taps /a --epochs /b --driver 1 --responder 2 --max-learned 0",
    ] {
        assert!(Args::parse(&args(bad)).is_err(), "{bad}");
    }
}

fn nic(dir: &Path, name: &str, mac: &str, device: bool) {
    let d = dir.join(name);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("address"), format!("{mac}\n")).unwrap();
    if device {
        fs::create_dir_all(d.join("device")).unwrap();
    }
}

fn sysfs(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-net-bridge-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_mac_names_the_one_nic_with_it_and_not_its_vlans() {
    let dir = sysfs("one");
    nic(&dir, "lo", "00:00:00:00:00:00", false);
    nic(&dir, "enp1s0", "52:54:00:12:34:56", true);
    nic(&dir, "enp2s0", "52:54:00:12:34:57", true);
    nic(&dir, "nlu5", "52:54:00:12:34:56", false);
    nic(&dir, "nll0", "52:54:00:12:34:56", false);
    let mac = Uplink::Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    assert_eq!(uplink_name(&mac, &dir, &[]).unwrap(), Some("enp1s0".into()));
    let none = Uplink::Mac([0x52, 0x54, 0, 0x12, 0x34, 0x99]);
    assert_eq!(uplink_name(&none, &dir, &[]).unwrap(), None);
    assert_eq!(
        uplink_name(&Uplink::Name("eth7".into()), &dir, &[]).unwrap(),
        Some("eth7".into())
    );
    nic(&dir, "enp3s0", "52:54:00:12:34:56", true);
    assert!(uplink_name(&mac, &dir, &[]).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn macs() {
    assert_eq!(parse_mac("02:4E:00:00:00:01"), Some([2, 0x4e, 0, 0, 0, 1]));
    for bad in [
        "",
        "02:4e:00:00:00",
        "02-4e-00-00-00-01",
        "024e:00:00:00:01:",
        "g2:4e:00:00:00:01",
        "+2:4e:00:00:00:01",
    ] {
        assert_eq!(parse_mac(bad), None, "{bad}");
    }
}

#[test]
fn the_only_card_is_the_uplink_and_one_of_several_is_not_guessed() {
    let a = Args::parse(&args(&format!("{BASE} --uplink only"))).unwrap();
    assert_eq!(a.uplink, Some(Uplink::Only));
    let of = |cards: &[&str]| {
        let cards: Vec<String> = cards.iter().map(|c| (*c).to_owned()).collect();
        uplink_name(&Uplink::Only, Path::new("/nowhere"), &cards)
    };
    assert_eq!(of(&["eth0"]), Ok(Some("eth0".to_owned())));
    assert_eq!(of(&[]), Ok(None));
    let refused = of(&["eth0", "eth1"]).unwrap_err().to_string();
    assert!(
        refused.contains("2 network cards (eth0, eth1)"),
        "{refused}"
    );
}
