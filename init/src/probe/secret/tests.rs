use super::super::links::Seen;
use super::*;

fn s(uid: u32, gid: u32, dir: bool, mode: u32) -> Seen {
    Seen {
        uid,
        gid,
        dir,
        mode,
    }
}

#[test]
fn its_credential_must_be_roots_with_its_group_and_mode_0640() {
    assert!(as_planted(s(0, 1913, false, 0o100640), 1913, true));
    assert!(!as_planted(s(0, 1913, false, 0o100640), 1913, false));
    assert!(!as_planted(s(1913, 1913, false, 0o100640), 1913, true));
    assert!(!as_planted(s(0, 0, false, 0o100640), 1913, true));
    assert!(!as_planted(s(0, 1913, false, 0o100644), 1913, true));
    assert!(!as_planted(s(0, 1913, false, 0o100660), 1913, true));
    assert!(!as_planted(s(0, 1913, true, 0o40640), 1913, true));
}

#[test]
fn only_the_planted_value_itself_matches() {
    assert!(holds(CREDENTIAL_VALUE.as_bytes()));
    assert!(!holds(b""));
    assert!(!holds(format!("{CREDENTIAL_VALUE}\n").as_bytes()));
    let short = CREDENTIAL_VALUE.get(..CREDENTIAL_VALUE.len() - 1).unwrap();
    assert!(!holds(short.as_bytes()));
}

#[test]
fn every_credential_directory_but_its_own_is_another_services() {
    let names = ["probe-secret", "nl-inspect", "probe-deaf"].map(String::from);
    assert_eq!(others(&names), vec!["nl-inspect", "probe-deaf"]);
    assert!(others(&["probe-secret".to_owned()]).is_empty());
}

#[test]
fn it_reads_where_the_fault_hook_plants_and_its_landlock_allows() {
    let base = include_str!("../../../../images/init.toml");
    let test = include_str!("../../../../images/test/init.toml");
    let config = crate::config::load(format!("{base}\n{test}").as_bytes()).unwrap();
    assert_eq!(config.machine.data_mount, DATA);
    let probe = config
        .services
        .iter()
        .find(|s| s.exec.get(2).map(String::as_str) == Some("secret"))
        .unwrap();
    assert_eq!(own_dir(), probe.name);
    assert_eq!(
        credential_path(),
        format!("{DATA}/credentials/{}/token", probe.name)
    );
    // Wider than its own directory on purpose: the owner and mode alone
    // must keep it out of the others'.
    assert!(probe.landlock.read.contains(&format!("{DATA}/credentials")));
    assert!(probe.landlock.write.is_empty());
    assert!(READ_MAX > CREDENTIAL_VALUE.len());
}
