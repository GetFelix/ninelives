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
fn the_target_must_stay_roots_with_its_mode() {
    assert!(target_unchanged(s(0, 0, true, 0o40755)));
    // Followed and made the service's: its uid, 0700.
    assert!(!target_unchanged(s(1912, 1912, true, 0o40700)));
    assert!(!target_unchanged(s(0, 0, true, 0o40775)));
    assert!(!target_unchanged(s(0, 1912, true, 0o40755)));
    assert!(!target_unchanged(s(0, 0, false, 0o100755)));
}

#[test]
fn the_target_mode_is_the_runtime_plans() {
    let text = include_str!("../../../../images/init.toml");
    let config = crate::config::load(text.as_bytes()).unwrap();
    let node = crate::runtime::nodes(&config)
        .into_iter()
        .find(|n| format!("/run/{}", n.path) == TARGET)
        .unwrap();
    assert_eq!((node.uid, node.gid, node.mode), (0, 0, TARGET_MODE));
}

#[test]
fn the_state_directory_must_be_its_own_and_closed() {
    assert!(state_dir_made(s(1912, 1912, true, 0o40700), 1912, 1912));
    // Still as planted: root's, 0755.
    assert!(!state_dir_made(s(0, 0, true, 0o40755), 1912, 1912));
    assert!(!state_dir_made(s(1912, 1912, true, 0o40750), 1912, 1912));
    assert!(!state_dir_made(s(1912, 1912, false, 0o120777), 1912, 1912));
}

#[test]
fn only_a_refusal_counts() {
    assert!(refused(Err(13)));
    assert!(refused(Err(1)));
    assert!(!refused(Ok(())));
    assert!(!refused(Err(2)));
    assert!(!refused(Err(18)));
}

#[test]
fn each_ending_reads_plainly() {
    assert_eq!(said(Ok(())), "allowed");
    assert_eq!(said(Err(1)), "refused (EPERM)");
    assert_eq!(said(Err(13)), "refused (EACCES)");
    assert_eq!(said(Err(2)), "failed with errno 2");
}

#[test]
fn every_failure_has_its_own_bit() {
    let bits = [
        LINKS_MISSING,
        LINKS_FOLLOWED,
        LINKS_THROUGH,
        LINKS_MADE,
        LINKS_MOVED,
        LINKS_UNREADABLE,
    ];
    let all = bits.iter().fold(0, |a, b| a | b);
    assert_eq!(all.count_ones() as usize, bits.len());
    assert!(all < 128);
}
