use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::*;

fn tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-slot-empty-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn left(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[test]
fn a_mode_000_directory_and_a_mode_000_slot_are_emptied() {
    let dir = tempdir("mode-000");
    let locked = dir.join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::write(locked.join("f"), b"x").unwrap();
    std::fs::create_dir(locked.join("inner")).unwrap();
    std::fs::set_permissions(locked.join("inner"), std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    empty(dir.to_str().unwrap()).unwrap();
    assert_eq!(left(&dir), 0);
    // The slot's own directory stays, its owner's again.
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn a_tree_far_deeper_than_any_fixed_bound_is_emptied() {
    let dir = tempdir("deep");
    // 600 levels, built through one fd at a time, as a child could.
    let mut at = rustix::fs::open(&dir, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
    for _ in 0..600 {
        rustix::fs::mkdirat(&at, c"d", Mode::RWXU).unwrap();
        let _ = rustix::fs::openat(&at, c"f", OFlags::CREATE | OFlags::WRONLY, Mode::RUSR).unwrap();
        at = openat(&at, c"d", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
    }
    drop(at);
    empty(dir.to_str().unwrap()).unwrap();
    assert_eq!(left(&dir), 0);
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn a_link_is_removed_and_never_followed() {
    let dir = tempdir("link");
    let outside = tempdir("link-outside");
    std::fs::write(outside.join("keep"), b"x").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("to-outside")).unwrap();
    empty(dir.to_str().unwrap()).unwrap();
    assert_eq!(left(&dir), 0);
    assert!(outside.join("keep").exists());
    std::fs::remove_dir(&dir).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}
