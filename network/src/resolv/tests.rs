#![allow(clippy::unwrap_used)]

use super::*;
use crate::testutil::ip;

#[test]
fn nameserver_lines_and_nothing_else() {
    assert_eq!(
        render(&[ip("10.0.2.3"), ip("10.0.2.4")]),
        "# nl-network: the DNS servers of the lease whose default route wins\nnameserver 10.0.2.3\nnameserver 10.0.2.4\n"
    );
    let four = [ip("1.1.1.1"), ip("1.0.0.1"), ip("8.8.8.8"), ip("8.8.4.4")];
    assert_eq!(render(&four).matches("nameserver").count(), 3);
    assert!(!render(&[]).contains("nameserver"));
}

#[test]
fn written_whole_through_a_rename() {
    let dir = std::env::temp_dir().join(format!("nl-network-resolv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("resolv.conf");
    write(&path, "nameserver 10.0.2.3\n").unwrap();
    write(&path, "nameserver 10.0.2.4\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "nameserver 10.0.2.4\n"
    );
    assert!(!dir.join("resolv.conf.tmp").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}
