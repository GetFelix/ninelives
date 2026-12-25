#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};

use super::*;

#[test]
fn only_the_slots_uid_is_kept() {
    let dir = crate::copy::tests::dir("socket");
    let at = path(&dir, "v1", 7);
    assert!(at.ends_with("v1.7.nbd"));
    let listener = listen(&at).unwrap();
    assert_eq!(
        std::fs::metadata(&at).unwrap().permissions().mode() & 0o777,
        SOCKET_MODE
    );
    let me = rustix::process::getuid().as_raw();

    let mut client = UnixStream::connect(&at).unwrap();
    let mut conn = accept_from(&listener, me).unwrap().unwrap();
    client.write_all(b"hi").unwrap();
    let mut got = [0u8; 2];
    conn.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hi");

    let mut other = UnixStream::connect(&at).unwrap();
    assert!(
        accept_from(&listener, me.wrapping_add(1))
            .unwrap()
            .is_none()
    );
    // Closed on the other side: the connection reads its end.
    assert_eq!(other.read(&mut got).unwrap(), 0);

    // The same start binds again after a restart, over the old socket.
    drop(listener);
    listen(&at).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
