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

#[test]
fn a_connection_is_brought_to_a_door() {
    let dir = crate::copy::tests::dir("door");
    let at = path(&dir, "v1", 7);
    let door_of = door(&at).unwrap();
    let me = rustix::process::getuid().as_raw();

    // Two may wait, each with what it said, until somebody looks.
    let mut first = connect(&at).unwrap();
    let mut second = connect(&at).unwrap();
    first.write_all(b"hi").unwrap();
    second.write_all(b"yo").unwrap();
    let mut got = [0u8; 2];
    for (says, client) in [(b"hi", &mut first), (b"yo", &mut second)] {
        let mut conn = taken_from(&door_of, me).unwrap().unwrap();
        conn.read_exact(&mut got).unwrap();
        assert_eq!(&got, says);
        conn.write_all(b"ok").unwrap();
        drop(conn);
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ok");
        assert_eq!(client.read(&mut got).unwrap(), 0);
    }

    // Another user's is closed, and so is what is no connection at all.
    let mut other = connect(&at).unwrap();
    assert!(taken_from(&door_of, me.wrapping_add(1)).unwrap().is_none());
    assert_eq!(other.read(&mut got).unwrap(), 0);
    let plain = UnixDatagram::unbound().unwrap();
    plain.send_to(b"hello?", &at).unwrap();
    assert!(taken_from(&door_of, me).unwrap().is_none());
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fds = [std::os::fd::AsFd::as_fd(&tcp)];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    plain.connect(&at).unwrap();
    let byte = [io::IoSlice::new(b"+")];
    sendmsg(&plain, &byte, &mut control, SendFlags::empty()).unwrap();
    assert!(taken_from(&door_of, me).unwrap().is_none());

    // One that waited when the service went away is closed, and none can be
    // made until it is back.
    let mut waits = connect(&at).unwrap();
    drop(door_of);
    assert_eq!(waits.read(&mut got).unwrap(), 0);
    let gone = connect(&at).unwrap_err();
    assert_eq!(gone.kind(), io::ErrorKind::ConnectionRefused);
    std::fs::remove_dir_all(dir).unwrap();
}
