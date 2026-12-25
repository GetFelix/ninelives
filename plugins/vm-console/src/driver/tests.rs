#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-vm-console-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// This process's uid: the owner of a directory it just made.
fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    let dir = TempDir::new();
    std::fs::metadata(&dir.0).unwrap().uid()
}

#[test]
fn the_proxy_gets_the_serial_console_the_driver_connects_to() {
    let dir = TempDir::new();
    // QEMU's side: the listening console socket.
    let qemu = UnixListener::bind(dir.0.join("console.sock")).unwrap();
    let listener = listen(&dir.0.join("console")).unwrap();
    let console_sock = dir.0.join("console.sock");
    let server = std::thread::spawn(move || {
        serve_one(&listener, uid(), |r| {
            assert_eq!((r.vm.as_str(), r.which), ("web-1", Which::Serial));
            connect_serial(&console_sock).map_err(|_| Reason::Failed)
        })
        .unwrap();
    });
    let console = ask(&dir.0.join("console"), "web-1", Which::Serial).unwrap();
    server.join().unwrap();
    let (mut guest, _) = qemu.accept().unwrap();
    let mut console = UnixStream::from(console);
    guest.write_all(b"login: ").unwrap();
    let mut buf = [0u8; 7];
    console.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"login: ");
    console.write_all(b"root\n").unwrap();
    let mut buf = [0u8; 5];
    guest.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"root\n");
}

#[test]
fn refusals_and_another_uid() {
    let dir = TempDir::new();
    let listener = listen(&dir.0.join("console")).unwrap();
    let path = dir.0.join("console");
    let server = std::thread::spawn(move || {
        serve_one(&listener, uid(), |_| Err(Reason::NotRunning)).unwrap();
        // Another uid than the proxy's: dropped unanswered.
        serve_one(&listener, uid().wrapping_add(1), |_| panic!("asked")).unwrap();
    });
    match ask(&path, "web-1", Which::Screen) {
        Err(AskError::Refused(Reason::NotRunning)) => {}
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        ask(&path, "web-1", Which::Screen),
        Err(AskError::Io(_))
    ));
    server.join().unwrap();
    // No driver at all.
    assert!(matches!(
        ask(&dir.0.join("nothing"), "web-1", Which::Serial),
        Err(AskError::Io(_))
    ));
}
