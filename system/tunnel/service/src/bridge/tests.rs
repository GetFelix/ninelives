#![allow(clippy::unwrap_used, clippy::panic)]

use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;

use nl_net_bridge::taps::wire::{MAX_MACHINES_MESSAGE, Reason};
use nl_tunnel_list::MAX_MACHINES;
use rustix::net::{accept, bind, listen};

use super::*;

/// A socket that answers as net-bridge would, one answer to each connection, and
/// says what it was asked. `None` closes the connection.
pub(crate) fn answers(with: Vec<Option<Reply>>) -> (NetBridge, mpsc::Receiver<Request>) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("nl-tunnel-{}-{next}", std::process::id());
    let path = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&path);
    let flags = SocketFlags::CLOEXEC;
    let socket: OwnedFd =
        socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
    bind(&socket, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    listen(&socket, 4).unwrap();
    let (asked, requests) = mpsc::channel();
    let at = path.clone();
    std::thread::spawn(move || {
        for reply in with {
            let peer = accept(&socket).unwrap();
            let mut buf = vec![0; MAX_MACHINES_MESSAGE];
            let (_, len) = recv(&peer, buf.as_mut_slice(), RecvFlags::empty()).unwrap();
            asked
                .send(Request::decode(buf.get(..len).unwrap()).unwrap())
                .unwrap();
            if let Some(reply) = reply {
                send(&peer, &reply.encode(), SendFlags::NOSIGNAL).unwrap();
            }
        }
        let _ = std::fs::remove_file(at);
    });
    (NetBridge(path), requests)
}

pub(crate) fn place(n: u8) -> Place {
    Place {
        key: Key([n; 32]),
        address: [10, 0, 0, n].into(),
    }
}

#[tokio::test]
async fn it_asks_for_the_key_and_hands_over_the_list() {
    let (bridge, asked) = answers(vec![
        Some(Reply::Public(wg::Key([7; 32]))),
        Some(Reply::Reached),
        Some(Reply::Reached),
    ]);
    assert_eq!(bridge.key().await.unwrap(), Key([7; 32]));
    assert_eq!(asked.recv().unwrap(), Request::Key);
    bridge.reach(&[place(1), place(2)]).await.unwrap();
    let Request::Machines(others) = asked.recv().unwrap() else {
        panic!("not a list")
    };
    let others: Vec<_> = others.iter().map(|m| (m.key.0, m.address)).collect();
    assert_eq!(others, [1, 2].map(|n| (place(n).key.0, place(n).address)));
    // As long as one can be.
    bridge.reach(&vec![place(1); MAX_MACHINES]).await.unwrap();
    let all = asked.recv().unwrap();
    assert!(matches!(all, Request::Machines(m) if m.len() == MAX_MACHINES));
}

#[tokio::test]
async fn what_else_it_may_hear() {
    let (bridge, _asked) = answers(vec![
        Some(Reply::Refused(Reason::Machines)),
        Some(Reply::Closed),
        None,
    ]);
    let why = bridge.reach(&[place(1)]).await.unwrap_err().to_string();
    assert!(why.contains("refused the list: a machine twice"), "{why}");
    assert!(bridge.key().await.is_err());
    let why = bridge.key().await.unwrap_err().to_string();
    assert!(why.contains("without an answer"), "{why}");
    let gone = NetBridge("/nowhere/taps".into());
    let why = gone.key().await.unwrap_err().to_string();
    assert!(why.contains("/nowhere/taps"), "{why}");
}
