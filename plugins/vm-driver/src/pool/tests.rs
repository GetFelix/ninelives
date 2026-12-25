#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg, sendmsg, socketpair,
};

use super::wire::{self, Exit, Reason, Reply};
use super::*;

/// The launcher's end of a pool socket, driven by the test.
struct Launcher(OwnedFd);

impl Launcher {
    fn say(&self, reply: &Reply, fd: Option<&OwnedFd>) {
        let bytes = wire::encode_reply(reply);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = fd.map(|f| [f.as_fd()]);
        if let Some(fds) = &fds {
            assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
        }
        sendmsg(
            &self.0,
            &[IoSlice::new(&bytes)],
            &mut control,
            SendFlags::empty(),
        )
        .unwrap();
    }

    /// A start to a slot that passes to a new child: the `reset` of that
    /// slot, then the start, and how many fds came with it.
    async fn heard_start(&self) -> (Vec<u8>, usize) {
        let (reset, _) = self.heard().await;
        let (start, fds) = self.heard().await;
        let slot = wire::decode_start(&start).unwrap().1;
        assert_eq!(reset, wire::encode_reset(slot), "emptied first");
        (start, fds)
    }

    /// The next message the service sent, and how many fds came with it.
    async fn heard(&self) -> (Vec<u8>, usize) {
        let fd = self.0.try_clone().unwrap();
        tokio::task::spawn_blocking(move || {
            let mut buffer = vec![0u8; wire::MAX_MESSAGE];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let msg = recvmsg(
                &fd,
                &mut [IoSliceMut::new(&mut buffer)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )
            .unwrap();
            let mut n = 0;
            for m in control.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = m {
                    n += fds.count();
                }
            }
            buffer.truncate(msg.bytes);
            (buffer, n)
        })
        .await
        .unwrap()
    }
}

fn pair() -> (OwnedFd, Launcher) {
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    (a, Launcher(b))
}

fn some_fd() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

#[test]
fn layouts_match_init() {
    // init/src/relay.rs's layouts, byte by byte.
    assert_eq!(
        wire::encode_start(7, 2, &[b"qemu", b"-S"]).unwrap(),
        [
            1, 7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2, 0, 4, 0, b'q', b'e', b'm', b'u', 2, 0, b'-', b'S'
        ]
    );
    assert_eq!(wire::encode_reset(3), [2, 3, 0]);
    assert_eq!(
        wire::decode_reply(&[3, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        Some(Reply::Started { id: 9, slot: 1 })
    );
    assert_eq!(
        wire::decode_reply(&[4, 9, 0, 0, 0, 0, 0, 0, 0, 6, 13, 0, 0, 0]),
        Some(Reply::Refused {
            id: 9,
            reason: Reason::Setup,
            errno: 13
        })
    );
    assert_eq!(
        wire::decode_reply(&[5, 1, 0, 1, 9, 0, 0, 0]),
        Some(Reply::Exited {
            slot: 1,
            exit: Exit::Signal(9)
        })
    );
    assert_eq!(
        wire::decode_reply(&[6, 2, 0, 0, 0, 3, 0]),
        Some(Reply::Slots { busy: vec![0, 3] })
    );
    assert_eq!(
        wire::decode_reply(&[7, 1, 0, 1, 5, 39, 0, 0, 0]),
        Some(Reply::Reset {
            slot: 1,
            refused: Some((Reason::Reset, 39))
        })
    );
    for bad in [
        &[][..],
        &[3, 9, 0, 0, 0, 0, 0, 0, 0, 1][..],
        &[4, 9, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0][..],
        &[5, 1, 0, 2, 9, 0, 0, 0][..],
        &[6, 2, 0, 3, 0, 3, 0][..],
        &[7, 1, 0, 0, 1, 0, 0, 0, 0][..],
        &[9][..],
    ] {
        assert_eq!(wire::decode_reply(bad), None, "{bad:?}");
    }
    for reply in [
        Reply::Started { id: 1, slot: 4 },
        Reply::Slots { busy: vec![] },
        Reply::Reset {
            slot: 2,
            refused: None,
        },
        Reply::Exited {
            slot: 0,
            exit: Exit::Code(-1),
        },
    ] {
        assert_eq!(wire::decode_reply(&wire::encode_reply(&reply)), Some(reply));
    }
    assert!(wire::encode_start(1, 0, &[b"tab\there"]).is_none());
    assert!(wire::encode_start(1, 0, &[&[b'a'; wire::MAX_ARG + 1][..]]).is_none());
}

#[tokio::test]
async fn starts_wait_for_slots_then_take_the_first_free_slot() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 3).unwrap();
    let start = {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.start(
                vec!["-name".into(), "vm-a".into()],
                vec![some_fd(), some_fd()],
            )
            .await
        })
    };
    // Held until the launcher's slots: slot 0 still runs a child.
    launcher.say(&Reply::Slots { busy: vec![0] }, None);
    let (message, fds) = launcher.heard_start().await;
    let (id, slot, args) = wire::decode_start(&message).unwrap();
    assert_eq!((slot, fds), (1, 2));
    assert_eq!(args, [b"-name".to_vec(), b"vm-a".to_vec()]);
    launcher.say(&Reply::Started { id, slot }, Some(&some_fd()));
    let child = start.await.unwrap().unwrap();
    assert_eq!(child.slot, 1);
    assert!(child.pidfd.is_some());
    assert_eq!(pool.busy().await.unwrap(), [0, 1]);

    launcher.say(
        &Reply::Exited {
            slot: 1,
            exit: Exit::Code(0),
        },
        None,
    );
    assert_eq!(child.exited.await.unwrap(), Exit::Code(0));
    assert_eq!(pool.busy().await.unwrap(), [0]);
}

#[tokio::test]
async fn a_start_is_noted_before_it_is_sent_or_not_sent() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 2).unwrap();
    launcher.say(&Reply::Slots { busy: vec![0] }, None);
    let failed = pool
        .start_noted(
            vec!["a".into()],
            vec![],
            Box::new(|_| Err(io::Error::other("disk full"))),
        )
        .await;
    assert_eq!(failed.unwrap_err(), PoolError::Note("disk full".into()));
    assert!(pool.busy().await.unwrap() == [0], "the slot is free still");
    let (tx, mut noted) = oneshot::channel();
    let p = pool.clone();
    let _start = tokio::spawn(async move {
        let note = Box::new(move |slot| tx.send(slot).map_err(|_| io::Error::other("gone")));
        p.start_noted(vec!["b".into()], vec![], note).await
    });
    // The first message the launcher hears is the second start, noted by
    // then.
    let (message, _) = launcher.heard_start().await;
    let (_, slot, args) = wire::decode_start(&message).unwrap();
    assert_eq!((slot, args), (1, vec![b"b".to_vec()]));
    assert_eq!(noted.try_recv().unwrap(), 1);
}

#[tokio::test]
async fn refusals_and_a_full_pool() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 2).unwrap();
    launcher.say(&Reply::Slots { busy: vec![] }, None);

    let p = pool.clone();
    let first = tokio::spawn(async move { p.start(vec!["a".into()], vec![]).await });
    let (message, _) = launcher.heard_start().await;
    let (id, slot, _) = wire::decode_start(&message).unwrap();
    assert_eq!(slot, 0);
    launcher.say(
        &Reply::Refused {
            id,
            reason: Reason::Lost,
            errno: 0,
        },
        None,
    );
    assert_eq!(
        first.await.unwrap().unwrap_err(),
        PoolError::Refused(Reason::Lost, 0)
    );

    // Slot 0 is lost: the next start goes to 1, then none is left.
    let p = pool.clone();
    let second = tokio::spawn(async move { p.start(vec!["b".into()], vec![]).await });
    let (message, _) = launcher.heard_start().await;
    let (id, slot, _) = wire::decode_start(&message).unwrap();
    assert_eq!(slot, 1);
    launcher.say(&Reply::Started { id, slot }, Some(&some_fd()));
    let _child = second.await.unwrap().unwrap();
    assert_eq!(
        pool.start(vec!["c".into()], vec![]).await.unwrap_err(),
        PoolError::Full
    );
    assert!(matches!(
        pool.start(vec!["bad\narg".into()], vec![]).await,
        Err(PoolError::Full | PoolError::Request(_))
    ));
    assert_eq!(
        pool.start(vec![], (0..17).map(|_| some_fd()).collect())
            .await
            .unwrap_err(),
        PoolError::Request("more than 16 fds")
    );
}

#[tokio::test]
async fn an_unprintable_argument_is_never_sent() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 1).unwrap();
    launcher.say(&Reply::Slots { busy: vec![] }, None);
    assert!(matches!(
        pool.start(vec!["bad\narg".into()], vec![]).await,
        Err(PoolError::Request(_))
    ));
    // Nothing reached the launcher: the next message it hears is a reset.
    let p = pool.clone();
    let reset = tokio::spawn(async move { p.reset(0).await });
    let (message, _) = launcher.heard().await;
    assert_eq!(message, wire::encode_reset(0));
    launcher.say(
        &Reply::Reset {
            slot: 0,
            refused: None,
        },
        None,
    );
    reset.await.unwrap().unwrap();
}

#[tokio::test]
async fn an_earlier_instances_child_is_adopted() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 4).unwrap();
    launcher.say(&Reply::Slots { busy: vec![2] }, None);
    let exited = pool.adopt(2).await.unwrap();
    assert_eq!(pool.adopt(2).await.unwrap_err(), PoolError::NoChild);
    assert_eq!(pool.adopt(3).await.unwrap_err(), PoolError::NoChild);
    launcher.say(
        &Reply::Exited {
            slot: 2,
            exit: Exit::Signal(9),
        },
        None,
    );
    assert_eq!(exited.await.unwrap(), Exit::Signal(9));

    // An exit heard before anyone adopts the slot is kept for them.
    launcher.say(&Reply::Slots { busy: vec![1] }, None);
    launcher.say(
        &Reply::Exited {
            slot: 1,
            exit: Exit::Code(3),
        },
        None,
    );
    // The pool task has read both once busy() answers after them.
    let _ = pool.busy().await;
    let exited = pool.adopt(1).await.unwrap();
    assert_eq!(exited.await.unwrap(), Exit::Code(3));
}

#[tokio::test]
async fn the_socket_closing_fails_what_waits() {
    let (ours, launcher) = pair();
    let (pool, task) = Pool::spawn(ours, 2).unwrap();
    launcher.say(&Reply::Slots { busy: vec![] }, None);
    let p = pool.clone();
    let start = tokio::spawn(async move { p.start(vec!["a".into()], vec![]).await });
    let _ = launcher.heard_start().await;
    drop(launcher);
    assert_eq!(start.await.unwrap().unwrap_err(), PoolError::Closed);
    task.await.unwrap();
    assert_eq!(
        pool.start(vec![], vec![]).await.unwrap_err(),
        PoolError::Closed
    );
}

#[tokio::test]
async fn a_broken_layout_ends_the_pool() {
    let (ours, launcher) = pair();
    let (pool, task) = Pool::spawn(ours, 2).unwrap();
    sendmsg(
        &launcher.0,
        &[IoSlice::new(&[42, 0])],
        &mut SendAncillaryBuffer::default(),
        SendFlags::empty(),
    )
    .unwrap();
    task.await.unwrap();
    assert_eq!(pool.busy().await.unwrap_err(), PoolError::Closed);
}

#[tokio::test]
async fn a_child_whose_waiter_went_is_adopted_again() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 2).unwrap();
    launcher.say(&Reply::Slots { busy: vec![1] }, None);
    drop(pool.adopt(1).await.unwrap());
    let exited = pool.adopt(1).await.unwrap();
    launcher.say(
        &Reply::Exited {
            slot: 1,
            exit: Exit::Code(0),
        },
        None,
    );
    assert_eq!(exited.await.unwrap(), Exit::Code(0));
}

#[tokio::test]
async fn a_slot_freed_with_no_exit_ends_its_waiter() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 2).unwrap();
    // Slot 0: an earlier instance's start, still in flight, then refused.
    launcher.say(&Reply::Slots { busy: vec![0] }, None);
    let exited = pool.adopt(0).await.unwrap();
    launcher.say(&Reply::Slots { busy: vec![] }, None);
    assert!(exited.await.is_err());
    assert!(pool.busy().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_slot_whose_reset_finds_its_launcher_gone_is_not_used() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 2).unwrap();
    launcher.say(&Reply::Slots { busy: vec![] }, None);
    let p = pool.clone();
    let reset = tokio::spawn(async move { p.reset(0).await });
    let _ = launcher.heard().await;
    launcher.say(
        &Reply::Reset {
            slot: 0,
            refused: Some((Reason::Lost, 0)),
        },
        None,
    );
    assert_eq!(
        reset.await.unwrap(),
        Err(PoolError::Refused(Reason::Lost, 0))
    );
    // A VM that kept it is told so, and not that every slot is taken.
    assert_eq!(
        pool.start_picked(vec![], vec![], Box::new(|_| Ok(())), Pick::Slot(0))
            .await
            .unwrap_err(),
        PoolError::Refused(Reason::Lost, 0)
    );
    let p = pool.clone();
    let _start = tokio::spawn(async move { p.start(vec!["a".into()], vec![]).await });
    let (message, _) = launcher.heard_start().await;
    assert_eq!(wire::decode_start(&message).unwrap().1, 1);
}

#[tokio::test]
async fn a_slot_kept_by_its_vm_is_not_emptied_and_others_are_passed_over() {
    let (ours, launcher) = pair();
    let (pool, _task) = Pool::spawn(ours, 3).unwrap();
    launcher.say(&Reply::Slots { busy: vec![] }, None);
    // Its own slot, as it was: no reset.
    let p = pool.clone();
    let own = tokio::spawn(async move {
        p.start_picked(
            vec!["a".into()],
            vec![],
            Box::new(|_| Ok(())),
            Pick::Slot(1),
        )
        .await
    });
    let (message, _) = launcher.heard().await;
    let (id, slot, _) = wire::decode_start(&message).unwrap();
    assert_eq!(slot, 1);
    launcher.say(&Reply::Started { id, slot }, None);
    assert_eq!(own.await.unwrap().unwrap().slot, 1);
    // That slot taken: no other is.
    assert_eq!(
        pool.start_picked(vec![], vec![], Box::new(|_| Ok(())), Pick::Slot(1))
            .await
            .unwrap_err(),
        PoolError::Full
    );
    // Slot 0 is another VM's: a new VM gets slot 2, emptied first.
    let p = pool.clone();
    let except = [0].into_iter().collect();
    let _new = tokio::spawn(async move {
        p.start_picked(
            vec!["b".into()],
            vec![],
            Box::new(|_| Ok(())),
            Pick::Any { except },
        )
        .await
    });
    let (message, _) = launcher.heard_start().await;
    assert_eq!(wire::decode_start(&message).unwrap().1, 2);
}
