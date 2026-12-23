use super::*;
use crate::config::pool::tests::{POOL, with_pool};
use crate::config::{self, pool::FdKind};

fn pool(fds: &str) -> Pool {
    let text = with_pool(&POOL.replace(r#"fds = ["unix"]"#, &format!("fds = [{fds}]")));
    let c = config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    c.services
        .into_iter()
        .find_map(|s| s.children)
        .expect("a pool")
}

#[test]
fn requests_round_trip() {
    let args: Vec<&[u8]> = vec![b"worker", b"--slot", b"0", b""];
    let bytes = encode_start(7, 3, &args).unwrap();
    assert_eq!(
        decode_request(&bytes),
        Ok(Request::Start {
            id: 7,
            slot: 3,
            args: args.clone()
        })
    );
    assert_eq!(
        decode_request(&encode_reset(2)),
        Ok(Request::Reset { slot: 2 })
    );
    let none = encode_start(u64::MAX, u16::MAX, &[]).unwrap();
    assert_eq!(
        decode_request(&none),
        Ok(Request::Start {
            id: u64::MAX,
            slot: u16::MAX,
            args: vec![]
        })
    );
}

#[test]
fn replies_round_trip() {
    for reply in [
        Reply::Started { id: 9, slot: 1 },
        Reply::Refused {
            id: 9,
            reason: Reason::Setup,
            errno: 2,
        },
        Reply::Exited {
            slot: 3,
            exit: Exit::Code(0),
        },
        Reply::Exited {
            slot: 0,
            exit: Exit::Signal(9),
        },
        Reply::Reset {
            slot: 4,
            refused: None,
        },
        Reply::Reset {
            slot: 4,
            refused: Some((Reason::Reset, 13)),
        },
        Reply::Slots { busy: vec![] },
        Reply::Slots {
            busy: vec![0, 2, 255],
        },
    ] {
        assert_eq!(
            decode_reply(&encode_reply(&reply)),
            Ok(reply.clone()),
            "{reply:?}"
        );
    }
    for reason in Reason::ALL {
        let reply = Reply::Refused {
            id: 1,
            reason,
            errno: 0,
        };
        assert_eq!(decode_reply(&encode_reply(&reply)), Ok(reply));
    }
}

#[test]
fn anything_but_the_exact_layout_is_refused() {
    let start = encode_start(1, 0, &[b"a"]).unwrap();
    for bad in [
        vec![],
        vec![0],
        vec![99, 0, 0],
        // Cut short and with a byte too many.
        start[..start.len() - 1].to_vec(),
        [start.as_slice(), &[0]].concat(),
        // An argument length past the end.
        [&start[..START_HEADER], &[9, 0, b'a']].concat(),
        // A reset with a byte too many.
        [encode_reset(1).as_slice(), &[0]].concat(),
    ] {
        assert_eq!(decode_request(&bad), Err(Malformed::Layout), "{bad:?}");
    }
    let started = encode_reply(&Reply::Started { id: 1, slot: 0 });
    let exited = encode_reply(&Reply::Exited {
        slot: 0,
        exit: Exit::Code(1),
    });
    let mut bad_how = exited.clone();
    bad_how[3] = 2;
    let mut bad_reason = encode_reply(&Reply::Refused {
        id: 1,
        reason: Reason::Busy,
        errno: 0,
    });
    bad_reason[9] = 200;
    for bad in [
        vec![],
        started[..started.len() - 1].to_vec(),
        [started.as_slice(), &[0]].concat(),
        bad_how,
        bad_reason,
        // A request type where a reply belongs.
        encode_reset(0),
        // Slots out of order, twice, or a count past the end.
        vec![SLOTS, 2, 0, 3, 0, 1, 0],
        vec![SLOTS, 2, 0, 1, 0, 1, 0],
        vec![SLOTS, 3, 0, 1, 0, 2, 0],
        // A reset's answer that is done with a reason, or refused for no
        // known one.
        vec![RESET_DONE, 0, 0, 0, 1, 0, 0, 0, 0],
        vec![RESET_DONE, 0, 0, 1, 200, 0, 0, 0, 0],
        vec![RESET_DONE, 0, 0, 2, 0, 0, 0, 0, 0],
    ] {
        assert_eq!(decode_reply(&bad), Err(Malformed::Layout), "{bad:?}");
    }
}

#[test]
fn a_message_over_the_limit_is_never_made_or_read() {
    let arg = vec![b'a'; MAX_ARG];
    let many: Vec<&[u8]> = (0..17).map(|_| arg.as_slice()).collect();
    assert_eq!(encode_start(1, 0, &many), None);
    let long = vec![START; MAX_MESSAGE + 1];
    assert_eq!(decode_request(&long), Err(Malformed::TooLong));
    assert_eq!(decode_reply(&long), Err(Malformed::TooLong));
    // Fifteen of the longest still fit.
    assert!(encode_start(1, 0, &many[..15]).is_some());
}

#[test]
fn a_start_is_checked_against_its_pool() {
    let p = pool(r#""unix""#);
    let a: &[u8] = b"a";
    assert_eq!(check_start(&p, 0, &[a; 8], 1), Ok(()));
    assert_eq!(check_start(&p, 3, &[], 0), Ok(()));
    assert_eq!(check_start(&p, 4, &[], 0), Err(Reason::NoSlot));
    assert_eq!(check_start(&p, 0, &[a; 9], 0), Err(Reason::Args));
    assert_eq!(check_start(&p, 0, &[b"tab\there"], 0), Err(Reason::Args));
    assert_eq!(check_start(&p, 0, &[b"nul\0"], 0), Err(Reason::Args));
    assert_eq!(check_start(&p, 0, &[&[0x80][..]], 0), Err(Reason::Args));
    let long = vec![b'a'; MAX_ARG + 1];
    assert_eq!(check_start(&p, 0, &[&long], 0), Err(Reason::Args));
    assert_eq!(check_start(&p, 0, &[], 17), Err(Reason::TooManyFds));
    assert!(printable(b"--name=x y ~"));
}

#[test]
fn an_fd_passes_only_as_a_kind_the_pool_lists() {
    let unix = FdInfo::Socket {
        domain: libc::AF_UNIX,
    };
    let inet = FdInfo::Socket {
        domain: libc::AF_INET,
    };
    let kvm = FdInfo::Char {
        major: 10,
        minor: 232,
    };
    let tap = FdInfo::Char {
        major: TUN.0,
        minor: TUN.1,
    };
    let only_unix = pool(r#""unix""#);
    assert_eq!(fd_kind(&only_unix, unix), Some(FdKind::Unix));
    for other in [inet, kvm, tap, FdInfo::Block, FdInfo::File, FdInfo::Other] {
        assert_eq!(fd_kind(&only_unix, other), None, "{other:?}");
    }
    let vm = pool(r#""block", "char 10:232", "tun""#);
    assert_eq!(fd_kind(&vm, FdInfo::Block), Some(FdKind::Block));
    assert_eq!(
        fd_kind(&vm, kvm),
        Some(FdKind::Char {
            major: 10,
            minor: 232
        })
    );
    assert_eq!(fd_kind(&vm, tap), Some(FdKind::Tun));
    assert_eq!(fd_kind(&vm, FdInfo::Char { major: 1, minor: 3 }), None);
    assert_eq!(fd_kind(&vm, unix), None);
    // A tap listed by its numbers rather than as `tun` passes too.
    let by_number = pool(r#""char 10:200""#);
    assert_eq!(
        fd_kind(&by_number, tap),
        Some(FdKind::Char {
            major: 10,
            minor: 200
        })
    );
    assert_eq!(check_fds(&vm, &[FdInfo::Block, kvm, tap]), Ok(()));
    // A regular file passes only where the pool lists `file` (0021); a
    // directory, pipe or `O_PATH` fd never does.
    assert_eq!(fd_kind(&vm, FdInfo::File), None);
    let files = pool(r#""unix", "file", "tun""#);
    assert_eq!(fd_kind(&files, FdInfo::File), Some(FdKind::File));
    assert_eq!(fd_kind(&files, FdInfo::Other), None);
    assert_eq!(
        check_fds(&files, &[unix, FdInfo::File, FdInfo::File, tap]),
        Ok(())
    );
    assert_eq!(
        check_fds(&files, &[unix, FdInfo::Other]),
        Err(Reason::FdKind)
    );
    assert_eq!(check_fds(&vm, &[FdInfo::Block, unix]), Err(Reason::FdKind));
    assert_eq!(
        check_fds(&vm, &[FdInfo::Block; 17]),
        Err(Reason::TooManyFds)
    );
}

#[test]
fn a_slot_is_busy_from_its_start_to_its_refusal_or_exit() {
    let mut s = Slots::new(4);
    assert_eq!(s.busy(), Vec::<u16>::new());
    assert_eq!(s.take(1, 10), Ok(()));
    assert_eq!(s.take(1, 11), Err(Reason::Busy));
    assert_eq!(s.take(4, 12), Err(Reason::NoSlot));
    assert_eq!(s.busy(), vec![1]);
    // Refused: free again.
    let refused = Reply::Refused {
        id: 10,
        reason: Reason::Setup,
        errno: 13,
    };
    assert_eq!(s.heard(1, &refused), Some(Heard::Forward));
    assert_eq!(s.busy(), Vec::<u16>::new());
    // Started, then exited: busy until the exit.
    assert_eq!(s.take(1, 13), Ok(()));
    assert_eq!(
        s.heard(1, &Reply::Started { id: 13, slot: 1 }),
        Some(Heard::Forward)
    );
    assert_eq!(s.busy(), vec![1]);
    let exited = Reply::Exited {
        slot: 1,
        exit: Exit::Code(0),
    };
    assert_eq!(s.heard(1, &exited), Some(Heard::Forward));
    assert_eq!(s.busy(), Vec::<u16>::new());
}

#[test]
fn a_slot_launcher_that_answers_out_of_turn_is_caught() {
    let mut s = Slots::new(2);
    // Nothing in flight: no answer fits.
    assert_eq!(s.heard(0, &Reply::Started { id: 1, slot: 0 }), None);
    assert_eq!(
        s.heard(
            0,
            &Reply::Exited {
                slot: 0,
                exit: Exit::Code(0)
            }
        ),
        None
    );
    s.take(0, 5).unwrap();
    // The wrong id, the wrong slot, an exit before `started`, a list.
    assert_eq!(s.heard(0, &Reply::Started { id: 6, slot: 0 }), None);
    assert_eq!(s.heard(0, &Reply::Started { id: 5, slot: 1 }), None);
    assert_eq!(
        s.heard(
            0,
            &Reply::Exited {
                slot: 0,
                exit: Exit::Code(0)
            }
        ),
        None
    );
    assert_eq!(s.heard(0, &Reply::Slots { busy: vec![] }), None);
    assert_eq!(s.heard(9, &Reply::Started { id: 5, slot: 9 }), None);
}

#[test]
fn a_lost_slot_refuses_its_start_in_flight_and_every_later_one() {
    let mut s = Slots::new(2);
    s.take(1, 42).unwrap();
    assert_eq!(s.lose(1), Some(42));
    assert_eq!(s.take(1, 43), Err(Reason::Lost));
    assert_eq!(s.busy(), Vec::<u16>::new());
    assert_eq!(s.lose(0), None);
}

#[test]
fn a_new_instance_never_hears_an_earlier_ones_start() {
    let mut s = Slots::new(3);
    // The first instance starts in slots 0 and 1, then is gone.
    s.connect();
    s.take(0, 7).unwrap();
    s.take(1, 8).unwrap();
    s.connect();
    // The new instance is told both are busy, counts its own ids from 0,
    // and so may reuse 7 and 8.
    assert_eq!(s.busy(), [0, 1]);
    s.take(2, 7).unwrap();
    // The old start in slot 0 came up: kept, and the slot stays busy.
    assert_eq!(
        s.heard(0, &Reply::Started { id: 7, slot: 0 }),
        Some(Heard::Drop)
    );
    assert_eq!(s.busy(), [0, 1, 2]);
    // The old start in slot 1 was refused: kept, and `slots` again, since
    // the new instance would never hear the slot free.
    let refused = Reply::Refused {
        id: 8,
        reason: Reason::Setup,
        errno: 1,
    };
    assert_eq!(s.heard(1, &refused), Some(Heard::Resend));
    assert_eq!(s.busy(), [0, 2]);
    // Its own start, with the same id as the old one, goes through.
    assert_eq!(
        s.heard(2, &Reply::Started { id: 7, slot: 2 }),
        Some(Heard::Forward)
    );
    // The old child's exit is the new instance's to hear: `slots` named it.
    let exited = Reply::Exited {
        slot: 0,
        exit: Exit::Code(0),
    };
    assert_eq!(s.heard(0, &exited), Some(Heard::Forward));
    assert_eq!(s.busy(), [2]);
}

#[test]
fn a_lost_slot_refuses_only_the_current_instances_start() {
    let mut s = Slots::new(2);
    s.connect();
    s.take(0, 1).unwrap();
    s.connect();
    s.take(1, 1).unwrap();
    assert_eq!(s.lose(0), None);
    assert_eq!(s.lose(1), Some(1));
}

#[test]
fn every_reset_is_answered_in_order_and_only_a_free_slot_is_emptied() {
    let mut s = Slots::new(3);
    s.connect();
    assert_eq!(s.take(1, 7), Ok(()));
    assert_eq!(s.reset(1), Err(Reason::Busy));
    assert_eq!(s.reset(3), Err(Reason::NoSlot));
    for _ in 0..MAX_RESETS {
        assert_eq!(s.reset(0), Ok(()));
    }
    assert_eq!(s.reset(0), Err(Reason::Busy));
    let done = Reply::Reset {
        slot: 0,
        refused: None,
    };
    for _ in 0..MAX_RESETS {
        assert_eq!(s.heard(0, &done), Some(Heard::Forward));
    }
    // One more than was sent is out of turn.
    assert_eq!(s.heard(0, &done), None);
    // So is one for another slot.
    assert_eq!(s.reset(2), Ok(()));
    assert_eq!(
        s.heard(
            2,
            &Reply::Reset {
                slot: 0,
                refused: None
            }
        ),
        None
    );
}

#[test]
fn a_reset_answers_only_the_instance_that_sent_it() {
    let mut s = Slots::new(2);
    s.connect();
    assert_eq!(s.reset(0), Ok(()));
    s.connect();
    assert_eq!(s.reset(0), Ok(()));
    let done = Reply::Reset {
        slot: 0,
        refused: None,
    };
    assert_eq!(s.heard(0, &done), Some(Heard::Drop));
    assert_eq!(s.heard(0, &done), Some(Heard::Forward));
    // A lost slot refuses the current instance's resets in flight, and
    // every later one.
    assert_eq!(s.reset(1), Ok(()));
    s.connect();
    assert_eq!(s.reset(1), Ok(()));
    assert_eq!(s.reset(1), Ok(()));
    assert_eq!(s.lose(1), None);
    assert_eq!(s.lose_resets(1), 2);
    assert_eq!(s.lose_resets(1), 0);
    assert_eq!(s.reset(1), Err(Reason::Lost));
}
