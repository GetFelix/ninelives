#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn requests_and_replies_read_back() {
    for which in [Which::Serial, Which::Screen, Which::App] {
        let r = Request {
            vm: "web-1".into(),
            which,
        };
        assert_eq!(Request::decode(&r.encode()), Ok(r));
    }
    for reply in [
        Reply::Opened,
        Reply::Refused(Reason::NotRunning),
        Reply::Refused(Reason::Layout),
        Reply::Refused(Reason::Failed),
        Reply::Running {
            vms: vec![],
            more: false,
        },
        Reply::Running {
            vms: (0..16).map(|i| format!("web-{i}")).collect(),
            more: true,
        },
    ] {
        assert_eq!(Reply::decode(&reply.encode()), Ok(reply));
    }
    for ask in [
        Ask::Running { after: None },
        Ask::Running {
            after: Some("web-1".into()),
        },
        Ask::Console(Request {
            vm: "web-1".into(),
            which: Which::Screen,
        }),
    ] {
        assert_eq!(Ask::decode(&ask.encode()), Ok(ask));
    }
    // The fullest reply fits a message.
    let full = Reply::Running {
        vms: (0..16).map(|i| format!("{i:x>64}")).collect(),
        more: true,
    }
    .encode();
    assert!(full.len() <= MAX_MESSAGE);
    for bad in [
        &[4, 0][..],
        &[4, 1, b'A'],
        &[5, 17],
        &[5, 1, 1, b'a'],
        &[5, 0, 2],
    ] {
        assert!(
            Ask::decode(bad).is_err() || Reply::decode(bad).is_err(),
            "{bad:?}"
        );
    }
    assert_eq!(Reply::decode(&[5, 0, 2]), Err(Malformed));
    assert_eq!(Ask::decode(&[4, 0]), Err(Malformed));
}

#[test]
fn what_does_not_read() {
    let good = Request {
        vm: "web-1".into(),
        which: Which::Serial,
    }
    .encode();
    let mut long = good.clone();
    long.push(0);
    let mut which = good.clone();
    *which.last_mut().unwrap() = 3;
    for bad in [
        &[][..],
        &good[..good.len() - 1],
        &long,
        &which,
        &[1, 5, b'W', b'e', b'b', b'-', b'1', 0],
        &[1, 0, 0],
        &[9, 1, b'a', 0],
    ] {
        assert_eq!(Request::decode(bad), Err(Malformed), "{bad:?}");
    }
    assert_eq!(
        Request::decode(
            &[1, 65]
                .iter()
                .copied()
                .chain([b'a'; 65])
                .chain([0])
                .collect::<Vec<_>>()
        ),
        Err(Malformed)
    );
    for bad in [&[][..], &[2, 0], &[3], &[3, 4], &[3, 1, 1]] {
        assert_eq!(Reply::decode(bad), Err(Malformed), "{bad:?}");
    }
}
