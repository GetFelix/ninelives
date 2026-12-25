#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn requests_and_replies_read_back() {
    for which in [Which::Serial, Which::Screen] {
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
    ] {
        assert_eq!(Reply::decode(&reply.encode()), Ok(reply));
    }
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
    *which.last_mut().unwrap() = 2;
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
