#![allow(clippy::unwrap_used)]

use super::*;

const S: SessionId = [7; 16];

#[test]
fn each_message_reads_back() {
    for m in [
        In::Open {
            session: S,
            which: Which::Serial,
        },
        In::Open {
            session: S,
            which: Which::Screen,
        },
        In::Data {
            session: S,
            bytes: b"ls\r".to_vec(),
        },
        In::Alive { session: S },
        In::Close { session: S },
    ] {
        assert_eq!(In::decode(&m.encode()), Ok(m));
    }
    for why in Ended::ALL {
        let m = Out::Closed { session: S, why };
        assert_eq!(Out::decode(&m.encode()), Ok(m));
    }
    for m in [
        Out::Opened { session: S },
        Out::Data {
            session: S,
            bytes: vec![0; MAX_DATA],
        },
    ] {
        assert_eq!(Out::decode(&m.encode()), Ok(m));
    }
    for r in [
        Record::Open {
            session: S,
            machine: "w-3".into(),
            vm: "web-1".into(),
            which: Which::Screen,
            principal: b"alice@acme".to_vec(),
            at_ms: 1_766_000_000_000,
        },
        Record::Close {
            session: S,
            machine: "w-3".into(),
            why: Ended::Idle,
            at_ms: 5,
        },
    ] {
        assert_eq!(Record::decode(&r.encode()), Ok(r));
    }
}

#[test]
fn what_does_not_read() {
    let mut open = In::Open {
        session: S,
        which: Which::Serial,
    }
    .encode();
    open.push(0);
    let mut big = vec![2];
    big.extend_from_slice(&S);
    big.extend(vec![1; MAX_DATA + 1]);
    let mut empty = vec![2];
    empty.extend_from_slice(&S);
    for bad in [&[][..], &[1, 0, 0], &open, &big, &empty, &[9; 17]] {
        assert_eq!(
            In::decode(bad),
            Err(Malformed),
            "{:?}",
            &bad[..bad.len().min(20)]
        );
    }
    let mut no_principal = Record::Open {
        session: S,
        machine: "w".into(),
        vm: "v".into(),
        which: Which::Serial,
        principal: b"p".to_vec(),
        at_ms: 0,
    }
    .encode();
    // The principal's length byte sits before its one byte and the time.
    let at = no_principal.len() - 8 - 2;
    no_principal[at] = 0;
    no_principal.remove(at + 1);
    assert_eq!(Record::decode(&no_principal), Err(Malformed));
}

#[test]
fn unclosed_sessions_are_this_machines_open_ones() {
    let open = |s: u8, machine: &str| {
        Record::Open {
            session: [s; 16],
            machine: machine.into(),
            vm: "v".into(),
            which: Which::Serial,
            principal: b"p".to_vec(),
            at_ms: 0,
        }
        .encode()
    };
    let close = |s: u8, machine: &str| {
        Record::Close {
            session: [s; 16],
            machine: machine.into(),
            why: Ended::Closed,
            at_ms: 0,
        }
        .encode()
    };
    let records = [
        open(1, "a"),
        open(2, "a"),
        open(3, "b"),
        close(1, "a"),
        vec![0xff],
        close(9, "a"),
        // The same id closed on another machine is another session.
        close(2, "b"),
        open(4, "a"),
    ];
    assert_eq!(
        unclosed("a", records.iter().map(Vec::as_slice)),
        [[2; 16], [4; 16]]
    );
    assert_eq!(unclosed("b", records.iter().map(Vec::as_slice)), [[3; 16]]);
}
