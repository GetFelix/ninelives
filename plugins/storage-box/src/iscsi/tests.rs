#![allow(clippy::arithmetic_side_effects)]

use super::*;

/// The example of RFC 1994's algorithm that every box is held against: MD5
/// over the number, the password and the challenge.
#[test]
fn a_challenge_is_answered() {
    let answer = chap(0x27, b"secret", &[1, 2, 3, 4]);
    let mut all = vec![0x27];
    all.extend_from_slice(b"secret\x01\x02\x03\x04");
    let hex: String = md5(&all).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(answer, format!("0x{hex}"));
}

#[test]
fn bytes_in_a_sign_in() {
    assert_eq!(unwritten("0x0aFF"), Some(vec![0x0a, 0xff]));
    assert_eq!(unwritten("0Xaff"), Some(vec![0x0a, 0xff]));
    assert_eq!(unwritten("0bTmluZQ=="), Some(b"Nine".to_vec()));
    assert_eq!(unwritten("0b+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
    for bad in ["", "0", "0xg1", "0x+1", "12", "0b*", "0x\u{e9}1"] {
        assert_eq!(unwritten(bad), None, "{bad}");
    }
}

#[test]
fn keys_and_their_values() {
    let said = keys(b"AuthMethod=CHAP\0TargetPortalGroupTag=1\0no\0X=a=b\0\xff=1\0");
    assert_eq!(value(&said, "AuthMethod"), Some("CHAP"));
    assert_eq!(value(&said, "X"), Some("a=b"));
    assert_eq!(value(&said, "no"), None);
    assert_eq!(said.len(), 3);
}

#[test]
fn a_disks_number() {
    assert_eq!(lun(1), [0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(lun(255), [0, 255, 0, 0, 0, 0, 0, 0]);
    assert_eq!(lun(256), [0x41, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(lun(16_383), [0x7f, 0xff, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn numbers_that_go_round() {
    assert!(later(2, 1) && !later(1, 2) && !later(1, 1));
    assert!(later(3, u32::MAX) && !later(u32::MAX, 3));
}

#[test]
fn what_a_command_ends_with() {
    let fixed = |key: u8, more: u8, detail: u8| {
        let mut s = vec![
            0, 18, 0x70, 0, key, 0, 0, 0, 0, 10, 0, 0, 0, 0, more, detail,
        ];
        s.resize(20, 0);
        s
    };
    let end = |data: &[u8]| ended(2, data, 0, &Move::Nothing).unwrap();
    assert!(matches!(end(&fixed(6, 0x29, 1)), End::Check(6, 0x29, 1)));
    let other = [0, 8, 0x72, 7, 0x27, 7, 0, 0, 0, 0];
    assert!(matches!(end(&other), End::Check(7, 0x27, 7)));
    // No sense at all is no reason to go on.
    assert!(matches!(end(&[]), End::Check(0, 0, 0)));
    assert!(matches!(ended(8, &[], 0, &Move::Nothing), Ok(End::Busy)));
    let mut to = [0u8; 512];
    assert!(ended(0, &[], 100, &Move::In(&mut to)).is_err());

    assert_eq!(sense(6, 0x29, 0), Some(Fail::Forgot));
    assert_eq!(sense(6, 0x2a, 9), None);
    assert_eq!(sense(7, 0x27, 7), Some(Fail::Full));
    assert!(matches!(sense(2, 4, 1), Some(Fail::Away(_))));
    assert!(matches!(sense(3, 0x11, 0), Some(Fail::Refused(_))));
}

#[test]
fn a_disks_session_is_its_own() {
    let of = Target::session_of;
    assert_eq!(of("iqn.x:y", 1), of("iqn.x:y", 1));
    assert_ne!(of("iqn.x:y", 1), of("iqn.x:y", 2));
    assert_ne!(of("iqn.x:y", 1), of("iqn.x:z", 1));
}

/// Whatever a box sends, a sign-in and a command end in a refusal.
#[test]
fn a_box_that_talks_nonsense() {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = Target {
        address: listener.local_addr().unwrap(),
        name: "iqn.x:y".to_owned(),
        lun: 0,
        initiator: "iqn.x:z".to_owned(),
        session: None,
    };
    let sent = 300u32;
    std::thread::spawn(move || {
        let mut n = 1u64;
        for i in 0..sent {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0; 4096]);
            let mut bytes: Vec<u8> = (0..200)
                .map(|_| {
                    n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(11);
                    (n >> 40) as u8
                })
                .collect();
            // Most look like an answer to a sign-in that went well.
            if i % 4 != 0 {
                bytes[..8].copy_from_slice(&[0x23, 0x80 | (i % 8) as u8, 0, 0, 0, 0, 0, 152]);
                bytes[36] = 0;
            }
            let _ = s.write_all(&bytes);
        }
    });
    let who = SignIn {
        user: "nl".to_owned(),
        password: b"x".to_vec(),
    };
    for i in 0..sent {
        assert!(Disk::open(&target, (i % 2 == 0).then_some(&who)).is_err());
    }
}
