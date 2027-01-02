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

#[test]
fn scsi_pr_cdb_and_reservation_parsing() {
    assert_eq!(
        pr_in_cdb(PR_READ_RESERVATION, 24),
        [0x5e, 0x01, 0, 0, 0, 0, 0, 0, 24, 0]
    );
    assert_eq!(
        pr_out_cdb(PR_PREEMPT, PR_TYPE_WRITE_EXCLUSIVE),
        [0x5f, 0x04, 0x01, 0, 0, 0, 0, 0, 24, 0]
    );
    let params = pr_out_params(2u64.to_be_bytes(), 1u64.to_be_bytes());
    assert_eq!(&params[..8], &2u64.to_be_bytes());
    assert_eq!(&params[8..16], &1u64.to_be_bytes());
    assert_eq!(&params[16..], &[0u8; 8]);

    // Empty reservation (additional_length = 0) -> None.
    assert_eq!(parse_pr_reservation(&[0u8; 24]), None);

    // Active reservation with key = 42.
    let mut resp = [0u8; 24];
    resp[4..8].copy_from_slice(&16u32.to_be_bytes());
    resp[8..16].copy_from_slice(&42u64.to_be_bytes());
    assert_eq!(parse_pr_reservation(&resp), Some(42));
}

/// Minimal in-memory iSCSI target supporting Login, TUR, INQUIRY, READ CAPACITY(16),
/// WRITE(16), and SCSI-3 Persistent Reservations (PR IN / PR OUT) to verify that
/// preempting an older initiator fences it with Fail::Fenced.
#[test]
fn iscsi_pr_fencing_preempts_and_blocks_stale_initiator() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct TargetState {
        /// initiator_id -> registered key
        registrations: BTreeMap<String, u64>,
        /// (holder_initiator, holder_key)
        reservation: Option<(String, u64)>,
        blocks: Vec<u8>,
    }

    let state = Arc::new(Mutex::new(TargetState {
        blocks: vec![0u8; 4096],
        ..TargetState::default()
    }));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_state = state.clone();

    fn read_pdu(s: &mut std::net::TcpStream) -> Option<([u8; 48], Vec<u8>)> {
        let mut head = [0u8; 48];
        s.read_exact(&mut head).ok()?;
        let len = u32::from_be_bytes([0, head[5], head[6], head[7]]) as usize;
        let padded = len + filling(len);
        let mut data = vec![0u8; padded];
        s.read_exact(&mut data).ok()?;
        data.truncate(len);
        Some((head, data))
    }

    fn write_pdu(s: &mut std::net::TcpStream, mut head: [u8; 48], data: &[u8]) {
        let len = (data.len() as u32).to_be_bytes();
        head[5..8].copy_from_slice(&len[1..4]);
        let mut buf = head.to_vec();
        buf.extend_from_slice(data);
        buf.resize(buf.len() + filling(data.len()), 0);
        s.write_all(&buf).unwrap();
    }

    std::thread::spawn(move || {
        while let Ok((mut s, _)) = listener.accept() {
            let st = srv_state.clone();
            std::thread::spawn(move || {
                let mut initiator = String::new();
                let mut stat_sn = 0u32;
                let mut exp_cmd_sn = 1u32;
                while let Some((head, data)) = read_pdu(&mut s) {
                    let op = head[0] & 0x3f;
                    let tag = u32::from_be_bytes(head[16..20].try_into().unwrap());
                    if op == LOGIN {
                        let pairs = keys(&data);
                        if let Some(init) = value(&pairs, "InitiatorName") {
                            initiator = init.to_owned();
                        }
                        let mut resp = [0u8; 48];
                        resp[0] = LOGIN_RESPONSE;
                        // Transition to requested stage (NSG in low 2 bits).
                        let csg = (head[1] >> 2) & 3;
                        let nsg = head[1] & 3;
                        resp[1] = FINAL | (csg << 2) | nsg;
                        resp[24..28].copy_from_slice(&stat_sn.to_be_bytes());
                        resp[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());
                        resp[32..36].copy_from_slice(&(exp_cmd_sn + 16).to_be_bytes());
                        stat_sn += 1;
                        let reply = if csg == SECURITY {
                            text(&[("AuthMethod", "None")])
                        } else {
                            text(&[("HeaderDigest", "None"), ("DataDigest", "None")])
                        };
                        write_pdu(&mut s, resp, &reply);
                    } else if op == COMMAND {
                        exp_cmd_sn += 1;
                        let cdb = &head[32..48];
                        let scsi_op = cdb[0];
                        fn send_data_in(
                            s: &mut std::net::TcpStream,
                            stat_sn: &mut u32,
                            tag: u32,
                            exp_cmd_sn: u32,
                            payload: &[u8],
                        ) {
                            let mut din = [0u8; 48];
                            din[0] = DATA_IN;
                            din[1] = FINAL | 1; // S bit = status included (GOOD)
                            din[16..20].copy_from_slice(&tag.to_be_bytes());
                            din[24..28].copy_from_slice(&stat_sn.to_be_bytes());
                            din[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());
                            din[32..36].copy_from_slice(&(exp_cmd_sn + 16).to_be_bytes());
                            *stat_sn += 1;
                            write_pdu(s, din, payload);
                        }
                        fn send_status(
                            s: &mut std::net::TcpStream,
                            stat_sn: &mut u32,
                            tag: u32,
                            exp_cmd_sn: u32,
                            status: u8,
                        ) {
                            let mut r = [0u8; 48];
                            r[0] = RESPONSE;
                            r[1] = FINAL;
                            r[3] = status;
                            r[16..20].copy_from_slice(&tag.to_be_bytes());
                            r[24..28].copy_from_slice(&stat_sn.to_be_bytes());
                            r[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());
                            r[32..36].copy_from_slice(&(exp_cmd_sn + 16).to_be_bytes());
                            *stat_sn += 1;
                            write_pdu(s, r, &[]);
                        }
                        match scsi_op {
                            0x00 => send_status(&mut s, &mut stat_sn, tag, exp_cmd_sn, 0),
                            0x12 => {
                                // INQUIRY
                                if cdb[1] == 0 {
                                    send_data_in(&mut s, &mut stat_sn, tag, exp_cmd_sn, &[0u8; 36]);
                                } else {
                                    send_status(&mut s, &mut stat_sn, tag, exp_cmd_sn, 0x02);
                                }
                            }
                            0x9e => {
                                // READ CAPACITY(16): 8 blocks * 512 = 4096
                                let mut cap = [0u8; 32];
                                cap[0..8].copy_from_slice(&7u64.to_be_bytes());
                                cap[8..12].copy_from_slice(&512u32.to_be_bytes());
                                send_data_in(&mut s, &mut stat_sn, tag, exp_cmd_sn, &cap);
                            }
                            PR_IN => {
                                let g = st.lock().unwrap();
                                let mut buf = [0u8; 24];
                                if let Some((_, key)) = &g.reservation {
                                    buf[4..8].copy_from_slice(&16u32.to_be_bytes());
                                    buf[8..16].copy_from_slice(&key.to_be_bytes());
                                    buf[21] = PR_TYPE_WRITE_EXCLUSIVE;
                                }
                                send_data_in(&mut s, &mut stat_sn, tag, exp_cmd_sn, &buf);
                            }
                            PR_OUT => {
                                let action = cdb[1] & 0x1f;
                                let rkey = u64::from_be_bytes(data[0..8].try_into().unwrap());
                                let sakey = u64::from_be_bytes(data[8..16].try_into().unwrap());
                                let mut g = st.lock().unwrap();
                                let status = match action {
                                    PR_REGISTER_IGNORE => {
                                        g.registrations.insert(initiator.clone(), sakey);
                                        0
                                    }
                                    PR_RESERVE => {
                                        if g.registrations.get(&initiator) == Some(&rkey)
                                            && g.reservation.is_none()
                                        {
                                            g.reservation = Some((initiator.clone(), rkey));
                                            0
                                        } else {
                                            0x18
                                        }
                                    }
                                    PR_PREEMPT => {
                                        if g.registrations.get(&initiator) == Some(&rkey) {
                                            g.registrations.retain(|_, k| *k != sakey);
                                            g.reservation = Some((initiator.clone(), rkey));
                                            0
                                        } else {
                                            0x18
                                        }
                                    }
                                    _ => 0x02,
                                };
                                drop(g);
                                send_status(&mut s, &mut stat_sn, tag, exp_cmd_sn, status);
                            }
                            0x8a => {
                                // WRITE(16)
                                let mut g = st.lock().unwrap();
                                let allowed = match &g.reservation {
                                    None => true,
                                    Some((holder, _)) => holder == &initiator,
                                };
                                let status = if !allowed {
                                    0x18 // RESERVATION CONFLICT
                                } else {
                                    let lba =
                                        u64::from_be_bytes(cdb[2..10].try_into().unwrap()) as usize;
                                    let off = lba * 512;
                                    g.blocks[off..off + data.len()].copy_from_slice(&data);
                                    0
                                };
                                drop(g);
                                send_status(&mut s, &mut stat_sn, tag, exp_cmd_sn, status);
                            }
                            _ => send_status(&mut s, &mut stat_sn, tag, exp_cmd_sn, 0),
                        }
                    }
                }
            });
        }
    });

    let target_for = |init: &str| Target {
        address: addr,
        name: "iqn.x:lun".to_owned(),
        lun: 0,
        initiator: init.to_owned(),
        session: None,
    };

    // Host A opens & fences at epoch 1.
    let mut disk_a = Disk::open(&target_for("iqn.nl:host-a"), None).unwrap();
    disk_a.fence(1).unwrap();
    disk_a.write(0, &[0xaa; 512]).unwrap();

    // Host B takes over & fences at epoch 2 (preempting host A's reservation key 1).
    let mut disk_b = Disk::open(&target_for("iqn.nl:host-b"), None).unwrap();
    disk_b.fence(2).unwrap();
    disk_b.write(0, &[0xbb; 512]).unwrap();

    // Host A's next write receives SCSI RESERVATION CONFLICT -> Fail::Fenced!
    assert!(matches!(
        disk_a.write(0, &[0xcc; 512]),
        Err(Fail::Fenced(_))
    ));

    // Host A reconnecting at stale epoch 1 sees holder key 2 > 1 -> Fail::Fenced!
    let mut disk_a_stale = Disk::open(&target_for("iqn.nl:host-a"), None).unwrap();
    assert!(matches!(disk_a_stale.fence(1), Err(Fail::Fenced(_))));

    // Disk contents remain Host B's data.
    assert_eq!(&state.lock().unwrap().blocks[..512], &[0xbb; 512]);
}

#[test]
fn iqn_and_target_name_validation() {
    for ok in [
        "iqn.2005-10.org.freenas.ctl:vms",
        "iqn.2026-12.io.github.getfelix:nl-worker-1",
        "iqn.1993-08.org.debian:01:abcdef",
        "iqn.2026-01.com.example",
        "eui.02004567A425678D",
        "naa.5001405a1b2c3d4e",
        "naa.6001405a1b2c3d4e5f60718293a4b5c6",
    ] {
        assert!(validate_target_name(ok).is_ok(), "should accept {ok}");
    }
    for bad in [
        "",
        "not-an-iqn",
        "iqn.x:y",
        "iqn.2026-00.org.example:vms",
        "iqn.2026-13.org.example:vms",
        "iqn.2026-1.org.example:vms",
        "iqn.2026-12.:vms",
        "iqn.2026-12.org.EXAMPLE:vms",
        "iqn.2026-12.-bad.org:vms",
        "iqn.2026-12.bad-.org:vms",
        "iqn.2026-12.org..example:vms",
        "iqn.2026-12.org.example:",
        "iqn.2026-12.org.example:BAD",
        "iqn.2026-12.org.example:has space",
        "iqn.2026-12.org.example:has\nnewline",
        "eui.1234",
        "eui.02004567A425678G",
        "naa.12345678",
        &format!("iqn.2026-12.org.example:{}", "a".repeat(220)),
    ] {
        assert!(validate_target_name(bad).is_err(), "should reject {bad:?}");
    }
    assert!(validate_iqn("iqn.2026-12.io.github.getfelix:nl-host1").is_ok());
    assert!(validate_iqn("eui.02004567A425678D").is_err());
    assert!(validate_portal_port(3260).is_ok());
    assert!(validate_portal_port(0).is_err());
}

#[test]
fn sign_in_debug_never_leaks_password() {
    let s = SignIn {
        user: "nl-chap".to_owned(),
        password: b"super-secret-chap-password".to_vec(),
    };
    let dbg = format!("{s:?}");
    assert!(dbg.contains("nl-chap"), "{dbg}");
    assert!(!dbg.contains("super-secret"), "{dbg}");
}
