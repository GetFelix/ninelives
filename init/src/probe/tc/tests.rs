use super::{
    EOPNOTSUPP, REQUESTS, RTM_NEWACTION, RTM_NEWQDISC, RTM_NEWTFILTER, ack_errno, problem, request,
};

fn ack(seq: u32, error: i32, extra: usize) -> Vec<u8> {
    let len = u32::try_from(36_usize.saturating_add(extra)).unwrap();
    let mut out = Vec::new();
    out.extend(len.to_ne_bytes());
    out.extend(2_u16.to_ne_bytes());
    out.extend(0x100_u16.to_ne_bytes());
    out.extend(seq.to_ne_bytes());
    out.extend(0_u32.to_ne_bytes());
    out.extend(error.to_ne_bytes());
    // The request's header, which the kernel echoes.
    out.extend([0_u8; 16]);
    out.extend(vec![0_u8; extra]);
    out
}

#[test]
fn a_qdisc_or_filter_request_is_a_tcmsg_on_the_loopback_root() {
    for kind in [RTM_NEWQDISC, RTM_NEWTFILTER] {
        let r = request(kind, 7);
        assert_eq!(r.len(), 36);
        assert_eq!(r[..4], 36_u32.to_ne_bytes());
        assert_eq!(r[4..6], kind.to_ne_bytes());
        // NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE
        assert_eq!(r[6..8], 0x605_u16.to_ne_bytes());
        assert_eq!(r[8..12], 7_u32.to_ne_bytes());
        assert_eq!(r[12..16], [0; 4]);
        // AF_UNSPEC, so rtnetlink looks for any family's handler.
        assert_eq!(r[16], 0);
        assert_eq!(r[20..24], 1_i32.to_ne_bytes());
        assert_eq!(r[28..32], u32::MAX.to_ne_bytes());
    }
}

#[test]
fn an_action_request_is_an_empty_tcamsg() {
    let r = request(RTM_NEWACTION, 3);
    assert_eq!(r.len(), 20);
    assert_eq!(r[..4], 20_u32.to_ne_bytes());
    assert_eq!(r[4..6], RTM_NEWACTION.to_ne_bytes());
    assert_eq!(r[16..], [0; 4]);
}

#[test]
fn the_three_requests_are_k10s() {
    let kinds: Vec<u16> = REQUESTS.iter().map(|(k, _)| *k).collect();
    assert_eq!(kinds, [36, 44, 48]);
}

#[test]
fn an_acknowledgement_gives_its_errno() {
    assert_eq!(ack_errno(&ack(5, -95, 0), 5), Ok(EOPNOTSUPP));
    assert_eq!(ack_errno(&ack(5, -1, 0), 5), Ok(1));
    assert_eq!(ack_errno(&ack(5, 0, 0), 5), Ok(0));
    // An extended acknowledgement's attributes follow; only the start counts.
    assert_eq!(ack_errno(&ack(5, -95, 12), 5), Ok(EOPNOTSUPP));
}

#[test]
fn anything_but_its_own_acknowledgement_is_an_error() {
    assert!(
        ack_errno(&ack(5, -95, 0), 6)
            .unwrap_err()
            .contains("request 5")
    );
    assert!(ack_errno(&[0; 10], 5).is_err());
    let mut other = ack(5, -95, 0);
    other[4..6].copy_from_slice(&36_u16.to_ne_bytes());
    assert!(ack_errno(&other, 5).unwrap_err().contains("type 36"));
    let mut long = ack(5, -95, 0);
    long[..4].copy_from_slice(&100_u32.to_ne_bytes());
    assert!(ack_errno(&long, 5).is_err());
    let mut short = ack(5, -95, 0);
    short[..4].copy_from_slice(&16_u32.to_ne_bytes());
    assert!(ack_errno(&short, 5).is_err());
}

#[test]
fn only_eopnotsupp_passes() {
    assert_eq!(problem("RTM_NEWQDISC", Ok(EOPNOTSUPP)), None);
    assert_eq!(
        problem("RTM_NEWQDISC", Ok(0)).unwrap(),
        "RTM_NEWQDISC was carried out"
    );
    assert!(
        problem("RTM_NEWTFILTER", Ok(1))
            .unwrap()
            .contains("errno 1")
    );
    assert!(
        problem("RTM_NEWACTION", Err("no reply".into()))
            .unwrap()
            .contains("no reply")
    );
}
