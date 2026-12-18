use super::*;

#[test]
fn only_the_test_prefix_gets_an_address() {
    assert_eq!(address_for("52:54:00:4e:4c:0b\n"), Some([10, 77, 0, 11]));
    assert_eq!(address_for("52:54:00:4e:4c:fe"), Some([10, 77, 0, 254]));
    assert_eq!(address_for("52:54:00:4e:4c:02"), Some([10, 77, 0, 2]));
    // The host, the network and broadcast are not machines.
    assert_eq!(address_for("52:54:00:4e:4c:01"), None);
    assert_eq!(address_for("52:54:00:4e:4c:00"), None);
    assert_eq!(address_for("52:54:00:4e:4c:ff"), None);
    // qemu's own default MAC, another prefix, and malformed ones.
    assert_eq!(address_for("52:54:00:12:34:56"), None);
    assert_eq!(address_for("00:00:00:00:00:00"), None);
    assert_eq!(address_for("52:54:00:4e:4c:0B"), None);
    assert_eq!(address_for("52:54:00:4e:4c:b"), None);
    assert_eq!(address_for("52:54:00:4e:4c:0b0"), None);
    assert_eq!(address_for("52:54:00:4e:4c:+b"), None);
    assert_eq!(address_for(""), None);
}

#[test]
fn link_up_changes_only_the_up_flag() {
    let m = link_up(3, 7);
    assert_eq!(m.len(), 32);
    assert_eq!(m[..4], 32_u32.to_ne_bytes());
    assert_eq!(m[4..6], RTM_NEWLINK.to_ne_bytes());
    assert_eq!(m[6..8], (NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    assert_eq!(m[8..12], 7_u32.to_ne_bytes());
    // AF_UNSPEC and no device type, so only the index picks the link.
    assert_eq!(m[16..20], [0; 4]);
    assert_eq!(m[20..24], 3_i32.to_ne_bytes());
    assert_eq!(m[24..28], IFF_UP.to_ne_bytes());
    assert_eq!(m[28..32], IFF_UP.to_ne_bytes());
}

#[test]
fn add_address_names_one_ipv4_address_twice() {
    let m = add_address(3, [10, 77, 0, 11], 8);
    assert_eq!(m.len(), 40);
    assert_eq!(m[..4], 40_u32.to_ne_bytes());
    assert_eq!(m[4..6], RTM_NEWADDR.to_ne_bytes());
    assert_eq!(
        m[6..8],
        (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL).to_ne_bytes()
    );
    assert_eq!(m[8..12], 8_u32.to_ne_bytes());
    assert_eq!(m[16..20], [AF_INET, 24, 0, 0]);
    assert_eq!(m[20..24], 3_u32.to_ne_bytes());
    assert_eq!(m[24..26], 8_u16.to_ne_bytes());
    assert_eq!(m[26..28], IFA_LOCAL.to_ne_bytes());
    assert_eq!(m[28..32], [10, 77, 0, 11]);
    assert_eq!(m[32..34], 8_u16.to_ne_bytes());
    assert_eq!(m[34..36], IFA_ADDRESS.to_ne_bytes());
    assert_eq!(m[36..40], [10, 77, 0, 11]);
}
