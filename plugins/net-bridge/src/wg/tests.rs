#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const FAMILY: u16 = 0x1f;

fn machine(n: u8) -> Machine {
    Machine {
        key: Key([n; 32]),
        address: Ipv4Addr::new(10, 9, 0, n),
    }
}

/// The value of the attribute at `path` under a message's own.
fn at<'a>(msg: &'a [u8], path: &[u16]) -> &'a [u8] {
    let mut value = &msg[20..];
    for kind in path {
        value = attrs(value).iter().find(|(k, _)| k == kind).unwrap().1;
    }
    value
}

#[test]
fn a_machine_is_inside_where_its_key_says() {
    let mut key = Key([0; 32]);
    key.0[..9].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(key.inside().to_string(), "fe80::102:304:506:708");
    assert_eq!(format!("{key:?}"), "01020304…");
}

#[test]
fn its_own_key_port_and_mark() {
    let m = set_own(3, FAMILY, "nlw0", &[9; 32]);
    assert_eq!(m[4..6], FAMILY.to_ne_bytes());
    assert_eq!(m[16..20], [WG_CMD_SET_DEVICE, 1, 0, 0]);
    assert_eq!(at(&m, &[WGDEVICE_A_IFNAME]), b"nlw0\0");
    assert_eq!(at(&m, &[WGDEVICE_A_PRIVATE_KEY]), [9; 32]);
    assert_eq!(at(&m, &[WGDEVICE_A_LISTEN_PORT]), 51820u16.to_ne_bytes());
    assert_eq!(at(&m, &[WGDEVICE_A_FWMARK]), 0x4e4cu32.to_ne_bytes());
}

/// The kernel would take a machine that may send from any address, or from
/// another's.
#[test]
fn a_machine_sends_from_its_own_place_alone() {
    let m = add(3, FAMILY, "nlw0", &[machine(2)]);
    let peer = |kind| at(&m, &[WGDEVICE_A_PEERS, 0, kind]);
    assert_eq!(peer(WGPEER_A_PUBLIC_KEY), [2; 32]);
    assert_eq!(
        peer(WGPEER_A_FLAGS),
        WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes()
    );
    let endpoint = peer(WGPEER_A_ENDPOINT);
    assert_eq!(endpoint.len(), 16);
    assert_eq!(endpoint[2..8], [0xca, 0x6c, 10, 9, 0, 2]);
    let ips = attrs(peer(WGPEER_A_ALLOWEDIPS));
    assert_eq!(ips.len(), 1);
    let ip = |kind| at(&m, &[WGDEVICE_A_PEERS, 0, WGPEER_A_ALLOWEDIPS, 0, kind]);
    assert_eq!(ip(WGALLOWEDIP_A_FAMILY), 10u16.to_ne_bytes());
    assert_eq!(ip(WGALLOWEDIP_A_IPADDR), machine(2).key.inside().octets());
    assert_eq!(ip(WGALLOWEDIP_A_CIDR_MASK), [128]);

    let m = remove(3, FAMILY, "nlw0", &[Key([2; 32])]);
    let flags = at(&m, &[WGDEVICE_A_PEERS, 0, WGPEER_A_FLAGS]);
    assert_eq!(flags, WGPEER_F_REMOVE_ME.to_ne_bytes());
}

/// An attribute's length has two bytes.
#[test]
fn as_many_as_fit_in_a_message() {
    let most = vec![machine(2); PER_MESSAGE];
    let m = add(3, FAMILY, "nlw0", &most);
    assert!(m.len() < usize::from(u16::MAX), "{}", m.len());
    assert_eq!(attrs(at(&m, &[WGDEVICE_A_PEERS])).len(), PER_MESSAGE);
}

#[test]
fn a_device_in_more_than_one_answer() {
    let peers = |list: &[Machine]| {
        let mut m = Message::new(FAMILY, 0, 1)
            .genl(0, 1)
            .attr(WGDEVICE_A_PUBLIC_KEY, &[1; 32])
            .begin(WGDEVICE_A_PEERS);
        for machine in list {
            m = m.begin(0).attr(WGPEER_A_PUBLIC_KEY, &machine.key.0);
            if !machine.address.is_unspecified() {
                m = m.attr(WGPEER_A_ENDPOINT, &sockaddr(machine.address));
            }
            m = m.end();
        }
        m.end().finish()[16..].to_vec()
    };
    let mut rest = machine(3);
    rest.address = Ipv4Addr::UNSPECIFIED;
    let mut device = Device::default();
    device.read(&peers(&[machine(2), machine(3)])).unwrap();
    device.read(&peers(&[rest, machine(4)])).unwrap();
    assert_eq!(device.key, Some(Key([1; 32])));
    assert_eq!(device.machines, [machine(2), machine(3), machine(4)]);

    let short = Message::new(FAMILY, 0, 1)
        .genl(0, 1)
        .attr(WGDEVICE_A_PUBLIC_KEY, &[1; 31])
        .finish();
    assert!(Device::default().read(&short[16..]).is_err());
}

#[test]
fn the_family_is_found_by_name() {
    let m = find_family(1);
    assert_eq!(m[4..6], GENL_ID_CTRL.to_ne_bytes());
    assert_eq!(at(&m, &[CTRL_ATTR_FAMILY_NAME]), b"wireguard\0");
    let answer = Message::new(GENL_ID_CTRL, 0, 1)
        .genl(1, 2)
        .attr(CTRL_ATTR_FAMILY_ID, &FAMILY.to_ne_bytes())
        .finish();
    assert_eq!(family(&answer[16..]), Ok(FAMILY));
    assert!(family(&[]).is_err());
}
