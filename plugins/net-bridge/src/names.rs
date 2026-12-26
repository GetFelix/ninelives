//! Names, networks' numbers and MACs (guest-network.md, "Devices").

use std::fmt;

/// The first number that names a tunnel.
pub const FIRST_TUNNEL: u16 = 4096;

/// The largest IPv4 packet a guest sends into a tunnel: 1500, less 60 bytes
/// for WireGuard over IPv4 and 70 for VXLAN over IPv6 with the guest's Ethernet
/// header. Its network card and its lease say so.
pub const TUNNEL_MTU: u16 = 1370;

/// The machines' own network, whose bridge the init makes when the image's
/// profile lets guests on it.
const LAN: u16 = 0;

/// A guest network's number, the same on every machine: 0 is the machines' own
/// network, 1 to 4094 is an 802.1Q VLAN, and from 4096 up it goes through the machines' tunnel and the
/// number is its VXLAN's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Network(u16);

impl Network {
    pub fn new(number: u16) -> Option<Self> {
        (number != 4095).then_some(Self(number))
    }

    pub fn number(self) -> u16 {
        self.0
    }

    pub fn is_lan(self) -> bool {
        self.0 == LAN
    }

    pub fn is_tunnel(self) -> bool {
        self.0 >= FIRST_TUNNEL
    }

    /// The largest IPv4 packet on it, where that isn't Ethernet's 1500.
    pub fn mtu(self) -> Option<u16> {
        self.is_tunnel().then_some(TUNNEL_MTU)
    }

    /// The tunnel an interface name is of, if it is one's way out.
    pub fn of_tunnel(name: &str) -> Option<Self> {
        let number = Self::new(name.strip_prefix("nlx")?.parse().ok()?)?;
        (number.is_tunnel() && number.uplink() == name).then_some(number)
    }

    /// The network that an interface is the bridge of.
    pub fn of_bridge(name: &str) -> Option<Self> {
        let number = ["nlb", "nll"].iter().find_map(|k| name.strip_prefix(k))?;
        let network = Self::new(number.parse().ok()?)?;
        (network.bridge() == name).then_some(network)
    }

    /// The network's bridge, `nlb<number>`, or `nll0` for the machines' own.
    pub fn bridge(self) -> String {
        let kind = if self.is_lan() { "nll" } else { "nlb" };
        format!("{kind}{}", self.0)
    }

    /// Its way to the other machines: `nlu<number>`, the VLAN's 802.1Q
    /// interface on the uplink NIC, or `nlx<number>`, a tunnel's VXLAN. The
    /// machines' own has none, since the machine's card is a port of its bridge.
    pub fn uplink(self) -> String {
        let kind = if self.is_tunnel() { "nlx" } else { "nlu" };
        format!("{kind}{}", self.0)
    }

    /// The guest DHCP responder's tap on the network, `nld<number>`.
    pub fn responder(self) -> String {
        format!("nld{}", self.0)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A guest NIC's MAC: unicast and not all zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mac([u8; 6]);

impl Mac {
    pub fn new(bytes: [u8; 6]) -> Option<Self> {
        let unicast = bytes[0] & 1 == 0;
        (unicast && bytes != [0; 6]).then_some(Self(bytes))
    }

    pub fn bytes(self) -> [u8; 6] {
        self.0
    }

    /// Whether it begins as vm-placement gives them out. A machine knows a
    /// guest on its own network by that (init's firewall, `MACS`).
    pub fn is_guests(self) -> bool {
        self.0.starts_with(&[0x02, 0x4e])
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// The longest interface name the kernel takes, without its NUL.
pub const IFNAMSIZ: usize = 15;

/// What a guest port's name on `network` begins with. The rules for the
/// machines' own network are others.
fn kind(network: Network) -> &'static str {
    if network.is_lan() { "nla" } else { "nlt" }
}

/// A guest port's name: `nlt`, or `nla` on the machines' own network, and the
/// time since boot in microseconds, as
/// 12 hex digits, so it is never used twice in a boot, also when the helper
/// restarts. 12 digits last 8.9 years of uptime; past that the time wraps,
/// and a name still in use is refused by the kernel and the next
/// microsecond's taken.
pub fn guest_port(network: Network, boot_micros: u64) -> String {
    format!("{}{:012x}", kind(network), boot_micros & 0xffff_ffff_ffff)
}

/// Whether `name` is a guest port's: the guest rules match on the prefix.
pub fn is_guest_port(name: &str) -> bool {
    name.len() == 15
        && (name.starts_with("nlt") || name.starts_with("nla"))
        && name
            .bytes()
            .skip(3)
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn names_fit_and_read_back() {
        let v = Network::new(4094).unwrap();
        let t = Network::new(u16::MAX).unwrap();
        for name in [
            t.bridge(),
            t.uplink(),
            t.responder(),
            guest_port(t, u64::MAX),
        ] {
            assert!(name.len() <= IFNAMSIZ, "{name}");
        }
        let lan = Network::new(0).unwrap();
        assert_eq!(guest_port(v, 1), "nlt000000000001");
        assert_eq!(guest_port(lan, 1), "nla000000000001");
        for network in [v, lan] {
            assert!(is_guest_port(&guest_port(network, 0x1234_5678_9abc)));
        }
        assert!(!is_guest_port("nlt12345678"));
        assert!(!is_guest_port("nld120"));
        assert_eq!(Network::new(4095), None);
        assert_eq!(
            (lan.bridge(), lan.responder()),
            ("nll0".into(), "nld0".into())
        );
        assert!(lan.is_lan() && !lan.is_tunnel() && !v.is_lan());
        assert_eq!(
            (v.bridge(), v.uplink()),
            ("nlb4094".into(), "nlu4094".into())
        );
        let t = Network::new(4096).unwrap();
        assert_eq!(
            (t.bridge(), t.uplink()),
            ("nlb4096".into(), "nlx4096".into())
        );
        assert!(t.is_tunnel() && !v.is_tunnel());
        assert_eq!(Network::of_tunnel("nlx4096"), Some(t));
        for network in [lan, v, t] {
            assert_eq!(Network::of_bridge(&network.bridge()), Some(network));
        }
        for other in ["nlb0", "nll1", "nll", "nlb01", "nlb4095", "nlu5", "br0"] {
            assert_eq!(Network::of_bridge(other), None, "{other}");
        }
        for other in [
            "nlx120", "nlx+4096", "nlx04096", "nlx", "nlx65536", "nlu4096",
        ] {
            assert_eq!(Network::of_tunnel(other), None, "{other}");
        }
    }

    #[test]
    fn macs() {
        assert!(Mac::new([0; 6]).is_none());
        assert!(Mac::new([1, 0, 0x5e, 0, 0, 1]).is_none());
        let m = Mac::new([0x52, 0x54, 0, 0xab, 0, 1]).unwrap();
        assert_eq!(m.to_string(), "52:54:00:ab:00:01");
        assert!(!m.is_guests());
        assert!(Mac::new([0x02, 0x4e, 0, 0, 0, 1]).unwrap().is_guests());
    }
}
