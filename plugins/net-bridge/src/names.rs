//! Names, networks' numbers and MACs (guest-network.md, "Devices").

use std::fmt;

/// The first number that names a tunnel.
pub const FIRST_TUNNEL: u16 = 4096;

/// The largest IPv4 packet a guest sends into a tunnel: 1500, less 60 bytes
/// for WireGuard over IPv4 and 70 for VXLAN over IPv6 with the guest's Ethernet
/// header. Its network card and its lease say so.
pub const TUNNEL_MTU: u16 = 1370;

/// A guest network's number, the same on every machine: 1 to 4094 is its
/// 802.1Q VLAN, and from 4096 up it goes through the machines' tunnel and the
/// number is its VXLAN's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Network(u16);

impl Network {
    pub fn new(number: u16) -> Option<Self> {
        (number != 0 && number != 4095).then_some(Self(number))
    }

    pub fn number(self) -> u16 {
        self.0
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

    /// The network's bridge, `nlb<number>`.
    pub fn bridge(self) -> String {
        format!("nlb{}", self.0)
    }

    /// Its way to the other machines: `nlu<number>`, the VLAN's 802.1Q
    /// interface on the uplink NIC, or `nlx<number>`, a tunnel's VXLAN.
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
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// The longest interface name the kernel takes, without its NUL.
pub const IFNAMSIZ: usize = 15;

/// A guest port's name: `nlt` and the time since boot in microseconds, as
/// 12 hex digits, so it is never used twice in a boot, also when the helper
/// restarts. 12 digits last 8.9 years of uptime; past that the time wraps,
/// and a name still in use is refused by the kernel and the next
/// microsecond's taken.
pub fn guest_port(boot_micros: u64) -> String {
    format!("nlt{:012x}", boot_micros & 0xffff_ffff_ffff)
}

/// Whether `name` is a guest port's: the guest rules match on the prefix.
pub fn is_guest_port(name: &str) -> bool {
    name.len() == 15
        && name.starts_with("nlt")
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
        for name in [t.bridge(), t.uplink(), t.responder(), guest_port(u64::MAX)] {
            assert!(name.len() <= IFNAMSIZ, "{name}");
        }
        assert_eq!(guest_port(1), "nlt000000000001");
        assert!(is_guest_port(&guest_port(0x1234_5678_9abc)));
        assert!(!is_guest_port("nlt12345678"));
        assert!(!is_guest_port("nld120"));
        assert_eq!((Network::new(0), Network::new(4095)), (None, None));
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
    }
}
