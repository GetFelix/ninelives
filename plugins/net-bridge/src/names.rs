//! Names, VLANs and MACs (guest-network.md, "Devices").

use std::fmt;

/// An 802.1Q VLAN id a guest may use: 1 to 4094.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vlan(u16);

impl Vlan {
    pub fn new(id: u16) -> Option<Self> {
        (1..=4094).contains(&id).then_some(Self(id))
    }

    pub fn id(self) -> u16 {
        self.0
    }

    /// The VLAN's bridge, `nlb<vlan>`.
    pub fn bridge(self) -> String {
        format!("nlb{}", self.0)
    }

    /// The VLAN's 802.1Q interface on the uplink NIC, `nlu<vlan>`.
    pub fn uplink(self) -> String {
        format!("nlu{}", self.0)
    }

    /// The guest DHCP responder's tap on the VLAN, `nld<vlan>`.
    pub fn responder(self) -> String {
        format!("nld{}", self.0)
    }
}

impl fmt::Display for Vlan {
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
        let v = Vlan::new(4094).unwrap();
        for name in [v.bridge(), v.uplink(), v.responder(), guest_port(u64::MAX)] {
            assert!(name.len() <= IFNAMSIZ, "{name}");
        }
        assert_eq!(guest_port(1), "nlt000000000001");
        assert!(is_guest_port(&guest_port(0x1234_5678_9abc)));
        assert!(!is_guest_port("nlt12345678"));
        assert!(!is_guest_port("nld120"));
        assert_eq!((Vlan::new(0), Vlan::new(4095)), (None, None));
        assert_eq!(v.bridge(), "nlb4094");
    }

    #[test]
    fn macs() {
        assert!(Mac::new([0; 6]).is_none());
        assert!(Mac::new([1, 0, 0x5e, 0, 0, 1]).is_none());
        let m = Mac::new([0x52, 0x54, 0, 0xab, 0, 1]).unwrap();
        assert_eq!(m.to_string(), "52:54:00:ab:00:01");
    }
}
