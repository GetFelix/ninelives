//! Inter-compute VLAN reachability probe frames and observation reports
//! (volumes-and-networks.md, #582):
//!
//! Each compute machine's `nl-guest-dhcp` picks a 16-byte random token once per
//! boot and periodically broadcasts a 60-byte local-use Ethernet frame
//! (EtherType `0x88b5`) carrying only that token on each active VLAN tap
//! (`1..=4094`). The fixed bridge rules (`bridge nl-guests`) forward `0x88b5`
//! strictly between `nld*` and `nlu*`, never to or from any guest port.
//!
//! Because the frame carries only a random per-boot token and a locally
//! administered unicast source MAC derived from that token, a passive listener
//! on the wire learns nothing about the host or cluster. Each machine publishes
//! its own token and the peer tokens it heard per VLAN to `inputs.guest-dhcp`,
//! and `ipam` correlates them into `heard/<network>` records.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::frame::BROADCAST_MAC;

/// IEEE 802.1 Local Experimental EtherType 1, set aside for local use.
pub const ETH_PROBE: u16 = 0x88b5;
/// Length of a machine's random per-boot probe token, in bytes (32 hex chars).
pub const TOKEN_LEN: usize = 16;
/// Minimum Ethernet frame payload + header (without FCS) so switches never drop
/// it as a runt.
pub const FRAME_LEN: usize = 60;
/// How often a machine sends a probe on each active VLAN (volumes-and-networks.md).
pub const PROBE_EVERY: Duration = Duration::from_secs(30);
/// How long a peer stays heard after its last probe (3 missed intervals).
pub const EXPIRE_AFTER: Duration = Duration::from_secs(90);
/// Stream in `system` where `nl-guest-dhcp` publishes what it heard (0019).
pub const STREAM: &str = "inputs.guest-dhcp";
/// Largest 802.1Q VLAN id. `0` is the LAN bridge (`nll0`) and `>= 4096` are
/// encrypted tunnel networks, neither of which crosses a tagged switch VLAN.
pub const MAX_VLAN_ID: u16 = 4094;

/// Whether `vlan` is an 802.1Q tagged VLAN that needs the switch check.
#[must_use]
pub const fn is_probe_vlan(vlan: u16) -> bool {
    vlan >= 1 && vlan <= MAX_VLAN_ID
}

/// Generates a 16-byte random per-boot token via the OS RNG (`RandomState`
/// calls `getrandom` directly, staying within `guest-dhcp`'s Landlock and
/// seccomp profiles with no extra dependency).
#[must_use]
pub fn random_token() -> [u8; TOKEN_LEN] {
    let hi = RandomState::new().build_hasher().finish().to_be_bytes();
    let lo = RandomState::new().build_hasher().finish().to_be_bytes();
    let mut out = [0u8; TOKEN_LEN];
    if let Some(slot) = out.get_mut(..8) {
        slot.copy_from_slice(&hi);
    }
    if let Some(slot) = out.get_mut(8..) {
        slot.copy_from_slice(&lo);
    }
    out
}

/// Locally administered, unicast source MAC derived from `token`, distinct from
/// guest MACs (`02:4e:…`) and distinct per machine and boot so switches do not
/// flap a shared MAC between ports.
#[must_use]
pub const fn probe_mac(token: [u8; TOKEN_LEN]) -> [u8; 6] {
    [0x02, b'p', token[0], token[1], token[2], token[3]]
}

/// Encodes a 60-byte broadcast `0x88b5` probe frame carrying `token`.
#[must_use]
pub fn encode(token: [u8; TOKEN_LEN]) -> [u8; FRAME_LEN] {
    let mut frame = [0u8; FRAME_LEN];
    let src = probe_mac(token);
    if let Some(slot) = frame.get_mut(0..6) {
        slot.copy_from_slice(&BROADCAST_MAC);
    }
    if let Some(slot) = frame.get_mut(6..12) {
        slot.copy_from_slice(&src);
    }
    if let Some(slot) = frame.get_mut(12..14) {
        slot.copy_from_slice(&ETH_PROBE.to_be_bytes());
    }
    if let Some(slot) = frame.get_mut(14..30) {
        slot.copy_from_slice(&token);
    }
    frame
}

/// Decodes a `0x88b5` probe frame, returning the sender's 16-byte token.
/// Rejects short frames, non-broadcast destinations, wrong EtherType, or source
/// MACs that do not match [`probe_mac`].
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<[u8; TOKEN_LEN]> {
    if bytes.len() < 30 {
        return None;
    }
    if bytes.get(0..6)? != BROADCAST_MAC {
        return None;
    }
    let ethertype = u16::from_be_bytes(bytes.get(12..14)?.try_into().ok()?);
    if ethertype != ETH_PROBE {
        return None;
    }
    let token: [u8; TOKEN_LEN] = bytes.get(14..30)?.try_into().ok()?;
    let expected_src = probe_mac(token);
    if bytes.get(6..12)? != expected_src {
        return None;
    }
    Some(token)
}

/// Formats `token` as 32 lowercase hex characters.
#[must_use]
pub fn token_hex(token: [u8; TOKEN_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(TOKEN_LEN.saturating_mul(2));
    for b in token {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(lo));
        }
    }
    out
}

/// What one compute machine publishes to `obs.guest-dhcp` for `ipam` to
/// correlate into per-network `heard/<network>` records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub format: u32,
    pub host: String,
    pub token: String,
    /// Active 802.1Q VLANs on this machine (`1..=4094`), each mapped to the
    /// sorted list of distinct peer tokens heard recently on that VLAN.
    pub vlans: BTreeMap<u16, Vec<String>>,
}

impl ProbeReport {
    /// Builds a format-1 report from `host`, this boot's `token`, and per-VLAN
    /// heard peer tokens.
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        token: [u8; TOKEN_LEN],
        vlans: BTreeMap<u16, Vec<[u8; TOKEN_LEN]>>,
    ) -> Self {
        let vlans = vlans
            .into_iter()
            .filter(|(vlan, _)| is_probe_vlan(*vlan))
            .map(|(vlan, peers)| {
                let mut hexes: Vec<String> = peers.into_iter().map(token_hex).collect();
                hexes.sort();
                hexes.dedup();
                (vlan, hexes)
            })
            .collect();
        Self {
            format: 1,
            host: host.into(),
            token: token_hex(token),
            vlans,
        }
    }

    /// Encodes the report as JSON bytes for Felix.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_frame_round_trips_and_rejects_malformed() {
        let tok = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let frame = encode(tok);
        assert_eq!(frame.len(), FRAME_LEN);
        assert_eq!(decode(&frame), Some(tok));
        assert_eq!(token_hex(tok), "0123456789abcdeffedcba9876543210");
        // Probe source MAC is unicast, locally administered, and not a guest `02:4e` MAC.
        let mac = probe_mac(tok);
        assert_eq!(mac[0] & 0x03, 0x02);
        assert_ne!(&mac[..2], &[0x02, 0x4e]);

        // Short frame rejected.
        assert_eq!(decode(&frame[..29]), None);
        // Wrong EtherType rejected.
        let mut wrong_type = frame;
        wrong_type[12] = 0x08;
        wrong_type[13] = 0x00;
        assert_eq!(decode(&wrong_type), None);
        // Non-broadcast destination rejected.
        let mut unicast = frame;
        unicast[0] = 0x02;
        assert_eq!(decode(&unicast), None);
        // Tampered source MAC rejected.
        let mut bad_src = frame;
        bad_src[11] ^= 0xff;
        assert_eq!(decode(&bad_src), None);
    }

    #[test]
    fn only_tagged_vlans_are_probed() {
        assert!(!is_probe_vlan(0));
        assert!(is_probe_vlan(1));
        assert!(is_probe_vlan(3000));
        assert!(is_probe_vlan(4094));
        assert!(!is_probe_vlan(4095));
        assert!(!is_probe_vlan(4096));
    }

    #[test]
    fn report_encodes_only_tagged_vlans_sorted_and_deduped() {
        let self_tok = [0x11; TOKEN_LEN];
        let a = [0xaa; TOKEN_LEN];
        let b = [0xbb; TOKEN_LEN];
        let mut vlans = BTreeMap::new();
        vlans.insert(0, vec![a]);
        vlans.insert(3000, vec![b, a, b]);
        vlans.insert(4096, vec![a]);
        let report = ProbeReport::new("worker-1", self_tok, vlans);
        assert_eq!(report.format, 1);
        assert_eq!(report.host, "worker-1");
        assert_eq!(report.vlans.len(), 1);
        assert_eq!(
            report.vlans.get(&3000).cloned().unwrap_or_default(),
            vec![token_hex(a), token_hex(b)]
        );
        let bytes = report.encode().unwrap_or_default();
        let decoded: ProbeReport = serde_json::from_slice(&bytes).unwrap_or_else(|_| ProbeReport {
            format: 0,
            host: String::new(),
            token: String::new(),
            vlans: BTreeMap::new(),
        });
        assert_eq!(decoded, report);
    }
}
