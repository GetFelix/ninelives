//! The request FIFO, `/run/ninelives/init/request` (init.md, "Signals and
//! requests"): one byte, `r` to reboot or `p` to power off, and anything
//! else ignored. Only the init and `nl-stop`, which has no members in
//! production, can write it.

use crate::machine::StopKind;

/// Bytes read from the FIFO per read, and reads per wakeup, so a writer
/// cannot hold the loop (I14). What is left is read at the next wakeup.
pub(crate) const READ_BYTES: usize = 64;
pub(crate) const MAX_READS: usize = 4;

/// What one wakeup's bytes ask for. Several requests ask for the stop once,
/// and a power-off wins over a reboot, as it does during a stop: it is the
/// more conservative of the two.
pub(crate) fn meaning(bytes: &[u8]) -> Option<StopKind> {
    if bytes.contains(&b'p') {
        Some(StopKind::PowerOff)
    } else if bytes.contains(&b'r') {
        Some(StopKind::Reboot)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r_reboots_p_powers_off_and_the_rest_is_ignored() {
        assert_eq!(meaning(b"r"), Some(StopKind::Reboot));
        assert_eq!(meaning(b"p"), Some(StopKind::PowerOff));
        assert_eq!(meaning(b"r\n"), Some(StopKind::Reboot));
        assert_eq!(meaning(b""), None);
        assert_eq!(meaning(b"R"), None);
        assert_eq!(meaning(b"reboot"), Some(StopKind::Reboot));
        assert_eq!(meaning(b"\0x\n"), None);
    }

    #[test]
    fn a_power_off_wins_over_a_reboot() {
        assert_eq!(meaning(b"rp"), Some(StopKind::PowerOff));
        assert_eq!(meaning(b"pr"), Some(StopKind::PowerOff));
    }
}
