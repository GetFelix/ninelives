//! The power button (init.md, "Signals and stop requests"): which input
//! devices PID 1 watches, and which of their events count as a press.
//!
//! The platform's power button is an ACPI button on both x86_64 and aarch64,
//! reported as an input device. PID 1 opens each `/dev/input/event*` that
//! reports `KEY_POWER` in boot step 8, while it is still root, and reads
//! fixed-size `struct input_event` records from it in the event loop.

/// `EV_KEY` from `linux/input-event-codes.h`.
pub(crate) const EV_KEY: u16 = 0x01;
/// `KEY_POWER` from `linux/input-event-codes.h`.
pub(crate) const KEY_POWER: u16 = 116;
/// Bytes in the `EVIOCGBIT(EV_KEY)` bitmap: `KEY_MAX` (0x2ff) / 8 + 1.
pub(crate) const KEY_BITS_LEN: usize = 96;
/// `KEY_POWER`'s byte and bit in that bitmap: 116 = 14 * 8 + 4.
const KEY_POWER_BYTE: usize = 14;
const KEY_POWER_MASK: u8 = 1 << 4;
/// `value` of a key event: 0 release, 1 press, 2 autorepeat.
const PRESS: i32 = 1;
/// The most input devices watched. A machine has one or two power buttons;
/// the bound keeps a device flood from growing the poll set.
pub(crate) const MAX_DEVICES: usize = 8;
/// The bytes after the time in `struct input_event`: `type` (u16), `code`
/// (u16) and `value` (s32). The time before them is 16 bytes with a 64-bit
/// `time_t` and 8 with a 32-bit one, so a record is read from its end.
const TAIL: usize = 8;

/// Whether an `EVIOCGBIT(EV_KEY)` bitmap has `KEY_POWER`.
pub(crate) fn reports_key_power(bits: &[u8; KEY_BITS_LEN]) -> bool {
    bits.get(KEY_POWER_BYTE)
        .is_some_and(|byte| byte & KEY_POWER_MASK != 0)
}

/// How many `KEY_POWER` presses a read holds. `record_size` is
/// `size_of::<struct input_event>()` on the target. evdev returns whole
/// records only; a trailing partial one, or a record size too small to hold
/// the fields, is ignored rather than guessed at.
pub(crate) fn presses(buf: &[u8], record_size: usize) -> usize {
    if record_size < TAIL {
        return 0;
    }
    buf.chunks_exact(record_size)
        .filter(|record| is_press(record))
        .count()
}

fn is_press(record: &[u8]) -> bool {
    let start = record.len().saturating_sub(TAIL);
    let Some(&[t0, t1, c0, c1, v0, v1, v2, v3]) = record.get(start..) else {
        return false;
    };
    u16::from_ne_bytes([t0, t1]) == EV_KEY
        && u16::from_ne_bytes([c0, c1]) == KEY_POWER
        && i32::from_ne_bytes([v0, v1, v2, v3]) == PRESS
}

#[cfg(test)]
mod tests;
