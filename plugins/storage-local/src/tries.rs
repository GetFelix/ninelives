//! The rule on room for copies made for a try (0035): such a copy is
//! promised no room, so whoever looks at the free room ends it before the
//! volumes that were promised theirs can miss it. Pure: the caller looks,
//! asks [`look`] what to do, does it, and looks again.
//!
//! What it rests on: with every try gone, each block a volume holds is its
//! own again, and the promises to all volumes fit the disk by 0021's rule.
//! So the only question is whether the room comes back in time.

use std::fmt;
use std::time::Duration;

use crate::id::VolumeId;

/// How often the free room is looked at while there is a try.
pub const LOOK: Duration = Duration::from_millis(100);
/// No copy is made for a try if the last look was longer ago: whatever looks is
/// dead or stuck then, and the copy would take the room of others.
pub const STALE: Duration = Duration::from_secs(1);

/// The lowest line, however slow the disk is.
pub const LEAST_LINE: u64 = 2 << 30;

/// How long the room of one piece of a file takes to come back, measured in
/// docs/experiments/copy-without-room.
pub const PER_PIECE: Duration = Duration::from_micros(160);

/// A volume in more pieces than this is not copied for a try: its room would
/// take more than about 3 s to come back.
pub const MAX_PIECES: u64 = 20_000;

/// One copy made for a try, with all its volumes on this machine. It ends
/// whole: an app with one of its disks gone is of no use to anybody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Try {
    /// The copy's name, as its volumes' records have it.
    pub copy: VolumeId,
    /// When it ends by itself, in seconds since 1970.
    pub ends: u64,
    /// Each volume and the pieces its file is in now, which writes add to.
    pub volumes: Vec<(VolumeId, u64)>,
}

impl Try {
    fn pieces(&self) -> u64 {
        self.volumes
            .iter()
            .fold(0, |sum, (_, pieces)| sum.saturating_add(*pieces))
    }
}

/// Why a copy ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Its time is over.
    Time,
    /// The machine needs the room.
    Room,
}

/// What to do after one look.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    /// End these, all their volumes. If there is one, look again as soon as
    /// it is done and not at the next [`LOOK`]: more may have to go.
    pub end: Vec<(VolumeId, Why)>,
    /// Pause these and tell their owners. Those already paused are in it too.
    pub pause: Vec<VolumeId>,
}

/// Why a copy can't be made, or can't go on after a pause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum No {
    /// A volume in more than [`MAX_PIECES`] pieces.
    Pieces { volume: VolumeId, pieces: u64 },
    /// Less free than [`needed`].
    Room { need: u64, free: u64 },
}

impl fmt::Display for No {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pieces { volume, pieces } => write!(
                f,
                "{volume} is in {pieces} pieces, and a copy for a try can have {MAX_PIECES}"
            ),
            Self::Room { need, free } => {
                write!(f, "no room: a try needs {need} bytes free, {free} are")
            }
        }
    }
}

impl std::error::Error for No {}

/// The line: what the disk can write, at `rate` bytes a second, until the
/// next look and then until the room of every try is back, one after the
/// other. At least [`LEAST_LINE`].
pub fn line(tries: &[Try], rate: u64) -> u64 {
    let pieces = tries
        .iter()
        .fold(0u64, |sum, t| sum.saturating_add(t.pieces()));
    let micros = LOOK
        .as_micros()
        .saturating_add(PER_PIECE.as_micros().saturating_mul(u128::from(pieces)));
    let bytes = u128::from(rate).saturating_mul(micros).div_ceil(1_000_000);
    u64::try_from(bytes).unwrap_or(u64::MAX).max(LEAST_LINE)
}

/// What has to be free to make a copy, or to let a paused one go on: three
/// times the line. Under twice it a copy is paused, so with less it would
/// stop a moment later.
pub fn needed(tries: &[Try], rate: u64) -> u64 {
    line(tries, rate).saturating_mul(3)
}

/// Whether these tries may run beside each other with `free` bytes free: the
/// ones there are, and the one that is to be made or to go on.
pub fn may_run(tries: &[Try], new: &Try, free: u64, rate: u64) -> Result<(), No> {
    if let Some((volume, pieces)) = new.volumes.iter().find(|(_, p)| *p > MAX_PIECES) {
        return Err(No::Pieces {
            volume: volume.clone(),
            pieces: *pieces,
        });
    }
    let mut all: Vec<Try> = tries
        .iter()
        .filter(|t| t.copy != new.copy)
        .cloned()
        .collect();
    all.push(new.clone());
    let need = needed(&all, rate);
    if free < need {
        return Err(No::Room { need, free });
    }
    Ok(())
}

/// One look: what becomes of the tries with `free` bytes free at `now`.
///
/// A try whose time is over ends. Under the line the one with the least time
/// left ends too, and the next look says whether that was enough: two copies
/// of one volume share its old blocks, so the first to go may give back
/// little. Under twice the line all that are left are paused.
pub fn look(tries: &[Try], free: u64, now: u64, rate: u64) -> Verdict {
    let line = line(tries, rate);
    let mut end: Vec<(VolumeId, Why)> = tries
        .iter()
        .filter(|t| t.ends <= now)
        .map(|t| (t.copy.clone(), Why::Time))
        .collect();
    if free < line
        && let Some(first) = tries
            .iter()
            .filter(|t| t.ends > now)
            .min_by(|a, b| (a.ends, a.copy.as_str()).cmp(&(b.ends, b.copy.as_str())))
    {
        end.push((first.copy.clone(), Why::Room));
    }
    let pause = if free < line.saturating_mul(2) {
        tries
            .iter()
            .map(|t| t.copy.clone())
            .filter(|copy| !end.iter().any(|(gone, _)| gone == copy))
            .collect()
    } else {
        Vec::new()
    };
    Verdict { end, pause }
}

#[cfg(test)]
mod tests;
