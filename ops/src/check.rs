//! Whether to act on one request (nl-ops.md, O1 to O3): this machine, this
//! boot, a deadline neither passed nor too far ahead, admission's accept,
//! and not already acted on.

use std::fmt;

use crate::request::{BootId, Request};

/// The furthest ahead a deadline may be when the request is read (O3).
/// Mission control's requests carry 300 s.
pub const MAX_AHEAD_S: u64 = 900;

/// Who `nl-ops` is: its machine and its boot.
#[derive(Clone, Debug)]
pub struct Me {
    pub machine: String,
    pub boot: BootId,
}

/// Admission's answer, as read from its output, with the whole request it
/// answers. An id alone would not do: the sender picks it, so someone
/// accepted to reboot one machine could send that id again in a request to
/// power off another.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    pub request: Request,
    pub accepted: bool,
}

/// Why a request is not acted on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Skip {
    /// For another machine. Not logged: every machine reads the stream.
    OtherMachine,
    /// For another boot of this machine.
    OtherBoot,
    /// Its deadline has passed.
    PastDeadline,
    /// Its deadline is more than [`MAX_AHEAD_S`] ahead.
    TooFarAhead,
    /// No admission answer for this very request.
    NoAnswer,
    /// Admission refused it.
    Refused,
    /// Already acted on this boot.
    AlreadyActed,
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Skip::OtherMachine => "for another machine",
            Skip::OtherBoot => "for another boot",
            Skip::PastDeadline => "past its deadline",
            Skip::TooFarAhead => "deadline too far ahead",
            Skip::NoAnswer => "no admission answer",
            Skip::Refused => "refused by admission",
            Skip::AlreadyActed => "already acted on",
        })
    }
}

/// Decides on `request` read at `now` (Unix seconds), given admission's
/// `answer` for it, if any, and whether the journal already `acted` on it.
/// The checks run in this order, so the reason is the first that fails.
pub fn decide(
    me: &Me,
    request: &Request,
    answer: Option<&Answer>,
    acted: bool,
    now: u64,
) -> Result<(), Skip> {
    if request.machine != me.machine {
        return Err(Skip::OtherMachine);
    }
    if request.boot != me.boot {
        return Err(Skip::OtherBoot);
    }
    if now > request.deadline {
        return Err(Skip::PastDeadline);
    }
    if request.deadline.saturating_sub(now) > MAX_AHEAD_S {
        return Err(Skip::TooFarAhead);
    }
    match answer {
        Some(a) if a.request == *request => {
            if !a.accepted {
                return Err(Skip::Refused);
            }
        }
        _ => return Err(Skip::NoAnswer),
    }
    if acted {
        return Err(Skip::AlreadyActed);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
