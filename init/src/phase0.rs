//! Phase 0 (init.md, "Boot, as root" step 10): the `once` services that run
//! in early boot, before the drop, of which there is one, the firewall's
//! loader. PID 1 sends its launcher a `start` with the scope, waits up to
//! `DEADLINE` for the loader to exit 0, and treats anything else as an
//! emergency, because a machine without its packet filter must run nothing.
//!
//! Pure: which scope, and what each event from the service's launcher
//! means. `linux` runs it.

use std::time::Duration;

use crate::config::{Config, Service};
use crate::firewall::Scope;
use crate::machine::Failure;
use crate::select::RoleFile;
use crate::service::{Event, Exit};

/// How long a phase 0 service may take, from its `start` to its exit.
pub(crate) const DEADLINE: Duration = Duration::from_secs(30);

/// The config's phase 0 services, in its order.
pub(crate) fn services(config: &Config) -> impl Iterator<Item = (usize, &Service)> {
    config
        .services
        .iter()
        .enumerate()
        .filter(|(_, s)| s.phase == 0)
}

/// The scope the firewall is loaded for (firewall.md, "First boot"): the
/// role read and checked from `$DATA/join/role`, or `first-boot` when there
/// is none, or the role the image's config fixes. Without a valid role no
/// role-gated service starts and the join does not run again, and without
/// the data partition only time and network do, so the first-boot ruleset,
/// which covers every service, is the one that still covers whatever runs.
/// On a fixed-role machine every service is for that role, so its ruleset
/// is the same either way.
pub(crate) fn scope(role: Option<RoleFile>) -> Scope {
    match role {
        Some(RoleFile::Read(Ok(role)) | RoleFile::Fixed(role)) => Scope::Role(role),
        _ => Scope::FirstBoot,
    }
}

/// How a phase 0 service failed: the boot's emergency, and its exit code
/// or signal when it ran and exited badly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ended {
    pub(crate) failure: Failure,
    pub(crate) code: Option<i32>,
    pub(crate) signal: Option<u32>,
}

impl From<Failure> for Ended {
    fn from(failure: Failure) -> Ended {
        Ended {
            failure,
            code: None,
            signal: None,
        }
    }
}

/// What one service event means for phase 0: `None` while it runs, then
/// its exit 0 or how it failed, which makes the boot an emergency.
pub(crate) fn heard(event: Event) -> Option<Result<(), Ended>> {
    let failure = |step, errno| Failure { step, errno };
    Some(Err(match event {
        Event::Exited(Exit::Code(0)) => return Some(Ok(())),
        Event::Exited(Exit::Code(code)) => Ended {
            code: Some(code),
            ..failure("phase 0 exited non-zero", 0).into()
        },
        Event::Exited(Exit::Signal(signal)) => Ended {
            signal: u32::try_from(signal).ok(),
            ..failure("phase 0 killed by a signal", 0).into()
        },
        Event::SetupFailed { step, errno } => failure(step.as_str(), errno).into(),
        Event::LauncherLost => failure("phase 0 launcher lost", 0).into(),
        Event::Ready
        | Event::Emptied { .. }
        | Event::Stop
        | Event::Kill
        | Event::Retire
        | Event::Restart
        | Event::Tick => {
            return None;
        }
    }))
}

/// The failure when a phase 0 service has no launcher to start it.
pub(crate) const NO_LAUNCHER: Failure = Failure {
    step: "phase 0 has no launcher",
    errno: 0,
};

/// The failure when it did not exit within `DEADLINE`.
pub(crate) const TIMED_OUT: Failure = Failure {
    step: "phase 0 timed out",
    errno: 0,
};

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
