//! iocost on the root's disk (init.md, "Boot, as root", step 6): without
//! the controller `io.weight` does nothing, so the init enables it with
//! `io.cost.qos` at the cgroup root before it writes the limits. Which line
//! to write and what the record says live here, so they are tested; `linux`
//! finds the disk and writes it.

/// The step its record names.
pub(crate) const STEP: &str = "iocost";

/// The cgroup root's file, which the kernel has only at the real root.
pub(crate) const QOS: &str = "io.cost.qos";

/// The longest `dev` file read: `<major>:<minor>` and a newline.
pub(crate) const DEV_MAX: usize = 32;

/// What enabling it came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Enabled {
    /// PID 1 of a PID namespace, as the root tests run the init: the
    /// cgroup root it sees is not the machine's, and the disk is the
    /// host's, so it is left alone.
    Namespace,
    On,
}

impl Enabled {
    pub(crate) fn result(self) -> &'static str {
        match self {
            Enabled::Namespace => "not the machine's init",
            Enabled::On => "enabled",
        }
    }
}

/// The line for `io.cost.qos` from a disk's sysfs `dev` file
/// (`<major>:<minor>\n`), or `None` if the file is not that. Only the
/// controller is turned on; the kernel keeps its own model and QoS
/// defaults for the device.
pub(crate) fn qos_line(dev: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(dev).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let (major, minor) = text.split_once(':')?;
    let number = |s: &str| {
        (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u32>().ok())
            .flatten()
    };
    Some(format!("{}:{} enable=1", number(major)?, number(minor)?))
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
