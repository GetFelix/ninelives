//! A/B root boot-trial hook and boot-health confirmation gate for PID 1 and
//! early/ready boot hooks (#8, #66, S13, S22).
//!
//! Pure state transitions live here alongside bounded, atomic file persistence
//! (`write temp -> fsync -> rename -> dir fsync`, zero `unsafe`, zero extra
//! dependencies).
//!
//! On each boot, [`begin_boot_trial`] decrements remaining trial attempts for a
//! `PendingTrial` slot before services start; on the final trial attempt it
//! preemptively arms `next_boot` back to the previous `Good` slot so a panic or
//! crash automatically recovers on reboot. Once `init` reaches
//! [`MachineState::Up`] with no unhealthy services, [`confirm_boot_trial`]
//! marks the trial slot `Good` and advances the persisted S13
//! `min_security_epoch` floor.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::record::MachineState;

/// Default trial boot budget before automatic fallback (#8).
#[cfg(test)]
pub(crate) const DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

/// Maximum serialized boot-trial state file size (4 KiB).
pub(crate) const MAX_STATE_BYTES: usize = 4096;

/// Maximum serialized `/run/ninelives/init/state.json` size read by `boot-slot confirm`.
pub(crate) const MAX_INIT_STATE_BYTES: usize = 64 * 1024;

/// A/B root partition slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    A,
    B,
}

impl Slot {
    pub(crate) const fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    fn parse(s: &str) -> Option<Slot> {
        match s {
            "a" => Some(Slot::A),
            "b" => Some(Slot::B),
            _ => None,
        }
    }
}

/// Persisted lifecycle state of one A/B slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotHealth {
    Empty,
    Good,
    PendingTrial(u8),
    Bad,
}

impl SlotHealth {
    fn encode(self) -> String {
        match self {
            SlotHealth::Empty => "empty".to_owned(),
            SlotHealth::Good => "good".to_owned(),
            SlotHealth::PendingTrial(rem) => format!("trial:{rem}"),
            SlotHealth::Bad => "bad".to_owned(),
        }
    }

    fn parse(s: &str) -> Option<SlotHealth> {
        if s == "empty" {
            Some(SlotHealth::Empty)
        } else if s == "good" {
            Some(SlotHealth::Good)
        } else if s == "bad" {
            Some(SlotHealth::Bad)
        } else if let Some(rest) = s.strip_prefix("trial:") {
            rest.parse::<u8>().ok().map(SlotHealth::PendingTrial)
        } else {
            None
        }
    }
}

/// Persisted A/B boot-trial state maintained atomically on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrialState {
    pub(crate) booted_slot: Slot,
    pub(crate) next_boot_slot: Slot,
    pub(crate) min_security_epoch: u64,
    pub(crate) boot_count: u64,
    pub(crate) slot_a_health: SlotHealth,
    pub(crate) slot_a_epoch: u64,
    pub(crate) slot_b_health: SlotHealth,
    pub(crate) slot_b_epoch: u64,
}

impl TrialState {
    pub(crate) fn health(&self, slot: Slot) -> SlotHealth {
        match slot {
            Slot::A => self.slot_a_health,
            Slot::B => self.slot_b_health,
        }
    }

    pub(crate) fn set_health(&mut self, slot: Slot, health: SlotHealth) {
        match slot {
            Slot::A => self.slot_a_health = health,
            Slot::B => self.slot_b_health = health,
        }
    }

    pub(crate) fn epoch(&self, slot: Slot) -> u64 {
        match slot {
            Slot::A => self.slot_a_epoch,
            Slot::B => self.slot_b_epoch,
        }
    }

    /// Encodes this state into deterministic `key=value` lines with a trailing
    /// integrity checksum line (`checksum=<hex>`).
    pub(crate) fn encode(&self) -> String {
        let body = format!(
            "v=1\nbooted={}\nnext={}\nmin_epoch={}\nboot_count={}\nslot_a={}\nslot_a_epoch={}\nslot_b={}\nslot_b_epoch={}\n",
            self.booted_slot.as_str(),
            self.next_boot_slot.as_str(),
            self.min_security_epoch,
            self.boot_count,
            self.slot_a_health.encode(),
            self.slot_a_epoch,
            self.slot_b_health.encode(),
            self.slot_b_epoch,
        );
        let csum = fnv1a_64(body.as_bytes());
        format!("{body}checksum={csum:016x}\n")
    }

    /// Parses and checksum-verifies an encoded `TrialState`.
    pub(crate) fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut body = String::new();
        let mut v: Option<u32> = None;
        let mut booted = None;
        let mut next = None;
        let mut min_epoch = None;
        let mut boot_count = None;
        let mut slot_a = None;
        let mut slot_a_epoch = None;
        let mut slot_b = None;
        let mut slot_b_epoch = None;
        let mut checksum: Option<u64> = None;

        for line in raw.lines() {
            if let Some(hex) = line.strip_prefix("checksum=") {
                checksum = u64::from_str_radix(hex, 16).ok();
                break;
            }
            body.push_str(line);
            body.push('\n');
            let Some((k, val)) = line.split_once('=') else {
                return Err("malformed line in boot-trial state");
            };
            match k {
                "v" => v = val.parse::<u32>().ok(),
                "booted" => booted = Slot::parse(val),
                "next" => next = Slot::parse(val),
                "min_epoch" => min_epoch = val.parse::<u64>().ok(),
                "boot_count" => boot_count = val.parse::<u64>().ok(),
                "slot_a" => slot_a = SlotHealth::parse(val),
                "slot_a_epoch" => slot_a_epoch = val.parse::<u64>().ok(),
                "slot_b" => slot_b = SlotHealth::parse(val),
                "slot_b_epoch" => slot_b_epoch = val.parse::<u64>().ok(),
                _ => return Err("unknown field in boot-trial state"),
            }
        }

        let Some(expected_csum) = checksum else {
            return Err("missing checksum in boot-trial state");
        };
        if fnv1a_64(body.as_bytes()) != expected_csum {
            return Err("boot-trial state checksum mismatch");
        }
        if v != Some(1) {
            return Err("unsupported boot-trial state version");
        }
        Ok(TrialState {
            booted_slot: booted.ok_or("missing booted slot")?,
            next_boot_slot: next.ok_or("missing next slot")?,
            min_security_epoch: min_epoch.ok_or("missing min_epoch")?,
            boot_count: boot_count.ok_or("missing boot_count")?,
            slot_a_health: slot_a.ok_or("missing slot_a")?,
            slot_a_epoch: slot_a_epoch.ok_or("missing slot_a_epoch")?,
            slot_b_health: slot_b.ok_or("missing slot_b")?,
            slot_b_epoch: slot_b_epoch.ok_or("missing slot_b_epoch")?,
        })
    }
}

/// Decision made on boot entry before starting services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootTrialDecision {
    Normal {
        booted: Slot,
    },
    Trial {
        booted: Slot,
        remaining_attempts: u8,
        next_boot: Slot,
    },
    AutoRolledBack {
        failed: Slot,
        active: Slot,
    },
    FallbackRequired {
        failed: Slot,
        fallback: Slot,
    },
}

/// Result of confirming a healthy boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmResult {
    pub(crate) confirmed_slot: Slot,
    pub(crate) previous_min_epoch: u64,
    pub(crate) new_min_epoch: u64,
}

/// Outcome of inspecting `init`'s machine & service health prior to boot confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HealthVerdict {
    Healthy,
    Unhealthy(&'static str),
}

/// Evaluates whether `init`'s current machine state and service states are healthy
/// enough to confirm an A/B trial boot.
pub(crate) fn evaluate_health(machine: MachineState, services: &[(&str, &str)]) -> HealthVerdict {
    if machine != MachineState::Up {
        return HealthVerdict::Unhealthy("machine state is not up");
    }
    for &(_, state) in services {
        if matches!(
            state,
            "failed" | "crash-looping" | "stuck" | "launcher-lost" | "emergency"
        ) {
            return HealthVerdict::Unhealthy("one or more services are unhealthy");
        }
    }
    HealthVerdict::Healthy
}

/// Parses the `state.json` emitted by [`crate::state::Snapshot`] without external
/// JSON crates and evaluates whether the machine is healthy for boot confirmation.
pub(crate) fn parse_init_state_health(bytes: &[u8]) -> HealthVerdict {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return HealthVerdict::Unhealthy("state.json is not valid UTF-8");
    };
    if !text.contains("\"machine\":\"up\"") {
        return HealthVerdict::Unhealthy("machine state is not up");
    }
    for bad in [
        ":\"failed\"",
        ":\"crash-looping\"",
        ":\"stuck\"",
        ":\"launcher-lost\"",
        ":\"emergency\"",
    ] {
        if text.contains(bad) {
            return HealthVerdict::Unhealthy("one or more services are unhealthy");
        }
    }
    HealthVerdict::Healthy
}

/// Pure boot-entry state transition for A/B trial counting and automatic fallback.
pub(crate) fn begin_boot_trial(state: &mut TrialState) -> Result<BootTrialDecision, &'static str> {
    let selected = state.next_boot_slot;
    let other = selected.other();
    state.booted_slot = selected;
    state.boot_count = state.boot_count.saturating_add(1);

    if state.health(selected) == SlotHealth::Good
        && state.health(other) == SlotHealth::PendingTrial(0)
    {
        state.set_health(other, SlotHealth::Bad);
        state.next_boot_slot = selected;
        return Ok(BootTrialDecision::AutoRolledBack {
            failed: other,
            active: selected,
        });
    }

    match state.health(selected) {
        SlotHealth::Good => Ok(BootTrialDecision::Normal { booted: selected }),
        SlotHealth::PendingTrial(rem @ 2..=u8::MAX) => {
            let next_rem = rem.saturating_sub(1);
            state.set_health(selected, SlotHealth::PendingTrial(next_rem));
            state.next_boot_slot = selected;
            Ok(BootTrialDecision::Trial {
                booted: selected,
                remaining_attempts: next_rem,
                next_boot: selected,
            })
        }
        SlotHealth::PendingTrial(1) => {
            state.set_health(selected, SlotHealth::PendingTrial(0));
            let fallback = if state.health(other) == SlotHealth::Good
                && state.epoch(other) >= state.min_security_epoch
            {
                other
            } else {
                selected
            };
            state.next_boot_slot = fallback;
            Ok(BootTrialDecision::Trial {
                booted: selected,
                remaining_attempts: 0,
                next_boot: fallback,
            })
        }
        SlotHealth::PendingTrial(0) | SlotHealth::Bad => {
            if state.health(other) != SlotHealth::Good {
                return Err("no Good fallback slot available");
            }
            if state.epoch(other) < state.min_security_epoch {
                return Err("fallback slot below S13 minimum security epoch");
            }
            state.set_health(selected, SlotHealth::Bad);
            state.next_boot_slot = other;
            Ok(BootTrialDecision::FallbackRequired {
                failed: selected,
                fallback: other,
            })
        }
        SlotHealth::Empty => Err("cannot boot into Empty slot"),
    }
}

/// Pure boot-confirmation transition: requires [`HealthVerdict::Healthy`], marks
/// the booted slot `Good`, locks `next_boot_slot` to it, and advances the S13
/// `min_security_epoch` floor.
pub(crate) fn confirm_boot_trial(
    state: &mut TrialState,
    health: HealthVerdict,
) -> Result<ConfirmResult, &'static str> {
    if let HealthVerdict::Unhealthy(reason) = health {
        return Err(reason);
    }
    let booted = state.booted_slot;
    match state.health(booted) {
        SlotHealth::Good | SlotHealth::PendingTrial(_) => {}
        SlotHealth::Bad => return Err("cannot confirm Bad slot"),
        SlotHealth::Empty => return Err("cannot confirm Empty slot"),
    }
    let previous_min_epoch = state.min_security_epoch;
    let new_min_epoch = previous_min_epoch.max(state.epoch(booted));
    state.set_health(booted, SlotHealth::Good);
    state.next_boot_slot = booted;
    state.min_security_epoch = new_min_epoch;
    Ok(ConfirmResult {
        confirmed_slot: booted,
        previous_min_epoch,
        new_min_epoch,
    })
}

/// Reads a bounded `TrialState` file from disk.
pub(crate) fn read_state_file(path: &Path) -> Result<TrialState, String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_STATE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    Read::take(&mut file, cap)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(format!(
            "{}: exceeds {MAX_STATE_BYTES} bytes",
            path.display()
        ));
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("{}: invalid UTF-8", path.display()))?;
    TrialState::parse(text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Persists a `TrialState` atomically via temp file -> `fsync` -> `rename` -> dir `fsync`.
pub(crate) fn write_state_file_atomic(path: &Path, state: &TrialState) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: missing filename", path.display()))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let encoded = state.encode();

    let mut tmp = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| format!("{}: {e}", tmp_path.display()))?;
    tmp.write_all(encoded.as_bytes())
        .map_err(|e| format!("{}: {e}", tmp_path.display()))?;
    tmp.sync_all()
        .map_err(|e| format!("fsync {}: {e}", tmp_path.display()))?;
    drop(tmp);

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {} -> {}: {e}", tmp_path.display(), path.display())
    })?;
    let dir = File::open(parent).map_err(|e| format!("open {}: {e}", parent.display()))?;
    dir.sync_all()
        .map_err(|e| format!("fsync {}: {e}", parent.display()))?;
    Ok(())
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests;
