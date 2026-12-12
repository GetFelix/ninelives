//! The order of the boot steps this slice performs and what a failure stops
//! (init.md, "Boot, as root", steps 1 to 3 and 7). `boot` supplies the system
//! calls; the order and the fail-closed rules live here so they are tested.

use crate::config::{self, Config};
use crate::machine::{Failure, emergency_record};
use crate::mounts::{self, Mount};
use crate::record::{MachineState, Record};

pub(crate) trait BootOps {
    fn mount(&mut self, m: &Mount) -> Result<(), i32>;
    /// The bytes of `/usr/lib/ninelives/init.toml`, at most
    /// `config::MAX_BYTES` plus one so an oversized file is refused.
    fn read_config(&mut self) -> Result<Vec<u8>, i32>;
    /// Called once, right after the `/dev` attempt.
    fn open_console(&mut self);
    fn read_boot_id(&mut self);
    fn lock_proc_sys(&mut self) -> Result<(), i32>;
    fn ctrl_alt_del_off(&mut self) -> Result<(), i32>;
    /// Opens each input device that reports `KEY_POWER`, up to
    /// `power::MAX_DEVICES`, and keeps them for the loop. Returns how many.
    fn open_power_buttons(&mut self) -> Result<usize, i32>;
    fn record(&mut self, record: &Record);
}

/// `EINVAL`, the error a config that fails its checks is recorded with.
const EINVAL: i32 = 22;

/// Runs the steps and returns the config, once it is read and checked, and
/// the failure that makes the machine `emergency`, if any.
pub(crate) fn run(ops: &mut impl BootOps) -> (Option<&'static Config>, Option<Failure>) {
    let mut emergency = None;
    let mut proc_mounted = false;
    let mut dev_mounted = false;
    // Step 1, failing closed: the first failure ends the mounts.
    for m in &mounts::EARLY {
        let mounted = ops.mount(m);
        if m.target == "/dev" {
            // Even without /dev, fd 1 may be a console the kernel opened, and
            // a failure has to be reported somewhere.
            ops.open_console();
            dev_mounted = mounted.is_ok();
        }
        if let Err(errno) = mounted {
            emergency = Some(Failure {
                step: m.step,
                errno,
            });
            break;
        }
        if m.target == "/proc" {
            proc_mounted = true;
            ops.read_boot_id();
            ops.record(&Record::new(MachineState::Booting));
        }
    }
    // Steps 2 and 3, only once every early mount is in place. The config
    // lives for the life of PID 1, so it is leaked and read as `'static`.
    let mut config = None;
    if emergency.is_none() {
        match read_config(ops) {
            Ok(c) => config = Some(c),
            Err(f) => emergency = Some(f),
        }
    }
    // Step 3, failing closed like step 1.
    if let Some(c) = config {
        for entry in &c.mounts {
            let m = mounts::configured(entry);
            if let Err(errno) = ops.mount(&m) {
                emergency = Some(Failure {
                    step: m.step,
                    errno,
                });
                break;
            }
        }
    }
    // TODO(#48): steps 4 to 6: the data partition (#4), the directories and
    // the cgroup tree.

    // Step 7, the part this slice needs. /proc/sys is locked whenever /proc
    // is mounted, whatever failed after it: the lockdown is what keeps every
    // later process from changing a sysctl (I19).
    if proc_mounted && let Err(errno) = ops.lock_proc_sys() {
        let failure = Failure {
            step: "remount /proc/sys",
            errno,
        };
        match emergency {
            None => emergency = Some(failure),
            Some(_) => ops.record(&emergency_record(failure)),
        }
    }
    // Without this Ctrl-Alt-Del reboots at once, with no sync. Losing it
    // costs only that, so it is recorded and boot goes on.
    if let Err(errno) = ops.ctrl_alt_del_off() {
        ops.record(&Record {
            step: Some("ctrl-alt-del off"),
            error: Some(errno),
            ..Record::new(MachineState::Booting)
        });
    }
    // Step 8, the power button (#86). Without it every platform stop is a
    // power cut, which loses less than refusing to boot would, so a failure
    // is recorded and boot goes on. Opened here because the device nodes
    // are root's and PID 1 cannot open them after the drop, and only from a
    // mounted /dev: the root itself has no device nodes.
    if dev_mounted {
        let result = match ops.open_power_buttons() {
            Ok(0) => Ok("none found"),
            Ok(_) => Ok("watching"),
            Err(errno) => Err(errno),
        };
        ops.record(&Record {
            step: Some("power button"),
            result: result.ok(),
            error: result.err(),
            ..Record::new(MachineState::Booting)
        });
    }
    // TODO(#48): the rest of step 7 (host name, loopback, rlimits), the rest
    // of step 8 (watchdog, /dev/kmsg reader) and steps 9 and 10.
    // Step 11, the privilege drop, is `privilege::drop_root`, which `boot::run`
    // calls next.
    (config, emergency)
}

/// Step 2. A config that fails a check is recorded with its first problem,
/// so the console says why, and the machine is `emergency`: without the
/// config nothing it names can be mounted or started.
fn read_config(ops: &mut impl BootOps) -> Result<&'static Config, Failure> {
    let bytes = ops.read_config().map_err(|errno| Failure {
        step: "read config",
        errno,
    })?;
    match config::load(&bytes) {
        Ok(c) => Ok(Box::leak(Box::new(c))),
        Err(problems) => {
            ops.record(&Record {
                step: Some("check config"),
                result: problems.0.into_iter().next().map(|p| &*p.leak()),
                error: Some(EINVAL),
                ..Record::new(MachineState::Booting)
            });
            Err(Failure {
                step: "check config",
                errno: EINVAL,
            })
        }
    }
}

#[cfg(test)]
mod tests;
