//! Boot, as root (init.md): the system calls behind `boot_plan`, which
//! holds the order and the fail-closed rules.

use std::ffi::CString;
use std::os::fd::{AsFd, OwnedFd};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, chownat, mkdir, open};
use rustix::io::{Errno, read, write};
use rustix::mount::{MountFlags, mount, mount_bind, mount_remount};
use rustix::net::{
    AddressFamily, RecvFlags, SocketFlags, SocketType, recv, socket_with, socketpair,
};
use rustix::process::{Pid, Signal, Uid, kill_process};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use rustix::system::{RebootCommand, reboot, sethostname};

use crate::banner;
use crate::boot_plan::{self, BootOps};
use crate::cgroups;
use crate::config::pool::Pool;
use crate::config::{self, Config, Machine, Service};
use crate::config_partition;
use crate::console::{self, Console};
use crate::data;
use crate::devices;
use crate::iocost;
use crate::launch::{self, Up};
use crate::launcher;
use crate::machine::{BootOutcome, Failure};
use crate::mounts::{self, Flags, Mount};
use crate::output;
use crate::phase0;
use crate::power;
use crate::privilege::{self, linux::Linux as Privilege};
use crate::ptp;
use crate::record::{self, MachineState, Record};
use crate::runtime;
use crate::select::{self, JoinEnv, RoleFile};
use crate::sys::{self, Forked};
use crate::tpm;
use crate::volumes;
use crate::watchdog::{self, linux::Watchdog};

pub(crate) struct Booted {
    pub(crate) console: Console,
    pub(crate) signals: Option<OwnedFd>,
    /// Input devices that report `KEY_POWER`, read by the loop.
    pub(crate) buttons: Vec<OwnedFd>,
    /// The request FIFO, read by the loop.
    pub(crate) request: Option<OwnedFd>,
    /// Each restart FIFO that opened, with its family, read by the loop.
    pub(crate) restarts: Vec<(&'static str, OwnedFd)>,
    /// `/dev/watchdog`, petted by the loop.
    pub(crate) watchdog: Option<Watchdog>,
    /// `/dev/kmsg`, read by the loop into `$DATA/init/output/kernel`.
    pub(crate) kernel_log: Option<OwnedFd>,
    /// `$DATA`, the mounted data partition, kept for the life of the
    /// machine for the shutdown `syncfs`.
    pub(crate) data: Option<OwnedFd>,
    /// Each service's launcher, in the config's order: `None` where it
    /// failed or the service doesn't run on this machine. While PID 1 holds the socket, the launcher waits.
    pub(crate) launchers: Vec<Option<Launcher>>,
    /// The config, once it is read and checked.
    pub(crate) config: Option<&'static Config>,
    /// `$DATA/join/role`, read before phase 0, or the config's fixed role;
    /// `None` without `$DATA`.
    pub(crate) role: Option<RoleFile>,
    /// `$DATA/join/env`, read with the role on a boot after the join, or
    /// `None` on a first boot or without `$DATA`.
    pub(crate) env: Option<Result<JoinEnv, &'static str>>,
    /// The clock this boot's time service keeps (`ptp`).
    pub(crate) clock: ptp::Clock,
    pub(crate) outcome: BootOutcome,
    /// The test image's fault switch, read in boot (`fault`).
    #[cfg(feature = "test-image")]
    pub(crate) switch: crate::fault::Switch,
}

/// One service's launcher, as PID 1 holds it.
pub(crate) struct Launcher {
    pub(crate) pid: Pid,
    /// PID 1's end of its socket.
    pub(crate) socket: OwnedFd,
    /// The read end of its service's output pipe, non-blocking.
    pub(crate) output: OwnedFd,
    /// Each of its pool's slots' `run/cgroup.kill` (0017), opened while
    /// root, since they are its service's to write after the drop: PID 1
    /// kills its children once it is stopped or has failed for good.
    pub(crate) children: Vec<OwnedFd>,
}

pub(crate) fn run() -> Booted {
    // First, so a stop request sent during boot waits in the signalfd. The
    // kernel discards a signal sent to PID 1 that has its default action.
    let mask = sys::block_all_signals();

    let mut ops = Linux {
        console: Console::absent(),
        buttons: Vec::new(),
        request: None,
        restarts: Vec::new(),
        watchdog: None,
        kernel_log: None,
        data: None,
        config: Vec::new(),
        launchers: Vec::new(),
    };
    let planned = boot_plan::run(&mut ops);
    // Each holder's launcher took its partition; should one not have been
    // forked, PID 1 still holds no copy past step 9 (I11).
    ops.config.clear();

    // The role, as root before the drop, because phase 0 loads the packet
    // filter for it (init.md, step 10). On a later boot the join's uid
    // never runs again (T71), so only root can have written the file; it
    // is still read beneath `$DATA` without links or mount crossings, the
    // partition is `nodev`, and what comes of it is a role or a fixed
    // reason, never the file's bytes. A machine whose image fixes its role
    // (the issuer) has no join and reads no file.
    let role = ops
        .data
        .as_ref()
        .map(|data| select::role(planned.config, || data::linux::read_role(data)));
    // The test image's fault switch (`fault`), as root, once the disks the
    // data partition's scan waited for are there: what this boot's loop is
    // to do besides its work.
    #[cfg(feature = "test-image")]
    let switch = {
        let got = crate::fault::read_switch();
        ops.console.write(&crate::fault::switch_record(got));
        got.unwrap_or(crate::fault::Switch::Off)
    };
    // Step 10, phase 0, only on a boot that is not an emergency already.
    let phase_0 = match (planned.emergency, planned.config) {
        (None, Some(config)) => phase_0(config, &mut ops, role),
        _ => None,
    };

    // Step 11. Before the worker thread starts, so it inherits the dropped
    // state. The drop happens in an emergency too: no root PID 1, ever (S24).
    #[cfg(not(feature = "test-image"))]
    let dropped = privilege::drop_root(&mut Privilege);
    // The test image's fault switch can make one step fail (`fault`).
    #[cfg(feature = "test-image")]
    let dropped = privilege::drop_root(&mut crate::fault::FailingDrop {
        ops: &mut Privilege,
        at: switch.fail_drop(),
    });
    if let Ok(state) = &dropped {
        ops.console.write(&Record {
            step: Some("drop root"),
            result: Some("ok"),
            privilege: Some(*state),
            ..Record::new(MachineState::Booting)
        });
        // The test image's fault hook: with the drop done, PID 1 cannot
        // become root or a service, or mount (I17).
        #[cfg(feature = "test-image")]
        {
            let uid = planned
                .config
                .and_then(|c| c.services.first())
                .map(|s| s.uid);
            for r in crate::fault::run(crate::fault::AFTER_DROP, uid) {
                ops.console.write(&r);
            }
        }
    }

    let signals = match mask {
        Ok(set) => sys::signalfd(&set).map_err(|e| failure("signalfd", &e)),
        Err(e) => Err(failure("block signals", &e)),
    };
    // A failed drop is fatal and wins over everything else: nothing runs
    // while PID 1 may still be root (I18).
    // An emergency wins over a missing data partition, which was recorded
    // when it failed.
    let emergency = planned.emergency.or(phase_0);
    let (signals, outcome) = match (dropped, signals, emergency, planned.degraded) {
        (Err(f), fd, _, _) => (fd.ok(), BootOutcome::PowerOff(f)),
        (Ok(_), Err(f), _, _) => (None, BootOutcome::PowerOff(f)),
        (Ok(_), Ok(fd), Some(f), _) => (Some(fd), BootOutcome::Emergency(f)),
        (Ok(_), Ok(fd), None, Some(f)) => (Some(fd), BootOutcome::Degraded(f)),
        (Ok(_), Ok(fd), None, None) => (Some(fd), BootOutcome::Up),
    };
    // After the drop, as PID 1's own uid, through the init's group. On a
    // first boot the join has not written it yet; it is read with the
    // role once the join exits 0.
    let env = match (&ops.data, role, planned.config) {
        (Some(data), Some(RoleFile::Read(role)), Some(config)) => {
            Some(data::linux::read_env(data, config, role.ok()))
        }
        _ => None,
    };
    Booted {
        console: ops.console,
        signals,
        buttons: ops.buttons,
        request: ops.request,
        restarts: ops.restarts,
        watchdog: ops.watchdog,
        kernel_log: ops.kernel_log,
        data: ops.data,
        launchers: ops.launchers,
        config: planned.config,
        role,
        env,
        clock: planned.clock,
        outcome,
        #[cfg(feature = "test-image")]
        switch,
    }
}

/// Runs each phase 0 service in turn and records how it ended: the first
/// failure, which makes the boot an emergency, or `None`. Its launcher is
/// used up either way, so PID 1 never starts it again (I24).
fn phase_0(config: &'static Config, ops: &mut Linux, role: Option<RoleFile>) -> Option<Failure> {
    let scope = phase0::scope(role);
    for (index, service) in phase0::services(config) {
        let launcher = ops.launchers.get_mut(index).and_then(Option::take);
        let result = match launcher {
            Some(launcher) => phase0::linux::run(
                service,
                launcher,
                scope,
                &mut ops.console,
                ops.watchdog.as_mut(),
            ),
            None => Err(phase0::NO_LAUNCHER.into()),
        };
        let ended = result.err();
        ops.console.write(&Record {
            service: Some(service.name.as_str()),
            step: Some("phase 0"),
            result: Some(ended.map_or("exited 0", |e| e.failure.step)),
            error: ended.map(|e| e.failure.errno).filter(|e| *e != 0),
            code: ended.and_then(|e| e.code),
            signal: ended.and_then(|e| e.signal),
            ..Record::new(MachineState::Booting)
        });
        if let Some(ended) = ended {
            return Some(ended.failure);
        }
    }
    None
}

struct Linux {
    console: Console,
    buttons: Vec<OwnedFd>,
    request: Option<OwnedFd>,
    restarts: Vec<(&'static str, OwnedFd)>,
    watchdog: Option<Watchdog>,
    kernel_log: Option<OwnedFd>,
    data: Option<OwnedFd>,
    /// Each provisioning partition boot opened, by its label, until its
    /// holder's launcher has its copy. Never read here.
    config: Vec<(&'static str, OwnedFd)>,
    launchers: Vec<Option<Launcher>>,
}

impl BootOps for Linux {
    fn mount(&mut self, m: &Mount) -> Result<(), i32> {
        let data = CString::new(m.data).map_err(|_| Errno::INVAL.raw_os_error())?;
        let data = (!m.data.is_empty()).then_some(data.as_c_str());
        mount(m.fstype, m.target, m.fstype, mount_flags(m.flags), data)
            .map_err(|e| e.raw_os_error())
    }

    fn mount_data(&mut self, machine: &Machine) -> Result<(), Failure> {
        let mut sysfs = data::linux::Sysfs::default();
        let mounted = data::mount(&mut sysfs, machine);
        self.data = sysfs.data;
        mounted
    }

    fn grow_data(&mut self, machine: &Machine) -> Result<bool, Failure> {
        let data = self.data.as_ref().ok_or(Failure {
            step: data::grow::STEP,
            errno: Errno::BADF.raw_os_error(),
        })?;
        data::grow::run(&mut data::grow::linux::Linux(data), &machine.data_partition)
    }

    fn absent(&mut self, file: &str) -> bool {
        self.data
            .as_ref()
            .is_some_and(|data| data::beneath::absent(data, file))
    }

    fn present(&mut self, file: &str) -> bool {
        self.data
            .as_ref()
            .is_some_and(|data| data::beneath::regular(data, file))
    }

    fn open_config_partition(&mut self, label: &'static str) -> Result<(), Failure> {
        let mut sysfs = config_partition::linux::Sysfs::default();
        config_partition::open(&mut sysfs, label)?;
        if let Some(fd) = sysfs.fd {
            config_partition::keep(&mut self.config, label, fd);
        }
        Ok(())
    }

    fn data_dir(&mut self, dir: &data::Dir) -> Result<(), (data::Stage, i32)> {
        let data = self
            .data
            .as_ref()
            .ok_or((data::Stage::Dir, Errno::BADF.raw_os_error()))?;
        // The test image's planted link (`fault`, init.md, hostile symlink).
        #[cfg(feature = "test-image")]
        if dir.path == crate::fault::PLANT_DIR {
            let got = data::linux::plant_link(data).map_err(Errno::raw_os_error);
            self.console.write(&crate::fault::plant_record(got));
        }
        // The test image's usage records (`fault`, init.md, I15 size bound):
        // what earlier boots left in `$DATA/init`, before this boot's worker
        // writes anything there.
        #[cfg(feature = "test-image")]
        if dir.path == "init/output" {
            let records = match data::linux::init_usage(data) {
                Ok((init, output)) => crate::fault::usage_records(&init, &output),
                Err(e) => vec![crate::fault::usage_error(e.raw_os_error())],
            };
            for r in &records {
                self.console.write(r);
            }
        }
        // The test image's writer block (`fault`, init.md, the durability
        // check is sensitive): what the last shutdown kept of it, before
        // `probe-writer` can start and remove it.
        #[cfg(feature = "test-image")]
        if dir.path == crate::fault::WRITER_DIR {
            let got = data::linux::writer_block(data).map_err(Errno::raw_os_error);
            self.console.write(&crate::fault::writer_record(got));
        }
        let made = data::linux::make_dir(data, dir).map_err(|(stage, e)| (stage, e.raw_os_error()));
        // The test image's planted credential (`fault`, init.md, I13 and S8),
        // once its directory is made as the join would find it.
        #[cfg(feature = "test-image")]
        if made.is_ok() && dir.path == crate::fault::CREDENTIAL_DIR {
            let got = data::linux::plant_credential(data).map_err(Errno::raw_os_error);
            self.console.write(&crate::fault::credential_record(got));
        }
        made
    }

    fn device(&mut self, give: devices::Give) -> Result<devices::Given, i32> {
        devices::linux::give(give).map_err(Errno::raw_os_error)
    }

    fn tpm_device(&mut self, access: tpm::Access) -> Result<tpm::Device, i32> {
        tpm::linux::give_device(access).map_err(Errno::raw_os_error)
    }

    fn volumes(&mut self, dirs: &[volumes::Dir]) -> Result<volumes::Outcome, Failure> {
        volumes::run(
            &mut volumes::linux::Linux {
                data: self.data.as_ref(),
            },
            dirs,
        )
    }

    fn ptp_device(&mut self, gid: u32) -> Result<ptp::Device, i32> {
        ptp::linux::give_device(gid).map_err(Errno::raw_os_error)
    }

    fn host_vouches(&mut self) -> Result<bool, i32> {
        ptp::linux::host_vouches().map_err(Errno::raw_os_error)
    }

    fn event_log(&mut self, holder: tpm::Holder) -> Result<tpm::Log, i32> {
        let data = self.data.as_ref().ok_or(Errno::BADF.raw_os_error())?;
        tpm::linux::copy_event_log(data, holder).map_err(Errno::raw_os_error)
    }

    fn run_node(&mut self, node: &runtime::Node) -> Result<(), i32> {
        runtime::linux::make(node).map_err(Errno::raw_os_error)
    }

    fn read_config(&mut self) -> Result<Vec<u8>, i32> {
        read_config().map_err(Errno::raw_os_error)
    }

    fn cgroup(&mut self, step: &cgroups::Step) -> Result<(), i32> {
        cgroup(step).map_err(Errno::raw_os_error)
    }

    fn open_console(&mut self) {
        let absent = std::mem::replace(&mut self.console, Console::absent());
        self.console = absent.open(console::fill_stdio());
        banner::linux::show(&mut self.console);
    }

    fn read_boot_id(&mut self) {
        self.console.set_boot_id(read_boot_id());
    }

    fn lock_proc_sys(&mut self) -> Result<(), i32> {
        mount_bind(mounts::PROC_SYS, mounts::PROC_SYS)
            .and_then(|()| {
                mount_remount(
                    mounts::PROC_SYS,
                    MountFlags::BIND | MountFlags::RDONLY | mount_flags(mounts::PROC_SYS_FLAGS),
                    "",
                )
            })
            .map_err(|e| e.raw_os_error())
    }

    fn ctrl_alt_del_off(&mut self) -> Result<(), i32> {
        reboot(RebootCommand::CadOff).map_err(|e| e.raw_os_error())
    }

    fn set_hostname(&mut self, name: &str) -> Result<(), i32> {
        sethostname(name.as_bytes()).map_err(|e| e.raw_os_error())
    }

    fn loopback_up(&mut self) -> Result<(), i32> {
        let sock = socket_with(
            AddressFamily::INET,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| e.raw_os_error())?;
        sys::loopback_up(&sock).map_err(|e| e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()))
    }

    fn lan_bridge(&mut self) -> Result<String, Failure> {
        crate::lan::linux::make()
    }

    fn no_core_dumps(&mut self) -> Result<(), i32> {
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, zero).map_err(|e| e.raw_os_error())
    }

    fn raise_nofile(&mut self, max: u64) -> Result<(), i32> {
        let now = getrlimit(Resource::Nofile);
        // `None` is unlimited, which is already enough.
        if now.maximum.is_none_or(|m| m >= max) {
            return Ok(());
        }
        let raised = Rlimit {
            current: now.current,
            maximum: Some(max),
        };
        setrlimit(Resource::Nofile, raised).map_err(|e| e.raw_os_error())
    }

    fn enable_iocost(&mut self) -> Result<iocost::Enabled, i32> {
        iocost::linux::enable().map_err(Errno::raw_os_error)
    }

    fn open_watchdog(&mut self, timeout_s: u32) -> Result<watchdog::Opened, i32> {
        let (fd, opened) =
            watchdog::linux::open_watchdog(timeout_s).map_err(|e| e.raw_os_error())?;
        self.watchdog = fd;
        Ok(opened)
    }

    fn open_kernel_log(&mut self) -> Result<(), i32> {
        self.kernel_log = Some(output::linux::open_kernel_log().map_err(|e| e.raw_os_error())?);
        Ok(())
    }

    fn open_power_buttons(&mut self) -> Result<usize, i32> {
        self.buttons = power_buttons()?;
        Ok(self.buttons.len())
    }

    fn open_request(&mut self) -> Result<(), i32> {
        self.request = Some(runtime::linux::open_request().map_err(|e| e.raw_os_error())?);
        Ok(())
    }

    fn open_restart(&mut self, family: &'static str, path: &str) -> Result<(), i32> {
        let fd = runtime::linux::open_restart(path).map_err(|e| e.raw_os_error())?;
        self.restarts.push((family, fd));
        Ok(())
    }

    fn launcher(
        &mut self,
        service: &'static Service,
        data: &'static str,
        unless: bool,
    ) -> Result<(), Failure> {
        // Each launcher may take its full 5 s to answer, and nothing else
        // pets the watchdog in boot, so it is petted before each.
        // `MIN_TIMEOUT_S` keeps that well inside the timeout.
        if let Some(w) = &mut self.watchdog {
            w.pet(&mut self.console, MachineState::Booting);
        }
        // One entry per service, so the loop finds each by the config's
        // order.
        // A holder's launcher alone gets its partition, the join's or a
        // `config_partition` service's, by the label it names; PID 1's copy
        // is closed once it is forked, whatever came of it.
        let config = config_partition::take(&mut self.config, service.config_label());
        #[cfg(not(feature = "test-image"))]
        let launcher = fork_launcher(service, data, config.as_ref(), unless);
        #[cfg(feature = "test-image")]
        let launcher = {
            let mut report = None;
            let launcher = fork_launcher(service, data, config.as_ref(), unless, &mut report, None);
            for record in report
                .map(|r| crate::fault::launcher_records(service.name.as_str(), r))
                .unwrap_or_default()
            {
                self.console.write(&record);
            }
            // The attempts' records of all the test services come faster
            // than the console takes them and are together more than the
            // backlog holds: the last launchers' and PID 1's own drop
            // records were lost on a fast machine. Nothing else runs yet,
            // so let the console catch up after each.
            self.console.drain(RECORDS_DRAIN);
            // The first launcher also stands in for the bad starts'
            // throwaway ones, and for those told to fail a step.
            if self.launchers.iter().all(Option::is_none) && launcher.is_ok() {
                self.bad_starts(service, data);
                self.failed_steps(service, data);
            }
            launcher
        };
        drop(config);
        let result = launcher.as_ref().map(|_| ()).map_err(|f| *f);
        self.launchers.push(launcher.ok());
        result
    }

    fn no_launcher(&mut self) {
        self.launchers.push(None);
    }

    fn record(&mut self, record: &Record) {
        self.console.write(record);
    }
}

#[cfg(feature = "test-image")]
impl Linux {
    /// The test image's bad starts (`fault`): each to its own throwaway
    /// launcher for a copy of `service`, recorded under its name.
    fn bad_starts(&mut self, service: &'static Service, data: &'static str) {
        let copy: &'static Service = Box::leak(Box::new(crate::fault::bad_start_service(service)));
        for start in crate::fault::BadStart::ALL {
            if let Some(w) = &mut self.watchdog {
                w.pet(&mut self.console, MachineState::Booting);
            }
            let answer = bad_start(copy, data, start);
            self.console.write(&crate::fault::bad_start_record(
                service.name.as_str(),
                start,
                answer,
            ));
        }
    }
}

#[cfg(feature = "test-image")]
impl Linux {
    /// The test image's launchers told to fail one step each (`fault`):
    /// each forked as a launcher for `service` is, its failure taken as
    /// PID 1 takes any launcher's, and recorded under `service`'s name.
    fn failed_steps(&mut self, service: &'static Service, data: &'static str) {
        for at in crate::fault::FailAt::all() {
            if let Some(w) = &mut self.watchdog {
                w.pet(&mut self.console, MachineState::Booting);
            }
            // Its own fault hook's report, sent only by a launcher that
            // reached its sandbox, is dropped as the bad starts' is.
            let mut report = None;
            let failure = match fork_launcher(service, data, None, false, &mut report, Some(at)) {
                // It reported `up`, so it would have served starts: the
                // record says so, and it is killed; the loop reaps it.
                Ok(launcher) => {
                    let _ = kill_process(launcher.pid, Signal::KILL);
                    None
                }
                // Killed and left to the loop to reap, as any launcher
                // that failed.
                Err(f) => Some(f),
            };
            self.console.write(&crate::fault::failed_step_record(
                service.name.as_str(),
                at,
                failure,
            ));
        }
        // As after each launcher's own records.
        if let Some(w) = &mut self.watchdog {
            w.pet(&mut self.console, MachineState::Booting);
        }
        self.console.drain(RECORDS_DRAIN);
    }
}

/// The most the test image waits for the console after one launcher's
/// records or the throwaway launchers': about 11 KiB at 115200 baud, three
/// times what the most of them add. It ends as soon as nothing waits.
#[cfg(feature = "test-image")]
const RECORDS_DRAIN: std::time::Duration = std::time::Duration::from_secs(1);

/// Forks a launcher for `service`, sends it `start` and waits up to
/// `LAUNCHER_BOUND` for its answer, then reaps it. Its end of file with no
/// reply is the refusal; any reply is a start it took, and it is killed.
#[cfg(feature = "test-image")]
fn bad_start(
    service: &'static Service,
    data: &'static str,
    start: crate::fault::BadStart,
) -> crate::fault::Answer {
    use crate::fault::Answer;
    use rustix::net::{SendFlags, send};
    use rustix::process::{WaitOptions, waitpid};

    // Its own fault hook's report is the first service's again: dropped.
    let mut report = None;
    let launcher = match fork_launcher(service, data, None, false, &mut report, None) {
        Ok(launcher) => launcher,
        Err(f) => return Answer::Error(f.errno),
    };
    let message = launch::encode_start_unchecked(1, &[start.value()]);
    let answer = match send(&launcher.socket, &message, SendFlags::empty()) {
        Err(e) => Answer::Error(e.raw_os_error()),
        // `datagram`'s end of file.
        Ok(_) => match datagram(&launcher.socket) {
            Err(f) if f.errno == Errno::PIPE.raw_os_error() => Answer::Refused(None),
            Ok(_) => Answer::Allowed,
            Err(f) => Answer::Error(f.errno),
        },
    };
    if answer != Answer::Refused(None) {
        let _ = kill_process(launcher.pid, Signal::KILL);
    }
    let status = waitpid(Some(launcher.pid), WaitOptions::empty());
    match (answer, status) {
        (Answer::Refused(_), Ok(Some((_, status)))) => Answer::Refused(status.exit_status()),
        (answer, _) => answer,
    }
}

/// `unless`: the service's `env_unless` file was found this boot.
fn fork_launcher(
    service: &'static Service,
    data: &'static str,
    config: Option<&OwnedFd>,
    unless: bool,
    #[cfg(feature = "test-image")] report: &mut Option<crate::fault::Report>,
    #[cfg(feature = "test-image")] fail: Option<crate::fault::FailAt>,
) -> Result<Launcher, Failure> {
    let (ours, theirs) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| Failure {
        step: "launcher: socketpair",
        errno: e.raw_os_error(),
    })?;
    let (output, output_theirs) = output::linux::pipe().map_err(|e| Failure {
        step: "launcher: pipe",
        errno: e.raw_os_error(),
    })?;
    // A pool's slot launchers first (0017), each up before the service's
    // launcher, which holds their sockets; their output is the service's.
    let slots = match &service.children {
        Some(pool) => fork_slots(service, pool, data, &output_theirs)?,
        None => Vec::new(),
    };
    let (slot_pids, slot_sockets): (Vec<Pid>, Vec<OwnedFd>) = slots.into_iter().unzip();
    let kill_slots = |pids: &[Pid]| {
        for &pid in pids {
            let _ = kill_process(pid, Signal::KILL);
        }
    };
    let pid = match sys::fork() {
        Ok(Forked::Child) => launcher::linux::run(
            theirs,
            output_theirs,
            config.map(AsFd::as_fd),
            slot_sockets,
            launcher::linux::Serves {
                service,
                data,
                unless,
            },
            #[cfg(feature = "test-image")]
            fail,
        ),
        Ok(Forked::Parent(pid)) => pid,
        Err(e) => {
            kill_slots(&slot_pids);
            return Err(Failure {
                step: "launcher: fork",
                errno: e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
            });
        }
    };
    // The service's launcher holds the slots' sockets now; PID 1 never
    // talks to a slot.
    drop(slot_sockets);
    // Only the launcher holds its end, so its exit is an end of file here.
    // The pipe's write end likewise: the launcher and its instances hold
    // it, so the pipe closes once all of them are gone.
    drop(theirs);
    drop(output_theirs);
    let pid = Pid::from_raw(pid);
    match (
        first_message(
            &ours,
            #[cfg(feature = "test-image")]
            report,
        ),
        pid,
    ) {
        (Ok(()), Some(pid)) => Ok(Launcher {
            pid,
            socket: ours,
            output,
            children: children_kills(service),
        }),
        (result, pid) => {
            // It has exited or must: a launcher PID 1 does not hold must
            // not wait. The loop reaps it.
            if let Some(pid) = pid {
                let _ = kill_process(pid, Signal::KILL);
            }
            kill_slots(&slot_pids);
            Err(result.err().unwrap_or(Failure {
                step: "launcher: fork",
                errno: Errno::SRCH.raw_os_error(),
            }))
        }
    }
}

/// Each slot's `run/cgroup.kill` for a service with a pool; one that will
/// not open is left out, and the shutdown's kill of every group still
/// reaches it.
fn children_kills(service: &Service) -> Vec<OwnedFd> {
    let Some(pool) = &service.children else {
        return Vec::new();
    };
    (0..pool.count)
        .filter_map(|slot| {
            rustix::fs::open(
                format!(
                    "{}/{}/run/cgroup.kill",
                    cgroups::MOUNT,
                    cgroups::slot(&service.name, slot)
                ),
                OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .ok()
        })
        .collect()
}

/// Forks one launcher per slot of `pool` (0017), each at its slot's uid
/// once it drops, and waits for each to say `up`. A slot that fails fails
/// the service's launcher, which is then not forked: the slots forked so
/// far are killed and the loop reaps them. Their pids, and PID 1's end of
/// each socket, which goes to the service's launcher.
fn fork_slots(
    service: &'static Service,
    pool: &'static Pool,
    data: &'static str,
    output: &OwnedFd,
) -> Result<Vec<(Pid, OwnedFd)>, Failure> {
    let mut slots: Vec<(Pid, OwnedFd)> = Vec::new();
    let give_up = |slots: &[(Pid, OwnedFd)], failure: Failure| {
        for (pid, _) in slots {
            let _ = kill_process(*pid, Signal::KILL);
        }
        Err(failure)
    };
    for slot in 0..pool.count {
        let pair = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        );
        let (ours, theirs) = match pair {
            Ok(pair) => pair,
            Err(e) => {
                return give_up(
                    &slots,
                    Failure {
                        step: "launcher: socketpair",
                        errno: e.raw_os_error(),
                    },
                );
            }
        };
        let output = match output.try_clone() {
            Ok(o) => o,
            Err(e) => {
                return give_up(
                    &slots,
                    Failure {
                        step: "launcher: pipe",
                        errno: e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
                    },
                );
            }
        };
        let pid = match sys::fork() {
            Ok(Forked::Child) => {
                launcher::linux::run_slot(theirs, output, service, pool, slot, data)
            }
            Ok(Forked::Parent(pid)) => pid,
            Err(e) => {
                return give_up(
                    &slots,
                    Failure {
                        step: "launcher: fork",
                        errno: e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
                    },
                );
            }
        };
        drop(theirs);
        drop(output);
        let Some(pid) = Pid::from_raw(pid) else {
            return give_up(
                &slots,
                Failure {
                    step: "launcher: fork",
                    errno: Errno::SRCH.raw_os_error(),
                },
            );
        };
        #[cfg(feature = "test-image")]
        let mut report = None;
        match first_message(
            &ours,
            #[cfg(feature = "test-image")]
            &mut report,
        ) {
            Ok(()) => slots.push((pid, ours)),
            Err(failure) => {
                let _ = kill_process(pid, Signal::KILL);
                return give_up(&slots, failure);
            }
        }
    }
    Ok(slots)
}

/// How long PID 1 waits for a launcher's first message. Its drop is a few
/// dozen system calls; this only keeps a launcher that hangs from holding
/// up the boot.
const LAUNCHER_BOUND: Timespec = Timespec {
    tv_sec: 5,
    tv_nsec: 0,
};

/// `up`, or why not. PID 1 takes nothing from the launcher but the layout
/// `launch::decode_up` accepts, and in the test image the `faults` before
/// it, which it keeps in `report`.
fn first_message(
    socket: &OwnedFd,
    #[cfg(feature = "test-image")] report: &mut Option<crate::fault::Report>,
) -> Result<(), Failure> {
    let (buf, got) = datagram(socket)?;
    #[cfg(feature = "test-image")]
    let (buf, got) = match buf.get(..got).map(launch::decode_faults) {
        Some(Ok(faults)) => {
            *report = Some(faults);
            datagram(socket)?
        }
        _ => (buf, got),
    };
    let bad = Failure {
        step: "launcher: bad reply",
        errno: Errno::PROTO.raw_os_error(),
    };
    match launch::decode_up(buf.get(..got).ok_or(bad)?) {
        Ok(Up::Up) => Ok(()),
        Ok(Up::Failed { step, errno }) => Err(Failure { step, errno }),
        Err(_) => Err(bad),
    }
}

/// One datagram from a launcher within `LAUNCHER_BOUND`, and its length:
/// none, an end of file or one too long for the buffer is a failure.
fn datagram(socket: &OwnedFd) -> Result<([u8; launch::FIRST_REPLY_MAX], usize), Failure> {
    let silent = |errno: Errno| Failure {
        step: "launcher: no reply",
        errno: errno.raw_os_error(),
    };
    let mut fds = [PollFd::new(socket, PollFlags::IN)];
    match poll(&mut fds, Some(&LAUNCHER_BOUND)) {
        Ok(0) => return Err(silent(Errno::TIMEDOUT)),
        Ok(_) => {}
        Err(e) => return Err(silent(e)),
    }
    let mut buf = [0u8; launch::FIRST_REPLY_MAX];
    let (got, len) = recv(socket, &mut buf, RecvFlags::TRUNC).map_err(silent)?;
    if len == 0 {
        // It exited without a word.
        return Err(silent(Errno::PIPE));
    }
    if len > got {
        return Err(Failure {
            step: "launcher: bad reply",
            errno: Errno::PROTO.raw_os_error(),
        });
    }
    Ok((buf, got))
}

/// Each `/dev/input/eventN` that is a power button (`power::is_power_button`:
/// on the host bus, reporting `KEY_POWER`), in device number order, up to
/// `power::MAX_DEVICES`. Opened read-only, non-blocking, close-on-exec and
/// without following a link, so no child inherits one. A machine with no
/// input devices has no `/dev/input`, which is not an error; a device that
/// cannot be opened or asked is skipped, since it is most likely not the
/// button. Only the devices present now are read: the ACPI button exists
/// before PID 1 starts, and a device added later is never trusted.
fn power_buttons() -> Result<Vec<OwnedFd>, i32> {
    let entries = match std::fs::read_dir(INPUT_DIR) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.raw_os_error().unwrap_or(Errno::IO.raw_os_error())),
    };
    let mut devices: Vec<(u32, std::ffi::OsString)> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .filter_map(|name| Some((power::event_number(name.as_encoded_bytes())?, name)))
        .collect();
    devices.sort();
    let mut buttons = Vec::new();
    for (_, name) in devices {
        if buttons.len() >= power::MAX_DEVICES {
            break;
        }
        let path = std::path::Path::new(INPUT_DIR).join(name);
        let Ok(fd) = open(
            &path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) else {
            continue;
        };
        let button = match (sys::input_id(&fd), sys::key_bits(&fd)) {
            (Ok(id), Ok(bits)) => power::is_power_button(&id, &bits),
            _ => false,
        };
        if button {
            buttons.push(fd);
        }
    }
    Ok(buttons)
}

const INPUT_DIR: &str = "/dev/input";

/// One step of the tree. Groups are new and root's, so `mkdir` refuses one
/// that is already there, and nothing is followed through a link: cgroupfs
/// has none, and anything else at these paths is wrong.
fn cgroup(step: &cgroups::Step) -> Result<(), Errno> {
    let at = |group: &str, file: &str| format!("{}/{}", cgroups::MOUNT, cgroups::path(group, file));
    match step {
        cgroups::Step::Mkdir(group) => mkdir(
            format!("{}/{group}", cgroups::MOUNT),
            Mode::from_raw_mode(0o755),
        ),
        cgroups::Step::Write { group, file, value } => {
            let fd = open(
                at(group, file),
                OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )?;
            // A cgroup file takes its value in one write, or refuses it.
            let n = loop {
                match write(&fd, value.as_bytes()) {
                    Err(Errno::INTR) => {}
                    other => break other?,
                }
            };
            if n == value.len() {
                Ok(())
            } else {
                Err(Errno::IO)
            }
        }
        cgroups::Step::Own { group, file, uid } => chownat(
            CWD,
            at(group, file),
            Some(Uid::from_raw(*uid)),
            None,
            AtFlags::SYMLINK_NOFOLLOW,
        ),
    }
}

/// Where the image puts the config (init.md, "The config").
pub(crate) const CONFIG: &str = "/usr/lib/ninelives/init.toml";

/// Reads the config without following a link, and only from a regular file
/// no larger than `config::MAX_BYTES`. The root is read-only and
/// dm-verity checked, so these guard against a broken image, not an
/// attacker. Non-blocking so a FIFO there cannot hang PID 1 before the
/// check refuses it.
fn read_config() -> Result<Vec<u8>, Errno> {
    let fd = open(
        CONFIG,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let stat = rustix::fs::fstat(&fd)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(Errno::INVAL);
    }
    let limit = config::MAX_BYTES.saturating_add(1);
    let mut bytes = vec![0u8; limit];
    let mut filled = 0;
    while let Some(rest) = bytes.get_mut(filled..)
        && !rest.is_empty()
    {
        match read(&fd, rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    bytes.truncate(filled);
    Ok(bytes)
}

fn mount_flags(f: Flags) -> MountFlags {
    let mut flags = MountFlags::empty();
    flags.set(MountFlags::NOSUID, f.nosuid);
    flags.set(MountFlags::NODEV, f.nodev);
    flags.set(MountFlags::NOEXEC, f.noexec);
    flags
}

/// The kernel's id for this boot, which every record carries.
fn read_boot_id() -> Option<String> {
    let fd = open(
        "/proc/sys/kernel/random/boot_id",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut buf = [0u8; 128];
    let n = read(&fd, &mut buf).ok()?;
    record::parse_boot_id(buf.get(..n)?).map(str::to_owned)
}

fn failure(step: &'static str, e: &std::io::Error) -> Failure {
    Failure {
        step,
        errno: e.raw_os_error().unwrap_or(0),
    }
}
