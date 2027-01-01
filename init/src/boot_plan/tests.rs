use super::*;

#[derive(Clone, Debug, PartialEq)]
enum Call {
    Mount(&'static str),
    ReadConfig,
    MountData,
    /// `absent` asked about this file.
    Absent(String),
    /// `present` asked about this file.
    Present(String),
    OpenConfigPartition(&'static str),
    DataDir(String),
    TpmDevice(tpm::Access),
    Volumes,
    PtpDevice(u32),
    HostVouches,
    Device(devices::Give),
    EventLog(tpm::Holder),
    RunNode(&'static str),
    Cgroup(cgroups::Step),
    EnableIocost,
    OpenConsole,
    ReadBootId,
    LockProcSys,
    CtrlAltDelOff,
    SetHostname(String),
    LoopbackUp,
    LanBridge,
    NoCoreDumps,
    RaiseNofile(u64),
    OpenWatchdog(u32),
    OpenKernelLog,
    OpenPowerButtons,
    OpenRequest,
    OpenRestart(&'static str, String),
    Launcher(String),
    NoLauncher,
    // Boxed: a record is far larger than the other calls.
    Record(Box<Record>),
}

struct Fake {
    calls: Vec<Call>,
    fail_mount: Option<&'static str>,
    config: Result<&'static [u8], i32>,
    /// Fails the cgroup step at this index with EACCES.
    fail_cgroup: Option<usize>,
    fail_data: Option<Failure>,
    /// Fails the directory with this path with EACCES.
    fail_dir: Option<(&'static str, data::Stage)>,
    /// Fails the node beneath `/run` with this path with EACCES.
    fail_node: Option<&'static str>,
    fail_lock: bool,
    fail_cad: bool,
    fail_hostname: bool,
    fail_loopback: bool,
    /// What making `nll0` gives.
    lan: Result<&'static str, Failure>,
    fail_core: bool,
    fail_nofile: bool,
    iocost: Result<iocost::Enabled, i32>,
    watchdog: Result<watchdog::Opened, i32>,
    kernel_log: Result<(), i32>,
    buttons: Result<usize, i32>,
    request: Result<(), i32>,
    restart: Result<(), i32>,
    /// Services whose launcher fails, with the failure.
    fail_launcher: Option<(&'static str, Failure)>,
    /// Whether the file `absent` asks about is absent.
    absent: bool,
    /// Files that are there though `absent` is true; also the regular
    /// files `present` finds.
    present: Vec<&'static str>,
    /// Services whose launcher was forked with `unless`.
    unless: Vec<String>,
    /// Partitions whose open fails, by label, with the failure.
    failed_partitions: Vec<(&'static str, Failure)>,
    tpm_device: Result<tpm::Device, i32>,
    ptp_device: Result<ptp::Device, i32>,
    host_vouches: Result<bool, i32>,
    device: Result<devices::Given, i32>,
    event_log: Result<tpm::Log, i32>,
    volumes: Result<volumes::Outcome, Failure>,
    grow_data: Result<bool, Failure>,
}

impl Default for Fake {
    fn default() -> Fake {
        Fake {
            calls: Vec::new(),
            fail_mount: None,
            config: Ok(IMAGE_CONFIG),
            fail_cgroup: None,
            fail_data: None,
            fail_dir: None,
            fail_node: None,
            fail_lock: false,
            fail_cad: false,
            fail_hostname: false,
            fail_loopback: false,
            lan: Ok("enp1s0"),
            fail_core: false,
            fail_nofile: false,
            iocost: Ok(iocost::Enabled::On),
            watchdog: Ok(watchdog::Opened::Petting(Ok(60))),
            kernel_log: Ok(()),
            buttons: Ok(1),
            request: Ok(()),
            restart: Ok(()),
            fail_launcher: None,
            absent: true,
            present: Vec::new(),
            unless: Vec::new(),
            failed_partitions: Vec::new(),
            tpm_device: Ok(tpm::Device::Given),
            ptp_device: Ok(ptp::Device::Given),
            host_vouches: Ok(false),
            device: Ok(devices::Given::Given),
            event_log: Ok(tpm::Log::Copied),
            volumes: Ok(volumes::Outcome::Absent),
            grow_data: Ok(false),
        }
    }
}

impl BootOps for Fake {
    fn mount(&mut self, m: &Mount) -> Result<(), i32> {
        self.calls.push(Call::Mount(m.target));
        if self.fail_mount == Some(m.target) {
            Err(16)
        } else {
            Ok(())
        }
    }
    fn read_config(&mut self) -> Result<Vec<u8>, i32> {
        self.calls.push(Call::ReadConfig);
        self.config.map(<[u8]>::to_vec)
    }
    fn mount_data(&mut self, machine: &Machine) -> Result<(), Failure> {
        assert_eq!(machine.data_partition, "ninelives-data");
        self.calls.push(Call::MountData);
        self.fail_data.map_or(Ok(()), Err)
    }
    fn absent(&mut self, file: &str) -> bool {
        self.calls.push(Call::Absent(file.to_owned()));
        self.absent && !self.present.contains(&file)
    }
    fn present(&mut self, file: &str) -> bool {
        self.calls.push(Call::Present(file.to_owned()));
        self.present.contains(&file)
    }
    fn open_config_partition(&mut self, label: &'static str) -> Result<(), Failure> {
        self.calls.push(Call::OpenConfigPartition(label));
        self.failed_partitions
            .iter()
            .find(|(l, _)| *l == label)
            .map_or(Ok(()), |(_, f)| Err(*f))
    }
    fn data_dir(&mut self, dir: &data::Dir) -> Result<(), (data::Stage, i32)> {
        self.calls.push(Call::DataDir(dir.path.clone()));
        match self.fail_dir {
            Some((path, stage)) if path == dir.path => Err((stage, 13)),
            _ => Ok(()),
        }
    }
    fn tpm_device(&mut self, holder: tpm::Access) -> Result<tpm::Device, i32> {
        self.calls.push(Call::TpmDevice(holder));
        self.tpm_device
    }
    fn grow_data(&mut self, machine: &Machine) -> Result<bool, Failure> {
        assert!(self.calls.contains(&Call::MountData) && self.fail_data.is_none());
        assert_eq!(machine.data_partition, "ninelives-data");
        self.grow_data
    }
    fn volumes(&mut self, _dirs: &[volumes::Dir]) -> Result<volumes::Outcome, Failure> {
        self.calls.push(Call::Volumes);
        self.volumes
    }
    fn device(&mut self, give: devices::Give) -> Result<devices::Given, i32> {
        self.calls.push(Call::Device(give));
        self.device
    }
    fn ptp_device(&mut self, gid: u32) -> Result<ptp::Device, i32> {
        self.calls.push(Call::PtpDevice(gid));
        self.ptp_device
    }
    fn host_vouches(&mut self) -> Result<bool, i32> {
        self.calls.push(Call::HostVouches);
        self.host_vouches
    }
    fn event_log(&mut self, holder: tpm::Holder) -> Result<tpm::Log, i32> {
        self.calls.push(Call::EventLog(holder));
        self.event_log
    }
    fn run_node(&mut self, node: &runtime::Node) -> Result<(), i32> {
        self.calls.push(Call::RunNode(node.path));
        if self.fail_node == Some(node.path) {
            Err(13)
        } else {
            Ok(())
        }
    }
    fn cgroup(&mut self, step: &cgroups::Step) -> Result<(), i32> {
        let index = self
            .calls
            .iter()
            .filter(|c| matches!(c, Call::Cgroup(_)))
            .count();
        self.calls.push(Call::Cgroup(step.clone()));
        if self.fail_cgroup == Some(index) {
            Err(13)
        } else {
            Ok(())
        }
    }
    fn open_console(&mut self) {
        self.calls.push(Call::OpenConsole);
    }
    fn read_boot_id(&mut self) {
        self.calls.push(Call::ReadBootId);
    }
    fn lock_proc_sys(&mut self) -> Result<(), i32> {
        self.calls.push(Call::LockProcSys);
        if self.fail_lock { Err(1) } else { Ok(()) }
    }
    fn ctrl_alt_del_off(&mut self) -> Result<(), i32> {
        self.calls.push(Call::CtrlAltDelOff);
        if self.fail_cad { Err(22) } else { Ok(()) }
    }
    fn set_hostname(&mut self, name: &str) -> Result<(), i32> {
        self.calls.push(Call::SetHostname(name.to_owned()));
        if self.fail_hostname { Err(1) } else { Ok(()) }
    }
    fn loopback_up(&mut self) -> Result<(), i32> {
        self.calls.push(Call::LoopbackUp);
        if self.fail_loopback { Err(19) } else { Ok(()) }
    }
    fn lan_bridge(&mut self) -> Result<String, Failure> {
        self.calls.push(Call::LanBridge);
        self.lan.map(str::to_owned)
    }
    fn no_core_dumps(&mut self) -> Result<(), i32> {
        self.calls.push(Call::NoCoreDumps);
        if self.fail_core { Err(1) } else { Ok(()) }
    }
    fn raise_nofile(&mut self, max: u64) -> Result<(), i32> {
        self.calls.push(Call::RaiseNofile(max));
        if self.fail_nofile { Err(1) } else { Ok(()) }
    }
    fn enable_iocost(&mut self) -> Result<iocost::Enabled, i32> {
        self.calls.push(Call::EnableIocost);
        self.iocost
    }

    fn open_watchdog(&mut self, timeout_s: u32) -> Result<watchdog::Opened, i32> {
        self.calls.push(Call::OpenWatchdog(timeout_s));
        self.watchdog
    }

    fn open_kernel_log(&mut self) -> Result<(), i32> {
        self.calls.push(Call::OpenKernelLog);
        self.kernel_log
    }

    fn open_power_buttons(&mut self) -> Result<usize, i32> {
        self.calls.push(Call::OpenPowerButtons);
        self.buttons
    }
    fn open_request(&mut self) -> Result<(), i32> {
        self.calls.push(Call::OpenRequest);
        self.request
    }
    fn open_restart(&mut self, family: &'static str, path: &str) -> Result<(), i32> {
        self.calls.push(Call::OpenRestart(family, path.to_owned()));
        self.restart
    }
    fn launcher(
        &mut self,
        service: &'static Service,
        _data: &'static str,
        unless: bool,
    ) -> Result<(), Failure> {
        self.calls.push(Call::Launcher(service.name.clone()));
        if unless {
            self.unless.push(service.name.clone());
        }
        match self.fail_launcher {
            Some((name, failure)) if name == service.name => Err(failure),
            _ => Ok(()),
        }
    }
    fn no_launcher(&mut self) {
        self.calls.push(Call::NoLauncher);
    }
    fn record(&mut self, record: &Record) {
        self.calls.push(Call::Record(Box::new(*record)));
    }
}

/// The image's own config, which mounts /tmp.
const IMAGE_CONFIG: &[u8] = include_bytes!("../../../images/init.toml");

fn emergency(fake: &mut Fake) -> Option<Failure> {
    run(fake).emergency
}

fn position(calls: &[Call], call: &Call) -> usize {
    calls
        .iter()
        .position(|c| c == call)
        .unwrap_or_else(|| panic!("{call:?} not in {calls:?}"))
}

#[test]
fn a_clean_boot_runs_every_step_in_order() {
    let mut fake = Fake::default();
    assert_eq!(emergency(&mut fake), None);
    // The cgroup steps are checked on their own below.
    let first = position(&fake.calls, &Call::RunNode("ninelives/network")) + 3;
    let cgroup_steps = cgroup_calls(&fake.calls).len();
    assert!(
        fake.calls[first..first + cgroup_steps]
            .iter()
            .all(|c| matches!(c, Call::Cgroup(_)))
    );
    fake.calls.drain(first..first + cgroup_steps);
    assert_eq!(
        fake.calls,
        vec![
            Call::Mount("/dev"),
            Call::OpenConsole,
            Call::Mount("/proc"),
            Call::ReadBootId,
            Call::Record(Box::new(Record::new(MachineState::Booting))),
            Call::Mount("/sys"),
            Call::Mount("/sys/fs/cgroup"),
            Call::Mount("/run"),
            Call::ReadConfig,
            Call::Mount("/tmp"),
            Call::MountData,
            Call::DataDir(String::new()),
            Call::DataDir("init".to_owned()),
            Call::DataDir("init/output".to_owned()),
            Call::DataDir("join".to_owned()),
            Call::DataDir("credentials".to_owned()),
            Call::DataDir("trust".to_owned()),
            Call::DataDir("tpm".to_owned()),
            Call::DataDir("credentials/time".to_owned()),
            Call::DataDir("credentials/time-host".to_owned()),
            Call::DataDir("credentials/network".to_owned()),
            Call::DataDir("credentials/network-parse".to_owned()),
            Call::Volumes,
            Call::PtpDevice(910),
            Call::Record(Box::new(Record {
                step: Some(ptp::STEP),
                result: Some("given"),
                ..Record::new(MachineState::Booting)
            })),
            Call::RunNode("ninelives"),
            Call::RunNode("ninelives/init"),
            Call::RunNode("ninelives/init/request"),
            Call::RunNode("resolv"),
            Call::RunNode("ninelives/network"),
            Call::EnableIocost,
            Call::Record(Box::new(iocost_record(Ok(iocost::Enabled::On)))),
            Call::SetHostname("ninelives".to_owned()),
            Call::LoopbackUp,
            Call::LockProcSys,
            Call::CtrlAltDelOff,
            Call::NoCoreDumps,
            Call::OpenWatchdog(60),
            Call::Record(Box::new(watchdog_record(Ok(watchdog::Opened::Petting(
                Ok(60)
            ))))),
            Call::OpenKernelLog,
            Call::Record(Box::new(kernel_log_record(Ok(())))),
            Call::OpenPowerButtons,
            Call::Record(Box::new(button_record(Ok("watching")))),
            Call::OpenRequest,
            Call::Record(Box::new(request_record(Ok(())))),
            Call::Launcher("time".to_owned()),
            Call::Record(Box::new(Record {
                service: Some("time"),
                step: Some("launcher"),
                result: Some("up"),
                ..Record::new(MachineState::Booting)
            })),
            Call::NoLauncher,
            Call::Record(Box::new(Record {
                service: Some("time-host"),
                step: Some("launcher"),
                result: Some("not forked: no host clock to keep"),
                ..Record::new(MachineState::Booting)
            })),
            Call::Launcher("network".to_owned()),
            Call::Record(Box::new(Record {
                service: Some("network"),
                step: Some("launcher"),
                result: Some("up"),
                ..Record::new(MachineState::Booting)
            })),
            Call::Launcher("network-parse".to_owned()),
            Call::Record(Box::new(Record {
                service: Some("network-parse"),
                step: Some("launcher"),
                result: Some("up"),
                ..Record::new(MachineState::Booting)
            })),
        ]
    );
}

fn iocost_record(enabled: Result<iocost::Enabled, i32>) -> Record {
    Record {
        step: Some("iocost"),
        result: enabled.ok().map(iocost::Enabled::result),
        error: enabled.err(),
        ..Record::new(MachineState::Booting)
    }
}

fn watchdog_record(opened: Result<watchdog::Opened, i32>) -> Record {
    Record {
        step: Some("watchdog"),
        result: opened.ok().map(watchdog::Opened::result),
        error: opened.map_or_else(Some, watchdog::Opened::error),
        ..Record::new(MachineState::Booting)
    }
}

#[test]
fn the_watchdog_is_recorded_and_never_stops_boot() {
    for (opened, result, error) in [
        (
            Ok(watchdog::Opened::Namespace),
            Some("not the machine's init"),
            None,
        ),
        (Ok(watchdog::Opened::Absent), Some("absent"), None),
        (Ok(watchdog::Opened::Petting(Ok(60))), Some("petting"), None),
        (
            Ok(watchdog::Opened::Petting(Err(22))),
            Some("petting at the driver's timeout"),
            Some(22),
        ),
        (Err(13), None, Some(13)),
    ] {
        let mut fake = Fake {
            watchdog: opened,
            ..Fake::default()
        };
        assert_eq!(emergency(&mut fake), None, "{opened:?}");
        let record = watchdog_record(opened);
        assert_eq!((record.result, record.error), (result, error));
        assert!(fake.calls.contains(&Call::Record(Box::new(record))));
    }
}

#[test]
fn the_watchdog_takes_the_configs_timeout() {
    let config: &'static [u8] = String::from_utf8(IMAGE_CONFIG.to_vec())
        .unwrap()
        .replace("watchdog_s = 60", "watchdog_s = 45")
        .into_bytes()
        .leak();
    let mut fake = Fake {
        config: Ok(config),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(fake.calls.contains(&Call::OpenWatchdog(45)));
}

#[test]
fn the_watchdog_is_opened_in_an_emergency_too_at_the_default_without_a_config() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(
        fake.calls
            .contains(&Call::OpenWatchdog(watchdog::DEFAULT_TIMEOUT_S))
    );
}

#[test]
fn without_dev_no_watchdog_is_opened() {
    let mut fake = Fake {
        fail_mount: Some("/dev"),
        ..Fake::default()
    };
    emergency(&mut fake);
    assert!(
        !fake
            .calls
            .iter()
            .any(|c| matches!(c, Call::OpenWatchdog(_)))
    );
}

#[test]
fn the_watchdog_is_opened_before_any_launcher() {
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let opened = fake
        .calls
        .iter()
        .position(|c| matches!(c, Call::OpenWatchdog(_)));
    let one = position(&fake.calls, &Call::Launcher("one".to_owned()));
    assert!(opened.is_some_and(|o| o < one));
}

fn kernel_log_record(result: Result<(), i32>) -> Record {
    Record {
        step: Some("kernel log"),
        result: result.is_ok().then_some("reading"),
        error: result.err(),
        ..Record::new(MachineState::Booting)
    }
}

#[test]
fn the_kernel_log_is_recorded_and_never_stops_boot() {
    for result in [Ok(()), Err(1)] {
        let mut fake = Fake {
            kernel_log: result,
            ..Fake::default()
        };
        assert_eq!(emergency(&mut fake), None, "{result:?}");
        assert!(
            fake.calls
                .contains(&Call::Record(Box::new(kernel_log_record(result))))
        );
    }
}

#[test]
fn the_kernel_log_is_opened_in_an_emergency_too_but_never_without_dev() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(fake.calls.contains(&Call::OpenKernelLog));
    let mut fake = Fake {
        fail_mount: Some("/dev"),
        ..Fake::default()
    };
    emergency(&mut fake);
    assert!(!fake.calls.contains(&Call::OpenKernelLog));
}

fn button_record(result: Result<&'static str, i32>) -> Record {
    Record {
        step: Some("power button"),
        result: result.ok(),
        error: result.err(),
        ..Record::new(MachineState::Booting)
    }
}

#[test]
fn the_power_button_is_recorded_and_never_stops_boot() {
    for (buttons, record) in [
        (Ok(0), button_record(Ok("none found"))),
        (Ok(2), button_record(Ok("watching"))),
        (Err(13), button_record(Err(13))),
    ] {
        let mut fake = Fake {
            buttons,
            ..Fake::default()
        };
        assert_eq!(emergency(&mut fake), None, "{buttons:?}");
        assert!(fake.calls.contains(&Call::Record(Box::new(record))));
    }
}

#[test]
fn the_power_button_is_watched_in_an_emergency_too() {
    // An emergency machine still answers a stop, so the button is opened.
    let mut fake = Fake {
        fail_mount: Some("/sys"),
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(fake.calls.contains(&Call::OpenPowerButtons));
}

#[test]
fn dev_is_mounted_first_so_later_failures_reach_the_console() {
    let mut fake = Fake::default();
    emergency(&mut fake);
    assert_eq!(fake.calls[0], Call::Mount("/dev"));
    assert_eq!(fake.calls[1], Call::OpenConsole);
}

#[test]
fn cgroup_is_mounted_after_sys() {
    let mut fake = Fake::default();
    emergency(&mut fake);
    assert!(
        position(&fake.calls, &Call::Mount("/sys"))
            < position(&fake.calls, &Call::Mount("/sys/fs/cgroup"))
    );
}

#[test]
fn a_failed_dev_still_opens_the_console_and_stops_the_mounts() {
    let mut fake = Fake {
        fail_mount: Some("/dev"),
        ..Fake::default()
    };
    let failure = emergency(&mut fake).unwrap();
    assert_eq!(failure.step, "mount /dev");
    assert_eq!(failure.errno, 16);
    assert_eq!(
        fake.calls,
        vec![
            Call::Mount("/dev"),
            Call::OpenConsole,
            Call::CtrlAltDelOff,
            Call::NoCoreDumps
        ]
    );
}

/// I19, fail closed: /proc/sys is locked whenever /proc is mounted, even
/// when a later mount failed.
#[test]
fn proc_sys_is_locked_after_any_failure_once_proc_is_mounted() {
    for target in ["/sys", "/sys/fs/cgroup", "/run", "/tmp"] {
        let mut fake = Fake {
            fail_mount: Some(target),
            ..Fake::default()
        };
        let failure = emergency(&mut fake).unwrap();
        assert_eq!(failure.step, format!("mount {target}"));
        assert!(fake.calls.contains(&Call::LockProcSys), "{target}");
        // The mounts after the failed one are not tried.
        let after = position(&fake.calls, &Call::Mount(target)) + 1;
        assert!(
            !fake.calls[after..]
                .iter()
                .any(|c| matches!(c, Call::Mount(_))),
            "{target}"
        );
    }
}

#[test]
fn proc_sys_is_not_touched_without_proc() {
    let mut fake = Fake {
        fail_mount: Some("/proc"),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake).unwrap().step, "mount /proc");
    assert!(!fake.calls.contains(&Call::LockProcSys));
    assert!(!fake.calls.contains(&Call::ReadBootId));
}

#[test]
fn a_failed_lockdown_is_an_emergency() {
    let mut fake = Fake {
        fail_lock: true,
        ..Fake::default()
    };
    let failure = emergency(&mut fake).unwrap();
    assert_eq!(failure.step, "remount /proc/sys");
    assert_eq!(failure.errno, 1);
}

#[test]
fn a_failed_lockdown_after_a_failed_mount_is_recorded_too() {
    let mut fake = Fake {
        fail_mount: Some("/run"),
        fail_lock: true,
        ..Fake::default()
    };
    // The first failure is the reason; the second is still on the console.
    assert_eq!(emergency(&mut fake).unwrap().step, "mount /run");
    assert!(fake.calls.iter().any(|c| matches!(
        c,
        Call::Record(r) if r.machine == MachineState::Emergency
            && r.step == Some("remount /proc/sys")
    )));
}

#[test]
fn a_failed_ctrl_alt_del_off_is_recorded_and_not_an_emergency() {
    let mut fake = Fake {
        fail_cad: true,
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(fake.calls.iter().any(|c| matches!(
        c,
        Call::Record(r) if r.step == Some("ctrl-alt-del off") && r.error == Some(22)
    )));
}

#[test]
fn without_dev_no_power_button_is_opened() {
    let mut fake = Fake {
        fail_mount: Some("/dev"),
        ..Fake::default()
    };
    emergency(&mut fake);
    assert!(!fake.calls.contains(&Call::OpenPowerButtons));
}

#[test]
fn a_clean_boot_returns_the_checked_config() {
    let mut fake = Fake::default();
    let Planned {
        config,
        emergency: failure,
        ..
    } = run(&mut fake);
    assert_eq!(failure, None);
    let config = config.expect("the config");
    assert_eq!(config.mounts.len(), 1);
    assert_eq!(config.machine.hostname, "ninelives");
}

#[test]
fn the_config_is_read_after_the_early_mounts() {
    let mut fake = Fake::default();
    emergency(&mut fake);
    assert!(position(&fake.calls, &Call::Mount("/run")) < position(&fake.calls, &Call::ReadConfig));
}

#[test]
fn a_failed_early_mount_leaves_the_config_unread() {
    let mut fake = Fake {
        fail_mount: Some("/run"),
        ..Fake::default()
    };
    let Planned {
        config,
        emergency: failure,
        ..
    } = run(&mut fake);
    assert_eq!(failure.unwrap().step, "mount /run");
    assert!(config.is_none());
    assert!(!fake.calls.contains(&Call::ReadConfig));
}

#[test]
fn a_config_that_cannot_be_read_is_an_emergency() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    let Planned {
        config,
        emergency: failure,
        ..
    } = run(&mut fake);
    assert_eq!(
        failure,
        Some(Failure {
            step: "read config",
            errno: 2,
        })
    );
    assert!(config.is_none());
    // Nothing the config would name is mounted, and /proc/sys is still locked.
    assert!(!fake.calls.contains(&Call::Mount("/tmp")));
    assert!(fake.calls.contains(&Call::LockProcSys));
}

#[test]
fn a_config_that_fails_its_checks_is_recorded_and_an_emergency() {
    let mut fake = Fake {
        config: Ok(b"version = 2\n"),
        ..Fake::default()
    };
    let Planned {
        config,
        emergency: failure,
        ..
    } = run(&mut fake);
    assert_eq!(
        failure,
        Some(Failure {
            step: "check config",
            errno: 22,
        })
    );
    assert!(config.is_none());
    assert!(fake.calls.iter().any(|c| matches!(
        c,
        Call::Record(r) if r.step == Some("check config")
            && r.error == Some(22)
            && r.result.is_some_and(|p| !p.is_empty())
    )));
    assert!(!fake.calls.contains(&Call::Mount("/tmp")));
}

#[test]
fn an_oversized_config_fails_its_checks() {
    let big: &'static [u8] = vec![b'#'; config::MAX_BYTES + 1].leak();
    let mut fake = Fake {
        config: Ok(big),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake).unwrap().step, "check config");
}

/// Step 3 fails closed like step 1: the first failed entry is the reason
/// and the entries after it are not tried.
#[test]
fn a_failed_config_mount_is_an_emergency_and_stops_the_rest() {
    let two: &'static [u8] = String::from_utf8(IMAGE_CONFIG.to_vec())
        .unwrap()
        .replace(
            "[[mount]]\ntarget = \"/tmp\"",
            "[[mount]]\ntarget = \"/srv\"\nfstype = \"tmpfs\"\noptions = \"nosuid,nodev\"\n\n[[mount]]\ntarget = \"/tmp\"",
        )
        .into_bytes()
        .leak();
    let mut fake = Fake {
        config: Ok(two),
        fail_mount: Some("/srv"),
        ..Fake::default()
    };
    let Planned {
        config,
        emergency: failure,
        ..
    } = run(&mut fake);
    assert!(config.is_some());
    assert_eq!(
        failure,
        Some(Failure {
            step: "mount /srv",
            errno: 16,
        })
    );
    assert!(!fake.calls.contains(&Call::Mount("/tmp")));
    assert!(fake.calls.contains(&Call::LockProcSys));
}

/// The image's config with two services that ask for `nofile`.
fn with_services() -> &'static [u8] {
    let service = |name: &str, uid: u32, nofile: u64| {
        format!(
            "[[service]]\n\
             name = \"{name}\"\n\
             roles = [\"core\", \"storage\", \"worker\"]\n\
             phase = 2\n\
             kind = \"long-running\"\n\
             exec = [\"/usr/bin/{name}\"]\n\
             uid = {uid}\n\
             gid = {uid}\n\
             seccomp = \"/usr/lib/ninelives/seccomp/{name}.bpf\"\n\
             landlock = {{ execute = [\"/usr\"], read = [\"/usr\"] }}\n\
             stop_timeout_s = 10\n\
             rlimits = {{ nofile = {nofile} }}\n\
             cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
             memory_max = \"64M\", io_weight = 100, pids_max = 16 }}\n"
        )
    };
    let text = format!(
        "{}\n{}\n{}",
        std::str::from_utf8(IMAGE_CONFIG).unwrap(),
        service("one", 1001, 4096),
        service("two", 1002, 65536),
    );
    Box::leak(text.into_bytes().into_boxed_slice())
}

/// [`with_services`] with a service whose `env_unless` file is in
/// another's state directory.
fn with_env_unless() -> &'static [u8] {
    let text = format!(
        "{}\n\
         [[service]]\n\
         name = \"keeper\"\n\
         roles = [\"core\", \"storage\", \"worker\"]\n\
         phase = 3\n\
         kind = \"once\"\n\
         exec = [\"/usr/bin/keeper\"]\n\
         uid = 1003\n\
         gid = 1003\n\
         state_dir = \"keeper\"\n\
         quota = \"1M\"\n\
         seccomp = \"/usr/lib/ninelives/seccomp/keeper.bpf\"\n\
         landlock = {{ execute = [\"/usr\"], write = [\"/var/lib/ninelives/keeper\"] }}\n\
         stop_timeout_s = 10\n\
         run_timeout_s = 10\n\
         cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
         memory_max = \"64M\", io_weight = 100, pids_max = 16 }}\n",
        std::str::from_utf8(with_services()).unwrap().replacen(
            "name = \"two\"\n",
            "name = \"two\"\nenv = { A = \"1\", B = \"2\" }\n\
                 env_unless = { file = \"/var/lib/ninelives/keeper/off\", drop = [\"A\"] }\n",
            1,
        ),
    );
    Box::leak(text.into_bytes().into_boxed_slice())
}

/// Step 9: a service's `env_unless` file is looked for as root before its
/// launcher is forked, and only for a service that has one. Found, it is
/// recorded and the launcher is told; not found, nothing is.
#[test]
fn boot_tells_a_launcher_whether_its_env_unless_file_is_there() {
    config::load(with_env_unless()).unwrap_or_else(|p| panic!("{p:#?}"));
    let mut fake = Fake {
        config: Ok(with_env_unless()),
        present: vec!["keeper/off"],
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert_eq!(fake.unless, ["two"]);
    let asked: Vec<&Call> = fake
        .calls
        .iter()
        .filter(|c| matches!(c, Call::Present(_)))
        .collect();
    assert_eq!(asked, [&Call::Present("keeper/off".to_owned())]);
    let found = fake
        .calls
        .iter()
        .position(|c| {
            matches!(c, Call::Record(r) if r.service == Some("two")
                && r.step == Some(ENV_UNLESS)
                && r.result == Some(ENV_UNLESS_FOUND))
        })
        .unwrap();
    let launched = position(&fake.calls, &Call::Launcher("two".to_owned()));
    assert!(found < launched);
    assert!(position(&fake.calls, &Call::Present("keeper/off".to_owned())) < launched);

    let mut fake = Fake {
        config: Ok(with_env_unless()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(fake.unless.is_empty());
    assert!(
        !fake
            .calls
            .iter()
            .any(|c| matches!(c, Call::Record(r) if r.step == Some(ENV_UNLESS)))
    );
}

#[test]
fn the_config_with_services_passes() {
    assert!(
        config::load(with_services()).is_ok(),
        "{:?}",
        config::load(with_services()).err()
    );
}

#[test]
fn nofile_is_raised_to_the_largest_any_service_asks_for() {
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(fake.calls.contains(&Call::RaiseNofile(65536)));
    // Before the drop's caller forks anything, and after the core limit.
    assert!(
        position(&fake.calls, &Call::NoCoreDumps)
            < position(&fake.calls, &Call::RaiseNofile(65536))
    );
}

#[test]
fn without_a_service_that_asks_nofile_is_left_alone() {
    let mut fake = Fake::default();
    emergency(&mut fake);
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::RaiseNofile(_))));
}

#[test]
fn the_host_name_and_loopback_come_after_the_configs_mounts() {
    let mut fake = Fake::default();
    emergency(&mut fake);
    let tmp = position(&fake.calls, &Call::Mount("/tmp"));
    let host = position(&fake.calls, &Call::SetHostname("ninelives".to_owned()));
    let lo = position(&fake.calls, &Call::LoopbackUp);
    assert!(tmp < host && host < lo);
}

/// The image's config on a machine that runs guests, some of them on the
/// machines' own network.
fn with_lan(lan: bool) -> &'static [u8] {
    let mut text = format!(
        "{}\n[guest]\nsubnets = [\"10.20.0.0/16\"]\nmachines = [\"10.77.0.0/20\"]\nlease_s = 600\n",
        std::str::from_utf8(IMAGE_CONFIG).unwrap()
    );
    if lan {
        text.push_str("\n[lan]\nguests = [\"10.77.12.0/22\"]\n");
    }
    Box::leak(text.into_bytes().into_boxed_slice())
}

#[test]
fn nll0_is_made_after_loopback_and_before_the_launchers_and_says_its_port() {
    let mut fake = Fake {
        config: Ok(with_lan(true)),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, None);
    let lo = position(&fake.calls, &Call::LoopbackUp);
    let lan = position(&fake.calls, &Call::LanBridge);
    let launcher = fake
        .calls
        .iter()
        .position(|c| matches!(c, Call::Launcher(_)))
        .unwrap();
    assert!(lo < lan && lan < launcher);
    assert!(fake.calls.contains(&Call::Record(Box::new(Record {
        step: Some(lan::STEP),
        action: Some("enp1s0"),
        result: Some("made"),
        ..Record::new(MachineState::Booting)
    }))));
}

#[test]
fn without_both_lan_and_guest_there_is_no_nll0() {
    for config in [IMAGE_CONFIG, with_lan(false)] {
        let mut fake = Fake {
            config: Ok(config),
            ..Fake::default()
        };
        run(&mut fake);
        assert!(!fake.calls.contains(&Call::LanBridge));
    }
    // A core machine or an issuer of such a cluster has `[lan]` alone.
    let text = format!(
        "{}\n[lan]\nguests = [\"10.77.12.0/22\"]\n",
        std::str::from_utf8(IMAGE_CONFIG).unwrap()
    );
    let mut fake = Fake {
        config: Ok(Box::leak(text.into_bytes().into_boxed_slice())),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(!fake.calls.contains(&Call::LanBridge));
}

#[test]
fn a_failed_nll0_is_degraded_and_boot_goes_on() {
    let failure = Failure {
        step: "lan bridge: no NIC",
        errno: 19,
    };
    let mut fake = Fake {
        config: Ok(with_lan(true)),
        lan: Err(failure),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, Some(failure));
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(booting("lan bridge: no NIC", 19))))
    );
    assert!(fake.calls.iter().any(|c| matches!(c, Call::Launcher(_))));
}

#[test]
fn an_emergency_before_it_makes_no_nll0() {
    let mut fake = Fake {
        config: Ok(with_lan(true)),
        fail_loopback: true,
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(!fake.calls.contains(&Call::LanBridge));
}

#[test]
fn a_failed_host_name_is_recorded_and_not_an_emergency() {
    let mut fake = Fake {
        fail_hostname: true,
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(booting("host name", 1))))
    );
}

#[test]
fn a_failed_loopback_is_an_emergency_that_still_locks_proc_sys() {
    let mut fake = Fake {
        fail_loopback: true,
        config: Ok(with_services()),
        ..Fake::default()
    };
    let failure = emergency(&mut fake).unwrap();
    assert_eq!(failure.step, "loopback up");
    assert_eq!(failure.errno, 19);
    assert!(fake.calls.contains(&Call::LockProcSys));
    assert!(fake.calls.contains(&Call::NoCoreDumps));
    // An emergency machine starts nothing, so it needs no higher limit.
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::RaiseNofile(_))));
}

#[test]
fn failed_limits_are_recorded_and_not_an_emergency() {
    let mut fake = Fake {
        fail_core: true,
        fail_nofile: true,
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(booting("core limit", 1))))
    );
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(booting("nofile limit", 1))))
    );
}

#[test]
fn without_a_config_neither_host_name_nor_loopback_is_touched() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake).unwrap().step, "read config");
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::SetHostname(_))));
    assert!(!fake.calls.contains(&Call::LoopbackUp));
    // The core limit needs no config.
    assert!(fake.calls.contains(&Call::NoCoreDumps));
}

fn cgroup_calls(calls: &[Call]) -> Vec<cgroups::Step> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Cgroup(step) => Some(step.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn the_cgroup_tree_is_every_services_plan_after_the_configs_mounts() {
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let config = config::load(with_services()).unwrap();
    let services: Vec<&config::Service> = config.services.iter().collect();
    let plan = cgroups::plan(&services, 900);
    assert_eq!(cgroup_calls(&fake.calls), plan);
    // Both services' groups, whatever the role.
    assert!(plan.contains(&cgroups::Step::Mkdir("ninelives/system/one".to_owned())));
    assert!(plan.contains(&cgroups::Step::Mkdir("ninelives/system/two".to_owned())));
    let first = position(&fake.calls, &Call::Cgroup(plan[0].clone()));
    assert!(position(&fake.calls, &Call::Mount("/tmp")) < first);
    let last = position(&fake.calls, &Call::Cgroup(plan[plan.len() - 1].clone()));
    assert!(last < position(&fake.calls, &Call::SetHostname("ninelives".to_owned())));
}

#[test]
fn a_failed_cgroup_step_is_an_emergency_that_stops_the_tree() {
    let mut fake = Fake {
        config: Ok(with_services()),
        fail_cgroup: Some(1),
        ..Fake::default()
    };
    let failure = emergency(&mut fake).unwrap();
    assert_eq!(failure.step, "cgroup mkdir ninelives");
    assert_eq!(failure.errno, 13);
    // Nothing after the failed step, and nothing that would start services.
    assert_eq!(cgroup_calls(&fake.calls).len(), 2);
    assert!(!fake.calls.contains(&Call::LoopbackUp));
    assert!(fake.calls.contains(&Call::LockProcSys));
}

#[test]
fn a_failed_cgroup_write_or_chown_names_its_file() {
    let config = config::load(with_services()).unwrap();
    let services: Vec<&config::Service> = config.services.iter().collect();
    let plan = cgroups::plan(&services, 900);
    let write = plan
        .iter()
        .position(|s| {
            matches!(
                s,
                cgroups::Step::Write {
                    file: "memory.max",
                    ..
                }
            )
        })
        .unwrap();
    let own = plan
        .iter()
        .position(|s| matches!(s, cgroups::Step::Own { .. }))
        .unwrap();
    for (index, step) in [
        (0, "cgroup write cgroup.subtree_control"),
        (write, "cgroup write ninelives/system/time/memory.max"),
        (own, "cgroup chown ninelives/system/time/cgroup.procs"),
    ] {
        let mut fake = Fake {
            config: Ok(with_services()),
            fail_cgroup: Some(index),
            ..Fake::default()
        };
        assert_eq!(emergency(&mut fake).unwrap().step, step);
    }
}

#[test]
fn without_a_config_no_cgroup_is_touched() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    emergency(&mut fake);
    assert!(cgroup_calls(&fake.calls).is_empty());
}

#[test]
fn the_data_partition_comes_after_the_configs_mounts_and_before_the_cgroups() {
    let mut fake = Fake::default();
    run(&mut fake);
    let data = position(&fake.calls, &Call::MountData);
    assert!(position(&fake.calls, &Call::Mount("/tmp")) < data);
    let first_cgroup = fake
        .calls
        .iter()
        .position(|c| matches!(c, Call::Cgroup(_)))
        .unwrap_or(usize::MAX);
    assert!(data < first_cgroup);
}

#[test]
fn a_missing_data_partition_is_recorded_and_degraded_and_boot_goes_on() {
    let failure = Failure {
        step: crate::data::NOT_FOUND,
        errno: 110,
    };
    let mut fake = Fake {
        fail_data: Some(failure),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, Some(failure));
    assert!(planned.config.is_some());
    let recorded = Call::Record(Box::new(Record {
        step: Some(crate::data::NOT_FOUND),
        error: Some(110),
        ..Record::new(MachineState::Booting)
    }));
    let at = position(&fake.calls, &recorded);
    assert_eq!(fake.calls.get(at - 1), Some(&Call::MountData));
    // The rest of boot still runs: the cgroups, the host name, loopback.
    assert!(!cgroup_calls(&fake.calls).is_empty());
    assert!(fake.calls.contains(&Call::LoopbackUp));
}

#[test]
fn without_a_config_or_after_an_emergency_no_data_partition_is_mounted() {
    for mut fake in [
        Fake {
            config: Err(2),
            ..Fake::default()
        },
        Fake {
            fail_mount: Some("/tmp"),
            ..Fake::default()
        },
    ] {
        let planned = run(&mut fake);
        assert!(planned.emergency.is_some());
        assert_eq!(planned.degraded, None);
        assert!(!fake.calls.contains(&Call::MountData));
    }
}

#[test]
fn every_data_dir_follows_the_mount_and_comes_before_the_cgroups() {
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    run(&mut fake);
    let dirs: Vec<&str> = fake
        .calls
        .iter()
        .filter_map(|c| match c {
            Call::DataDir(p) => Some(p.as_str()),
            _ => None,
        })
        .collect();
    let config = match config::load(with_services()) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    };
    let planned: Vec<String> = data::dirs(&config).into_iter().map(|d| d.path).collect();
    assert_eq!(dirs, planned.iter().map(String::as_str).collect::<Vec<_>>());
    let last_dir = fake
        .calls
        .iter()
        .rposition(|c| matches!(c, Call::DataDir(_)))
        .unwrap_or(0);
    assert!(position(&fake.calls, &Call::MountData) < last_dir);
    let first_cgroup = fake
        .calls
        .iter()
        .position(|c| matches!(c, Call::Cgroup(_)))
        .unwrap_or(0);
    assert!(last_dir < first_cgroup);
}

#[test]
fn a_failed_data_dir_is_degraded_and_stops_the_rest() {
    let mut fake = Fake {
        fail_dir: Some(("join", data::Stage::Dir)),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    let failure = Failure {
        step: "data dir /join",
        errno: 13,
    };
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, Some(failure));
    assert!(
        !fake
            .calls
            .contains(&Call::DataDir("credentials".to_owned()))
    );
    assert!(fake.calls.contains(&Call::Record(Box::new(Record {
        step: Some("data dir /join"),
        error: Some(13),
        ..Record::new(MachineState::Booting)
    }))));
    // Boot goes on.
    assert!(fake.calls.contains(&Call::LoopbackUp));
}

/// A project or quota that cannot be set is recorded as that, so the
/// console says which part of the directory failed.
#[test]
fn a_failed_project_or_quota_names_itself() {
    for (stage, step) in [
        (data::Stage::Project, "data project /trust"),
        (data::Stage::Quota, "data quota /trust"),
    ] {
        let mut fake = Fake {
            fail_dir: Some(("trust", stage)),
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!(planned.degraded, Some(Failure { step, errno: 13 }));
    }
}

#[test]
fn without_the_data_partition_no_dir_is_made() {
    let mut fake = Fake {
        fail_data: Some(Failure {
            step: crate::data::NOT_FOUND,
            errno: 110,
        }),
        ..Fake::default()
    };
    run(&mut fake);
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::DataDir(_))));
}

fn launcher_records(calls: &[Call]) -> Vec<Record> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Record(r) if r.service.is_some() => Some(**r),
            _ => None,
        })
        .collect()
}

/// Step 9: a launcher per service, whatever the role, each recorded, after
/// the power button and so after everything PID 1 opens as root.
#[test]
fn every_service_gets_a_launcher_after_the_power_button() {
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    // The image's own services come first, then the test's two.
    let time = position(&fake.calls, &Call::Launcher("time".to_owned()));
    let one = position(&fake.calls, &Call::Launcher("one".to_owned()));
    let two = position(&fake.calls, &Call::Launcher("two".to_owned()));
    assert!(position(&fake.calls, &Call::OpenPowerButtons) < time);
    assert!(position(&fake.calls, &Call::RaiseNofile(65536)) < one);
    assert!(time < one && one < two);
    let mut records = launcher_records(&fake.calls);
    assert_eq!(records.len(), 6);
    // All but the one that keeps the clock where there is no KVM clock.
    let host = records.remove(1);
    assert_eq!(host.service, Some(ptp::HOST_SERVICE));
    assert_eq!(host.result, Some(ptp::NOT_VOUCHED));
    for (record, name) in records
        .iter()
        .zip(["time", "network", "network-parse", "one", "two"])
    {
        assert_eq!(record.service, Some(name));
        assert_eq!(record.step, Some("launcher"));
        assert_eq!(record.result, Some("up"));
        assert_eq!(record.error, None);
    }
}

/// A launcher that fails is recorded with its step and errno; the others
/// still get theirs and the machine is not an emergency.
#[test]
fn a_failed_launcher_is_recorded_and_boot_goes_on() {
    let mut fake = Fake {
        config: Ok(with_services()),
        fail_launcher: Some((
            "one",
            Failure {
                step: "launcher: setresuid",
                errno: 1,
            },
        )),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(fake.calls.contains(&Call::Launcher("two".to_owned())));
    let records = launcher_records(&fake.calls);
    let one = records.iter().find(|r| r.service == Some("one")).unwrap();
    assert_eq!(one.step, Some("launcher: setresuid"));
    assert_eq!(one.result, None);
    assert_eq!(one.error, Some(1));
    let two = records.iter().find(|r| r.service == Some("two")).unwrap();
    assert_eq!(two.result, Some("up"));
}

/// No launcher in an emergency: a machine that runs nothing needs none, and
/// none without a config.
#[test]
fn an_emergency_or_a_missing_config_forks_no_launcher() {
    let mut fake = Fake {
        config: Ok(with_services()),
        fail_loopback: true,
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::Launcher(_))));

    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::Launcher(_))));
}

/// `/run` gets its nodes on a degraded machine too, since the network
/// service and the request FIFO are needed there; the data partition's
/// failure stays the reason.
#[test]
fn run_nodes_are_made_without_the_data_partition() {
    let missing = Failure {
        step: crate::data::NOT_FOUND,
        errno: 110,
    };
    let mut fake = Fake {
        fail_data: Some(missing),
        fail_node: Some("resolv"),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert!(
        fake.calls
            .contains(&Call::RunNode("ninelives/init/request"))
    );
    assert_eq!(planned.degraded, Some(missing));
    assert!(fake.calls.contains(&Call::Record(Box::new(Record {
        step: Some("run /run/resolv"),
        error: Some(13),
        ..Record::new(MachineState::Booting)
    }))));
}

/// A node that cannot be made is `degraded`, the rest are not tried, and
/// the boot goes on into the cgroups.
#[test]
fn a_failed_run_node_is_degraded_and_stops_the_rest() {
    let mut fake = Fake {
        fail_node: Some("ninelives/init"),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(
        planned.degraded,
        Some(Failure {
            step: "run /run/ninelives/init",
            errno: 13
        })
    );
    assert!(!fake.calls.contains(&Call::RunNode("resolv")));
    assert!(fake.calls.iter().any(|c| matches!(c, Call::Cgroup(_))));
}

/// No node in an emergency or without a config.
#[test]
fn an_emergency_makes_no_run_node() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    run(&mut fake);
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::RunNode(_))));
}

fn request_record(result: Result<(), i32>) -> Record {
    Record {
        step: Some("request fifo"),
        result: result.is_ok().then_some("watching"),
        error: result.err(),
        ..Record::new(MachineState::Booting)
    }
}

#[test]
fn a_failed_request_fifo_is_recorded_and_never_stops_boot() {
    let mut fake = Fake {
        request: Err(2),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, None);
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(request_record(Err(2)))))
    );
}

#[test]
fn the_request_fifo_is_opened_on_a_degraded_machine_but_not_in_an_emergency() {
    let mut fake = Fake {
        fail_data: Some(Failure {
            step: "data partition",
            errno: 2,
        }),
        ..Fake::default()
    };
    assert!(run(&mut fake).degraded.is_some());
    assert!(fake.calls.contains(&Call::OpenRequest));
    let mut fake = Fake {
        fail_mount: Some("/sys"),
        ..Fake::default()
    };
    assert!(emergency(&mut fake).is_some());
    assert!(!fake.calls.contains(&Call::OpenRequest));
}

#[test]
fn the_request_fifo_is_opened_before_any_launcher() {
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(
        position(&fake.calls, &Call::OpenRequest)
            < position(&fake.calls, &Call::Launcher("one".to_owned()))
    );
}

/// iocost comes before every cgroup step, since the limits' `io.weight`
/// needs it; a failure is recorded and `degraded`, and the tree is still
/// written, since only the weights are lost.
#[test]
fn iocost_comes_before_the_limits_and_a_failure_is_degraded() {
    let mut fake = Fake::default();
    let planned = run(&mut fake);
    assert_eq!(planned.degraded, None);
    let iocost = position(&fake.calls, &Call::EnableIocost);
    let first_cgroup = fake
        .calls
        .iter()
        .position(|c| matches!(c, Call::Cgroup(_)))
        .unwrap();
    assert!(iocost < first_cgroup);

    let mut fake = Fake {
        iocost: Err(13),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(
        planned.degraded,
        Some(Failure {
            step: "iocost",
            errno: 13,
        })
    );
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(iocost_record(Err(13)))))
    );
    assert!(!cgroup_calls(&fake.calls).is_empty());
    assert!(fake.calls.contains(&Call::OpenRequest));
}

/// PID 1 of a namespace leaves the host's disk alone, and that is no
/// reason to be `degraded`.
#[test]
fn iocost_in_a_namespace_is_recorded_and_changes_nothing() {
    let mut fake = Fake {
        iocost: Ok(iocost::Enabled::Namespace),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.degraded, None);
    assert!(fake.calls.contains(&Call::Record(Box::new(iocost_record(Ok(
        iocost::Enabled::Namespace
    ))))));
}

/// An earlier reason to be `degraded` stays the reason; an emergency, or
/// no config, tries no iocost at all.
#[test]
fn iocost_keeps_an_earlier_reason_and_runs_only_with_a_config() {
    let missing = Failure {
        step: crate::data::NOT_FOUND,
        errno: 110,
    };
    let mut fake = Fake {
        fail_data: Some(missing),
        iocost: Err(13),
        ..Fake::default()
    };
    assert_eq!(run(&mut fake).degraded, Some(missing));
    assert!(fake.calls.contains(&Call::EnableIocost));

    for mut fake in [
        Fake {
            config: Err(2),
            ..Fake::default()
        },
        Fake {
            fail_mount: Some("/proc"),
            ..Fake::default()
        },
    ] {
        assert!(emergency(&mut fake).is_some());
        assert!(!fake.calls.contains(&Call::EnableIocost));
    }
}

/// The image's config with a join, the `first_boot` service.
fn with_join() -> &'static [u8] {
    let text = format!(
        "{}\n[[service]]\n\
         name = \"join\"\n\
         roles = [\"core\", \"storage\", \"worker\"]\n\
         phase = 2\n\
         kind = \"once\"\n\
         first_boot = true\n\
         exec = [\"/usr/lib/ninelives/nl-join\", \"--data\", \"/var/lib/ninelives\"]\n\
         uid = 1003\n\
         gid = 1003\n\
         seccomp = \"/usr/lib/ninelives/seccomp/join.bpf\"\n\
         landlock.execute = [\"/usr\"]\n\
         landlock.write = [\"/var/lib/ninelives/join\"]\n\
         stop_timeout_s = 5\n\
         run_timeout_s = 300\n\
         cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
         memory_max = \"128M\", io_weight = 100, pids_max = 16 }}\n",
        std::str::from_utf8(IMAGE_CONFIG).unwrap(),
    );
    Box::leak(text.into_bytes().into_boxed_slice())
}

fn config_partition_records(calls: &[Call]) -> Vec<Record> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Record(r)
                if r.step == Some(CONFIG_PARTITION)
                    || r.step.is_some_and(|s| s.starts_with("config partition: ")) =>
            {
                Some(**r)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn the_config_with_a_join_passes() {
    assert!(
        config::load(with_join()).is_ok(),
        "{:?}",
        config::load(with_join()).err()
    );
}

/// Step 4 on a first boot: after the data partition, before its dirs and
/// long before the launchers, the config partition is opened and recorded.
#[test]
fn a_first_boot_opens_the_config_partition_before_the_launchers() {
    let mut fake = Fake {
        config: Ok(with_join()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let mount = position(&fake.calls, &Call::MountData);
    let role = position(&fake.calls, &Call::Absent("join/role".to_owned()));
    let open = position(&fake.calls, &Call::OpenConfigPartition("ninelives-config"));
    let join = position(&fake.calls, &Call::Launcher("join".to_owned()));
    assert!(mount < role && role < open && open < join);
    assert!(open < position(&fake.calls, &Call::OpenPowerButtons));
    let records = config_partition_records(&fake.calls);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].service, Some("join"));
    assert_eq!(records[0].step, Some(CONFIG_PARTITION));
    assert_eq!(records[0].result, Some("opened"));
    assert_eq!(records[0].error, None);
}

/// A role on the data partition means the join has run: nothing is opened,
/// and nothing recorded.
#[test]
fn a_role_on_the_data_partition_opens_nothing() {
    let mut fake = Fake {
        config: Ok(with_join()),
        absent: false,
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(fake.calls.contains(&Call::Absent("join/role".to_owned())));
    assert!(
        !fake
            .calls
            .iter()
            .any(|c| matches!(c, Call::OpenConfigPartition(_)))
    );
    assert!(config_partition_records(&fake.calls).is_empty());
}

/// Without a join, or without the data partition to say whether it has
/// run, the role is not read and nothing is opened.
#[test]
fn no_join_or_no_data_partition_opens_nothing() {
    for mut fake in [
        Fake::default(),
        Fake {
            config: Ok(with_join()),
            fail_data: Some(Failure {
                step: crate::data::NOT_FOUND,
                errno: 110,
            }),
            ..Fake::default()
        },
        Fake {
            config: Ok(with_join()),
            fail_mount: Some("/tmp"),
            ..Fake::default()
        },
    ] {
        run(&mut fake);
        assert!(!fake.calls.iter().any(|c| matches!(c, Call::Absent(_))));
        assert!(
            !fake
                .calls
                .iter()
                .any(|c| matches!(c, Call::OpenConfigPartition(_)))
        );
    }
}

fn tpm_records(calls: &[Call]) -> Vec<Record> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Record(r)
                if r.step == Some(tpm::DEVICE_STEP) || r.step == Some(tpm::EVENT_LOG_STEP) =>
            {
                Some(**r)
            }
            _ => None,
        })
        .collect()
}

fn join_holder() -> tpm::Holder {
    let c = config::load(with_join()).unwrap();
    tpm::Holder {
        uid: 1003,
        gid: 1003,
        dir_gid: c.machine.init_gid,
    }
}

/// Step 5 on a first boot: once `$DATA/join` is made, the device goes to
/// the join's own group and the log is copied, each recorded, all before
/// any launcher.
#[test]
fn a_first_boot_gives_the_join_the_tpm_after_its_directory() {
    let mut fake = Fake {
        config: Ok(with_join()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let holder = join_holder();
    assert_eq!(
        tpm::holder(&config::load(with_join()).unwrap()),
        Some(holder)
    );
    let dir = position(&fake.calls, &Call::DataDir("join".to_owned()));
    // No `nl-tpm` in this config: the owner stays root.
    let access = tpm::Access { uid: 0, gid: 1003 };
    let device = position(&fake.calls, &Call::TpmDevice(access));
    let log = position(&fake.calls, &Call::EventLog(holder));
    let launcher = fake
        .calls
        .iter()
        .position(|c| matches!(c, Call::Launcher(_)))
        .unwrap();
    assert!(dir < device && device < log && log < launcher);
    let records = tpm_records(&fake.calls);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].step, Some(tpm::DEVICE_STEP));
    assert_eq!(records[0].result, Some("given"));
    assert_eq!(records[1].step, Some(tpm::EVENT_LOG_STEP));
    assert_eq!(records[1].result, Some("copied"));
    assert!(records.iter().all(|r| r.error.is_none()));
}

fn with_nl_tpm() -> &'static [u8] {
    let text = format!(
        "{}{}",
        crate::config::tests::VALID,
        crate::config::tests::NL_TPM
    );
    Box::leak(text.into_bytes().into_boxed_slice())
}

/// With `nl-tpm`: on the join's first boot the device is the join's group
/// and `nl-tpm`'s owner, since `nl-tpm` starts once the join exits 0 in the
/// same boot; on a later boot it is `nl-tpm`'s alone and no log is copied.
/// Either way `/run/ninelives/tpm` is `nl-tpm`'s.
#[test]
fn nl_tpm_gets_the_tpm_with_the_join_and_alone_after() {
    for (absent, access, log) in [
        (
            true,
            tpm::Access {
                uid: 1200,
                gid: 1003,
            },
            true,
        ),
        (false, tpm::Access { uid: 0, gid: 1200 }, false),
    ] {
        let mut fake = Fake {
            config: Ok(with_nl_tpm()),
            absent,
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!((planned.emergency, planned.degraded), (None, None));
        assert!(fake.calls.contains(&Call::TpmDevice(access)), "{access:?}");
        assert_eq!(
            fake.calls.iter().any(|c| matches!(c, Call::EventLog(_))),
            log
        );
        assert!(fake.calls.contains(&Call::RunNode(crate::runtime::TPM_DIR)));
    }
}

/// No TPM, or a device that could not be given: no securityfs, no copy,
/// and boot goes on, neither degraded nor an emergency.
#[test]
fn without_the_device_no_log_is_copied_and_boot_goes_on() {
    for (device, result, error) in [
        (Ok(tpm::Device::Absent), Some("absent"), None),
        (Err(19), None, Some(19)),
    ] {
        let mut fake = Fake {
            config: Ok(with_join()),
            tpm_device: device,
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!((planned.emergency, planned.degraded), (None, None));
        assert!(!fake.calls.iter().any(|c| matches!(c, Call::EventLog(_))));
        let records = tpm_records(&fake.calls);
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].result, records[0].error), (result, error));
    }
}

/// A log that is missing, too long or not copied is recorded, and boot
/// goes on.
#[test]
fn the_logs_outcome_is_recorded_and_never_stops_boot() {
    for (log, result, error) in [
        (Ok(tpm::Log::Absent), Some("absent"), None),
        (Ok(tpm::Log::TooLong), Some("too long"), None),
        (Err(28), None, Some(28)),
    ] {
        let mut fake = Fake {
            config: Ok(with_join()),
            event_log: log,
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!((planned.emergency, planned.degraded), (None, None));
        let records = tpm_records(&fake.calls);
        assert_eq!(records.len(), 2);
        assert_eq!((records[1].result, records[1].error), (result, error));
    }
}

/// On a later boot, without a join, or where `$DATA/join` could not be
/// made, the TPM is left to root.
#[test]
fn the_tpm_is_left_to_root_but_on_a_join_s_first_boot() {
    for mut fake in [
        Fake {
            config: Ok(with_join()),
            absent: false,
            ..Fake::default()
        },
        Fake::default(),
        Fake {
            config: Ok(with_join()),
            fail_dir: Some(("join", data::Stage::Dir)),
            ..Fake::default()
        },
        Fake {
            config: Ok(with_join()),
            fail_data: Some(Failure {
                step: crate::data::NOT_FOUND,
                errno: 110,
            }),
            ..Fake::default()
        },
    ] {
        run(&mut fake);
        assert!(
            !fake
                .calls
                .iter()
                .any(|c| matches!(c, Call::TpmDevice(_) | Call::EventLog(_)))
        );
        assert!(tpm_records(&fake.calls).is_empty());
    }
}

/// A check that fails is recorded with its step and errno and boot goes on,
/// neither degraded nor an emergency: the join fails closed without fd 3.
#[test]
fn a_failed_config_partition_is_recorded_and_boot_goes_on() {
    let failure = Failure {
        step: crate::config_partition::OVERLAP,
        errno: 22,
    };
    let mut fake = Fake {
        config: Ok(with_join()),
        failed_partitions: vec![("ninelives-config", failure)],
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, None);
    assert!(fake.calls.contains(&Call::Launcher("join".to_owned())));
    let records = config_partition_records(&fake.calls);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].step, Some(crate::config_partition::OVERLAP));
    assert_eq!(records[0].result, None);
    assert_eq!(records[0].error, Some(22));
}

/// The image's config with a provisioning service, as an issuer has
/// (issuer.md, "Where it runs"): `config_partition` and no join.
fn with_provisioning() -> &'static [u8] {
    let text = format!(
        "{}\n[[service]]\n\
         name = \"issuer-provision\"\n\
         roles = [\"core\", \"storage\", \"worker\"]\n\
         phase = 2\n\
         kind = \"once\"\n\
         config_partition = \"issuer/registry\"\n\
         exec = [\"/usr/lib/ninelives/nl-issuer\", \"provision\", \"--data\", \"/var/lib/ninelives\"]\n\
         uid = 1010\n\
         gid = 1010\n\
         state_dir = \"issuer\"\n\
         quota = \"64M\"\n\
         seccomp = \"/usr/lib/ninelives/seccomp/issuer.bpf\"\n\
         landlock.execute = [\"/usr\"]\n\
         landlock.write = [\"/var/lib/ninelives/issuer\"]\n\
         stop_timeout_s = 5\n\
         run_timeout_s = 300\n\
         cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
         memory_max = \"128M\", io_weight = 100, pids_max = 16 }}\n",
        std::str::from_utf8(IMAGE_CONFIG).unwrap(),
    );
    Box::leak(text.into_bytes().into_boxed_slice())
}

#[test]
fn the_config_with_a_provisioning_service_passes() {
    assert!(
        config::load(with_provisioning()).is_ok(),
        "{:?}",
        config::load(with_provisioning()).err()
    );
}

/// The same step 4 for the `config_partition` service: its own file, not
/// the role, decides, and the partition is opened before its launcher.
#[test]
fn an_absent_provisioning_file_opens_the_config_partition() {
    let mut fake = Fake {
        config: Ok(with_provisioning()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(!fake.calls.contains(&Call::Absent("join/role".to_owned())));
    let gate = position(&fake.calls, &Call::Absent("issuer/registry".to_owned()));
    let open = position(&fake.calls, &Call::OpenConfigPartition("ninelives-config"));
    let launcher = position(&fake.calls, &Call::Launcher("issuer-provision".to_owned()));
    assert!(position(&fake.calls, &Call::MountData) < gate);
    assert!(gate < open && open < launcher);
    let records = config_partition_records(&fake.calls);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].service, Some("issuer-provision"));
    assert_eq!(records[0].step, Some(CONFIG_PARTITION));
    assert_eq!(records[0].result, Some("opened"));
}

/// Its file present (provisioned), or anything there but "no such file",
/// opens nothing and records nothing.
#[test]
fn a_present_provisioning_file_opens_nothing() {
    let mut fake = Fake {
        config: Ok(with_provisioning()),
        absent: false,
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(
        fake.calls
            .contains(&Call::Absent("issuer/registry".to_owned()))
    );
    assert!(
        !fake
            .calls
            .iter()
            .any(|c| matches!(c, Call::OpenConfigPartition(_)))
    );
    assert!(config_partition_records(&fake.calls).is_empty());
}

fn ptp_records(calls: &[Call]) -> Vec<Record> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Record(r) if r.step == Some(ptp::STEP) => Some(**r),
            _ => None,
        })
        .collect()
}

/// The hypervisor's clock goes to the time service's group on every boot,
/// with or without the data partition, before any service runs; whatever
/// came of it, boot goes on, neither degraded nor an emergency.
#[test]
fn the_ptp_clock_goes_to_the_time_service_and_never_stops_boot() {
    for (device, result, error) in [
        (Ok(ptp::Device::Given), Some("given"), None),
        (Ok(ptp::Device::Absent), Some("absent"), None),
        (Ok(ptp::Device::NotKvm), Some("not the KVM clock"), None),
        (Err(19), None, Some(19)),
    ] {
        for fail_data in [
            None,
            Some(Failure {
                step: "mount data",
                errno: 5,
            }),
        ] {
            let mut fake = Fake {
                ptp_device: device,
                fail_data,
                ..Fake::default()
            };
            let planned = run(&mut fake);
            assert_eq!(planned.emergency, None);
            assert!(fake.calls.contains(&Call::PtpDevice(910)));
            let records = ptp_records(&fake.calls);
            assert_eq!(records.len(), 1);
            assert_eq!((records[0].result, records[0].error), (result, error));
            // The time service's sandbox names the device, so it has a
            // launcher only where the clock was given.
            let given = device == Ok(ptp::Device::Given);
            let clock = if given {
                ptp::Clock::Kvm
            } else {
                ptp::Clock::None
            };
            assert_eq!(planned.clock, clock);
            let forked = fake.calls.contains(&Call::Launcher("time".to_owned()));
            assert_eq!(forked, given);
            // The host didn't vouch for its own, so `time-host` has none.
            let without = fake.calls.iter().filter(|c| **c == Call::NoLauncher);
            assert_eq!(without.count(), if given { 1 } else { 2 });
            if fail_data.is_none() {
                assert_eq!(planned.degraded, None);
            }
        }
    }
}

/// The host's word for its RTC counts only where there is no `/dev/ptp0` at
/// all: with the KVM clock, or with some other clock in its place, the host
/// is not asked. Where it counts, `time-host` runs, and nothing else marks
/// the clock.
#[test]
fn the_host_s_word_counts_only_without_a_ptp_clock() {
    for (device, vouched, clock, said) in [
        (Ok(ptp::Device::Given), Ok(true), ptp::Clock::Kvm, None),
        (Ok(ptp::Device::NotKvm), Ok(true), ptp::Clock::None, None),
        (Err(19), Ok(true), ptp::Clock::None, None),
        (
            Ok(ptp::Device::Absent),
            Ok(true),
            ptp::Clock::Host,
            Some((Some("vouched for"), None)),
        ),
        (
            Ok(ptp::Device::Absent),
            Ok(false),
            ptp::Clock::None,
            Some((Some("not offered"), None)),
        ),
        (
            Ok(ptp::Device::Absent),
            Err(5),
            ptp::Clock::None,
            Some((None, Some(5))),
        ),
    ] {
        let mut fake = Fake {
            ptp_device: device,
            host_vouches: vouched,
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!((planned.emergency, planned.degraded), (None, None));
        assert_eq!(planned.clock, clock);
        assert_eq!(fake.calls.contains(&Call::HostVouches), said.is_some());
        let records: Vec<_> = fake
            .calls
            .iter()
            .filter_map(|c| match c {
                Call::Record(r) if r.step == Some(ptp::HOST_STEP) => Some((r.result, r.error)),
                _ => None,
            })
            .collect();
        assert_eq!(records, said.into_iter().collect::<Vec<_>>());
        let forked = |name: &str| fake.calls.contains(&Call::Launcher(name.to_owned()));
        assert_eq!(forked("time"), clock == ptp::Clock::Kvm);
        assert_eq!(forked("time-host"), clock == ptp::Clock::Host);
    }
}

#[test]
fn bare_metal_nts_runs_time_without_a_hypervisor_clock() {
    let base = std::str::from_utf8(IMAGE_CONFIG).unwrap();
    let text = base
        .replacen(
            "metadata = []\n",
            "metadata = []\nnts_servers = [\"162.159.200.1\"]\n",
            1,
        )
        .replacen(
            "landlock = { read = [\"/usr\", \"/etc/chrony\", \"/etc/passwd\"], execute = [\"/usr\"], devices = [\"/dev/ptp0\"] }\n",
            "nts = true\nlandlock = { read = [\"/usr\", \"/etc/chrony\", \"/etc/passwd\"], execute = [\"/usr\"] }\n",
            1,
        );
    let mut fake = Fake {
        config: Ok(Box::leak(text.into_bytes().into_boxed_slice())),
        ptp_device: Ok(ptp::Device::Absent),
        host_vouches: Ok(false),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!((planned.emergency, planned.degraded), (None, None));
    assert_eq!(planned.clock, ptp::Clock::Nts);
    assert!(fake.calls.contains(&Call::Launcher("time".to_owned())));
    assert!(!fake.calls.contains(&Call::Launcher("time-host".to_owned())));
    let nts_records: Vec<_> = fake
        .calls
        .iter()
        .filter_map(|c| match c {
            Call::Record(r) if r.step == Some(ptp::NTS_STEP) => Some(r.result),
            _ => None,
        })
        .collect();
    assert_eq!(nts_records, [Some("configured")]);
}

/// The devices `group_devices` lists go to their groups on every boot,
/// with or without the data partition, before any service runs, one
/// record each with the device's path; whatever came of it, boot goes on.
#[test]
fn group_devices_are_given_and_never_stop_boot() {
    let text = format!(
        "{}\n[[service]]\n\
         name = \"bridge\"\n\
         roles = [\"core\", \"storage\", \"worker\"]\n\
         phase = 2\n\
         kind = \"long-running\"\n\
         exec = [\"/usr/bin/bridge\"]\n\
         uid = 950\n\
         gid = 950\n\
         seccomp = \"/usr/lib/ninelives/seccomp/bridge.bpf\"\n\
         landlock = {{ execute = [\"/usr\"], read = [\"/usr\"], devices = [\"/dev/net/tun\"] }}\n\
         group_devices = [\"/dev/net/tun\"]\n\
         stop_timeout_s = 10\n\
         cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
         memory_max = \"32M\", io_weight = 100, pids_max = 8 }}\n",
        String::from_utf8_lossy(IMAGE_CONFIG)
    );
    let config: &'static [u8] = text.leak().as_bytes();
    let tun = devices::Give {
        path: "/dev/net/tun",
        major: 10,
        minor: 200,
        gid: 950,
    };
    for (device, result, error) in [
        (Ok(devices::Given::Given), Some("given"), None),
        (Ok(devices::Given::Absent), Some("absent"), None),
        (Err(19), None, Some(19)),
    ] {
        let mut fake = Fake {
            config: Ok(config),
            device,
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!(planned.emergency, None);
        assert_eq!(planned.degraded, None);
        let at = fake.calls.iter().position(|c| *c == Call::Device(tun));
        let first_launcher = fake
            .calls
            .iter()
            .position(|c| matches!(c, Call::Launcher(_)));
        assert!(at.is_some() && at < first_launcher, "{:?}", fake.calls);
        let records: Vec<Record> = fake
            .calls
            .iter()
            .filter_map(|c| match c {
                Call::Record(r) if r.step == Some(devices::STEP) => Some(**r),
                _ => None,
            })
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(
            (records[0].action, records[0].result, records[0].error),
            (Some("/dev/net/tun"), result, error)
        );
    }
    // The image's own config gives nothing.
    let mut fake = Fake::default();
    run(&mut fake);
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::Device(_))));
}

/// An issuer image's two provisioning services, each on its own partition
/// (issuer.md, "`nl-people` beside the issuer").
fn with_people() -> &'static [u8] {
    let text = format!(
        "{}\n[[service]]\n\
         name = \"people-provision\"\n\
         roles = [\"core\", \"storage\", \"worker\"]\n\
         phase = 2\n\
         kind = \"once\"\n\
         config_partition = \"people/config\"\n\
         partition_label = \"ninelives-people\"\n\
         exec = [\"/usr/lib/ninelives/nl-people\", \"provision\", \"--data\", \"/var/lib/ninelives\"]\n\
         uid = 1011\n\
         gid = 1011\n\
         state_dir = \"people\"\n\
         quota = \"16M\"\n\
         seccomp = \"/usr/lib/ninelives/seccomp/issuer.bpf\"\n\
         landlock.execute = [\"/usr\"]\n\
         landlock.write = [\"/var/lib/ninelives/people\"]\n\
         stop_timeout_s = 5\n\
         run_timeout_s = 300\n\
         cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
         memory_max = \"128M\", io_weight = 100, pids_max = 16 }}\n",
        std::str::from_utf8(with_provisioning()).unwrap(),
    );
    Box::leak(text.into_bytes().into_boxed_slice())
}

#[test]
fn the_config_with_two_provisioning_services_passes() {
    assert!(
        config::load(with_people()).is_ok(),
        "{:?}",
        config::load(with_people()).err()
    );
}

/// Each provisioning service's own file decides for its own partition,
/// which is opened by its own label before its launcher, and recorded
/// under its name.
#[test]
fn each_absent_file_opens_its_own_partition() {
    let mut fake = Fake {
        config: Ok(with_people()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let issuer = position(&fake.calls, &Call::OpenConfigPartition("ninelives-config"));
    let people = position(&fake.calls, &Call::OpenConfigPartition("ninelives-people"));
    assert!(position(&fake.calls, &Call::Absent("issuer/registry".to_owned())) < issuer);
    assert!(position(&fake.calls, &Call::Absent("people/config".to_owned())) < people);
    assert!(issuer < position(&fake.calls, &Call::Launcher("issuer-provision".to_owned())));
    assert!(people < position(&fake.calls, &Call::Launcher("people-provision".to_owned())));
    let records = config_partition_records(&fake.calls);
    let shown: Vec<_> = records
        .iter()
        .map(|r| (r.service, r.step, r.result))
        .collect();
    assert_eq!(
        shown,
        [
            (
                Some("issuer-provision"),
                Some(CONFIG_PARTITION),
                Some("opened")
            ),
            (
                Some("people-provision"),
                Some(CONFIG_PARTITION),
                Some("opened")
            ),
        ]
    );
}

/// One service provisioned, the other not: only the other's partition is
/// opened.
#[test]
fn a_provisioned_service_s_partition_stays_shut_beside_the_other() {
    let mut fake = Fake {
        config: Ok(with_people()),
        present: vec!["issuer/registry"],
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let opened: Vec<_> = fake
        .calls
        .iter()
        .filter_map(|c| match c {
            Call::OpenConfigPartition(l) => Some(*l),
            _ => None,
        })
        .collect();
    assert_eq!(opened, ["ninelives-people"]);
    let records = config_partition_records(&fake.calls);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].service, Some("people-provision"));
}

/// A missing or duplicated `ninelives-people` is recorded under the
/// service it was for, with its own step, and changes nothing for the
/// other: boot goes on, neither degraded nor an emergency.
#[test]
fn a_failed_people_partition_is_recorded_under_its_service_alone() {
    for step in [
        crate::config_partition::NOT_FOUND,
        crate::config_partition::TWO_MATCHES,
    ] {
        let mut fake = Fake {
            config: Ok(with_people()),
            failed_partitions: vec![("ninelives-people", Failure { step, errno: 2 })],
            ..Fake::default()
        };
        let planned = run(&mut fake);
        assert_eq!(planned.emergency, None);
        assert_eq!(planned.degraded, None);
        let records = config_partition_records(&fake.calls);
        let shown: Vec<_> = records
            .iter()
            .map(|r| (r.service, r.step, r.result, r.error))
            .collect();
        assert_eq!(
            shown,
            [
                (
                    Some("issuer-provision"),
                    Some(CONFIG_PARTITION),
                    Some("opened"),
                    None
                ),
                (Some("people-provision"), Some(step), None, Some(2)),
            ]
        );
        assert!(
            fake.calls
                .contains(&Call::Launcher("people-provision".to_owned()))
        );
    }
}

fn volume_records(calls: &[Call]) -> Vec<Record> {
    calls
        .iter()
        .filter_map(|c| match c {
            Call::Record(r) if r.step.is_some_and(|s| s.starts_with(volumes::STEP)) => Some(**r),
            _ => None,
        })
        .collect()
}

/// Step 5's volumes partition: on an image without it nothing is recorded;
/// a write or a mount is recorded and boot goes on; any failure is
/// recorded and `degraded`, and boot still goes on to the services.
#[test]
fn a_grown_data_partition_is_recorded_and_its_failure_stops_nothing() {
    let full = Failure {
        step: data::grow::STEP,
        errno: 28,
    };
    for (grow_data, result, error) in [(Ok(true), Some("grown"), None), (Err(full), None, Some(28))]
    {
        let mut fake = Fake {
            grow_data,
            ..Fake::default()
        };
        let planned = run(&mut fake);
        let records: Vec<_> = fake
            .calls
            .iter()
            .filter_map(|c| match c {
                Call::Record(r) if r.step == Some(data::grow::STEP) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].result, records[0].error), (result, error));
        assert_eq!(planned.degraded, None);
    }
}

#[test]
fn the_volumes_partition_is_recorded_and_its_failure_is_degraded() {
    let mut fake = Fake::default();
    let planned = run(&mut fake);
    assert!(fake.calls.contains(&Call::Volumes));
    assert!(volume_records(&fake.calls).is_empty());
    assert_eq!(planned.degraded, None);

    for (outcome, result) in [
        (
            volumes::Outcome::Made {
                grown: false,
                sealed: false,
            },
            "made",
        ),
        (
            volumes::Outcome::Mounted {
                grown: true,
                sealed: false,
            },
            "mounted and grown",
        ),
    ] {
        let mut fake = Fake {
            volumes: Ok(outcome),
            ..Fake::default()
        };
        let planned = run(&mut fake);
        let records = volume_records(&fake.calls);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].result, Some(result));
        assert_eq!(planned.degraded, None);
    }

    let lost = Failure {
        step: volumes::LOST_WRITE,
        errno: 5,
    };
    let mut fake = Fake {
        volumes: Err(lost),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    let records = volume_records(&fake.calls);
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].step, records[0].error),
        (Some(volumes::LOST_WRITE), Some(5))
    );
    assert_eq!(planned.degraded, Some(lost));
    assert_eq!(planned.emergency, None);
    assert!(fake.calls.contains(&Call::Launcher("network".to_owned())));

    // An earlier reason to be degraded stays the reason.
    let data = Failure {
        step: "mount data",
        errno: 5,
    };
    let mut fake = Fake {
        volumes: Err(lost),
        fail_data: Some(data),
        ..Fake::default()
    };
    assert_eq!(run(&mut fake).degraded, Some(data));
    assert!(fake.calls.contains(&Call::Volumes));
}

/// Nothing is tried on the partition when the boot is already an emergency.
#[test]
fn an_emergency_never_touches_the_volumes_partition() {
    let mut fake = Fake {
        config: Err(2),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert!(planned.emergency.is_some());
    assert!(!fake.calls.contains(&Call::Volumes));
}

/// [`with_services`] with a restart FIFO for `two`.
fn with_a_restart_fifo() -> &'static [u8] {
    let text = std::str::from_utf8(with_services())
        .unwrap()
        .replace("gid = 1002\n", "gid = 1002\nrestart_fifo = true\n");
    Box::leak(text.into_bytes().into_boxed_slice())
}

fn restart_record(result: Result<(), i32>) -> Record {
    Record {
        service: Some("two"),
        step: Some("restart fifo"),
        result: result.is_ok().then_some("watching"),
        error: result.err(),
        ..Record::new(MachineState::Booting)
    }
}

/// Step 5 makes the FIFO, step 8 opens it after the request FIFO and before
/// any launcher, which closes every fd but its own.
#[test]
fn a_restart_fifo_is_made_then_opened_before_any_launcher() {
    let mut fake = Fake {
        config: Ok(with_a_restart_fifo()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    let path = "ninelives/init/restart-two";
    let opened = Call::OpenRestart("two", path.to_owned());
    assert!(position(&fake.calls, &Call::RunNode(path)) < position(&fake.calls, &opened));
    assert!(position(&fake.calls, &Call::OpenRequest) < position(&fake.calls, &opened));
    assert!(
        position(&fake.calls, &opened) < position(&fake.calls, &Call::Launcher("one".to_owned()))
    );
    assert_eq!(
        fake.calls[position(&fake.calls, &opened) + 1],
        Call::Record(Box::new(restart_record(Ok(()))))
    );
    // Without the opt-in there is none.
    let mut fake = Fake {
        config: Ok(with_services()),
        ..Fake::default()
    };
    assert_eq!(emergency(&mut fake), None);
    assert!(
        !fake
            .calls
            .iter()
            .any(|c| matches!(c, Call::OpenRestart(..)))
    );
}

#[test]
fn a_failed_restart_fifo_is_recorded_and_never_stops_boot() {
    let mut fake = Fake {
        config: Ok(with_a_restart_fifo()),
        restart: Err(2),
        ..Fake::default()
    };
    let planned = run(&mut fake);
    assert_eq!(planned.emergency, None);
    assert_eq!(planned.degraded, None);
    assert!(
        fake.calls
            .contains(&Call::Record(Box::new(restart_record(Err(2)))))
    );
}
