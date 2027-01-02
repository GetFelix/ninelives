//! The order of the boot steps this slice performs and what a failure stops
//! (init.md, "Boot, as root", steps 1 to 9). `boot` supplies the system
//! calls; the order and the fail-closed rules live here so they are tested.

use crate::cgroups;
use crate::config::{self, Config, Machine, Service};
use crate::data;
use crate::devices;
use crate::iocost;
use crate::lan;
use crate::machine::{Failure, REQUEST_STEP, RESTART_STEP, emergency_record};
use crate::mounts::{self, Mount};
use crate::ptp;
use crate::record::{MachineState, Record};
use crate::runtime;
use crate::tpm;
use crate::volumes;
use crate::watchdog;

pub(crate) trait BootOps {
    fn mount(&mut self, m: &Mount) -> Result<(), i32>;
    /// The bytes of `/usr/lib/ninelives/init.toml`, at most
    /// `config::MAX_BYTES` plus one so an oversized file is refused.
    fn read_config(&mut self) -> Result<Vec<u8>, i32>;
    /// Step 4: finds, mounts and opens the data partition (`data::mount`).
    fn mount_data(&mut self, machine: &Machine) -> Result<(), Failure>;
    /// Step 4 after it: the mounted data partition grown to its disk
    /// (`data::grow`); whether it was smaller.
    fn grow_data(&mut self, machine: &Machine) -> Result<bool, Failure>;
    /// Whether the mounted data partition has no `file`, a path beneath
    /// `$DATA` looked up without links: `join/role` on a first boot, whose
    /// join has not run, or a `config_partition` service's file. Only
    /// "no such file" is absent; anything else, an unreadable path or a
    /// link included, is not.
    fn absent(&mut self, file: &str) -> bool;
    /// Whether `file`, a path beneath `$DATA` looked up as `absent` looks,
    /// is a regular file: a service's `env_unless` file. Anything else, a
    /// link, a directory or a path that cannot be opened, is not.
    fn present(&mut self, file: &str) -> bool;
    /// Opens the root disk's partition named `label` read and write,
    /// checks the open fd (`config_partition::open`) and keeps it for the
    /// launcher of the one service that holds that label, the join or a
    /// `config_partition` service. The failure is the check that failed;
    /// nothing is kept for that label then.
    fn open_config_partition(&mut self, label: &'static str) -> Result<(), Failure>;
    /// Step 5: makes or fixes one directory beneath `$DATA`, then sets its
    /// project and that project's quota; a failure says which.
    fn data_dir(&mut self, dir: &data::Dir) -> Result<(), (data::Stage, i32)>;
    /// Step 5: gives `/dev/tpmrm0` to the join and `nl-tpm`, or `nl-tpm`
    /// alone (`tpm::access`).
    fn tpm_device(&mut self, access: tpm::Access) -> Result<tpm::Device, i32>;
    /// Step 5 after it, where the device was given: copies the firmware's
    /// event log to `$DATA/join/eventlog` (`tpm`).
    fn event_log(&mut self, holder: tpm::Holder) -> Result<tpm::Log, i32>;
    /// Step 5: the volumes partition, if the root's disk has one: written
    /// from a template once, then mounted and grown (`volumes::run`).
    /// Then each service's directory on it (`volumes_dir`).
    fn volumes(&mut self, dirs: &[volumes::Dir]) -> Result<volumes::Outcome, Failure>;
    /// Step 5: gives `/dev/ptp0`, the hypervisor's clock, to the time
    /// service's group (`ptp`).
    fn ptp_device(&mut self, gid: u32) -> Result<ptp::Device, i32>;
    /// Step 5 after it, without that clock: whether the host vouches for
    /// the RTC it gives (`ptp`).
    fn host_vouches(&mut self) -> Result<bool, i32>;
    /// Step 5: gives one device to the group of the service or pool that
    /// lists it in `group_devices` (`devices`).
    fn device(&mut self, give: devices::Give) -> Result<devices::Given, i32>;
    /// Step 5 on `/run`: makes or fixes one node beneath it.
    fn run_node(&mut self, node: &runtime::Node) -> Result<(), i32>;
    /// One step of the cgroup tree, under `cgroups::MOUNT`.
    fn cgroup(&mut self, step: &cgroups::Step) -> Result<(), i32>;
    /// Called once, right after the `/dev` attempt.
    fn open_console(&mut self);
    fn read_boot_id(&mut self);
    fn lock_proc_sys(&mut self) -> Result<(), i32>;
    fn ctrl_alt_del_off(&mut self) -> Result<(), i32>;
    fn set_hostname(&mut self, name: &str) -> Result<(), i32>;
    fn loopback_up(&mut self) -> Result<(), i32>;
    /// Makes `nll0` with the NIC as its port (`lan`), and returns the
    /// NIC's name.
    fn lan_bridge(&mut self) -> Result<String, Failure>;
    /// Soft and hard `RLIMIT_CORE` to 0.
    fn no_core_dumps(&mut self) -> Result<(), i32>;
    /// Raises the hard `RLIMIT_NOFILE` to at least `max`, never lowering it
    /// or the soft limit.
    fn raise_nofile(&mut self, max: u64) -> Result<(), i32>;
    /// Enables iocost on the root's disk (`iocost::linux::enable`), unless
    /// this is PID 1 of a namespace.
    fn enable_iocost(&mut self) -> Result<iocost::Enabled, i32>;
    /// Opens `/dev/watchdog`, if there is one, sets its timeout to
    /// `timeout_s`, and keeps it to pet.
    fn open_watchdog(&mut self, timeout_s: u32) -> Result<watchdog::Opened, i32>;
    /// Opens `/dev/kmsg` to read the kernel log, and keeps it for the loop.
    fn open_kernel_log(&mut self) -> Result<(), i32>;
    /// Opens each input device that reports `KEY_POWER`, up to
    /// `power::MAX_DEVICES`, and keeps them for the loop. Returns how many.
    fn open_power_buttons(&mut self) -> Result<usize, i32>;
    /// Opens the request FIFO step 5 made (`runtime::REQUEST`) and keeps
    /// it for the loop.
    fn open_request(&mut self) -> Result<(), i32>;
    /// Opens the restart FIFO of `family` that step 5 made at `path`,
    /// beneath `/run` (`runtime::restart_fifos`), and keeps it for the
    /// loop.
    fn open_restart(&mut self, family: &'static str, path: &str) -> Result<(), i32>;
    /// Step 9 for one service: forks its launcher, which moves into
    /// `<service>/launcher` and drops to the service's ids, and waits for
    /// its first message. The failure is the launcher's own step, or why
    /// PID 1 could not fork it or hear from it.
    /// Forks `service`'s launcher; `data` is the data partition's mount,
    /// under which its state directory is. With `unless`, the service's
    /// `env_unless` file was found, and every start this boot leaves its
    /// `drop` names out.
    fn launcher(
        &mut self,
        service: &'static Service,
        data: &'static str,
        unless: bool,
    ) -> Result<(), Failure>;
    /// The next service in the config's order gets no launcher this boot.
    fn no_launcher(&mut self);
    fn record(&mut self, record: &Record);
}

/// The step a config partition opened for its service is recorded as.
pub(crate) const CONFIG_PARTITION: &str = "config partition";

/// The step and result a service's record names when boot found its
/// `env_unless` file.
pub(crate) const ENV_UNLESS: &str = "env_unless";
pub(crate) const ENV_UNLESS_FOUND: &str = "file found: names left out";

/// The step the kernel log's records name.
pub(crate) const KERNEL_LOG_STEP: &str = "kernel log";

/// `EINVAL`, the error a config that fails its checks is recorded with.
const EINVAL: i32 = 22;

/// What the boot steps leave behind.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Planned {
    /// The config, once it is read and checked.
    pub(crate) config: Option<&'static Config>,
    /// The failure that makes the machine `emergency`, if any.
    pub(crate) emergency: Option<Failure>,
    /// The first failure that makes it `degraded` (steps 4 to 6), if any.
    pub(crate) degraded: Option<Failure>,
    /// The clock step 5 found for the time service.
    pub(crate) clock: ptp::Clock,
}

/// Runs the steps.
pub(crate) fn run(ops: &mut impl BootOps) -> Planned {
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
    // Step 4. Without the data partition nothing that keeps state can run,
    // but the firewall, the clock and the network can, and a machine that
    // is up can be reached and replaced. So a failure is `degraded`, not an
    // emergency; it is recorded now so the console shows when it happened.
    let mut degraded = None;
    if emergency.is_none()
        && let Some(c) = config
    {
        match ops.mount_data(&c.machine) {
            Err(f) => {
                ops.record(&booting(f.step, f.errno));
                degraded = Some(f);
            }
            // A machine whose data partition couldn't grow has what it had,
            // so it goes on; the record says why. When S16 encryption is on,
            // the filesystem sits inside a LUKS2 mapping rather than the raw
            // partition, so raw partition-size grow is skipped here.
            Ok(()) if c.machine.data_encryption == config::DataEncryption::Off => {
                match ops.grow_data(&c.machine) {
                    Ok(false) => {}
                    Ok(true) => ops.record(&Record {
                        step: Some(data::grow::STEP),
                        result: Some("grown"),
                        ..Record::new(MachineState::Booting)
                    }),
                    Err(f) => ops.record(&booting(f.step, f.errno)),
                }
            }
            Ok(()) => {}
        }
    }
    // Step 4 on a first boot: the config partition, for the join, which
    // alone reads and writes it, as fd 3 (init.md, "The join's config
    // partition fd"); on an issuer, each provisioning partition for the
    // one `config_partition` service that names its label, until that
    // service's file exists (init.md, "The config partition for
    // provisioning"). Opened now, as root, while the data partition says
    // whether each service has finished; never read here. A failure is
    // recorded, naming the service the partition was for, and boot goes on
    // without it: that service, given no fd 3, fails closed, and its
    // retries are the machine's. Every other holder's partition is opened
    // as if it were alone.
    let mut first_boot = false;
    if emergency.is_none()
        && degraded.is_none()
        && let Some(c) = config
    {
        for gate in c.config_partition_gates() {
            if !ops.absent(gate.file) {
                continue;
            }
            first_boot |= gate.first_boot;
            let opened = ops.open_config_partition(gate.label);
            ops.record(&Record {
                service: Some(gate.service),
                step: Some(opened.err().map_or(CONFIG_PARTITION, |f| f.step)),
                result: opened.is_ok().then_some("opened"),
                error: opened.err().map(|f| f.errno),
                ..Record::new(MachineState::Booting)
            });
        }
    }
    // Step 5, only on a mounted partition. A directory that cannot be made
    // as it should be leaves the services nowhere safe to keep state, so it
    // is `degraded` like a missing partition, and the rest are not tried.
    if emergency.is_none()
        && degraded.is_none()
        && let Some(c) = config
    {
        for dir in data::dirs(c) {
            if let Err((stage, errno)) = ops.data_dir(&dir) {
                let f = Failure {
                    step: data::dir_step(&dir, stage),
                    errno,
                };
                ops.record(&booting(f.step, f.errno));
                degraded = Some(f);
                break;
            }
        }
    }
    // Step 5, once `$DATA/join` is made: the TPM's two root-only files
    // (attested-join.md, "How the join reaches the TPM"). The device goes
    // to the join and `nl-tpm` on a join's first boot and to `nl-tpm` on
    // any other; the log is for the join alone. Neither stops boot or makes
    // it `degraded`: a join without them sends version 1, an attested join
    // stops with its own reason, and `nl-tpm` exits. The log is copied only
    // where the device was given, so securityfs is never mounted on a
    // machine with no TPM.
    let join_boot = first_boot && degraded.is_none();
    if let Some(c) = config
        && let Some(access) = tpm::access(c, join_boot)
    {
        let given = ops.tpm_device(access);
        ops.record(&Record {
            step: Some(tpm::DEVICE_STEP),
            result: given.ok().map(tpm::Device::result),
            error: given.err(),
            ..Record::new(MachineState::Booting)
        });
        if join_boot
            && given == Ok(tpm::Device::Given)
            && let Some(holder) = tpm::holder(c)
        {
            let copied = ops.event_log(holder);
            ops.record(&Record {
                step: Some(tpm::EVENT_LOG_STEP),
                result: copied.ok().map(tpm::Log::result),
                error: copied.err(),
                ..Record::new(MachineState::Booting)
            });
        }
    }
    // Step 5, the volumes partition (volumes-partition.md), with or without
    // the data partition: `made` there decides whether it may be written,
    // and without it only a file system already there is mounted. An image
    // whose profile has no such partition has none on its disk and records
    // nothing. Anything else that goes wrong leaves the disk as it is and
    // is `degraded`; an earlier reason stays the reason.
    if emergency.is_none()
        && let Some(c) = config
    {
        match ops.volumes(&volumes::dirs(c)) {
            Ok(volumes::Outcome::Absent) => {}
            Ok(done) => ops.record(&Record {
                step: Some(volumes::STEP),
                result: done.result(),
                ..Record::new(MachineState::Booting)
            }),
            Err(f) => {
                ops.record(&booting(f.step, f.errno));
                degraded.get_or_insert(f);
            }
        }
    }
    // Step 5, with or without the data partition, since the time service
    // runs without it too: the hypervisor's clock to the time service
    // (`ptp`). It never stops boot or makes it `degraded`: with no clock
    // the time service is not started and nothing that waits for a
    // synchronized clock goes on.
    let mut clock = ptp::Clock::None;
    if emergency.is_none()
        && let Some(gid) = config.and_then(ptp::group)
    {
        let given = ops.ptp_device(gid);
        if given == Ok(ptp::Device::Given) {
            clock = ptp::Clock::Kvm;
        }
        ops.record(&Record {
            step: Some(ptp::STEP),
            result: given.ok().map(ptp::Device::result),
            error: given.err(),
            ..Record::new(MachineState::Booting)
        });
        // Only without a KVM clock, so a disk can never take its place.
        if given == Ok(ptp::Device::Absent) {
            let vouched = ops.host_vouches();
            if vouched == Ok(true) {
                clock = ptp::Clock::Host;
            }
            ops.record(&Record {
                step: Some(ptp::HOST_STEP),
                result: vouched
                    .ok()
                    .map(|yes| if yes { "vouched for" } else { "not offered" }),
                error: vouched.err(),
                ..Record::new(MachineState::Booting)
            });
        }
        // On bare metal with no hypervisor clock or host voucher, use NTS if
        // configured (`machine.nts_servers` and a `time` service with `nts = true`).
        if clock == ptp::Clock::None
            && let Some(c) = config
            && !c.machine.nts_servers.is_empty()
            && c.services.iter().any(|s| s.nts)
        {
            clock = ptp::Clock::Nts;
            ops.record(&Record {
                step: Some(ptp::NTS_STEP),
                result: Some("configured"),
                ..Record::new(MachineState::Booting)
            });
        }
    }
    // Step 5, with or without the data partition: the devices services and
    // pools are given (`devices`), each recorded with its path. It never
    // stops boot or makes it `degraded`: a service or child whose sandbox
    // names a device that was not given fails to start on its own.
    if emergency.is_none()
        && let Some(c) = config
    {
        for give in devices::gives(c) {
            let given = ops.device(give);
            ops.record(&Record {
                step: Some(devices::STEP),
                action: Some(give.path),
                result: given.ok().map(devices::Given::result),
                error: given.err(),
                ..Record::new(MachineState::Booting)
            });
        }
    }
    // Step 5 on `/run`, with or without the data partition: the request
    // FIFO and the network service's `resolv.conf` are needed on a degraded
    // machine too. A failure is recorded and `degraded`; an earlier reason
    // to be degraded stays the reason.
    if emergency.is_none()
        && let Some(c) = config
    {
        for node in runtime::nodes(c) {
            if let Err(errno) = ops.run_node(&node) {
                let f = Failure {
                    step: runtime::node_step(&node),
                    errno,
                };
                ops.record(&booting(f.step, f.errno));
                degraded.get_or_insert(f);
                break;
            }
        }
    }

    // Step 6, failing closed: a service outside its group would run without
    // its limits, and PID 1 could not tell its processes from the others'.
    // Every service in the config gets its group, whatever the role, since
    // on a first boot the role is not known until the join has run.
    // Before the limits: iocost on the root's disk, without which the
    // `io.weight` below does nothing. Only the weights are lost when it
    // fails, so that is `degraded`; an earlier reason stays the reason.
    if emergency.is_none() && config.is_some() {
        let enabled = ops.enable_iocost();
        ops.record(&Record {
            step: Some(iocost::STEP),
            result: enabled.ok().map(iocost::Enabled::result),
            error: enabled.err(),
            ..Record::new(MachineState::Booting)
        });
        if let Err(errno) = enabled {
            degraded.get_or_insert(Failure {
                step: iocost::STEP,
                errno,
            });
        }
    }
    if emergency.is_none()
        && let Some(c) = config
    {
        let services: Vec<&config::Service> = c.services.iter().collect();
        for step in cgroups::plan(&services, c.machine.init_uid) {
            if let Err(errno) = ops.cgroup(&step) {
                emergency = Some(Failure {
                    step: cgroup_step_name(&step),
                    errno,
                });
                break;
            }
        }
    }

    // Step 7, with the config: the host name and loopback, before anything
    // that could use either. Nothing after the drop can change them.
    if emergency.is_none()
        && let Some(c) = config
    {
        // A wrong host name changes only what the logs show; the machine's
        // identity is FELIXD_NODE_ID. So it is recorded and boot goes on.
        if let Err(errno) = ops.set_hostname(&c.machine.hostname) {
            ops.record(&booting("host name", errno));
        }
        // The services talk to each other over loopback, so a machine
        // without it would start them only to fail them one by one.
        if let Err(errno) = ops.loopback_up() {
            emergency = Some(Failure {
                step: "loopback up",
                errno,
            });
        }
    }
    // Step 7 on a machine whose guests may be on the machines' own network:
    // `nll0`, with the NIC as its port, before the network service leases on
    // it. Without it the NIC is left as it was and keeps the machine's
    // address, so only guests on the LAN are lost: `degraded`, and an
    // earlier reason stays the reason.
    if emergency.is_none()
        && let Some(c) = config
        && lan::wanted(c)
    {
        match ops.lan_bridge() {
            Ok(port) => ops.record(&Record {
                step: Some(lan::STEP),
                action: Some(String::leak(port)),
                result: Some("made"),
                ..Record::new(MachineState::Booting)
            }),
            Err(f) => {
                ops.record(&booting(f.step, f.errno));
                degraded.get_or_insert(f);
            }
        }
    }

    // The rest of step 7. /proc/sys is locked whenever /proc is mounted,
    // whatever failed after it: the lockdown is what keeps every later
    // process from changing a sysctl (I19).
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
        ops.record(&booting("ctrl-alt-del off", errno));
    }
    // Hard limits only root can raise, set before the launchers are forked
    // so every service inherits them. The kernel is built without core
    // dumps, so a failed core limit loses nothing yet; it is recorded and
    // boot goes on, in an emergency too.
    if let Err(errno) = ops.no_core_dumps() {
        ops.record(&booting("core limit", errno));
    }
    // Without a high enough `nofile` only the services that ask for more
    // fail, each at its own start, so this is recorded too.
    if emergency.is_none()
        && let Some(max) = config.and_then(nofile)
        && let Err(errno) = ops.raise_nofile(max)
    {
        ops.record(&booting("nofile limit", errno));
    }
    // Step 8, the watchdog, as root because only root can open it, and only
    // from a mounted /dev. It is opened in an emergency too, at the
    // config's timeout or the default without one: the loop runs either
    // way and pets it. Without it a hung loop hangs the machine until
    // Felix notices, which loses less than refusing to boot, so a failure
    // is recorded and boot goes on.
    if dev_mounted {
        let timeout_s = config.map_or(watchdog::DEFAULT_TIMEOUT_S, |c| c.machine.watchdog_s);
        let opened = ops.open_watchdog(timeout_s);
        ops.record(&Record {
            step: Some(watchdog::STEP),
            result: opened.ok().map(watchdog::Opened::result),
            error: opened.map_or_else(Some, watchdog::Opened::error),
            ..Record::new(MachineState::Booting)
        });
    }
    // Step 8, the kernel log, read-only, as root because with
    // `dmesg_restrict` only an open with `CAP_SYSLOG` may read it, and only
    // from a mounted /dev. In an emergency too: it may say why. Without it
    // only the kernel's own messages are lost from the disk, so a failure
    // is recorded and boot goes on.
    if dev_mounted {
        let result = ops.open_kernel_log();
        ops.record(&Record {
            step: Some(KERNEL_LOG_STEP),
            result: result.is_ok().then_some("reading"),
            error: result.err(),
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
    // Step 8, the request FIFO, opened here as root like the button, with
    // the same reasoning: without it a development shell cannot ask for a
    // stop, which is recorded, and boot goes on. Only where step 5 made it,
    // so not in an emergency.
    if emergency.is_none() && config.is_some() {
        let result = ops.open_request();
        ops.record(&Record {
            step: Some(REQUEST_STEP),
            result: result.is_ok().then_some("watching"),
            error: result.err(),
            ..Record::new(MachineState::Booting)
        });
    }
    // Step 8, the restart FIFOs, opened as the request FIFO is. One that
    // fails is recorded and boot goes on: its service is restarted only at
    // its next exit or reboot, and runs on with what it read at start.
    if emergency.is_none()
        && let Some(c) = config
    {
        for (family, _, path) in runtime::restart_fifos(c) {
            let result = ops.open_restart(family, &path);
            ops.record(&Record {
                service: Some(family),
                step: Some(RESTART_STEP),
                result: result.is_ok().then_some("watching"),
                error: result.err(),
                ..Record::new(MachineState::Booting)
            });
        }
    }
    // Step 9, one launcher per service, whatever the role, as with the
    // groups: on a first boot the role is not known yet. A launcher that
    // fails is recorded and boot goes on. It has exited, so nothing runs
    // under its service's ids, and only that service is lost: when it next
    // needs a start it has no launcher (init.md, "Launchers").
    if emergency.is_none()
        && let Some(c) = config
    {
        for s in &c.services {
            if let Some(why) = clock.keeps_out(s) {
                ops.no_launcher();
                ops.record(&Record {
                    service: Some(s.name.as_str()),
                    step: Some("launcher"),
                    result: Some(why),
                    ..Record::new(MachineState::Booting)
                });
                continue;
            }
            // A service's `env_unless` file, looked for once a boot, as
            // root, before its launcher is forked: what the launcher is
            // told holds for every start this boot, so no start waits on
            // the disk. Without the data partition there is no file.
            let unless = s
                .env_unless
                .as_ref()
                .and_then(|u| u.beneath(&c.machine.data_mount))
                .is_some_and(|file| ops.present(file));
            if unless {
                ops.record(&Record {
                    service: Some(s.name.as_str()),
                    step: Some(ENV_UNLESS),
                    result: Some(ENV_UNLESS_FOUND),
                    ..Record::new(MachineState::Booting)
                });
            }
            let result = ops.launcher(s, &c.machine.data_mount, unless);
            ops.record(&Record {
                service: Some(s.name.as_str()),
                step: Some(result.err().map_or("launcher", |f| f.step)),
                result: result.is_ok().then_some("up"),
                error: result.err().map(|f| f.errno),
                ..Record::new(MachineState::Booting)
            });
        }
    }
    // Step 10, phase 0, and step 11, the privilege drop, are `boot::run`'s,
    // next.
    Planned {
        config,
        emergency,
        degraded,
        clock,
    }
}

/// The largest `rlimits.nofile` any service asks for, if any does. PID 1
/// raises its own hard limit to it because a launcher, at its service's
/// uid, cannot raise a hard limit, and every service is started from one.
fn nofile(config: &Config) -> Option<u64> {
    config
        .services
        .iter()
        .filter_map(|s| s.rlimits.get("nofile").copied())
        .max()
}

/// What a failed cgroup step is recorded as. Leaked: it happens at most
/// once, and the failure lives as long as PID 1.
fn cgroup_step_name(step: &cgroups::Step) -> &'static str {
    let name = match step {
        cgroups::Step::Mkdir(group) => format!("cgroup mkdir {group}"),
        cgroups::Step::Write { group, file, .. } => {
            format!("cgroup write {}", cgroups::path(group, file))
        }
        cgroups::Step::Own { group, file, .. } => {
            format!("cgroup chown {}", cgroups::path(group, file))
        }
    };
    String::leak(name)
}

/// A step that failed without stopping boot.
fn booting(step: &'static str, errno: i32) -> Record {
    Record {
        step: Some(step),
        error: Some(errno),
        ..Record::new(MachineState::Booting)
    }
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
