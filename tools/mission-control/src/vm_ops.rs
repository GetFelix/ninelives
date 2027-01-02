//! Virtual machine operations, live metrics, history, and interactive serial
//! console state. Platform-agnostic: the desktop build talks to the cluster
//! through `src/starting.rs` (I2); the web build stays read-only.

#![cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]

use dioxus::prelude::*;

use crate::connect;
use crate::feed::Place;

/// Lifecycle action on an existing VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum VmVerb {
    Start,
    Stop { forced: bool },
    Restart { forced: bool },
    Migrate { to: Option<String> },
    Delete { delete_volumes: bool },
}

impl VmVerb {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            VmVerb::Start => "start",
            VmVerb::Stop { forced: false } => "stop",
            VmVerb::Stop { forced: true } => "force-stop",
            VmVerb::Restart { forced: false } => "restart",
            VmVerb::Restart { forced: true } => "force-restart",
            VmVerb::Migrate { .. } => "migrate",
            VmVerb::Delete { .. } => "delete",
        }
    }
}

/// Boot disk choice when creating a VM from Mission Control.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum CreateDiskSpec {
    New {
        size_gib: u64,
        image: Option<String>,
        name: Option<String>,
    },
    Existing {
        volume: String,
    },
}

/// Form values for creating a VM (`ninelives:vm/create@1`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct CreateVmForm {
    pub(crate) name: String,
    pub(crate) vcpus: u16,
    pub(crate) memory_mib: u32,
    pub(crate) disk: CreateDiskSpec,
    pub(crate) network: Option<String>,
    pub(crate) address: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) ssh_key: Option<String>,
    pub(crate) machine: Option<String>,
    pub(crate) priority: Option<String>,
    pub(crate) grace_s: Option<u32>,
    pub(crate) start: bool,
}

/// Form values for creating a volume (`ninelives:volume/create@1`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct CreateVolumeForm {
    pub(crate) name: String,
    pub(crate) size_gib: u32,
    pub(crate) copies: u8,
    pub(crate) image: Option<String>,
    pub(crate) from: Option<String>,
    pub(crate) machine: Option<String>,
    pub(crate) storage: Option<String>,
    pub(crate) lun: Option<u16>,
}

/// Form values for creating a network (`ninelives:network/create@1`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct CreateNetworkForm {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) subnet: String,
    pub(crate) pool_first: String,
    pub(crate) pool_last: String,
    pub(crate) gateway: Option<String>,
    pub(crate) dns: Vec<String>,
    pub(crate) vlan: Option<u16>,
}

/// A VM, app, volume, or network request submitted through Mission Control.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum VmAsk {
    Lifecycle {
        name: String,
        verb: VmVerb,
    },
    Create(CreateVmForm),
    VolumeSnapshot {
        vm: String,
        volume: String,
        name: String,
    },
    VolumeRollback {
        vm: String,
        volume: String,
        name: String,
    },
    VolumeDeleteSnapshot {
        vm: String,
        volume: String,
        name: String,
    },
    VmCopy {
        source_vm: String,
        copy_name: String,
        new_vm_name: String,
        ttl_hours: u32,
        vcpus: Option<u16>,
        memory_mib: Option<u32>,
    },
    BackupNow {
        vm: String,
    },
    BackupSchedule {
        vm: String,
        every_s: u64,
        keep_last: u32,
        keep_daily: u32,
        keep_weekly: u32,
        keep_monthly: u32,
    },
    BackupDisable {
        vm: String,
    },
    BackupRestore {
        source_vm: String,
        backup_id: String,
        target_vm: Option<String>,
        machine: Option<String>,
        start: bool,
    },
    AppStop {
        app: String,
    },
    VolumeCreate(CreateVolumeForm),
    VolumeGrow {
        name: String,
        size_gib: u32,
    },
    VolumeDelete {
        name: String,
    },
    NetworkCreate(CreateNetworkForm),
    NetworkDelete {
        name: String,
    },
    VmAttachVolume {
        vm: String,
        volume: String,
        serial: Option<String>,
    },
    VmDetachVolume {
        vm: String,
        volume: String,
    },
    VmAttachNetwork {
        vm: String,
        network: String,
        address: Option<String>,
    },
    VmDetachNetwork {
        vm: String,
        network: String,
    },
    VmFirewallAdd {
        vm: String,
        nic_index: usize,
        direction: String,
        action: String,
        protocol: String,
        ports: Option<String>,
        cidr: Option<String>,
        comment: Option<String>,
    },
    VmFirewallRemove {
        vm: String,
        nic_index: usize,
        rule_index: usize,
    },
    VmFirewallAddGroup {
        vm: String,
        nic_index: usize,
        group: String,
    },
    VmFirewallRemoveGroup {
        vm: String,
        nic_index: usize,
        group: String,
    },
    VmFirewallClear {
        vm: String,
        nic_index: usize,
        all_nics: bool,
    },
    NodeDrain {
        id: String,
        returning: bool,
    },
    NodeUndrain {
        id: String,
    },
    NodeReboot {
        id: String,
        boot: String,
    },
    NodePoweroff {
        id: String,
        boot: String,
    },
    NodeForget {
        id: String,
    },
    NodeReplace {
        id: String,
        role: String,
        reason: String,
        mode: String,
        force_compromised: bool,
        keep_evidence: bool,
        retire: bool,
        total_cores: Option<u32>,
        healthy_cores: Option<u32>,
        sole_replica_volumes: Vec<String>,
        healthy_storage_peers: Option<u32>,
    },
}

impl VmAsk {
    pub(crate) fn vm_name(&self) -> &str {
        match self {
            VmAsk::Lifecycle { name, .. } => name,
            VmAsk::Create(form) => &form.name,
            VmAsk::VolumeSnapshot { vm, .. }
            | VmAsk::VolumeRollback { vm, .. }
            | VmAsk::VolumeDeleteSnapshot { vm, .. }
            | VmAsk::BackupNow { vm }
            | VmAsk::BackupSchedule { vm, .. }
            | VmAsk::BackupDisable { vm }
            | VmAsk::VmAttachVolume { vm, .. }
            | VmAsk::VmDetachVolume { vm, .. }
            | VmAsk::VmAttachNetwork { vm, .. }
            | VmAsk::VmDetachNetwork { vm, .. }
            | VmAsk::VmFirewallAdd { vm, .. }
            | VmAsk::VmFirewallRemove { vm, .. }
            | VmAsk::VmFirewallAddGroup { vm, .. }
            | VmAsk::VmFirewallRemoveGroup { vm, .. }
            | VmAsk::VmFirewallClear { vm, .. } => vm,
            VmAsk::VmCopy { source_vm, .. } | VmAsk::BackupRestore { source_vm, .. } => source_vm,
            VmAsk::AppStop { app } => app,
            VmAsk::VolumeCreate(form) => &form.name,
            VmAsk::VolumeGrow { name, .. } | VmAsk::VolumeDelete { name } => name,
            VmAsk::NetworkCreate(form) => &form.name,
            VmAsk::NetworkDelete { name } => name,
            VmAsk::NodeDrain { id, .. }
            | VmAsk::NodeUndrain { id }
            | VmAsk::NodeReboot { id, .. }
            | VmAsk::NodePoweroff { id, .. }
            | VmAsk::NodeForget { id }
            | VmAsk::NodeReplace { id, .. } => id,
        }
    }
}

/// Result of a VM request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum VmOutcome {
    Asking,
    Done {
        title: String,
        detail: String,
        decision: Option<String>,
    },
    Refused {
        title: String,
        detail: String,
        decision: Option<String>,
    },
    Error {
        title: String,
        detail: String,
    },
}

/// The most recent VM operation in this window.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LastVmAction {
    pub(crate) place: Place,
    pub(crate) vm: String,
    pub(crate) outcome: VmOutcome,
}

impl LastVmAction {
    pub(crate) fn is_of(&self, place: &Place, vm: &str) -> bool {
        self.place == *place && self.vm == vm
    }
}

/// App-level handle for submitting VM lifecycle & creation requests.
#[derive(Clone, Copy)]
pub(crate) struct VmActor {
    pub(crate) last: Signal<Option<LastVmAction>>,
    pub(crate) send: Callback<VmAsk>,
}

impl VmActor {
    pub(crate) fn asking(&self) -> bool {
        self.last
            .read()
            .as_ref()
            .is_some_and(|l| l.outcome == VmOutcome::Asking)
    }
}

/// Installs the app-level VM actor context provider.
pub(crate) fn use_vm_actor(on: Signal<Option<connect::Form>>) -> VmActor {
    let mut last = use_signal(|| None::<LastVmAction>);
    let send = use_callback(move |ask: VmAsk| {
        let busy = last
            .peek()
            .as_ref()
            .is_some_and(|l| l.outcome == VmOutcome::Asking);
        let Some(on) = on.peek().clone().filter(|_| !busy) else {
            return;
        };
        let entry = LastVmAction {
            place: on.place(),
            vm: ask.vm_name().trim().to_string(),
            outcome: VmOutcome::Asking,
        };
        last.set(Some(entry.clone()));
        spawn(async move {
            let outcome = vm_action(on, ask).await;
            last.set(Some(LastVmAction { outcome, ..entry }));
        });
    });
    VmActor { last, send }
}

/// Range selector for VM telemetry graphs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum MetricRange {
    Hour,
    Day,
    Week,
}

impl MetricRange {
    pub(crate) const ALL: [MetricRange; 3] =
        [MetricRange::Hour, MetricRange::Day, MetricRange::Week];

    pub(crate) fn label(self) -> &'static str {
        match self {
            MetricRange::Hour => "1h",
            MetricRange::Day => "24h",
            MetricRange::Week => "7d",
        }
    }
}

/// Current snapshot metrics for a VM.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct VmNow {
    pub(crate) at_ms: u64,
    pub(crate) cpu_pct: f64,
    pub(crate) mem_pct: f64,
    pub(crate) mem_kib: u64,
    pub(crate) rd_bps: u64,
    pub(crate) wr_bps: u64,
    pub(crate) rx_bps: u64,
    pub(crate) tx_bps: u64,
}

/// Time-series chart values for a VM (`None` = gap, never zero).
#[derive(Clone, Default, PartialEq, Debug)]
pub(crate) struct VmSeries {
    pub(crate) cpu_pct: Vec<Option<f64>>,
    pub(crate) mem_pct: Vec<Option<f64>>,
    pub(crate) rd_kibs: Vec<Option<f64>>,
    pub(crate) wr_kibs: Vec<Option<f64>>,
    pub(crate) rx_kibs: Vec<Option<f64>>,
    pub(crate) tx_kibs: Vec<Option<f64>>,
}

impl VmSeries {
    pub(crate) fn has_data(&self) -> bool {
        self.cpu_pct.iter().any(Option::is_some)
            || self.mem_pct.iter().any(Option::is_some)
            || self.rd_kibs.iter().any(Option::is_some)
            || self.wr_kibs.iter().any(Option::is_some)
            || self.rx_kibs.iter().any(Option::is_some)
            || self.tx_kibs.iter().any(Option::is_some)
    }
}

/// Loaded metrics state for one VM.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum VmMetricsState {
    Loading,
    Ready {
        now: Option<VmNow>,
        series: VmSeries,
    },
    Unavailable(String),
}

/// One row in a VM's history panel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VmHistoryRow {
    pub(crate) timestamp_micros: u64,
    pub(crate) source: String,
    pub(crate) badge: String,
    pub(crate) tone: &'static str,
    pub(crate) summary: String,
    pub(crate) detail: String,
}

/// Loaded history state for one VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum VmHistoryState {
    Loading,
    Ready(Vec<VmHistoryRow>),
    Unavailable(String),
}

/// Live serial console connection state.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum ConsoleState {
    Disconnected,
    Connecting,
    Open,
    Closed(String),
    Error(String),
}

/// Commands sent from the UI to an active console session task.
#[derive(Clone, Debug)]
pub(crate) enum ConsoleCmd {
    Send(Vec<u8>),
    Close,
}

/// Platform-safe sender for an active VM serial console session.
#[derive(Clone)]
pub(crate) struct ConsoleTx {
    #[cfg(all(feature = "desktop", unix))]
    tx: tokio::sync::mpsc::UnboundedSender<ConsoleCmd>,
}

impl ConsoleTx {
    #[cfg(all(feature = "desktop", unix))]
    pub(crate) fn send_bytes(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(ConsoleCmd::Send(bytes));
    }

    #[cfg(not(all(feature = "desktop", unix)))]
    pub(crate) fn send_bytes(&self, _: Vec<u8>) {}

    #[cfg(all(feature = "desktop", unix))]
    pub(crate) fn close(&self) {
        let _ = self.tx.send(ConsoleCmd::Close);
    }

    #[cfg(not(all(feature = "desktop", unix)))]
    pub(crate) fn close(&self) {}
}

/// Starts a VM serial console session in the background and returns a handle
/// for sending keystrokes or closing the session.
#[cfg(all(feature = "desktop", unix))]
pub(crate) fn start_console(
    on: connect::Form,
    vm: String,
    state: Signal<ConsoleState>,
    output: Signal<String>,
) -> ConsoleTx {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    spawn(async move {
        crate::starting::vm_console_run(on, vm, rx, state, output).await;
    });
    ConsoleTx { tx }
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn start_console(
    _: connect::Form,
    _: String,
    mut state: Signal<ConsoleState>,
    _: Signal<String>,
) -> ConsoleTx {
    state.set(ConsoleState::Error(
        "Interactive serial console is available in the desktop app.".to_string(),
    ));
    ConsoleTx {}
}

/// Live graphical VNC/RFB screen console state (`Which::Screen`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum ScreenState {
    Disconnected,
    Connecting,
    Open {
        width: usize,
        height: usize,
        desktop: String,
        frames: u64,
    },
    Closed(String),
    Error(String),
}

/// Commands sent from the UI to an active RFB screen session.
#[derive(Clone, Debug)]
pub(crate) enum ScreenCmd {
    TypeText(String),
    CtrlAltDel,
    Refresh,
    Close,
}

/// Platform-safe sender for an active VM graphical screen session.
#[derive(Clone)]
pub(crate) struct ScreenTx {
    #[cfg(all(feature = "desktop", unix))]
    tx: tokio::sync::mpsc::UnboundedSender<ScreenCmd>,
}

impl ScreenTx {
    #[cfg(all(feature = "desktop", unix))]
    pub(crate) fn send(&self, cmd: ScreenCmd) {
        let _ = self.tx.send(cmd);
    }

    #[cfg(not(all(feature = "desktop", unix)))]
    pub(crate) fn send(&self, _: ScreenCmd) {}
}

/// Starts a graphical RFB/VNC console session (`Which::Screen`) in the background.
#[cfg(all(feature = "desktop", unix))]
pub(crate) fn start_screen(
    on: connect::Form,
    vm: String,
    state: Signal<ScreenState>,
    frame_uri: Signal<Option<String>>,
) -> ScreenTx {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    spawn(async move {
        crate::starting::vm_screen_run(on, vm, rx, state, frame_uri).await;
    });
    ScreenTx { tx }
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) fn start_screen(
    _: connect::Form,
    _: String,
    mut state: Signal<ScreenState>,
    _: Signal<Option<String>>,
) -> ScreenTx {
    state.set(ScreenState::Error(
        "Graphical VNC/RFB screen console is available in the desktop app.".to_string(),
    ));
    ScreenTx {}
}

/// Strips ANSI CSI/OSC escape sequences and non-printable control characters
/// from serial console bytes so terminal output stays clean and safe.
pub(crate) fn sanitize_console_bytes(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ch == '\x07' || ch == '\\' {
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Formats bytes/sec concisely for VM metric cards.
pub(crate) fn fmt_rate(bps: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let v = bps as f64;
    if v >= MIB {
        format!("{:.1} MiB/s", v / MIB)
    } else if v >= KIB {
        format!("{:.1} KiB/s", v / KIB)
    } else {
        format!("{bps} B/s")
    }
}

/// Formats a Unix-microsecond timestamp as `HH:MM:SS UTC`.
pub(crate) fn fmt_time_utc(micros: u64) -> String {
    if micros == 0 {
        return "–".to_string();
    }
    let secs = micros / 1_000_000;
    let h = (secs / 3_600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02} UTC")
}

/// Health of the host-to-guest `nl-runner` channel for an app VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum AppChannelView {
    Waiting,
    Up {
        protocol_version: u32,
        runner_version: String,
        description_sha256: String,
    },
    Broken {
        reason: String,
    },
}

/// One container's reported status inside an app VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AppContainerView {
    pub(crate) name: String,
    pub(crate) status: String,
    pub(crate) updated_micros: u64,
    pub(crate) offset: u64,
}

/// One mounted volume's in-guest usage reported by `nl-runner`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AppVolumeUsageView {
    pub(crate) name: String,
    pub(crate) used_bytes: u64,
    pub(crate) total_bytes: u64,
}

/// Latest in-guest resource figures reported by `nl-runner`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AppFiguresView {
    pub(crate) memory_bytes: u64,
    pub(crate) cpu_ms: u64,
    pub(crate) volumes: Vec<AppVolumeUsageView>,
    pub(crate) updated_micros: u64,
}

/// One log line emitted by a container or `nl-runner`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AppLogLineView {
    pub(crate) offset: u64,
    pub(crate) timestamp_micros: u64,
    pub(crate) container: String,
    pub(crate) stream: String,
    pub(crate) dropped: u64,
    pub(crate) text: String,
}

/// One container definition from the VM's granted `app.containers` spec
/// (`fx vm describe`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AppContainerSpecView {
    pub(crate) name: String,
    pub(crate) disk: Option<String>,
    pub(crate) args: Vec<String>,
    pub(crate) dir: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) check_kind: Option<String>,
    pub(crate) check_port: Option<u16>,
    pub(crate) check_path: Option<String>,
    pub(crate) check_every_s: Option<u64>,
    pub(crate) volumes: Vec<(String, String)>,
    pub(crate) env: Vec<(String, String)>,
}

/// One disk entry from the VM's granted `disks` spec (`fx vm describe`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VmSpecDiskView {
    pub(crate) serial: Option<String>,
    pub(crate) source: String,
    pub(crate) is_image: bool,
    pub(crate) boot: bool,
    pub(crate) read_only: bool,
}

/// One ordered per-NIC firewall rule from a granted VM spec (#340).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VmSpecFirewallRuleView {
    pub(crate) direction: String,
    pub(crate) action: String,
    pub(crate) protocol: String,
    pub(crate) ports: Option<String>,
    pub(crate) cidr: Option<String>,
    pub(crate) comment: Option<String>,
}

/// One NIC entry from a granted VM spec, with security groups and firewall rules (#340).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VmSpecNicView {
    pub(crate) network: String,
    pub(crate) address: Option<String>,
    pub(crate) mac: Option<String>,
    pub(crate) security_groups: Vec<String>,
    pub(crate) firewall: Vec<VmSpecFirewallRuleView>,
}

/// Granted VM & container-app specification from `wl.admission.out`
/// (the same record printed by `fx vm describe <vm>`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VmSpecView {
    pub(crate) decision: u64,
    pub(crate) seen: u64,
    pub(crate) vcpus: Option<u64>,
    pub(crate) memory_mib: Option<u64>,
    pub(crate) disks: Vec<VmSpecDiskView>,
    pub(crate) nics: Vec<String>,
    pub(crate) nic_details: Vec<VmSpecNicView>,
    pub(crate) containers: Vec<AppContainerSpecView>,
    pub(crate) pretty_json: String,
}

/// Loaded granted VM specification from `wl.admission.out` (`fx vm describe`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum VmSpecState {
    Loading,
    Ready(Box<VmSpecView>),
    Unavailable(String),
}

/// Snapshot of live `nl-runner` state and recent logs for one app VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AppRuntimeSnapshot {
    pub(crate) channel: AppChannelView,
    pub(crate) containers: Vec<AppContainerView>,
    pub(crate) figures: Option<AppFiguresView>,
    pub(crate) logs: Vec<AppLogLineView>,
    pub(crate) total_dropped: u64,
    pub(crate) spec: Option<Box<VmSpecView>>,
}

/// Loaded `nl-runner` app runtime state for one VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum AppRuntimeState {
    Loading,
    Ready(AppRuntimeSnapshot),
    Unavailable(String),
}

/// One recorded backup point for a VM from `wl.vm-backup.out` (#336).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct BackupPointView {
    pub(crate) id: String,
    pub(crate) time_s: i64,
    pub(crate) offset: u64,
}

/// A VM's backup retention schedule from `wl.vm-backup.out`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct BackupScheduleView {
    pub(crate) every_s: i64,
    pub(crate) last: u32,
    pub(crate) daily: u32,
    pub(crate) weekly: u32,
    pub(crate) monthly: u32,
}

/// Last missed backup notice for a VM, if any.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct BackupMissedView {
    pub(crate) backup: String,
    pub(crate) at_s: i64,
    pub(crate) why: String,
}

/// Snapshot of a VM's backup schedule, recorded points, and missed notice.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VmBackupsSnapshot {
    pub(crate) schedule: Option<BackupScheduleView>,
    pub(crate) backups: Vec<BackupPointView>,
    pub(crate) missed: Option<BackupMissedView>,
}

/// Loaded backup inventory state for one VM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum VmBackupsState {
    Loading,
    Ready(VmBackupsSnapshot),
    Unavailable(String),
}

#[cfg(all(feature = "desktop", unix))]
pub(crate) use crate::starting::{
    vm_action, vm_app_runtime, vm_backups, vm_history, vm_metrics, vm_spec,
};

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn vm_action(_: connect::Form, _: VmAsk) -> VmOutcome {
    VmOutcome::Error {
        title: "Read-only web build.".to_string(),
        detail: "Use the desktop Mission Control app to manage cluster VMs.".to_string(),
    }
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn vm_metrics(
    _: connect::Form,
    _: String,
    _: String,
    _: u64,
    _: MetricRange,
) -> VmMetricsState {
    VmMetricsState::Unavailable(
        "Live cluster metrics are available in the desktop app.".to_string(),
    )
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn vm_history(_: connect::Form, _: String) -> VmHistoryState {
    VmHistoryState::Unavailable("Live VM history is available in the desktop app.".to_string())
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn vm_app_runtime(_: connect::Form, _: String) -> AppRuntimeState {
    AppRuntimeState::Unavailable(
        "Live container runtime state and logs are available in the desktop app.".to_string(),
    )
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn vm_spec(_: connect::Form, _: String) -> VmSpecState {
    VmSpecState::Unavailable(
        "Live per-NIC firewall rules are read from wl.admission.out in the desktop app."
            .to_string(),
    )
}

#[cfg(not(all(feature = "desktop", unix)))]
pub(crate) async fn vm_backups(_: connect::Form, _: String) -> VmBackupsState {
    VmBackupsState::Unavailable(
        "Live backup points are read in the desktop app; preview below uses manual backup IDs."
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_ansi_escape_sequences_cleanly() {
        let raw = b"\x1b[32mdemo-vm\x1b[0m login: \r\n\x1b]0;title\x07ready\n";
        assert_eq!(sanitize_console_bytes(raw), "demo-vm login: \nready\n");
    }

    #[test]
    fn formats_rates_and_times() {
        assert_eq!(fmt_rate(512), "512 B/s");
        assert_eq!(fmt_rate(2048), "2.0 KiB/s");
        assert_eq!(fmt_rate(3 * 1024 * 1024), "3.0 MiB/s");
        assert_eq!(fmt_time_utc(0), "–");
        assert_eq!(fmt_time_utc(3_661_000_000), "01:01:01 UTC");
    }
}
