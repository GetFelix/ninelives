//! `fx volume`, `fx network`, `fx vm`, `fx backup` and `fx machine label`'s
//! requests: volumes and networks made by name, given to VMs and taken back
//! (volumes-and-networks.md, decision 0032), VMs made, started, stopped,
//! changed and deleted, and the labels an operator sets on a machine
//! (vm-placement.md), and VMs backed up now or on a schedule (vm-backup.md).
//!
//! Each sends one typed request through `ninelives-start`, on `sys.intake`
//! of `system`, where admission and the controllers that carry the requests
//! out run (0019, 0031), and waits for admission's decision and the
//! controller's answer: `vm-placement`'s for volumes and VMs, the address
//! controller's for networks, the backup controller's for backups. A
//! refusal comes back as the word a program compares and the reason a
//! person reads, from whichever said no.
//!
//! There is no request to attach. `attach` and `detach` read the VM's
//! description as admission last granted it, and `vm-placement`'s records of
//! the volumes its disks are, and send the description whole with one disk
//! or card more or less, as `ninelives:vm/reconfigure@1`, naming the latest
//! granted request about the VM as `if`. So does `fx vm reconfigure`, with
//! another size or a description given whole, and `fx network change` sends
//! the network whole, from the address controller's record of it, with the
//! latest granted request about the network as `if`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::anyhow;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_reader::networks::{self, Networks};
use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::vms::{self, Found};
use ninelives_reader::volumes::{self as kept, Volume, Volumes};
use ninelives_reader::walk::Log;
pub(crate) use ninelives_start::typed::CONTROL;
use ninelives_start::typed::{self as sent, Request, Sent, Settled};
use ninelives_start::vm;
pub(crate) use ninelives_start::vm::{Change, FirewallOp, FirewallRuleSpec, NicSelector};
use ninelives_start::writes::Requests;
use nl_vm_placement::body::{MAX_BACKUP_DISKS, backup_id_ok, vm_name_ok};

pub(crate) use ninelives_start::Stopped;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};

/// How long the controller may take to hear of an image that the library has,
/// and how often it is asked meanwhile.
const HEARS: Duration = Duration::from_secs(10);
const LOOK: Duration = Duration::from_millis(250);

/// The largest volume, in GiB, as `vm-placement` takes it.
const MAX_GIB: u32 = 65_536;

/// Longest volume name, as `vm-placement` takes it: a path's segment.
const MAX_VOLUME_NAME: usize = 64;

/// Longest network name.
const MAX_NETWORK_NAME: usize = 32;

/// Most DNS servers a network gives its guests.
const MAX_DNS: usize = 3;

/// What `fx volume` or `fx network` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    VolumeCreate {
        name: String,
        size_gib: u32,
        /// On how many machines it is kept: 1 or 2.
        copies: u8,
        /// `namespace/id`.
        image: Option<String>,
        /// `<volume>/<snapshot>`: a copy of another volume's snapshot, in
        /// place of an image.
        from: Option<String>,
        /// One disk of a VM's backup, in place of either.
        backup: Option<OfBackup>,
        /// The machine it goes to now, in place of the first VM that uses it.
        machine: Option<String>,
        /// Labels that machine carries.
        labels: Vec<String>,
        /// The storage box it is on, in place of a machine, and the number of
        /// the target's disk that it is.
        storage: Option<(String, Option<u16>)>,
    },
    VolumeGrow {
        name: String,
        size_gib: u32,
    },
    VolumeDelete {
        name: String,
    },
    /// `ninelives:volume/use-copy@1`: the copy on `machine` is the volume now,
    /// whatever it lacks. The machine that had the volume is said to be off.
    VolumeUseCopy {
        name: String,
        machine: String,
    },
    /// `ninelives:node/forget@1`: a machine that never comes back, and with it
    /// what only it had.
    NodeForget {
        name: String,
    },
    /// `ninelives:volume/snapshot@1`: a snapshot of `volume` named `name`.
    VolumeSnapshot {
        volume: String,
        name: String,
    },
    /// `ninelives:volume/rollback@1`: `volume` put back to its snapshot.
    VolumeRollback {
        volume: String,
        name: String,
    },
    /// `ninelives:volume/delete-snapshot@1`.
    VolumeDeleteSnapshot {
        volume: String,
        name: String,
    },
    /// `ninelives:storage/add@1` of the storage box `name`.
    StorageAdd {
        name: String,
        body: Value,
    },
    StorageRemove {
        name: String,
    },
    NetworkCreate {
        name: String,
        body: Value,
    },
    NetworkDelete {
        name: String,
    },
    /// The network made otherwise: what is given, and the rest as its
    /// record says.
    NetworkChange {
        name: String,
        change: NetworkChange,
    },
    /// A change of VM `vm`'s description.
    Vm {
        vm: String,
        change: Change,
    },
    /// `ninelives:vm/create@1` of VM `name`, with its description.
    VmCreate {
        name: String,
        body: Value,
    },
    /// The description of VM `vm` given whole, sent as a reconfigure with
    /// `if` set to `seen`, or to the latest granted request about it.
    VmWhole {
        vm: String,
        body: Value,
        seen: Option<u64>,
    },
    /// Per-NIC firewall rule or security group change (`fx vm firewall`),
    /// emitted as `ninelives:vm/reconfigure@1` with `--if` / optimistic
    /// concurrency (#340).
    VmFirewall {
        vm: String,
        nic: vm::NicSelector,
        op: vm::FirewallOp,
        seen: Option<u64>,
    },
    VmStart {
        name: String,
    },
    /// A stop: the guest is asked to power down and ended if it hasn't
    /// within `within_s`, or the driver's own two minutes; or, `forced`, it is
    /// ended at once.
    VmStop {
        name: String,
        forced: bool,
        within_s: Option<u32>,
    },
    /// `ninelives:vm/restart@1`: a stop as [`Ask::VmStop`]'s, and then a start.
    VmRestart {
        name: String,
        forced: bool,
        within_s: Option<u32>,
    },
    /// `ninelives:vm/migrate@1`: planned live migration to another machine.
    VmMigrate {
        name: String,
        to: Option<String>,
    },
    /// `ninelives:vm/snapshot@1`: atomic multi-disk snapshot of VM `vm` named `name`.
    VmSnapshot {
        vm: String,
        name: String,
    },
    VmDelete {
        name: String,
        /// Whether its volumes go too.
        volumes: AfterDelete,
    },
    /// The quota of a person, or everyone's, whole.
    QuotaSet {
        who: String,
        quota: nl_quota::Quota,
    },
    QuotaDelete {
        who: String,
    },
    /// `ninelives:backup/now@1` of VM `vm` ([`crate::backup`]).
    BackupNow {
        vm: String,
    },
    /// `ninelives:backup/schedule@1` of VM `vm`: a schedule, or none.
    BackupSchedule {
        vm: String,
        schedule: crate::backup::Scheduled,
    },
    /// `ninelives:machine/labels@1`: labels set on machine `name` over its
    /// image's, `Some(true)` on, `Some(false)` off, and `None` back to the
    /// image's word.
    MachineLabels {
        name: String,
        labels: BTreeMap<String, Option<bool>>,
    },
    /// `ninelives:alert/rule-set@1`: typed alert rule stored via admission (#339).
    AlertRuleSet {
        name: String,
        rule: nl_figures::notify::AlertRule,
    },
    /// `ninelives:alert/rule-delete@1`: delete alert rule via admission (#339).
    AlertRuleDelete {
        name: String,
    },
    /// `ninelives:alert/target-set@1`: webhook or mail target stored via admission (#339).
    AlertTargetSet {
        name: String,
        target: nl_figures::notify::NotificationTarget,
    },
    /// `ninelives:alert/target-delete@1`: delete notification target via admission (#339).
    AlertTargetDelete {
        name: String,
    },
    /// `ninelives:web/open@1`: open `/web/<host>` through admission.
    WebOpen {
        host: String,
        body: Value,
    },
    /// `ninelives:web/close@1`: close `/web/<host>` through admission.
    WebClose {
        host: String,
        body: Value,
    },
}

/// What happens to a deleted VM's volumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AfterDelete {
    Keep,
    Delete,
}

/// What `fx network change` gives. What is `None` is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetworkChange {
    /// Such as `10.20.0.0/24`.
    pub(crate) subnet: Option<String>,
    /// The first and last address, the last the DHCP responder's.
    pub(crate) pool: Option<(Ipv4Addr, Ipv4Addr)>,
    /// `Some(None)` takes the gateway away.
    pub(crate) gateway: Option<Option<Ipv4Addr>>,
    /// `Some` of an empty list takes the DNS servers away.
    pub(crate) dns: Option<Vec<Ipv4Addr>>,
    pub(crate) vlan: Option<u16>,
}

/// `fx volume snapshots <volume>`: a volume's snapshots, read from
/// `vm-placement`'s record of it. It sends nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Snapshots {
    pub(crate) volume: String,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// One disk of a VM's backup: `<vm>/<backup>[/<disk>]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OfBackup {
    pub(crate) vm: String,
    pub(crate) id: String,
    /// Its place among the VM's disks, from 0.
    pub(crate) disk: u8,
}

/// A request to send, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) ask: Ask,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

impl Ask {
    /// The command, for messages: `volume create`, `network attach`.
    pub(crate) fn command(&self) -> &'static str {
        match self {
            Ask::VolumeCreate { .. } => "volume create",
            Ask::VolumeGrow { .. } => "volume grow",
            Ask::VolumeDelete { .. } => "volume delete",
            Ask::VolumeUseCopy { .. } => "volume use-copy",
            Ask::NodeForget { .. } => "node forget",
            Ask::VolumeSnapshot { .. } => "volume snapshot",
            Ask::VolumeRollback { .. } => "volume rollback",
            Ask::VolumeDeleteSnapshot { .. } => "volume delete-snapshot",
            Ask::StorageAdd { .. } => "storage add",
            Ask::StorageRemove { .. } => "storage remove",
            Ask::NetworkCreate { .. } => "network create",
            Ask::NetworkDelete { .. } => "network delete",
            Ask::NetworkChange { .. } => "network change",
            Ask::Vm { change, .. } => match change {
                Change::AttachVolume { .. } => "volume attach",
                Change::DetachVolume(_) => "volume detach",
                Change::AttachNetwork { .. } => "network attach",
                Change::DetachNetwork(_) => "network detach",
                Change::Size { .. }
                | Change::Place { .. }
                | Change::Ha { .. }
                | Change::Firewall { .. } => "vm reconfigure",
            },
            Ask::VmCreate { .. } => "vm create",
            Ask::VmWhole { .. } => "vm reconfigure",
            Ask::VmFirewall { .. } => "vm firewall",
            Ask::VmStart { .. } => "vm start",
            Ask::VmStop { .. } => "vm stop",
            Ask::VmRestart { .. } => "vm restart",
            Ask::VmMigrate { .. } => "vm migrate",
            Ask::VmSnapshot { .. } => "vm snapshot",
            Ask::VmDelete { .. } => "vm delete",
            Ask::QuotaSet { .. } => "quota set",
            Ask::QuotaDelete { .. } => "quota delete",
            Ask::BackupNow { .. } => "backup now",
            Ask::BackupSchedule { .. } => "backup schedule",
            Ask::MachineLabels { .. } => "machine label",
            Ask::AlertRuleSet { .. } => "alert rule-set",
            Ask::AlertRuleDelete { .. } => "alert rule-delete",
            Ask::AlertTargetSet { .. } => "alert target-set",
            Ask::AlertTargetDelete { .. } => "alert target-delete",
            Ask::WebOpen { .. } => "web open",
            Ask::WebClose { .. } => "web close",
        }
    }

    /// The request, for all but a change of a VM or a network, which needs
    /// what is there first.
    pub(crate) fn request(&self) -> Option<Request> {
        let request = |kind: &str, key: &str, body: Value| Request {
            kind: format!("ninelives:{kind}@1"),
            key: key.to_owned(),
            seen: None,
            body,
        };
        Some(match self {
            Ask::VolumeCreate {
                name,
                size_gib,
                copies,
                image,
                from,
                backup,
                machine,
                labels,
                storage,
            } => {
                let mut body = Map::new();
                body.insert("size_gib".to_owned(), (*size_gib).into());
                if *copies != 1 {
                    body.insert("copies".to_owned(), (*copies).into());
                }
                if let Some(image) = image {
                    body.insert("image".to_owned(), image.as_str().into());
                }
                if let Some(from) = from {
                    body.insert("from".to_owned(), from.as_str().into());
                }
                if let Some(OfBackup { vm, id, disk }) = backup {
                    body.insert(
                        "backup".to_owned(),
                        json!({"vm": vm, "id": id, "disk": disk}),
                    );
                }
                if machine.is_some() || !labels.is_empty() {
                    let mut on = Map::new();
                    if let Some(machine) = machine {
                        on.insert("machine".to_owned(), machine.as_str().into());
                    }
                    if !labels.is_empty() {
                        on.insert("labels".to_owned(), json!(labels));
                    }
                    body.insert("on".to_owned(), Value::Object(on));
                }
                if let Some((name, lun)) = storage {
                    let mut storage = json!({"name": name});
                    if let (Some(lun), Some(map)) = (lun, storage.as_object_mut()) {
                        map.insert("lun".to_owned(), (*lun).into());
                    }
                    body.insert("storage".to_owned(), storage);
                }
                request("volume/create", name, Value::Object(body))
            }
            Ask::VolumeGrow { name, size_gib } => {
                request("volume/grow", name, json!({"size_gib": size_gib}))
            }
            Ask::VolumeDelete { name } => request("volume/delete", name, json!({})),
            Ask::VolumeUseCopy { name, machine } => request(
                "volume/use-copy",
                name,
                json!({"machine": machine, "confirmed_off": true}),
            ),
            Ask::NodeForget { name } => request("node/forget", name, json!({})),
            Ask::VolumeSnapshot { volume, name } => {
                request("volume/snapshot", volume, json!({"name": name}))
            }
            Ask::VolumeRollback { volume, name } => {
                request("volume/rollback", volume, json!({"name": name}))
            }
            Ask::VolumeDeleteSnapshot { volume, name } => {
                request("volume/delete-snapshot", volume, json!({"name": name}))
            }
            Ask::StorageAdd { name, body } => request("storage/add", name, body.clone()),
            Ask::StorageRemove { name } => request("storage/remove", name, json!({})),
            Ask::NetworkCreate { name, body } => request("network/create", name, body.clone()),
            Ask::NetworkDelete { name } => request("network/delete", name, json!({})),
            Ask::VmCreate { name, body } => request("vm/create", name, body.clone()),
            Ask::VmStart { name } => request("vm/start", name, json!({})),
            Ask::VmStop {
                name,
                forced,
                within_s,
            }
            | Ask::VmRestart {
                name,
                forced,
                within_s,
            } => {
                let mut body = json!({"how": if *forced { "forced" } else { "clean" }});
                if let (Some(within), Some(map)) = (within_s, body.as_object_mut()) {
                    map.insert("within_s".to_owned(), (*within).into());
                }
                let kind = match self {
                    Ask::VmRestart { .. } => "vm/restart",
                    _ => "vm/stop",
                };
                request(kind, name, body)
            }
            Ask::VmMigrate { name, to } => {
                let mut body = json!({});
                if let (Some(dest), Some(map)) = (to, body.as_object_mut()) {
                    map.insert("to".to_owned(), dest.as_str().into());
                }
                request("vm/migrate", name, body)
            }
            Ask::VmSnapshot { vm, name } => request("vm/snapshot", vm, json!({"name": name})),
            Ask::VmDelete { name, volumes } => {
                let volumes = match volumes {
                    AfterDelete::Keep => "keep",
                    AfterDelete::Delete => "delete",
                };
                request("vm/delete", name, json!({"volumes": volumes}))
            }
            Ask::QuotaSet { who, quota } => request("quota/set", who, quota.body()),
            Ask::QuotaDelete { who } => request("quota/delete", who, json!({})),
            Ask::BackupNow { vm } => request("backup/now", vm, json!({})),
            Ask::BackupSchedule { vm, schedule } => request("backup/schedule", vm, schedule.body()),
            Ask::MachineLabels { name, labels } => {
                request("machine/labels", name, json!({ "labels": labels }))
            }
            Ask::AlertRuleSet { name, rule } => request("alert/rule-set", name, rule.to_body()),
            Ask::AlertRuleDelete { name } => request("alert/rule-delete", name, json!({})),
            Ask::AlertTargetSet { name, target } => {
                request("alert/target-set", name, target.to_body())
            }
            Ask::AlertTargetDelete { name } => request("alert/target-delete", name, json!({})),
            Ask::WebOpen { host, body } => request("web/open", host, body.clone()),
            Ask::WebClose { host, body } => request("web/close", host, body.clone()),
            Ask::Vm { .. }
            | Ask::VmWhole { .. }
            | Ask::VmFirewall { .. }
            | Ask::NetworkChange { .. } => return None,
        })
    }
}

/// A reader of the namespace the requests are decided and answered in, over
/// the same connection.
pub(crate) fn control(felix: &Felix) -> Felix {
    felix.beside(CONTROL)
}

/// What was sent, and what came of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Done {
    pub(crate) command: &'static str,
    pub(crate) request: Request,
    pub(crate) sent: Sent,
    pub(crate) wait: Duration,
}

impl Done {
    /// 0 when the controller did it (or admission granted an admission-only
    /// request), 1 when admission or the controller refused it, or the
    /// controller said nothing within the wait.
    pub(crate) fn code(&self) -> u8 {
        match &self.sent.settled {
            Settled::Granted {
                answer: Some(answer),
                ..
            } if answer.outcome != "refused" => 0,
            Settled::Granted { answer: None, .. } if self.sent.controller == "admission" => 0,
            _ => 1,
        }
    }
}

/// Sends what `ask` asks for, through `intake`, reading `control`, the
/// namespace admission and the controllers run in, and waits up to `wait`.
pub(crate) async fn send<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    ask: &Ask,
    wait: Duration,
) -> Result<Done, Stopped> {
    let unsent = |why| Stopped::Unasked(anyhow!("{why}; nothing was sent"));
    let request = match (ask, ask.request()) {
        (_, Some(request)) => request,
        (Ask::Vm { vm, change }, None) => {
            changed(control, vm, change, None).await.map_err(unsent)?
        }
        (Ask::VmWhole { vm, body, seen }, None) => {
            whole(control, vm, body, *seen).await.map_err(unsent)?
        }
        (Ask::VmFirewall { vm, nic, op, seen }, None) => {
            let change = Change::Firewall {
                nic: nic.clone(),
                op: op.clone(),
            };
            changed(control, vm, &change, *seen).await.map_err(unsent)?
        }
        (Ask::NetworkChange { name, change }, None) => network_changed(control, name, change)
            .await
            .map_err(unsent)?,
        (_, None) => return Err(Stopped::Unasked(anyhow!("nothing to send"))),
    };
    let sent = if sent::controller(&request.kind).is_none() {
        let (req_offset, settled) = sent::decide(control, intake, &request, wait).await?;
        Sent {
            request: req_offset,
            controller: "admission",
            settled,
        }
    } else {
        let late = Instant::now().checked_add(HEARS);
        loop {
            let sent = sent::send(control, intake, &request, wait).await?;
            let again = late.is_some_and(|late| Instant::now() < late);
            if !(again && unheard_image(control, &request, &sent).await) {
                break sent;
            }
            tokio::time::sleep(LOOK).await;
        }
    };
    Ok(Done {
        command: ask.command(),
        request,
        sent,
        wait,
    })
}

/// Whether the controller refused `request` for an image that the library has
/// now. The two are workloads that hear of things in their own time, so a disk
/// asked for right after `fx image upload` can be a moment too early. What is
/// refused leaves nothing, so it can be asked again.
async fn unheard_image<L: Log>(control: &L, request: &Request, sent: &sent::Sent) -> bool {
    let Settled::Granted {
        answer: Some(answer),
        ..
    } = &sent.settled
    else {
        return false;
    };
    if !matches!(answer.word.as_deref(), Some("no_image" | "image_not_ready")) {
        return false;
    }
    let disks = request.body.get("disks").and_then(Value::as_array);
    let all = disks.into_iter().flatten().chain([&request.body]);
    for name in all.filter_map(|of| of.get("image")?.as_str()) {
        if !crate::image::there(control, name).await {
            return false;
        }
    }
    true
}

/// The `reconfigure` of VM `vm` that makes `change`.
async fn changed<L: Log>(
    control: &L,
    vm: &str,
    change: &Change,
    seen: Option<u64>,
) -> Result<Request, String> {
    let described = description(control, vm).await?;
    let volumes = Volumes::read(control).await.map_err(read)?;
    let disks = vms::disks(&described, &volumes)?;
    vm::reconfigure_with_if(vm, &described, &disks, change, seen)
}

/// What a read in [`CONTROL`] that failed says.
fn read(e: ninelives_reader::walk::ReadError) -> String {
    format!("read in {CONTROL}: {:#}", ninelives_reader::error::said(e))
}

/// The `reconfigure` of VM `vm` to `body`, given whole, naming `seen` as
/// `if`, or the latest granted request about the VM, which is read.
async fn whole<L: Log>(
    control: &L,
    vm: &str,
    body: &Value,
    seen: Option<u64>,
) -> Result<Request, String> {
    let seen = match seen {
        Some(seen) => seen,
        None => description(control, vm).await?.seen,
    };
    Ok(Request {
        kind: vms::RECONFIGURE.to_owned(),
        key: vm.to_owned(),
        seen: Some(seen),
        body: body.clone(),
    })
}

/// VM `vm`'s description with its disks named by their volumes, as
/// `fx vm reconfigure -f` takes it, and the `if` to send it back with.
pub(crate) async fn describe<L: Log>(control: &L, vm: &str) -> Result<(Value, u64, u64), String> {
    let described = description(control, vm).await?;
    let volumes = Volumes::read(control).await.map_err(read)?;
    let disks = vms::disks(&described, &volumes)?;
    let body = vm::by_volume(&described, &disks)?;
    Ok((body, described.decision, described.seen))
}

/// VM `vm`'s description as admission last granted it, or why there is none.
async fn description<L: Log>(control: &L, vm: &str) -> Result<vms::Described, String> {
    Ok(match vms::described(control, vm).await.map_err(read)? {
        Found::There(described) => described,
        Found::Deleted { decision } => {
            return Err(format!(
                "VM {vm} was deleted by the decision at wl.admission.out:{decision} in {CONTROL}"
            ));
        }
        Found::Never => {
            return Err(format!(
                "there is no VM {vm}: admission in {CONTROL} granted none, or vm-placement refused it"
            ));
        }
        Found::Unread { from } => {
            return Err(format!(
                "no description of VM {vm} in wl.admission.out in {CONTROL} from offset {from} \
                 on, and what is before was not read"
            ));
        }
    })
}

/// The `network/change@1` of network `name` that makes `change`: the
/// network whole, from the address controller's record of it, with what
/// `change` gives in place. Its VLAN is named only when given, since naming
/// one takes a grant of its own, and the controller keeps the one it has.
async fn network_changed<L: Log>(
    control: &L,
    name: &str,
    change: &NetworkChange,
) -> Result<Request, String> {
    let all = Networks::read(control).await.map_err(read)?;
    let stream = networks::stream();
    let Some(found) = all.networks.get(name) else {
        return Err(match all.whole {
            true => format!("the address controller in {CONTROL} has no network {name}"),
            false => format!(
                "no record of network {name} on {stream} in {CONTROL} from offset {} on, and \
                 what is before was not read",
                all.from
            ),
        });
    };
    let at = found.at;
    let now = found
        .value
        .as_ref()
        .map_err(|why| format!("the record of {name} at {stream}:{at} does not read: {why}"))?;
    if let Some(copy) = &now.copy {
        return Err(format!(
            "{name} is the network of {copy}, an app's copy, and changes with it"
        ));
    }
    if now.kind == "lan" && change.vlan.is_some() {
        return Err(format!(
            "{name} is the LAN, which has no VLAN: it is the machines' own network"
        ));
    }
    let pool = match (change.pool, now.responder) {
        (Some(pool), _) => pool,
        (None, Some(responder)) => (now.pool.0, responder),
        (None, None) => {
            return Err(format!(
                "the record of {name} at {stream}:{at} has no responder, so its pool can't be \
                 sent back as it is; give it with --pool"
            ));
        }
    };
    let subnet = change.subnet.clone().unwrap_or_else(|| now.subnet.clone());
    let gateway = change.gateway.unwrap_or(now.gateway);
    let dns = change.dns.clone().unwrap_or_else(|| now.dns.clone());
    let unchanged = subnet == now.subnet
        && Some(pool.1) == now.responder
        && pool.0 == now.pool.0
        && gateway == now.gateway
        && dns == now.dns
        && change.vlan.is_none_or(|v| u64::from(v) == now.vlan);
    if unchanged {
        return Err(format!(
            "{name} is so already, by its record at {stream}:{at}"
        ));
    }
    let mut body = Map::new();
    body.insert("subnet".to_owned(), subnet.into());
    body.insert(
        "pool".to_owned(),
        json!([pool.0.to_string(), pool.1.to_string()]),
    );
    if let Some(gateway) = gateway {
        body.insert("gateway".to_owned(), gateway.to_string().into());
    }
    if !dns.is_empty() {
        let dns: Vec<Value> = dns.iter().map(|a| a.to_string().into()).collect();
        body.insert("dns".to_owned(), Value::Array(dns));
    }
    if let Some(vlan) = change.vlan {
        body.insert("vlan".to_owned(), vlan.into());
    }
    let seen = vms::seen(control, "network", name).await.map_err(read)?;
    Ok(Request {
        kind: "ninelives:network/change@1".to_owned(),
        key: name.to_owned(),
        seen,
        body: Value::Object(body),
    })
}

/// Volume `volume`'s latest record in [`CONTROL`], and its offset, or why
/// there is none.
pub(crate) async fn snapshots<L: Log>(control: &L, volume: &str) -> Result<(Volume, u64), String> {
    let stream = kept::stream();
    let found = match kept::one(control, volume).await.map_err(read)? {
        kept::One::There(found) => *found,
        kept::One::Gone { at } => {
            return Err(format!(
                "no volume {volume}: vm-placement's last record of it, {stream}:{at} in \
                 {CONTROL}, says it is gone"
            ));
        }
        kept::One::Never => {
            return Err(format!(
                "no volume {volume}: {stream} in {CONTROL} holds no record of it"
            ));
        }
        kept::One::Unread { from } => {
            return Err(format!(
                "no record of volume {volume} on {stream} in {CONTROL} from offset {from} on, \
                 and what is before was not read"
            ));
        }
    };
    let at = found.at;
    let read = found.volume.map_err(|why| {
        format!(
            "volume {volume}'s record, {stream}:{at} in {CONTROL}, does not read: {}",
            e(&why)
        )
    })?;
    Ok((read, at))
}

/// What `fx volume snapshots` prints: one line for each snapshot, the
/// oldest first, and the roll back under way, if one is.
pub(crate) fn snapshots_text(name: &str, volume: &Volume, at: u64) -> String {
    let mut out = String::new();
    let count = volume.snapshots.len();
    let plural = if count == 1 { "" } else { "s" };
    let _ = writeln!(
        out,
        "{}: {count} snapshot{plural}, the oldest first, by {}:{at} in {CONTROL}",
        e(name),
        kept::stream()
    );
    for snapshot in &volume.snapshots {
        let state = snapshot
            .state
            .as_deref()
            .map_or_else(String::new, |s| format!("  {}", e(s)));
        let _ = writeln!(
            out,
            "{}  {}  made by decision {}{state}",
            e(&snapshot.name),
            crate::computed::size(snapshot.length),
            snapshot.made
        );
    }
    if let Some(back) = &volume.restoring {
        let _ = writeln!(out, "being put back to {}", e(back));
    }
    if let Some(from) = &volume.from {
        let _ = writeln!(out, "made from {}", e(from));
    }
    out
}

/// [`snapshots_text`] as one JSON object.
pub(crate) fn snapshots_json(name: &str, volume: &Volume, at: u64) -> String {
    let all: Vec<Value> = volume
        .snapshots
        .iter()
        .map(|s| json!({"name": s.name, "length": s.length, "made": s.made, "state": s.state}))
        .collect();
    let value = json!({"volume": name, "namespace": CONTROL, "stream": kept::stream(),
        "offset": at, "snapshots": all, "restoring": volume.restoring, "from": volume.from,
        "complete": true});
    // What came from the log is made safe to print, as everywhere in fx.
    escaped(value).to_string()
}

/// What came of it, for people.
pub(crate) fn text(done: &Done) -> String {
    let mut out = String::new();
    let r = &done.request;
    let _ = write!(out, "{} {}: {}", done.command, e(&r.key), r.kind);
    if let Some(seen) = r.seen {
        let _ = write!(out, " if {seen}");
    }
    out.push('\n');
    let _ = writeln!(out, "request sys.intake:{} in {CONTROL}", done.sent.request);
    let controller = done.sent.controller;
    let stream = format!("wl.{controller}.out");
    match &done.sent.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => {
            let why = word.as_deref().unwrap_or(reason);
            let _ = writeln!(
                out,
                "refused by wl.admission.out:{decision}: {}: {}",
                e(why),
                e(detail)
            );
        }
        Settled::Granted {
            decision,
            answer: None,
        } if controller == "admission" => {
            let _ = writeln!(out, "granted by wl.admission.out:{decision}");
            if r.body.get("recorded").and_then(Value::as_bool) == Some(false) {
                let _ = writeln!(
                    out,
                    "note: requests to this VM pass-through address are not recorded on the log (ADR 0030)"
                );
            }
        }
        Settled::Granted {
            decision,
            answer: None,
        } => {
            let _ = writeln!(out, "granted by wl.admission.out:{decision}");
            let _ = writeln!(
                out,
                "{controller} has not answered on {stream} within {} seconds: is it running?",
                done.wait.as_secs()
            );
        }
        Settled::Granted {
            decision,
            answer: Some(answer),
        } => {
            let _ = writeln!(out, "granted by wl.admission.out:{decision}");
            let at = answer.at;
            if answer.outcome == "refused" {
                let _ = writeln!(
                    out,
                    "refused by {controller} ({stream}:{at}): {}: {}",
                    e(answer.word.as_deref().unwrap_or("")),
                    e(answer.reason.as_deref().unwrap_or(""))
                );
            } else {
                let _ = writeln!(
                    out,
                    "{controller} ({stream}:{at}): {}{}",
                    e(&answer.outcome),
                    meaning(done, &answer.json)
                );
                for (network, address) in fixed(&r.body) {
                    let _ = writeln!(
                        out,
                        "  {address} on {network} is the address controller's to give: fx ls \
                         /net/{network}/leases says whether the card has it, or why not"
                    );
                }
            }
            for passed in answer
                .json
                .get("passed")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let field = |f| passed.get(f).and_then(Value::as_str).unwrap_or("");
                let _ = writeln!(
                    out,
                    "  passed over {}: {}",
                    e(field("host")),
                    e(field("reason"))
                );
            }
        }
    }
    out
}

/// What an answer that isn't a refusal means here, after its outcome.
fn meaning(done: &Done, answer: &Value) -> String {
    let host = answer.get("host").and_then(Value::as_str);
    let key = escape(done.request.key.as_bytes());
    let kind = done.request.kind.as_str();
    match (answer.get("outcome").and_then(Value::as_str), host) {
        (Some("placed"), Some(host)) => format!(
            ", on {}: its new volumes are made there, and then it starts",
            escape(host.as_bytes())
        ),
        (Some("made"), Some(host)) => format!(", on {}", escape(host.as_bytes())),
        (Some("made"), None) if kind == "ninelives:storage/add@1" => {
            let open = match done.request.body.get("kind").and_then(Value::as_str) {
                Some("nfs") => {
                    ". NFS has no sign-in: whoever reaches the share can read and change what is \
                     on it, so let only the machines reach it"
                }
                Some("ceph")
                    if done.request.body.get("encryption").and_then(Value::as_str)
                        == Some("crc") =>
                {
                    ". Ceph encryption is set to crc (cleartext on the wire): keep monitors and \
                     OSDs on a dedicated storage network"
                }
                _ => "",
            };
            format!(", for volumes made with --storage {key}{open}")
        }
        (Some("made"), None) if done.request.body.get("storage").is_some() => {
            ", on the storage box: the first VM that uses it decides which machine sees to it"
                .to_owned()
        }
        (Some("made"), None) => ", on no machine yet: the first VM that uses it decides".to_owned(),
        (Some("changed"), _) if kind == vms::RECONFIGURE => {
            format!(", from {key}'s next start")
        }
        (Some("changed"), _) if kind == "ninelives:vm/start@1" => {
            ", its machine starts it".to_owned()
        }
        (Some("migrating"), Some(host)) => {
            let from = answer.get("from").and_then(Value::as_str);
            match from {
                Some(from) => format!(", moving from {} to {}", e(from), e(host)),
                None => format!(", moving to {}", e(host)),
            }
        }
        (Some("changed"), _) if kind == "ninelives:vm/restart@1" => {
            ", its machine stops it and starts it again".to_owned()
        }
        (Some("accepted"), _) if kind == "ninelives:volume/use-copy@1" => {
            let machine = done.request.body.get("machine").and_then(Value::as_str);
            format!(
                ", {key} is the copy on {} now, without what it lacked",
                escape(machine.unwrap_or_default().as_bytes())
            )
        }
        (Some("changed"), _) if kind == "ninelives:vm/stop@1" => {
            let body = &done.request.body;
            match (
                body.get("how").and_then(Value::as_str),
                body.get("within_s"),
            ) {
                (Some("forced"), _) => ", its machine ends it at once".to_owned(),
                (_, Some(within)) => format!(
                    ", its machine powers it down, and ends it if it hasn't gone in {within} s"
                ),
                _ => ", its machine powers it down, and ends it if it doesn't go".to_owned(),
            }
        }
        (Some("changed"), _) if kind == nl_quota::SET => {
            ", held against what is asked for from now on".to_owned()
        }
        (Some("changed"), _) if kind == "ninelives:machine/labels@1" => {
            let labels = answer.get("labels").and_then(Value::as_array);
            let labels: Vec<String> = (labels.into_iter().flatten())
                .filter_map(Value::as_str)
                .map(e)
                .collect();
            let labels = match labels.is_empty() {
                true => "no label".to_owned(),
                false => labels.join(", "),
            };
            format!(": what is placed from now on goes by {labels}; what is there stays")
        }
        (Some("changed"), _) => ", seen by its VM from that VM's next start".to_owned(),
        (Some("forgotten"), _) => {
            let names = |field: &str| {
                let gone = answer.get(field).and_then(Value::as_array);
                let gone = gone.into_iter().flatten().filter_map(Value::as_str);
                let gone: Vec<String> = gone.map(|name| escape(name.as_bytes())).collect();
                match gone.is_empty() {
                    true => "none".to_owned(),
                    false => gone.join(", "),
                }
            };
            format!(
                ", and with it the VMs {} and the volumes {}",
                names("vms"),
                names("volumes")
            )
        }
        (Some("taking"), _) => format!(
            ", its machine takes it while no VM has {key} open; fx volume snapshots {key} says \
             once it is taken"
        ),
        (Some("restoring"), _) => format!(
            ", its machine puts {key} back to it, and no VM starts on {key} until that is done; \
             fx volume snapshots {key} says once it is"
        ),
        (Some("deleting"), _) => ", gone once its machine says so".to_owned(),
        (Some("asked"), _) => format!(
            ", its machine backs it up as soon as no collection of the repository runs; fx \
             backup list {key} shows the step, and the backup once taken"
        ),
        (Some("scheduled"), _) => format!(
            ", backed up on its machine as the schedule says; fx backup list {key} shows each"
        ),
        (Some("unscheduled"), _) => {
            ", no more backups by schedule; those taken are kept".to_owned()
        }
        _ => String::new(),
    }
}

/// The cards of a VM's description that ask for a fixed address: the
/// answer doesn't wait for the address controller, whose lease says whether
/// each got it (guest-leases.md). Each is printed escaped.
fn fixed(body: &Value) -> Vec<(String, String)> {
    let nics = body.get("nics").and_then(Value::as_array);
    nics.into_iter()
        .flatten()
        .filter_map(|nic| {
            let network = nic.get("network")?.as_str()?;
            let address = nic.get("address")?.as_str()?;
            Some((e(network), e(address)))
        })
        .collect()
}

/// [`text`] as one JSON object.
pub(crate) fn json(done: &Done) -> String {
    let mut value = json!({
        "command": done.command,
        "request": sent::json_of(&done.request),
        "intake": done.sent.request,
        "namespace": CONTROL,
        "controller": done.sent.controller,
        "complete": true,
    });
    let more = match &done.sent.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => json!({"outcome": "refused", "by": "admission", "decision": decision,
            "reason": reason, "word": word, "detail": detail}),
        Settled::Granted {
            decision,
            answer: None,
        } => json!({"outcome": "granted", "decision": decision, "answer": null}),
        Settled::Granted {
            decision,
            answer: Some(answer),
        } if answer.outcome == "refused" => json!({"outcome": "refused",
            "by": done.sent.controller, "decision": decision, "answered_at": answer.at,
            "word": answer.word, "reason": answer.reason, "answer": answer.json}),
        Settled::Granted {
            decision,
            answer: Some(answer),
        } => json!({"outcome": answer.outcome, "decision": decision,
            "answered_at": answer.at, "answer": answer.json}),
    };
    if let (Value::Object(map), Value::Object(more)) = (&mut value, more) {
        map.extend(more);
    }
    // What came from the log is made safe to print, as everywhere in fx.
    escaped(value).to_string()
}

/// `text` made safe to print.
fn e(text: &str) -> String {
    escape(text.as_bytes())
}

/// `fx volume` or `fx network`'s words and flags, after the word itself.
pub(crate) fn parse(
    of: &str,
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut lan = false;
    let mut machine_off = false;
    let mut private = false;
    let mut no_gateway = false;
    let mut no_dns = false;
    let mut once: Map<String, Value> = Map::new();
    let mut labels: Vec<String> = Vec::new();
    let mut dns: Vec<String> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--lan" if of == "network" => lan = true,
            "--private" if of == "network" => private = true,
            "--no-gateway" if of == "network" => no_gateway = true,
            "--no-dns" if of == "network" => no_dns = true,
            "--label" if of == "volume" => labels.push(value("a label")?),
            "--dns" if of == "network" => dns.push(value("an address")?),
            "--machine-off" if of == "volume" || of == "node" => machine_off = true,
            flag @ ("--size" | "--copies" | "--image" | "--from" | "--from-backup"
            | "--machine" | "--serial" | "--storage" | "--lun" | "--wait-secs")
                if of == "volume" || flag == "--wait-secs" =>
            {
                let value = value("a value")?;
                if once.insert(flag.to_owned(), value.into()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag @ ("--subnet" | "--pool" | "--gateway" | "--vlan" | "--address")
                if of == "network" =>
            {
                let value = value("a value")?;
                if once.insert(flag.to_owned(), value.into()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx {of}",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }
    if of == "volume" && words.first() == Some(&"snapshots") {
        let [_, volume] = words.as_slice() else {
            return Err("give fx volume snapshots <volume>".to_owned());
        };
        if let Some(flag) = once.keys().next() {
            return Err(format!(
                "{flag} is not for fx volume snapshots, which sends nothing"
            ));
        }
        if !labels.is_empty() {
            return Err("--label is for fx volume create".to_owned());
        }
        if machine_off {
            return Err("--machine-off is for fx volume use-copy".to_owned());
        }
        return Ok(Command::VolumeSnapshots(Box::new(Snapshots {
            volume: volume_name(volume)?,
            json,
            conn: conn(&given, env)?,
        })));
    }
    let mut take = |flag: &str| {
        once.remove(flag)
            .and_then(|v| v.as_str().map(str::to_owned))
    };
    let wait = match take("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = if of == "volume" {
        volume(&words, &mut take, labels, machine_off)?
    } else if of == "node" {
        node(&words, machine_off)?
    } else {
        if lan && private {
            return Err("a network is --private or --lan, not both".to_owned());
        }
        let given = Addresses {
            dns: &dns,
            no_gateway,
            no_dns,
        };
        network(&words, &mut take, lan, &given)?
    };
    // A flag that the words do not take is said, not passed over.
    if let Some(flag) = once.keys().next() {
        return Err(format!("{flag} is not for fx {}", ask.command()));
    }
    if !matches!(ask, Ask::NetworkCreate { .. }) && (lan || private) {
        return Err(format!(
            "--lan and --private are for fx network create, not fx {}",
            ask.command()
        ));
    }
    let changes = matches!(ask, Ask::NetworkChange { .. });
    if !changes && (no_gateway || no_dns) {
        return Err(format!(
            "--no-gateway and --no-dns are for fx network change, not fx {}",
            ask.command()
        ));
    }
    if !changes && !matches!(ask, Ask::NetworkCreate { .. }) && !dns.is_empty() {
        return Err(format!(
            "--dns is for fx network create and change, not fx {}",
            ask.command()
        ));
    }
    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

fn volume(
    words: &[&str],
    take: &mut dyn FnMut(&str) -> Option<String>,
    labels: Vec<String>,
    machine_off: bool,
) -> Result<Ask, String> {
    let usage = "give fx volume create|grow|delete <name>, fx volume attach|detach <volume> <vm>, \
                 fx volume snapshot|rollback|delete-snapshot <volume> <snapshot>, fx volume \
                 snapshots <volume> or fx volume use-copy <volume> --machine <id> --machine-off";
    if machine_off && words.first() != Some(&"use-copy") {
        return Err("--machine-off is for fx volume use-copy".to_owned());
    }
    if !labels.is_empty() && words.first() != Some(&"create") {
        return Err("--label is for fx volume create".to_owned());
    }
    Ok(match words {
        ["create", name] => {
            let size = take("--size").ok_or("give its size with --size <GiB>, such as 100GiB")?;
            let copies = match take("--copies").as_deref() {
                None | Some("1") => 1,
                Some("2") => 2,
                Some(_) => {
                    return Err("--copies is 1 or 2, on how many machines it is kept".to_owned());
                }
            };
            let image = take("--image");
            if image.as_deref().is_some_and(|i| !image_ok(i)) {
                return Err("--image is <namespace>/<name>, such as default/debian-13".to_owned());
            }
            let from = take("--from");
            if let Some(from) = &from {
                snapshot_of(from)?;
            }
            let backup = take("--from-backup")
                .as_deref()
                .map(of_backup)
                .transpose()?;
            let filled = [image.is_some(), from.is_some(), backup.is_some()];
            if filled.into_iter().filter(|given| *given).count() > 1 {
                return Err(
                    "a volume is filled from an image, a snapshot or a backup: give one of \
                     --image, --from and --from-backup"
                        .to_owned(),
                );
            }
            let machine = take("--machine");
            if let Some(name) = &machine
                && !valid_id(name)
            {
                return Err(format!(
                    "{} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
                    escape(name.as_bytes())
                ));
            }
            for label in &labels {
                if !nl_vm_placement::body::label_ok(label) {
                    return Err(format!(
                        "{} is not a label: 1 to 64 of a-z, 0-9 and '-' (or key=value of those)",
                        escape(label.as_bytes())
                    ));
                }
            }
            let storage = on_storage(take("--storage"), take("--lun"))?;
            if storage.is_some() && (machine.is_some() || !labels.is_empty() || image.is_some()) {
                return Err(
                    "a volume with --storage is on that box, so it takes no --machine, --label \
                     or --image"
                        .to_owned(),
                );
            }
            Ask::VolumeCreate {
                name: volume_name(name)?,
                size_gib: gib(&size)?,
                copies,
                image,
                from,
                backup,
                machine,
                labels,
                storage,
            }
        }
        ["snapshot", volume, name] => Ask::VolumeSnapshot {
            volume: volume_name(volume)?,
            name: snapshot_name(name)?,
        },
        ["rollback", volume, name] => Ask::VolumeRollback {
            volume: volume_name(volume)?,
            name: snapshot_name(name)?,
        },
        ["delete-snapshot", volume, name] => Ask::VolumeDeleteSnapshot {
            volume: volume_name(volume)?,
            name: snapshot_name(name)?,
        },
        ["grow", name] => Ask::VolumeGrow {
            name: volume_name(name)?,
            size_gib: gib(&take("--size").ok_or("give the new size with --size <GiB>")?)?,
        },
        ["delete", name] => Ask::VolumeDelete {
            name: volume_name(name)?,
        },
        ["use-copy", name] => {
            let machine = take("--machine").ok_or("say whose copy with --machine <id>")?;
            if !valid_id(&machine) {
                return Err(format!(
                    "{} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
                    escape(machine.as_bytes())
                ));
            }
            if !machine_off {
                return Err(format!(
                    "{machine}'s copy may lack writes that the volume's VM was told were made, \
                     and the machine that has the volume must be off, or it goes on writing its \
                     own: say that it is with --machine-off"
                ));
            }
            Ask::VolumeUseCopy {
                name: volume_name(name)?,
                machine,
            }
        }
        ["attach", volume, vm] => {
            let serial = take("--serial");
            if serial.as_deref().is_some_and(|s| !serial_ok(s)) {
                return Err("--serial is 1 to 20 of A-Z, a-z, 0-9 and '-'".to_owned());
            }
            Ask::Vm {
                vm: vm_name(vm)?,
                change: Change::AttachVolume {
                    volume: volume_name(volume)?,
                    serial,
                },
            }
        }
        ["detach", volume, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::DetachVolume(volume_name(volume)?),
        },
        _ => return Err(usage.to_owned()),
    })
}

/// The storage box that a volume is on, and its disk's number there.
fn on_storage(
    name: Option<String>,
    lun: Option<String>,
) -> Result<Option<(String, Option<u16>)>, String> {
    let lun = lun.map(|l| {
        l.parse::<u16>()
            .map_err(|_| "--lun is a number, 0 to 16383")
    });
    match (name, lun.transpose()?) {
        (Some(name), lun) if valid_id(&name) => Ok(Some((name, lun))),
        (Some(name), _) => Err(format!(
            "{} is not a storage box's name: fx storage list has them",
            escape(name.as_bytes())
        )),
        (None, Some(_)) => Err("--lun is a disk of the box that --storage names".to_owned()),
        (None, None) => Ok(None),
    }
}

/// The DNS servers and what is taken away, as given to `fx network`.
struct Addresses<'a> {
    dns: &'a [String],
    no_gateway: bool,
    no_dns: bool,
}

fn network(
    words: &[&str],
    take: &mut dyn FnMut(&str) -> Option<String>,
    lan: bool,
    given: &Addresses<'_>,
) -> Result<Ask, String> {
    let usage = "give fx network create|change|delete <name> or fx network attach|detach \
                 <network> <vm>";
    Ok(match words {
        ["create", name] => {
            let name = network_name(name)?;
            let subnet =
                take("--subnet").ok_or("give its range with --subnet, such as 10.20.0.0/24")?;
            let subnet = cidr(&subnet)?;
            let pool = take("--pool").ok_or(
                "give the addresses it hands out with --pool <first>-<last>, such as \
                 10.20.0.100-10.20.0.199",
            )?;
            let (first, last) = pool_of(&pool)?;
            let mut body = Map::new();
            body.insert(
                "kind".to_owned(),
                if lan { "lan" } else { "private" }.into(),
            );
            body.insert("subnet".to_owned(), subnet.into());
            body.insert(
                "pool".to_owned(),
                json!([first.to_string(), last.to_string()]),
            );
            if let Some(gateway) = take("--gateway") {
                body.insert(
                    "gateway".to_owned(),
                    address(&gateway, "--gateway")?.to_string().into(),
                );
            }
            let dns = dns_of(given.dns)?;
            if !dns.is_empty() {
                let dns: Vec<Value> = dns.iter().map(|a| a.to_string().into()).collect();
                body.insert("dns".to_owned(), Value::Array(dns));
            }
            if let Some(vlan) = take("--vlan") {
                if lan {
                    return Err("a LAN has no VLAN: it is the machines' own network".to_owned());
                }
                body.insert("vlan".to_owned(), vlan_of(&vlan)?.into());
            }
            Ask::NetworkCreate {
                name,
                body: Value::Object(body),
            }
        }
        ["change", name] => {
            let gateway = take("--gateway");
            if gateway.is_some() && given.no_gateway {
                return Err("give --gateway or --no-gateway, not both".to_owned());
            }
            if !given.dns.is_empty() && given.no_dns {
                return Err("give --dns or --no-dns, not both".to_owned());
            }
            let change = NetworkChange {
                subnet: take("--subnet").map(|s| cidr(&s)).transpose()?,
                pool: take("--pool").map(|p| pool_of(&p)).transpose()?,
                gateway: match (gateway, given.no_gateway) {
                    (Some(gateway), _) => Some(Some(address(&gateway, "--gateway")?)),
                    (None, true) => Some(None),
                    (None, false) => None,
                },
                dns: match (given.dns, given.no_dns) {
                    (_, true) => Some(Vec::new()),
                    ([], false) => None,
                    (dns, false) => Some(dns_of(dns)?),
                },
                vlan: take("--vlan").map(|v| vlan_of(&v)).transpose()?,
            };
            if change == NetworkChange::default() {
                return Err(
                    "say what changes: --subnet, --pool, --gateway, --no-gateway, --dns, \
                     --no-dns or --vlan"
                        .to_owned(),
                );
            }
            Ask::NetworkChange {
                name: network_name(name)?,
                change,
            }
        }
        ["delete", name] => Ask::NetworkDelete {
            name: network_name(name)?,
        },
        ["attach", network, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::AttachNetwork {
                network: network_name(network)?,
                address: take("--address")
                    .map(|a| address(&a, "--address"))
                    .transpose()?,
            },
        },
        ["detach", network, vm] => Ask::Vm {
            vm: vm_name(vm)?,
            change: Change::DetachNetwork(network_name(network)?),
        },
        _ => return Err(usage.to_owned()),
    })
}

fn node(words: &[&str], machine_off: bool) -> Result<Ask, String> {
    let ["forget", name] = words else {
        return Err("give fx node forget <machine> --machine-off".to_owned());
    };
    if !valid_id(name) {
        return Err(format!(
            "{} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        ));
    }
    if !machine_off {
        return Err(format!(
            "every VM on {name} is deleted, and every volume whose only copy is there: say that \
             {name} is off and never comes back with --machine-off"
        ));
    }
    Ok(Ask::NodeForget {
        name: (*name).to_owned(),
    })
}

/// `<first>-<last>`.
fn pool_of(text: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    text.split_once('-')
        .and_then(|(a, b)| Some((a.parse::<Ipv4Addr>().ok()?, b.parse::<Ipv4Addr>().ok()?)))
        .ok_or_else(|| "--pool is two addresses, <first>-<last>".to_owned())
}

fn address(text: &str, flag: &str) -> Result<Ipv4Addr, String> {
    text.parse()
        .map_err(|_| format!("{flag} is an IPv4 address"))
}

fn dns_of(dns: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    if dns.len() > MAX_DNS {
        return Err(format!("--dns is given {MAX_DNS} times at most"));
    }
    dns.iter().map(|server| address(server, "--dns")).collect()
}

fn vlan_of(text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .ok()
        .filter(|v| (1..=4094).contains(v))
        .ok_or_else(|| "--vlan is 1 to 4094".to_owned())
}

/// `100`, `100G` or `100GiB`, 1 to 65536.
fn gib(text: &str) -> Result<u32, String> {
    let number = text
        .strip_suffix("GiB")
        .or_else(|| text.strip_suffix('G'))
        .unwrap_or(text);
    number
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=MAX_GIB).contains(n) && n.to_string() == number)
        .ok_or_else(|| {
            format!(
                "--size {} is not 1 to {MAX_GIB} GiB, such as 100GiB",
                escape(text.as_bytes())
            )
        })
}

fn volume_name(name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_VOLUME_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    match ok {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a volume's name: 1 to {MAX_VOLUME_NAME} of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

/// A snapshot's name: as a volume's, 1 to 64 of a-z, 0-9 and '-'.
fn snapshot_name(name: &str) -> Result<String, String> {
    volume_name(name).map_err(|_| {
        format!(
            "{} is not a snapshot's name: 1 to {MAX_VOLUME_NAME} of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )
    })
}

/// `--from <volume>/<snapshot>`, checked as `vm-placement` checks it.
fn snapshot_of(from: &str) -> Result<(), String> {
    let ok = from
        .split_once('/')
        .is_some_and(|(volume, name)| volume_name(volume).is_ok() && volume_name(name).is_ok());
    match ok {
        true => Ok(()),
        false => Err(format!(
            "--from {} is not <volume>/<snapshot>, such as pgdata/monday",
            escape(from.as_bytes())
        )),
    }
}

/// `--from-backup <vm>/<backup>[/<disk>]`, checked as `vm-placement` checks it.
fn of_backup(given: &str) -> Result<OfBackup, String> {
    let mut parts = given.split('/');
    let (vm, id) = (parts.next(), parts.next());
    let disk = parts.next().map_or(Ok(0), str::parse::<u8>);
    match (vm, id, disk, parts.next()) {
        (Some(vm), Some(id), Ok(disk), None)
            if vm_name_ok(vm) && backup_id_ok(id) && disk < MAX_BACKUP_DISKS =>
        {
            Ok(OfBackup {
                vm: vm.to_owned(),
                id: id.to_owned(),
                disk,
            })
        }
        _ => Err(format!(
            "--from-backup {} is not <vm>/<backup>, as fx backup list shows them, and maybe \
             /<disk>, from 0 to {}",
            escape(given.as_bytes()),
            MAX_BACKUP_DISKS.saturating_sub(1)
        )),
    }
}

fn network_name(name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NETWORK_NAME
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    match ok {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a network's name: 1 to {MAX_NETWORK_NAME} of a-z, 0-9 and '-', with no \
             '-' at either end",
            escape(name.as_bytes())
        )),
    }
}

fn vm_name(name: &str) -> Result<String, String> {
    match valid_id(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a VM's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn image_ok(image: &str) -> bool {
    image.split_once('/').is_some_and(|(namespace, image)| {
        let id = nl_vm_images::ImageId::parse(image).is_some();
        nl_vm_images::library::namespace_ok(namespace) && (id || nl_vm_images::name_ok(image))
    })
}

fn serial_ok(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= 20
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `10.20.0.0/24`, spelled one way.
fn cidr(text: &str) -> Result<String, String> {
    let parsed = text.split_once('/').and_then(|(at, prefix)| {
        let prefix = prefix
            .parse::<u8>()
            .ok()
            .filter(|p| p.to_string() == prefix)?;
        Some((at.parse::<Ipv4Addr>().ok()?, prefix))
    });
    match parsed {
        Some((at, prefix)) if (8..=30).contains(&prefix) => Ok(format!("{at}/{prefix}")),
        _ => Err(format!(
            "--subnet {} is not a range of /8 to /30, such as 10.20.0.0/24",
            escape(text.as_bytes())
        )),
    }
}

#[cfg(test)]
mod tests;
