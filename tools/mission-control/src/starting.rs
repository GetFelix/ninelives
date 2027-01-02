//! Starts an entry, stops a program and says how often data should reach one,
//! on a cluster and as the person using the app. In the desktop build only. With src/running.rs, the only file that
//! names `ninelives-start` (I2).
//!
//! It never uploads an entry's module: a cluster without it says so, and
//! `fx library start --module` puts it there.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::pin::pin;
use std::time::Duration;

use dioxus::prelude::*;
use ninelives_reader::conn::Conn;
use ninelives_reader::expect::Pace;
use ninelives_reader::felix::Felix;
use ninelives_start::stop::Answer;
use ninelives_start::{NotStarted, Reason, Settled, Start, Started, Stopped};
use nl_library::Entry;
use nl_library::start::Given;
use sha2::{Digest, Sha256};

use crate::connect;
use crate::follow::cut;
use crate::inputs::Change;
use crate::library;
use crate::library::form::Form;
use crate::start::{Ask, Halted, Look, Reads, Sent};

/// How long to wait for admission's answer.
const WAIT: Duration = Duration::from_secs(30);
/// The pause in typing after which the cluster is asked, and how many of them
/// pass before it is asked again.
const PAUSE: Duration = Duration::from_millis(400);
const PAUSES: u32 = 25;
/// The most characters shown of why a start stopped. Longer than a record's:
/// it says what to look for before trying again.
const MOST: usize = 1200;

/// Keeps `look` to what the cluster says of `filled`, until the page goes.
pub(crate) async fn follow(
    on: connect::Form,
    entry: Entry,
    filled: Signal<Form>,
    mut look: Signal<Look>,
) {
    let Ok(conn) = crate::live::conn(&on) else {
        return;
    };
    // Kept between looks. One that fails or is given up drops it, and the next
    // connects again.
    let felix = RefCell::new(None);
    keep(
        || Checked::of(&filled.peek()),
        || once(&conn, &felix, &entry, filled.peek().clone()),
        |found| {
            if *look.peek() != found {
                look.set(found);
            }
        },
    )
    .await;
}

/// The parts of a form that the cluster's answer depends on.
#[derive(PartialEq)]
struct Checked {
    app: String,
    streams: BTreeMap<String, String>,
    /// Settings need a newer felixd than none.
    set: bool,
    copies: String,
}

impl Checked {
    fn of(form: &Form) -> Checked {
        Checked {
            app: form.app.clone(),
            streams: form.streams.clone(),
            set: form.settings.values().any(|v| !v.trim().is_empty()),
            copies: form.copies.clone(),
        }
    }
}

/// An answer that has a way to say it is not there yet.
pub(crate) trait Waiting {
    fn looking() -> Self;
}

impl Waiting for Look {
    fn looking() -> Look {
        Look::Looking
    }
}

/// Tells `say` what `ask` answers: once `now` has stood still for a pause,
/// and again every few seconds. An answer about what `now` no longer is
/// is given up at once, however slow the cluster is.
pub(crate) async fn keep<K: PartialEq, T: Waiting, F: Future<Output = T>>(
    now: impl Fn() -> K,
    ask: impl Fn() -> F,
    mut say: impl FnMut(T),
) {
    let mut asked = None;
    let mut left = 0u32;
    loop {
        let same = |asked: &Option<K>| asked.as_ref() == Some(&now());
        if !same(&asked) {
            asked = Some(now());
            left = 0;
            say(T::looking());
        } else if left == 0 {
            let mut answer = pin!(ask());
            let found = loop {
                let found = tokio::time::timeout(PAUSE, answer.as_mut()).await;
                if !same(&asked) {
                    break None;
                }
                if let Ok(found) = found {
                    break Some(found);
                }
            };
            if let Some(found) = found {
                say(found);
                left = PAUSES;
            }
            continue;
        } else {
            left = left.saturating_sub(1);
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// One look, over `felix` when it is connected.
async fn once(conn: &Conn, felix: &RefCell<Option<Felix>>, entry: &Entry, form: Form) -> Look {
    let connected = felix.take();
    let reader = match connected {
        Some(reader) => reader,
        None => match Felix::connect(conn).await {
            Ok(reader) => reader,
            Err(why) => return Look::Failed(sentence(&format!("{why:#}"))),
        },
    };
    let given = given(entry, &form);
    let manifest = manifest(entry);
    let start = start(entry, &form, &given, &manifest);
    let checked = if entry.is_container_only() {
        let control = reader.beside(ninelives_start::typed::CONTROL);
        ninelives_start::ready(&control, &start, None).await
    } else {
        ninelives_start::ready(&reader, &start, None).await
    };
    match checked {
        Ok(ready) => {
            // What the form leaves to the cluster is asked for apart, so that
            // the field says it whatever is typed there.
            let room = ninelives_start::copies(&reader, None).await;
            felix.replace(Some(reader));
            Look::Found {
                missing: said(&ready.reasons),
                unchecked: ready.unchecked.iter().map(|u| sentence(u)).collect(),
                room: room.unchecked.is_none().then_some(room.copies),
            }
        }
        Err(why) => Look::Failed(sentence(&format!("{why:#}"))),
    }
}

/// Asks for the start, over a connection of its own.
pub(crate) async fn send(on: connect::Form, ask: Ask) -> Sent {
    let Ok(conn) = crate::live::conn(&on) else {
        return Sent::Kept("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Sent::Kept(sentence(&format!("{why:#}"))),
    };
    let given = given(&ask.entry, &ask.form);
    let manifest = manifest(&ask.entry);
    let start = start(&ask.entry, &ask.form, &given, &manifest);
    if ask.entry.is_container_only() {
        let control = reader.beside(ninelives_start::typed::CONTROL);
        return container_answer(
            ninelives_start::start_container_app(&control, &intake, &start, WAIT).await,
        );
    }
    answer(ninelives_start::start(&reader, &intake, &start, None, WAIT).await)
}

fn container_answer(answer: Result<ninelives_start::ContainerStarted, NotStarted>) -> Sent {
    match answer {
        Ok(started) => match started.settled {
            ninelives_start::typed::Settled::Granted { decision, .. } => Sent::Accepted {
                id: started.vm_id.clone(),
                reads: Vec::new(),
                output: format!("/vm/{}", started.vm_id),
                decision: format!("/proc/admission@{decision}"),
            },
            ninelives_start::typed::Settled::Refused {
                reason,
                word,
                detail,
                ..
            } => Sent::Refused {
                reason: cut(word.as_deref().unwrap_or(&reason), MOST),
                detail: sentence(&detail),
            },
        },
        Err(NotStarted::NotReady(reasons)) => Sent::NotReady(said(&reasons)),
        Err(NotStarted::Form(problems)) => Sent::Kept(
            problems
                .iter()
                .map(|p| sentence(&p.to_string()))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        Err(NotStarted::Stopped(stopped)) => match stopped {
            Stopped::Unasked(why) => Sent::Kept(sentence(&format!("{why:#}"))),
            Stopped::MayHaveAsked { why, .. } => Sent::Maybe(sentence(&format!("{why:#}"))),
            Stopped::Unsettled { why, .. } => Sent::Unsettled(sentence(&format!("{why:#}"))),
        },
    }
}

fn answer(answer: Result<Started, NotStarted>) -> Sent {
    match answer {
        Ok(started) => match started.settled {
            Settled::Accepted { decision, .. } => Sent::Accepted {
                id: started.id,
                reads: started
                    .reads
                    .into_iter()
                    .map(|read| Reads {
                        stream: read.stream,
                        new: read.new,
                    })
                    .collect(),
                output: started.output,
                decision: format!("/proc/admission@{decision}"),
            },
            Settled::Rejected { reason, detail, .. } => Sent::Refused {
                reason: cut(&reason, MOST),
                detail: sentence(&detail),
            },
        },
        Err(NotStarted::NotReady(reasons)) => Sent::NotReady(said(&reasons)),
        // The page checks the form with the same code before it sends.
        Err(NotStarted::Form(problems)) => Sent::Kept(
            problems
                .iter()
                .map(|p| sentence(&p.to_string()))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        Err(NotStarted::Stopped(stopped)) => match stopped {
            Stopped::Unasked(why) => Sent::Kept(sentence(&format!("{why:#}"))),
            Stopped::MayHaveAsked { why, .. } => Sent::Maybe(sentence(&format!("{why:#}"))),
            Stopped::Unsettled { why, .. } => Sent::Unsettled(sentence(&format!("{why:#}"))),
        },
    }
}

/// Asks for program `id` to stop, start again, or be removed, over a connection of its own.
pub(crate) async fn halt(on: connect::Form, action: crate::start::Action, id: String) -> Halted {
    let Ok(conn) = crate::live::conn(&on) else {
        return Halted::Kept("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Halted::Kept(sentence(&format!("{why:#}"))),
    };
    let answer = match action {
        crate::start::Action::Stop => {
            ninelives_start::stop::stop(&reader, &intake, &id, WAIT).await
        }
        crate::start::Action::Start => {
            ninelives_start::stop::start(&reader, &intake, &id, WAIT).await
        }
        crate::start::Action::Remove => {
            ninelives_start::stop::remove(&reader, &intake, &id, WAIT).await
        }
    };
    halted(answer)
}

/// Asks for `change`, over a connection of its own.
pub(crate) async fn expect(on: connect::Form, change: Change) -> Halted {
    let every = change.every.as_deref().map(Pace::read).transpose();
    let (Ok(conn), Ok(every)) = (crate::live::conn(&on), every) else {
        return Halted::Kept("The connection's settings are not complete.".to_string());
    };
    let (reader, intake) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => return Halted::Kept(sentence(&format!("{why:#}"))),
    };
    let Change { id, input, .. } = change;
    let asked = ninelives_start::expect::expect(&reader, &intake, &id, input, every, WAIT);
    halted(asked.await)
}

fn halted(answer: Result<Answer, Stopped>) -> Halted {
    let at = |decision: u64| format!("/proc/admission@{decision}");
    match answer {
        Ok(Answer::Already) => Halted::Already,
        Ok(Answer::Asked { settled, .. }) => match settled {
            Settled::Accepted { decision, .. } => Halted::Accepted {
                decision: at(decision),
            },
            Settled::Rejected {
                decision,
                reason,
                detail,
            } => Halted::Refused {
                reason: cut(&reason, MOST),
                detail: sentence(&detail),
                decision: at(decision),
            },
        },
        Err(Stopped::Unasked(why)) => Halted::Kept(sentence(&format!("{why:#}"))),
        Err(Stopped::MayHaveAsked { why, .. }) => Halted::Maybe(sentence(&format!("{why:#}"))),
        Err(Stopped::Unsettled { why, .. }) => Halted::Unsettled(sentence(&format!("{why:#}"))),
    }
}

fn start<'a>(entry: &'a Entry, form: &'a Form, given: &'a Given, manifest: &'a str) -> Start<'a> {
    Start {
        entry,
        manifest,
        app: &form.app,
        given,
        // The page sends no form with a problem.
        copies: form.copies().unwrap_or_default(),
    }
}

/// What was given to the entry's program. One with more is refused.
fn given(entry: &Entry, form: &Form) -> Given {
    let all = form.given(entry, &BTreeMap::new());
    all.into_values().next().unwrap_or_default()
}

/// The sha256 of the entry's manifest, which the request names it by.
fn manifest(entry: &Entry) -> String {
    let text = library::source(entry).unwrap_or_default();
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn said(reasons: &[Reason]) -> Vec<String> {
    reasons.iter().map(|r| sentence(&r.to_string())).collect()
}

/// `text`, some of it from the cluster, safe to show and as a sentence.
pub(crate) fn sentence(text: &str) -> String {
    let text = cut(text.trim(), MOST);
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return text;
    };
    let end = if text.ends_with(['.', '?', '!', '…']) {
        ""
    } else {
        "."
    };
    format!("{}{}{end}", first.to_uppercase(), chars.as_str())
}

/// Submits a VM lifecycle or create request via `ninelives_start::typed::send`.
pub(crate) async fn vm_action(
    on: connect::Form,
    ask: crate::vm_ops::VmAsk,
) -> crate::vm_ops::VmOutcome {
    use crate::vm_ops::{CreateDiskSpec, VmAsk, VmOutcome, VmVerb};

    let Ok(conn) = crate::live::conn(&on) else {
        return VmOutcome::Error {
            title: "Connection incomplete.".to_string(),
            detail: "The connection's settings are not complete.".to_string(),
        };
    };
    let (label, req) = match ask {
        VmAsk::Lifecycle { name, verb } => {
            let label = format!("{} {name}", verb.label());
            let r = match verb {
                VmVerb::Start => ninelives_start::vm::start_request(&name),
                VmVerb::Stop { forced } => ninelives_start::vm::stop_request(&name, forced, None),
                VmVerb::Restart { forced } => {
                    ninelives_start::vm::restart_request(&name, forced, None)
                }
                VmVerb::Migrate { to } => {
                    ninelives_start::vm::migrate_request(&name, to.as_deref())
                }
                VmVerb::Delete { delete_volumes } => {
                    ninelives_start::vm::delete_request(&name, delete_volumes)
                }
            };
            (label, r)
        }
        VmAsk::Create(form) => {
            let label = format!("create {}", form.name.trim());
            let disk = match form.disk {
                CreateDiskSpec::New {
                    size_gib,
                    image,
                    name,
                } => ninelives_start::vm::CreateDisk::New {
                    size_gib,
                    image,
                    name,
                },
                CreateDiskSpec::Existing { volume } => {
                    ninelives_start::vm::CreateDisk::Existing { volume }
                }
            };
            let spec = ninelives_start::vm::CreateVm {
                name: form.name,
                vcpus: form.vcpus,
                memory_mib: form.memory_mib,
                disk,
                network: form.network,
                address: form.address,
                user: form.user,
                ssh_key: form.ssh_key,
                machine: form.machine,
                priority: form.priority,
                grace_s: form.grace_s,
                start: form.start,
            };
            match ninelives_start::vm::create_request(&spec) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VolumeSnapshot { volume, name, .. } => {
            let label = format!("snapshot {volume}@{name}");
            match ninelives_start::vm::volume_snapshot_request(&volume, &name) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VolumeRollback { volume, name, .. } => {
            let label = format!("rollback {volume} to {name}");
            match ninelives_start::vm::volume_rollback_request(&volume, &name) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VolumeDeleteSnapshot { volume, name, .. } => {
            let label = format!("delete snapshot {volume}@{name}");
            match ninelives_start::vm::volume_delete_snapshot_request(&volume, &name) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VmCopy {
            source_vm,
            copy_name,
            new_vm_name,
            ttl_hours,
            vcpus,
            memory_mib,
        } => {
            let label = format!("clone {source_vm} as {new_vm_name}");
            let now_s = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let ends = now_s.saturating_add(u64::from(ttl_hours.max(1)).saturating_mul(3_600));
            match ninelives_start::vm::vm_copy_request(
                &copy_name,
                &source_vm,
                &new_vm_name,
                ends,
                vcpus,
                memory_mib,
            ) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::BackupNow { vm } => {
            let label = format!("back up {vm} now");
            match ninelives_start::vm::backup_now_request(&vm) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::BackupSchedule {
            vm,
            every_s,
            keep_last,
            keep_daily,
            keep_weekly,
            keep_monthly,
        } => {
            let label = format!("schedule backups for {vm}");
            match ninelives_start::vm::backup_schedule_request(
                &vm,
                every_s,
                keep_last,
                keep_daily,
                keep_weekly,
                keep_monthly,
            ) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::BackupDisable { vm } => {
            let label = format!("disable backup schedule for {vm}");
            match ninelives_start::vm::backup_disable_request(&vm) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::BackupRestore {
            source_vm,
            backup_id,
            target_vm,
            machine,
            start,
        } => {
            return vm_backup_restore_action(
                &conn, &source_vm, &backup_id, target_vm, machine, start,
            )
            .await;
        }
        VmAsk::AppStop { app } => {
            let label = format!("stop app {app}");
            match ninelives_start::vm::app_stop_request(&app) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VolumeCreate(form) => {
            let label = format!("create volume {}", form.name.trim());
            let spec = ninelives_start::vm::CreateVolume {
                name: form.name,
                size_gib: form.size_gib,
                copies: form.copies,
                image: form.image,
                from: form.from,
                machine: form.machine,
                storage: form.storage,
                lun: form.lun,
            };
            match ninelives_start::vm::volume_create_request(&spec) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VolumeGrow { name, size_gib } => {
            let label = format!("grow volume {name} to {size_gib} GiB");
            match ninelives_start::vm::volume_grow_request(&name, size_gib) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VolumeDelete { name } => {
            let label = format!("delete volume {name}");
            match ninelives_start::vm::volume_delete_request(&name) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::NetworkCreate(form) => {
            let label = format!("create network {}", form.name.trim());
            let spec = ninelives_start::vm::CreateNetwork {
                name: form.name,
                kind: form.kind,
                subnet: form.subnet,
                pool_first: form.pool_first,
                pool_last: form.pool_last,
                gateway: form.gateway,
                dns: form.dns,
                vlan: form.vlan,
            };
            match ninelives_start::vm::network_create_request(&spec) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::NetworkDelete { name } => {
            let label = format!("delete network {name}");
            match ninelives_start::vm::network_delete_request(&name) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::VmAttachVolume { vm, volume, serial } => {
            let label = format!("attach volume {volume} to {vm}");
            let change = ninelives_start::vm::Change::AttachVolume {
                volume,
                serial: serial
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmDetachVolume { vm, volume } => {
            let label = format!("detach volume {volume} from {vm}");
            let change = ninelives_start::vm::Change::DetachVolume(volume);
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmAttachNetwork {
            vm,
            network,
            address,
        } => {
            let label = format!("attach network {network} to {vm}");
            let parsed_addr = match address.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw) => match raw.parse::<std::net::Ipv4Addr>() {
                    Ok(ip) => Some(ip),
                    Err(_) => {
                        return VmOutcome::Refused {
                            title: format!("Cannot {label}."),
                            detail: format!("“{raw}” is not a valid IPv4 address."),
                            decision: None,
                        };
                    }
                },
            };
            let change = ninelives_start::vm::Change::AttachNetwork {
                network,
                address: parsed_addr,
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmDetachNetwork { vm, network } => {
            let label = format!("detach network {network} from {vm}");
            let change = ninelives_start::vm::Change::DetachNetwork(network);
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmFirewallAdd {
            vm,
            nic_index,
            direction,
            action,
            protocol,
            ports,
            cidr,
            comment,
        } => {
            let label = format!("add {direction} {action} firewall rule on {vm} NIC {nic_index}");
            let change = ninelives_start::vm::Change::Firewall {
                nic: ninelives_start::vm::NicSelector::Index(nic_index),
                op: ninelives_start::vm::FirewallOp::AddRule(
                    ninelives_start::vm::FirewallRuleSpec {
                        direction,
                        action,
                        protocol,
                        ports: ports
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        cidr: cidr.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                        comment: comment
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    },
                ),
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmFirewallRemove {
            vm,
            nic_index,
            rule_index,
        } => {
            let label = format!("remove firewall rule #{rule_index} on {vm} NIC {nic_index}");
            let change = ninelives_start::vm::Change::Firewall {
                nic: ninelives_start::vm::NicSelector::Index(nic_index),
                op: ninelives_start::vm::FirewallOp::RemoveRule(rule_index),
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmFirewallAddGroup {
            vm,
            nic_index,
            group,
        } => {
            let label = format!("attach security group {group} to {vm} NIC {nic_index}");
            let change = ninelives_start::vm::Change::Firewall {
                nic: ninelives_start::vm::NicSelector::Index(nic_index),
                op: ninelives_start::vm::FirewallOp::AddGroup(group.trim().to_string()),
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmFirewallRemoveGroup {
            vm,
            nic_index,
            group,
        } => {
            let label = format!("remove security group {group} from {vm} NIC {nic_index}");
            let change = ninelives_start::vm::Change::Firewall {
                nic: ninelives_start::vm::NicSelector::Index(nic_index),
                op: ninelives_start::vm::FirewallOp::RemoveGroup(group),
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::VmFirewallClear {
            vm,
            nic_index,
            all_nics,
        } => {
            let label = if all_nics {
                format!("clear all firewall rules on {vm}")
            } else {
                format!("clear firewall rules on {vm} NIC {nic_index}")
            };
            let change = ninelives_start::vm::Change::Firewall {
                nic: ninelives_start::vm::NicSelector::Index(nic_index),
                op: ninelives_start::vm::FirewallOp::Clear { all_nics },
            };
            return vm_reconfigure_action(&conn, &vm, &label, change).await;
        }
        VmAsk::NodeDrain { id, returning } => {
            return node_drain_action(&conn, &id, Some(returning)).await;
        }
        VmAsk::NodeUndrain { id } => {
            return node_drain_action(&conn, &id, None).await;
        }
        VmAsk::NodeReboot { id, boot } => {
            let label = format!("reboot machine {id}");
            let now_s = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let deadline = now_s.saturating_add(120);
            match ninelives_start::vm::node_reboot_request(&id, &boot, deadline) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::NodePoweroff { id, boot } => {
            let label = format!("power off machine {id}");
            let now_s = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let deadline = now_s.saturating_add(120);
            match ninelives_start::vm::node_poweroff_request(&id, &boot, deadline) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::NodeForget { id } => {
            let label = format!("forget machine {id}");
            match ninelives_start::vm::node_forget_request(&id) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
        VmAsk::NodeReplace {
            id,
            role,
            reason,
            mode,
            force_compromised,
            keep_evidence,
            retire,
            total_cores,
            healthy_cores,
            sole_replica_volumes,
            healthy_storage_peers,
        } => {
            let label = format!("replace machine {id}");
            let quorum = match (total_cores, healthy_cores) {
                (Some(total_cores), Some(healthy_cores)) => {
                    Some(ninelives_start::vm::NodeReplaceQuorum {
                        total_cores,
                        healthy_cores,
                    })
                }
                _ => None,
            };
            let storage = if role == "storage" || !sole_replica_volumes.is_empty() {
                Some(ninelives_start::vm::NodeReplaceStorage {
                    sole_replica_volumes,
                    healthy_storage_peers,
                })
            } else {
                None
            };
            let spec = ninelives_start::vm::NodeReplaceSpec {
                id,
                role,
                reason,
                mode,
                force_compromised,
                keep_evidence,
                retire,
                quorum,
                storage,
            };
            match ninelives_start::vm::node_replace_request(&spec) {
                Ok(r) => (label, r),
                Err(why) => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: sentence(&why),
                        decision: None,
                    };
                }
            }
        }
    };
    send_typed_request(&conn, &label, &req).await
}

/// Writes or deletes a felixd drain mark in the namespace where `id` reports
/// (`conn.namespace`, or `"default"` when connected to `"system"` and `id` is a
/// worker/compute/storage node reporting in `"default"`).
async fn node_drain_action(
    conn: &Conn,
    id: &str,
    mark_returning: Option<bool>,
) -> crate::vm_ops::VmOutcome {
    use ninelives_reader::cluster::Caches as _;
    use ninelives_reader::walk::ReadError;
    use ninelives_start::writes::WriteError;

    let (felix, submitter) = match ninelives_start::connect(conn).await {
        Ok(pair) => pair,
        Err(e) => {
            return crate::vm_ops::VmOutcome::Error {
                title: format!("Could not connect to update drain mark for {id}."),
                detail: cut(&format!("{e:#}"), MOST),
            };
        }
    };

    let mut target_ns: Option<&str> = None;
    let in_conn_ns = felix
        .entries("nodes")
        .await
        .map(|m| m.contains_key(id))
        .unwrap_or(false);
    if !in_conn_ns && conn.namespace == ninelives_reader::volumes::NAMESPACE {
        let in_default = felix
            .beside("default")
            .entries("nodes")
            .await
            .map(|m| m.contains_key(id))
            .unwrap_or(false);
        if in_default {
            target_ns = Some("default");
        }
    }
    let ns_label = target_ns.unwrap_or(conn.namespace.as_str());

    let result = match mark_returning {
        Some(returning) => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            let nonce = (nanos ^ (u64::from(std::process::id()) << 32)) | 1;
            ninelives_start::drain::mark(&submitter, target_ns, id, nonce, returning).await
        }
        None => ninelives_start::drain::lift(&submitter, target_ns, id).await,
    };

    match result {
        Ok(()) => match mark_returning {
            Some(true) => crate::vm_ops::VmOutcome::Done {
                title: format!("Drain mark set for {id} (with return)."),
                detail: format!(
                    "Wrote drains/{id} in namespace {ns_label}. felixd stops claiming new work and releases its leases; when undrained, the scheduler can return its workloads."
                ),
                decision: None,
            },
            Some(false) => crate::vm_ops::VmOutcome::Done {
                title: format!("Drain mark set for {id}."),
                detail: format!(
                    "Wrote drains/{id} in namespace {ns_label}. felixd stops claiming new work and releases its leases."
                ),
                decision: None,
            },
            None => crate::vm_ops::VmOutcome::Done {
                title: format!("Drain mark lifted for {id}."),
                detail: format!(
                    "Deleted drains/{id} in namespace {ns_label}. {id} may claim work again."
                ),
                decision: None,
            },
        },
        Err(WriteError::NotWritten(ReadError::Refused(why))) => crate::vm_ops::VmOutcome::Refused {
            title: format!("Drain update refused for {id}."),
            detail: cut(&why, MOST),
            decision: None,
        },
        Err(WriteError::NotWritten(err)) => crate::vm_ops::VmOutcome::Error {
            title: format!("Could not update drain mark for {id}."),
            detail: cut(&format!("{err:?}"), MOST),
        },
        Err(WriteError::Unknown(why)) => crate::vm_ops::VmOutcome::Error {
            title: format!("Drain update for {id} did not finish cleanly."),
            detail: cut(&why, MOST),
        },
    }
}

/// Reads the VM's latest accepted description and volume mapping, builds a
/// `ninelives:vm/reconfigure@1` request with optimistic `if` concurrency, and
/// submits it through admission and `vm-placement`.
async fn vm_reconfigure_action(
    conn: &ninelives_reader::conn::Conn,
    vm: &str,
    label: &str,
    change: ninelives_start::vm::Change,
) -> crate::vm_ops::VmOutcome {
    use crate::vm_ops::VmOutcome;
    let (reader, intake) = match ninelives_start::connect(conn).await {
        Ok(both) => both,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not {label}."),
                detail: sentence(&format!("{why:#}")),
            };
        }
    };
    let control = reader.beside(ninelives_start::typed::CONTROL);
    let described = match ninelives_reader::vms::described(&control, vm).await {
        Ok(ninelives_reader::vms::Found::There(d)) => d,
        Ok(ninelives_reader::vms::Found::Deleted { .. }) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: format!("VM “{vm}” has been deleted."),
                decision: None,
            };
        }
        Ok(ninelives_reader::vms::Found::Never) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: format!("VM “{vm}” has no accepted description in admission yet."),
                decision: None,
            };
        }
        Ok(ninelives_reader::vms::Found::Unread { from }) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: format!(
                    "The description of VM “{vm}” is older than offset {from} and was not read."
                ),
                decision: None,
            };
        }
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not read description of {vm}."),
                detail: sentence(&format!("{:#}", ninelives_reader::error::said(why))),
            };
        }
    };
    let volumes = match ninelives_reader::volumes::Volumes::read(&control).await {
        Ok(v) => v,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not read volumes for {vm}."),
                detail: sentence(&format!("{:#}", ninelives_reader::error::said(why))),
            };
        }
    };
    let disks = match ninelives_reader::vms::disks(&described, &volumes) {
        Ok(d) => d,
        Err(why) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: sentence(&why),
                decision: None,
            };
        }
    };
    let req = match ninelives_start::vm::reconfigure(vm, &described, &disks, &change) {
        Ok(r) => r,
        Err(why) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: sentence(&why),
                decision: None,
            };
        }
    };
    settle_typed_request(&control, &intake, label, &req).await
}

async fn send_typed_request(
    conn: &ninelives_reader::conn::Conn,
    label: &str,
    req: &ninelives_start::typed::Request,
) -> crate::vm_ops::VmOutcome {
    use crate::vm_ops::VmOutcome;
    let (reader, intake) = match ninelives_start::connect(conn).await {
        Ok(both) => both,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not {label}."),
                detail: sentence(&format!("{why:#}")),
            };
        }
    };
    let control = reader.beside(ninelives_start::typed::CONTROL);
    settle_typed_request(&control, &intake, label, req).await
}

async fn settle_typed_request(
    control: &ninelives_reader::felix::Felix,
    intake: &impl ninelives_start::writes::Requests,
    label: &str,
    req: &ninelives_start::typed::Request,
) -> crate::vm_ops::VmOutcome {
    use crate::vm_ops::VmOutcome;
    let ctrl = ninelives_start::typed::controller(&req.kind);
    let controller = ctrl.unwrap_or("admission");
    let settled = if ctrl.is_some() {
        ninelives_start::typed::send(control, intake, req, WAIT)
            .await
            .map(|sent| sent.settled)
    } else {
        ninelives_start::typed::decide(control, intake, req, WAIT)
            .await
            .map(|(_, s)| s)
    };
    match settled {
        Ok(ninelives_start::typed::Settled::Granted { decision, answer }) => {
            let dec = Some(format!("/proc/admission@{decision}"));
            match answer {
                Some(ans) if ans.outcome == "refused" => {
                    let why = ans
                        .reason
                        .as_deref()
                        .or(ans.word.as_deref())
                        .unwrap_or("controller refused the request");
                    VmOutcome::Refused {
                        title: format!("{controller} refused to {label}."),
                        detail: sentence(why),
                        decision: dec,
                    }
                }
                Some(ans) => VmOutcome::Done {
                    title: format!("Request accepted ({}).", ans.outcome),
                    detail: format!("{controller} settled {label} at offset {}.", ans.at),
                    decision: dec,
                },
                None => VmOutcome::Done {
                    title: format!("Admission granted {label}."),
                    detail: "The cluster recorded and admitted the decision.".to_string(),
                    decision: dec,
                },
            }
        }
        Ok(ninelives_start::typed::Settled::Refused {
            decision,
            reason,
            detail,
            ..
        }) => VmOutcome::Refused {
            title: format!("Admission refused to {label}: {}.", cut(&reason, MOST)),
            detail: sentence(&detail),
            decision: Some(format!("/proc/admission@{decision}")),
        },
        Err(stopped) => {
            let detail = match stopped {
                Stopped::Unasked(why) => sentence(&format!("{why:#}")),
                Stopped::MayHaveAsked { why, .. } => format!(
                    "{} Check Activity before trying again.",
                    sentence(&format!("{why:#}"))
                ),
                Stopped::Unsettled { why, .. } => format!(
                    "{} Check Activity for the decision.",
                    sentence(&format!("{why:#}"))
                ),
            };
            VmOutcome::Error {
                title: format!("Could not settle {label}."),
                detail,
            }
        }
    }
}

/// Reads current + time-series VM figures from the `figures` view in `system`.
pub(crate) async fn vm_metrics(
    on: connect::Form,
    owner: String,
    name: String,
    made: u64,
    range: crate::vm_ops::MetricRange,
) -> crate::vm_ops::VmMetricsState {
    use crate::vm_ops::{MetricRange, VmMetricsState, VmNow, VmSeries};

    let Ok(conn) = crate::live::conn(&on) else {
        return VmMetricsState::Unavailable("Connection settings are not complete.".to_string());
    };
    let reader = match Felix::connect(&conn).await {
        Ok(r) => r,
        Err(why) => return VmMetricsState::Unavailable(sentence(&format!("{why:#}"))),
    };
    let control = reader.beside(ninelives_reader::resources::SYSTEM);
    let now = match ninelives_reader::figures::read_now(&control, &owner, &name, made).await {
        Ok(n) => n.map(|v| VmNow {
            at_ms: v.at_ms,
            cpu_pct: v.cpu_permille as f64 / 10.0,
            mem_pct: v.mem_permille as f64 / 10.0,
            mem_kib: v.mem_kib,
            rd_bps: v.rd_bps,
            wr_bps: v.wr_bps,
            rx_bps: v.rx_bps,
            tx_bps: v.tx_bps,
        }),
        Err(why) => return VmMetricsState::Unavailable(sentence(&format!("{why:?}"))),
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let r = match range {
        MetricRange::Hour => ninelives_reader::figures::Range::Hour,
        MetricRange::Day => ninelives_reader::figures::Range::Day,
        MetricRange::Week => ninelives_reader::figures::Range::Week,
    };
    let series = match ninelives_reader::figures::read_series(
        &control, &owner, &name, made, r, now_ms,
    )
    .await
    {
        Ok(s) => {
            let pct = |v: &[Option<u64>]| -> Vec<Option<f64>> {
                v.iter().map(|x| x.map(|n| n as f64 / 10.0)).collect()
            };
            let kibs = |v: &[Option<u64>]| -> Vec<Option<f64>> {
                v.iter().map(|x| x.map(|n| n as f64 / 1024.0)).collect()
            };
            VmSeries {
                cpu_pct: pct(&s.cpu_avg),
                mem_pct: pct(&s.mem_avg),
                rd_kibs: kibs(&s.rd_avg),
                wr_kibs: kibs(&s.wr_avg),
                rx_kibs: kibs(&s.rx_avg),
                tx_kibs: kibs(&s.tx_avg),
            }
        }
        Err(_) => VmSeries::default(),
    };
    VmMetricsState::Ready { now, series }
}

/// Reads recent `obs.vm-qemu` and `wl.admission.out` history for one VM.
pub(crate) async fn vm_history(on: connect::Form, name: String) -> crate::vm_ops::VmHistoryState {
    use crate::vm_ops::{VmHistoryRow, VmHistoryState};
    use ninelives_reader::vm_history::EventKind;

    let Ok(conn) = crate::live::conn(&on) else {
        return VmHistoryState::Unavailable("Connection settings are not complete.".to_string());
    };
    let reader = match Felix::connect(&conn).await {
        Ok(r) => r,
        Err(why) => return VmHistoryState::Unavailable(sentence(&format!("{why:#}"))),
    };
    let control = reader.beside(ninelives_reader::resources::SYSTEM);
    match ninelives_reader::vm_history::read(&control, &name).await {
        Ok(hist) => {
            let rows = hist
                .events
                .into_iter()
                .map(|ev| match ev.kind {
                    EventKind::Driver {
                        state,
                        host,
                        version,
                        epoch,
                    } => {
                        let tone = match state.as_str() {
                            "running" => "ok",
                            "crashed" | "fenced" => "danger",
                            _ => "",
                        };
                        let mut parts = Vec::new();
                        if let Some(h) = host {
                            parts.push(format!("on {h}"));
                        }
                        if let Some(v) = version {
                            parts.push(format!("desired v{v}"));
                        }
                        if let Some(e) = epoch {
                            parts.push(format!("epoch {e}"));
                        }
                        VmHistoryRow {
                            timestamp_micros: ev.timestamp_micros,
                            source: ev.source,
                            badge: state.clone(),
                            tone,
                            summary: format!("Driver observed {state}"),
                            detail: parts.join(" · "),
                        }
                    }
                    EventKind::Request {
                        verb,
                        granted,
                        reason,
                    } => VmHistoryRow {
                        timestamp_micros: ev.timestamp_micros,
                        source: ev.source,
                        badge: if granted {
                            format!("vm/{verb}")
                        } else {
                            "refused".to_string()
                        },
                        tone: if granted { "ok" } else { "danger" },
                        summary: if granted {
                            format!("Admission granted vm/{verb}")
                        } else {
                            format!("Admission refused vm/{verb}")
                        },
                        detail: reason.map(|r| sentence(&r)).unwrap_or_default(),
                    },
                })
                .collect();
            VmHistoryState::Ready(rows)
        }
        Err(why) => VmHistoryState::Unavailable(sentence(&format!("{why:?}"))),
    }
}

/// Executes a planned backup restore (volume/create@1 per disk, optional
/// stop+delete keeping old volumes for in-place restore, and vm/create@1)
/// sequentially through admission and `vm-placement`.
async fn vm_backup_restore_action(
    conn: &ninelives_reader::conn::Conn,
    source_vm: &str,
    backup_id: &str,
    target_vm: Option<String>,
    machine: Option<String>,
    start: bool,
) -> crate::vm_ops::VmOutcome {
    use crate::vm_ops::VmOutcome;
    use ninelives_start::backup::{RestoreSpec, RestoreTarget, disks_from_described, plan_restore};

    let target_display = target_vm.as_deref().unwrap_or(source_vm);
    let label = format!("restore {source_vm}/{backup_id} to {target_display}");
    let (reader, intake) = match ninelives_start::connect(conn).await {
        Ok(both) => both,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not {label}."),
                detail: sentence(&format!("{why:#}")),
            };
        }
    };
    let control = reader.beside(ninelives_start::typed::CONTROL);
    let backups = match ninelives_reader::backups::Backups::read(&control).await {
        Ok(b) => b,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not read backups for {source_vm}."),
                detail: sentence(&format!("{:#}", ninelives_reader::error::said(why))),
            };
        }
    };
    let Some(found_backup) = backups
        .of(source_vm)
        .into_iter()
        .find_map(|f| f.value.as_ref().ok().filter(|b| b.backup == backup_id))
    else {
        return VmOutcome::Refused {
            title: format!("Cannot {label}."),
            detail: format!("Backup “{backup_id}” is not recorded for VM “{source_vm}”."),
            decision: None,
        };
    };

    let current = match ninelives_reader::vms::described(&control, source_vm).await {
        Ok(f) => f,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not read description of {source_vm}."),
                detail: sentence(&format!("{:#}", ninelives_reader::error::said(why))),
            };
        }
    };
    let (target_exists, described) = match current {
        ninelives_reader::vms::Found::There(d) => (true, d),
        ninelives_reader::vms::Found::Deleted { .. } => {
            match ninelives_reader::vms::last_described(&control, source_vm).await {
                Ok(ninelives_reader::vms::Found::There(d)) => (false, d),
                _ => {
                    return VmOutcome::Refused {
                        title: format!("Cannot {label}."),
                        detail: format!(
                            "VM “{source_vm}” was deleted and its previous description was not found."
                        ),
                        decision: None,
                    };
                }
            }
        }
        _ => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: format!("VM “{source_vm}” has no accepted description in admission."),
                decision: None,
            };
        }
    };
    let volumes = match ninelives_reader::volumes::Volumes::read(&control).await {
        Ok(v) => v,
        Err(why) => {
            return VmOutcome::Error {
                title: format!("Could not read volumes for {source_vm}."),
                detail: sentence(&format!("{:#}", ninelives_reader::error::said(why))),
            };
        }
    };
    let disks = match disks_from_described(&described, &volumes, None) {
        Ok(d) => d,
        Err(why) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: sentence(&why),
                decision: None,
            };
        }
    };
    let target = match target_vm {
        Some(name) if !name.trim().is_empty() => RestoreTarget::NewVm(name),
        _ => RestoreTarget::SameVm,
    };
    let target_running = target_exists && volumes.vms.contains_key(source_vm);
    let plan = match plan_restore(&RestoreSpec {
        source_vm: source_vm.to_owned(),
        backup_id: backup_id.to_owned(),
        backup_time_s: found_backup.time,
        target,
        source_body: described.body,
        disks,
        target_exists,
        target_running,
        machine,
        start,
    }) {
        Ok(p) => p,
        Err(why) => {
            return VmOutcome::Refused {
                title: format!("Cannot {label}."),
                detail: sentence(&why),
                decision: None,
            };
        }
    };

    let mut last_decision = None;
    let total = plan.steps.len();
    for (idx, step) in plan.steps.iter().enumerate() {
        let outcome = settle_typed_request(&control, &intake, &step.label, &step.request).await;
        match outcome {
            VmOutcome::Done { decision, .. } => {
                last_decision = decision;
            }
            failed => {
                let n = idx.saturating_add(1);
                return match failed {
                    VmOutcome::Refused {
                        detail, decision, ..
                    } => VmOutcome::Refused {
                        title: format!("Restore stopped at step {n}/{total}: {}.", step.label),
                        detail,
                        decision,
                    },
                    VmOutcome::Error { detail, .. } => VmOutcome::Error {
                        title: format!("Restore stopped at step {n}/{total}: {}.", step.label),
                        detail,
                    },
                    other => other,
                };
            }
        }
    }
    VmOutcome::Done {
        title: format!("Restored {source_vm}/{backup_id} to {}.", plan.target_vm),
        detail: format!(
            "Completed all {total} steps ({} restored volume{}).",
            plan.disks.len(),
            if plan.disks.len() == 1 { "" } else { "s" }
        ),
        decision: last_decision,
    }
}

/// Reads recorded backup points, schedule, and missed backup notice for one VM
/// from `wl.vm-backup.out` (#336).
pub(crate) async fn vm_backups(on: connect::Form, name: String) -> crate::vm_ops::VmBackupsState {
    use crate::vm_ops::{
        BackupMissedView, BackupPointView, BackupScheduleView, VmBackupsSnapshot, VmBackupsState,
    };

    let Ok(conn) = crate::live::conn(&on) else {
        return VmBackupsState::Unavailable("Connection settings are not complete.".to_string());
    };
    let reader = match Felix::connect(&conn).await {
        Ok(r) => r,
        Err(why) => return VmBackupsState::Unavailable(sentence(&format!("{why:#}"))),
    };
    let control = reader.beside(ninelives_reader::resources::SYSTEM);
    match ninelives_reader::backups::Backups::read(&control).await {
        Ok(read) => {
            let schedule = read
                .schedules
                .get(&name)
                .and_then(|f| f.value.as_ref().ok())
                .map(|s| BackupScheduleView {
                    every_s: s.every_s,
                    last: s.keep.last,
                    daily: s.keep.daily,
                    weekly: s.keep.weekly,
                    monthly: s.keep.monthly,
                });
            let mut backups: Vec<BackupPointView> = read
                .of(&name)
                .into_iter()
                .filter_map(|f| {
                    f.value.as_ref().ok().map(|b| BackupPointView {
                        id: b.backup.clone(),
                        time_s: b.time,
                        offset: f.at,
                    })
                })
                .collect();
            backups.sort_by(|a, b| b.time_s.cmp(&a.time_s).then_with(|| a.id.cmp(&b.id)));
            let missed = read
                .missed
                .get(&name)
                .and_then(|f| f.value.as_ref().ok())
                .map(|m| BackupMissedView {
                    backup: m.backup.clone(),
                    at_s: m.at_s,
                    why: m.why.clone(),
                });
            VmBackupsState::Ready(VmBackupsSnapshot {
                schedule,
                backups,
                missed,
            })
        }
        Err(why) => VmBackupsState::Unavailable(sentence(&format!(
            "{:#}",
            ninelives_reader::error::said(why)
        ))),
    }
}

fn build_vm_spec_view(d: &ninelives_reader::vms::Described) -> crate::vm_ops::VmSpecView {
    let parsed = ninelives_reader::vms::spec(d);
    crate::vm_ops::VmSpecView {
        decision: parsed.decision,
        seen: parsed.seen,
        vcpus: parsed.vcpus,
        memory_mib: parsed.memory_mib,
        disks: parsed
            .disks
            .into_iter()
            .map(|disk| crate::vm_ops::VmSpecDiskView {
                serial: disk.serial,
                source: disk.source,
                is_image: disk.is_image,
                boot: disk.boot,
                read_only: disk.read_only,
            })
            .collect(),
        nics: parsed.nics,
        nic_details: parsed
            .nic_details
            .into_iter()
            .map(|nic| crate::vm_ops::VmSpecNicView {
                network: nic.network,
                address: nic.address,
                mac: nic.mac,
                security_groups: nic.security_groups,
                firewall: nic
                    .firewall
                    .into_iter()
                    .map(|r| crate::vm_ops::VmSpecFirewallRuleView {
                        direction: r.direction,
                        action: r.action,
                        protocol: r.protocol,
                        ports: r.ports,
                        cidr: r.cidr,
                        comment: r.comment,
                    })
                    .collect(),
            })
            .collect(),
        containers: parsed
            .containers
            .into_iter()
            .map(|c| crate::vm_ops::AppContainerSpecView {
                name: c.name,
                disk: c.disk,
                args: c.args,
                dir: c.dir,
                user: c.user,
                check_kind: c.check_kind,
                check_port: c.check_port,
                check_path: c.check_path,
                check_every_s: c.check_every_s,
                volumes: c.volumes,
                env: c.env,
            })
            .collect(),
        pretty_json: parsed.pretty_json,
    }
}

/// Reads a VM's latest granted specification (including per-NIC firewall rules
/// and security groups) from `wl.admission.out`.
pub(crate) async fn vm_spec(on: connect::Form, name: String) -> crate::vm_ops::VmSpecState {
    use crate::vm_ops::VmSpecState;

    let Ok(conn) = crate::live::conn(&on) else {
        return VmSpecState::Unavailable("Connection settings are not complete.".to_string());
    };
    let reader = match Felix::connect(&conn).await {
        Ok(r) => r,
        Err(why) => return VmSpecState::Unavailable(sentence(&format!("{why:#}"))),
    };
    let control = reader.beside(ninelives_reader::resources::SYSTEM);
    match ninelives_reader::vms::described(&control, &name).await {
        Ok(ninelives_reader::vms::Found::There(d)) => {
            VmSpecState::Ready(Box::new(build_vm_spec_view(&d)))
        }
        Ok(ninelives_reader::vms::Found::Deleted { decision }) => VmSpecState::Unavailable(
            format!("VM {name} was deleted at admission offset {decision}."),
        ),
        Ok(ninelives_reader::vms::Found::Never) => VmSpecState::Unavailable(format!(
            "No granted admission specification was found for VM {name}."
        )),
        Ok(ninelives_reader::vms::Found::Unread { from }) => VmSpecState::Unavailable(format!(
            "No specification for VM {name} was found after offset {from}."
        )),
        Err(why) => VmSpecState::Unavailable(sentence(&format!(
            "{:#}",
            ninelives_reader::error::said(why)
        ))),
    }
}

/// Reads live `nl-runner` channel health, container states, in-guest figures,
/// and recent logs for one app VM from `plg.vm.app.<vm>.{state,log}`.
pub(crate) async fn vm_app_runtime(
    on: connect::Form,
    name: String,
) -> crate::vm_ops::AppRuntimeState {
    use crate::vm_ops::{
        AppChannelView, AppContainerView, AppFiguresView, AppLogLineView, AppRuntimeSnapshot,
        AppRuntimeState, AppVolumeUsageView,
    };
    use ninelives_reader::app_runtime::ChannelState;

    let Ok(conn) = crate::live::conn(&on) else {
        return AppRuntimeState::Unavailable("Connection settings are not complete.".to_string());
    };
    let reader = match Felix::connect(&conn).await {
        Ok(r) => r,
        Err(why) => return AppRuntimeState::Unavailable(sentence(&format!("{why:#}"))),
    };
    let control = reader.beside(ninelives_reader::resources::SYSTEM);
    let spec = match ninelives_reader::vms::described(&control, &name).await {
        Ok(ninelives_reader::vms::Found::There(d)) => Some(Box::new(build_vm_spec_view(&d))),
        _ => None,
    };
    match ninelives_reader::app_runtime::read(&control, &name).await {
        Ok(rt) => {
            let channel = match rt.channel {
                ChannelState::Waiting => AppChannelView::Waiting,
                ChannelState::Up {
                    protocol_version,
                    runner_version,
                    description_sha256,
                } => AppChannelView::Up {
                    protocol_version,
                    runner_version,
                    description_sha256,
                },
                ChannelState::Broken { reason } => AppChannelView::Broken {
                    reason: sentence(&reason),
                },
            };
            let containers = rt
                .containers
                .into_values()
                .map(|c| AppContainerView {
                    name: c.name,
                    status: c.status,
                    updated_micros: c.updated_micros,
                    offset: c.offset,
                })
                .collect();
            let figures = rt.figures.map(|f| AppFiguresView {
                memory_bytes: f.memory_bytes,
                cpu_ms: f.cpu_ms,
                volumes: f
                    .volumes
                    .into_iter()
                    .map(|v| AppVolumeUsageView {
                        name: v.name,
                        used_bytes: v.used_bytes,
                        total_bytes: v.total_bytes,
                    })
                    .collect(),
                updated_micros: f.updated_micros,
            });
            let logs = rt
                .logs
                .into_iter()
                .map(|l| AppLogLineView {
                    offset: l.offset,
                    timestamp_micros: l.timestamp_micros,
                    container: l.container,
                    stream: l.stream,
                    dropped: l.dropped,
                    text: l.text,
                })
                .collect();
            AppRuntimeState::Ready(AppRuntimeSnapshot {
                channel,
                containers,
                figures,
                logs,
                total_dropped: rt.total_dropped,
                spec,
            })
        }
        Err(_) if spec.is_some() => AppRuntimeState::Ready(AppRuntimeSnapshot {
            channel: AppChannelView::Waiting,
            containers: Vec::new(),
            figures: None,
            logs: Vec::new(),
            total_dropped: 0,
            spec,
        }),
        Err(why) => AppRuntimeState::Unavailable(sentence(&format!("{why:?}"))),
    }
}

/// Runs an interactive serial console session for VM `vm` over
/// `system-consoles/plg.vm.console.<vm>.{in,out}`.
pub(crate) async fn vm_console_run(
    on: connect::Form,
    vm: String,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<crate::vm_ops::ConsoleCmd>,
    mut state: Signal<crate::vm_ops::ConsoleState>,
    mut output: Signal<String>,
) {
    use crate::vm_ops::{ConsoleCmd, ConsoleState, sanitize_console_bytes};
    use ninelives_reader::path::StreamRef;
    use ninelives_reader::walk::{Live, Records};
    use ninelives_start::console::{In, Out, Which, new_session_id, out_stream, send};

    const MAX_BUF: usize = 32 * 1024;

    state.set(ConsoleState::Connecting);
    let Ok(conn) = crate::live::conn(&on) else {
        state.set(ConsoleState::Error(
            "Connection settings are not complete.".to_string(),
        ));
        return;
    };
    let (reader, writer) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => {
            state.set(ConsoleState::Error(sentence(&format!("{why:#}"))));
            return;
        }
    };
    let console_reader = reader.beside(ninelives_start::console::NAMESPACE);
    let out_ref = StreamRef::named(&out_stream(&vm));
    let mut records = match console_reader.follow(&out_ref).await {
        Ok(r) => r,
        Err(why) => {
            state.set(ConsoleState::Error(sentence(&format!("{why:?}"))));
            return;
        }
    };

    let session = new_session_id();
    if let Err(why) = send(
        &writer,
        &vm,
        &In::Open {
            session,
            which: Which::Serial,
        },
    )
    .await
    {
        state.set(ConsoleState::Error(sentence(&format!("{why:?}"))));
        return;
    }

    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.tick().await;

    loop {
        tokio::select! {
            rec = records.next() => {
                match rec {
                    Ok(bytes) => {
                        let Some(msg) = Out::decode(&bytes) else {
                            continue;
                        };
                        if msg.session() != &session {
                            continue;
                        }
                        match msg {
                            Out::Opened { .. } => state.set(ConsoleState::Open),
                            Out::Data { bytes, .. } => {
                                let clean = sanitize_console_bytes(&bytes);
                                if !clean.is_empty() {
                                    let mut cur = output.write();
                                    cur.push_str(&clean);
                                    if cur.len() > MAX_BUF {
                                        let drop_at = cur.len().saturating_sub(MAX_BUF);
                                        let boundary = cur.ceil_char_boundary(drop_at);
                                        cur.drain(..boundary);
                                    }
                                }
                            }
                            Out::Closed { why, .. } => {
                                state.set(ConsoleState::Closed(why.message().to_string()));
                                break;
                            }
                        }
                    }
                    Err(why) => {
                        state.set(ConsoleState::Error(sentence(&format!("{why:?}"))));
                        break;
                    }
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(ConsoleCmd::Send(bytes)) => {
                        if !bytes.is_empty() {
                            let _ = send(&writer, &vm, &In::Data { session, bytes }).await;
                        }
                    }
                    Some(ConsoleCmd::Close) | None => {
                        let _ = send(&writer, &vm, &In::Close { session }).await;
                        state.set(ConsoleState::Disconnected);
                        break;
                    }
                }
            }
            _ = keepalive.tick() => {
                if send(&writer, &vm, &In::Alive { session }).await.is_err() {
                    state.set(ConsoleState::Closed("Console heartbeat failed.".to_string()));
                    break;
                }
            }
        }
    }
}

/// Runs a live graphical RFB/VNC screen console session (`Which::Screen`) over
/// `system-consoles/plg.vm.console.<vm>.{in,out}`, decoding Raw RFB rectangles
/// into `data:image/bmp;base64,...` frames.
pub(crate) async fn vm_screen_run(
    on: connect::Form,
    vm: String,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<crate::vm_ops::ScreenCmd>,
    mut state: Signal<crate::vm_ops::ScreenState>,
    mut frame_uri: Signal<Option<String>>,
) {
    use crate::rfb::RfbClient;
    use crate::vm_ops::{ScreenCmd, ScreenState};
    use ninelives_reader::path::StreamRef;
    use ninelives_reader::walk::{Live, Records};
    use ninelives_start::console::{In, Out, Which, new_session_id, out_stream, send};

    state.set(ScreenState::Connecting);
    let Ok(conn) = crate::live::conn(&on) else {
        state.set(ScreenState::Error(
            "Connection settings are not complete.".to_string(),
        ));
        return;
    };
    let (reader, writer) = match ninelives_start::connect(&conn).await {
        Ok(both) => both,
        Err(why) => {
            state.set(ScreenState::Error(sentence(&format!("{why:#}"))));
            return;
        }
    };
    let console_reader = reader.beside(ninelives_start::console::NAMESPACE);
    let out_ref = StreamRef::named(&out_stream(&vm));
    let mut records = match console_reader.follow(&out_ref).await {
        Ok(r) => r,
        Err(why) => {
            state.set(ScreenState::Error(sentence(&format!("{why:?}"))));
            return;
        }
    };

    let session = new_session_id();
    if let Err(why) = send(
        &writer,
        &vm,
        &In::Open {
            session,
            which: Which::Screen,
        },
    )
    .await
    {
        state.set(ScreenState::Error(sentence(&format!("{why:?}"))));
        return;
    }

    let mut rfb = RfbClient::new();
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.tick().await;

    loop {
        tokio::select! {
            rec = records.next() => {
                match rec {
                    Ok(bytes) => {
                        let Some(msg) = Out::decode(&bytes) else {
                            continue;
                        };
                        if msg.session() != &session {
                            continue;
                        }
                        match msg {
                            Out::Opened { .. } => {
                                state.set(ScreenState::Open {
                                    width: 0,
                                    height: 0,
                                    desktop: "Handshaking RFB 3.8…".to_string(),
                                    frames: 0,
                                });
                            }
                            Out::Data { bytes, .. } => {
                                let step = rfb.feed(&bytes);
                                if let Some(err) = step.error {
                                    state.set(ScreenState::Error(err));
                                    let _ = send(&writer, &vm, &In::Close { session }).await;
                                    break;
                                }
                                if !step.send.is_empty() {
                                    let _ = send(&writer, &vm, &In::Data { session, bytes: step.send }).await;
                                }
                                if let Some((w, h)) = rfb.resolution() {
                                    if let Some(uri) = rfb.take_bmp_data_uri() {
                                        frame_uri.set(Some(uri));
                                    }
                                    state.set(ScreenState::Open {
                                        width: w,
                                        height: h,
                                        desktop: rfb.desktop_name().to_string(),
                                        frames: rfb.frame_count(),
                                    });
                                }
                            }
                            Out::Closed { why, .. } => {
                                state.set(ScreenState::Closed(why.message().to_string()));
                                break;
                            }
                        }
                    }
                    Err(why) => {
                        state.set(ScreenState::Error(sentence(&format!("{why:?}"))));
                        break;
                    }
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(ScreenCmd::TypeText(text)) => {
                        let bytes = RfbClient::type_text(&text);
                        if !bytes.is_empty() {
                            let _ = send(&writer, &vm, &In::Data { session, bytes }).await;
                        }
                    }
                    Some(ScreenCmd::CtrlAltDel) => {
                        let bytes = RfbClient::ctrl_alt_del();
                        let _ = send(&writer, &vm, &In::Data { session, bytes }).await;
                    }
                    Some(ScreenCmd::Refresh) => {
                        if rfb.ready() {
                            let bytes = rfb.request_update(false);
                            let _ = send(&writer, &vm, &In::Data { session, bytes }).await;
                        }
                    }
                    Some(ScreenCmd::Close) | None => {
                        let _ = send(&writer, &vm, &In::Close { session }).await;
                        state.set(ScreenState::Disconnected);
                        break;
                    }
                }
            }
            _ = keepalive.tick() => {
                if send(&writer, &vm, &In::Alive { session }).await.is_err() {
                    state.set(ScreenState::Closed("Screen heartbeat failed.".to_string()));
                    break;
                }
            }
        }
    }
}

/// Reads the live value of a path in the tree of names directly from Felix.
pub(crate) async fn read_name_value(
    on: connect::Form,
    target: crate::names::ValueTarget,
) -> Result<crate::names::ReadValueView, String> {
    let conn =
        crate::live::conn(&on).map_err(|_| "Connection settings are not complete.".to_string())?;
    let reader = Felix::connect(&conn)
        .await
        .map_err(|why| sentence(&format!("{why:#}")))?;
    let query = match target {
        crate::names::ValueTarget::Cache {
            namespace,
            cache,
            key,
        } => ninelives_reader::names::ValueQuery::Cache {
            namespace,
            cache,
            key,
        },
        crate::names::ValueTarget::Stream {
            namespace,
            stream,
            filter,
        } => ninelives_reader::names::ValueQuery::Stream {
            namespace,
            stream,
            filter,
            limit: 25,
        },
    };
    let val = ninelives_reader::names::read_value(&reader, &query).await?;
    Ok(crate::names::ReadValueView {
        source: val.source,
        format: val.format.to_string(),
        body: val.body,
        bytes: val.bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_reads_as_a_sentence() {
        assert_eq!(sentence("no machine is up"), "No machine is up.");
        assert_eq!(sentence("Is it running?"), "Is it running?");
        assert_eq!(sentence(" a\u{202e}b "), "A\u{fffd}b.");
        assert_eq!(sentence(""), "");
    }

    #[test]
    fn the_manifests_hash_is_of_the_file_in_the_library() {
        for entry in library::sample() {
            let hash = manifest(&entry);
            assert_eq!(hash.len(), 64);
            assert_ne!(hash, format!("{:x}", Sha256::digest(b"")), "{}", entry.id);
        }
    }

    #[test]
    fn an_answer_that_was_lost_is_never_said_to_be_nothing() {
        let lost = || std::io::Error::other("no answer within 5 seconds").into();
        let maybe = Stopped::MayHaveAsked {
            asked_at: 7,
            why: lost(),
        };
        assert!(matches!(
            answer(Err(NotStarted::Stopped(maybe))),
            Sent::Maybe(_)
        ));
        let unsettled = Stopped::Unsettled {
            request: 7,
            why: lost(),
        };
        assert!(matches!(
            answer(Err(NotStarted::Stopped(unsettled))),
            Sent::Unsettled(_)
        ));
        assert!(matches!(
            answer(Err(NotStarted::Stopped(Stopped::Unasked(lost())))),
            Sent::Kept(_)
        ));
    }

    #[test]
    fn every_answer_to_a_stop_is_kept_as_what_it_was() {
        let lost = || std::io::Error::other("no answer within 5 seconds").into();
        let why = "No answer within 5 seconds.".to_string();
        let asked = |settled| {
            halted(Ok(Answer::Asked {
                request: 7,
                settled,
            }))
        };
        assert_eq!(halted(Ok(Answer::Already)), Halted::Already);
        assert_eq!(
            asked(Settled::Accepted {
                decision: 8,
                record: 3,
            }),
            Halted::Accepted {
                decision: "/proc/admission@8".to_string(),
            }
        );
        assert_eq!(
            asked(Settled::Rejected {
                decision: 9,
                reason: "not_owner".to_string(),
                detail: "it is a\u{202e}b's".to_string(),
            }),
            Halted::Refused {
                reason: "not_owner".to_string(),
                detail: "It is a\u{fffd}b's.".to_string(),
                decision: "/proc/admission@9".to_string(),
            }
        );
        assert_eq!(
            halted(Err(Stopped::Unasked(lost()))),
            Halted::Kept(why.clone())
        );
        let maybe = Stopped::MayHaveAsked {
            asked_at: 7,
            why: lost(),
        };
        assert_eq!(halted(Err(maybe)), Halted::Maybe(why.clone()));
        let unsettled = Stopped::Unsettled {
            request: 7,
            why: lost(),
        };
        assert_eq!(halted(Err(unsettled)), Halted::Unsettled(why));
    }

    /// Runs `keep` for `ticks` pauses, on a clock that only it moves. The form
    /// is `typed` from the third pause on; an answer takes `slow` pauses, and
    /// names the form it was asked about.
    fn kept(typed: &'static str, slow: u32, ticks: u32) -> Vec<Look> {
        let clock = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        clock.block_on(async {
            let start = tokio::time::Instant::now();
            let form = || {
                if start.elapsed() < PAUSE.saturating_mul(3) {
                    "first"
                } else {
                    typed
                }
            };
            let said = RefCell::new(Vec::new());
            let ask = || {
                let about = form();
                async move {
                    tokio::time::sleep(PAUSE.saturating_mul(slow)).await;
                    Look::Failed(about.to_string())
                }
            };
            let forever = keep(form, ask, |look| said.borrow_mut().push(look));
            let _ = tokio::time::timeout(PAUSE.saturating_mul(ticks), forever).await;
            said.into_inner()
        })
    }

    #[test]
    fn an_answer_for_an_old_form_is_given_up_and_never_said() {
        // The first look would answer after 100 pauses. The form changes at the
        // third, and what is said next is about the new one.
        let said = kept("second", 100, 110);
        let second = Look::Failed("second".to_string());
        assert_eq!(said, [Look::Looking, Look::Looking, second]);
    }

    #[test]
    fn a_form_that_stands_still_is_looked_at_again() {
        let first = Look::Failed("first".to_string());
        assert_eq!(kept("first", 0, 10), [Look::Looking, first.clone()]);
        let again = kept("first", 0, PAUSES.saturating_mul(2));
        assert_eq!(again, [Look::Looking, first.clone(), first]);
    }

    /// What can lead to a write. The reader hands out its client in this
    /// build, because ninelives-start needs it to.
    const REACHES: [&str; 5] = [
        "ninelives_start",
        "felix_client",
        "felix::client",
        "felix::{",
        "Felix::over",
    ];

    /// The rest of the app reads. This file asks for a start or a stop, and
    /// running.rs for a run of the person's own module, which `ninelives-start`
    /// uploads. Neither names a write.
    #[test]
    fn i2_nothing_else_in_the_app_can_write() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut dirs = vec![src];
        let mut seen = 0;
        while let Some(dir) = dirs.pop() {
            for file in std::fs::read_dir(dir).unwrap() {
                let path = file.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let asks = ["src/starting.rs", "src/running.rs"];
                if path.extension().is_none_or(|e| e != "rs")
                    || asks.iter().any(|f| path.ends_with(f))
                {
                    continue;
                }
                seen += 1;
                let source = std::fs::read_to_string(&path).unwrap();
                for name in REACHES {
                    assert!(!source.contains(name), "{} names {name}", path.display());
                }
            }
        }
        assert!(seen > 40, "read {seen} files");
        for (file, source) in [
            ("starting.rs", include_str!("starting.rs")),
            ("running.rs", include_str!("running.rs")),
        ] {
            let own = source.split("#[cfg(test)]").next().unwrap_or_default();
            for name in ["put_module", "publish", "cache_put", "Submitter"] {
                assert!(!own.contains(name), "{file} names {name}");
            }
            for name in REACHES.iter().filter(|n| **n != "ninelives_start") {
                assert!(!own.contains(name), "{file} names {name}");
            }
        }
    }
}
