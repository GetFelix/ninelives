//! A volume attached to a VM that runs, and the VM restarted so that it takes
//! it now (volumes-and-networks.md, "Attaching"): a stop, the attach and a
//! start, each sent once and only after what came before it was seen.
//!
//! - Each names the request before it as its `if`, and the stop the one the
//!   person was shown, so that admission refuses it once somebody else asked for
//!   something about the VM.
//! - The stop goes first, and nothing more until the VM's machine says that it
//!   is off.
//! - The attach goes only if the stop is the latest granted request about the
//!   VM and its description is still the one the person was shown.
//! - The start waits until the VM's entry in `vm-placement`'s view has the new
//!   disk. A start before that is granted too, and boots the VM without it
//!   (vm-placement.md, "A VM's life").
//!
//! What can be known before the stop is looked at before it, since a refusal
//! after it leaves the VM off. Any step that is refused, not answered or not
//! seen in time ends it there. Nothing is sent twice, and nothing is undone.

use std::time::Duration;

use felixd_core::names;
use ninelives_reader::resources::{self, KINDS, Observed, Resource, observed};
use ninelives_reader::vms::{self, Wanted};
use ninelives_reader::volumes::{self, Volumes};
use ninelives_reader::walk::{Log, ReadError};
use tokio::time::Instant;

use crate::ask::Stopped;
use crate::given::{vm_start, vm_stop};
use crate::typed::{Request, Sent, Settled, send};
use crate::vm::{Change, Known};
use crate::writes::Requests;

/// The pause between looks.
const POLL: Duration = Duration::from_secs(2);

/// What to do, as the person was shown it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restart {
    pub vm: String,
    pub volume: String,
    /// What the guest sees the disk by, if that is given.
    pub serial: Option<String>,
    /// The attach by itself, from [`shown`]. The stop is sent with its `if`, and
    /// it with the stop as its own.
    pub shown: Request,
}

/// How long to wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waits {
    /// For the answers to one request.
    pub answer: Duration,
    /// For the VM to be off. Its machine ends it after two minutes if it
    /// doesn't power down.
    pub off: Duration,
    /// For its machine to have the new disk ready.
    pub disk: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// What is there is looked at, and nothing is sent.
    Look,
    Stop,
    /// The VM's machine says that it is off.
    Off,
    Attach,
    /// The VM's entry has the new disk.
    Disk,
    Start,
}

/// Why it ended before the last step was done. The steps before it were.
#[derive(Debug)]
pub enum Halted {
    /// The step's request was refused or its controller didn't answer, as was
    /// told of it.
    Settled(Step),
    /// The step's request was not settled.
    Stopped(Step, Stopped),
    /// What the step waited for or looked at was not so. It sent nothing.
    Seen(Step, String),
    /// Somebody else started the VM while the step waited.
    Started(Step),
}

/// Why a wait ended.
enum Ended {
    So(String),
    Started,
}

impl From<String> for Ended {
    fn from(why: String) -> Ended {
        Ended::So(why)
    }
}

impl Ended {
    fn at(self, step: Step) -> Halted {
        match self {
            Ended::So(why) => Halted::Seen(step, why),
            Ended::Started => Halted::Started(step),
        }
    }
}

/// Whether the controller did what `sent` asks for.
pub fn done(sent: &Sent) -> bool {
    match &sent.settled {
        Settled::Granted {
            answer: Some(answer),
            ..
        } => answer.outcome != "refused",
        _ => false,
    }
}

/// Runs the steps, reading `control`, the namespace the controllers run in,
/// and `drivers`, the one the machines' drivers write in. `tell` hears of
/// each step once it is done, with what came of its request if it has one,
/// also when that was refused.
pub async fn attach<L: Log, D: Log, R: Requests>(
    control: &L,
    drivers: &D,
    intake: &R,
    asked: &Restart,
    waits: Waits,
    mut tell: impl FnMut(Step, Option<&Sent>),
) -> Result<(), Halted> {
    let Restart { vm, volume, .. } = asked;
    let seen = |step| move |why: String| Halted::Seen(step, why);
    let mut volumes = look(control, drivers, asked)
        .await
        .map_err(seen(Step::Look))?;
    tell(Step::Look, None);

    let on = |request: Request, seen: Option<u64>| Request { seen, ..request };
    let request = on(vm_stop(vm), asked.shown.seen);
    let stop = ask(control, intake, Step::Stop, &request, waits, &mut tell).await?;
    off(control, drivers, vm, waits.off)
        .await
        .map_err(|ended| ended.at(Step::Off))?;
    tell(Step::Off, None);

    let now = volumes.more(control).await.map_err(crate::vm::read);
    now.map_err(seen(Step::Attach))?;
    let request = again(control, asked, &volumes, stop.request)
        .await
        .map_err(seen(Step::Attach))?;
    let old = refusals(&volumes, vm, volume);
    let attach = ask(control, intake, Step::Attach, &request, waits, &mut tell).await?;
    disk(control, drivers, asked, &mut volumes, old, waits.disk)
        .await
        .map_err(|ended| ended.at(Step::Disk))?;
    tell(Step::Disk, None);

    // Not if somebody stopped it meanwhile, who means it to stay off.
    let request = on(vm_start(vm), Some(attach.request));
    ask(control, intake, Step::Start, &request, waits, &mut tell).await?;
    Ok(())
}

/// Sends the request of `step`, and goes on only when it was done.
async fn ask<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    step: Step,
    request: &Request,
    waits: Waits,
    tell: &mut impl FnMut(Step, Option<&Sent>),
) -> Result<Sent, Halted> {
    let sent = send(control, intake, request, waits.answer)
        .await
        .map_err(|why| Halted::Stopped(step, why))?;
    tell(step, Some(&sent));
    match done(&sent) {
        true => Ok(sent),
        false => Err(Halted::Settled(step)),
    }
}

/// The attach of `volume` to `vm`, which runs, from what is `known`, or why
/// `vm-placement` or the machine would refuse it.
pub fn shown(
    vm: &str,
    volume: &str,
    serial: Option<&str>,
    known: &Known,
) -> Result<Request, String> {
    let volumes = &known.volumes;
    let v = match volumes.volumes.get(volume).map(|f| &f.volume) {
        None => return Err(format!("no record of the volume {volume} was found")),
        Some(Err(why)) => return Err(format!("the record of {volume} does not read: {why}")),
        Some(Ok(v)) => v,
    };
    if v.deleting {
        return Err(format!("{volume} is being deleted"));
    }
    if let Some(other) = v.vm.as_ref().filter(|other| *other != vm) {
        return Err(format!("{volume} is attached to {other}"));
    }
    if let Some(its) = volumes.vms.get(vm).and_then(|f| f.value.as_ref().ok()) {
        if let Some(host) = v.host.as_ref().filter(|host| **host != its.host) {
            return Err(format!(
                "{volume} is on {host} and {vm} on {}; a VM and its volumes are on one machine",
                its.host
            ));
        }
        if v.owner != its.owner {
            return Err(format!(
                "{volume} is {}'s and {vm} is {}'s; a VM and its volumes have one owner",
                v.owner, its.owner
            ));
        }
    }
    let change = Change::AttachVolume {
        volume: volume.to_owned(),
        serial: serial.map(str::to_owned),
    };
    let request = known.changed(vm, &change)?;
    // The VM's entry waits until every disk of it is ready.
    for (name, found) in &volumes.volumes {
        if let Ok(v) = &found.volume
            && (name == volume || v.vm.as_deref() == Some(vm))
            && let Some(why) = &v.refused
        {
            return Err(format!("the machine refuses something of {name}: {why}"));
        }
    }
    let seed = known.described.body.get("cloud_init").is_some();
    let disks = vms::disks(&known.described, volumes)?;
    crate::describe::disks_fit(disks.len().saturating_add(1), seed)?;
    let id = |name: &str| {
        let found = volumes.volumes.get(name)?.volume.as_ref().ok()?;
        Some(found.id.as_str())
    };
    if let Some(new) = seen_by(serial, volume, id(volume)) {
        for disk in &disks {
            let its = seen_by(disk.serial.as_deref(), &disk.volume, id(&disk.volume));
            if its.as_ref() == Some(&new) {
                return Err(format!(
                    "{vm} sees {} by the serial {new} already",
                    disk.volume
                ));
            }
        }
        if seed && new == SEED {
            return Err(format!("{vm} sees its cloud-init seed by the serial {new}"));
        }
    }
    Ok(request)
}

/// The serial of the cloud-init seed (plugins/vm-qemu, `VmSpec::check`).
const SEED: &str = "cidata";

/// The serial that the guest sees a disk by: the one asked for, else the
/// volume's name if that is one, else the `disk<n>` it ends in, else its id
/// (plugins/vm-placement, `placement::serial`).
fn seen_by(asked: Option<&str>, volume: &str, id: Option<&str>) -> Option<String> {
    if let Some(serial) = asked {
        return Some(serial.to_owned());
    }
    if crate::given::serial_ok(volume) {
        return Some(volume.to_owned());
    }
    let numbered = volume.rsplit_once("-disk").map(|(_, n)| n);
    let numbered =
        numbered.filter(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
    numbered
        .map(|n| format!("disk{n}"))
        .or_else(|| id.map(str::to_owned))
}

/// What would end it after the stop and can be known before it.
async fn look<L: Log, D: Log>(
    control: &L,
    drivers: &D,
    asked: &Restart,
) -> Result<Volumes, String> {
    let Restart { vm, volume, .. } = asked;
    // These reads are what the waits after the stop go by.
    let found = one(control, drivers, vm).await.map_err(said)?;
    if !wants(vm, found.as_ref())?.on {
        return Err(format!("{vm} is off already, or going off"));
    }
    let known = Known::read(control, vm, None).await?;
    let now = shown(vm, volume, asked.serial.as_deref(), &known)?;
    if now != asked.shown {
        return Err(format!("{vm} was changed since this was shown"));
    }
    let record = known.volumes.volumes.get(volume);
    if let Some(Ok(v)) = record.map(|f| &f.volume)
        && let Some(other) = holder(drivers, &v.id, vm).await.map_err(said)?
    {
        return Err(format!("{other} still has {volume} open, until it stops"));
    }
    Ok(known.volumes)
}

/// Another VM than `vm` that has the file `id` open. storage-local's mark says
/// who opened it last, and stays when that VM only stopped, so it counts while
/// that VM isn't off.
async fn holder<D: Log>(drivers: &D, id: &str, vm: &str) -> Result<Option<String>, ReadError> {
    let key = volumes::file_key(id);
    let file = drivers.cache_get(names::OBSERVED, &key).await?;
    let Some(file) = file.and_then(|bytes| observed(&bytes).ok()) else {
        return Ok(None);
    };
    let marked = file.status.get("attached").is_some_and(|a| !a.is_null());
    let owner = file.status.get("owner").and_then(|o| o.as_str());
    let Some(other) = owner.filter(|other| marked && *other != vm) else {
        return Ok(None);
    };
    let [kind] = &KINDS;
    let key = kind.key(other);
    let its = drivers.cache_get(names::OBSERVED, &key).await?;
    // Nothing is said of a VM that is gone, and its volumes were closed first.
    let its = its.and_then(|bytes| observed(&bytes).ok());
    Ok(its.filter(|its| !ended(its)).map(|_| other.to_owned()))
}

/// Whether its machine says that no QEMU of the VM is left. One that crashed
/// stays `crashed` when it is wanted off, since nothing is left to stop.
fn ended(its: &Observed) -> bool {
    matches!(its.state(), Some("stopped" | "crashed"))
}

/// The attach as it is to be sent now that `stop` was: the one that was
/// shown, on nothing but that stop.
async fn again<L: Log>(
    control: &L,
    asked: &Restart,
    volumes: &Volumes,
    stop: u64,
) -> Result<Request, String> {
    let known = Known {
        described: crate::vm::description(control, &asked.vm).await?,
        volumes: volumes.clone(),
    };
    let change = Change::AttachVolume {
        volume: asked.volume.clone(),
        serial: asked.serial.clone(),
    };
    let now = known.changed(&asked.vm, &change)?;
    match now.seen == Some(stop) && now.body == asked.shown.body {
        true => Ok(now),
        false => Err(format!(
            "somebody else asked for something about {} meanwhile",
            asked.vm
        )),
    }
}

async fn one<L: Log, D: Log>(
    control: &L,
    drivers: &D,
    vm: &str,
) -> Result<Option<Resource>, ReadError> {
    let [kind] = &KINDS;
    resources::one(control, drivers, kind, vm).await
}

fn said(e: ReadError) -> String {
    format!("{:#}", ninelives_reader::error::said(e))
}

/// What is wanted of `vm`, by its entry.
fn wants(vm: &str, found: Option<&Resource>) -> Result<Wanted, String> {
    let found = found.ok_or_else(|| format!("vm-placement wants no VM {vm}"))?;
    vms::wanted(&found.desired)
        .map_err(|why| format!("what is wanted of {vm} does not read: {why}"))
}

/// Waits until `vm`'s machine says that it is off, of what is wanted now. An
/// answer about an older version says nothing of this one.
async fn off<L: Log, D: Log>(
    control: &L,
    drivers: &D,
    vm: &str,
    wait: Duration,
) -> Result<(), Ended> {
    let mut was_off = false;
    let until = Instant::now().checked_add(wait);
    loop {
        let last = match one(control, drivers, vm).await {
            Ok(found) => {
                let wanted = wants(vm, found.as_ref())?;
                // The view follows the answer, so it can say on for a moment.
                if wanted.on && was_off {
                    return Err(Ended::Started);
                }
                was_off = !wanted.on;
                let at = found.as_ref().map_or(0, |r| r.at);
                let its = found.and_then(|r| observed(r.observed.as_deref()?).ok());
                match its {
                    Some(its) if was_off && ended(&its) && its.acted_on >= at => return Ok(()),
                    Some(its) if ended(&its) => {
                        let state = its.state().unwrap_or_default();
                        format!("its machine says that it is {state}, and said nothing of the stop")
                    }
                    Some(its) => {
                        let state = its.state().unwrap_or("in a state with no name");
                        format!("its machine still says that it is {state}")
                    }
                    None => "its machine says nothing of it".to_owned(),
                }
            }
            // It is not this moment's trouble when the token is refused.
            Err(why @ ReadError::Refused(_)) => return Err(said(why).into()),
            Err(why) => said(why),
        };
        pause(until, wait, &last).await?;
    }
}

/// What the machine refuses of the volume, and of the VM, as the records say.
fn refusals(volumes: &Volumes, vm: &str, volume: &str) -> [Option<String>; 2] {
    let of_volume = volumes.volumes.get(volume);
    let of_volume = of_volume.and_then(|f| f.volume.as_ref().ok()?.refused.clone());
    let of_vm = volumes.vms.get(vm);
    let of_vm = of_vm.and_then(|f| f.value.as_ref().ok()?.refused.clone());
    [of_volume, of_vm]
}

/// Waits until the VM's entry has the new disk, unless its machine says that it
/// can't. A record is written whole at each change of it, with a refusal of
/// before still in it, so one that was there `before` the attach says nothing.
async fn disk<L: Log, D: Log>(
    control: &L,
    drivers: &D,
    asked: &Restart,
    volumes: &mut Volumes,
    mut before: [Option<String>; 2],
    wait: Duration,
) -> Result<(), Ended> {
    let Restart { vm, volume, .. } = asked;
    let until = Instant::now().checked_add(wait);
    loop {
        let mut last = "its machine does not have it ready yet".to_owned();
        match volumes.more(control).await {
            Ok(()) => {}
            Err(why @ ReadError::Refused(_)) => return Err(said(why).into()),
            Err(why) => last = said(why),
        }
        let its = volumes.volumes.get(volume);
        let its = its.and_then(|f| f.volume.as_ref().ok());
        match one(control, drivers, vm).await {
            Ok(found) => {
                let wanted = wants(vm, found.as_ref())?;
                if wanted.on {
                    return Err(Ended::Started);
                }
                if its.is_some_and(|v| wanted.disks.iter().any(|d| d.id == v.id)) {
                    return Ok(());
                }
            }
            Err(why @ ReadError::Refused(_)) => return Err(said(why).into()),
            Err(why) => last = said(why),
        }
        for (now, before) in refusals(volumes, vm, volume).into_iter().zip(&mut before) {
            match now {
                Some(why) if before.as_ref() != Some(&why) => {
                    return Err(format!("its machine says: {why}").into());
                }
                Some(why) => last = format!("its machine still says: {why}"),
                // The same once more is said anew.
                None => *before = None,
            }
        }
        pause(until, wait, &last).await?;
    }
}

/// Waits a moment, or says that it was `wait` and what was the matter last.
async fn pause(until: Option<Instant>, wait: Duration, last: &str) -> Result<(), String> {
    if until.is_none_or(|until| Instant::now() >= until) {
        return Err(format!("after {} seconds, {last}", wait.as_secs()));
    }
    tokio::time::sleep(POLL).await;
    Ok(())
}

#[cfg(test)]
mod tests;
