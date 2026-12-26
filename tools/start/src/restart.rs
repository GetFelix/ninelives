//! A volume attached to a VM that runs, and the VM restarted so that it takes
//! it now (volumes-and-networks.md, "Attaching"): a stop, the attach and a
//! start, each sent once and only after what came before it was seen.
//!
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

use ninelives_reader::resources::{self, KINDS, Resource, observed};
use ninelives_reader::vms::{self, Wanted};
use ninelives_reader::volumes::Volumes;
use ninelives_reader::walk::{Log, ReadError};
use tokio::time::Instant;

use crate::ask::Stopped;
use crate::given::{vm_start, vm_stop};
use crate::typed::{Request, Sent, Settled, send};
use crate::vm::{Change, reconfigure};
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
    /// The attach by itself, from [`crate::vm::changed`]. After the stop it is
    /// sent with the stop as its `if`.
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
    let mut volumes = Volumes::read(control)
        .await
        .map_err(|e| seen(Step::Look)(crate::vm::read(e)))?;
    look(control, drivers, asked, &volumes)
        .await
        .map_err(seen(Step::Look))?;
    tell(Step::Look, None);

    let stop = ask(control, intake, Step::Stop, &vm_stop(vm), waits, &mut tell).await?;
    off(control, drivers, vm, waits.off)
        .await
        .map_err(|ended| ended.at(Step::Off))?;
    tell(Step::Off, None);

    let now = volumes.more(control).await.map_err(crate::vm::read);
    now.map_err(seen(Step::Attach))?;
    let request = again(control, asked, &volumes, stop.request)
        .await
        .map_err(seen(Step::Attach))?;
    let attach = ask(control, intake, Step::Attach, &request, waits, &mut tell).await?;
    let from = match &attach.settled {
        Settled::Granted {
            answer: Some(answer),
            ..
        } => answer.at,
        _ => 0,
    };
    disk(control, drivers, vm, volume, &mut volumes, from, waits.disk)
        .await
        .map_err(|ended| ended.at(Step::Disk))?;
    tell(Step::Disk, None);

    ask(
        control,
        intake,
        Step::Start,
        &vm_start(vm),
        waits,
        &mut tell,
    )
    .await?;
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

/// What would end it after the stop and can be known before it.
async fn look<L: Log, D: Log>(
    control: &L,
    drivers: &D,
    asked: &Restart,
    volumes: &Volumes,
) -> Result<(), String> {
    let Restart {
        vm, volume, shown, ..
    } = asked;
    // These reads are what the waits after the stop go by.
    let found = one(control, drivers, vm).await.map_err(said)?;
    if !wants(vm, found.as_ref())?.on {
        return Err(format!("{vm} is off already, or going off"));
    }
    let record = volumes.volumes.get(volume).map(|f| &f.volume);
    match record {
        None => return Err(format!("no record of the volume {volume} was found")),
        Some(Err(why)) => return Err(format!("the record of {volume} does not read: {why}")),
        Some(Ok(v)) => {
            if v.deleting {
                return Err(format!("{volume} is being deleted"));
            }
            if let Some(other) = &v.vm {
                return Err(format!("{volume} is attached to {other}"));
            }
            let its = volumes.vms.get(vm).and_then(|f| f.value.as_ref().ok());
            if let (Some(host), Some(its)) = (&v.host, its)
                && *host != its.host
            {
                return Err(format!(
                    "{volume} is on {host} and {vm} on {}; a VM and its volumes are on one machine",
                    its.host
                ));
            }
        }
    }
    let now = remade(control, asked, volumes).await?;
    match now == *shown {
        true => Ok(()),
        false => Err(format!("{vm} was changed since this was shown")),
    }
}

/// The attach as it is to be sent now that `stop` was: the one that was
/// shown, on nothing but that stop.
async fn again<L: Log>(
    control: &L,
    asked: &Restart,
    volumes: &Volumes,
    stop: u64,
) -> Result<Request, String> {
    let now = remade(control, asked, volumes).await?;
    match now.seen == Some(stop) && now.body == asked.shown.body {
        true => Ok(now),
        false => Err(format!(
            "somebody else asked for something about {} meanwhile",
            asked.vm
        )),
    }
}

/// The attach made anew from what is there now.
async fn remade<L: Log>(
    control: &L,
    asked: &Restart,
    volumes: &Volumes,
) -> Result<Request, String> {
    let described = crate::vm::description(control, &asked.vm).await?;
    let disks = vms::disks(&described, volumes)?;
    let change = Change::AttachVolume {
        volume: asked.volume.clone(),
        serial: asked.serial.clone(),
    };
    reconfigure(&asked.vm, &described, &disks, &change)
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
    let mut last = "its machine still says that it runs".to_owned();
    let until = Instant::now().checked_add(wait);
    loop {
        match one(control, drivers, vm).await {
            Ok(found) => {
                let wanted = wants(vm, found.as_ref())?;
                // The view follows the answer, so it can say on for a moment.
                if wanted.on && was_off {
                    return Err(Ended::Started);
                }
                was_off = !wanted.on;
                let its = found.as_ref().and_then(|r| {
                    let seen = observed(r.observed.as_deref()?).ok()?;
                    Some(seen.state() == Some("stopped") && seen.acted_on >= r.at)
                });
                if was_off && its == Some(true) {
                    return Ok(());
                }
            }
            // It is not this moment's trouble when the token is refused.
            Err(why @ ReadError::Refused(_)) => return Err(said(why).into()),
            Err(why) => last = said(why),
        }
        pause(until, wait, &last).await?;
    }
}

/// Waits until `vm`'s entry has the disk on `volume`, unless a machine says
/// after `from`, where the attach was answered, that it can't.
async fn disk<L: Log, D: Log>(
    control: &L,
    drivers: &D,
    vm: &str,
    volume: &str,
    volumes: &mut Volumes,
    from: u64,
    wait: Duration,
) -> Result<(), Ended> {
    let mut last = "its machine does not have it ready yet".to_owned();
    let until = Instant::now().checked_add(wait);
    loop {
        match volumes.more(control).await {
            Ok(()) => {}
            Err(why @ ReadError::Refused(_)) => return Err(said(why).into()),
            Err(why) => last = said(why),
        }
        let record = volumes.volumes.get(volume);
        let its = record.and_then(|f| f.volume.as_ref().ok());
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
        let of_volume = record
            .filter(|f| f.at > from)
            .and_then(|_| its?.refused.as_deref());
        let of_vm = volumes.vms.get(vm).filter(|f| f.at > from);
        let of_vm = of_vm.and_then(|f| f.value.as_ref().ok()?.refused.as_deref());
        if let Some(why) = of_volume.or(of_vm) {
            return Err(format!("its machine says: {why}").into());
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
