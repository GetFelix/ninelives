//! A volume attached to a VM that runs, and the VM restarted so that it takes
//! it now: the attach, and once `vm-placement` answered that it changed the VM,
//! one `ninelives:vm/restart@1`.
//!
//! - Nothing stops the VM before the attach is accepted, so one that fails
//!   leaves it running as it was.
//! - The restart names the attach as its `if`, so admission refuses it once
//!   somebody else asked for something about the VM.
//! - `vm-placement` holds the restart back until the VM's machine has the disk
//!   ready (vm-placement.md, "A VM's life"), so nothing is waited for here.
//!
//! Neither is sent twice, and nothing is undone.

use std::time::Duration;

use ninelives_reader::walk::Log;

use crate::ask::Stopped;
use crate::given::vm_restart;
use crate::typed::{Request, Sent, Settled, send};
use crate::writes::Requests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Attach,
    Restart,
}

/// Sends `attach`, the `reconfigure` a person was shown, and then the restart.
/// `tell` hears what came of each once it is known. Each waits up to `wait` for
/// its answers.
pub async fn attach<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    attach: &Request,
    wait: Duration,
    mut tell: impl FnMut(Step, Result<Sent, Stopped>),
) {
    let sent = send(control, intake, attach, wait).await;
    let after = sent.as_ref().ok().filter(|s| changed(s)).map(|s| s.request);
    tell(Step::Attach, sent);
    if after.is_none() {
        return;
    }
    let restart = Request {
        seen: after,
        ..vm_restart(&attach.key)
    };
    let sent = send(control, intake, &restart, wait).await;
    tell(Step::Restart, sent);
}

/// Whether `vm-placement` answered that it changed the VM.
fn changed(sent: &Sent) -> bool {
    match &sent.settled {
        Settled::Granted {
            answer: Some(answer),
            ..
        } => answer.outcome == "changed",
        _ => false,
    }
}

#[cfg(test)]
mod tests;
