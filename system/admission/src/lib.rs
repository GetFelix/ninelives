//! NineLives' admission (docs/components/admission.md): felixd's, with a rule
//! for each type of request that is not about a felixd workload.
//!
//! felixd's `admission` module decides who may run which workload. A cluster
//! runs this one in its place: the same decisions about workloads, from the
//! same code (`felixd_core::admission`), and [`TYPES`] beside them. A rule
//! checks a request's body with the crate that acts on it, asks for the grants
//! on whatever the body names, and says what admission keeps.
//!
//! A rule is a function of the request, the grants on the log and what was
//! accepted before, so a replay decides the same (`fx why`), and a changed rule
//! can be tried on past requests before it runs.
//!
//! What exists is not for admission to say where something else decides it.
//! `vm-placement` answers a request for a VM that is there already, or for one
//! that isn't, since it knows whether the one accepted before found room.

#![deny(unsafe_code)]

mod alerts;
mod apps;
mod images;
mod library;
mod machines;
mod networks;
mod vms;
mod volumes;

use felixd_core::admission::{Allowed, Asked, Change, Policy, Refusal, TypeRule};
use serde_json::Value;

// The component: wit-bindgen's bindings and exports, and the snapshot layout
// section, which need `unsafe` (decision 0005).
#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

/// A grant on a network, for each one a VM is on.
const NETWORK_ATTACH: &str = "network.attach";
/// A grant on a volume, for each one a VM is given.
const VOLUME_ATTACH: &str = "volume.attach";
/// A grant to make a volume, also for each that a VM's description names.
const VOLUME_CREATE: &str = "volume.create";
/// A grant on an image, for each one a volume is filled from.
const IMAGE_READ: &str = "image.read";

/// Every type of request that this admission decides, with the grant it needs
/// on its key.
pub const TYPES: &[TypeRule] = &[
    rule(vms::CREATE, "vm.create", vms::ALSO, vms::describe),
    rule(
        "ninelives:vm/reconfigure@1",
        "vm.reconfigure",
        vms::ALSO,
        vms::describe,
    ),
    rule(vms::START, "vm.start", &[], vms::start),
    rule(vms::STOP, "vm.stop", &[], vms::stop),
    rule("ninelives:vm/delete@1", "vm.delete", &[], vms::delete),
    rule(
        "ninelives:volume/create@1",
        VOLUME_CREATE,
        volumes::ALSO,
        volumes::create,
    ),
    rule("ninelives:volume/grow@1", "volume.grow", &[], volumes::grow),
    rule(
        "ninelives:volume/delete@1",
        "volume.delete",
        &[],
        volumes::delete,
    ),
    rule(
        "ninelives:image/create@1",
        images::UPLOAD,
        &[],
        images::create,
    ),
    rule(
        "ninelives:image/finish@1",
        images::UPLOAD,
        &[],
        images::finish,
    ),
    rule(
        "ninelives:image/upload-links@1",
        images::UPLOAD,
        &[],
        images::upload_links,
    ),
    rule(
        "ninelives:image/delete@1",
        images::DELETE,
        &[],
        images::delete,
    ),
    rule(
        "ninelives:image/delete-link@1",
        images::DELETE,
        &[],
        images::delete_link,
    ),
    rule(
        "ninelives:network/create@1",
        "network.create",
        networks::ALSO,
        networks::create,
    ),
    rule(
        "ninelives:network/change@1",
        "network.change",
        networks::ALSO,
        networks::change,
    ),
    rule(
        "ninelives:network/delete@1",
        "network.delete",
        &[],
        networks::delete,
    ),
    rule(
        "ninelives:node/reboot@1",
        "node.reboot",
        &[],
        machines::stop,
    ),
    rule(
        "ninelives:node/poweroff@1",
        "node.poweroff",
        &[],
        machines::stop,
    ),
    rule(
        "ninelives:library/offer@1",
        library::OFFER,
        &[],
        library::offer,
    ),
    rule(
        "ninelives:library/withdraw@1",
        library::OFFER,
        &[],
        library::withdraw,
    ),
    rule("ninelives:app/start@1", "app.start", &[], apps::start),
    rule("ninelives:app/stop@1", "app.stop", &[], apps::stop),
    rule("ninelives:app/update@1", "app.update", &[], apps::update),
    rule("ninelives:app/step@1", apps::STEP, &[], apps::step),
    rule(
        "ninelives:alert/set@1",
        "alert.set",
        alerts::ALSO,
        alerts::set,
    ),
    rule(
        "ninelives:alert/delete@1",
        "alert.delete",
        &[],
        alerts::delete,
    ),
];

/// The streams any workload may read though they are another's: the decisions
/// here, which `vm-placement`, the address controller, `library` and `alerts`
/// act on, and the two controllers' outputs, which each reads of the other. Who
/// may submit a request reads them anyway. Neither controller could be started
/// first otherwise: a workload that doesn't exist yet has no owner to share.
const SHARED: &[&str] = &["wl.admission.out", "wl.ipam.out", "wl.vm-placement.out"];

/// The policy this module is built with: felixd's own for workloads, and the
/// decisions shared with the controllers. A workload reads its own streams and
/// no other stream of the namespace: in `system` those are what the machines
/// say of everybody's VMs, volumes and networks. The controllers read them, by
/// specs that an operator writes and no request asks for.
pub fn policy() -> Policy {
    Policy {
        types: TYPES,
        shared_inputs: SHARED,
        listed_inputs_only: true,
        ..Policy::default()
    }
}

const fn rule(
    kind: &'static str,
    grant: &'static str,
    also: &'static [&'static str],
    check: fn(&Asked) -> Result<Allowed, Refusal>,
) -> TypeRule {
    TypeRule {
        kind,
        grant,
        also,
        check,
    }
}

/// What admission keeps of a thing that a controller decides about: that a
/// request about it was accepted, for `if`, and who made it. Its description is
/// the controller's.
fn known() -> Result<Allowed, Refusal> {
    Ok(Change::Hold(Value::Null).into())
}

/// The word for a body that doesn't read, the same for every type.
fn invalid(why: impl ToString) -> Refusal {
    Refusal::new("invalid_body", why.to_string())
}

/// The word for what the request's type has room for and nothing does yet. It
/// is refused, since somebody who asked for it would believe it was done.
fn not_supported(what: &str) -> Refusal {
    Refusal::new("not_supported", format!("{what} isn't built yet"))
}

/// Asks for the grant to read `image`, `namespace/name` or `namespace/id`.
fn reads(asked: &Asked, image: &str) -> Result<(), Refusal> {
    asked.holds(IMAGE_READ, &nl_vm_images::library::key_of(image))
}
