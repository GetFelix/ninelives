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
mod backups;
mod credentials;
mod images;
mod library;
mod machines;
mod networks;
mod quotas;
mod storage;
pub mod system_tenant;
pub mod trust;
mod vms;
mod volumes;
mod web;

use felixd_core::admission::{
    Allowed, Asked, Change, Decision, Outcome, Owners, Policy, Refusal, Request, TypeRule,
    step_at as decide_at,
};
use felixd_core::spec::WorkloadState;
use nl_library::carry;
use serde_json::Value;

pub use trust::TrustPolicy;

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
    rule(vms::CREATE, "vm.create", vms::ALSO, vms::create),
    rule(
        "ninelives:vm/reconfigure@1",
        "vm.reconfigure",
        vms::ALSO,
        vms::reconfigure,
    ),
    rule(vms::START, "vm.start", &[], vms::start),
    rule(vms::STOP, "vm.stop", &[], vms::stop),
    // A stop and then a start: both rights, no new one.
    rule(vms::RESTART, "vm.stop", &["vm.start"], vms::restart),
    rule(vms::MIGRATE, "vm.migrate", &[], vms::migrate),
    rule(vms::SNAPSHOT, "vm.snapshot", &[], vms::snapshot),
    rule("ninelives:vm/delete@1", "vm.delete", &[], vms::delete),
    rule(
        "ninelives:volume/create@1",
        VOLUME_CREATE,
        volumes::ALSO,
        volumes::create,
    ),
    rule("ninelives:volume/grow@1", "volume.grow", &[], volumes::grow),
    rule(
        "ninelives:volume/snapshot@1",
        volumes::SNAPSHOT,
        &[],
        volumes::snapshot,
    ),
    rule(
        "ninelives:volume/delete-snapshot@1",
        volumes::SNAPSHOT,
        &[],
        volumes::snapshot,
    ),
    rule(
        "ninelives:volume/rollback@1",
        "volume.rollback",
        &[],
        volumes::snapshot,
    ),
    rule(
        volumes::USE_COPY,
        volumes::USE_COPY_GRANT,
        &[],
        volumes::use_copy,
    ),
    rule(
        "ninelives:volume/delete@1",
        "volume.delete",
        &[],
        volumes::delete,
    ),
    rule(
        "ninelives:storage/add@1",
        "storage.add",
        storage::ALSO,
        storage::add,
    ),
    rule(
        "ninelives:storage/remove@1",
        "storage.remove",
        &[],
        storage::remove,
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
    rule(machines::LABELS, "machine.labels", &[], machines::labels),
    rule(
        "ninelives:node/forget@1",
        "node.forget",
        &[],
        machines::forget,
    ),
    rule(
        machines::REPLACE,
        machines::REPLACE_GRANT,
        &[],
        machines::replace,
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
    rule(
        "ninelives:app/start@1",
        "app.start",
        apps::ALSO,
        apps::start,
    ),
    rule("ninelives:app/stop@1", "app.stop", &[], apps::stop),
    rule(backups::SCHEDULE, "vm.backup", &[], backups::schedule),
    rule(backups::NOW, "vm.backup", &[], backups::now),
    rule(
        "ninelives:app/update@1",
        "app.update",
        apps::ALSO,
        apps::update,
    ),
    rule("ninelives:app/step@1", apps::STEP, &[], apps::step),
    rule(
        "ninelives:app/copy@1",
        apps::COPY,
        apps::COPY_ALSO,
        apps::copy,
    ),
    rule("ninelives:app/keep@1", apps::COPY, &[], apps::keep_copy),
    rule("ninelives:app/end@1", apps::COPY, &[], apps::end_copy),
    // What those three are made of.
    rule(apps::COPY_VMS, apps::COPY, &[], apps::copy_vms),
    rule(apps::COPY_NETWORK, apps::COPY, &[], apps::copy_network),
    rule(apps::KEEP_VMS, apps::COPY, &[], apps::whole_copy),
    rule(apps::END_VMS, apps::COPY, &[], apps::whole_copy),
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
    rule(
        nl_figures::notify::RULE_SET,
        "alert.set",
        alerts::ALSO,
        alerts::rule_set,
    ),
    rule(
        nl_figures::notify::RULE_DELETE,
        "alert.delete",
        &[],
        alerts::delete,
    ),
    rule(
        nl_figures::notify::TARGET_SET,
        "alert.target.set",
        &[],
        alerts::target_set,
    ),
    rule(
        nl_figures::notify::TARGET_DELETE,
        "alert.target.delete",
        &[],
        alerts::target_delete,
    ),
    rule(nl_quota::SET, quotas::SET, &[], quotas::set),
    rule(nl_quota::DELETE, quotas::SET, &[], quotas::delete),
    rule(trust::SET, trust::SET_GRANT, &[], trust::set),
    rule(trust::DELETE, trust::SET_GRANT, &[], trust::delete),
    rule(
        "ninelives:credential/set@1",
        credentials::SET,
        &[],
        credentials::any,
    ),
    rule(
        "ninelives:credential/make@1",
        credentials::SET,
        credentials::ALSO,
        credentials::any,
    ),
    rule(
        "ninelives:credential/end@1",
        credentials::SET,
        &[],
        credentials::any,
    ),
    rule(
        "ninelives:credential/delete@1",
        credentials::DELETE,
        &[],
        credentials::any,
    ),
    rule(web::OPEN_KIND, web::OPEN_GRANT, web::ALSO, web::open),
    rule(web::CLOSE_KIND, web::CLOSE_GRANT, web::ALSO, web::close),
];

/// The streams any workload may read though they are another's: the decisions
/// here. Who may submit a request reads them anyway.
const SHARED: &[&str] = &["wl.admission.out"];

/// One of NineLives' own programs in `system`.
#[derive(Debug)]
pub struct Program {
    pub id: &'static str,
    /// Every stream it may read.
    pub reads: &'static [&'static str],
    /// The kinds of effect it may ask for.
    pub effects: &'static [&'static str],
}

const fn program(id: &'static str, reads: &'static [&'static str]) -> Program {
    Program {
        id,
        reads,
        effects: &[],
    }
}

/// NineLives' own programs in `system`, by the id each runs under. An operator
/// starts them when a cluster is set up. What is not here reads the decisions
/// and its owner's streams, and nothing of what the machines say.
///
/// The id is the rule, since a request says nothing else that it can be held
/// to: who asked first owns an id for good, and an operator asks for these
/// before anybody else holds a right in `system`.
pub const PROGRAMS: &[Program] = &[
    // `wl.vm-ha.out`: where `vm-ha` moved a VM's port.
    // `inputs.guest-dhcp`: VLAN reachability probe reports from each machine's
    // `nl-guest-dhcp` (#582).
    program(
        "ipam",
        &[
            "wl.admission.out",
            "wl.vm-placement.out",
            "wl.vm-ha.out",
            "inputs.guest-dhcp",
        ],
    ),
    program(
        "vm-placement",
        &[
            "wl.admission.out",
            "wl.ipam.out",
            "wl.images.out",
            "obs.vm-qemu",
            "obs.storage-local",
            "obs.storage-box",
            // A volume of two copies, and a VM that `vm-ha` started again
            // elsewhere (vm-placement.md, "A volume of two copies").
            "wl.volume-copies.out",
            "wl.vm-ha.out",
        ],
    ),
    // The record of each volume of two copies (storage-replicated.md): what
    // vm-placement and vm-ha ask of it, and what each machine's service says.
    program(
        "volume-copies",
        &[
            "wl.admission.out",
            "wl.vm-placement.out",
            "wl.vm-ha.out",
            "obs.storage-replicated",
        ],
    ),
    // A VM whose machine is gone, started again where its disks are current
    // (vm-ha.md).
    program(
        "vm-ha",
        &[
            "wl.admission.out",
            "wl.vm-placement.out",
            "wl.volume-copies.out",
            "wl.ipam.out",
            "obs.vm-qemu",
        ],
    ),
    // Scheduled backups and their keep rules (vm-backup.md), and the steps
    // each machine reports.
    program(
        "vm-backup",
        &["wl.admission.out", "wl.vm-placement.out", "obs.vm-backup"],
    ),
    program("images", SHARED),
    program("library", &["wl.admission.out", "inputs.library"]),
    program(
        "figures",
        &["wl.admission.out", "wl.vm-placement.out", "inputs.figures"],
    ),
    Program {
        id: "alerts",
        reads: &["wl.admission.out", "wl.vm-placement.out", "inputs.figures"],
        effects: &["felixd:time/alarm@0.1.0"],
    },
    program("tunnel", &["wl.admission.out", "inputs.tunnel"]),
    // The updates of apps (apps.md). It asks the service beside it, which holds
    // the grant for the steps.
    Program {
        id: "apps",
        reads: &["wl.admission.out", carry::PLACEMENT],
        effects: &[carry::ASK, carry::LOOK, carry::ALARM],
    },
];

/// All that [`PROGRAMS`] read. When a principal is revoked, felixd stops its
/// workloads that read what it may read no more. The operator who set a
/// cluster up owns these programs, and the cluster keeps them when that
/// operator goes.
const READ_BY_PROGRAMS: &[&str] = &[
    "wl.admission.out",
    "wl.vm-placement.out",
    "wl.ipam.out",
    "wl.images.out",
    "wl.volume-copies.out",
    "wl.vm-ha.out",
    "obs.vm-qemu",
    "obs.storage-local",
    "obs.storage-box",
    "obs.storage-replicated",
    "obs.vm-backup",
    "inputs.guest-dhcp",
    "inputs.library",
    "inputs.figures",
    "inputs.tunnel",
];

/// The policy this module is built with: felixd's own for workloads, and the
/// decisions shared with the controllers. A workload reads its own streams and
/// no other stream of the namespace: in `system` those are what the machines
/// say of everybody's VMs, volumes and networks.
pub fn policy() -> Policy {
    Policy {
        types: TYPES,
        shared_inputs: SHARED,
        listed_inputs_only: true,
        ..Policy::default()
    }
}

/// [`policy`] for one record of `sys.intake`. A request for one of
/// [`PROGRAMS`] may name what that program reads and asks for only when the
/// requester passed [`system_tenant::check_workload_request`] (`system_authorized`).
/// A copier writes no request but the rules and the revocations.
fn policy_for(payload: &[u8], copied: bool, system_authorized: bool) -> Policy {
    if copied {
        return Policy {
            shared_inputs: READ_BY_PROGRAMS,
            ..policy()
        };
    }
    if let Ok(typed) = felixd_core::admission::TypedRequest::decode(payload)
        && matches!(
            typed.kind.as_str(),
            "ninelives:app/copy@1"
                | "ninelives:app/start@1"
                | "ninelives:app/stop@1"
                | "ninelives:app/end@1"
                | "ninelives:app/step@1"
        )
    {
        return Policy {
            seeders: apps::COPY_SEEDERS,
            ..policy()
        };
    }
    if !system_authorized {
        return policy();
    }
    let Ok(request) = Request::decode(payload) else {
        return policy();
    };
    let mut programs = PROGRAMS.iter();
    match programs.find(|program| program.id == request.id) {
        Some(program) => Policy {
            shared_inputs: program.reads,
            effect_kinds: program.effects,
            ..policy()
        },
        None => policy(),
    }
}

/// Decides one record of `sys.intake`: `felixd_core::admission::step` with
/// this policy.
pub fn step(
    owners: &mut Owners,
    offset: u64,
    timestamp_micros: u64,
    publisher: Option<&str>,
    payload: &[u8],
    copiers: &[String],
) -> Vec<Decision> {
    step_at(
        owners,
        offset,
        timestamp_micros,
        publisher,
        payload,
        copiers,
        None,
    )
}

/// As [`step`], with admission's own namespace from the `namespace` setting.
pub fn step_at(
    owners: &mut Owners,
    offset: u64,
    timestamp_micros: u64,
    publisher: Option<&str>,
    payload: &[u8],
    copiers: &[String],
    home: Option<&str>,
) -> Vec<Decision> {
    step_with(
        owners,
        offset,
        timestamp_micros,
        publisher,
        payload,
        copiers,
        home,
        &TrustPolicy::default(),
    )
}

/// As [`step_at`], with a static [`TrustPolicy`] from the `trust` setting
/// alongside any dynamic rules accepted via `ninelives:trust/set@1`.
#[allow(clippy::too_many_arguments)]
pub fn step_with(
    owners: &mut Owners,
    offset: u64,
    timestamp_micros: u64,
    publisher: Option<&str>,
    payload: &[u8],
    copiers: &[String],
    home: Option<&str>,
    trust_policy: &TrustPolicy,
) -> Vec<Decision> {
    let copied = publisher.is_some_and(|publisher| {
        felixd_core::admission::is_copier(copiers, owners.rules.as_ref(), publisher)
    });
    let mut system_authorized = false;
    if !copied
        && let Some(requester) = publisher.filter(|p| !p.is_empty())
        && let Ok(request) = Request::decode(payload)
    {
        match system_tenant::check_workload_request(owners.rules.as_ref(), requester, &request) {
            Ok(is_sys) => {
                system_authorized = is_sys;
            }
            Err(refusal) => {
                return vec![Decision {
                    format: 1,
                    request: offset,
                    id: request.id,
                    requester: Some(requester.to_owned()),
                    reads: Some(felixd_core::node::READS),
                    owned_inputs: Vec::new(),
                    namespace: None,
                    outcome: Outcome::from(refusal),
                }];
            }
        }
        if !system_authorized
            && request.spec.state == WorkloadState::Running
            && felixd_core::names::validate_id(&request.id).is_ok()
            && felixd_core::labels::validate_all(&request.spec.on).is_ok()
        {
            let target_ns = request
                .namespace
                .as_deref()
                .or(home)
                .or_else(|| owners.rules.as_ref().map(|r| r.namespace.as_str()));
            if let Err(refusal) = trust::check_workload(
                &owners.resources,
                trust_policy,
                requester,
                target_ns,
                &request.spec.on,
            ) {
                return vec![Decision {
                    format: 1,
                    request: offset,
                    id: request.id,
                    requester: Some(requester.to_owned()),
                    reads: Some(felixd_core::node::READS),
                    owned_inputs: Vec::new(),
                    namespace: None,
                    outcome: Outcome::from(refusal),
                }];
            }
        }
    }
    trust::with_policy(trust_policy, || {
        decide_at(
            &policy_for(payload, copied, system_authorized),
            owners,
            offset,
            timestamp_micros,
            (publisher, payload),
            copiers,
            home,
        )
    })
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
