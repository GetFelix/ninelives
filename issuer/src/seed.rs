//! The control plane's bootstrap seed (formation.md, "The seed"):
//! the body `nl-form` sends to its own control plane's
//! `POST /internal/bootstrap/tenants/{t}/initialize`, built here so every
//! founding member gets the same bytes and no machine composes it.
//!
//! The field names are Felix 0.8.1's `BootstrapInitializeRequest`,
//! `IdpIssuerConfig`, `ClaimMappings`, `PolicyRule` and `GroupingRule`
//! (felix-controlplane-service, `api/bootstrap.rs`, `auth/idp_registry.rs`,
//! `auth/rbac/policy_store.rs`). The JSON is written by hand, in one fixed
//! order, from strings checked to need no escaping, so it is the same bytes
//! for the same registry and keys.

use std::fmt;
use std::fmt::Write as _;

use ninelives_join::felixtoken::{MACHINES_ACTION, MACHINES_ROLE, MachineIs, check_tenant};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::wire;

use crate::assertion::base64url;
use crate::entry::Founder;
use crate::service::{FELIXD_CORE_GROUP, Service};

/// How long an assertion may live by the tenant's rule, in seconds: the
/// issuer's own 60 (issuer.md, "Assertions").
pub const MAX_TOKEN_LIFETIME_SECONDS: u64 = 60;

/// The group whose members are tenant admins: the issuer's operators
/// (formation.md, "Operators' Felix access").
pub const OPERATORS_GROUP: &str = "operators";
/// The group felixd's assertions carry (issuer.md, "Assertions").
pub const FELIXD_GROUP: &str = "felixd";
/// The group a broker's assertions carry.
pub const BROKER_GROUP: &str = "broker";

/// felixd's node role, which `felixd init` gives its policies: felixd
/// names it `role:felixd.<namespace>.node`, and NineLives leaves
/// `FELIX_NAMESPACE` at felixd's `default` (felixd-contract.md).
pub const FELIXD_NODE_ROLE: &str = "role:felixd.default.node";
/// felixd's node role in `system`, for the core machines' felixd that runs
/// the system programs (0019).
pub const SYSTEM_NODE_ROLE: &str = "role:felixd.system.node";
/// felixd's admission role in `system`, for the same felixd: any of them may
/// hold admission's lease, and the one that does writes what admission
/// accepted. The two roles are felixd's to keep on two principals where
/// another machine's node might not be trusted with admission's rights; here
/// every node of `system` is a core machine that runs admission when its turn
/// comes, so one process would hold both credentials anyway.
pub const SYSTEM_ADMISSION_ROLE: &str = "role:felixd.system.admission";
/// The role the brokers' group is granted: `node.view` over `cluster:*`,
/// which a broker's credential needs for the catalog feeds (Felix's
/// control-plane.md, "Metadata API authorization"). Only the bootstrap can
/// write a cluster-scope rule ("Day 0"), so the seed does.
pub const BROKER_ROLE: &str = "role:ninelives.broker";
/// The operators' cluster role: `tenant.manage`, `node.view` and
/// `node.manage` over `cluster:*` (Felix's "Day 0"), beside tenant admin;
/// and `rbac.policy.manage` and `rbac.assignment.manage` over `cluster:*`,
/// so an operator can write a storage machine's node grant after formation
/// (`node.manage` over `node:<id>` and its grouping), which Felix 0.8.1
/// lets only a caller with both rights over a scope holding the node do
/// (formation.md, "A storage machine joined after formation"). Both reach
/// every cluster-scope rule, not only node grants; Felix has no narrower
/// right yet.
pub const OPERATOR_ROLE: &str = "role:ninelives.operator";
/// felixd's system service's own role here (`role:ninelives.<service>`).
/// It reads Felix's feed of revoked principals, so that admission stops the
/// programs of someone whose rights were taken away (felixd#394). felixd reads the
/// tenant's own feed under `rbac.view` where Felix has it. Felix 0.8.1 has the
/// cluster's feed only, under `node.view` over `cluster:*`, as the brokers on the same core
/// machines already hold it. A cluster has one tenant, so the cluster's feed
/// shows it nothing of anybody else's. Once a Felix with the tenant's feed is
/// in the image, this rule can go.
pub const FELIXD_SYSTEM_ROLE: &str = "role:ninelives.felixd-system";
/// The cluster-scope rules the seed writes, by role.
const CLUSTER_POLICIES: [(&str, &str); 7] = [
    (BROKER_ROLE, "node.view"),
    (FELIXD_SYSTEM_ROLE, "node.view"),
    (OPERATOR_ROLE, "tenant.manage"),
    (OPERATOR_ROLE, "node.view"),
    (OPERATOR_ROLE, "node.manage"),
    (OPERATOR_ROLE, "rbac.policy.manage"),
    (OPERATOR_ROLE, "rbac.assignment.manage"),
];

/// The namespace the system programs run in (0019).
const SYSTEM: &str = "system";
/// The namespace of the VMs' consoles, and of nothing else: Felix's right to
/// make a stream is over one stream or a whole namespace, so in [`SYSTEM`] a
/// machine that runs VMs could take the name of any program's stream.
const CONSOLES: &str = "system-consoles";
/// The namespace a service's rules are in.
fn namespace(service: Service) -> &'static str {
    match service {
        Service::VmConsole => CONSOLES,
        _ => SYSTEM,
    }
}
/// A thing's kind, its name in its [`namespace`], and what may be done with it.
type Rule = (&'static str, &'static str, &'static str);
/// The machine's own services, each a group of its own (issuer.md,
/// "Assertions"), granted `role:ninelives.<service>`. What each may do is all
/// it does: Felix gives no token to a principal with no rights, so these are
/// here and not left to an operator.
const SERVICES: [(Service, &[Rule]); 13] = [
    // credentials.md. It reads the tenant's rules too ([`build`]).
    (
        Service::Credentials,
        &[
            ("stream", "wl.admission.out", "stream.subscribe"),
            ("stream", "plg.credentials.says", "stream.publish"),
            ("stream", "plg.credentials.says", "stream.subscribe"),
            ("stream", "plg.credentials.ask", "stream.subscribe"),
            ("stream", "plg.credentials.answer", "stream.publish"),
            ("stream", "plg.credentials.out", "stream.publish"),
            ("cache", "credentials", "cache.read"),
            ("cache", "credentials", "cache.write"),
            // Which machine sees to a volume on a storage box, and the password
            // that box needs: what an ask for one is held against.
            (
                "cache",
                "views/vm-placement/desired/storage-box.volume.*",
                "cache.read",
            ),
            ("stream", "wl.vm-placement.out", "stream.subscribe"),
        ],
    ),
    (
        Service::Figures,
        &[("stream", "inputs.figures", "stream.publish")],
    ),
    (
        Service::Tunnel,
        &[
            ("stream", "inputs.tunnel", "stream.publish"),
            ("stream", "wl.tunnel.out", "stream.subscribe"),
            // The one entry of the view it takes its place in the output
            // from (tunnel.md, K7).
            ("cache", "views/tunnel/out/machines", "cache.read"),
        ],
    ),
    // A machine's drivers read what is wanted from vm-placement and say what
    // is there (vm-placement.md, "A machine's drivers"). Their claims are in
    // felixd's namespace, by felixd's own role for them ([`felixd_roles`]).
    (
        Service::VmQemu,
        &[
            (
                "cache",
                "views/vm-placement/desired/vm-qemu.*",
                "cache.read",
            ),
            ("stream", "wl.vm-placement.out", "stream.subscribe"),
            ("stream", "obs.vm-qemu", "stream.publish"),
        ],
    ),
    (
        Service::StorageLocal,
        &[
            (
                "cache",
                "views/vm-placement/desired/storage-local.*",
                "cache.read",
            ),
            ("stream", "wl.vm-placement.out", "stream.subscribe"),
            ("stream", "obs.storage-local", "stream.publish"),
            // Which image a disk is made from, and a link to read it
            // (vm-images.md). The answers are sealed to who asked.
            ("cache", "views/images/out/entry/*", "cache.read"),
            ("stream", "wl.images.out", "stream.subscribe"),
            ("stream", "plg.vm.images.links.read", "stream.publish"),
            ("stream", "plg.vm.images.links.reply", "stream.subscribe"),
            // The steps of a backup, whose driver is in the same program: it
            // opens the snapshots (vm-backup.md).
            ("cache", "views/vm-backup/desired/vm-backup.*", "cache.read"),
            ("stream", "wl.vm-backup.out", "stream.subscribe"),
            ("stream", "obs.vm-backup", "stream.publish"),
            // What a step asks its links to the bucket for, passed on.
            ("stream", "plg.vm-backup.links.ask", "stream.publish"),
            ("stream", "plg.vm-backup.links.reply", "stream.subscribe"),
        ],
    ),
    // What volume-copies wants of this machine's copies. It says what is there
    // and asks for a change of a record by the same stream, where
    // volume-copies goes by who wrote (storage-replicated.md).
    (
        Service::StorageReplicated,
        &[
            (
                "cache",
                "views/volume-copies/desired/storage-replicated.*",
                "cache.read",
            ),
            ("stream", "wl.volume-copies.out", "stream.subscribe"),
            ("stream", "obs.storage-replicated", "stream.publish"),
        ],
    ),
    // Volumes on storage boxes (storage-box.md). A box's password comes from
    // `nl-credentials` by an ask, as the bucket's key does for `nl-links`.
    (
        Service::StorageBox,
        &[
            (
                "cache",
                "views/vm-placement/desired/storage-box.*",
                "cache.read",
            ),
            ("stream", "wl.vm-placement.out", "stream.subscribe"),
            ("stream", "obs.storage-box", "stream.publish"),
            ("stream", "plg.credentials.ask", "stream.publish"),
            ("stream", "plg.credentials.answer", "stream.subscribe"),
            ("cache", "credentials/state/*", "cache.read"),
        ],
    ),
    // Which address each VM has, from what placed it and what gave it one.
    (
        Service::GuestDhcp,
        &[
            (
                "cache",
                "views/vm-placement/desired/vm-qemu.*",
                "cache.read",
            ),
            ("stream", "wl.vm-placement.out", "stream.subscribe"),
            // `*` is any run of bytes to a broker, and a dot is a dot: these
            // keys go on with `lease/` and `network/`.
            ("cache", "views/ipam/out/*", "cache.read"),
            ("stream", "wl.ipam.out", "stream.subscribe"),
            ("stream", "inputs.guest-dhcp", "stream.publish"),
        ],
    ),
    // Everything it does comes from felixd's own roles ([`SYSTEM_NODE_ROLE`],
    // [`SYSTEM_ADMISSION_ROLE`]), whose rules `felixd init` writes later. Until
    // then Felix would give it no token, each try would cost an assertion, and
    // the waits between them grow to an hour. This one read, which the node
    // role has too, gives it a token from the start, and a refresh brings the
    // rest within minutes of `felixd init`.
    (
        Service::FelixdSystem,
        &[("stream", "wl.admission.out", "stream.subscribe")],
    ),
    // vm-console.md, in a namespace of its own ([`CONSOLES`]). It makes its
    // VMs' streams. It can't delete one, so what is written of who was at a
    // console stays. What it reads and writes is its machine's alone, so the
    // rules for that come with the machine's token (`fx issuer make-token`).
    (Service::VmConsole, &[("stream", "*", "stream.create")]),
    // vm-images.md, "Who may read and write". It gets the bucket's key from
    // `nl-credentials` by an ask, whose answer is sealed to it. Which version
    // there is to ask for is under `state/`; the sealed values aren't. A
    // machine gets links for a backup's step by what the controllers' entries
    // say of the step, and of a volume that is made from a backup
    // (vm-backup.md, "Keys and credentials").
    (
        Service::Links,
        &[
            ("stream", "wl.admission.out", "stream.subscribe"),
            ("cache", "views/images/out/*", "cache.read"),
            ("stream", "wl.images.out", "stream.subscribe"),
            ("stream", "plg.vm.images.links.read", "stream.subscribe"),
            ("stream", "plg.vm.images.links.reply", "stream.publish"),
            ("stream", "plg.vm-backup.links.ask", "stream.subscribe"),
            ("stream", "plg.vm-backup.links.reply", "stream.publish"),
            (
                "cache",
                "views/vm-backup/desired/vm-backup.step.*",
                "cache.read",
            ),
            ("stream", "wl.vm-backup.out", "stream.subscribe"),
            (
                "cache",
                "views/vm-placement/desired/storage-local.volume.*",
                "cache.read",
            ),
            ("stream", "wl.vm-placement.out", "stream.subscribe"),
            ("stream", "plg.credentials.ask", "stream.publish"),
            ("stream", "plg.credentials.answer", "stream.subscribe"),
            ("cache", "credentials/state/*", "cache.read"),
        ],
    ),
    // It looks at how an app's programs do as a person who may look at
    // everything does, by felixd's own roles for that ([`felixd_roles`]).
    // This read, as above, gives it a token before those have rules.
    (
        Service::Apps,
        &[("stream", "wl.admission.out", "stream.subscribe")],
    ),
    // What owns the app-runner channel to each running app VM on a worker
    // (app-runner.md): publishes states, figures and rate-limited logs for its
    // VMs, and nothing else (R6).
    (
        Service::VmGuest,
        &[
            ("stream", "plg.vm.app.*.state", "stream.create"),
            ("stream", "plg.vm.app.*.state", "stream.publish"),
            ("stream", "plg.vm.app.*.log", "stream.create"),
            ("stream", "plg.vm.app.*.log", "stream.publish"),
        ],
    ),
];

/// The roles of felixd's own that a service is given beside its rules: a
/// driver those that `felixd init --grant-driver` writes the rules of, one for
/// each plugin it is the driver of, and `apps` those of a person who may look
/// at everything, in both namespaces that programs run in.
fn felixd_roles(service: Service) -> &'static [&'static str] {
    match service {
        Service::VmQemu => &["role:felixd.default.driver-vm-qemu"],
        Service::StorageLocal => &[
            "role:felixd.default.driver-storage-local",
            "role:felixd.default.driver-vm-backup",
        ],
        Service::StorageReplicated => &["role:felixd.default.driver-storage-replicated"],
        Service::StorageBox => &["role:felixd.default.driver-storage-box"],
        Service::Apps => &["role:felixd.system.viewer", "role:felixd.default.viewer"],
        _ => &[],
    }
}

/// One assertion key, as the seed's inline JWKS carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedKey {
    /// The key's id before base64url: the first 16 bytes of the SHA-256 of
    /// its SubjectPublicKeyInfo (issuer.md, "Assertions").
    pub kid: [u8; 16],
    /// Its P-256 SubjectPublicKeyInfo.
    pub spki: [u8; SPKI_LEN],
}

/// What the seed is made from.
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    /// The tenant's display name: the cluster id (`FELIX_RAFT_CLUSTER_ID`).
    pub display_name: &'a str,
    /// The tenant itself (`FELIX_AUTH_TENANT`), which its rules' objects name.
    pub tenant: &'a str,
    /// The cluster's issuer name, the assertions' `iss`.
    pub issuer: &'a str,
    /// The control plane's name, the assertions' `aud`.
    pub audience: &'a str,
    /// The assertion keys, active first.
    pub keys: &'a [SeedKey],
    /// The founding set, member 1 first.
    pub founders: &'a [Founder],
}

/// A seed that cannot be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedError {
    /// A string that would need escaping in JSON, or is empty.
    Value,
    /// No key, more than two, or one that is not an uncompressed P-256
    /// point.
    Keys,
    /// No founder.
    Founders,
    /// Longer than an Issued answer may carry.
    TooLong,
}

impl fmt::Display for SeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SeedError::Value => "a seed value that would need escaping",
            SeedError::Keys => "the seed's assertion keys are not one or two P-256 keys",
            SeedError::Founders => "the seed has no founding member",
            SeedError::TooLong => "the seed is longer than an Issued answer carries",
        })
    }
}

impl std::error::Error for SeedError {}

/// A JSON string's content that needs no escaping: printable ASCII with no
/// quote or backslash, and not empty.
fn plain(s: &str) -> Result<&str, SeedError> {
    let ok = !s.is_empty()
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\');
    ok.then_some(s).ok_or(SeedError::Value)
}

/// The P-256 point's x and y, from a SubjectPublicKeyInfo.
fn point(spki: &[u8; SPKI_LEN]) -> Option<(&[u8], &[u8])> {
    let rest = spki.strip_prefix(&SPKI_PREFIX)?.strip_prefix(&[4])?;
    rest.split_at_checked(32)
}

/// Builds the seed.
///
/// # Errors
///
/// [`SeedError`].
pub fn build(inputs: &Inputs<'_>) -> Result<Vec<u8>, SeedError> {
    if inputs.keys.is_empty() || inputs.keys.len() > 2 {
        return Err(SeedError::Keys);
    }
    if inputs.founders.is_empty() {
        return Err(SeedError::Founders);
    }
    let issuer = plain(inputs.issuer)?;
    let tenant = inputs.tenant;
    check_tenant(tenant).map_err(|_| SeedError::Value)?;
    let mut keys = Vec::with_capacity(inputs.keys.len());
    for k in inputs.keys {
        let (x, y) = point(&k.spki).ok_or(SeedError::Keys)?;
        keys.push(format!(
            r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}","kid":"{}","use":"sig","alg":"ES256"}}"#,
            base64url(x),
            base64url(y),
            base64url(&k.kid),
        ));
    }
    let group = |name: &str| format!("group:{issuer}#{name}");
    let mut policies: Vec<String> = CLUSTER_POLICIES
        .iter()
        .map(|(role, action)| {
            format!(r#"{{"subject":"{role}","object":"cluster:*","action":"{action}"}}"#)
        })
        .collect();
    let mut groupings = vec![
        (group(FELIXD_GROUP), FELIXD_NODE_ROLE.to_owned()),
        (group(BROKER_GROUP), BROKER_ROLE.to_owned()),
        (group(OPERATORS_GROUP), OPERATOR_ROLE.to_owned()),
        (group(FELIXD_CORE_GROUP), SYSTEM_NODE_ROLE.to_owned()),
        (
            group(Service::FelixdSystem.name()),
            SYSTEM_ADMISSION_ROLE.to_owned(),
        ),
    ];
    for (service, rules) in SERVICES {
        let role = format!("role:ninelives.{}", service.name());
        let namespace = namespace(service);
        for (thing, name, action) in rules {
            policies.push(format!(
                r#"{{"subject":"{role}","object":"{thing}:{tenant}/{namespace}/{name}","action":"{action}"}}"#
            ));
        }
        groupings.push((group(service.name()), role));
        for role in felixd_roles(service) {
            groupings.push((group(service.name()), (*role).to_owned()));
        }
    }
    policies.push(format!(
        r#"{{"subject":"role:ninelives.{}","object":"tenant:{tenant}","action":"rbac.view"}}"#,
        Service::Credentials.name(),
    ));
    for f in inputs.founders {
        let node = plain(&f.node)?;
        if !wire::valid_node_id(node) {
            return Err(SeedError::Value);
        }
        let role = format!("role:node-{node}");
        policies.push(format!(
            r#"{{"subject":"{role}","object":"node:{node}","action":"node.manage"}}"#
        ));
        policies.push(format!(
            r#"{{"subject":"{MACHINES_ROLE}","object":"{}","action":"{MACHINES_ACTION}"}}"#,
            MachineIs::Core.object(tenant, node),
        ));
        groupings.push((group(&format!("node-{node}")), role));
    }
    let groupings: Vec<String> = groupings
        .iter()
        .map(|(user, role)| format!(r#"{{"user":"{user}","role":"{role}"}}"#))
        .collect();

    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = write!(
        out,
        concat!(
            r#"{{"display_name":"{display}","#,
            r#""idp_issuers":[{{"issuer":"{issuer}","audiences":["{audience}"],"#,
            r#""jwks":{{"keys":[{keys}]}},"single_use_jti":true,"#,
            r#""max_token_lifetime_seconds":{lifetime},"#,
            r#""claim_mappings":{{"subject_claim":"sub","groups_claim":"groups"}}}}],"#,
            r#""initial_admin_principals":["{admins}"],"#,
            r#""policies":[{policies}],"#,
            r#""groupings":[{groupings}]}}"#,
        ),
        display = plain(inputs.display_name)?,
        issuer = issuer,
        audience = plain(inputs.audience)?,
        keys = keys.join(","),
        lifetime = MAX_TOKEN_LIFETIME_SECONDS,
        admins = group(OPERATORS_GROUP),
        policies = policies.join(","),
        groupings = groupings.join(","),
    );
    let out = out.into_bytes();
    if !wire::valid_seed(&out) {
        return Err(SeedError::TooLong);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
