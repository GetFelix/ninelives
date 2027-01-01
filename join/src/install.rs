//! Step 9 of a run (join.md, "Order of a run"): from the saved answer,
//! write every credential file, a founding core member's bootstrap seed,
//! the roots in `trust/`, the client CA bundle and `join/env`.
//!
//! A fresh run and a resumed one take the same path: [`load`] reads what
//! step 8 saved under `join/pending/`, and [`install`] writes the files.
//! Every check comes before the first write, and every file is written
//! whole by [`Data::write`], so running this again after a crash at any
//! point gives the same files.
//!
//! The saved answer passed every step 8 check before it was saved, in a
//! directory only the join can write, so it is not checked again in full:
//! its validity times and the issuer's clock would no longer hold on a
//! later boot, and the config holding the root pins may already be zero.
//! What the files depend on is checked again: the kinds are the role's,
//! each key is the one in its certificate, and the env lines are well
//! formed.

use crate::answer::kinds_for;
use crate::der;
use crate::keys::{self, KEYS_FILE_MAX, KeySet, SPKI_LEN};
use crate::pem;
use crate::state::{
    CLIENT_CA, CREDENTIALS, Data, ENV, ISSUED, ISSUER_ROOT, ISSUERS, KEYS, MODE_CREDENTIAL,
    MODE_SHARED, MODE_TRUST, Reason, Role, Stop, TRUST, classify,
};
use crate::wire::{self, Issued, Kind, MAX_FRAME, Message};

/// The most `join/pending/issued` may hold: one frame and its length.
const ISSUED_MAX: usize = MAX_FRAME + 4;
/// The most `join/pending/issuer-root` may hold. A P-256 root is well under
/// 1 KiB.
const ROOT_MAX: usize = 4096;
/// The most the join's own env lines can be: four lines of a name and a
/// value of at most 1023 bytes.
const ISSUERS_MAX: usize = 4 * (64 + 1 + 1023 + 1);
/// Where a founding core member's bootstrap seed goes (formation.md): in
/// `nl-form`'s credential directory, at the certificates' mode, so only
/// `nl-form`, which sends it, reads it.
pub const SEED: &str = crate::formation::SEED;
/// Where a broker's lease keys go: in its credential directory, at the
/// certificates' mode, for `FELIX_LEASE_TOKEN_KEY_FILE`.
pub const LEASE_KEYS: &str = "credentials/broker/lease-keys";
/// The most an installed key file may hold.
const KEY_FILE_MAX: usize = 4096;

/// Where a kind's files go: the service's directory under `credentials/`,
/// and the stem of its `.pem` and `.key` (join.md, "Certificates per role").
#[must_use]
pub fn place(kind: Kind) -> (&'static str, &'static str) {
    match kind {
        Kind::FelixdClient => ("felixd", "client"),
        Kind::BrokerTls => ("broker", "tls"),
        Kind::BrokerInternal => ("broker", "internal"),
        Kind::BrokerControlPlaneClient => ("broker", "cp-client"),
        Kind::ControlPlaneApi => ("control-plane", "api"),
        Kind::ControlPlaneRaft => ("control-plane", "raft"),
        Kind::StoragePeer => ("storage-replicated", "peer"),
        Kind::Credentials => ("credentials", "core"),
        Kind::CredentialsClient => ("credentials", "client"),
        Kind::FiguresClient => ("figures", "client"),
        Kind::TunnelClient => ("tunnel", "client"),
        Kind::VmQemuClient => ("vm-qemu", "client"),
        Kind::StorageLocalClient => ("storage-local", "client"),
        Kind::GuestDhcpClient => ("guest-dhcp", "client"),
        Kind::FelixdSystemClient => ("felixd-system", "client"),
        Kind::VmConsoleClient => ("vm-console", "client"),
        Kind::LinksClient => ("links", "client"),
        Kind::AppsClient => ("apps", "client"),
        Kind::StorageReplicatedClient => ("storage-replicated", "client"),
        Kind::StorageBoxClient => ("storage-box", "client"),
        Kind::VmGuestClient => ("vm-guest", "client"),
    }
}

/// The path of one of a kind's files; `ext` is `pem` or `key`.
#[must_use]
pub fn path(kind: Kind, ext: &str) -> String {
    let (service, stem) = place(kind);
    format!("{CREDENTIALS}/{service}/{stem}.{ext}")
}

/// What step 8 saved.
#[derive(Debug)]
pub struct Saved {
    /// The issuer's answer.
    pub issued: Box<Issued>,
    /// The issuer root the connection was pinned to, DER.
    pub issuer_root: Vec<u8>,
    /// The join's own `join/env` lines (`exchange::issuer_lines`); empty
    /// for a run saved before they were.
    pub issuers: Vec<(String, String)>,
    /// The keys, or `None` once step 10 removed them, which means every
    /// key is already installed.
    pub keys: Option<KeySet>,
}

/// Reads what step 8 saved.
///
/// # Errors
///
/// - [`Stop::Permanent`] with [`Reason::SavedAnswer`]: `issued` is not one
///   frame holding an Issued, or the issuer root is missing or too long.
/// - [`Stop::Permanent`] with [`Reason::SavedKeys`]: the keys file does
///   not read.
/// - Any filesystem error, sorted by [`classify`].
pub fn load(data: &impl Data) -> Result<Saved, Stop> {
    let frame = data.read(ISSUED, ISSUED_MAX).map_err(|e| classify(&e))?;
    let mut rest = frame.as_slice();
    let body = wire::read_frame(&mut rest).map_err(|_| saved_answer())?;
    if !rest.is_empty() {
        return Err(saved_answer());
    }
    let Ok(Message::Issued(issued)) = Message::decode(&body) else {
        return Err(saved_answer());
    };

    if !data.exists(ISSUER_ROOT).map_err(|e| classify(&e))? {
        return Err(saved_answer());
    }
    let issuer_root = data
        .read(ISSUER_ROOT, ROOT_MAX)
        .map_err(|e| classify(&e))?
        .to_vec();

    let issuers = if data.exists(ISSUERS).map_err(|e| classify(&e))? {
        let bytes = data.read(ISSUERS, ISSUERS_MAX).map_err(|e| classify(&e))?;
        parse_issuers(&bytes).ok_or_else(saved_answer)?
    } else {
        Vec::new()
    };

    let keys = if data.exists(KEYS).map_err(|e| classify(&e))? {
        let bytes = data.read(KEYS, KEYS_FILE_MAX).map_err(|e| classify(&e))?;
        Some(KeySet::decode(&bytes).map_err(|_| Stop::Permanent(Reason::SavedKeys))?)
    } else {
        None
    };
    Ok(Saved {
        issued,
        issuer_root,
        issuers,
        keys,
    })
}

/// Step 9: writes each kind's key (while the saved keys are there) and
/// certificate chain, the four roots, then `join/env`. Gives the role, for
/// step 12.
///
/// # Errors
///
/// - [`Stop::Permanent`] with [`Reason::SavedAnswer`]: the certificates are
///   not the role's kinds, one does not parse, or an env line is not well
///   formed.
/// - [`Stop::Permanent`] with [`Reason::SavedKeys`]: the saved keys are not
///   the ones in the certificates.
/// - [`Stop::Permanent`] with [`Reason::InstalledKeys`]: the saved keys are
///   gone and an installed key is missing or not the one in its
///   certificate.
/// - Any filesystem error, sorted by [`classify`]: a missing directory of
///   felixd, the broker or the control plane, which the init makes from the
///   image, is permanent. One of a service that an image may be without
///   (`kept`) means that nothing would use the certificate, so it
///   isn't written.
pub fn install(data: &impl Data, saved: &Saved) -> Result<Role, Stop> {
    let issued = &saved.issued;
    let kinds: Vec<Kind> = issued.certs.iter().map(|c| c.kind).collect();
    if kinds != kinds_for(issued.role) {
        return Err(saved_answer());
    }
    if let Some(keys) = &saved.keys
        && keys.kinds() != kinds
    {
        return Err(Stop::Permanent(Reason::SavedKeys));
    }
    if issued
        .env
        .iter()
        .any(|(name, value)| !wire::valid_env_name(name) || !wire::valid_env_value(value))
    {
        return Err(saved_answer());
    }
    // Only a core machine runs the control plane the seed is for.
    if issued
        .seed
        .as_deref()
        .is_some_and(|seed| issued.role != Role::Core || !wire::valid_seed(seed))
    {
        return Err(saved_answer());
    }

    // Every machine with a broker holds them, and no other.
    if issued.lease_keys.is_some() != kinds.contains(&Kind::BrokerTls) {
        return Err(saved_answer());
    }

    let mut certs = Vec::with_capacity(issued.certs.len());
    for cert in &issued.certs {
        if kept(data, cert.kind)? {
            certs.push(cert);
        }
    }

    // Every key is matched to its certificate before anything is written.
    for cert in &certs {
        let leaf = der::parse(&cert.leaf).map_err(|_| saved_answer())?;
        match &saved.keys {
            Some(keys) => {
                let key = keys
                    .keys()
                    .iter()
                    .find(|k| k.kind() == cert.kind)
                    .ok_or(Stop::Permanent(Reason::SavedKeys))?;
                if key.spki().as_slice() != leaf.spki {
                    return Err(Stop::Permanent(Reason::SavedKeys));
                }
            }
            None => {
                if installed_spki(data, cert.kind)?.as_slice() != leaf.spki {
                    return Err(Stop::Permanent(Reason::InstalledKeys));
                }
            }
        }
    }

    for cert in certs {
        if let Some(keys) = &saved.keys
            && let Some(key) = keys.keys().iter().find(|k| k.kind() == cert.kind)
        {
            // Fixed capacity, so no copy of the key is left in a buffer
            // that grew.
            let mut text =
                zeroize::Zeroizing::new(Vec::with_capacity(pem::capacity(key.pkcs8().len())));
            pem::push(&mut text, pem::PRIVATE_KEY, key.pkcs8());
            data.write(&path(cert.kind, "key"), &text, MODE_CREDENTIAL)
                .map_err(|e| classify(&e))?;
        }
        // The leaf, then its intermediate: bundles hold roots only (0008).
        let mut chain = Vec::new();
        pem::push(&mut chain, pem::CERTIFICATE, &cert.leaf);
        pem::push(&mut chain, pem::CERTIFICATE, &cert.intermediate);
        data.write(&path(cert.kind, "pem"), &chain, MODE_CREDENTIAL)
            .map_err(|e| classify(&e))?;
    }
    if let Some(seed) = &issued.seed {
        data.write(SEED, seed, MODE_CREDENTIAL)
            .map_err(|e| classify(&e))?;
    }
    if let Some(keys) = &issued.lease_keys {
        data.write(LEASE_KEYS, &keys.file(), MODE_CREDENTIAL)
            .map_err(|e| classify(&e))?;
    }

    for (name, root) in [
        ("issuer", &saved.issuer_root),
        ("cluster", &issued.cluster_root),
        ("internal", &issued.internal_root),
        ("raft", &issued.raft_root),
        ("storage", &issued.storage_root),
        ("credentials", &issued.credentials_root),
    ] {
        let mut text = Vec::new();
        pem::push(&mut text, pem::CERTIFICATE, root);
        data.write(&format!("{TRUST}/{name}.pem"), &text, MODE_TRUST)
            .map_err(|e| classify(&e))?;
    }
    data.write(CLIENT_CA, &client_ca(issued), MODE_TRUST)
        .map_err(|e| classify(&e))?;

    let mut env = String::new();
    for (name, value) in issued.env.iter().chain(&saved.issuers) {
        env.push_str(name);
        env.push('=');
        env.push_str(value);
        env.push('\n');
    }
    data.write(ENV, env.as_bytes(), MODE_SHARED)
        .map_err(|e| classify(&e))?;
    Ok(issued.role)
}

/// `trust/client-ca.pem`: the cluster root, then the People root when the
/// answer carries one. An answer from an issuer provisioned before the
/// People root gives the cluster root alone, so people and operators reach
/// no listener on this machine until it joins again (join.md, J5). The
/// People root goes in this file and no other.
#[must_use]
pub fn client_ca(issued: &Issued) -> Vec<u8> {
    let mut text = Vec::new();
    pem::push(&mut text, pem::CERTIFICATE, &issued.cluster_root);
    if let Some(people) = &issued.people_root {
        pem::push(&mut text, pem::CERTIFICATE, people);
    }
    text
}

/// The join's own env lines: each `NAME=value`, a name the join fills
/// (`answer::JOIN_OWN_ENV`, or the bootstrap listener's default, `on`, in
/// place of the answer's), at most once, with a value `join/env` takes.
fn parse_issuers(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split_terminator('\n') {
        let (name, value) = line.split_once('=')?;
        let default = name == crate::answer::BOOTSTRAP_LISTENER_ENV
            && value == crate::answer::BOOTSTRAP_LISTENER_ON;
        if !(crate::answer::JOIN_OWN_ENV.contains(&name) || default)
            || !wire::valid_env_value(value)
            || out.iter().any(|(n, _)| n == name)
        {
            return None;
        }
        out.push((name.to_owned(), value.to_owned()));
    }
    if !text.is_empty() && !text.ends_with('\n') {
        return None;
    }
    Some(out)
}

/// Whether the image runs the service that `kind` is for. It always runs
/// felixd, the broker and the control plane on the roles that have them.
fn kept(data: &impl Data, kind: Kind) -> Result<bool, Stop> {
    match kind {
        Kind::FelixdClient
        | Kind::BrokerTls
        | Kind::BrokerInternal
        | Kind::BrokerControlPlaneClient
        | Kind::ControlPlaneApi
        | Kind::ControlPlaneRaft => Ok(true),
        Kind::StoragePeer
        | Kind::Credentials
        | Kind::CredentialsClient
        | Kind::FiguresClient
        | Kind::TunnelClient
        | Kind::VmQemuClient
        | Kind::StorageLocalClient
        | Kind::GuestDhcpClient
        | Kind::FelixdSystemClient
        | Kind::VmConsoleClient
        | Kind::LinksClient
        | Kind::AppsClient
        | Kind::StorageReplicatedClient
        | Kind::StorageBoxClient
        | Kind::VmGuestClient => {
            let (service, _) = place(kind);
            data.exists(&format!("{CREDENTIALS}/{service}"))
                .map_err(|e| classify(&e))
        }
    }
}

/// The public key in a key file an earlier run installed.
fn installed_spki(data: &impl Data, kind: Kind) -> Result<[u8; SPKI_LEN], Stop> {
    let file = path(kind, "key");
    if !data.exists(&file).map_err(|e| classify(&e))? {
        return Err(Stop::Permanent(Reason::InstalledKeys));
    }
    let text = data.read(&file, KEY_FILE_MAX).map_err(|e| classify(&e))?;
    let pkcs8 =
        pem::decode(pem::PRIVATE_KEY, &text).ok_or(Stop::Permanent(Reason::InstalledKeys))?;
    keys::spki_of_pkcs8(&pkcs8).map_err(|_| Stop::Permanent(Reason::InstalledKeys))
}

fn saved_answer() -> Stop {
    Stop::Permanent(Reason::SavedAnswer)
}

#[cfg(test)]
mod tests;
