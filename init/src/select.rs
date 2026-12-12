//! Which of the config's services run on this machine, this boot (init.md,
//! "Services and their phases"): those for its role, and the join only on
//! first boot, which is when `$DATA/join/role` does not exist. Phase 0 runs
//! in early boot, not here.
//!
//! Pure: the boot reads the role file and passes what it found.

use crate::config::{self, Config, Role, Service};
use crate::phases::{self, Spec};

/// The most `$DATA/join/role` may hold (init.md, the failure table).
pub(crate) const ROLE_FILE_MAX: usize = 4096;

/// What the boot found at `$DATA/join/role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoleFile {
    /// No file: the join has not succeeded yet, so this is a first boot.
    Absent,
    /// A file, and the role in it or why it is not one.
    Read(Result<Role, &'static str>),
}

/// The role the join wrote: its name, printable ASCII, with at most one
/// newline after it. Anything else is refused whole.
pub(crate) fn parse_role(bytes: &[u8]) -> Result<Role, &'static str> {
    if bytes.len() > ROLE_FILE_MAX {
        return Err("role file too large");
    }
    let name = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if !name.iter().all(u8::is_ascii_graphic) {
        return Err("role file not printable");
    }
    std::str::from_utf8(name)
        .ok()
        .and_then(Role::from_name)
        .ok_or("unknown role")
}

/// This boot's services from phase 1 up, and where the role stands for
/// them (I24):
///
/// - first boot: the join and every other service; the role-gated ones wait
///   for the role, which is read once the join exits 0;
/// - a later boot with a valid role: every service for that role, not the
///   join;
/// - a later boot with an invalid role: no role-gated service and not the
///   join, which never runs again once it has written the file; the reason
///   is recorded and the machine is `degraded`.
pub(crate) fn services(config: &'static Config, file: RoleFile) -> (Vec<Spec>, phases::Role) {
    let join = config.services.iter().find(|s| s.first_boot);
    let gated = config.services.iter().any(|s| s.role_gated());
    let role = match (file, join) {
        (RoleFile::Absent, Some(j)) => phases::Role::AfterJoin(j.phase),
        // `init check` refuses a role-gated service with no join to read
        // the role from, so this is a config it would not pass.
        (RoleFile::Absent, None) if gated => phases::Role::Missing("no join to write the role"),
        (RoleFile::Absent, None) | (RoleFile::Read(Ok(_)), _) => phases::Role::Settled,
        (RoleFile::Read(Err(why)), _) => phases::Role::Missing(why),
    };
    let specs = config
        .services
        .iter()
        .filter(|s| s.phase > 0)
        .filter(|s| !s.first_boot || file == RoleFile::Absent)
        .filter(|s| {
            !s.role_gated()
                || match (file, role) {
                    (_, phases::Role::AfterJoin(_)) => true,
                    (RoleFile::Read(Ok(r)), _) => s.roles.contains(&r),
                    _ => false,
                }
        })
        .map(spec)
        .collect();
    (specs, role)
}

/// Without the data partition only the firewall, time and network services
/// run (init.md, the failure table): from phase 1 up, time and network.
/// Neither needs the role, which lives on that partition.
pub(crate) fn without_data(config: &'static Config) -> Vec<Spec> {
    config
        .services
        .iter()
        .filter(|s| s.phase > 0)
        .filter(|s| {
            config::CAPABILITIES
                .iter()
                .any(|(name, ..)| *name == s.name)
        })
        .map(spec)
        .collect()
}

/// This boot's services, with `data` the role file when the data partition
/// is mounted, and the names of those held back because nothing reads
/// `$DATA/join/env` yet (#48): a service with a `join_env` list cannot be
/// started without its values.
pub(crate) fn this_boot(
    config: &'static Config,
    data: Option<RoleFile>,
) -> (Vec<Spec>, phases::Role, Vec<&'static str>) {
    let (mut specs, role) = match data {
        Some(file) => services(config, file),
        None => (without_data(config), phases::Role::Settled),
    };
    let mut held = Vec::new();
    specs.retain(|spec| {
        let needs = config
            .services
            .iter()
            .any(|s| s.name == spec.name && !s.join_env.is_empty());
        if needs {
            held.push(spec.name);
        }
        !needs
    });
    (specs, role, held)
}

fn spec(s: &'static Service) -> Spec {
    Spec {
        name: s.name.as_str(),
        phase: s.phase,
        kind: s.kind,
        stop_timeout_s: s.stop_timeout_s,
        run_timeout_s: s.run_timeout_s,
        roles: &s.roles,
    }
}

#[cfg(test)]
mod tests;
