//! Which of the config's services run on this machine, this boot (init.md,
//! "Services and their phases"): those for its role, and the join only on
//! first boot, which is when `$DATA/join/role` does not exist. Phase 0 runs
//! in early boot, not here.
//!
//! It also checks the values the join wrote to `$DATA/join/env` (J8, I12).
//!
//! Pure: the boot reads the files and passes what it found.

use std::collections::BTreeMap;

use crate::config::{Config, Role, Service};
use crate::launch;
use crate::phases::{self, Spec};
use crate::provisioning;
use crate::ptp;

/// The most `$DATA/join/role` may hold (init.md, the failure table).
pub(crate) const ROLE_FILE_MAX: usize = 4096;

/// Where this boot's role came from: `$DATA/join/role`, or the image's
/// config on a machine that fixes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoleFile {
    /// No file: the join has not succeeded yet, so this is a first boot.
    Absent,
    /// A file, and the role in it or why it is not one.
    Read(Result<Role, &'static str>),
    /// `machine.role`: the image fixes the role, there is no join, and
    /// `$DATA/join/role` is never read.
    Fixed(Role),
}

/// The role a boot with the data partition runs: the config's fixed one,
/// without reading the file, or what `read` finds at `$DATA/join/role`.
pub(crate) fn role(config: Option<&Config>, read: impl FnOnce() -> RoleFile) -> RoleFile {
    match config.and_then(|c| c.machine.role) {
        Some(fixed) => RoleFile::Fixed(fixed),
        None => read(),
    }
}

/// The role the join wrote: its name, printable ASCII, with at most one
/// newline after it. Anything else is refused whole, and so is a role the
/// join never gives (`issuer`), which only the image's config can fix.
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
        .filter(|r| r.joined())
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
///   is recorded and the machine is `degraded`;
/// - a machine whose image fixes its role: every service for that role,
///   from the start, and no join (`init check` refuses one there).
pub(crate) fn services(config: &'static Config, file: RoleFile) -> (Vec<Spec>, phases::Role) {
    if let RoleFile::Fixed(fixed) = file {
        let specs = config
            .services
            .iter()
            .filter(|s| s.phase > 0 && !s.first_boot && s.roles.contains(&fixed))
            .map(|s| spec(config, s))
            .collect();
        return (specs, phases::Role::Settled);
    }
    let join = config.services.iter().find(|s| s.first_boot);
    let gated = config.services.iter().any(|s| s.role_gated());
    let role = match (file, join) {
        (RoleFile::Absent, Some(j)) => phases::Role::AfterJoin(j.phase),
        // `init check` refuses a role-gated service with no join to read
        // the role from, so this is a config it would not pass.
        (RoleFile::Absent, None) if gated => phases::Role::Missing("no join to write the role"),
        (RoleFile::Absent, None) | (RoleFile::Read(Ok(_)), _) => phases::Role::Settled,
        (RoleFile::Read(Err(why)), _) => phases::Role::Missing(why),
        (RoleFile::Fixed(_), _) => phases::Role::Settled,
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
        .map(|s| spec(config, s))
        .collect();
    (specs, role)
}

/// The services that run without the data partition (init.md, the failure
/// table): the firewall, the clock and the network, none of which needs the
/// role. Not every service that holds a capability: net-bridge runs on a
/// joined worker only.
const WITHOUT_DATA: [&str; 3] = ["firewall", "time", "network"];

/// Without the data partition only the firewall, time and network services
/// run (init.md, the failure table): from phase 1 up, time and network.
/// Neither needs the role, which lives on that partition.
pub(crate) fn without_data(config: &'static Config) -> Vec<Spec> {
    config
        .services
        .iter()
        .filter(|s| s.phase > 0)
        .filter(|s| WITHOUT_DATA.contains(&s.name.as_str()))
        .map(|s| spec(config, s))
        .collect()
}

/// This boot's services, with `data` the role file when the data partition
/// is mounted. A service with a `join_env` list is among them; it waits for
/// `$DATA/join/env` in `phases`. Without the hypervisor's `clock`, the
/// service that needs it (`ptp`) is not.
pub(crate) fn this_boot(
    config: &'static Config,
    data: Option<RoleFile>,
    clock: bool,
) -> (Vec<Spec>, phases::Role) {
    let (mut specs, role) = match data {
        Some(file) => services(config, file),
        None => (without_data(config), phases::Role::Settled),
    };
    if !clock {
        specs.retain(|spec| {
            !config
                .services
                .iter()
                .any(|s| s.name == spec.name && ptp::needs(s))
        });
    }
    (specs, role)
}

/// The most `$DATA/join/env` may hold (init.md, the failure table).
pub(crate) const ENV_FILE_MAX: usize = 4096;

/// The values the join wrote, by name.
pub(crate) type JoinEnv = BTreeMap<String, String>;

/// Variables glibc acts on even for a setuid program; never taken from the
/// join, even where a config lists one (`init check` refuses that too).
fn glibc_trusts(name: &str) -> bool {
    name.starts_with("LD_") || name == "GLIBC_TUNABLES"
}

/// Checks the join's `$DATA/join/env`, `None` where there is none, for a
/// boot whose role is `role`, if it has one. The file is `NAME=value`
/// lines, each ending in a newline, and is refused whole (I12) when:
///
/// - it is larger than `ENV_FILE_MAX`;
/// - a line is not `NAME=value`, or the last has no newline;
/// - a name is not in any service's `join_env`, is one glibc trusts, or
///   comes twice;
/// - a value is not printable ASCII under 1 KiB;
/// - a service that runs on this role lists a name the file does not give.
///
/// A name another role's service lists may be in the file, unused.
pub(crate) fn parse_env(
    config: &Config,
    role: Option<Role>,
    bytes: Option<&[u8]>,
) -> Result<JoinEnv, &'static str> {
    let mut env = JoinEnv::new();
    if let Some(bytes) = bytes {
        if bytes.len() > ENV_FILE_MAX {
            return Err("join env too large");
        }
        let lines = match bytes.strip_suffix(b"\n") {
            Some(body) => body.split(|b| *b == b'\n').collect(),
            None if bytes.is_empty() => Vec::new(),
            None => return Err("join env does not end in a newline"),
        };
        for line in lines {
            let mut parts = line.splitn(2, |b| *b == b'=');
            let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
                return Err("join env line is not NAME=value");
            };
            let name =
                std::str::from_utf8(name).map_err(|_| "join env names an unknown variable")?;
            if glibc_trusts(name) {
                return Err("join env names a variable glibc trusts");
            }
            if !config
                .services
                .iter()
                .any(|s| s.join_env.iter().any(|n| n == name))
            {
                return Err("join env names an unknown variable");
            }
            let value = std::str::from_utf8(value)
                .ok()
                .filter(|v| launch::valid_value(v))
                .ok_or("join env value is not printable ASCII under 1 KiB")?;
            if env.insert(name.to_owned(), value.to_owned()).is_some() {
                return Err("join env names a variable twice");
            }
        }
    }
    let needed = config
        .services
        .iter()
        .filter(|s| s.phase > 0 && !s.first_boot)
        .filter(|s| !s.role_gated() || role.is_some_and(|r| s.roles.contains(&r)))
        .flat_map(|s| s.join_env.iter());
    for name in needed {
        if !env.contains_key(name) {
            return Err(if bytes.is_none() {
                "join wrote no env"
            } else {
                "join env lacks a value a service needs"
            });
        }
    }
    Ok(env)
}

fn spec(config: &'static Config, s: &'static Service) -> Spec {
    Spec {
        name: s.name.as_str(),
        phase: s.phase,
        kind: s.kind,
        stop_timeout_s: s.stop_timeout_s,
        run_timeout_s: s.run_timeout_s,
        roles: &s.roles,
        join_env: !s.join_env.is_empty(),
        reboot_on_loss: s.reboot_on_loss,
        children: s.children.is_some(),
        holds_certificate: s.renews.is_some()
            || config
                .services
                .iter()
                .any(|t| t.renews.as_deref() == Some(s.name.as_str())),
        restart_fifo: s.restart_family(),
        first_boot: s.first_boot,
        // A `config_partition` service's block, under the header of the
        // partition it holds; `init check` holds its label to one with a
        // header.
        provisions: s
            .config_partition
            .as_ref()
            .and(s.state_dir.as_deref())
            .zip(s.config_label().and_then(provisioning::header))
            .map(|(dir, header)| provisioning::Provisions { dir, header }),
    }
}

#[cfg(test)]
mod tests;
