//! The image's users and groups against the init's config (image.md,
//! "Checks": only allowed users and groups). `init check <init.toml>
//! <passwd> <group>` reads `/etc/passwd` and `/etc/group` from the sealed
//! root beside the config, so the numbers PID 1 hands each service are the
//! ones the image names, and the image names no account that nothing runs
//! as.
//!
//! The files are the ones `scripts/image_stage.py` writes from
//! `images/users.toml`, and `scripts/check_image.py` holds them to it.
//! Parsing is strict about that form: a line in any other shape is a
//! problem, not something to skip.
//!
//! Pure: no file or system access here. `cli` reads the files.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{Config, Problems};
use crate::privilege::{INSPECT_GID, STOP_GID};

/// Each file is a few hundred bytes; the cap bounds what is read.
pub(crate) const MAX_BYTES: usize = 64 * 1024;

/// The accounts every image has whatever its services: `root` names the
/// owner of the files, `init` is PID 1 after the drop, and the two fixed
/// groups are the request FIFO's and `/proc`'s.
const ROOT: &str = "root";
const INIT: &str = "init";
const STOP: &str = "nl-stop";
const INSPECT: &str = "nl-inspect";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct User {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) name: String,
    pub(crate) gid: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Accounts {
    pub(crate) users: Vec<User>,
    pub(crate) groups: Vec<Group>,
}

impl Accounts {
    fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }
    fn group(&self, gid: u32) -> Option<&Group> {
        self.groups.iter().find(|g| g.gid == gid)
    }
    fn group_named(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.name == name)
    }
}

/// Parses both files. `Ok` only when every line of both is in the form the
/// image build writes and no name or number appears twice.
pub(crate) fn parse(passwd: &[u8], group: &[u8]) -> Result<Accounts, Problems> {
    let mut p = Problems::default();
    let mut a = Accounts::default();
    for (n, fields) in lines("passwd", passwd, 7, &mut p) {
        let at = format!("passwd line {n}");
        let (Some(name), Some(uid), Some(gid)) = (
            name(&at, fields.first(), &mut p),
            number(&at, "uid", fields.get(2), &mut p),
            number(&at, "gid", fields.get(3), &mut p),
        ) else {
            continue;
        };
        if fields.get(1) != Some(&"x") {
            p.add(&at, "the password field must be x");
        }
        a.users.push(User { name, uid, gid });
    }
    for (n, fields) in lines("group", group, 4, &mut p) {
        let at = format!("group line {n}");
        let (Some(name), Some(gid)) = (
            name(&at, fields.first(), &mut p),
            number(&at, "gid", fields.get(2), &mut p),
        ) else {
            continue;
        };
        if fields.get(1) != Some(&"x") {
            p.add(&at, "the password field must be x");
        }
        // The init sets no supplementary groups, so a member listed here
        // would be in a group the config never gives it.
        if fields.get(3).is_some_and(|m| !m.is_empty()) {
            p.add(&at, "must list no members");
        }
        a.groups.push(Group { name, gid });
    }
    once(
        "passwd",
        a.users.iter().map(|u| (u.name.as_str(), u.uid)),
        "uid",
        &mut p,
    );
    once(
        "group",
        a.groups.iter().map(|g| (g.name.as_str(), g.gid)),
        "gid",
        &mut p,
    );
    if p.0.is_empty() { Ok(a) } else { Err(p) }
}

/// The lines of one file, numbered from 1, split on `:`, each with exactly
/// `fields` fields. A file that is not UTF-8, too big or not ending in a
/// newline gives none.
fn lines<'a>(
    file: &str,
    bytes: &'a [u8],
    fields: usize,
    p: &mut Problems,
) -> Vec<(usize, Vec<&'a str>)> {
    if bytes.len() > MAX_BYTES {
        p.add(file, format!("larger than {MAX_BYTES} bytes"));
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        p.add(file, "not UTF-8");
        return Vec::new();
    };
    let Some(body) = text.strip_suffix('\n') else {
        if !text.is_empty() {
            p.add(file, "must end with a newline");
        }
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, line) in body.split('\n').enumerate() {
        let n = i.saturating_add(1);
        let split: Vec<&str> = line.split(':').collect();
        if split.len() != fields {
            p.add(
                &format!("{file} line {n}"),
                format!("must have {fields} fields separated by :"),
            );
            continue;
        }
        out.push((n, split));
    }
    out
}

/// A user or group name as `images/users.toml` gives them: lower-case
/// letters, digits and `-`, starting with a letter, at most 32 bytes.
fn name(at: &str, field: Option<&&str>, p: &mut Problems) -> Option<String> {
    let s = field.copied().unwrap_or_default();
    let plain = s.len() <= 32
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if plain {
        Some(s.to_owned())
    } else {
        p.add(at, format!("name {s:?} is not a plain name"));
        None
    }
}

/// A uid or gid in decimal, as the build writes it: no sign, no leading
/// zero, at most 4294967294 (-1 means "unchanged" to the kernel).
fn number(at: &str, what: &str, field: Option<&&str>, p: &mut Problems) -> Option<u32> {
    let s = field.copied().unwrap_or_default();
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let canonical = digits && (s == "0" || !s.starts_with('0'));
    match s.parse::<u32>() {
        Ok(n) if canonical && n != u32::MAX => Some(n),
        _ => {
            p.add(at, format!("{what} {s:?} is not a number"));
            None
        }
    }
}

/// No name and no number appears twice in one file.
fn once<'a>(
    file: &str,
    entries: impl Iterator<Item = (&'a str, u32)>,
    what: &str,
    p: &mut Problems,
) {
    let mut names = BTreeSet::new();
    let mut numbers = BTreeMap::new();
    for (name, id) in entries {
        if !names.insert(name) {
            p.add(file, format!("{name} appears twice"));
        }
        if let Some(other) = numbers.insert(id, name) {
            p.add(file, format!("{what} {id} is both {other}'s and {name}'s"));
        }
    }
}

/// What a pool's group is named: its service's name and this.
pub(crate) const POOL_GROUP_SUFFIX: &str = "-pool";

/// The checks: the fixed accounts have the init's numbers; each service
/// runs as a user named for it (a renewal helper as its service's, a
/// `state_of` service as its provisioning service's, a role variant as the
/// service's it varies) with the
/// config's uid and gid, and its gid is a group named for it or one of the
/// two fixed groups; a service's pool has a group named `<service>-pool`
/// and no named user among its uids; and nothing else is in either file.
pub(crate) fn compare(c: &Config, a: &Accounts) -> Problems {
    let mut p = Problems::default();
    let m = &c.machine;
    fixed_user(a, ROOT, 0, 0, &mut p);
    fixed_user(a, INIT, m.init_uid, m.init_gid, &mut p);
    for (name, gid) in [
        (ROOT, 0),
        (INIT, m.init_gid),
        (STOP, STOP_GID),
        (INSPECT, INSPECT_GID),
    ] {
        match a.group_named(name) {
            Some(g) if g.gid == gid => {}
            Some(g) => p.add("group", format!("{name} has gid {}, not {gid}", g.gid)),
            None => p.add("group", format!("{name} ({gid}) is missing")),
        }
    }

    let mut owners = BTreeSet::from([ROOT, INIT]);
    let mut gids = BTreeSet::from([0, m.init_gid, STOP_GID, INSPECT_GID]);
    for s in &c.services {
        let at = format!("service {}", s.name);
        let owner = s
            .renews
            .as_deref()
            .or(s.state_of.as_deref())
            .or(s.role_variant_of.as_deref())
            .unwrap_or(&s.name);
        owners.insert(owner);
        gids.insert(s.gid);
        match a.user(owner) {
            None => p.add(&at, format!("passwd has no user {owner}")),
            Some(u) if (u.uid, u.gid) != (s.uid, s.gid) => p.add(
                &at,
                format!(
                    "runs as {}:{}, but passwd's {owner} is {}:{}",
                    s.uid, s.gid, u.uid, u.gid
                ),
            ),
            Some(_) => {}
        }
        for g in &s.groups {
            if a.group(*g).is_none() {
                p.add(&at, format!("group has no gid {g} for its `groups`"));
            }
        }
        // A `run_dir`'s group is the service's own gid or a group of its
        // own that peers enter through their `groups`: in /etc/group, and
        // a group some service needs.
        if let Some(dir) = s.run_dir {
            gids.insert(dir.gid);
            if a.group(dir.gid).is_none() {
                p.add(
                    &at,
                    format!("group has no gid {} for its `run_dir`", dir.gid),
                );
            }
        }
        match a.group(s.gid) {
            None => p.add(&at, format!("group has no gid {}", s.gid)),
            Some(g) if g.name != owner && g.name != STOP && g.name != INSPECT => p.add(
                &at,
                format!("gid {} is group {}, not {owner}", s.gid, g.name),
            ),
            Some(_) => {}
        }
        // A pool's group (decision 0017) is named for its service, and no
        // user is in /etc/passwd for its uids: nothing looks a child up by
        // name.
        if let Some(pool) = &s.children {
            let name = format!("{}{POOL_GROUP_SUFFIX}", s.name);
            gids.insert(pool.gid);
            match a.group(pool.gid) {
                None => p.add(&at, format!("group has no gid {} for its pool", pool.gid)),
                Some(g) if g.name != name => p.add(
                    &at,
                    format!("pool gid {} is group {}, not {name}", pool.gid, g.name),
                ),
                Some(_) => {}
            }
            for u in &a.users {
                if pool.uids().contains(&u64::from(u.uid)) {
                    p.add(
                        &at,
                        format!("passwd's {} is inside its pool's uids", u.name),
                    );
                }
            }
        }
    }
    for u in &a.users {
        if !owners.contains(u.name.as_str()) {
            p.add(
                "passwd",
                format!("{} is no service's user; remove it", u.name),
            );
        }
    }
    for g in &a.groups {
        if !gids.contains(&g.gid) {
            p.add(
                "group",
                format!("{} ({}) is no service's group; remove it", g.name, g.gid),
            );
        }
    }
    p
}

fn fixed_user(a: &Accounts, name: &str, uid: u32, gid: u32, p: &mut Problems) {
    match a.user(name) {
        Some(u) if (u.uid, u.gid) == (uid, gid) => {}
        Some(u) => p.add(
            "passwd",
            format!("{name} is {}:{}, not {uid}:{gid}", u.uid, u.gid),
        ),
        None => p.add("passwd", format!("{name} ({uid}:{gid}) is missing")),
    }
}

#[cfg(test)]
mod tests;
