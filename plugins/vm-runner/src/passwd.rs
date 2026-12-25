//! A container's `user`, read against its image's own `/etc/passwd` and
//! `/etc/group`, as Docker reads it: a number or a name, and an optional
//! `:group`. A number the image does not list is that uid with gid 0; a
//! name it does not list is refused, since starting as someone else would
//! be worse than not starting.

#[cfg(test)]
mod tests;

use std::fmt;

/// Lines read of either file: more is not an image's own users.
pub const MAX_LINES: usize = 4096;

/// Who a container's processes run as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ids {
    pub uid: u32,
    pub gid: u32,
    /// The groups that list the user by name, its own gid aside, sorted. None
    /// when the description names a group, as in Docker.
    pub groups: Vec<u32>,
    /// Its home, for `HOME` where the description sets none.
    pub home: String,
}

/// A name the image does not list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown(pub String);

impl fmt::Display for Unknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the image lists no {}", self.0)
    }
}

impl std::error::Error for Unknown {}

/// `name:x:uid:gid:gecos:home:shell`, for the lines that read.
fn users(passwd: &str) -> impl Iterator<Item = (&str, u32, u32, &str)> {
    passwd.lines().take(MAX_LINES).filter_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        match f.as_slice() {
            [name, _, uid, gid, _, home, ..] => {
                Some((*name, uid.parse().ok()?, gid.parse().ok()?, *home))
            }
            _ => None,
        }
    })
}

/// `name:x:gid:member,member`, for the lines that read.
fn groups(group: &str) -> impl Iterator<Item = (&str, u32, Vec<&str>)> {
    group.lines().take(MAX_LINES).filter_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        match f.as_slice() {
            [name, _, gid, members, ..] => Some((
                *name,
                gid.parse().ok()?,
                members.split(',').filter(|m| !m.is_empty()).collect(),
            )),
            [name, _, gid] => Some((*name, gid.parse().ok()?, Vec::new())),
            _ => None,
        }
    })
}

/// `user` (as the description has it) read against the image's files.
pub fn resolve(user: &str, passwd: &str, group: &str) -> Result<Ids, Unknown> {
    let (who, as_group) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    let (name, uid, mut gid, home) = if who.is_empty() {
        users(passwd)
            .find(|u| u.1 == 0)
            .map_or(("root", 0, 0, "/root"), |u| (u.0, 0, u.2, u.3))
    } else if let Ok(uid) = who.parse::<u32>() {
        users(passwd)
            .find(|u| u.1 == uid)
            .map_or(("", uid, 0, "/"), |u| (u.0, uid, u.2, u.3))
    } else {
        users(passwd)
            .find(|u| u.0 == who)
            .ok_or_else(|| Unknown(format!("user {who}")))?
    };
    if let Some(g) = as_group {
        gid = match g.parse::<u32>() {
            Ok(n) => n,
            Err(_) => groups(group)
                .find(|e| e.0 == g)
                .map(|e| e.1)
                .ok_or_else(|| Unknown(format!("group {g}")))?,
        };
    }
    let mut extra: Vec<u32> = if name.is_empty() || as_group.is_some() {
        Vec::new()
    } else {
        groups(group)
            .filter(|e| e.2.contains(&name) && e.1 != gid)
            .map(|e| e.1)
            .collect()
    };
    extra.sort_unstable();
    extra.dedup();
    Ok(Ids {
        uid,
        gid,
        groups: extra,
        home: home.to_owned(),
    })
}
