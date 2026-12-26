//! The repository on an NFS share in place of a bucket (status page row 25),
//! over storage-box's NFS client: no mount, no kernel client, the same
//! format and the same encryption, so the share holds only sealed chunks and
//! manifests.
//!
//! A key's parts before its last are folders. An object is written whole
//! under a name of its own in `<prefix>/tmp`, flushed, then given its key: by
//! a hard link, which the box refuses if something has the key (`put_new`),
//! or by a rename over it (`put`). So a reader never sees half an object, and
//! two writers of one chunk leave one. A listing's times and its clock are the
//! box's, as a bucket's are.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use nl_storage_box::Fail;
use nl_storage_box::nfs::{Handle, Share};
use nl_storage_box::rpc::User;

use crate::repo::{Listing, Store, StoreError};
use crate::s3::Listed;
use crate::service::ShareTarget as Target;

/// The folder under the prefix that objects are written in first.
const TMP: &str = "tmp";
/// The file whose time of change is the box's clock.
const CLOCK: &str = "clock";
/// A written object's first name: `t-` and 16 hex digits.
const TMP_PREFIX: &str = "t-";
/// A leftover first name older than this, by the box's clock, is deleted when
/// the store opens: a step that died on the way left it.
const LEFTOVER: i64 = 24 * 3600;

/// A repository's objects on a share.
#[derive(Debug)]
pub struct ShareStore {
    target: Target,
    prefix: String,
    at: Mutex<Open>,
}

#[derive(Debug)]
struct Open {
    share: Option<Share>,
    /// Folders found or made, by their path.
    folders: BTreeMap<String, Handle>,
}

fn store_error(f: Fail) -> StoreError {
    StoreError::Share(f.to_string())
}

/// The folder part of a key and its last part.
fn split(key: &str) -> Result<(&str, &str), StoreError> {
    key.rsplit_once('/')
        .filter(|(dir, name)| !dir.is_empty() && !name.is_empty())
        .ok_or_else(|| StoreError::Share(format!("{key}: not a key in a folder")))
}

fn tmp_name() -> Result<String, StoreError> {
    let mut bytes = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| StoreError::Share("no randomness for a name".to_owned()))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{TMP_PREFIX}{hex}"))
}

impl Open {
    fn share(&mut self, target: &Target) -> Result<&mut Share, Fail> {
        if self.share.is_none() {
            let user = User {
                uid: target.user,
                gid: target.group,
            };
            self.folders.clear();
            self.share = Some(Share::open(target.address, &target.path, user)?);
        }
        self.share
            .as_mut()
            .ok_or_else(|| Fail::Away("not open".to_owned()))
    }

    /// The folder at `path`, made if `make`, or `None` if it isn't there.
    fn folder(&mut self, target: &Target, path: &str, make: bool) -> Result<Option<Handle>, Fail> {
        if let Some(h) = self.folders.get(path) {
            return Ok(Some(h.clone()));
        }
        let share = self.share(target)?;
        let mut at = share.root();
        let mut walked = String::new();
        for part in path.split('/') {
            if !walked.is_empty() {
                walked.push('/');
            }
            walked.push_str(part);
            if let Some(h) = self.folders.get(&walked) {
                at = h.clone();
                continue;
            }
            let share = self.share(target)?;
            at = if make {
                share.folder(&at, part)?
            } else {
                match share.look(&at, part)? {
                    Some(found) if found.folder => found.handle,
                    Some(_) => {
                        return Err(Fail::Refused(format!("{walked} is a file, not a folder")));
                    }
                    None => return Ok(None),
                }
            };
            self.folders.insert(walked.clone(), at.clone());
        }
        Ok(Some(at))
    }
}

impl ShareStore {
    /// Opens the share and deletes what steps that died left in `tmp`.
    pub fn open(target: Target, prefix: &str) -> Result<Self, StoreError> {
        let store = Self {
            target,
            prefix: prefix.to_owned(),
            at: Mutex::new(Open {
                share: None,
                folders: BTreeMap::new(),
            }),
        };
        store.clear_leftovers()?;
        Ok(store)
    }

    fn open_now(&self) -> MutexGuard<'_, Open> {
        self.at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `f` on the share, once more on a new connection if the box went
    /// away or restarted on the way.
    fn with<T>(
        &self,
        mut f: impl FnMut(&mut Open, &Target) -> Result<T, Fail>,
    ) -> Result<T, StoreError> {
        let mut open = self.open_now();
        match f(&mut open, &self.target) {
            Err(Fail::Away(_) | Fail::Forgot) => {
                open.share = None;
                f(&mut open, &self.target).map_err(store_error)
            }
            other => other.map_err(store_error),
        }
    }

    fn tmp(&self) -> String {
        format!("{}/{TMP}", self.prefix)
    }

    fn clear_leftovers(&self) -> Result<(), StoreError> {
        let tmp = self.tmp();
        self.with(|open, target| {
            let Some(folder) = open.folder(target, &tmp, true)? else {
                return Ok(());
            };
            let share = open.share(target)?;
            let now = clock(share, &folder)?;
            for (name, found) in share.entries(&folder)? {
                if name.starts_with(TMP_PREFIX)
                    && !found.folder
                    && now.saturating_sub(found.modified) >= LEFTOVER
                {
                    share.remove_from(&folder, &name)?;
                }
            }
            Ok(())
        })
    }

    /// Writes `body` under a first name in `tmp`, flushed, then `name`
    /// gives it the key's last part in the key's folder. The first name goes
    /// either way; one left behind is deleted at a later open.
    fn write(&self, key: &str, body: &[u8], name: Naming) -> Result<bool, StoreError> {
        let (dir, leaf) = split(key)?;
        let tmp = self.tmp();
        let first = tmp_name()?;
        let named = self.with(|open, target| {
            let no = || Fail::Away("a folder it made isn't there".to_owned());
            let into = open.folder(target, dir, true)?.ok_or_else(no)?;
            let tmp = open.folder(target, &tmp, true)?.ok_or_else(no)?;
            let share = open.share(target)?;
            // After a box that went away, the same first name again.
            share.remove_from(&tmp, &first)?;
            let file = share.new_file(&tmp, &first)?;
            share.write_all(&file, body)?;
            match name {
                Naming::Over => share.move_to(&tmp, &first, &into, leaf).map(|()| true),
                Naming::New => share.link(&file, &into, leaf),
            }
        });
        let _ = self.with(|open, target| match open.folder(target, &tmp, false)? {
            Some(tmp) => open.share(target)?.remove_from(&tmp, &first),
            None => Ok(()),
        });
        named
    }
}

/// How a written object gets its key.
#[derive(Debug, Clone, Copy)]
enum Naming {
    /// In place of what has it.
    Over,
    /// Only if nothing has it.
    New,
}

/// The box's clock, by the clock file in `tmp`.
fn clock(share: &mut Share, tmp: &Handle) -> Result<i64, Fail> {
    let file = match share.look(tmp, CLOCK)? {
        Some(found) => found.handle,
        None => match share.new_file(tmp, CLOCK) {
            Ok(file) => file,
            // Made by another step at the same time.
            Err(Fail::Refused(_)) => {
                share
                    .look(tmp, CLOCK)?
                    .ok_or_else(|| Fail::Away("the clock's file went".to_owned()))?
                    .handle
            }
            Err(e) => return Err(e),
        },
    };
    share.clock(&file)
}

impl Store for ShareStore {
    fn put(&self, key: &str, body: &[u8]) -> Result<(), StoreError> {
        self.write(key, body, Naming::Over).map(|_| ())
    }

    /// A box that went away after it linked and before it answered is asked
    /// again and says the key is taken: by these same bytes.
    fn put_new(&self, key: &str, body: &[u8]) -> Result<bool, StoreError> {
        self.write(key, body, Naming::New)
    }

    fn get(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>, StoreError> {
        let (dir, leaf) = split(key)?;
        self.with(|open, target| {
            let Some(folder) = open.folder(target, dir, false)? else {
                return Ok(None);
            };
            let share = open.share(target)?;
            let Some(found) = share.look(&folder, leaf)? else {
                return Ok(None);
            };
            if found.folder {
                return Err(Fail::Refused(format!("{key} is a folder")));
            }
            if usize::try_from(found.length).map_or(true, |l| l > max) {
                return Err(Fail::Refused(format!("{key}: object too long")));
            }
            share.read_all(&found.handle, found.length).map(Some)
        })
    }

    fn exists(&self, key: &str) -> Result<bool, StoreError> {
        let (dir, leaf) = split(key)?;
        self.with(|open, target| {
            let Some(folder) = open.folder(target, dir, false)? else {
                return Ok(false);
            };
            Ok(open
                .share(target)?
                .look(&folder, leaf)?
                .is_some_and(|f| !f.folder))
        })
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        let (dir, leaf) = split(key)?;
        self.with(|open, target| {
            let Some(folder) = open.folder(target, dir, false)? else {
                return Ok(());
            };
            open.share(target)?.remove_from(&folder, leaf)
        })
    }

    fn list(&self, prefix: &str) -> Result<Listing, StoreError> {
        // The folder the prefix names, and the start of names in it.
        let (dir, start) = prefix.rsplit_once('/').unwrap_or(("", prefix));
        let tmp = self.tmp();
        self.with(|open, target| {
            let mut listing = Listing::default();
            let Some(folder) = open.folder(target, dir, false)? else {
                return Ok(listing);
            };
            let mut to_read = vec![(dir.to_owned(), folder)];
            while let Some((path, folder)) = to_read.pop() {
                for (name, found) in open.share(target)?.entries(&folder)? {
                    let key = format!("{path}/{name}");
                    if path == dir && !name.starts_with(start) {
                        continue;
                    }
                    if found.folder {
                        if key != tmp {
                            to_read.push((key, found.handle));
                        }
                    } else {
                        listing.objects.push(Listed {
                            key,
                            modified: found.modified,
                        });
                    }
                }
            }
            listing.objects.sort_by(|a, b| a.key.cmp(&b.key));
            let tmp = open
                .folder(target, &tmp, true)?
                .ok_or_else(|| Fail::Away("no folder".to_owned()))?;
            listing.now = Some(clock(open.share(target)?, &tmp)?);
            Ok(listing)
        })
    }
}

#[cfg(test)]
mod tests;
