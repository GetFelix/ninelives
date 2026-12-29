//! The boxes themselves: what a volume's steps do there, and the connection
//! that a VM's disk is read and written over.

use std::net::SocketAddr;
use std::sync::Arc;

use nl_storage_box::held::Connect;
use nl_storage_box::iscsi::{Disk, SignIn, Target};
use nl_storage_box::nfs::{File, Share};
use nl_storage_box::{Fail, Remote};

use crate::wire::{By, Where};

/// What our machines are called where a box keeps a list of who may ask.
const INITIATOR: &str = "iqn.2026-12.io.github.getfelix:nl-";

/// Where a box's password comes from.
pub trait Passwords: Send + Sync + 'static {
    /// The newest password for who signs in, `by`, at the box at `address` and
    /// nowhere else. `Err` says why not. It may take as long as an ask does.
    fn password(&self, by: &By, address: SocketAddr) -> Result<Vec<u8>, String>;
}

impl<P: Passwords + ?Sized> Passwords for Arc<P> {
    fn password(&self, by: &By, address: SocketAddr) -> Result<Vec<u8>, String> {
        (**self).password(by, address)
    }
}

/// For a service that wasn't told whom to ask (`--trust`).
pub struct NoPasswords;

impl Passwords for NoPasswords {
    fn password(&self, by: &By, _: SocketAddr) -> Result<Vec<u8>, String> {
        Err(format!(
            "it needs the password {}, and this service was started without --trust",
            by.credential
        ))
    }
}

/// The boxes, or a stand-in in tests. Every call may take as long as a box
/// has to answer.
pub trait Boxes: Send + Sync + 'static {
    type Remote: Remote + 'static;
    /// The volume's length there, or `None` if it isn't there.
    fn find(&self, at: &Where) -> Result<Option<u64>, Fail>;
    /// Makes it, if we do that on such a box, and says how long it is.
    fn make(&self, at: &Where, length: u64) -> Result<u64, Fail>;
    /// Makes it `length` bytes long, if we do that on such a box.
    fn lengthen(&self, at: &Where, length: u64) -> Result<u64, Fail>;
    /// Deletes it, if we do that on such a box.
    fn delete(&self, at: &Where) -> Result<(), Fail>;
    /// Opens it to be read and written, fenced at monotonic `epoch` (`0` = unfenced).
    fn open(&self, at: &Where, length: u64, epoch: u64) -> Result<Self::Remote, Fail>;
}

/// The boxes on the network.
pub struct Network<P> {
    /// This machine's name.
    pub host: String,
    pub passwords: P,
}

/// A volume on either kind of box.
pub enum Either {
    Nfs(Box<File>),
    Iscsi(Box<Disk>),
}

impl Remote for Either {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
        match self {
            Self::Nfs(f) => f.read(offset, data),
            Self::Iscsi(d) => d.read(offset, data),
        }
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
        match self {
            Self::Nfs(f) => f.write(offset, data),
            Self::Iscsi(d) => d.write(offset, data),
        }
    }

    fn flush(&mut self) -> Result<(), Fail> {
        match self {
            Self::Nfs(f) => f.flush(),
            Self::Iscsi(d) => d.flush(),
        }
    }
}

/// A share and the file's name on it, or a disk.
enum Place<'a> {
    File(Box<Share>, &'a str),
    Disk(Box<Disk>),
}

impl<P: Passwords> Network<P> {
    /// `writes` is whether a VM's disk is to be opened, in the disk's own
    /// session. A step that only looks doesn't end that one.
    fn reach<'a>(&self, at: &'a Where, writes: bool) -> Result<Place<'a>, Fail> {
        match at {
            Where::Nfs {
                address,
                path,
                file,
                ..
            } => {
                let share = Share::open(*address, path, at.user())?;
                Ok(Place::File(Box::new(share), file))
            }
            Where::Iscsi {
                address,
                target,
                lun,
                sign_in,
            } => {
                let who = match sign_in {
                    None => None,
                    Some(by) => Some(SignIn {
                        user: by.user.clone(),
                        // At each sign-in: it may have been changed.
                        password: (self.passwords.password(by, *address)).map_err(Fail::SignIn)?,
                    }),
                };
                let target = Target {
                    address: *address,
                    name: target.clone(),
                    lun: *lun,
                    initiator: initiator(&self.host),
                    session: writes.then(|| Target::session_of(target, *lun)),
                };
                Ok(Place::Disk(Box::new(Disk::open(&target, who.as_ref())?)))
            }
        }
    }
}

/// This machine's name for a box: lower case letters, digits, `-` and `.`.
fn initiator(host: &str) -> String {
    let of = |c: char| match c.to_ascii_lowercase() {
        c @ ('a'..='z' | '0'..='9' | '.') => c,
        _ => '-',
    };
    format!("{INITIATOR}{}", host.chars().map(of).collect::<String>())
}

fn long_enough(is: u64, length: u64) -> Result<u64, Fail> {
    if is < length {
        let why = format!("the disk there is {is} bytes, and the volume {length}");
        return Err(Fail::Refused(why));
    }
    Ok(is)
}

impl<P: Passwords> Boxes for Network<P> {
    type Remote = Either;

    fn find(&self, at: &Where) -> Result<Option<u64>, Fail> {
        match self.reach(at, false)? {
            Place::File(mut share, file) => Ok(share.find(file)?.map(|(_, length)| length)),
            Place::Disk(disk) => Ok(Some(disk.length())),
        }
    }

    fn make(&self, at: &Where, length: u64) -> Result<u64, Fail> {
        match self.reach(at, false)? {
            Place::File(mut share, file) => share.make(file, length).map(|_| length),
            Place::Disk(disk) => long_enough(disk.length(), length),
        }
    }

    fn lengthen(&self, at: &Where, length: u64) -> Result<u64, Fail> {
        match self.reach(at, false)? {
            Place::File(mut share, file) => match share.find(file)? {
                // Never shorter: a guest's data is there.
                Some((_, is)) if is >= length => Ok(is),
                Some((handle, _)) => share.lengthen(&handle, length).map(|()| length),
                None => Err(Fail::Refused("the volume's file is gone".to_owned())),
            },
            Place::Disk(disk) => long_enough(disk.length(), length),
        }
    }

    fn delete(&self, at: &Where) -> Result<(), Fail> {
        match at {
            Where::Nfs { file, .. } => match self.reach(at, false)? {
                Place::File(mut share, _) => {
                    let _ = share.remove(&nl_storage_box::nfs::epoch_file(file));
                    share.remove(file)
                }
                Place::Disk(_) => Ok(()),
            },
            // The disk is its owner's, who made it on the box.
            Where::Iscsi { .. } => Ok(()),
        }
    }

    fn open(&self, at: &Where, length: u64, epoch: u64) -> Result<Either, Fail> {
        match self.reach(at, true)? {
            Place::File(share, file) => {
                let opened = if epoch > 0 {
                    share.open_fenced(file, length, epoch)?
                } else {
                    share.volume(file, length)?
                };
                Ok(Either::Nfs(Box::new(opened)))
            }
            Place::Disk(mut disk) => {
                long_enough(disk.length(), length)?;
                if epoch > 0 {
                    disk.fence(epoch)?;
                }
                Ok(Either::Iscsi(disk))
            }
        }
    }
}

/// One volume's way to its box.
pub struct To<B> {
    pub boxes: std::sync::Arc<B>,
    pub at: Where,
    pub length: u64,
    pub epoch: u64,
}

impl<B: Boxes> Connect for To<B> {
    type Remote = B::Remote;
    fn connect(&mut self) -> Result<B::Remote, Fail> {
        self.boxes.open(&self.at, self.length, self.epoch)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    /// Boxes in memory: each volume's data by its file's name.
    #[derive(Default)]
    pub(crate) struct Shelf {
        pub(crate) files: Mutex<BTreeMap<String, Vec<u8>>>,
        /// Highest fencing epoch recorded per volume.
        pub(crate) epochs: Mutex<BTreeMap<String, u64>>,
        /// Every call fails with this.
        pub(crate) says: Mutex<Option<Fail>>,
        pub(crate) flushes: Mutex<u32>,
    }

    pub(crate) struct OnShelf(std::sync::Arc<Shelf>, String, u64);

    impl Shelf {
        pub(crate) fn files(&self) -> MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
            self.files.lock().unwrap()
        }
        fn up(&self) -> Result<(), Fail> {
            self.says.lock().unwrap().clone().map_or(Ok(()), Err)
        }
        fn check_epoch(&self, name: &str, epoch: u64) -> Result<(), Fail> {
            if epoch == 0 {
                return Ok(());
            }
            let current = self.epochs.lock().unwrap().get(name).copied().unwrap_or(0);
            if current > epoch {
                return Err(Fail::Fenced(format!(
                    "epoch {current} already holds {name} (ours is {epoch})"
                )));
            }
            Ok(())
        }
    }

    fn name(at: &Where) -> String {
        match at {
            Where::Nfs { file, .. } => file.clone(),
            Where::Iscsi { target, lun, .. } => format!("{target}/{lun}"),
        }
    }

    impl Remote for OnShelf {
        fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
            self.0.up()?;
            let at = usize::try_from(offset).unwrap();
            let files = self.0.files();
            data.copy_from_slice(&files[&self.1][at..at + data.len()]);
            Ok(())
        }
        fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
            self.0.up()?;
            self.0.check_epoch(&self.1, self.2)?;
            let at = usize::try_from(offset).unwrap();
            let mut files = self.0.files();
            files.get_mut(&self.1).unwrap()[at..at + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Fail> {
            self.0.up()?;
            self.0.check_epoch(&self.1, self.2)?;
            *self.0.flushes.lock().unwrap() += 1;
            Ok(())
        }
    }

    impl Boxes for std::sync::Arc<Shelf> {
        type Remote = OnShelf;
        fn find(&self, at: &Where) -> Result<Option<u64>, Fail> {
            self.up()?;
            Ok(self.files().get(&name(at)).map(|f| f.len() as u64))
        }
        fn make(&self, at: &Where, length: u64) -> Result<u64, Fail> {
            self.lengthen(at, length)
        }
        fn lengthen(&self, at: &Where, length: u64) -> Result<u64, Fail> {
            self.up()?;
            let mut files = self.files();
            let file = files.entry(name(at)).or_default();
            file.resize(usize::try_from(length).unwrap(), 0);
            Ok(length)
        }
        fn delete(&self, at: &Where) -> Result<(), Fail> {
            self.up()?;
            let n = name(at);
            self.files().remove(&n);
            self.epochs.lock().unwrap().remove(&n);
            Ok(())
        }
        fn open(&self, at: &Where, _: u64, epoch: u64) -> Result<OnShelf, Fail> {
            self.up()?;
            let n = name(at);
            if epoch > 0 {
                let mut epochs = self.epochs.lock().unwrap();
                let current = epochs.get(&n).copied().unwrap_or(0);
                if current > epoch {
                    return Err(Fail::Fenced(format!(
                        "epoch {current} already holds {n} (ours is {epoch})"
                    )));
                }
                epochs.insert(n.clone(), epoch);
            }
            Ok(OnShelf(self.clone(), n, epoch))
        }
    }

    #[test]
    fn our_name_for_a_box() {
        assert_eq!(
            initiator("Rack1_a.lan"),
            "iqn.2026-12.io.github.getfelix:nl-rack1-a.lan"
        );
    }

    /// Without a service to ask, a box that needs a password isn't even
    /// connected to.
    #[test]
    fn a_password_nobody_gives() {
        let network = Network {
            host: "a".to_owned(),
            passwords: NoPasswords,
        };
        let at = Where::Iscsi {
            address: ([127, 0, 0, 1], 1).into(),
            target: "iqn.x:y".to_owned(),
            lun: 0,
            sign_in: Some(By {
                user: "nl".to_owned(),
                credential: "san-login".to_owned(),
                volume: "v12".to_owned(),
            }),
        };
        let no = network.find(&at).unwrap_err();
        assert!(
            matches!(&no, Fail::SignIn(why) if why.contains("san-login")),
            "{no}"
        );
    }
}
