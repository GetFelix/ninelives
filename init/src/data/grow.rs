//! The data partition grown to its disk (data.md, "Growing"). The image's is
//! as small as the build can make it, and a machine's disk is larger: the
//! storage machines' streams and everything the services keep are on it.
//!
//! Only a data partition that is the last on the root's disk grows, at every
//! boot that finds room behind it: nothing on the disk is moved, and what
//! the partition holds stays where it is. The table is written first
//! (`volumes::table`), the kernel told, then the mounted file system grown,
//! so a cut between them leaves a file system smaller than its partition,
//! which the next boot grows.

use crate::machine::Failure;
use crate::volumes::Partition;
use crate::volumes::table::{self, Span};

/// The step its records name.
pub(crate) const STEP: &str = "data partition: grow";
/// Where it failed.
pub(crate) const TABLE: &str = "data partition: partition table";
/// The file system's block size (data.md, "The filesystem").
const BLOCK: u64 = 4096;
/// "Structure needs cleaning": a table this code doesn't trust.
const EUCLEAN: i32 = 117;

/// What PID 1 needs; `linux` makes the system calls.
pub(crate) trait GrowOps {
    type Disk: Partition;
    /// The root's disk, open for reading and writing, with its size in
    /// sectors of 512 bytes.
    fn disk(&mut self) -> Result<(Self::Disk, u64), i32>;
    /// The disk's first [`table::HEAD`] bytes.
    fn head(&mut self, disk: &mut Self::Disk) -> Result<Vec<u8>, i32>;
    /// Tells the kernel how long the partition is now.
    fn resized(&mut self, disk: &mut Self::Disk, to: Span) -> Result<(), i32>;
    /// Grows the mounted file system to `blocks`; whether it was smaller.
    fn grow(&mut self, blocks: u64) -> Result<bool, i32>;
}

/// The step, for the partition `name`: whether anything grew.
pub(crate) fn run(ops: &mut impl GrowOps, name: &str) -> Result<bool, Failure> {
    let fail = |step| move |errno| Failure { step, errno };
    let (mut disk, sectors) = ops.disk().map_err(fail(TABLE))?;
    let head = ops.head(&mut disk).map_err(fail(TABLE))?;
    let planned = table::plan_last(&head, sectors, name).map_err(|_| fail(TABLE)(EUCLEAN))?;
    let Some((to, larger)) = planned else {
        return Ok(false);
    };
    if let Some(larger) = larger {
        table::write(&mut disk, &larger).map_err(fail(TABLE))?;
        ops.resized(&mut disk, to).map_err(fail(TABLE))?;
    }
    let blocks = to.length.checked_div(BLOCK).unwrap_or(0);
    ops.grow(blocks).map_err(fail(STEP))
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux {
    //! The system calls behind [`run`](super::run).
    use std::os::fd::OwnedFd;

    use rustix::fs::fstatvfs;
    use rustix::io::Errno;

    use super::{GrowOps, Span};
    use crate::data::linux::io_errno;
    use crate::sys;
    use crate::volumes::linux::{Device, disk_head, whole_disk};

    /// The ops, over `$DATA`, mounted and open.
    pub(crate) struct Linux<'a>(pub(crate) &'a OwnedFd);

    impl GrowOps for Linux<'_> {
        type Disk = Device;

        fn disk(&mut self) -> Result<(Device, u64), i32> {
            whole_disk()
        }

        fn head(&mut self, disk: &mut Device) -> Result<Vec<u8>, i32> {
            disk_head(disk)
        }

        fn resized(&mut self, disk: &mut Device, to: Span) -> Result<(), i32> {
            sys::partition_resized(disk, to.number, to.start, to.length)
                .map_err(|e| io_errno(&e).raw_os_error())
        }

        fn grow(&mut self, blocks: u64) -> Result<bool, i32> {
            let size = |fd| {
                fstatvfs(fd)
                    .map(|s| s.f_blocks)
                    .map_err(Errno::raw_os_error)
            };
            let was = size(self.0)?;
            sys::ext4_grow(self.0, blocks).map_err(|e| io_errno(&e).raw_os_error())?;
            Ok(size(self.0)? > was)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;
    use crate::volumes::table::tests::data_image;

    const GIB: u64 = 1 << 21;

    /// A disk that keeps its first MiB, and what was done, in order.
    #[derive(Default)]
    struct Fake {
        head: Vec<u8>,
        sectors: u64,
        done: Vec<&'static str>,
        blocks: u64,
        fail: Option<&'static str>,
    }

    struct Head(Vec<u8>);

    impl Partition for Head {
        fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<(), i32> {
            let at = usize::try_from(at).unwrap();
            if let Some(to) = self.0.get_mut(at..at + bytes.len()) {
                to.copy_from_slice(bytes);
            }
            Ok(())
        }
        fn sync(&mut self) -> Result<(), i32> {
            Ok(())
        }
    }

    impl GrowOps for Fake {
        type Disk = Head;
        fn disk(&mut self) -> Result<(Head, u64), i32> {
            Ok((Head(self.head.clone()), self.sectors))
        }
        fn head(&mut self, disk: &mut Head) -> Result<Vec<u8>, i32> {
            Ok(disk.0.clone())
        }
        fn resized(&mut self, disk: &mut Head, _: Span) -> Result<(), i32> {
            self.head.clone_from(&disk.0);
            self.done.push("resized");
            if self.fail == Some("resized") {
                return Err(16);
            }
            Ok(())
        }
        fn grow(&mut self, blocks: u64) -> Result<bool, i32> {
            self.done.push("grow");
            if self.fail == Some("grow") {
                return Err(28);
            }
            let grew = blocks > self.blocks;
            self.blocks = blocks.max(self.blocks);
            Ok(grew)
        }
    }

    const NAME: &str = "ninelives-data";

    #[test]
    fn a_larger_disk_is_used_and_the_next_boot_does_nothing() {
        let (head, sectors) = data_image(128);
        let mut ops = Fake {
            head,
            sectors,
            blocks: 32768,
            ..Fake::default()
        };
        assert_eq!(run(&mut ops, NAME), Ok(false));
        assert_eq!(ops.done, ["grow"]);
        ops.sectors = 20 * GIB;
        assert_eq!(run(&mut ops, NAME), Ok(true));
        assert_eq!(ops.done, ["grow", "resized", "grow"]);
        assert_eq!(ops.blocks, (20 * 1024 - 701) * 256);
        assert_eq!(run(&mut ops, NAME), Ok(false));
    }

    #[test]
    fn a_boot_cut_after_the_table_is_finished_by_the_next() {
        for cut in ["resized", "grow"] {
            let (head, _) = data_image(128);
            let mut ops = Fake {
                head,
                sectors: 20 * GIB,
                blocks: 32768,
                fail: Some(cut),
                ..Fake::default()
            };
            let failed = run(&mut ops, NAME).unwrap_err();
            assert_eq!(failed.step, if cut == "grow" { STEP } else { TABLE });
            ops.fail = None;
            assert_eq!(run(&mut ops, NAME), Ok(true));
        }
    }

    #[test]
    fn a_table_that_cannot_be_trusted_is_left_alone() {
        let (mut head, _) = data_image(128);
        head[600] ^= 1;
        let mut ops = Fake {
            head,
            sectors: 20 * GIB,
            ..Fake::default()
        };
        assert_eq!(
            run(&mut ops, NAME),
            Err(Failure {
                step: TABLE,
                errno: EUCLEAN
            })
        );
        assert!(ops.done.is_empty());
    }
}
