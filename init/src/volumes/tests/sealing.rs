//! The volumes step with sealing (0037): the first boot seals, later boots
//! open, and what can't be opened is left alone.

use super::*;
use crate::sealed::dm::{DEV_CREATE, DEV_SUSPEND, TABLE_LOAD, TABLE_STATUS};
use crate::sealed::{CRYPT_NAME, INTEGRITY_MAGIC, INTEGRITY_NAME};

fn sealed_before(provided: u64) -> [u8; SECTOR] {
    let mut sb = [0u8; SECTOR];
    sb[..8].copy_from_slice(INTEGRITY_MAGIC);
    sb[16..24].copy_from_slice(&provided.to_le_bytes());
    sb
}

/// A call's request, mapping, and target with its length.
type Call = (u8, String, Option<(String, u64)>);

fn dm_calls(f: &Fake) -> Vec<Call> {
    f.did
        .iter()
        .filter_map(|d| match d {
            Did::Dm(nr, name, t) => Some((*nr, name.clone(), t.clone())),
            _ => None,
        })
        .collect()
}

fn t(kind: &str, length: u64) -> Option<(String, u64)> {
    Some((kind.to_owned(), length))
}

#[test]
fn the_first_boot_makes_a_key_then_seals_then_writes_through_the_encryption() {
    let mut f = Fake::new(&marker());
    f.switch = true;
    // The partition behind was moved to where the disk holds anything.
    f.sums = Some([0x41; SECTOR]);
    let got = run(&mut f, &[]);
    assert_eq!(
        got,
        Ok(Outcome::Made {
            grown: true,
            sealed: true
        })
    );
    // The key is on `$DATA` before anything is sealed with it.
    let keys_at = f.did.iter().position(|d| *d == Did::Keys).unwrap();
    let first_dm = f.did.iter().position(|d| matches!(d, Did::Dm(..))).unwrap();
    let cleared = f.did.iter().position(|d| *d == Did::Cleared).unwrap();
    assert!(keys_at < cleared && cleared < first_dm);
    assert!(sealed::Keys::decode(f.key_file.as_ref().unwrap()).is_ok());
    let p = f.provided;
    let i = || INTEGRITY_NAME.to_owned();
    let c = || CRYPT_NAME.to_owned();
    assert_eq!(
        dm_calls(&f),
        vec![
            (DEV_CREATE, i(), None),
            (TABLE_LOAD, i(), t("integrity", sealed::FORMAT_SECTORS)),
            (DEV_SUSPEND, i(), None),
            (TABLE_STATUS, i(), None),
            // Suspended, then loaded whole and started.
            (DEV_SUSPEND, i(), None),
            (TABLE_LOAD, i(), t("integrity", p)),
            (DEV_SUSPEND, i(), None),
            (DEV_CREATE, c(), None),
            (TABLE_LOAD, c(), t("crypt", p)),
            (DEV_SUSPEND, c(), None),
        ]
    );
    // The file system went through the encryption, not onto the partition.
    assert_eq!(f.disk.borrow().writes, 0);
    assert_eq!(&f.mapped.borrow().first[..], &superblock()[..]);
    let after = &f.did[f.did.iter().position(|d| matches!(d, Did::Dm(..))).unwrap()..];
    assert!(after.contains(&Did::Template(31)));
    assert!(after.contains(&Did::Record));
    assert!(f.did.contains(&Did::MountSealed((253, 1))));
    assert!(f.did.contains(&Did::Grow(p * 512 / BLOCK as u64)));
}

#[test]
fn a_later_boot_opens_with_the_key_and_mounts() {
    let mut f = Fake::new(&[0x77; BLOCK]);
    f.switch = true;
    f.made = Made::Yes;
    f.sums = Some(sealed_before(f.provided + 3));
    f.key_file = Some(sealed::Keys::from_random(&[9; sealed::PART_KEY]).encode());
    f.mapped.borrow_mut().first = superblock().to_vec();
    let got = run(&mut f, &[]);
    assert_eq!(
        got,
        Ok(Outcome::Mounted {
            grown: true,
            sealed: true
        })
    );
    let p = f.provided;
    // No format: the superblock gives the length.
    assert_eq!(
        dm_calls(&f),
        vec![
            (DEV_CREATE, INTEGRITY_NAME.to_owned(), None),
            (TABLE_LOAD, INTEGRITY_NAME.to_owned(), t("integrity", p)),
            (DEV_SUSPEND, INTEGRITY_NAME.to_owned(), None),
            (DEV_CREATE, CRYPT_NAME.to_owned(), None),
            (TABLE_LOAD, CRYPT_NAME.to_owned(), t("crypt", p)),
            (DEV_SUSPEND, CRYPT_NAME.to_owned(), None),
        ]
    );
    assert!(!f.did.contains(&Did::Keys));
    assert!(!f.did.iter().any(|d| matches!(d, Did::Template(_))));
    assert_eq!(f.mapped.borrow().writes, 0);
}

#[test]
fn sealed_stays_sealed_when_the_switch_is_off() {
    let mut f = Fake::new(&[0x77; BLOCK]);
    f.made = Made::Yes;
    f.sums = Some(sealed_before(f.provided));
    f.key_file = Some(sealed::Keys::from_random(&[9; sealed::PART_KEY]).encode());
    f.mapped.borrow_mut().first = superblock().to_vec();
    assert!(matches!(
        run(&mut f, &[]),
        Ok(Outcome::Mounted { sealed: true, .. })
    ));
}

#[test]
fn a_first_boot_cut_short_after_sealing_writes_again_with_the_same_key() {
    let keys = sealed::Keys::from_random(&[9; sealed::PART_KEY]).encode();
    let mut f = Fake::new(&[0x77; BLOCK]);
    f.switch = true;
    f.sums = Some(sealed_before(f.provided));
    f.key_file = Some(keys.clone());
    // What the encryption shows of a partition never written through it.
    let got = run(&mut f, &[]);
    assert!(matches!(got, Ok(Outcome::Made { sealed: true, .. })));
    assert_eq!(f.key_file, Some(keys));
    assert_eq!(&f.mapped.borrow().first[..], &superblock()[..]);
}

#[test]
fn a_first_boot_cut_short_before_sealing_keeps_the_key_it_wrote() {
    let keys = sealed::Keys::from_random(&[9; sealed::PART_KEY]).encode();
    let mut f = Fake::new(&marker());
    f.switch = true;
    f.sums = Some([0; SECTOR]);
    f.key_file = Some(keys.clone());
    assert!(matches!(
        run(&mut f, &[]),
        Ok(Outcome::Made { sealed: true, .. })
    ));
    assert!(!f.did.contains(&Did::Keys));
    assert_eq!(f.key_file, Some(keys));
}

#[test]
fn what_the_key_opens_to_garbage_after_it_was_made_is_left_alone() {
    let mut f = Fake::new(&[0x77; BLOCK]);
    f.made = Made::Yes;
    f.sums = Some(sealed_before(f.provided));
    f.key_file = Some(sealed::Keys::from_random(&[9; sealed::PART_KEY]).encode());
    let got = run(&mut f, &[]);
    assert_eq!(got, Err(Degraded::NotOurs.failure()));
    assert_eq!(f.mapped.borrow().writes, 0);
    assert!(
        !f.did
            .iter()
            .any(|d| matches!(d, Did::MountSealed(_) | Did::Mount))
    );
}

/// The key gone, the disk shows nothing that is ours, which is how a machine
/// is wiped; a bad one is its own step.
#[test]
fn no_key_or_a_bad_one_opens_nothing() {
    for (key_file, want) in [
        (None, Degraded::NotOurs.failure()),
        (
            Some(vec![1; sealed::KEY_FILE_LEN]),
            Failure {
                step: KEYS,
                errno: EUCLEAN,
            },
        ),
    ] {
        let mut f = Fake::new(&[0x77; BLOCK]);
        f.made = Made::Yes;
        f.sums = Some(sealed_before(f.provided));
        f.key_file = key_file;
        assert_eq!(run(&mut f, &[]), Err(want));
        assert!(f.did.is_empty(), "{:?}", f.did);
        assert_eq!(f.disk.borrow().writes, 0);
    }
}

/// A key file that can't be read stops the step, unless `$DATA` itself is
/// gone: then what is there in the clear is mounted, as it was before
/// sealing.
#[test]
fn an_unreadable_key_file_is_not_a_missing_one() {
    let mut f = Fake::new(&superblock());
    f.made = Made::Yes;
    f.key_unread = true;
    assert_eq!(run(&mut f, &[]).unwrap_err().step, KEYS);
    assert!(f.did.is_empty());
    let mut f = Fake::new(&superblock());
    f.made = Made::Unknown;
    f.key_unread = true;
    assert!(matches!(
        run(&mut f, &[]),
        Ok(Outcome::Mounted { sealed: false, .. })
    ));
}

/// Without a key, what the partition behind holds is nobody's business: on
/// a disk that was used before it can be anything, an earlier machine's
/// superblock too.
#[test]
fn a_plain_partition_stays_plain_whatever_is_behind_it() {
    for behind in [[0; SECTOR], [0x41; SECTOR], sealed_before(1 << 20)] {
        // Switch off: the partition is used as it always was.
        let mut f = Fake::new(&marker());
        f.sums = Some(behind);
        assert_eq!(
            run(&mut f, &[]),
            Ok(Outcome::Made {
                grown: true,
                sealed: false
            })
        );
        assert!(dm_calls(&f).is_empty());
        assert!(f.did.contains(&Did::Mount));
        // Switch on over a file system made before it.
        let mut f = Fake::new(&superblock());
        f.switch = true;
        f.made = Made::Yes;
        f.sums = Some(behind);
        assert!(matches!(
            run(&mut f, &[]),
            Ok(Outcome::Mounted { sealed: false, .. })
        ));
        assert!(dm_calls(&f).is_empty());
    }
}

/// A disk put in place of a sealed one, with a file system in the clear on
/// it: not mounted, since the machine has a key.
#[test]
fn a_machine_with_a_key_mounts_nothing_in_the_clear() {
    let mut f = Fake::new(&superblock());
    f.made = Made::Yes;
    f.sums = Some([0; SECTOR]);
    f.key_file = Some(sealed::Keys::from_random(&[9; sealed::PART_KEY]).encode());
    assert_eq!(
        run(&mut f, &[]),
        Err(Failure {
            step: SUMS,
            errno: EUCLEAN
        })
    );
    assert!(f.did.is_empty());
}

#[test]
fn a_missing_sums_partition_stops_the_step() {
    let mut f = Fake::new(&marker());
    f.switch = true;
    assert_eq!(run(&mut f, &[]).unwrap_err().step, SUMS);
    assert_eq!(f.disk.borrow().writes, 0);
    assert!(f.key_file.is_none());
}

#[test]
fn the_marker_with_made_is_still_a_lost_write_and_seals_nothing() {
    let mut f = Fake::new(&marker());
    f.switch = true;
    f.made = Made::Yes;
    f.sums = Some([0; SECTOR]);
    assert_eq!(run(&mut f, &[]), Err(Degraded::LostWrite.failure()));
    assert!(dm_calls(&f).is_empty());
    assert!(f.key_file.is_none());
}

#[test]
fn a_device_mapper_call_that_fails_is_its_own_step_and_writes_nothing() {
    for nr in [DEV_CREATE, TABLE_LOAD, DEV_SUSPEND, TABLE_STATUS] {
        let mut f = Fake::new(&marker());
        f.switch = true;
        f.sums = Some([0; SECTOR]);
        f.dm_fails = Some(nr);
        let got = run(&mut f, &[]);
        assert_eq!(
            got,
            Err(Failure {
                step: MAP,
                errno: 6
            })
        );
        assert_eq!(f.disk.borrow().writes + f.mapped.borrow().writes, 0);
        assert!(!f.did.contains(&Did::Record));
    }
}
