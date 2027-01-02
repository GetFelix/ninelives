//! Disks encrypted from the first boot ([0037]): the volumes partition is
//! put under dm-crypt (AES-XTS), over dm-integrity with keyed checksums
//! (HMAC-SHA256) in bitmap mode, whose checksums live on the partition the
//! build left for them, `ninelives-volumes-sums` (0033). PID 1 sets it up
//! before it drops its rights, through the device-mapper control device;
//! the file system is then written into, and mounted from, the opened device.
//!
//! What is decided here, so that it is tested on bytes: whether an image asks
//! for it, what the sums partition holds, the key file, and the two targets'
//! tables. `volumes` runs it, and `sys` makes the device-mapper calls.
//!
//! Until verified boot (S13) seals it to the TPM, the key is a file beside
//! the data, on `$DATA` ([`KEY_FILE`]): a disk taken away still shows
//! everything, and what this gives now is that nothing is written again when
//! the key moves, and that a machine is wiped by deleting one file.
//!
//! [0037]: ../../docs/decisions/0037-encryption-at-rest.md

/// The image asks for it: a file in the root, which the build writes for a
/// profile with `seal = true` (image_stage.py). Off by default until a real
/// disk is measured (0037, "Consequences").
pub(crate) const SWITCH: &str = "/usr/lib/ninelives/volumes-sealed";
/// The machine's keys, in the init's own directory on `$DATA`, 0400.
pub(crate) const KEY_FILE: &str = "init/disk-keys";
/// The device-mapper names: the checksums under, the encryption over them.
pub(crate) const INTEGRITY_NAME: &str = "nl-volumes-sums";
pub(crate) const CRYPT_NAME: &str = "nl-volumes";

/// AES-256-XTS takes two keys of 32 bytes.
pub(crate) const XTS_KEY: usize = 64;
/// HMAC-SHA256's key.
pub(crate) const HMAC_KEY: usize = 32;
/// One partition's keys.
pub(crate) const PART_KEY: usize = XTS_KEY + HMAC_KEY;
/// The key file's first bytes, then one partition's keys: the volumes
/// partition's. The data partition's follow when it is sealed too.
pub(crate) const KEY_MAGIC: &[u8; 8] = b"NLKEYS1\n";
pub(crate) const KEY_FILE_LEN: usize = KEY_MAGIC.len() + PART_KEY;

/// An HMAC-SHA256 checksum's size, per block.
pub(crate) const TAG: u32 = 32;
/// The block the checksums and the encryption work in, as XFS's sectors.
pub(crate) const BLOCK_SECTORS: u64 = 8;
/// dm-integrity's superblock's first bytes, on the sums partition.
pub(crate) const INTEGRITY_MAGIC: &[u8; 8] = b"integrt\0";
/// The length of the first table, which only formats the sums partition;
/// the second has the length the superblock says.
pub(crate) const FORMAT_SECTORS: u64 = 8;
/// The room for the bitmap: 1 MiB.
const JOURNAL_SECTORS: u64 = 2048;
/// dm-integrity's superblock's room, which has to be zeros before it formats.
pub(crate) const SUPERBLOCK: usize = 4096;

/// Overwrites key material in `bytes` with zeros so it does not linger in
/// memory after use (S16). Uses volatile writes in `sys` on Linux.
pub(crate) fn wipe(bytes: &mut [u8]) {
    #[cfg(target_os = "linux")]
    crate::sys::zeroize(bytes);
    #[cfg(not(target_os = "linux"))]
    {
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

/// The machine's keys for the volumes partition.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Keys {
    pub(crate) xts: [u8; XTS_KEY],
    pub(crate) hmac: [u8; HMAC_KEY],
}

impl Drop for Keys {
    fn drop(&mut self) {
        wipe(&mut self.xts);
        wipe(&mut self.hmac);
    }
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

/// The key file didn't read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BadKeys;

impl Keys {
    /// From [`PART_KEY`] random bytes.
    pub(crate) fn from_random(bytes: &[u8; PART_KEY]) -> Keys {
        let mut xts = [0u8; XTS_KEY];
        let mut hmac = [0u8; HMAC_KEY];
        xts.copy_from_slice(bytes.get(..XTS_KEY).unwrap_or(&[0; XTS_KEY]));
        hmac.copy_from_slice(bytes.get(XTS_KEY..).unwrap_or(&[0; HMAC_KEY]));
        Keys { xts, hmac }
    }

    /// The file's bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEY_FILE_LEN);
        out.extend_from_slice(KEY_MAGIC);
        out.extend_from_slice(&self.xts);
        out.extend_from_slice(&self.hmac);
        out
    }

    /// Exactly [`KEY_FILE_LEN`] bytes with the magic; and neither key all
    /// zeros, which no random source gives and a truncated write might.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Keys, BadKeys> {
        if bytes.len() != KEY_FILE_LEN || bytes.get(..KEY_MAGIC.len()) != Some(&KEY_MAGIC[..]) {
            return Err(BadKeys);
        }
        let rest = bytes.get(KEY_MAGIC.len()..).ok_or(BadKeys)?;
        let random = <&[u8; PART_KEY]>::try_from(rest).map_err(|_| BadKeys)?;
        let keys = Keys::from_random(random);
        if keys.xts.iter().all(|b| *b == 0) || keys.hmac.iter().all(|b| *b == 0) {
            return Err(BadKeys);
        }
        Ok(keys)
    }
}

/// What the sums partition's first sector is, on a machine with a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sums {
    /// dm-integrity's superblock: sealed before.
    Sealed,
    /// Anything else, zeros too.
    Other,
}

/// What the sums partition is, from its first sector.
pub(crate) fn sums(first: &[u8]) -> Sums {
    if first.get(..INTEGRITY_MAGIC.len()) == Some(&INTEGRITY_MAGIC[..]) {
        Sums::Sealed
    } else {
        Sums::Other
    }
}

/// The sectors of 512 bytes the checksummed device offers, from its
/// superblock (`provided_data_sectors`, at byte 16, little-endian), rounded
/// down to whole blocks.
pub(crate) fn provided(superblock: &[u8]) -> Option<u64> {
    if superblock.get(..INTEGRITY_MAGIC.len()) != Some(&INTEGRITY_MAGIC[..]) {
        return None;
    }
    let bytes = <[u8; 8]>::try_from(superblock.get(16..24)?).ok()?;
    let sectors = u64::from_le_bytes(bytes);
    let whole = sectors.checked_sub(sectors.checked_rem(BLOCK_SECTORS)?)?;
    (whole > 0).then_some(whole)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 15] {
            out.push(char::from(
                *DIGITS.get(usize::from(nibble)).unwrap_or(&b'0'),
            ));
        }
    }
    out
}

/// One device-mapper target: its type and its parameters, over `length`
/// sectors from 0.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) kind: &'static str,
    pub(crate) length: u64,
    pub(crate) params: String,
}

impl Drop for Target {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.params).into_bytes();
        wipe(&mut bytes);
    }
}

impl std::fmt::Debug for Target {
    // The parameters hold keys: never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Target({} over {} sectors)", self.kind, self.length)
    }
}

/// Which of the checksums' tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Load {
    /// The first boot's, over [`FORMAT_SECTORS`], which formats the partition
    /// behind.
    Format,
    /// The first boot's whole length, which makes the checksums of what was
    /// there.
    First(u64),
    /// Any later boot's whole length.
    Again(u64),
}

/// The checksums' table: the volumes partition's data where it is, with its
/// checksums on the sums partition (`meta_device`), keyed by `hmac`, in
/// bitmap mode (B), with 4 KiB blocks. No discards: a discarded block's
/// checksum would be stale. Devices by `major:minor`.
///
/// After a power cut the kernel makes the checksums again of what the bitmap
/// marks, and goes on with it on a later boot. With keyed checksums it opens
/// a disk in the middle of that only when the superblock, which says how far
/// it got, is keyed too: `journal_mac`, which in this mode covers nothing
/// else, with `fix_hmac`, whose salt is in the superblock. The same key does
/// for both, since a block and a superblock are of different lengths.
///
/// The journal's room holds the bitmap: [`JOURNAL_SECTORS`], since the
/// default of up to 64 MiB doesn't fit the 1% of a small disk.
///
/// Only the first boot's whole table says `recalculate`: the checksums of
/// what was already there are made in the background, once. The kernel
/// starts that over from the first block whenever a table says it and the
/// superblock says it is done, which would take every block on the disk as
/// it is, a changed one too: later boots never say it. The superblock keeps
/// how far a first boot's got, and the kernel goes on with it from there.
pub(crate) fn integrity(data: (u32, u32), meta: (u32, u32), load: Load, hmac: &[u8]) -> Target {
    let key = hex(hmac);
    let (count, recalculate, length) = match load {
        Load::Format => (6, "", FORMAT_SECTORS),
        Load::First(length) => (7, " recalculate", length),
        Load::Again(length) => (6, "", length),
    };
    let params = format!(
        "{}:{} 0 {TAG} B {count} meta_device:{}:{} block_size:4096 \
         journal_sectors:{JOURNAL_SECTORS} internal_hash:hmac(sha256):{key} \
         journal_mac:hmac(sha256):{key} fix_hmac{recalculate}",
        data.0, data.1, meta.0, meta.1,
    );
    Target {
        kind: "integrity",
        length,
        params,
    }
}

/// The encryption's table over the checksummed device: AES-XTS with the
/// sector number as tweak, and 4 KiB sectors.
pub(crate) fn crypt(under: (u32, u32), length: u64, xts: &[u8]) -> Target {
    let params = format!(
        "aes-xts-plain64 {} 0 {}:{} 0 1 sector_size:4096",
        hex(xts),
        under.0,
        under.1
    );
    Target {
        kind: "crypt",
        length,
        params,
    }
}

/// The sectors the checksummed device offers, from its status line
/// (`<mismatches> <provided_data_sectors> ...`), rounded down to whole
/// blocks: what the first table's load formatted.
pub(crate) fn provided_by_status(line: &str) -> Option<u64> {
    let sectors: u64 = line.split(' ').nth(1)?.parse().ok()?;
    let whole = sectors.checked_sub(sectors.checked_rem(BLOCK_SECTORS)?)?;
    (whole > 0).then_some(whole)
}

/// What PID 1 does about sealing, before the volumes partition's own rule
/// (V1) is applied to what it finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// The image doesn't ask for it, or the partition is plain from before:
    /// the partition is used as it is, and the one behind isn't looked at.
    Plain,
    /// The first boot: the sums partition formatted, whatever it holds, and
    /// the file system written through the encryption, with a new key, or
    /// the one a boot cut short left.
    Seal,
    /// Sealed before: open it with the key on `$DATA`.
    Open,
}

/// From the switch, whether `$DATA` has a key, and whether the volumes
/// partition is `new`: it shows the build's marker in the clear and was never
/// made.
///
/// The key says whether a partition is sealed, not what the sums partition
/// holds: on a disk larger than the image that one was moved on the first
/// boot to where the disk may hold anything, an earlier machine's superblock
/// too.
pub(crate) fn plan(switch: bool, key: bool, new: bool) -> Plan {
    match (switch, key, new) {
        (true, _, true) | (_, true, true) => Plan::Seal,
        // Opened whatever the switch says now, since its data can only be
        // read so.
        (_, true, false) => Plan::Open,
        // Made plain before the switch, or the switch is off.
        (_, false, false) | (false, false, true) => Plan::Plain,
    }
}

#[cfg(test)]
mod tests;

/// The device-mapper control device's messages (`linux/dm-ioctl.h`), built
/// and read here as bytes so that `sys` only makes the call.
pub(crate) mod dm {
    use super::Target;

    /// `struct dm_ioctl`'s size.
    pub(crate) const HEADER: usize = 312;
    /// `struct dm_target_spec`'s size.
    const SPEC: usize = 40;
    /// The buffer every call gets, room for the answers it reads.
    pub(crate) const BUFFER: usize = 16 << 10;
    const NAME: usize = 128;
    /// The interface's major version, and the least minor these calls need.
    const VERSION: [u32; 3] = [4, 0, 0];

    pub(crate) const DEV_CREATE: u8 = 3;
    #[cfg(feature = "test-image")]
    pub(crate) const DEV_REMOVE: u8 = 4;
    pub(crate) const DEV_SUSPEND: u8 = 6;
    pub(crate) const TABLE_LOAD: u8 = 9;
    pub(crate) const TABLE_STATUS: u8 = 12;

    /// A [`DEV_SUSPEND`] call that suspends; without it, one resumes.
    pub(crate) const SUSPEND: u32 = 1 << 1;
    /// The kernel wipes its copy of the message, which holds a key.
    const SECURE_DATA: u32 = 1 << 15;

    /// `_IOWR(0xfd, nr, struct dm_ioctl)`, as x86_64 and aarch64 encode it.
    pub(crate) fn request(nr: u8) -> u32 {
        (3 << 30) | ((HEADER as u32) << 16) | (0xfd << 8) | u32::from(nr)
    }

    /// Why a message can't be made.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct TooLong;

    /// One call's buffer: the header with `name` and `flags`, then `targets`
    /// for a table load.
    pub(crate) fn message(name: &str, flags: u32, targets: &[Target]) -> Result<Vec<u8>, TooLong> {
        if name.is_empty() || name.len() >= NAME || name.contains(['/', '\0']) {
            return Err(TooLong);
        }
        let mut out = vec![0u8; HEADER];
        for (i, v) in VERSION.iter().enumerate() {
            let at = i.saturating_mul(4);
            out.get_mut(at..at.saturating_add(4))
                .ok_or(TooLong)?
                .copy_from_slice(&v.to_ne_bytes());
        }
        let put = |out: &mut Vec<u8>, at: usize, v: u32| -> Result<(), TooLong> {
            out.get_mut(at..at.saturating_add(4))
                .ok_or(TooLong)?
                .copy_from_slice(&v.to_ne_bytes());
            Ok(())
        };
        put(&mut out, 16, HEADER as u32)?; // data_start
        put(
            &mut out,
            20,
            u32::try_from(targets.len()).map_err(|_| TooLong)?,
        )?;
        let secure = if targets.is_empty() { 0 } else { SECURE_DATA };
        put(&mut out, 28, flags | secure)?;
        out.get_mut(48..48usize.saturating_add(name.len()))
            .ok_or(TooLong)?
            .copy_from_slice(name.as_bytes());
        for t in targets {
            if t.kind.len() >= 16 || t.params.contains('\0') {
                return Err(TooLong);
            }
            let start = out.len();
            // The parameters and their NUL, then filled to 8 bytes.
            let params = t.params.len().saturating_add(1);
            let next = SPEC.saturating_add(params).next_multiple_of(8);
            out.resize(start.saturating_add(next), 0);
            let spec = out
                .get_mut(start..start.saturating_add(SPEC))
                .ok_or(TooLong)?;
            spec.get_mut(8..16)
                .ok_or(TooLong)?
                .copy_from_slice(&t.length.to_ne_bytes());
            let next32 = u32::try_from(next).map_err(|_| TooLong)?;
            spec.get_mut(20..24)
                .ok_or(TooLong)?
                .copy_from_slice(&next32.to_ne_bytes());
            spec.get_mut(24..24usize.saturating_add(t.kind.len()))
                .ok_or(TooLong)?
                .copy_from_slice(t.kind.as_bytes());
            let at = start.saturating_add(SPEC);
            out.get_mut(at..at.saturating_add(t.params.len()))
                .ok_or(TooLong)?
                .copy_from_slice(t.params.as_bytes());
        }
        if out.len() > BUFFER {
            return Err(TooLong);
        }
        let size = BUFFER.max(out.len());
        out.resize(size, 0);
        put(&mut out, 12, u32::try_from(size).map_err(|_| TooLong)?)?; // data_size
        Ok(out)
    }

    /// The first target's status line in an answer to [`TABLE_STATUS`]:
    /// after `data_start`, a target spec, then the line.
    pub(crate) fn status(answer: &[u8]) -> Option<&str> {
        let u32_at = |at: usize| -> Option<usize> {
            let b = <[u8; 4]>::try_from(answer.get(at..at.checked_add(4)?)?).ok()?;
            usize::try_from(u32::from_ne_bytes(b)).ok()
        };
        let (used, start, count) = (u32_at(12)?, u32_at(16)?, u32_at(20)?);
        if count == 0 || used > answer.len() {
            return None;
        }
        let line = answer.get(start.checked_add(SPEC)?..used)?;
        let end = line.iter().position(|b| *b == 0)?;
        std::str::from_utf8(line.get(..end)?).ok()
    }

    /// The device's `major:minor` from an answer's `dev`
    /// (`huge_encode_dev`).
    pub(crate) fn dev(answer: &[u8]) -> Option<(u32, u32)> {
        let raw = u64::from_ne_bytes(answer.get(40..48)?.try_into().ok()?);
        let major = u32::try_from((raw & 0xfff00) >> 8).ok()?;
        let minor = u32::try_from((raw & 0xff) | ((raw >> 12) & 0xfff00)).ok()?;
        Some((major, minor))
    }
}
