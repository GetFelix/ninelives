//! The firmware's event log, replayed to PCR 4 (attested-join.md, step 6,
//! check 4): the issuer checks that the events for PCR 4 give the value
//! the AK quoted, and which EFI applications they started: the UKI, then
//! the kernel inside it, which the stub loads through the firmware.
//!
//! The quote vouches for the digests and their order, and for nothing else
//! in the log. Whoever sends it can call any event what they like, so an
//! event for PCR 4 that is not named an application must have the digest of
//! one of the few fixed values firmware measures there ([`FIXED`]).
//! Otherwise a loader of someone's own, renamed, would go unseen.
//!
//! The log is the TCG PC Client Platform Firmware Profile's crypto-agile
//! format, as Linux exposes it in
//! `/sys/kernel/security/tpm0/binary_bios_measurements`: a first event in
//! the SHA-1 format holding the Spec ID event, which lists each bank's
//! digest size, then `TCG_PCR_EVENT2` entries. Every integer is
//! little-endian, unlike the TPM's own structures.

use std::fmt;

use sha2::{Digest, Sha256};

use super::ALG_SHA256;

/// The most a log may be. Logs of real machines run from a few KiB to
/// tens of KiB, most of it Secure Boot's variables.
pub const MAX_LOG: usize = 256 * 1024;
/// The most events a log may hold.
pub const MAX_EVENTS: usize = 2048;
/// The most digest banks the Spec ID event may list.
const MAX_BANKS: u32 = 8;
/// The longest digest any bank has (SHA-512).
const MAX_DIGEST: u16 = 64;

/// `EV_NO_ACTION`: not extended into any PCR.
const EV_NO_ACTION: u32 = 0x0000_0003;
/// `EV_EFI_BOOT_SERVICES_APPLICATION`: an EFI application started, its
/// digest the image's Authenticode hash.
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

/// The PCR the firmware measures boot applications into.
const PCR_BOOT: u32 = 4;

/// What firmware extends PCR 4 with besides applications, by the platform
/// profile: its three boot action strings and the separator. None is an
/// image's hash, so an event with one of these digests started nothing.
const FIXED: [&[u8]; 4] = [
    b"Calling EFI Application from Boot Option",
    b"Returning from EFI Application from Boot Option",
    b"BOOT ATTEMPTS OMITTED",
    &[0; 4],
];

/// The most applications a boot of one UKI starts: itself and its kernel.
pub const MAX_APPLICATIONS: usize = 2;

/// Why bytes are not a log, or not one that matches the quote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// It ends inside an event.
    Short,
    /// A size or count is over its bound.
    TooLong,
    /// The first event is not the Spec ID event of a crypto-agile log.
    NotAgile,
    /// The log has no SHA-256 bank.
    NoSha256,
    /// An event's digests are not the banks the Spec ID event listed, in
    /// its order.
    Banks,
    /// The SHA-256 digests for PCR 4 do not replay to the quoted value.
    Replay,
    /// An event for PCR 4 is not called an application and is none of the
    /// values firmware measures there.
    Unknown,
    /// PCR 4 records no EFI application, or more than
    /// [`MAX_APPLICATIONS`].
    Applications(usize),
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Invalid::Short => f.write_str("the event log ends inside an event"),
            Invalid::TooLong => f.write_str("the event log is over its bounds"),
            Invalid::NotAgile => f.write_str("not a crypto-agile event log"),
            Invalid::NoSha256 => f.write_str("the event log has no SHA-256 bank"),
            Invalid::Banks => f.write_str("an event's digests are not the log's banks"),
            Invalid::Replay => f.write_str("PCR 4's events do not replay to the quoted value"),
            Invalid::Unknown => {
                f.write_str("PCR 4 has an event that is neither an application nor a known value")
            }
            Invalid::Applications(n) => {
                write!(f, "PCR 4 records {n} EFI applications, not one or two")
            }
        }
    }
}

impl std::error::Error for Invalid {}

/// Reads little-endian fields, never past its input.
struct Le<'a> {
    rest: &'a [u8],
}

impl<'a> Le<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Invalid> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Invalid::Short)?;
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Invalid> {
        Ok(u8::from_le_bytes(
            self.take(1)?.try_into().map_err(|_| Invalid::Short)?,
        ))
    }

    fn u16(&mut self) -> Result<u16, Invalid> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| Invalid::Short)?,
        ))
    }

    fn u32(&mut self) -> Result<u32, Invalid> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Invalid::Short)?,
        ))
    }

    /// A 4-byte size and that many bytes.
    fn sized(&mut self) -> Result<&'a [u8], Invalid> {
        let len = usize::try_from(self.u32()?).map_err(|_| Invalid::TooLong)?;
        if len > MAX_LOG {
            return Err(Invalid::TooLong);
        }
        self.take(len)
    }
}

/// PCR 4 as the log replays it, and the EFI applications it records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replayed {
    /// PCR 4's SHA-256 value after every event for it.
    pub pcr4: [u8; 32],
    /// Events for PCR 4 that are not called applications and whose digest
    /// is not one of [`FIXED`].
    pub unknown: usize,
    /// The SHA-256 digest of each EFI application PCR 4 records, in order.
    pub applications: Vec<[u8; 32]>,
}

/// The Spec ID event's signature for a crypto-agile log.
const SPEC_ID: &[u8; 16] = b"Spec ID Event03\0";

/// One event of the log after the Spec ID event.
struct Event<'a> {
    pcr: u32,
    kind: u32,
    sha256: [u8; 32],
    /// The whole event as it stands in the log.
    bytes: &'a [u8],
}

/// Reads the log's shape: the Spec ID event (returned as the bytes it takes
/// at the log's start) and each event after it, in order.
fn walk(log: &[u8]) -> Result<(&[u8], Vec<Event<'_>>), Invalid> {
    if log.len() > MAX_LOG {
        return Err(Invalid::TooLong);
    }
    let mut r = Le { rest: log };
    // The first event, in the SHA-1 format: PCR 0, EV_NO_ACTION, a zero
    // digest, and the Spec ID event.
    let (pcr, kind) = (r.u32()?, r.u32()?);
    if pcr != 0 || kind != EV_NO_ACTION || r.take(20)? != [0; 20] {
        return Err(Invalid::NotAgile);
    }
    let mut spec = Le { rest: r.sized()? };
    if spec.take(16)? != SPEC_ID {
        return Err(Invalid::NotAgile);
    }
    let _platform_class = spec.u32()?;
    let (_minor, major, _errata, _uintn) = (spec.u8()?, spec.u8()?, spec.u8()?, spec.u8()?);
    if major != 2 {
        return Err(Invalid::NotAgile);
    }
    let count = spec.u32()?;
    if count == 0 || count > MAX_BANKS {
        return Err(Invalid::TooLong);
    }
    let mut banks = Vec::new();
    for _ in 0..count {
        let (alg, size) = (spec.u16()?, spec.u16()?);
        if size == 0 || size > MAX_DIGEST {
            return Err(Invalid::TooLong);
        }
        banks.push((alg, size));
    }
    let vendor = usize::from(spec.u8()?);
    spec.take(vendor)?;
    if !spec.rest.is_empty() {
        return Err(Invalid::NotAgile);
    }
    if !banks
        .iter()
        .any(|(alg, size)| *alg == ALG_SHA256 && *size == 32)
    {
        return Err(Invalid::NoSha256);
    }
    let header = log
        .get(..log.len().saturating_sub(r.rest.len()))
        .ok_or(Invalid::Short)?;

    let mut events = Vec::new();
    while !r.rest.is_empty() {
        if events.len() >= MAX_EVENTS {
            return Err(Invalid::TooLong);
        }
        let before = r.rest;
        let (pcr, kind) = (r.u32()?, r.u32()?);
        // Each event carries a digest for every bank, in the listed order.
        if r.u32()? != count {
            return Err(Invalid::Banks);
        }
        let mut sha256 = None;
        for (alg, size) in &banks {
            if r.u16()? != *alg {
                return Err(Invalid::Banks);
            }
            let digest = r.take(usize::from(*size))?;
            if *alg == ALG_SHA256 {
                sha256 = Some(<[u8; 32]>::try_from(digest).map_err(|_| Invalid::Banks)?);
            }
        }
        r.sized()?;
        let bytes = before
            .get(..before.len().saturating_sub(r.rest.len()))
            .ok_or(Invalid::Short)?;
        events.push(Event {
            pcr,
            kind,
            sha256: sha256.ok_or(Invalid::Banks)?,
            bytes,
        });
    }
    Ok((header, events))
}

/// The SHA-256 digests PCR 4's events extend, in order, or none for a log
/// that does not read: for tests that set a software TPM's PCR 4 as the
/// firmware that wrote `log` would.
#[must_use]
pub fn pcr4_extends(log: &[u8]) -> Vec<[u8; 32]> {
    walk(log).map_or_else(
        |_| Vec::new(),
        |(_, events)| {
            events
                .iter()
                .filter(|e| e.pcr == PCR_BOOT && e.kind != EV_NO_ACTION)
                .map(|e| e.sha256)
                .collect()
        },
    )
}

/// Reads the log and replays PCR 4's SHA-256 bank.
///
/// # Errors
///
/// See [`Invalid`]; this checks the log's shape, not the quote.
pub fn replay(log: &[u8]) -> Result<Replayed, Invalid> {
    let (_, events) = walk(log)?;
    let fixed = FIXED.map(|v| <[u8; 32]>::from(Sha256::digest(v)));
    let mut pcr4 = [0u8; 32];
    let mut unknown = 0usize;
    let mut applications = Vec::new();
    for event in events {
        if event.pcr != PCR_BOOT || event.kind == EV_NO_ACTION {
            continue;
        }
        let mut h = Sha256::new();
        h.update(pcr4);
        h.update(event.sha256);
        pcr4 = h.finalize().into();
        if event.kind == EV_EFI_BOOT_SERVICES_APPLICATION {
            applications.push(event.sha256);
        } else if !fixed.contains(&event.sha256) {
            unknown = unknown.saturating_add(1);
        }
    }
    Ok(Replayed {
        pcr4,
        unknown,
        applications,
    })
}

/// The log as a Proof carries it (attested-join.md, "Version 2 layouts"):
/// the Spec ID event and PCR 4's events, every other PCR's dropped, since
/// nothing checks them. It replays to PCR 4 exactly as the whole log does.
///
/// # Errors
///
/// See [`Invalid`]; [`Invalid::TooLong`] when what is kept is over `max`.
pub fn trim(log: &[u8], max: usize) -> Result<Vec<u8>, Invalid> {
    let (header, events) = walk(log)?;
    let mut out = header.to_vec();
    for event in events.iter().filter(|e| e.pcr == PCR_BOOT) {
        out.extend_from_slice(event.bytes);
        if out.len() > max {
            return Err(Invalid::TooLong);
        }
    }
    if out.len() > max {
        return Err(Invalid::TooLong);
    }
    Ok(out)
}

/// Checks the log against the quoted PCR 4 and returns the digests of the
/// EFI applications it started, in order. They must be exactly an allowed
/// image's list: its UKI, then the kernel inside it if the stub loads that
/// through the firmware. A list that only contains the UKI's hash somewhere
/// is not enough, since a loader may have run before it.
///
/// # Errors
///
/// See [`Invalid`].
pub fn check(log: &[u8], quoted_pcr4: &[u8; 32]) -> Result<Vec<[u8; 32]>, Invalid> {
    let replayed = replay(log)?;
    if replayed.pcr4 != *quoted_pcr4 {
        return Err(Invalid::Replay);
    }
    if replayed.unknown != 0 {
        return Err(Invalid::Unknown);
    }
    match replayed.applications.len() {
        1..=MAX_APPLICATIONS => Ok(replayed.applications),
        n => Err(Invalid::Applications(n)),
    }
}

#[cfg(test)]
mod tests;
