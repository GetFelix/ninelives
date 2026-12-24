//! The repository format (vm-backup.md, "The repository in the bucket"):
//! keys, chunk ids, sealed chunks and manifests, and the plain `config`.

use std::fmt::{self, Write as _};

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Prk, Salt};
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};

/// A chunk: 4 MiB of a disk at a 4 MiB-aligned offset, the last shorter.
pub const CHUNK: u64 = 4 << 20;
/// Most disks a manifest lists, as a VM has (vm-qemu).
pub const MAX_DISKS: usize = 8;
/// Longest VM spec a manifest carries.
pub const MAX_SPEC: usize = 64 * 1024;
const FORMAT: u32 = 1;
const SALT: &[u8] = b"ninelives vm-backup repository v1";

/// Why something was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// Opening failed: the wrong key, another object's bytes, or a change.
    Sealed,
    /// A chunk whose bytes do not give its id.
    Id,
    /// A manifest's text, and what is wrong with it.
    Manifest(String),
    /// The system's random source failed.
    Random,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sealed => f.write_str("does not open with this key"),
            Self::Id => f.write_str("chunk bytes do not match its id"),
            Self::Manifest(why) => write!(f, "manifest: {why}"),
            Self::Random => f.write_str("no randomness"),
        }
    }
}

impl std::error::Error for FormatError {}

/// A chunk's id: HMAC-SHA256 of its bytes under the id key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkId(pub [u8; 32]);

impl ChunkId {
    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut out = [0u8; 32];
        for (o, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
            let text = std::str::from_utf8(pair).ok()?;
            *o = u8::from_str_radix(text, 16).ok()?;
        }
        Some(Self(out))
    }

    /// The object key under the repository's prefix.
    pub fn object(&self, prefix: &str) -> String {
        let hex = self.hex();
        let shard = hex.get(..2).unwrap_or_default();
        format!("{prefix}/chunks/{shard}/{hex}")
    }

    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(self.0.get(..NONCE_LEN).unwrap_or(&[0; NONCE_LEN]));
        n
    }
}

/// The keys derived from the repository key: one for chunk ids, one for
/// sealing, one for the fingerprint `config` shows.
pub struct RepoKey {
    id: hmac::Key,
    seal: LessSafeKey,
    fingerprint: [u8; 16],
}

impl fmt::Debug for RepoKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RepoKey({})", self.fingerprint_hex())
    }
}

fn expand_hmac(prk: &Prk, info: &[u8]) -> Result<hmac::Key, FormatError> {
    prk.expand(&[info], HMAC_SHA256)
        .map(hmac::Key::from)
        .map_err(|_| FormatError::Sealed)
}

impl RepoKey {
    /// Derives the keys from the 32-byte repository key with HKDF-SHA256.
    pub fn new(key: &[u8; 32]) -> Result<Self, FormatError> {
        let prk = Salt::new(HKDF_SHA256, SALT).extract(key);
        let id = expand_hmac(&prk, b"chunk id")?;
        let seal = prk
            .expand(&[b"seal"], &CHACHA20_POLY1305)
            .map(UnboundKey::from)
            .map(LessSafeKey::new)
            .map_err(|_| FormatError::Sealed)?;
        let tag = hmac::sign(&expand_hmac(&prk, b"fingerprint")?, b"fingerprint");
        let mut fingerprint = [0u8; 16];
        fingerprint.copy_from_slice(tag.as_ref().get(..16).unwrap_or(&[0; 16]));
        Ok(Self {
            id,
            seal,
            fingerprint,
        })
    }

    pub fn fingerprint_hex(&self) -> String {
        let mut s = String::with_capacity(32);
        for b in self.fingerprint {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn chunk_id(&self, bytes: &[u8]) -> ChunkId {
        let mut id = [0u8; 32];
        id.copy_from_slice(hmac::sign(&self.id, bytes).as_ref());
        ChunkId(id)
    }

    /// Seals a chunk: its id, and the object's bytes. The nonce is the id's
    /// first 12 bytes, so the same chunk always gives the same object.
    pub fn seal_chunk(&self, bytes: &[u8]) -> Result<(ChunkId, Vec<u8>), FormatError> {
        let id = self.chunk_id(bytes);
        let mut out = bytes.to_vec();
        self.seal
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(id.nonce()),
                Aad::from(id.0),
                &mut out,
            )
            .map_err(|_| FormatError::Sealed)?;
        Ok((id, out))
    }

    /// Opens a chunk object fetched as `id`, and checks that its bytes give
    /// that id, so a chunk stored under another's name is refused.
    pub fn open_chunk(&self, id: &ChunkId, mut object: Vec<u8>) -> Result<Vec<u8>, FormatError> {
        let n = self
            .seal
            .open_in_place(
                Nonce::assume_unique_for_key(id.nonce()),
                Aad::from(id.0),
                &mut object,
            )
            .map_err(|_| FormatError::Sealed)?
            .len();
        object.truncate(n);
        if self.chunk_id(&object) != *id {
            return Err(FormatError::Id);
        }
        Ok(object)
    }

    /// Seals a manifest stored at `object_key`: a random nonce, then the
    /// sealed text.
    pub fn seal_manifest(&self, object_key: &str, text: &str) -> Result<Vec<u8>, FormatError> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| FormatError::Random)?;
        let mut body = text.as_bytes().to_vec();
        self.seal
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(object_key.as_bytes()),
                &mut body,
            )
            .map_err(|_| FormatError::Sealed)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open_manifest(&self, object_key: &str, object: &[u8]) -> Result<String, FormatError> {
        let (nonce, body) = object
            .split_at_checked(NONCE_LEN)
            .ok_or(FormatError::Sealed)?;
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(nonce);
        let mut body = body.to_vec();
        let len = self
            .seal
            .open_in_place(
                Nonce::assume_unique_for_key(n),
                Aad::from(object_key.as_bytes()),
                &mut body,
            )
            .map_err(|_| FormatError::Sealed)?
            .len();
        body.truncate(len);
        String::from_utf8(body).map_err(|_| FormatError::Manifest("not UTF-8".into()))
    }
}

/// The plain `config` object: format, chunk size and key fingerprint.
pub fn config_text(key: &RepoKey) -> String {
    format!(
        "format {FORMAT}\nchunk {CHUNK}\nkey {}\n",
        key.fingerprint_hex()
    )
}

/// One disk in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDisk {
    pub serial: String,
    pub length: u64,
    /// Stored chunks by offset, increasing; offsets left out are zeros.
    pub chunks: Vec<(u64, ChunkId)>,
}

/// What one backup holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub vm: String,
    pub backup: String,
    /// Seconds since 1970, from the log.
    pub time: i64,
    /// The VM's spec as the log held it when the backup was taken, as one
    /// line of text (compact JSON), so a restore needs only the bucket.
    /// Nothing here reads it.
    pub spec: String,
    pub disks: Vec<ManifestDisk>,
}

fn name_ok(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    !s.is_empty() && s.len() <= 64 && !s.starts_with('-') && s.bytes().all(ok)
}

fn serial_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn spec_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SPEC && !s.chars().any(char::is_control)
}

impl Manifest {
    /// The object key under the repository's prefix.
    pub fn object(&self, prefix: &str) -> String {
        format!("{prefix}/backups/{}/{}", self.vm, self.backup)
    }

    pub fn check(&self) -> Result<(), FormatError> {
        let bad = |s: &str| Err(FormatError::Manifest(s.to_owned()));
        if !name_ok(&self.vm) || !name_ok(&self.backup) {
            return bad("vm or backup id");
        }
        if !(0..=crate::MAX_TIME).contains(&self.time) {
            return bad("time");
        }
        if !spec_ok(&self.spec) {
            return bad("spec");
        }
        if self.disks.is_empty() || self.disks.len() > MAX_DISKS {
            return bad("number of disks");
        }
        for (i, d) in self.disks.iter().enumerate() {
            if !serial_ok(&d.serial)
                || self
                    .disks
                    .iter()
                    .skip(i.saturating_add(1))
                    .any(|e| e.serial == d.serial)
            {
                return bad("disk serial");
            }
            let mut last: Option<u64> = None;
            for &(offset, _) in &d.chunks {
                if !offset.is_multiple_of(CHUNK)
                    || offset >= d.length
                    || last.is_some_and(|l| offset <= l)
                {
                    return bad("chunk offset");
                }
                last = Some(offset);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> String {
        let mut s = format!(
            "format {FORMAT}\nvm {}\nbackup {}\ntime {}\nspec {}\n",
            self.vm, self.backup, self.time, self.spec
        );
        for d in &self.disks {
            let _ = writeln!(s, "disk {} {}", d.serial, d.length);
            for (offset, id) in &d.chunks {
                let _ = writeln!(s, "chunk {offset} {}", id.hex());
            }
        }
        s
    }

    /// Parses what [`Manifest::encode`] writes, and nothing else.
    pub fn decode(text: &str) -> Result<Self, FormatError> {
        let bad = |s: &str| FormatError::Manifest(s.to_owned());
        let mut lines = text.lines();
        let mut field = |name: &str| -> Result<&str, FormatError> {
            lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|r| r.strip_prefix(' '))
                .ok_or_else(|| bad(&format!("expected {name}")))
        };
        if field("format")? != FORMAT.to_string() {
            return Err(bad("format"));
        }
        let vm = field("vm")?.to_owned();
        let backup = field("backup")?.to_owned();
        let time = field("time")?.parse().map_err(|_| bad("time"))?;
        let spec = field("spec")?.to_owned();
        let mut disks: Vec<ManifestDisk> = Vec::new();
        for line in lines {
            if let Some(rest) = line.strip_prefix("disk ") {
                let (serial, length) = rest.split_once(' ').ok_or_else(|| bad("disk"))?;
                let length = length.parse().map_err(|_| bad("disk length"))?;
                disks.push(ManifestDisk {
                    serial: serial.to_owned(),
                    length,
                    chunks: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("chunk ") {
                let (offset, id) = rest.split_once(' ').ok_or_else(|| bad("chunk"))?;
                let offset = offset.parse().map_err(|_| bad("chunk offset"))?;
                let id = ChunkId::from_hex(id).ok_or_else(|| bad("chunk id"))?;
                disks
                    .last_mut()
                    .ok_or_else(|| bad("chunk before disk"))?
                    .chunks
                    .push((offset, id));
            } else {
                return Err(bad("unknown line"));
            }
        }
        let m = Self {
            vm,
            backup,
            time,
            spec,
            disks,
        };
        m.check()?;
        if m.encode() != text {
            return Err(bad("not as nl-backup writes it"));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests;
