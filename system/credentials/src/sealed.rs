//! A value, sealed on the device of the person who sets it.
//!
//! The value is encrypted with a data key that is drawn for it, together with
//! its full name, version and targets. The data key is sealed to the key of
//! each core machine and to the recovery key, each in an entry beside it, so a
//! core machine that joins adds an entry and changes no hash.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement;
use aws_lc_rs::digest::{Context, Digest, SHA256, digest};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256;
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke as _, HpkePrivateKey, HpkePublicKey};
use zeroize::Zeroizing;

use crate::codec::{In, Out, Unreadable, unhex};
use crate::name::Name;
use crate::target::Targets;

/// The longest value.
pub const MAX_VALUE: usize = 8 << 10;
/// What AES-GCM adds.
const TAG: usize = 16;

pub use crate::request::Hash;

pub(crate) fn sha256(bytes: &[u8]) -> Hash {
    fixed(&digest(&SHA256, bytes))
}

fn fixed(digest: &Digest) -> Hash {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest.as_ref());
    hash
}

/// Something couldn't be opened: another key, another name, or changed bytes.
/// It isn't said which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

/// A credential's value, wiped when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// 1 byte to 8 KiB.
    pub fn new(value: Vec<u8>) -> Option<Secret> {
        let value = Zeroizing::new(value);
        (1..=MAX_VALUE)
            .contains(&value.len())
            .then_some(Secret(value))
    }

    /// A value that nobody has seen, for `credential/make`.
    pub fn draw(bytes: u8) -> Option<Secret> {
        let mut value = Zeroizing::new(vec![0; usize::from(bytes)]);
        aws_lc_rs::rand::fill(&mut value).ok()?;
        Some(Secret(value)).filter(|s| !s.0.is_empty())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A public key that something is sealed to: a point on P-256, uncompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicKey([u8; 65]);

impl PublicKey {
    pub fn new(point: &[u8]) -> Option<PublicKey> {
        let point: [u8; 65] = point.try_into().ok()?;
        (point.first() == Some(&4)).then_some(PublicKey(point))
    }

    /// As a rule of the cluster names the recovery key.
    pub fn from_hex(text: &str) -> Option<PublicKey> {
        PublicKey::new(&unhex(text)?)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn id(&self) -> Hash {
        sha256(&self.0)
    }

    /// Seals `plain` to this key with HPKE. Opening needs the same `info`.
    pub(crate) fn seal(&self, info: &[u8], plain: &[u8]) -> Result<Boxed, Closed> {
        let to = HpkePublicKey(self.0.to_vec());
        let (encapsulated, sealed) = DH_KEM_P256_HKDF_SHA256_AES_256
            .seal(info, &[], plain, &to)
            .map_err(|_| Closed)?;
        let encapsulated = PublicKey::new(&encapsulated.0).ok_or(Closed)?;
        Ok(Boxed {
            encapsulated,
            sealed,
        })
    }
}

/// What HPKE makes: its own public key, and the sealed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Boxed {
    encapsulated: PublicKey,
    sealed: Vec<u8>,
}

impl Boxed {
    pub(crate) fn write(&self, out: &mut Out) {
        out.fixed(&self.encapsulated.0).bytes(&self.sealed);
    }

    pub(crate) fn read(from: &mut In<'_>, max: usize) -> Result<Boxed, Unreadable> {
        let encapsulated = PublicKey::new(&from.fixed::<65>()?).ok_or(Unreadable)?;
        let sealed = from.bytes()?;
        let most = max.saturating_add(TAG);
        match sealed.len() <= most {
            true => Ok(Boxed {
                encapsulated,
                sealed: sealed.to_vec(),
            }),
            false => Err(Unreadable),
        }
    }
}

/// How a recovery key on paper begins.
const PAPER: &str = "nl-recovery";

fn check(secret: &[u8]) -> [u8; 4] {
    let mut hash = Context::new(&SHA256);
    hash.update(b"ninelives recovery key\0");
    hash.update(secret);
    let [a, b, c, d, ..] = fixed(&hash.finish());
    [a, b, c, d]
}

/// A private key that things are sealed to: a core machine's, the recovery
/// key, or one that is made for a single ask.
pub struct SealingKey {
    private: HpkePrivateKey,
    public: PublicKey,
}

impl SealingKey {
    /// `None` only if the machine has no randomness.
    pub fn generate() -> Option<SealingKey> {
        let (public, private) = DH_KEM_P256_HKDF_SHA256_AES_256.generate_key_pair().ok()?;
        Some(SealingKey {
            private,
            public: PublicKey::new(&public.0)?,
        })
    }

    /// From what [`SealingKey::to_bytes`] gave.
    pub fn from_bytes(kept: &[u8]) -> Option<SealingKey> {
        let (private, public) = kept.split_at_checked(32)?;
        let key = SealingKey {
            private: HpkePrivateKey::from(private.to_vec()),
            public: PublicKey::new(public)?,
        };
        // Both halves belong together: it opens what is sealed to it.
        let sealed = key.public.seal(b"", b"").ok()?;
        key.open(b"", &sealed).ok().map(|_| key)
    }

    /// The private key and the public one, for the file that keeps them.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([self.private.secret_bytes(), &self.public.0].concat())
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// The private key as a person keeps the recovery key on paper: in groups
    /// of four, with a check at the end that finds a mistake in copying.
    pub fn to_paper(&self) -> Zeroizing<String> {
        let secret = self.private.secret_bytes();
        let check = check(secret);
        // At its full length from the start: a string that grows leaves what
        // it held behind in memory.
        let mut text = Zeroizing::new(String::with_capacity(PAPER.len().saturating_add(96)));
        text.push_str(PAPER);
        for (at, byte) in secret.iter().chain(&check).enumerate() {
            if at % 2 == 0 {
                text.push('-');
            }
            for half in [byte >> 4, byte & 15] {
                text.extend(char::from_digit(half.into(), 16));
            }
        }
        text
    }

    /// From what [`SealingKey::to_paper`] gave, with or without its dashes,
    /// and with spaces and capitals as people write them.
    pub fn from_paper(text: &str) -> Option<SealingKey> {
        let mut plain = Zeroizing::new(String::with_capacity(text.len()));
        let written = text.chars().filter(|c| *c != '-' && !c.is_whitespace());
        plain.extend(written.map(|c| c.to_ascii_lowercase()));
        let kept = Zeroizing::new(unhex(plain.strip_prefix(&PAPER.replace('-', ""))?)?);
        let (secret, given) = kept.split_at_checked(32)?;
        if given != check(secret) {
            return None;
        }
        let private = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, secret);
        let public = private.ok()?.compute_public_key().ok()?;
        SealingKey::from_bytes(&Zeroizing::new([secret, public.as_ref()].concat()))
    }

    pub(crate) fn open(&self, info: &[u8], sealed: &Boxed) -> Result<Zeroizing<Vec<u8>>, Closed> {
        let encapsulated = EncapsulatedSecret(sealed.encapsulated.0.to_vec());
        DH_KEM_P256_HKDF_SHA256_AES_256
            .open(&encapsulated, info, &[], &sealed.sealed, &self.private)
            .map(Zeroizing::new)
            .map_err(|_| Closed)
    }
}

/// The key that one value is encrypted with.
pub struct DataKey(Zeroizing<[u8; 32]>);

impl DataKey {
    fn cipher(&self) -> Result<LessSafeKey, Closed> {
        let key = UnboundKey::new(&AES_256_GCM, self.0.as_slice()).map_err(|_| Closed)?;
        Ok(LessSafeKey::new(key))
    }

    /// Says which key it is and nothing about it. AES-GCM alone doesn't: with
    /// two keys that were chosen for it, one ciphertext opens to two values
    /// (C8).
    fn commitment(&self) -> Hash {
        let mut hash = Context::new(&SHA256);
        hash.update(b"ninelives credential data key\0");
        hash.update(self.0.as_slice());
        fixed(&hash.finish())
    }

    /// Seals it to one core machine's key or the recovery key.
    pub fn seal_to(&self, to: &PublicKey, sealed: &Sealed) -> Result<KeyEntry, Closed> {
        let value = sealed.hash();
        Ok(KeyEntry {
            value,
            to: to.id(),
            key: to.seal(&KeyEntry::info(&value), self.0.as_slice())?,
        })
    }
}

/// A sealed value, as it is in the cache `credentials` under its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub name: Name,
    pub version: u32,
    pub targets: Targets,
    commitment: Hash,
    value: Vec<u8>,
}

impl Sealed {
    /// Encrypts a value under a data key that is drawn for it.
    pub fn new(
        name: Name,
        version: u32,
        targets: Targets,
        value: &Secret,
    ) -> Result<(Sealed, DataKey), Closed> {
        let mut key = DataKey(Zeroizing::new([0; 32]));
        aws_lc_rs::rand::fill(key.0.as_mut_slice()).map_err(|_| Closed)?;
        // With room for the tag. Otherwise the vector moves when it is added,
        // and leaves the plain value behind in memory.
        let mut plain = Vec::with_capacity(value.0.len().saturating_add(TAG));
        plain.extend_from_slice(value.as_bytes());
        let mut sealed = Sealed {
            name,
            version,
            targets,
            commitment: key.commitment(),
            value: plain,
        };
        let bound = Aad::from(sealed.head().done());
        // The key encrypts this and nothing else, so its nonce is always 0.
        let nonce = Nonce::assume_unique_for_key([0; 12]);
        key.cipher()?
            .seal_in_place_append_tag(nonce, bound, &mut sealed.value)
            .map_err(|_| Closed)?;
        Ok((sealed, key))
    }

    /// The value, if this is the data key it was encrypted with.
    pub fn open(&self, key: &DataKey) -> Result<Secret, Closed> {
        if key.commitment() != self.commitment {
            return Err(Closed);
        }
        let bound = Aad::from(self.head().done());
        let nonce = Nonce::assume_unique_for_key([0; 12]);
        let mut value = Zeroizing::new(self.value.clone());
        let plain = key
            .cipher()?
            .open_in_place(nonce, bound, &mut value)
            .map_err(|_| Closed)?;
        Secret::new(plain.to_vec()).ok_or(Closed)
    }

    /// Opens the data key from `entry` with `using` (for example the offline
    /// recovery key when replacing a sole core machine) and seals it to `to`,
    /// checking that the data key matches and opens this sealed value.
    pub fn reseal(
        &self,
        entry: &KeyEntry,
        using: &SealingKey,
        to: &PublicKey,
    ) -> Result<KeyEntry, Closed> {
        if entry.value != self.hash() {
            return Err(Closed);
        }
        let key = entry.open(using)?;
        let _ = self.open(&key)?;
        key.seal_to(to, self)
    }

    /// What its entries, the request and the books call it.
    pub fn hash(&self) -> Hash {
        sha256(&self.encode())
    }

    fn head(&self) -> Out {
        let mut out = Out::new("sealed");
        self.name.write(&mut out);
        out.u32(self.version);
        self.targets.write(&mut out);
        out.fixed(&self.commitment);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        self.head().bytes(&self.value).done()
    }

    pub fn decode(raw: &[u8]) -> Result<Sealed, Unreadable> {
        let mut from = In::new(raw, "sealed")?;
        let sealed = Sealed {
            name: Name::read_credential(&mut from)?,
            version: from.u32()?,
            targets: Targets::read(&mut from)?,
            commitment: from.fixed()?,
            value: from.bytes()?.to_vec(),
        };
        from.end()?;
        let long = TAG.saturating_add(1)..=MAX_VALUE.saturating_add(TAG);
        Some(sealed)
            .filter(|s| long.contains(&s.value.len()))
            .ok_or(Unreadable)
    }
}

/// A value's data key, sealed to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The hash of the value it is for.
    pub value: Hash,
    /// The [`PublicKey::id`] it is sealed to.
    pub to: Hash,
    key: Boxed,
}

impl KeyEntry {
    fn info(value: &Hash) -> Vec<u8> {
        Out::new("data key").fixed(value).done()
    }

    /// The data key, if it was sealed to this key for this value.
    pub fn open(&self, key: &SealingKey) -> Result<DataKey, Closed> {
        let opened = key.open(&KeyEntry::info(&self.value), &self.key)?;
        let bytes: &[u8; 32] = opened.as_slice().try_into().map_err(|_| Closed)?;
        Ok(DataKey(Zeroizing::new(*bytes)))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new("entry");
        out.fixed(&self.value).fixed(&self.to);
        self.key.write(&mut out);
        out.done()
    }

    pub fn decode(raw: &[u8]) -> Result<KeyEntry, Unreadable> {
        let mut from = In::new(raw, "entry")?;
        let entry = KeyEntry {
            value: from.fixed()?,
            to: from.fixed()?,
            key: Boxed::read(&mut from, 32)?,
        };
        from.end()?;
        Ok(entry)
    }
}
