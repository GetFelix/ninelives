//! The brokers' lease keys: the Ed25519 seeds every broker of a cluster signs
//! and checks its lease tokens with (Felix's `FELIX_LEASE_TOKEN_KEY_FILE`).
//! The issuer makes them and gives them to the machines that run a broker, in
//! Issued ([join.md](../../docs/components/join.md), "The lease keys").

use zeroize::Zeroizing;

use crate::pem;

/// The bytes of one key: an Ed25519 seed.
pub const LEASE_KEY_LEN: usize = 32;
/// The most keys a cluster has at once: a rotation needs two.
pub const MAX_LEASE_KEYS: usize = 4;

/// One to [`MAX_LEASE_KEYS`] seeds. The first signs and all of them verify.
/// Secret: zeroed when dropped, and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct LeaseKeys(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for LeaseKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeaseKeys { .. }")
    }
}

impl LeaseKeys {
    /// The seeds, one after the other. `None` for none, too many, part of
    /// one or one that comes twice.
    #[must_use]
    pub fn new(seeds: &[u8]) -> Option<Self> {
        let (keys, rest) = seeds.as_chunks::<LEASE_KEY_LEN>();
        let twice = keys
            .iter()
            .enumerate()
            .any(|(i, k)| keys.iter().take(i).any(|earlier| earlier == k));
        (rest.is_empty() && (1..=MAX_LEASE_KEYS).contains(&keys.len()) && !twice)
            .then(|| Self(Zeroizing::new(seeds.to_vec())))
    }

    /// The seeds, one after the other, as [`LeaseKeys::new`] takes them.
    #[must_use]
    pub fn seeds(&self) -> &[u8] {
        &self.0
    }

    /// The file Felix's brokers read: each seed in base64, one a line, the
    /// signing key first.
    #[must_use]
    pub fn file(&self) -> Zeroizing<Vec<u8>> {
        // Never grows, so no copy of a key is left behind.
        let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(self.0.len())));
        for seed in self.0.chunks(LEASE_KEY_LEN) {
            pem::base64(&mut text, seed);
        }
        text
    }

    /// Reads back Felix's lease-keys file (each 32-byte seed in base64 on its
    /// own line, LF-terminated, signing key first). Returns `None` on empty,
    /// malformed, duplicate, or out-of-range key sets.
    #[must_use]
    pub fn from_file(text: &[u8]) -> Option<Self> {
        // Each 32-byte seed encodes to 44 base64 chars + '\n' = 45 bytes.
        const LINE_BYTES: usize = 45;
        if text.is_empty()
            || text.len() > MAX_LEASE_KEYS.saturating_mul(LINE_BYTES)
            || !text.ends_with(b"\n")
        {
            return None;
        }
        let mut seeds = Zeroizing::new(Vec::with_capacity(
            MAX_LEASE_KEYS.saturating_mul(LEASE_KEY_LEN),
        ));
        for line in text.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let mut framed = Zeroizing::new(Vec::with_capacity(pem::capacity(LEASE_KEY_LEN)));
            framed.extend_from_slice(b"-----BEGIN K-----\n");
            framed.extend_from_slice(line);
            framed.push(b'\n');
            framed.extend_from_slice(b"-----END K-----\n");
            let decoded = pem::decode("K", &framed)?;
            if decoded.len() != LEASE_KEY_LEN {
                return None;
            }
            seeds.extend_from_slice(&decoded);
        }
        let keys = Self::new(&seeds)?;
        // Strict canonical form: re-encoding must match the input byte-for-byte.
        (keys.file().as_slice() == text).then_some(keys)
    }

    /// Number of lease keys held (1 to [`MAX_LEASE_KEYS`]).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len() / LEASE_KEY_LEN
    }

    /// Always `false`: a [`LeaseKeys`] holds at least one seed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The active signing key (the first seed in the set).
    #[must_use]
    pub fn signing_key(&self) -> Option<&[u8; LEASE_KEY_LEN]> {
        self.0.first_chunk::<LEASE_KEY_LEN>()
    }

    /// Rotation step 1: appends `next` as an additional verifying key while
    /// keeping the current signing key first. Returns `None` if already at
    /// [`MAX_LEASE_KEYS`] or if `next` is already present.
    #[must_use]
    pub fn stage(&self, next: [u8; LEASE_KEY_LEN]) -> Option<Self> {
        let mut combined = Zeroizing::new(Vec::with_capacity(
            self.0.len().saturating_add(LEASE_KEY_LEN),
        ));
        combined.extend_from_slice(&self.0);
        combined.extend_from_slice(&next);
        Self::new(&combined)
    }

    /// Rotation step 2: puts `next` first as the signing key while retaining
    /// the existing keys for verification (deduplicating `next` if it was
    /// already staged). Returns `None` if adding a brand-new key would exceed
    /// [`MAX_LEASE_KEYS`].
    #[must_use]
    pub fn promote(&self, next: [u8; LEASE_KEY_LEN]) -> Option<Self> {
        let mut combined = Zeroizing::new(Vec::with_capacity(
            self.0.len().saturating_add(LEASE_KEY_LEN),
        ));
        combined.extend_from_slice(&next);
        for seed in self.0.chunks(LEASE_KEY_LEN) {
            if seed != next.as_slice() {
                combined.extend_from_slice(seed);
            }
        }
        Self::new(&combined)
    }

    /// Rotation step 3: drops the oldest verifying key once every broker has
    /// moved to the promoted signing key. Returns `None` if only one key is
    /// held (a cluster must always keep at least one signing key).
    #[must_use]
    pub fn retire_oldest(&self) -> Option<Self> {
        let keep = self.0.len().checked_sub(LEASE_KEY_LEN)?;
        Self::new(self.0.get(..keep)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_to_four_different_seeds_are_lease_keys() {
        let seeds = |n: u8| -> Vec<u8> { (0..n).flat_map(|i| [i; LEASE_KEY_LEN]).collect() };
        for n in 1..=4 {
            let keys = LeaseKeys::new(&seeds(n)).unwrap();
            assert_eq!(keys.seeds(), seeds(n));
            assert_eq!(keys.len(), usize::from(n));
            assert!(!keys.is_empty());
            assert_eq!(keys.signing_key(), Some(&[0u8; LEASE_KEY_LEN]));
        }
        assert_eq!(LeaseKeys::new(&[]), None);
        assert_eq!(LeaseKeys::new(&seeds(5)), None);
        assert_eq!(LeaseKeys::new(&[7; 33]), None);
        assert_eq!(LeaseKeys::new(&[7; 64]), None);
    }

    #[test]
    fn felix_s_file_is_a_seed_in_base64_a_line_the_signing_key_first() {
        let keys = LeaseKeys::new(&[[0u8; 32], [0xff; 32]].concat()).unwrap();
        let file = keys.file();
        assert_eq!(
            std::str::from_utf8(&file).unwrap(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             //////////////////////////////////////////8=\n"
        );
        assert_eq!(LeaseKeys::from_file(&file), Some(keys));
        assert_eq!(LeaseKeys::from_file(b""), None);
        assert_eq!(LeaseKeys::from_file(b"not-base64\n"), None);
        // Duplicate lines or missing trailing newline are refused.
        let dup = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
                    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
        assert_eq!(LeaseKeys::from_file(dup), None);
        assert_eq!(
            LeaseKeys::from_file(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            None
        );
    }

    #[test]
    fn rotation_stages_promotes_and_retires_the_old_key() {
        let k1 = [1u8; LEASE_KEY_LEN];
        let k2 = [2u8; LEASE_KEY_LEN];
        let keys = LeaseKeys::new(&k1).unwrap();
        // Cannot retire the sole key.
        assert_eq!(keys.retire_oldest(), None);
        // Step 1: stage k2 as verifier; k1 stays signing key.
        let staged = keys.stage(k2).unwrap();
        assert_eq!(staged.len(), 2);
        assert_eq!(staged.signing_key(), Some(&k1));
        assert_eq!(staged.stage(k2), None);
        // Step 2: promote k2 to signing key; k1 remains for verification.
        let promoted = staged.promote(k2).unwrap();
        assert_eq!(promoted.len(), 2);
        assert_eq!(promoted.signing_key(), Some(&k2));
        // Step 3: retire k1 once every broker has moved.
        let rotated = promoted.retire_oldest().unwrap();
        assert_eq!(rotated.len(), 1);
        assert_eq!(rotated.signing_key(), Some(&k2));
    }

    #[test]
    fn debug_shows_no_key() {
        let keys = LeaseKeys::new(&[7; 32]).unwrap();
        assert_eq!(format!("{keys:?}"), "LeaseKeys { .. }");
    }
}
