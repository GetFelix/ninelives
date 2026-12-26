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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_to_four_different_seeds_are_lease_keys() {
        let seeds = |n: u8| -> Vec<u8> { (0..n).flat_map(|i| [i; LEASE_KEY_LEN]).collect() };
        for n in 1..=4 {
            assert_eq!(LeaseKeys::new(&seeds(n)).unwrap().seeds(), seeds(n));
        }
        assert_eq!(LeaseKeys::new(&[]), None);
        assert_eq!(LeaseKeys::new(&seeds(5)), None);
        assert_eq!(LeaseKeys::new(&[7; 33]), None);
        assert_eq!(LeaseKeys::new(&[7; 64]), None);
    }

    #[test]
    fn felix_s_file_is_a_seed_in_base64_a_line_the_signing_key_first() {
        let keys = LeaseKeys::new(&[[0u8; 32], [0xff; 32]].concat()).unwrap();
        assert_eq!(
            std::str::from_utf8(&keys.file()).unwrap(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             //////////////////////////////////////////8=\n"
        );
    }

    #[test]
    fn debug_shows_no_key() {
        let keys = LeaseKeys::new(&[7; 32]).unwrap();
        assert_eq!(format!("{keys:?}"), "LeaseKeys { .. }");
    }
}
