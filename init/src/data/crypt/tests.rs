#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::time::Duration;

use super::*;
use crate::config::{self, DataEncryption, Machine};
use crate::data::tpm_seal::{ALG_SHA256, PcrPolicy, SealedKeyBlob, TpmSealer};
use crate::data::{self, DataOps, Partition};

fn sample_key_bytes(seed: u8) -> [u8; VOLUME_KEY_LEN] {
    let mut raw = [0u8; VOLUME_KEY_LEN];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::try_from((i * 11 + usize::from(seed) * 17 + 3) % 251)
            .unwrap()
            .wrapping_add(1);
    }
    raw
}

fn valid_luks2_header(label: &str) -> [u8; LUKS2_HEADER_SIZE] {
    let hdr = Luks2Header {
        hdr_size: 16 * 1024,
        seqid: 1,
        label: label.to_owned(),
        uuid: "12345678-1234-5678-9abc-123456789abc".to_owned(),
        subsystem: "ninelives".to_owned(),
    };
    hdr.encode(&[0x5a; 64]).unwrap()
}

/// Deterministic mock TPM 2.0 sealer that tracks PCR banks, seals keys bound
/// to PCR digests, and fails closed on PCR mismatch or unavailability.
struct MockTpm {
    available: bool,
    pcrs: [[u8; 32]; 24],
    sealed: BTreeMap<Vec<u8>, (u32, [u8; 32], [u8; VOLUME_KEY_LEN])>,
    next_id: u64,
    seal_calls: usize,
    unseal_calls: usize,
}

impl MockTpm {
    fn new() -> Self {
        let mut pcrs = [[0u8; 32]; 24];
        for (i, pcr) in pcrs.iter_mut().enumerate() {
            *pcr = sha256(&[b'M', u8::try_from(i).unwrap()]);
        }
        Self {
            available: true,
            pcrs,
            sealed: BTreeMap::new(),
            next_id: 1,
            seal_calls: 0,
            unseal_calls: 0,
        }
    }

    fn absent() -> Self {
        let mut t = Self::new();
        t.available = false;
        t
    }

    fn digest_for(&self, policy: &PcrPolicy) -> [u8; 32] {
        let mut concat = Vec::new();
        for &pcr in policy.pcrs() {
            concat.extend_from_slice(&self.pcrs[usize::from(pcr)]);
        }
        sha256(&concat)
    }
}

impl TpmSealer for MockTpm {
    fn is_available(&mut self) -> bool {
        self.available
    }

    fn seal(&mut self, key: &VolumeKey, policy: &PcrPolicy) -> Result<SealedKeyBlob, CryptError> {
        self.seal_calls += 1;
        if !self.available {
            return Err(CryptError::TpmUnavailable);
        }
        let id = self.next_id.to_be_bytes().to_vec();
        self.next_id += 1;
        let digest = self.digest_for(policy);
        self.sealed
            .insert(id.clone(), (policy.mask(), digest, *key.as_bytes()));
        Ok(SealedKeyBlob {
            pcr_bank: ALG_SHA256,
            pcr_mask: policy.mask(),
            min_version: 0,
            public: b"mock-pub".to_vec(),
            private: id,
        })
    }

    fn unseal(
        &mut self,
        blob: &SealedKeyBlob,
        policy: &PcrPolicy,
    ) -> Result<VolumeKey, CryptError> {
        self.unseal_calls += 1;
        if !self.available {
            return Err(CryptError::TpmUnavailable);
        }
        if blob.pcr_bank != ALG_SHA256 || blob.pcr_mask != policy.mask() {
            return Err(CryptError::PcrMismatch);
        }
        let Some((mask, sealed_digest, raw)) = self.sealed.get(&blob.private) else {
            return Err(CryptError::UnsealFailed(13));
        };
        if *mask != policy.mask() || *sealed_digest != self.digest_for(policy) {
            return Err(CryptError::PcrMismatch);
        }
        VolumeKey::from_bytes(*raw)
    }
}

/// Deterministic in-memory LUKS2 / dm-crypt backend exercising every state
/// transition without requiring root or loop devices.
struct MockCrypt {
    header: [u8; LUKS2_HEADER_SIZE],
    keyslot0: Option<[u8; VOLUME_KEY_LEN]>,
    token: Option<String>,
    mapped: Option<String>,
    fs_formatted: bool,
    dev_keyfiles: BTreeMap<String, [u8; VOLUME_KEY_LEN]>,
    next_seed: u8,
    last_spec: Option<LuksFormatSpec>,
    format_calls: usize,
    open_calls: usize,
    fs_format_calls: usize,
    close_calls: usize,
    wipe_calls: usize,
    fail_format: bool,
    fail_fs_format: bool,
}

impl MockCrypt {
    fn blank() -> Self {
        Self {
            header: [0u8; LUKS2_HEADER_SIZE],
            keyslot0: None,
            token: None,
            mapped: None,
            fs_formatted: false,
            dev_keyfiles: BTreeMap::new(),
            next_seed: 1,
            last_spec: None,
            format_calls: 0,
            open_calls: 0,
            fs_format_calls: 0,
            close_calls: 0,
            wipe_calls: 0,
            fail_format: false,
            fail_fs_format: false,
        }
    }

    fn with_header(header: [u8; LUKS2_HEADER_SIZE]) -> Self {
        let mut m = Self::blank();
        m.header = header;
        m
    }
}

impl CryptBackend for MockCrypt {
    fn probe_header(&mut self, _device: &str) -> Result<[u8; LUKS2_HEADER_SIZE], CryptError> {
        Ok(self.header)
    }

    fn random_key(&mut self) -> Result<VolumeKey, CryptError> {
        let raw = sample_key_bytes(self.next_seed);
        self.next_seed = self.next_seed.wrapping_add(1);
        VolumeKey::from_bytes(raw)
    }

    fn luks_format(
        &mut self,
        _device: &str,
        key: &VolumeKey,
        spec: &LuksFormatSpec,
        sealed_token: Option<&SealedKeyBlob>,
    ) -> Result<(), CryptError> {
        self.format_calls += 1;
        if self.fail_format {
            return Err(CryptError::FormatFailed(5));
        }
        self.last_spec = Some(spec.clone());
        self.header = valid_luks2_header(&spec.label);
        self.keyslot0 = Some(*key.as_bytes());
        self.token = match sealed_token {
            Some(blob) => Some(encode_luks2_token(blob)?),
            None => None,
        };
        Ok(())
    }

    fn read_sealed_token(&mut self, _device: &str) -> Result<Option<SealedKeyBlob>, CryptError> {
        match &self.token {
            Some(json) => decode_luks2_token(json).map(Some),
            None => Ok(None),
        }
    }

    fn luks_open(
        &mut self,
        _device: &str,
        mapping_name: &str,
        key: &VolumeKey,
    ) -> Result<String, CryptError> {
        self.open_calls += 1;
        let Some(expected) = self.keyslot0 else {
            return Err(CryptError::KeyslotErased);
        };
        if key.as_bytes() != &expected {
            return Err(CryptError::OpenFailed(13));
        }
        let dev = format!("mapper/{mapping_name}");
        self.mapped = Some(dev.clone());
        Ok(dev)
    }

    fn format_filesystem(&mut self, _mapped_device: &str) -> Result<(), CryptError> {
        self.fs_format_calls += 1;
        if self.fail_fs_format {
            return Err(CryptError::FilesystemFormatFailed(5));
        }
        self.fs_formatted = true;
        Ok(())
    }

    fn luks_close(&mut self, _mapping_name: &str) -> Result<(), CryptError> {
        self.close_calls += 1;
        self.mapped = None;
        Ok(())
    }

    fn luks_wipe(&mut self, _device: &str) -> Result<(), CryptError> {
        self.wipe_calls += 1;
        self.keyslot0 = None;
        self.token = None;
        self.header.fill(0);
        self.header[..WIPED_MARKER.len()].copy_from_slice(WIPED_MARKER);
        Ok(())
    }

    fn read_dev_keyfile(&mut self, path: &str) -> Result<Option<VolumeKey>, CryptError> {
        match self.dev_keyfiles.get(path) {
            Some(raw) => VolumeKey::from_bytes(*raw).map(Some),
            None => Ok(None),
        }
    }

    fn write_dev_keyfile(&mut self, path: &str, key: &VolumeKey) -> Result<(), CryptError> {
        self.dev_keyfiles.insert(path.to_owned(), *key.as_bytes());
        Ok(())
    }

    fn remove_dev_keyfile(&mut self, path: &str) -> Result<(), CryptError> {
        self.dev_keyfiles.remove(path);
        Ok(())
    }
}

#[test]
fn volume_key_rejects_weak_keys_hides_debug_and_wipe_zeroes_memory() {
    assert_eq!(
        VolumeKey::from_bytes([0u8; VOLUME_KEY_LEN]),
        Err(CryptError::WeakKey)
    );
    // Equal XTS halves (K1 == K2) must be rejected.
    let mut equal_halves = [0u8; VOLUME_KEY_LEN];
    for i in 0..32 {
        let v = u8::try_from(i + 1).unwrap();
        equal_halves[i] = v;
        equal_halves[i + 32] = v;
    }
    assert_eq!(
        VolumeKey::from_bytes(equal_halves),
        Err(CryptError::WeakKey)
    );

    let k = VolumeKey::from_bytes(sample_key_bytes(1)).unwrap();
    assert_eq!(format!("{k:?}"), "VolumeKey(..)");

    // Explicit volatile zeroization clears every byte in place.
    let mut buf = sample_key_bytes(2);
    assert!(buf.iter().any(|&b| b != 0));
    crate::sealed::wipe(&mut buf);
    assert!(buf.iter().all(|&b| b == 0));
}

#[test]
fn luks2_header_encodes_parses_and_detects_single_bit_corruption() {
    let raw = valid_luks2_header("ninelives-data");
    let parsed = Luks2Header::parse(&raw).unwrap();
    assert_eq!(parsed.label, "ninelives-data");
    assert_eq!(parsed.subsystem, "ninelives");
    assert_eq!(parsed.hdr_size, 16 * 1024);
    assert_eq!(parsed.seqid, 1);

    // Flip a single bit in the header body -> checksum mismatch.
    let mut bad_body = raw;
    bad_body[24] ^= 0x01;
    assert_eq!(
        Luks2Header::parse(&bad_body),
        Err(CryptError::CorruptedHeader)
    );

    // Flip a single bit in the checksum itself -> rejected.
    let mut bad_csum = raw;
    bad_csum[LUKS2_CSUM_OFFSET] ^= 0x80;
    assert_eq!(
        Luks2Header::parse(&bad_csum),
        Err(CryptError::CorruptedHeader)
    );

    // LUKS1 version rejected.
    let mut luks1 = raw;
    luks1[7] = 1;
    assert_eq!(Luks2Header::parse(&luks1), Err(CryptError::CorruptedHeader));

    // Non-power-of-two hdr_size rejected.
    let mut bad_size = raw;
    bad_size[8..16].copy_from_slice(&20_000u64.to_be_bytes());
    assert_eq!(
        Luks2Header::parse(&bad_size),
        Err(CryptError::CorruptedHeader)
    );
}

#[test]
fn luks2_token_json_roundtrips_and_refuses_malformed_inputs() {
    let blob = SealedKeyBlob {
        pcr_bank: ALG_SHA256,
        pcr_mask: PcrPolicy::measured_boot().mask(),
        min_version: 7,
        public: vec![0xaa, 0xbb, 0xcc],
        private: vec![0x11, 0x22, 0x33, 0x44],
    };
    let json = encode_luks2_token(&blob).unwrap();
    assert_eq!(decode_luks2_token(&json), Ok(blob));

    for bad in [
        "",
        "not json",
        "{}",
        r#"{"type":"systemd-tpm2","blob":"00"}"#,
        r#"{"type":"ninelives-tpm2","blob":"not-hex"}"#,
        r#"{"type":"ninelives-tpm2","blob":"deadbeef"}"#,
    ] {
        assert_eq!(
            decode_luks2_token(bad),
            Err(CryptError::CorruptedToken),
            "{bad}"
        );
    }
}

#[test]
fn probe_partition_distinguishes_blank_luks2_corrupted_plaintext_wiped_and_unknown() {
    // 1. All zeros -> Blank.
    assert_eq!(
        probe_partition(&[0u8; LUKS2_HEADER_SIZE]),
        PartitionState::Blank
    );

    // 2. Explicit NineLives unformatted marker + zeros -> Blank.
    let mut marked = [0u8; LUKS2_HEADER_SIZE];
    marked[..512].copy_from_slice(&data_marker());
    assert_eq!(probe_partition(&marked), PartitionState::Blank);

    // 3. Single non-zero byte past marker -> UnknownNonEmpty (never Blank!).
    marked[4095] = 1;
    assert_eq!(probe_partition(&marked), PartitionState::UnknownNonEmpty);

    // 4. Valid LUKS2 header -> Luks2.
    let luks = valid_luks2_header("ninelives-data");
    assert!(matches!(probe_partition(&luks), PartitionState::Luks2(_)));

    // 5. Corrupted LUKS2 header (or secondary SKUL magic) -> CorruptedLuks.
    let mut bad_luks = luks;
    bad_luks[100] ^= 0xff;
    assert_eq!(probe_partition(&bad_luks), PartitionState::CorruptedLuks);
    let mut secondary = [0u8; LUKS2_HEADER_SIZE];
    secondary[..6].copy_from_slice(LUKS2_SECONDARY_MAGIC);
    assert_eq!(probe_partition(&secondary), PartitionState::CorruptedLuks);

    // 6. Plaintext ext4 superblock -> PlaintextExt4.
    let mut ext4 = [0u8; LUKS2_HEADER_SIZE];
    ext4[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2].copy_from_slice(&EXT4_MAGIC);
    assert_eq!(probe_partition(&ext4), PartitionState::PlaintextExt4);

    // 7. Wiped tombstone -> Wiped.
    let mut wiped = [0u8; LUKS2_HEADER_SIZE];
    wiped[..WIPED_MARKER.len()].copy_from_slice(WIPED_MARKER);
    assert_eq!(probe_partition(&wiped), PartitionState::Wiped);

    // 8. Foreign filesystem (XFS) or random bytes -> UnknownNonEmpty.
    let mut xfs = [0u8; LUKS2_HEADER_SIZE];
    xfs[..4].copy_from_slice(b"XFSB");
    assert_eq!(probe_partition(&xfs), PartitionState::UnknownNonEmpty);
}

#[test]
fn first_boot_provision_then_subsequent_boot_unlock_happy_path() {
    let policy = EncryptionPolicy::TpmRequired {
        pcrs: PcrPolicy::measured_boot(),
        integrity: true,
    };
    let mut crypt = MockCrypt::blank();
    let mut tpm = MockTpm::new();

    // First boot: blank partition -> CSPRNG key -> TPM seal -> LUKS2 format -> unlock -> ext4 format.
    let first =
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &policy).unwrap();
    assert_eq!(
        first,
        UnlockOutcome::Provisioned {
            mapped_device: "mapper/nl-data".to_owned(),
            key_source: KeySource::Tpm2,
        }
    );
    assert_eq!(crypt.format_calls, 1);
    assert_eq!(crypt.open_calls, 1);
    assert_eq!(crypt.fs_format_calls, 1);
    assert!(crypt.fs_formatted);
    assert_eq!(tpm.seal_calls, 1);
    assert_eq!(tpm.unseal_calls, 0);
    let spec = crypt.last_spec.as_ref().unwrap();
    assert_eq!(spec.cipher, CIPHER);
    assert_eq!(spec.key_bits, 512);
    assert_eq!(spec.sector_size, 4096);
    assert_eq!(spec.pbkdf, PBKDF);
    assert_eq!(spec.integrity, Some(INTEGRITY_ALG));

    // Simulate reboot: mapping is closed, partition retains LUKS2 header + sealed token.
    crypt.mapped = None;

    // Subsequent boot: LUKS2 probe -> token read -> TPM unseal -> unlock (NO re-format!).
    let second =
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &policy).unwrap();
    assert_eq!(
        second,
        UnlockOutcome::Unlocked {
            mapped_device: "mapper/nl-data".to_owned(),
            key_source: KeySource::Tpm2,
        }
    );
    assert_eq!(crypt.format_calls, 1);
    assert_eq!(crypt.fs_format_calls, 1);
    assert_eq!(crypt.open_calls, 2);
    assert_eq!(tpm.seal_calls, 1);
    assert_eq!(tpm.unseal_calls, 1);
}

#[test]
fn pcr_mismatch_hard_fails_and_never_falls_back_even_under_dev_fallback() {
    let prod = EncryptionPolicy::TpmRequired {
        pcrs: PcrPolicy::measured_boot(),
        integrity: false,
    };
    let mut crypt = MockCrypt::blank();
    let mut tpm = MockTpm::new();

    provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &prod).unwrap();
    crypt.mapped = None;

    // Tamper with PCR 11 (modified kernel/init image).
    tpm.pcrs[11][0] ^= 0x01;

    // Production policy MUST refuse with PcrMismatch and leave partition unmounted.
    let err =
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &prod).unwrap_err();
    assert_eq!(err, CryptError::PcrMismatch);
    assert_eq!(err.to_failure().step, STEP_PCR);
    assert!(crypt.mapped.is_none());
    assert_eq!(crypt.open_calls, 1);

    // Even under explicit DevFallback, a TPM-sealed partition MUST NEVER fall back on PCR mismatch.
    let dev = EncryptionPolicy::DevFallback {
        pcrs: PcrPolicy::measured_boot(),
        keyfile_path: "/run/dev-key".to_owned(),
        integrity: false,
    };
    let err_dev =
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &dev).unwrap_err();
    assert_eq!(err_dev, CryptError::PcrMismatch);
    assert!(crypt.mapped.is_none());
}

#[test]
fn tpm_unavailable_hard_fails_in_production_on_both_first_and_subsequent_boot() {
    let prod = EncryptionPolicy::TpmRequired {
        pcrs: PcrPolicy::measured_boot(),
        integrity: false,
    };

    // First boot without TPM -> hard fail, writes nothing.
    let mut crypt = MockCrypt::blank();
    let mut no_tpm = MockTpm::absent();
    assert_eq!(
        provision_or_unlock(&mut crypt, &mut no_tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::TpmUnavailable)
    );
    assert_eq!(crypt.format_calls, 0);
    assert_eq!(crypt.open_calls, 0);
    assert_eq!(probe_partition(&crypt.header), PartitionState::Blank);

    // Provision with TPM, then remove TPM on subsequent boot -> hard fail.
    let mut tpm = MockTpm::new();
    provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &prod).unwrap();
    crypt.mapped = None;
    tpm.available = false;
    assert_eq!(
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::TpmUnavailable)
    );
    assert!(crypt.mapped.is_none());
}

#[test]
fn explicit_dev_fallback_encrypts_with_keyfile_only_when_tpm_absent() {
    let dev = EncryptionPolicy::DevFallback {
        pcrs: PcrPolicy::measured_boot(),
        keyfile_path: "/run/dev-data.key".to_owned(),
        integrity: false,
    };
    let mut crypt = MockCrypt::blank();
    let mut no_tpm = MockTpm::absent();

    // First boot without TPM under explicit DevFallback: still LUKS2-encrypted!
    let first =
        provision_or_unlock(&mut crypt, &mut no_tpm, "vda7", "ninelives-data", &dev).unwrap();
    assert_eq!(
        first,
        UnlockOutcome::Provisioned {
            mapped_device: "mapper/nl-data".to_owned(),
            key_source: KeySource::DevKeyfile,
        }
    );
    assert!(crypt.dev_keyfiles.contains_key("/run/dev-data.key"));
    assert!(matches!(
        probe_partition(&crypt.header),
        PartitionState::Luks2(_)
    ));

    // Subsequent boot unlocks with dev keyfile.
    crypt.mapped = None;
    let second =
        provision_or_unlock(&mut crypt, &mut no_tpm, "vda7", "ninelives-data", &dev).unwrap();
    assert_eq!(
        second,
        UnlockOutcome::Unlocked {
            mapped_device: "mapper/nl-data".to_owned(),
            key_source: KeySource::DevKeyfile,
        }
    );

    // Production TpmRequired refuses a partition lacking a TPM sealed token!
    crypt.mapped = None;
    let prod = EncryptionPolicy::TpmRequired {
        pcrs: PcrPolicy::measured_boot(),
        integrity: false,
    };
    let mut tpm = MockTpm::new();
    assert_eq!(
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::MissingToken)
    );
}

#[test]
fn corrupted_unknown_and_plaintext_partitions_are_never_formatted_or_mounted() {
    let prod = EncryptionPolicy::TpmRequired {
        pcrs: PcrPolicy::measured_boot(),
        integrity: false,
    };
    let mut tpm = MockTpm::new();

    // Corrupted LUKS2 header.
    let mut bad_luks = valid_luks2_header("ninelives-data");
    bad_luks[40] ^= 0x55;
    let mut c1 = MockCrypt::with_header(bad_luks);
    assert_eq!(
        provision_or_unlock(&mut c1, &mut tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::CorruptedHeader)
    );
    assert_eq!(c1.format_calls, 0);
    assert_eq!(c1.header, bad_luks);

    // Existing plaintext ext4 partition -> refused, never overwritten or mounted!
    let mut ext4 = [0u8; LUKS2_HEADER_SIZE];
    ext4[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2].copy_from_slice(&EXT4_MAGIC);
    let mut c2 = MockCrypt::with_header(ext4);
    assert_eq!(
        provision_or_unlock(&mut c2, &mut tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::UnencryptedPartition)
    );
    assert_eq!(c2.format_calls, 0);
    assert_eq!(c2.header, ext4);

    // Unknown non-empty partition (random bytes) -> refused, never formatted!
    let unknown = [0xab; LUKS2_HEADER_SIZE];
    let mut c3 = MockCrypt::with_header(unknown);
    assert_eq!(
        provision_or_unlock(&mut c3, &mut tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::UnknownPartition)
    );
    assert_eq!(c3.format_calls, 0);
    assert_eq!(c3.header, unknown);
}

#[test]
fn s25_cryptographic_wipe_makes_subsequent_unlock_and_replay_fail() {
    let dev = EncryptionPolicy::DevFallback {
        pcrs: PcrPolicy::measured_boot(),
        keyfile_path: "/run/dev-data.key".to_owned(),
        integrity: false,
    };
    let mut crypt = MockCrypt::blank();
    let mut tpm = MockTpm::new();

    // Provision encrypted volume (TPM available -> seals with TPM).
    provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &dev).unwrap();
    let stolen_key = VolumeKey::from_bytes(crypt.keyslot0.unwrap()).unwrap();
    let stolen_token = crypt.read_sealed_token("vda7").unwrap().unwrap();
    // Also plant a dev keyfile to verify wipe cleans it too.
    crypt
        .write_dev_keyfile("/run/dev-data.key", &stolen_key)
        .unwrap();

    // Execute S25 wipe.
    wipe_data_partition(&mut crypt, "vda7", &dev).unwrap();
    assert_eq!(crypt.close_calls, 1);
    assert_eq!(crypt.wipe_calls, 1);
    assert!(crypt.mapped.is_none());
    assert!(crypt.keyslot0.is_none());
    assert!(crypt.token.is_none());
    assert!(!crypt.dev_keyfiles.contains_key("/run/dev-data.key"));
    assert_eq!(probe_partition(&crypt.header), PartitionState::Wiped);

    // Subsequent boot refuses to unlock or silently reformat.
    assert_eq!(
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &dev),
        Err(CryptError::Wiped)
    );
    // Even if an attacker replays the old unsealed key directly to luks_open,
    // the erased keyslot makes unlock fail permanently.
    let replayed = tpm
        .unseal(&stolen_token, &PcrPolicy::measured_boot())
        .unwrap();
    assert_eq!(
        crypt.luks_open("vda7", DATA_MAPPING, &replayed),
        Err(CryptError::KeyslotErased)
    );
}

#[test]
fn failed_filesystem_format_closes_mapping_and_failed_luks_format_cleans_dev_keyfile() {
    // 1. Filesystem format failure closes the newly opened dm-crypt mapping.
    let prod = EncryptionPolicy::TpmRequired {
        pcrs: PcrPolicy::measured_boot(),
        integrity: false,
    };
    let mut crypt = MockCrypt::blank();
    crypt.fail_fs_format = true;
    let mut tpm = MockTpm::new();
    assert_eq!(
        provision_or_unlock(&mut crypt, &mut tpm, "vda7", "ninelives-data", &prod),
        Err(CryptError::FilesystemFormatFailed(5))
    );
    assert_eq!(crypt.close_calls, 1);
    assert!(crypt.mapped.is_none());

    // 2. LUKS format failure under DevFallback removes the orphan dev keyfile.
    let dev = EncryptionPolicy::DevFallback {
        pcrs: PcrPolicy::measured_boot(),
        keyfile_path: "/run/orphan.key".to_owned(),
        integrity: false,
    };
    let mut crypt = MockCrypt::blank();
    crypt.fail_format = true;
    let mut no_tpm = MockTpm::absent();
    assert_eq!(
        provision_or_unlock(&mut crypt, &mut no_tpm, "vda7", "ninelives-data", &dev),
        Err(CryptError::FormatFailed(5))
    );
    assert!(!crypt.dev_keyfiles.contains_key("/run/orphan.key"));
}

/// End-to-end integration through `data::mount`: verifies encrypted data
/// partition unlocks to `mapper/nl-data` and mounts with `prjquota,resuid=900`,
/// and that PCR mismatch aborts before `mount(2)` is ever called.
#[test]
fn data_mount_unlocks_and_mounts_decrypted_device_and_blocks_on_pcr_mismatch() {
    struct EncryptedDataOps {
        crypt: MockCrypt,
        tpm: MockTpm,
        mounted: Vec<(String, String)>,
        opened: bool,
    }

    impl DataOps for EncryptedDataOps {
        fn root_disks(&mut self) -> Result<Vec<String>, i32> {
            Ok(vec!["vda".to_owned()])
        }
        fn partitions(&mut self) -> Result<Vec<Partition>, i32> {
            Ok(vec![Partition {
                name: "vda7".to_owned(),
                label: Some("ninelives-data".to_owned()),
                disk: "vda".to_owned(),
            }])
        }
        fn node_ready(&mut self, _name: &str) -> bool {
            true
        }
        fn unlock(&mut self, name: &str, machine: &Machine) -> Result<String, Failure> {
            let policy = machine
                .encryption_policy()
                .map_err(CryptError::to_failure)?;
            let out = provision_or_unlock(
                &mut self.crypt,
                &mut self.tpm,
                name,
                &machine.data_partition,
                &policy,
            )
            .map_err(CryptError::to_failure)?;
            Ok(out.mount_device().to_owned())
        }
        fn mount(&mut self, name: &str, machine: &Machine) -> Result<(), i32> {
            self.mounted.push((name.to_owned(), data::options(machine)));
            Ok(())
        }
        fn open(&mut self, _machine: &Machine) -> Result<(), i32> {
            self.opened = true;
            Ok(())
        }
        fn now(&mut self) -> Duration {
            Duration::from_secs(1)
        }
        fn sleep(&mut self, _d: Duration) {}
    }

    let mut machine = config::load(include_bytes!("../../../../images/init.toml"))
        .unwrap()
        .machine;
    machine.data_encryption = DataEncryption::Tpm;

    let mut ops = EncryptedDataOps {
        crypt: MockCrypt::blank(),
        tpm: MockTpm::new(),
        mounted: Vec::new(),
        opened: false,
    };
    // First boot: provisions & mounts `/dev/mapper/nl-data` (never raw `vda7`!).
    assert_eq!(data::mount(&mut ops, &machine), Ok(()));
    assert_eq!(
        ops.mounted,
        vec![(
            "mapper/nl-data".to_owned(),
            "prjquota,resuid=900".to_owned()
        )]
    );
    assert!(ops.opened);

    // Reboot with tampered PCR 7 -> data::mount fails with STEP_PCR and NEVER calls mount().
    ops.mounted.clear();
    ops.opened = false;
    ops.crypt.mapped = None;
    ops.tpm.pcrs[7][0] ^= 0xff;
    let err = data::mount(&mut ops, &machine).unwrap_err();
    assert_eq!(err.step, STEP_PCR);
    assert!(ops.mounted.is_empty());
    assert!(!ops.opened);
}

/// Gated smoke test: when `cryptsetup` is installed on the host, verify it
/// responds to `--version`; skips cleanly when absent so `cargo test --locked`
/// is always deterministic.
#[test]
fn real_cryptsetup_smoke_if_installed() {
    let candidates = [
        "/usr/sbin/cryptsetup",
        "/sbin/cryptsetup",
        "/usr/bin/cryptsetup",
    ];
    let Some(bin) = candidates
        .iter()
        .find(|p| std::path::Path::new(p).is_file())
    else {
        return;
    };
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success(), "cryptsetup --version failed");
}
