#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use super::*;
use crate::data::crypt::{CryptError, VOLUME_KEY_LEN, VolumeKey};

fn sample_key() -> VolumeKey {
    let mut raw = [0u8; VOLUME_KEY_LEN];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::try_from((i * 7 + 13) % 251).unwrap().wrapping_add(1);
    }
    VolumeKey::from_bytes(raw).unwrap()
}

/// Deterministic in-memory TPM 2.0 wire-protocol simulator that speaks the
/// real Library Part 3 command/response format exercised by [`Tpm2Sealer`].
struct EmulatedTpm {
    available: bool,
    pcrs: [[u8; 32]; 24],
    next_handle: u32,
    live_handles: BTreeMap<u32, HandleState>,
    flushed: Vec<u32>,
    commands_seen: Vec<u32>,
    retry_once_on: Option<u32>,
}

enum HandleState {
    Srk,
    Session {
        trial: bool,
        policy_digest: [u8; 32],
    },
    SealedObject {
        auth_policy: [u8; 32],
        secret: Vec<u8>,
    },
}

impl EmulatedTpm {
    fn new() -> Self {
        let mut pcrs = [[0u8; 32]; 24];
        for (i, pcr) in pcrs.iter_mut().enumerate() {
            *pcr = sha256(&[b'P', b'C', b'R', u8::try_from(i).unwrap()]);
        }
        Self {
            available: true,
            pcrs,
            next_handle: 0x8000_0001,
            live_handles: BTreeMap::new(),
            flushed: Vec::new(),
            commands_seen: Vec::new(),
            retry_once_on: None,
        }
    }

    fn alloc_handle(&mut self, prefix: u32) -> u32 {
        let h = (prefix & 0xff00_0000) | (self.next_handle & 0x00ff_ffff);
        self.next_handle += 1;
        h
    }

    fn pcr_digest_from_selection(&self, sel: &[u8]) -> Option<([u8; 32], Vec<[u8; 32]>)> {
        if sel.len() != 10 {
            return None;
        }
        let count = u32::from_be_bytes(sel[0..4].try_into().ok()?);
        let alg = u16::from_be_bytes(sel[4..6].try_into().ok()?);
        let sz = sel[6];
        if count != 1 || alg != ALG_SHA256 || sz != 3 {
            return None;
        }
        let mut values = Vec::new();
        let mut concat = Vec::new();
        for pcr in 0u8..24 {
            let byte = sel[7 + usize::from(pcr / 8)];
            if (byte & (1 << (pcr % 8))) != 0 {
                let v = self.pcrs[usize::from(pcr)];
                values.push(v);
                concat.extend_from_slice(&v);
            }
        }
        Some((sha256(&concat), values))
    }

    fn compute_policy_pcr(current: &[u8; 32], sel: &[u8], pcr_digest: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(current);
        buf.extend_from_slice(&CC_POLICY_PCR.to_be_bytes());
        buf.extend_from_slice(sel);
        buf.extend_from_slice(pcr_digest);
        sha256(&buf)
    }

    fn ok_resp(tag: u16, handles: &[u32], params: &[u8], sessions: bool) -> Vec<u8> {
        let mut body = Vec::new();
        for h in handles {
            body.extend_from_slice(&h.to_be_bytes());
        }
        if sessions {
            body.extend_from_slice(&u32::try_from(params.len()).unwrap().to_be_bytes());
            body.extend_from_slice(params);
            // TPMS_AUTH_RESPONSE: empty nonce, attrs=0, empty hmac
            body.extend_from_slice(&0u16.to_be_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
        } else {
            body.extend_from_slice(params);
        }
        let size = u32::try_from(10 + body.len()).unwrap();
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn err_resp(rc: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.extend_from_slice(&ST_NO_SESSIONS.to_be_bytes());
        out.extend_from_slice(&10u32.to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());
        out
    }
}

impl TpmTransport for EmulatedTpm {
    fn is_available(&mut self) -> bool {
        self.available
    }

    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmTransportError> {
        if !self.available {
            return Err(TpmTransportError::Absent);
        }
        let mut r = Reader(command);
        let tag = r.u16().unwrap();
        let size = r.u32().unwrap() as usize;
        assert_eq!(size, command.len());
        let cc = r.u32().unwrap();
        self.commands_seen.push(cc);
        if self.retry_once_on == Some(cc) {
            self.retry_once_on = None;
            return Ok(Self::err_resp(0x922)); // TPM_RC_RETRY
        }

        match cc {
            CC_CREATE_PRIMARY => {
                let hierarchy = r.u32().unwrap();
                assert_eq!(hierarchy, RH_OWNER);
                assert_eq!(tag, ST_SESSIONS);
                let auth_len = r.u32().unwrap() as usize;
                let _auth = r.take(auth_len).unwrap();
                let handle = self.alloc_handle(0x8000_0000);
                self.live_handles.insert(handle, HandleState::Srk);
                Ok(Self::ok_resp(ST_SESSIONS, &[handle], &[], true))
            }
            CC_PCR_READ => {
                let sel = r.take(10).unwrap();
                let (_, values) = self.pcr_digest_from_selection(sel).unwrap();
                let mut params = Vec::new();
                params.extend_from_slice(&1u32.to_be_bytes()); // pcrUpdateCounter
                params.extend_from_slice(sel);
                params.extend_from_slice(&u32::try_from(values.len()).unwrap().to_be_bytes());
                for v in values {
                    params.extend_from_slice(&32u16.to_be_bytes());
                    params.extend_from_slice(&v);
                }
                Ok(Self::ok_resp(ST_NO_SESSIONS, &[], &params, false))
            }
            CC_START_AUTH_SESSION => {
                let _tpm_key = r.u32().unwrap();
                let _bind = r.u32().unwrap();
                let _nonce_caller = r.sized(64).unwrap();
                let _salt = r.sized(64).unwrap();
                let session_type = r.u8().unwrap();
                let _sym = r.u16().unwrap();
                let auth_hash = r.u16().unwrap();
                assert_eq!(auth_hash, ALG_SHA256);
                let handle = self.alloc_handle(0x0300_0000);
                self.live_handles.insert(
                    handle,
                    HandleState::Session {
                        trial: session_type == SE_TRIAL,
                        policy_digest: [0u8; 32],
                    },
                );
                let mut params = Vec::new();
                params.extend_from_slice(&16u16.to_be_bytes());
                params.extend_from_slice(&[0xaa; 16]);
                Ok(Self::ok_resp(ST_NO_SESSIONS, &[handle], &params, false))
            }
            CC_POLICY_PCR => {
                let session = r.u32().unwrap();
                let provided_digest = r.sized(32).unwrap().to_vec();
                let sel = r.take(10).unwrap().to_vec();
                let (live_digest, _) = self.pcr_digest_from_selection(&sel).unwrap();
                let Some(HandleState::Session {
                    trial,
                    policy_digest,
                }) = self.live_handles.get_mut(&session)
                else {
                    return Ok(Self::err_resp(0x0000_018b));
                };
                let digest_to_use: [u8; 32] = if *trial {
                    provided_digest.try_into().unwrap()
                } else if provided_digest.is_empty() {
                    live_digest
                } else {
                    if provided_digest.as_slice() != live_digest.as_slice() {
                        return Ok(Self::err_resp(0x0000_0127));
                    }
                    live_digest
                };
                *policy_digest = Self::compute_policy_pcr(policy_digest, &sel, &digest_to_use);
                Ok(Self::ok_resp(ST_NO_SESSIONS, &[], &[], false))
            }
            CC_POLICY_GET_DIGEST => {
                let session = r.u32().unwrap();
                let Some(HandleState::Session { policy_digest, .. }) =
                    self.live_handles.get(&session)
                else {
                    return Ok(Self::err_resp(0x0000_018b));
                };
                let mut params = Vec::new();
                params.extend_from_slice(&32u16.to_be_bytes());
                params.extend_from_slice(policy_digest);
                Ok(Self::ok_resp(ST_NO_SESSIONS, &[], &params, false))
            }
            CC_CREATE => {
                let parent = r.u32().unwrap();
                assert!(matches!(
                    self.live_handles.get(&parent),
                    Some(HandleState::Srk)
                ));
                let auth_len = r.u32().unwrap() as usize;
                let _auth = r.take(auth_len).unwrap();
                let sensitive = r.sized(MAX_BLOB_PART).unwrap();
                let mut sr = Reader(sensitive);
                let _user_auth = sr.sized(64).unwrap();
                let secret = sr.sized(256).unwrap().to_vec();
                let public = r.sized(MAX_BLOB_PART).unwrap().to_vec();
                // Verify sealed_data_template attributes: FIXED_TPM | FIXED_PARENT | ADMIN_WITH_POLICY, NO USER_WITH_AUTH.
                let attrs = u32::from_be_bytes(public[4..8].try_into().unwrap());
                assert_ne!(attrs & ATTR_FIXED_TPM, 0);
                assert_ne!(attrs & ATTR_FIXED_PARENT, 0);
                assert_ne!(attrs & ATTR_ADMIN_WITH_POLICY, 0);
                assert_eq!(attrs & ATTR_USER_WITH_AUTH, 0);
                // Wrap private = tag("PRIV") || sha256(public || secret) || secret
                let mut tag_in = Vec::new();
                tag_in.extend_from_slice(&public);
                tag_in.extend_from_slice(&secret);
                let mac = sha256(&tag_in);
                let mut private = Vec::new();
                private.extend_from_slice(b"PRIV");
                private.extend_from_slice(&mac);
                private.extend_from_slice(&secret);

                let mut params = Vec::new();
                sized(&mut params, &private).unwrap();
                sized(&mut params, &public).unwrap();
                Ok(Self::ok_resp(ST_SESSIONS, &[], &params, true))
            }
            CC_LOAD => {
                let parent = r.u32().unwrap();
                assert!(matches!(
                    self.live_handles.get(&parent),
                    Some(HandleState::Srk)
                ));
                let auth_len = r.u32().unwrap() as usize;
                let _auth = r.take(auth_len).unwrap();
                let private = r.sized(MAX_BLOB_PART).unwrap();
                let public = r.sized(MAX_BLOB_PART).unwrap();
                if private.len() < 36 || &private[..4] != b"PRIV" || public.len() < 42 {
                    return Ok(Self::err_resp(0x0000_019f)); // TPM_RC_INTEGRITY
                }
                let stored_mac = &private[4..36];
                let secret = private[36..].to_vec();
                let mut tag_in = Vec::new();
                tag_in.extend_from_slice(public);
                tag_in.extend_from_slice(&secret);
                if sha256(&tag_in).as_slice() != stored_mac {
                    return Ok(Self::err_resp(0x0000_019f));
                }
                let auth_policy: [u8; 32] = public[10..42].try_into().unwrap();
                let handle = self.alloc_handle(0x8000_0000);
                self.live_handles.insert(
                    handle,
                    HandleState::SealedObject {
                        auth_policy,
                        secret,
                    },
                );
                let mut params = Vec::new();
                params.extend_from_slice(&32u16.to_be_bytes());
                params.extend_from_slice(&sha256(public));
                Ok(Self::ok_resp(ST_SESSIONS, &[handle], &params, true))
            }
            CC_UNSEAL => {
                let item = r.u32().unwrap();
                let auth_len = r.u32().unwrap() as usize;
                let auth = r.take(auth_len).unwrap();
                let session = u32::from_be_bytes(auth[0..4].try_into().unwrap());
                // Password auth is strictly refused on policy-only objects.
                if session == RS_PW {
                    return Ok(Self::err_resp(0x0000_012f));
                }
                let Some(HandleState::Session {
                    trial: false,
                    policy_digest,
                }) = self.live_handles.get(&session)
                else {
                    return Ok(Self::err_resp(RC_POLICY_FAIL_SESSION1));
                };
                let session_digest = *policy_digest;
                let Some(HandleState::SealedObject {
                    auth_policy,
                    secret,
                }) = self.live_handles.get(&item)
                else {
                    return Ok(Self::err_resp(0x0000_018b));
                };
                if session_digest != *auth_policy {
                    return Ok(Self::err_resp(RC_POLICY_FAIL_SESSION1));
                }
                let mut params = Vec::new();
                sized(&mut params, secret).unwrap();
                Ok(Self::ok_resp(ST_SESSIONS, &[], &params, true))
            }
            CC_FLUSH_CONTEXT => {
                let handle = r.u32().unwrap();
                self.live_handles.remove(&handle);
                self.flushed.push(handle);
                Ok(Self::ok_resp(ST_NO_SESSIONS, &[], &[], false))
            }
            other => panic!("unexpected TPM command code {other:#x}"),
        }
    }
}

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    assert_eq!(
        encode_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        encode_hex(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn pcr_policy_validates_indices_and_encodes_selection_wire() {
    let default = PcrPolicy::measured_boot();
    assert_eq!(default.pcrs(), &[7, 11, 12, 13]);
    assert_eq!(default.mask(), (1 << 7) | (1 << 11) | (1 << 12) | (1 << 13));
    assert_eq!(PcrPolicy::from_mask(default.mask()), Ok(default.clone()));
    let wire = default.selection_wire();
    assert_eq!(&wire[0..4], &1u32.to_be_bytes());
    assert_eq!(&wire[4..6], &ALG_SHA256.to_be_bytes());
    assert_eq!(wire[6], 3);
    assert_eq!(wire[7], 1 << 7); // PCR 7
    assert_eq!(wire[8], (1 << 3) | (1 << 4) | (1 << 5)); // PCRs 11, 12, 13
    assert_eq!(wire[9], 0);

    // Unsorted input is normalized.
    assert_eq!(PcrPolicy::new(&[11, 7]).unwrap().pcrs(), &[7, 11]);
    // Invalid inputs refused.
    assert_eq!(PcrPolicy::new(&[]), Err(CryptError::InvalidPolicy));
    assert_eq!(PcrPolicy::new(&[24]), Err(CryptError::InvalidPolicy));
    assert_eq!(PcrPolicy::new(&[7, 7]), Err(CryptError::InvalidPolicy));
    assert_eq!(PcrPolicy::from_mask(0), Err(CryptError::InvalidPolicy));
    assert_eq!(
        PcrPolicy::from_mask(1 << 24),
        Err(CryptError::InvalidPolicy)
    );
}

#[test]
fn sealed_blob_roundtrips_and_rejects_malformed_bytes() {
    let blob = SealedKeyBlob {
        pcr_bank: ALG_SHA256,
        pcr_mask: PcrPolicy::measured_boot().mask(),
        min_version: 42,
        public: vec![1, 2, 3, 4],
        private: vec![5, 6, 7, 8, 9],
    };
    let encoded = blob.encode().unwrap();
    assert_eq!(SealedKeyBlob::decode(&encoded), Ok(blob.clone()));
    let hex = blob.to_hex().unwrap();
    assert_eq!(SealedKeyBlob::from_hex(&hex), Ok(blob.clone()));

    // Bad magic.
    let mut bad = encoded.clone();
    bad[0] ^= 1;
    assert_eq!(SealedKeyBlob::decode(&bad), Err(CryptError::CorruptedToken));

    // Wrong version.
    let mut bad = encoded.clone();
    bad[9] = 2;
    assert_eq!(SealedKeyBlob::decode(&bad), Err(CryptError::CorruptedToken));

    // Wrong PCR bank.
    let mut bad = encoded.clone();
    bad[11] = 0x04; // SHA-1
    assert_eq!(SealedKeyBlob::decode(&bad), Err(CryptError::CorruptedToken));

    // Trailing byte rejected.
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        SealedKeyBlob::decode(&trailing),
        Err(CryptError::CorruptedToken)
    );

    // Truncated rejected.
    assert_eq!(
        SealedKeyBlob::decode(&encoded[..encoded.len() - 1]),
        Err(CryptError::CorruptedToken)
    );

    // Bad hex rejected.
    assert_eq!(
        SealedKeyBlob::from_hex("zz"),
        Err(CryptError::CorruptedToken)
    );
    assert_eq!(
        SealedKeyBlob::from_hex("abc"),
        Err(CryptError::CorruptedToken)
    );
}

#[test]
fn tpm2_wire_seal_and_unseal_roundtrip_and_flush_all_handles() {
    let policy = PcrPolicy::measured_boot();
    let key = sample_key();
    let mut tpm = EmulatedTpm::new();
    tpm.retry_once_on = Some(CC_PCR_READ);

    let mut sealer = Tpm2Sealer::new(tpm);
    assert!(sealer.is_available());
    let blob = sealer.seal(&key, &policy).unwrap();
    assert_eq!(blob.pcr_bank, ALG_SHA256);
    assert_eq!(blob.pcr_mask, policy.mask());
    // All transient handles flushed after seal.
    assert!(sealer.transport.live_handles.is_empty());

    // Mutating an UNBOUND PCR (PCR 0) does NOT break unsealing.
    sealer.transport.pcrs[0][0] ^= 0xff;
    let recovered = sealer.unseal(&blob, &policy).unwrap();
    assert_eq!(recovered.as_bytes(), key.as_bytes());
    assert!(sealer.transport.live_handles.is_empty());
}

#[test]
fn tpm2_wire_unseal_fails_closed_on_pcr_mismatch_and_flushes_handles() {
    let policy = PcrPolicy::measured_boot();
    let key = sample_key();
    let mut sealer = Tpm2Sealer::new(EmulatedTpm::new());
    let blob = sealer.seal(&key, &policy).unwrap();

    // Simulate modified UKI image (PCR 11 changed).
    sealer.transport.pcrs[11][0] ^= 0x01;
    assert_eq!(sealer.unseal(&blob, &policy), Err(CryptError::PcrMismatch));
    // Handles must be flushed even on failure.
    assert!(sealer.transport.live_handles.is_empty());

    // Restore PCR 11, flip PCR 7 (Secure Boot policy changed).
    sealer.transport.pcrs[11][0] ^= 0x01;
    sealer.transport.pcrs[7][31] ^= 0x80;
    assert_eq!(sealer.unseal(&blob, &policy), Err(CryptError::PcrMismatch));
    assert!(sealer.transport.live_handles.is_empty());
}

#[test]
fn tpm2_wire_rejects_tampered_blob_and_mismatched_policy_and_absent_tpm() {
    let policy = PcrPolicy::measured_boot();
    let key = sample_key();
    let mut sealer = Tpm2Sealer::new(EmulatedTpm::new());
    let blob = sealer.seal(&key, &policy).unwrap();

    // Policy mismatch between expected PCRs and blob's PCR mask.
    let other_policy = PcrPolicy::new(&[7, 11]).unwrap();
    assert_eq!(
        sealer.unseal(&blob, &other_policy),
        Err(CryptError::PcrMismatch)
    );

    // Tampered private blob fails TPM2_Load integrity check.
    let mut tampered = blob.clone();
    tampered.private[10] ^= 0xff;
    assert!(matches!(
        sealer.unseal(&tampered, &policy),
        Err(CryptError::UnsealFailed(_))
    ));
    assert!(sealer.transport.live_handles.is_empty());

    // Absent TPM fails closed on both seal and unseal.
    sealer.transport.available = false;
    assert!(!sealer.is_available());
    assert_eq!(sealer.seal(&key, &policy), Err(CryptError::TpmUnavailable));
    assert_eq!(
        sealer.unseal(&blob, &policy),
        Err(CryptError::TpmUnavailable)
    );
}
