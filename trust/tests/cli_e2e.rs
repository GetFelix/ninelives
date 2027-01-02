//! End-to-end CLI tests invoking the `nl-trust` binary on temporary trust
//! directory layouts (#107).
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use ninelives_join::pem;
use ninelives_join::trustset::{self, Unsigned};
use nl_trust::bundle::{
    BUNDLE_VERSION, PEM_X509_CRL, SignedBundle, Signer, TrustPayload, to_json_pretty,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("nl-trust-cli-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn nl_trust() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nl-trust"))
}

fn run_ok(args: &[&str]) -> serde_json::Value {
    let out: Output = nl_trust().args(args).output().unwrap();
    assert!(
        out.status.success(),
        "nl-trust {:?} failed (status {:?})\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn run_err(args: &[&str]) -> String {
    let out: Output = nl_trust().args(args).output().unwrap();
    assert!(
        !out.status.success(),
        "expected nl-trust {:?} to fail, but succeeded:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// --- Minimal DER CA generator for self-contained CLI tests ------------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x30, &body)
}

struct P256Root {
    der: Vec<u8>,
    spki: [u8; ninelives_join::keys::SPKI_LEN],
    fixed_pair: EcdsaKeyPair,
}

impl P256Root {
    fn new(cn: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let asn1_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let fixed_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();

        let version = tlv(0xa0, &tlv(0x02, &[2]));
        let serial = tlv(0x02, &[1]);
        let sig_alg = seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
        let atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]);
        let name = seq(&[tlv(0x31, &atv)]);
        let validity = seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]);
        let mut spki_vec = ninelives_join::keys::SPKI_PREFIX.to_vec();
        spki_vec.extend_from_slice(asn1_pair.public_key().as_ref());

        let bc_val = seq(&[tlv(0x01, &[0xff])]);
        let bc_ext = seq(&[
            tlv(0x06, &[0x55, 0x1d, 0x13]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &bc_val),
        ]);
        let exts = tlv(0xa3, &seq(&[bc_ext]));

        let tbs = seq(&[
            version,
            serial,
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki_vec.clone(),
            exts,
        ]);
        let sig = asn1_pair.sign(&rng, &tbs).unwrap();
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(sig.as_ref());
        let der = seq(&[tbs, sig_alg, tlv(0x03, &bit_string)]);

        Self {
            der,
            spki: spki_vec.try_into().unwrap(),
            fixed_pair,
        }
    }

    fn pem(&self) -> String {
        let mut out = Vec::new();
        pem::push(&mut out, pem::CERTIFICATE, &self.der);
        String::from_utf8(out).unwrap()
    }

    fn sign_trustset(&self, unsigned: Vec<u8>) -> Vec<u8> {
        let mut msg = trustset::DOMAIN.to_vec();
        msg.extend_from_slice(&unsigned);
        let sig = self.fixed_pair.sign(&SystemRandom::new(), &msg).unwrap();
        trustset::with_signature(unsigned, sig.as_ref().try_into().unwrap()).unwrap()
    }
}

fn make_crl_pem() -> String {
    let crl_der = [0x30, 0x03, 0x02, 0x01, 0x01];
    let mut out = Vec::new();
    pem::push(&mut out, PEM_X509_CRL, &crl_der);
    String::from_utf8(out).unwrap()
}

fn keygen_via_cli(dir: &Path, id: &str) -> (PathBuf, Signer) {
    let key_path = dir.join(format!("{id}.key.json"));
    let val = run_ok(&[
        "keygen",
        "--signer-id",
        id,
        "--out",
        key_path.to_str().unwrap(),
    ]);
    // Key file must be created with 0600 permissions and stdout must never leak pkcs8_hex.
    let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(val.get("pkcs8_hex").is_none());
    let signer: Signer = serde_json::from_value(val).unwrap();
    assert_eq!(signer.id, id);
    (key_path, signer)
}

fn make_bundle(
    generation: u64,
    signers: Vec<Signer>,
    threshold: u32,
    cluster_cn: &str,
) -> SignedBundle {
    let mut ca_files = BTreeMap::new();
    ca_files.insert("cluster.pem".to_owned(), P256Root::new(cluster_cn).pem());
    ca_files.insert("internal.pem".to_owned(), P256Root::new("internal").pem());
    ca_files.insert("client-ca.pem".to_owned(), P256Root::new("client-ca").pem());
    ca_files.insert("issuer.pem".to_owned(), P256Root::new("issuer").pem());
    let mut revocations = BTreeMap::new();
    revocations.insert("revocations.pem".to_owned(), make_crl_pem());
    SignedBundle {
        payload: TrustPayload {
            version: BUNDLE_VERSION,
            cluster: "issuer.lab".to_owned(),
            generation,
            not_before: 1_700_000_000,
            expires_at: 1_800_000_000,
            threshold,
            signers,
            ca_files,
            revocations,
        },
        signatures: Vec::new(),
    }
}

#[test]
fn cli_full_quorum_rotation_and_rejection_flows() {
    let tmp = TempDir::new("quorum");
    let keys_dir = tmp.path().join("keys");
    let trust_dir = tmp.path().join("trust");
    let bundles_dir = tmp.path().join("bundles");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::create_dir_all(&trust_dir).unwrap();
    fs::create_dir_all(&bundles_dir).unwrap();

    // Generate gen-0 (3 keys, threshold 2) and gen-1 rotated (3 keys, threshold 2).
    let (k0_a, s0_a) = keygen_via_cli(&keys_dir, "g0-a");
    let (k0_b, s0_b) = keygen_via_cli(&keys_dir, "g0-b");
    let (_k0_c, s0_c) = keygen_via_cli(&keys_dir, "g0-c");
    let (k1_a, s1_a) = keygen_via_cli(&keys_dir, "g1-a");
    let (k1_b, s1_b) = keygen_via_cli(&keys_dir, "g1-b");
    let (_k1_c, s1_c) = keygen_via_cli(&keys_dir, "g1-c");

    let signers0 = vec![s0_a, s0_b, s0_c];
    let signers1 = vec![s1_a, s1_b, s1_c];

    // 1. Init generation 0.
    let gen0_path = bundles_dir.join("gen0.json");
    let gen0 = make_bundle(0, signers0, 2, "cluster-v0");
    fs::write(&gen0_path, to_json_pretty(&gen0).unwrap()).unwrap();
    let init_res = run_ok(&[
        "init",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen0_path.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert_eq!(init_res["generation"], 0);
    assert_eq!(init_res["current_dir"], "gen-0");

    // 2. Status reflects gen-0.
    let st0 = run_ok(&["status", "--trust-dir", trust_dir.to_str().unwrap()]);
    assert_eq!(st0["generation"], 0);
    assert_eq!(st0["threshold"], 2);
    assert_eq!(st0["retained_generations"], serde_json::json!([0]));

    // 3. Construct gen-1 rotating CA roots AND rotating signers to signers1.
    let gen1_unsigned = bundles_dir.join("gen1-unsigned.json");
    let gen1_signed = bundles_dir.join("gen1.json");
    let gen1 = make_bundle(1, signers1.clone(), 2, "cluster-v1");
    fs::write(&gen1_unsigned, to_json_pretty(&gen1).unwrap()).unwrap();

    // Sign with 1 key only -> verify must reject (below quorum).
    let gen1_one_sig = bundles_dir.join("gen1-one-sig.json");
    run_ok(&[
        "sign",
        "--bundle",
        gen1_unsigned.to_str().unwrap(),
        "--key",
        k0_a.to_str().unwrap(),
        "--out",
        gen1_one_sig.to_str().unwrap(),
    ]);
    let err = run_err(&[
        "verify",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen1_one_sig.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert!(err.contains("quorum"), "unexpected stderr: {err}");

    // Add second signature -> verify succeeds without touching disk!
    run_ok(&[
        "sign",
        "--bundle",
        gen1_one_sig.to_str().unwrap(),
        "--key",
        k0_b.to_str().unwrap(),
        "--out",
        gen1_signed.to_str().unwrap(),
    ]);
    let v1 = run_ok(&[
        "verify",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen1_signed.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert_eq!(v1["valid"], true);
    assert_eq!(v1["generation"], 1);
    assert_eq!(
        fs::read_link(trust_dir.join("current"))
            .unwrap()
            .to_str()
            .unwrap(),
        "gen-0"
    );

    // Expired timestamp must fail verify and apply.
    let exp_err = run_err(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen1_signed.to_str().unwrap(),
        "--now",
        "1900000000",
    ]);
    assert!(exp_err.contains("expired"), "unexpected stderr: {exp_err}");

    // 4. Apply gen-1 with Landlock + seccomp `--sandbox` enabled!
    let a1 = run_ok(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen1_signed.to_str().unwrap(),
        "--now",
        "1750000000",
        "--sandbox",
    ]);
    assert_eq!(a1["previous_generation"], 0);
    assert_eq!(a1["generation"], 1);
    assert_eq!(a1["current_dir"], "gen-1");
    assert_eq!(
        fs::read_link(trust_dir.join("current"))
            .unwrap()
            .to_str()
            .unwrap(),
        "gen-1"
    );

    // 5. Rollback to gen-1 (same) or gen-0 (older) MUST fail.
    let rb = run_err(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen1_signed.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert!(rb.contains("rollback"), "unexpected stderr: {rb}");

    // 6. Gen-2 signed by OLD gen-0 signers MUST be rejected!
    let gen2_unsigned = bundles_dir.join("gen2-unsigned.json");
    let gen2_old_signers = bundles_dir.join("gen2-old.json");
    let gen2 = make_bundle(2, signers1, 2, "cluster-v2");
    fs::write(&gen2_unsigned, to_json_pretty(&gen2).unwrap()).unwrap();
    run_ok(&[
        "sign",
        "--bundle",
        gen2_unsigned.to_str().unwrap(),
        "--key",
        k0_a.to_str().unwrap(),
        "--key",
        k0_b.to_str().unwrap(),
        "--out",
        gen2_old_signers.to_str().unwrap(),
    ]);
    let old_err = run_err(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen2_old_signers.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert!(
        old_err.contains("unknown signer"),
        "unexpected stderr: {old_err}"
    );

    // 6b. Gen-2 signed by NEW gen-1 signers, then tampered or duplicated, MUST be rejected!
    let gen2_new_signers = bundles_dir.join("gen2-new.json");
    run_ok(&[
        "sign",
        "--bundle",
        gen2_unsigned.to_str().unwrap(),
        "--key",
        k1_a.to_str().unwrap(),
        "--key",
        k1_b.to_str().unwrap(),
        "--out",
        gen2_new_signers.to_str().unwrap(),
    ]);

    // Tampered CA PEM after signing -> invalid signature.
    let mut tampered_bundle: SignedBundle =
        serde_json::from_slice(&fs::read(&gen2_new_signers).unwrap()).unwrap();
    tampered_bundle.payload.ca_files.insert(
        "cluster.pem".to_owned(),
        P256Root::new("evil-cluster").pem(),
    );
    let tampered_path = bundles_dir.join("gen2-tampered.json");
    fs::write(&tampered_path, to_json_pretty(&tampered_bundle).unwrap()).unwrap();
    let tamper_err = run_err(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        tampered_path.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert!(
        tamper_err.contains("invalid Ed25519 signature"),
        "unexpected stderr: {tamper_err}"
    );

    // Duplicate signer signature -> duplicate signature rejected.
    let mut dup_bundle: SignedBundle =
        serde_json::from_slice(&fs::read(&gen2_new_signers).unwrap()).unwrap();
    dup_bundle.signatures.truncate(1);
    let first_sig = dup_bundle.signatures[0].clone();
    dup_bundle.signatures.push(first_sig);
    let dup_path = bundles_dir.join("gen2-dup.json");
    fs::write(&dup_path, to_json_pretty(&dup_bundle).unwrap()).unwrap();
    let dup_err = run_err(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        dup_path.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert!(
        dup_err.contains("duplicate signature"),
        "unexpected stderr: {dup_err}"
    );

    // Malformed JSON -> malformed error.
    let bad_json_path = bundles_dir.join("bad.json");
    fs::write(&bad_json_path, b"{not valid json").unwrap();
    let bad_json_err = run_err(&[
        "verify",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        bad_json_path.to_str().unwrap(),
        "--now",
        "1750000000",
    ]);
    assert!(
        bad_json_err.contains("malformed"),
        "unexpected stderr: {bad_json_err}"
    );

    // Usage error exits with EX_USAGE (64).
    let bad_usage = nl_trust().args(["unknown-subcmd"]).output().unwrap();
    assert_eq!(bad_usage.status.code(), Some(64));

    // 7. Honest Gen-2 signed by NEW gen-1 signers succeeds and prunes gen-0 (keeps gen-1 + gen-2).
    let a2 = run_ok(&[
        "apply",
        "--trust-dir",
        trust_dir.to_str().unwrap(),
        "--bundle",
        gen2_new_signers.to_str().unwrap(),
        "--now",
        "1750000000",
        "--sandbox",
    ]);
    assert_eq!(a2["previous_generation"], 1);
    assert_eq!(a2["generation"], 2);

    let st2 = run_ok(&["status", "--trust-dir", trust_dir.to_str().unwrap()]);
    assert_eq!(st2["generation"], 2);
    assert_eq!(st2["retained_generations"], serde_json::json!([1, 2]));
}

#[test]
fn cli_binary_trustset_watch_inboxes_rotates_and_sanitizes() {
    let tmp = TempDir::new("binary-watch");
    let data = tmp.path().join("data");
    fs::create_dir_all(data.join("trust")).unwrap();
    fs::create_dir_all(data.join("trust-inbox/renew-broker")).unwrap();
    fs::create_dir_all(data.join("trust-inbox/renew-felixd")).unwrap();

    // Validity in P256Root is 2026-01-01..2036-01-01; pick 2027-01-02 (1_798_900_000).
    let now_str = "1798900000";

    let issuer1 = P256Root::new("issuer-1");
    let issuer2 = P256Root::new("issuer-2");
    let cluster1 = P256Root::new("cluster-1");
    let cluster2 = P256Root::new("cluster-2");
    let internal = P256Root::new("internal");
    let raft = P256Root::new("raft");
    let storage = P256Root::new("storage");
    let credentials = P256Root::new("credentials");

    let gen1 = trustset::encode(&Unsigned {
        issuer_name: b"issuer.lab",
        generation: 1,
        roots: [
            std::slice::from_ref(&issuer1.der),
            std::slice::from_ref(&cluster1.der),
            std::slice::from_ref(&internal.der),
            std::slice::from_ref(&raft.der),
            std::slice::from_ref(&storage.der),
            std::slice::from_ref(&credentials.der),
        ],
        next_signer: &issuer1.spki,
    })
    .unwrap();

    let gen2 = issuer1.sign_trustset(
        trustset::encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 2,
            roots: [
                &[issuer1.der.clone(), issuer2.der.clone()],
                &[cluster1.der.clone(), cluster2.der.clone()],
                std::slice::from_ref(&internal.der),
                std::slice::from_ref(&raft.der),
                std::slice::from_ref(&storage.der),
                std::slice::from_ref(&credentials.der),
            ],
            next_signer: &issuer2.spki,
        })
        .unwrap(),
    );

    let gen3 = issuer2.sign_trustset(
        trustset::encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 3,
            roots: [
                std::slice::from_ref(&issuer2.der),
                std::slice::from_ref(&cluster2.der),
                std::slice::from_ref(&internal.der),
                std::slice::from_ref(&raft.der),
                std::slice::from_ref(&storage.der),
                std::slice::from_ref(&credentials.der),
            ],
            next_signer: &issuer2.spki,
        })
        .unwrap(),
    );

    let gen1_file = tmp.path().join("gen1.set");
    fs::write(&gen1_file, &gen1).unwrap();
    let init = run_ok(&[
        "init",
        "--trust-dir",
        data.to_str().unwrap(),
        "--bundle",
        gen1_file.to_str().unwrap(),
    ]);
    assert_eq!(init["generation"], 1);
    assert_eq!(init["current_dir"], "g1");

    // Drop gen3 in renew-broker and gen2 in renew-felixd (out of order) plus a planted symlink.
    fs::write(data.join("trust-inbox/renew-broker/set"), &gen3).unwrap();
    fs::write(data.join("trust-inbox/renew-felixd/set"), &gen2).unwrap();
    symlink(
        data.join("trust/g1/set"),
        data.join("trust-inbox/renew-felixd/evil-link"),
    )
    .unwrap();

    // Run `nl-trust watch --data <dir> --once --sandbox`.
    let report = run_ok(&[
        "watch",
        "--data",
        data.to_str().unwrap(),
        "--once",
        "--now",
        now_str,
        "--sandbox",
    ]);
    let arr = report.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert!(arr.iter().all(|item| item["removed"] == true));

    let st = run_ok(&["status", "--trust-dir", data.to_str().unwrap()]);
    assert_eq!(st["format"], "ninelives-trustset-v1");
    assert_eq!(st["generation"], 3);
    assert_eq!(st["current_dir"], "g3");
}
