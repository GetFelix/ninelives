//! Compares the five classic-BPF programs compiled by `init filters` (from
//! `own_filter.rs`, `service_filter.rs`, and `sandbox.rs`) against
//! `libseccomp.so.2` across every syscall number `0..=512+` and exhaustive
//! argument vectors (#271).
//!
//! Runs on both `x86_64` (`init` job) and `aarch64` (`init-aarch64` job)
//! without requiring root. Skips only when `libseccomp.so.2` is absent and
//! `NL_LIBSECCOMP` is not `required`.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::process::Command;

const INIT: &str = env!("CARGO_BIN_EXE_init");

/// Extracts a raw string literal constant `r#"..."#` from a source file,
/// matching `init/tests/firewall.rs`.
fn extract_raw_const(src: &str, marker: &str) -> String {
    let start = src.find(marker).unwrap();
    let body = &src[start..];
    let open = body.find("r#\"").unwrap() + "r#\"".len();
    let end = open + body[open..].find("\"#;").unwrap();
    body[open..end].to_string()
}

/// Valid init config containing a `[service.children]` pool so `init filters`
/// emits all five classic-BPF files (`own.bpf`, `launcher.bpf`, `service.bpf`,
/// `pool-launcher.bpf`, `slot-launcher.bpf`).
fn pool_config() -> String {
    let valid = extract_raw_const(
        include_str!("../src/config/tests.rs"),
        "pub(crate) const VALID: &str = r#\"",
    );
    let pool = extract_raw_const(
        include_str!("../src/config/pool/tests.rs"),
        "pub(crate) const POOL: &str = r#\"",
    );
    format!("{valid}{pool}")
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

fn tempdir(name: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("nl-init-seccomp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

#[cfg(target_arch = "x86_64")]
const ARCH: &str = "x86_64";
#[cfg(target_arch = "aarch64")]
const ARCH: &str = "aarch64";

#[test]
fn compiled_rust_bpf_filters_match_libseccomp() {
    let dir = tempdir("libseccomp");
    let config_path = dir.join("init.toml");
    let filters_dir = dir.join("filters");
    std::fs::write(&config_path, pool_config()).unwrap();
    std::fs::create_dir_all(&filters_dir).unwrap();

    let compiled = Command::new(INIT)
        .args([
            "filters".as_ref(),
            config_path.as_os_str(),
            filters_dir.as_os_str(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        compiled.status.code(),
        Some(0),
        "init filters failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    for file in [
        "own.bpf",
        "launcher.bpf",
        "service.bpf",
        "pool-launcher.bpf",
        "slot-launcher.bpf",
    ] {
        assert!(filters_dir.join(file).is_file(), "missing {file}");
    }

    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/tests/test_seccomp_libseccomp.py");
    let out = Command::new("python3")
        .arg(&script)
        .args(["-v", "InitFiltersAgainstLibseccomp"])
        .env("NL_INIT_FILTERS_DIR", &filters_dir)
        .env("NL_INIT_FILTERS_ARCH", ARCH)
        .env("NL_INIT_FILTERS_REQUIRED", "1")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "libseccomp comparison failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
