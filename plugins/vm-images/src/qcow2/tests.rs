#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const C: usize = 4096;

/// A version 3 file with 4 KiB clusters: the header, the L1 table, one L2
/// table, then data clusters. `l2` is the L2 table's entries; `data` goes
/// after it.
fn file(size: u64, l2: &[u64], data: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 3 * C];
    let put32 =
        |f: &mut Vec<u8>, at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_be_bytes());
    let put64 =
        |f: &mut Vec<u8>, at: usize, v: u64| f[at..at + 8].copy_from_slice(&v.to_be_bytes());
    put32(&mut f, 0, MAGIC);
    put32(&mut f, 4, 3);
    put32(&mut f, 20, 12);
    put64(&mut f, 24, size);
    put32(&mut f, 36, 1);
    put64(&mut f, 40, C as u64);
    put32(&mut f, 96, 4);
    put32(&mut f, 100, 104);
    put64(&mut f, C, 2 * C as u64);
    for (i, e) in l2.iter().enumerate() {
        put64(&mut f, 2 * C + 8 * i, *e);
    }
    f.extend_from_slice(data);
    f
}

fn read(f: &[u8]) -> Result<Vec<u8>, String> {
    let q = Qcow2::open(f).map_err(|e| format!("{e:?}"))?;
    let mut out = Vec::new();
    q.raw().read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn err(f: &[u8]) -> Error {
    match Qcow2::open(f) {
        Err(e) => e,
        Ok(q) => {
            let mut out = Vec::new();
            match q.raw().read_to_end(&mut out) {
                Ok(_) => panic!("read {} bytes", out.len()),
                Err(e) => *e.into_inner().unwrap().downcast::<Error>().unwrap(),
            }
        }
    }
}

/// A compressed L2 entry for 4 KiB clusters: the offset in bits 0 to 57,
/// further sectors in bits 58 to 61.
fn compressed(offset: u64, len: usize) -> u64 {
    let sectors = ((offset % 512) as usize + len).div_ceil(512) as u64 - 1;
    COMPRESSED | sectors << 58 | offset
}

#[test]
fn plain_zero_and_compressed_clusters() {
    let a = vec![0xa5u8; C];
    let b: Vec<u8> = (0..C).map(|i| (i % 7) as u8).collect();
    let packed = miniz_oxide::deflate::compress_to_vec(&b, 6);
    let mut data = a.clone();
    data.extend_from_slice(&packed);
    let at = (3 * C + C) as u64;
    // Cluster 0 plain, 1 unallocated, 2 reads as zeros, 3 compressed, and
    // a size that ends half way into cluster 3.
    let f = file(
        (3 * C + 2048) as u64,
        &[
            (3 * C) as u64,
            0,
            (3 * C) as u64 | ZERO,
            compressed(at, packed.len()),
        ],
        &data,
    );
    let mut want = a.clone();
    want.extend(vec![0u8; 2 * C]);
    want.extend_from_slice(&b[..2048]);
    assert_eq!(read(&f).unwrap(), want);
}

#[test]
fn what_it_refuses() {
    let ok = file(C as u64, &[(3 * C) as u64], &[1u8; C]);
    assert_eq!(read(&ok).unwrap(), vec![1u8; C]);
    let set = |at: usize, v: &[u8]| {
        let mut f = ok.clone();
        f[at..at + v.len()].copy_from_slice(v);
        f
    };
    assert!(matches!(err(&set(0, b"QFI\0")), Error::NotQcow2));
    assert!(matches!(err(&ok[..60]), Error::NotQcow2));
    assert!(matches!(
        err(&set(4, &4u32.to_be_bytes())),
        Error::Version(4)
    ));
    assert!(matches!(
        err(&set(8, &512u64.to_be_bytes())),
        Error::Backing
    ));
    assert!(matches!(
        err(&set(20, &8u32.to_be_bytes())),
        Error::ClusterBits(8)
    ));
    assert!(matches!(
        err(&set(20, &22u32.to_be_bytes())),
        Error::ClusterBits(22)
    ));
    assert!(matches!(err(&set(24, &0u64.to_be_bytes())), Error::Size(0)));
    assert!(matches!(
        err(&set(24, &100u64.to_be_bytes())),
        Error::Size(100)
    ));
    assert!(matches!(
        err(&set(24, &(MAX_LENGTH + 512).to_be_bytes())),
        Error::Size(_)
    ));
    assert!(matches!(
        err(&set(32, &1u32.to_be_bytes())),
        Error::Encrypted
    ));
    // Corrupt, an external data file, zstd, extended L2; dirty is fine.
    for bit in [1u64, 2, 3, 4, 40] {
        assert!(
            matches!(
                err(&set(72, &(1u64 << bit).to_be_bytes())),
                Error::Features(_)
            ),
            "{bit}"
        );
    }
    assert_eq!(read(&set(72, &1u64.to_be_bytes())).unwrap(), vec![1u8; C]);
    // An L1 table too small, past the file, in the header, unaligned.
    assert!(matches!(
        err(&set(24, &((C as u64) * 512 + 512).to_be_bytes())),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&set(36, &0u32.to_be_bytes())),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&set(40, &(1u64 << 30).to_be_bytes())),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&set(40, &0u64.to_be_bytes())),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&set(40, &(C as u64 + 8).to_be_bytes())),
        Error::Layout(_)
    ));
    // An L2 table past the file; a data cluster past it or cut short.
    assert!(matches!(
        err(&set(C, &(1u64 << 30).to_be_bytes())),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&set(2 * C, &(4 * C as u64).to_be_bytes())),
        Error::Layout(_)
    ));
    assert!(matches!(err(&ok[..ok.len() - 1]), Error::Layout(_)));
    // A compressed cluster in the header's cluster, past the file, or not
    // inflating to exactly one cluster.
    let short = miniz_oxide::deflate::compress_to_vec(&[1u8; C / 2], 6);
    let bad = |entry: u64, data: &[u8]| file(C as u64, &[entry], data);
    assert!(matches!(
        err(&bad(compressed(100, 600), &[])),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&bad(compressed(1 << 30, 600), &[])),
        Error::Layout(_)
    ));
    assert!(matches!(
        err(&bad(compressed(3 * C as u64, short.len()), &short)),
        Error::Compression
    ));
    assert!(matches!(
        err(&bad(compressed(3 * C as u64, 600), &[7u8; 600])),
        Error::Compression
    ));
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-vm-images-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The raw image the files in testdata/ were made from (testdata/README.md):
/// 64 KiB of text that compresses, 512 KiB of zeros, and 8 KiB and a sector
/// of noise that does not, so the last cluster is partial at every cluster
/// size but 512.
fn fixture_raw() -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend((0..64 << 10).map(|i: u32| b"ninelives "[i as usize % 10]));
    raw.extend(vec![0u8; 512 << 10]);
    let mut x = 0x2545_f491_4f6c_dd1du64;
    raw.extend((0..(8 << 10) + 512).map(|_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    }));
    raw
}

#[test]
fn reads_the_files_qemu_img_wrote() {
    let raw = fixture_raw();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    for name in [
        "v2-1k.qcow2",
        "v2-4k-compressed.qcow2",
        "v3-4k.qcow2",
        "v3-16k-compressed.qcow2",
        "v3-512-compressed.qcow2",
    ] {
        let q = Qcow2::open(std::fs::File::open(dir.join(name)).unwrap()).unwrap();
        assert_eq!(q.size(), raw.len() as u64, "{name}");
        let mut got = Vec::new();
        q.raw().read_to_end(&mut got).unwrap();
        assert!(got == raw, "{name}: the bytes differ");
    }
}

/// qemu-img where it is installed, to check the reader against the qemu-img
/// at hand as well as the one that made testdata/.
fn qemu_img() -> Option<&'static str> {
    Command::new("qemu-img")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
        .then_some("qemu-img")
}

fn convert(qemu_img: &str, raw: &Path, out: &Path, opts: &[&str]) {
    let status = Command::new(qemu_img)
        .args(["convert", "-q", "-f", "raw", "-O", "qcow2"])
        .args(opts)
        .arg(raw)
        .arg(out)
        .status()
        .unwrap();
    assert!(status.success(), "{opts:?}");
}

#[test]
fn reads_what_the_local_qemu_img_writes() {
    let Some(qemu_img) = qemu_img() else {
        return;
    };
    let dir = TempDir::new();
    let raw = fixture_raw();
    let raw_path = dir.0.join("raw");
    std::fs::write(&raw_path, &raw).unwrap();
    for opts in [
        &["-o", "compat=0.10"][..],
        &["-o", "compat=1.1"],
        &["-o", "compat=1.1", "-c"],
        &["-o", "compat=1.1,cluster_size=2M"],
        &["-o", "compat=1.1,cluster_size=2M", "-c"],
    ] {
        let out = dir.0.join("image.qcow2");
        convert(qemu_img, &raw_path, &out, opts);
        let q = Qcow2::open(std::fs::File::open(&out).unwrap()).unwrap();
        assert_eq!(q.size(), raw.len() as u64, "{opts:?}");
        let mut got = Vec::new();
        q.raw().read_to_end(&mut got).unwrap();
        assert!(got == raw, "{opts:?}: the bytes differ");
    }
}
