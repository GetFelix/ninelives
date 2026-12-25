#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read as _, Write};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

use super::*;

pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-vm-images-flat-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A ustar header block.
pub(crate) fn header(
    path: &str,
    flag: u8,
    mode: u32,
    size: u64,
    link: &str,
    mtime: u64,
) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..path.len()].copy_from_slice(path.as_bytes());
    let octal = |h: &mut Vec<u8>, at: usize, len: usize, v: u64| {
        let s = format!("{v:0width$o}\0", width = len - 1);
        h[at..at + len].copy_from_slice(s.as_bytes());
    };
    octal(&mut h, 100, 8, u64::from(mode));
    octal(&mut h, 108, 8, 1000);
    octal(&mut h, 116, 8, 1000);
    octal(&mut h, 124, 12, size);
    octal(&mut h, 136, 12, mtime);
    h[156] = flag;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

fn pad(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(512) {
        v.push(0);
    }
}

/// A tar archive in the test's own words.
#[derive(Default)]
pub(crate) struct TarBuf(pub(crate) Vec<u8>);

impl TarBuf {
    pub(crate) fn dir(mut self, path: &str, mode: u32) -> Self {
        self.0
            .extend(header(path, b'5', mode, 0, "", 1_700_000_000));
        self
    }
    pub(crate) fn file(mut self, path: &str, mode: u32, body: &[u8]) -> Self {
        self.0.extend(header(
            path,
            b'0',
            mode,
            body.len() as u64,
            "",
            1_700_000_001,
        ));
        self.0.extend_from_slice(body);
        pad(&mut self.0);
        self
    }
    pub(crate) fn symlink(mut self, path: &str, target: &str) -> Self {
        self.0
            .extend(header(path, b'2', 0o777, 0, target, 1_700_000_002));
        self
    }
    pub(crate) fn hardlink(mut self, path: &str, target: &str) -> Self {
        self.0
            .extend(header(path, b'1', 0o644, 0, target, 1_700_000_003));
        self
    }
    pub(crate) fn raw(mut self, flag: u8, path: &str) -> Self {
        self.0.extend(header(path, flag, 0o600, 0, "", 0));
        self
    }
    /// A pax header for the next entry.
    pub(crate) fn pax(mut self, records: &[(&str, &[u8])]) -> Self {
        let mut body = Vec::new();
        for (k, v) in records {
            // The length counts its own digits.
            let rest = k.len() + v.len() + 3;
            let mut len = rest + 1;
            while len != rest + len.to_string().len() {
                len = rest + len.to_string().len();
            }
            let mut rec = format!("{len} {k}=").into_bytes();
            rec.extend_from_slice(v);
            rec.push(b'\n');
            assert_eq!(rec.len(), len);
            body.extend(rec);
        }
        self.0
            .extend(header("PaxHeader", b'x', 0o644, body.len() as u64, "", 0));
        self.0.extend(body);
        pad(&mut self.0);
        self
    }
    pub(crate) fn end(mut self) -> Vec<u8> {
        self.0.extend(vec![0u8; 1024]);
        self.0
    }
}

fn digest_of(bytes: &[u8]) -> Digest {
    Digest(sha256(bytes))
}

pub(crate) fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(raw).unwrap();
    e.finish().unwrap()
}

fn zstd(raw: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(raw, ruzstd::encoding::CompressionLevel::Fastest)
}

#[derive(Clone, Copy)]
enum Pack {
    Tar,
    Gzip,
    Zstd,
}

/// An OCI layout with one image: `layers` (uncompressed tars) packed as
/// asked, for `arch`.
struct Image {
    dir: TempDir,
    top: Digest,
}

impl Image {
    fn blobs(&self) -> OciDir {
        OciDir(self.dir.0.clone())
    }
}

fn put_blob(dir: &Path, bytes: &[u8]) -> Digest {
    let d = digest_of(bytes);
    fs::create_dir_all(dir.join("blobs/sha256")).unwrap();
    fs::write(dir.join("blobs/sha256").join(d.hex()), bytes).unwrap();
    d
}

fn manifest(dir: &Path, layers: &[Vec<u8>], pack: Pack, arch: &str) -> (Digest, u64) {
    let mut descs = Vec::new();
    let mut diff_ids = Vec::new();
    for l in layers {
        diff_ids.push(digest_of(l).to_string());
        let (bytes, mt) = match pack {
            Pack::Tar => (l.clone(), "application/vnd.oci.image.layer.v1.tar"),
            Pack::Gzip => (gzip(l), "application/vnd.oci.image.layer.v1.tar+gzip"),
            Pack::Zstd => (zstd(l), "application/vnd.oci.image.layer.v1.tar+zstd"),
        };
        let d = put_blob(dir, &bytes);
        descs.push(json!({"mediaType": mt, "digest": d.to_string(), "size": bytes.len()}));
    }
    let config = serde_json::to_vec(&json!({
        "architecture": arch, "os": "linux",
        "config": {"Entrypoint": ["/bin/app"], "Cmd": ["serve"], "Env": ["PATH=/bin"],
                   "User": "1000:1000", "WorkingDir": "/srv", "ExposedPorts": {"8080/tcp": {}}},
        "rootfs": {"type": "layers", "diff_ids": diff_ids}
    }))
    .unwrap();
    let cd = put_blob(dir, &config);
    let m = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": cd.to_string(), "size": config.len()},
        "layers": descs
    }))
    .unwrap();
    (put_blob(dir, &m), m.len() as u64)
}

fn image(layers: &[Vec<u8>], pack: Pack) -> Image {
    let dir = TempDir::new();
    let (top, _) = manifest(&dir.0, layers, pack, "amd64");
    Image { dir, top }
}

fn flat(img: &Image) -> Result<(Flat, Vec<u8>), FlatError> {
    flat_for(img, Arch::X86_64)
}

fn flat_for(img: &Image, arch: Arch) -> Result<(Flat, Vec<u8>), FlatError> {
    let mut out = Vec::new();
    let f = flatten(
        &img.blobs(),
        &img.top,
        arch,
        Cursor::new(Vec::new()),
        &mut out,
    )?;
    Ok((f, out))
}

fn base() -> Vec<u8> {
    TarBuf::default()
        .dir("./", 0o755)
        .dir("bin/", 0o755)
        .file("bin/app", 0o755, b"#!app\n")
        .file("bin/setuid", 0o4755, b"root me")
        .dir("etc/", 0o755)
        .file("etc/passwd", 0o644, b"root:x:0:0::/root:/bin/sh\n")
        .file("etc/shadow", 0o600, b"secret")
        .dir("etc/conf.d/", 0o755)
        .file("etc/conf.d/a", 0o644, b"a")
        .file("etc/conf.d/b", 0o644, b"b")
        .symlink("bin/sh", "app")
        .hardlink("bin/app2", "bin/app")
        .raw(b'6', "run/fifo")
        .file("big", 0o644, &vec![7u8; 3 * 4096 + 17])
        .end()
}

fn upper() -> Vec<u8> {
    TarBuf::default()
        .file("etc/.wh.shadow", 0o644, b"")
        .file("etc/conf.d/.wh..wh..opq", 0o644, b"")
        .file("etc/conf.d/c", 0o644, b"c")
        .file("etc/passwd", 0o644, b"root:x:0:0::/root:/bin/false\n")
        .pax(&[("SCHILY.xattr.security.capability", b"\x01\x00\x00\x02")])
        .file("bin/ping", 0o755, b"ping")
        .end()
}

/// The disk unpacked by erofs-utils, where it is installed.
fn extract(disk: &[u8]) -> Option<TempDir> {
    if Command::new("fsck.erofs").arg("--help").output().is_err() {
        return None;
    }
    let d = TempDir::new();
    fs::write(d.0.join("disk"), disk).unwrap();
    let out = d.0.join("root");
    let r = Command::new("fsck.erofs")
        .arg(format!("--extract={}", out.display()))
        .arg("--preserve")
        .arg(d.0.join("disk"))
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "fsck.erofs: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    Some(d)
}

#[test]
fn an_image_flattens_with_its_whiteouts() {
    let img = image(&[base(), upper()], Pack::Tar);
    let (f, disk) = flat(&img).unwrap();
    assert_eq!(f.length, disk.len() as u64);
    assert_eq!(f.length % 4096, 0);
    assert_eq!(f.id, ImageId::from_digest(sha256(&disk)));
    assert_eq!(f.manifest, img.top);
    assert_eq!(f.capabilities, vec!["/bin/ping".to_owned()]);
    assert_eq!(
        f.program,
        Program {
            entrypoint: vec!["/bin/app".into()],
            cmd: vec!["serve".into()],
            env: vec!["PATH=/bin".into()],
            user: "1000:1000".into(),
            dir: "/srv".into(),
        }
    );
    // The superblock: EROFS's magic at 1024, 4 KiB blocks, root nid 36.
    assert_eq!(&disk[1024..1028], &0xE0F5_E1E2u32.to_le_bytes());
    assert_eq!(disk[1024 + 12], 12);
    assert_eq!(&disk[1024 + 14..1024 + 16], &36u16.to_le_bytes());

    let Some(x) = extract(&disk) else { return };
    let root = x.0.join("root");
    let read = |p: &str| fs::read(root.join(p)).unwrap();
    assert_eq!(read("bin/app"), b"#!app\n");
    assert_eq!(read("etc/passwd"), b"root:x:0:0::/root:/bin/false\n");
    assert!(!root.join("etc/shadow").exists());
    assert!(!root.join("etc/conf.d/a").exists() && !root.join("etc/conf.d/b").exists());
    assert_eq!(read("etc/conf.d/c"), b"c");
    assert_eq!(read("big"), vec![7u8; 3 * 4096 + 17]);
    assert_eq!(
        fs::read_link(root.join("bin/sh")).unwrap(),
        Path::new("app")
    );
    let m = |p: &str| fs::symlink_metadata(root.join(p)).unwrap();
    // Extraction chowns after it chmods, which drops set-id bits: read the
    // inode instead.
    assert_eq!(inode_mode(&disk, "bin/setuid"), 0o104_755);
    assert_eq!(m("etc/conf.d/c").mtime(), 1_700_000_001);
    assert_eq!(m("bin/app").uid(), 1000);
    assert!(m("run/fifo").file_type().is_fifo_like());
    assert_eq!(read("bin/app2"), b"#!app\n");
}

/// A path's inode mode, read from the disk by its own layout: the root at
/// nid 36, dirents of 12 bytes and their names in each 4 KiB block.
fn inode_mode(disk: &[u8], path: &str) -> u16 {
    let u16_at = |o: usize| u16::from_le_bytes([disk[o], disk[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes(disk[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(disk[o..o + 8].try_into().unwrap());
    let mut nid = 36u64;
    for part in path.split('/') {
        let ino = (nid * 32) as usize;
        let size = u64_at(ino + 8) as usize;
        let start = u32_at(ino + 16) as usize * 4096;
        let mut found = None;
        let mut block = 0;
        while block * 4096 < size {
            let b = start + block * 4096;
            let end = (size - block * 4096).min(4096);
            let count = u16_at(b + 8) as usize / 12;
            for k in 0..count {
                let d = b + k * 12;
                let off = u16_at(d + 8) as usize;
                let next = if k + 1 < count {
                    u16_at(d + 12 + 8) as usize
                } else {
                    end
                };
                let name = &disk[b + off..b + next];
                let name = &name[..name.iter().position(|c| *c == 0).unwrap_or(name.len())];
                if name == part.as_bytes() {
                    found = Some(u64_at(d));
                }
            }
            block += 1;
        }
        nid = found.unwrap();
    }
    u16_at((nid * 32) as usize + 4)
}

trait FifoLike {
    fn is_fifo_like(&self) -> bool;
}

impl FifoLike for fs::FileType {
    fn is_fifo_like(&self) -> bool {
        use std::os::unix::fs::FileTypeExt as _;
        self.is_fifo()
    }
}

#[test]
fn the_disk_depends_on_the_files_alone() {
    let a = flat(&image(&[base(), upper()], Pack::Tar)).unwrap();
    let b = flat(&image(&[base(), upper()], Pack::Gzip)).unwrap();
    let c = flat(&image(&[base(), upper()], Pack::Zstd)).unwrap();
    assert_eq!(a.1, b.1);
    assert_eq!(a.1, c.1);
    assert_eq!(a.0.id, c.0.id);
    // Twice the same.
    assert_eq!(
        flat(&image(&[base()], Pack::Gzip)).unwrap().1,
        flat(&image(&[base()], Pack::Gzip)).unwrap().1
    );
    // One byte of one file changes the disk.
    let other = TarBuf::default().file("etc/passwd", 0o644, b"x").end();
    assert_ne!(
        flat(&image(&[base(), other], Pack::Tar)).unwrap().0.id,
        a.0.id
    );
}

#[test]
fn a_directory_with_many_names_spans_blocks() {
    let mut t = TarBuf::default().dir("many/", 0o755);
    let mut names = BTreeMap::new();
    for i in 0..600 {
        let name = format!("many/file-with-a-fairly-long-name-{i:04}");
        t = t.file(&name, 0o644, name.as_bytes());
        names.insert(name.clone(), name);
    }
    let (_, disk) = flat(&image(&[t.end()], Pack::Tar)).unwrap();
    let Some(x) = extract(&disk) else { return };
    let listed = fs::read_dir(x.0.join("root/many")).unwrap().count();
    assert_eq!(listed, 600);
    for (name, body) in names {
        assert_eq!(
            fs::read(x.0.join("root").join(&name)).unwrap(),
            body.as_bytes()
        );
    }
}

#[test]
fn what_is_refused() {
    let one = |t: Vec<u8>| flat(&image(&[t], Pack::Tar)).unwrap_err();
    assert!(matches!(
        one(TarBuf::default().file("../x", 0o644, b"x").end()),
        FlatError::Path(_)
    ));
    assert!(matches!(
        one(TarBuf::default().file("a/../../x", 0o644, b"x").end()),
        FlatError::Path(_)
    ));
    assert!(matches!(
        one(TarBuf::default().raw(b'3', "dev/null").end()),
        FlatError::Device(_)
    ));
    assert!(matches!(
        one(TarBuf::default().raw(b'4', "dev/sda").end()),
        FlatError::Device(_)
    ));
    // A name under a symlink would follow it out of the root.
    assert!(matches!(
        one(TarBuf::default()
            .symlink("etc", "/host/etc")
            .file("etc/passwd", 0o644, b"x")
            .end()),
        FlatError::Path(_)
    ));
    assert!(matches!(
        one(TarBuf::default().hardlink("a", "missing").end()),
        FlatError::Link(_)
    ));
    assert!(matches!(
        one(TarBuf::default().dir("d/", 0o755).hardlink("a", "d").end()),
        FlatError::Link(_)
    ));
    assert!(matches!(
        one(TarBuf::default().raw(b'S', "sparse").end()),
        FlatError::Tar(TarError::Kind(b'S'))
    ));
}

#[test]
fn a_blob_that_is_not_its_descriptor_is_refused() {
    let img = image(&[base()], Pack::Gzip);
    // Change the layer's bytes behind its digest.
    let m: Value = serde_json::from_slice(
        &fs::read(img.dir.0.join("blobs/sha256").join(img.top.hex())).unwrap(),
    )
    .unwrap();
    let layer = Digest::parse(m["layers"][0]["digest"].as_str().unwrap()).unwrap();
    let path = img.dir.0.join("blobs/sha256").join(layer.hex());
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(0);
    fs::write(&path, &bytes).unwrap();
    let e = flat(&img).unwrap_err();
    assert!(matches!(e, FlatError::Blob(d) if d == layer), "{e:?}");

    // A layer whose contents are not the config's diff id.
    let dir = TempDir::new();
    let (top, _) = manifest(&dir.0, &[base()], Pack::Tar, "amd64");
    let m: Value =
        serde_json::from_slice(&fs::read(dir.0.join("blobs/sha256").join(top.hex())).unwrap())
            .unwrap();
    let cfg = Digest::parse(m["config"]["digest"].as_str().unwrap()).unwrap();
    let mut c: Value =
        serde_json::from_slice(&fs::read(dir.0.join("blobs/sha256").join(cfg.hex())).unwrap())
            .unwrap();
    c["rootfs"]["diff_ids"][0] = json!(format!("sha256:{}", "ab".repeat(32)));
    let cb = serde_json::to_vec(&c).unwrap();
    let cd = put_blob(&dir.0, &cb);
    let mut m2 = m.clone();
    m2["config"]["digest"] = json!(cd.to_string());
    m2["config"]["size"] = json!(cb.len());
    let top2 = put_blob(&dir.0, &serde_json::to_vec(&m2).unwrap());
    let img2 = Image { dir, top: top2 };
    assert!(matches!(flat(&img2).unwrap_err(), FlatError::DiffId(0)));

    // A manifest that is not the digest asked for.
    let mut wrong = Image {
        dir: TempDir::new(),
        top: img.top,
    };
    let _ = manifest(&wrong.dir.0, &[base()], Pack::Tar, "amd64");
    wrong.top = Digest([9; 32]);
    assert!(matches!(flat(&wrong).unwrap_err(), FlatError::Io(_)));
}

#[test]
fn an_unknown_layer_type_is_refused() {
    let img = image(&[base()], Pack::Tar);
    let path = img.dir.0.join("blobs/sha256").join(img.top.hex());
    let mut m: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    m["layers"][0]["mediaType"] = json!("application/vnd.oci.image.layer.nondistributable.v1.tar");
    let top = put_blob(&img.dir.0, &serde_json::to_vec(&m).unwrap());
    let img = Image { dir: img.dir, top };
    assert!(matches!(flat(&img).unwrap_err(), FlatError::MediaType(_)));
}

#[test]
fn an_index_gives_the_machine_s_manifest() {
    let dir = TempDir::new();
    let x86_layer = TarBuf::default().file("arch", 0o644, b"x86_64").end();
    let arm_layer = TarBuf::default().file("arch", 0o644, b"aarch64").end();
    let (x86, xs) = manifest(&dir.0, &[x86_layer], Pack::Gzip, "amd64");
    let (arm, as_) = manifest(&dir.0, &[arm_layer], Pack::Gzip, "arm64");
    let mt = "application/vnd.oci.image.manifest.v1+json";
    let index = serde_json::to_vec(&json!({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": mt, "digest": x86.to_string(), "size": xs, "platform": {"os": "linux", "architecture": "amd64"}},
            {"mediaType": mt, "digest": arm.to_string(), "size": as_, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
            {"mediaType": mt, "digest": x86.to_string(), "size": xs, "platform": {"os": "unknown", "architecture": "unknown"}}
        ]
    }))
    .unwrap();
    let top = put_blob(&dir.0, &index);
    let img = Image { dir, top };
    let (fx, _) = flat_for(&img, Arch::X86_64).unwrap();
    let (fa, _) = flat_for(&img, Arch::Aarch64).unwrap();
    assert_eq!(fx.manifest, x86);
    assert_eq!(fa.manifest, arm);
    assert_ne!(fx.id, fa.id);
    // index.json naming the index.
    fs::write(
        img.dir.0.join("index.json"),
        serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [
            {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": top.to_string(), "size": index.len()}]})).unwrap(),
    )
    .unwrap();
    assert_eq!(img.blobs().top().unwrap(), top);
    // A config for another machine.
    let dir = TempDir::new();
    let (only_arm, _) = manifest(&dir.0, &[base()], Pack::Tar, "arm64");
    let img = Image { dir, top: only_arm };
    assert!(matches!(flat(&img).unwrap_err(), FlatError::Platform));
}

#[test]
fn a_long_path_and_pax_times() {
    let long = format!("{}/{}", "d".repeat(150), "f".repeat(200));
    let t = TarBuf::default()
        .pax(&[
            ("path", long.as_bytes()),
            ("mtime", b"1700000123.75"),
            ("uid", b"70000"),
        ])
        .file("short-name-ignored", 0o644, b"long")
        .end();
    let (_, disk) = flat(&image(&[t], Pack::Tar)).unwrap();
    let Some(x) = extract(&disk) else { return };
    let p = x.0.join("root").join(&long);
    assert_eq!(fs::read(&p).unwrap(), b"long");
    let m = fs::metadata(&p).unwrap();
    assert_eq!(m.mtime(), 1_700_000_123);
    assert_eq!(m.uid(), 70000);
}

#[test]
fn zstd_in_several_frames_and_a_skippable_one() {
    let layer = base();
    let half = 1024 * 3;
    let mut z = zstd(&layer[..half]);
    // A skippable frame (magic 0x184D2A50, 4 bytes long) between them.
    z.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    z.extend_from_slice(&4u32.to_le_bytes());
    z.extend_from_slice(b"skip");
    z.extend(zstd(&layer[half..]));
    let mut out = Vec::new();
    ZstdFrames::new(&z[..]).read_to_end(&mut out).unwrap();
    assert_eq!(out, layer);
}

/// Most tools write a window of 1 to 8 MiB, and nothing can be collected
/// before it is full.
#[test]
fn a_zstd_frame_with_a_window_of_8_mib() {
    let raw: Vec<u8> = (0..(9u32 << 20)).map(|i| (i % 251) as u8).collect();
    // A frame of raw blocks: no content size, no checksum, window 2^23.
    let mut z = 0xFD2F_B528u32.to_le_bytes().to_vec();
    z.extend([0, (23 - 10) << 3]);
    let blocks: Vec<&[u8]> = raw.chunks(128 << 10).collect();
    for (n, block) in blocks.iter().enumerate() {
        let last = u32::from(n + 1 == blocks.len());
        let header = last | (block.len() as u32) << 3;
        z.extend_from_slice(&header.to_le_bytes()[..3]);
        z.extend_from_slice(block);
    }
    let mut out = Vec::new();
    ZstdFrames::new(&z[..]).read_to_end(&mut out).unwrap();
    assert!(out == raw);
    // Cut inside a block.
    let cut = ZstdFrames::new(&z[..z.len() - 9]).read_to_end(&mut Vec::new());
    assert!(cut.is_err());
}

#[test]
fn a_whiteout_takes_only_what_lower_layers_made() {
    let lower = TarBuf::default()
        .file("d/old", 0o644, b"old")
        .file("d/keep", 0o644, b"k")
        .end();
    let upper = TarBuf::default()
        .file("d/new", 0o644, b"new")
        .file("d/.wh..wh..opq", 0o644, b"")
        .file("d/x", 0o644, b"x")
        .file("d/.wh.x", 0o644, b"")
        .end();
    let (_, disk) = flat(&image(&[lower, upper], Pack::Tar)).unwrap();
    let Some(x) = extract(&disk) else { return };
    let d = x.0.join("root/d");
    let mut names: Vec<String> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["new", "x"]);
}

/// The paths of the tree after `layers`.
fn paths(layers: &[Vec<u8>]) -> (Vec<String>, Vec<Vec<u8>>) {
    fn walk(t: &tree::Tree<Cursor<Vec<u8>>>, i: usize, at: &str, out: &mut Vec<String>) {
        let tree::Body::Dir(children) = &t.node(i).unwrap().body else {
            return;
        };
        for (name, &c) in children {
            let path = format!("{at}/{}", String::from_utf8_lossy(name));
            out.push(path.clone());
            walk(t, c, &path, out);
        }
    }
    let mut t = tree::Tree::new(Cursor::new(Vec::new())).unwrap();
    for layer in layers {
        t.apply(&layer[..]).unwrap();
    }
    let mut out = Vec::new();
    walk(&t, tree::ROOT, "", &mut out);
    (out, t.capable())
}

/// A whiteout hides a lower layer's files at any depth, and none of its own
/// layer's, whichever comes first.
#[test]
fn a_whiteout_after_what_its_layer_made_below_it() {
    let lower = TarBuf::default()
        .file("d/sub/old", 0o644, b"")
        .file("d/other/old", 0o644, b"")
        .file("e/sub/old", 0o644, b"")
        .end();
    let upper = TarBuf::default()
        .dir("d/sub/", 0o755)
        .file("d/sub/new", 0o644, b"")
        .file("d/other/new", 0o644, b"")
        .file("d/.wh..wh..opq", 0o644, b"")
        .file("e/sub/new", 0o644, b"")
        .file("e/.wh.sub", 0o644, b"")
        .end();
    let (paths, _) = paths(&[lower, upper]);
    assert_eq!(
        paths,
        [
            "/d",
            "/d/other",
            "/d/other/new",
            "/d/sub",
            "/d/sub/new",
            "/e",
            "/e/sub",
            "/e/sub/new"
        ]
    );
}

#[test]
fn only_a_file_that_is_left_is_listed_for_its_capabilities() {
    let capable = |t: TarBuf, path: &str| {
        t.pax(&[("SCHILY.xattr.security.capability", b"\x01")])
            .file(path, 0o755, b"")
    };
    let mut lower = TarBuf::default();
    for path in ["gone", "replaced", "kept"] {
        lower = capable(lower, path);
    }
    let upper = TarBuf::default()
        .file(".wh.gone", 0o644, b"")
        .file("replaced", 0o755, b"")
        .end();
    assert_eq!(paths(&[lower.end(), upper]).1, [b"/kept"]);
}
