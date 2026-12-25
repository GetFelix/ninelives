//! Flattening a container image into one read-only disk (app-runner.md,
//! "Flattening an image"): the manifest, its config and its layers fetched
//! by digest and checked, the layers applied in order with their whiteouts,
//! and the result written as one uncompressed EROFS file system.
//!
//! The bytes depend on the image's bytes and [`FORMAT`] alone, so two
//! computers flattening one image get one SHA-256, which the library entry
//! lists as the image's `disk`. This runs on a person's computer or in the
//! library's CI, never on a cluster machine (R1): so does every parse of a
//! container image.
//!
//! Refused: a path that leaves the root (a `..`, or a name under a symlink
//! or a file), a device node, a hard link to a directory or to nothing, a
//! layer in a media type not listed in [`LAYER_TYPES`], and any blob whose
//! length or SHA-256 is not its descriptor's. File capabilities and other
//! extended attributes are not carried; [`Flat::capabilities`] lists the
//! files that had capabilities.

#[cfg(test)]
mod tests;

mod erofs;
mod tar;
mod tree;

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::PathBuf;

use ring::digest::{Context, SHA256};
use serde_json::Value;

pub use tar::TarError;

use crate::ImageId;

/// The flattened format's number. Another number is another disk for the
/// same image.
pub const FORMAT: u32 = 1;

/// Layers taken, by media type.
pub const LAYER_TYPES: [&str; 4] = [
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
];

const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
const MANIFEST_TYPES: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
const CONFIG_TYPES: [&str; 2] = [
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
];

/// The largest manifest, index or config read.
const MAX_JSON: u64 = 4 << 20;
/// Most layers an image may have; registries stop at about 127.
const MAX_LAYERS: usize = 128;
/// The most bytes all of an image's layers may hold uncompressed.
pub const MAX_UNPACKED: u64 = 64 << 30;

/// A blob's SHA-256.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// `sha256:` and 64 lower-case hex digits; no other algorithm.
    pub fn parse(s: &str) -> Option<Self> {
        let hex = s.strip_prefix("sha256:")?;
        ImageId::parse(hex).map(|id| Self(*id.bytes()))
    }

    pub fn hex(&self) -> String {
        ImageId::from_digest(self.0).to_string()
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Where blobs come from, by digest: a registry client, or an OCI image
/// layout on disk ([`OciDir`]). What comes back is checked here.
pub trait Blobs {
    fn open(&self, digest: &Digest) -> io::Result<Box<dyn Read + '_>>;
}

/// An OCI image layout directory (`blobs/sha256/<hex>`), as `skopeo copy`
/// and `docker save` write it. [`OciDir::top`] is the digest of the image
/// `index.json` names, when it names one.
pub struct OciDir(pub PathBuf);

impl Blobs for OciDir {
    fn open(&self, digest: &Digest) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(File::open(
            self.0.join("blobs/sha256").join(digest.hex()),
        )?))
    }
}

impl OciDir {
    /// The one manifest or index `index.json` lists.
    pub fn top(&self) -> Result<Digest, FlatError> {
        let mut text = Vec::new();
        File::open(self.0.join("index.json"))?
            .take(MAX_JSON.saturating_add(1))
            .read_to_end(&mut text)?;
        let v = json(&text)?;
        let list = v
            .get("manifests")
            .and_then(Value::as_array)
            .ok_or(FlatError::Json("index.json lists no manifests"))?;
        match list.as_slice() {
            [one] => descriptor(one).map(|d| d.digest),
            _ => Err(FlatError::Json("index.json lists more than one manifest")),
        }
    }
}

/// The machines an image runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// The architecture as OCI names it.
    pub fn oci(self) -> &'static str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
        }
    }
}

/// What the client takes from the image's config for the description.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Program {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub user: String,
    pub dir: String,
}

/// A flattened image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flat {
    /// The disk's SHA-256, its id in the image library.
    pub id: ImageId,
    /// Its length, whole 4 KiB blocks.
    pub length: u64,
    /// The manifest that was flattened, under an index if the image had one.
    pub manifest: Digest,
    pub program: Program,
    /// Files that had capabilities, which the disk does not carry.
    pub capabilities: Vec<String>,
}

#[derive(Debug)]
pub enum FlatError {
    /// A blob's length or SHA-256 is not its descriptor's.
    Blob(Digest),
    /// A layer's bytes once uncompressed are not the config's diff id.
    DiffId(usize),
    /// A manifest, index or config that does not read.
    Json(&'static str),
    /// A media type not taken.
    MediaType(String),
    /// No manifest in the index for the machine type.
    Platform,
    /// A path that leaves the root, or a name EROFS can't hold.
    Path(Vec<u8>),
    /// A device node.
    Device(Vec<u8>),
    /// A hard link to a directory or to nothing.
    Link(Vec<u8>),
    /// More names than a disk takes.
    TooMany,
    /// More bytes than a disk takes, or than [`MAX_UNPACKED`].
    TooLarge,
    Tar(TarError),
    Io(io::Error),
    /// A bug: the writer's sizes did not hold.
    Internal,
}

impl fmt::Display for FlatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blob(d) => write!(f, "blob {d}: its bytes are not its descriptor's"),
            Self::DiffId(n) => write!(f, "layer {n}: its contents are not the config's diff id"),
            Self::Json(why) => write!(f, "image: {why}"),
            Self::MediaType(t) => write!(f, "media type {t:?} is not taken"),
            Self::Platform => f.write_str("the image has no manifest for this machine type"),
            Self::Path(p) => write!(
                f,
                "{:?}: the path leaves the root",
                String::from_utf8_lossy(p)
            ),
            Self::Device(p) => write!(f, "{:?}: a device node", String::from_utf8_lossy(p)),
            Self::Link(p) => write!(
                f,
                "{:?}: a hard link to a directory or to nothing",
                String::from_utf8_lossy(p)
            ),
            Self::TooMany => f.write_str("the image has more files than a disk takes"),
            Self::TooLarge => f.write_str("the image is larger than a disk takes"),
            Self::Tar(e) => e.fmt(f),
            Self::Io(e) => write!(f, "flattening: {e}"),
            Self::Internal => f.write_str("flattening: the disk's layout did not hold"),
        }
    }
}

impl std::error::Error for FlatError {}

impl From<io::Error> for FlatError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

struct Descriptor {
    media_type: String,
    digest: Digest,
    size: u64,
}

fn descriptor(v: &Value) -> Result<Descriptor, FlatError> {
    let digest = v
        .get("digest")
        .and_then(Value::as_str)
        .and_then(Digest::parse)
        .ok_or(FlatError::Json("a descriptor's digest is not sha256"))?;
    let size = v
        .get("size")
        .and_then(Value::as_u64)
        .ok_or(FlatError::Json("a descriptor has no size"))?;
    let media_type = v
        .get("mediaType")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(Descriptor {
        media_type,
        digest,
        size,
    })
}

fn json(bytes: &[u8]) -> Result<Value, FlatError> {
    serde_json::from_slice(bytes).map_err(|_| FlatError::Json("not JSON"))
}

/// A blob read whole and checked, `size` bytes at most when known.
fn small(blobs: &dyn Blobs, digest: &Digest, size: Option<u64>) -> Result<Vec<u8>, FlatError> {
    let cap = size.unwrap_or(MAX_JSON);
    if cap > MAX_JSON {
        return Err(FlatError::Json("a manifest or config over 4 MiB"));
    }
    let mut bytes = Vec::new();
    blobs
        .open(digest)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let len_ok = size.is_none_or(|s| s == bytes.len() as u64) && bytes.len() as u64 <= MAX_JSON;
    if !len_ok || sha256(&bytes) != digest.0 {
        return Err(FlatError::Blob(*digest));
    }
    Ok(bytes)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Flattens the image `top` names, a manifest or an index, for `arch`.
/// Files' bytes go to `spill` on the way (a temporary file of the caller's,
/// as large as the image's files); the disk goes to `out`.
pub fn flatten<S: Read + Write + Seek>(
    blobs: &dyn Blobs,
    top: &Digest,
    arch: Arch,
    spill: S,
    out: &mut dyn Write,
) -> Result<Flat, FlatError> {
    let bytes = small(blobs, top, None)?;
    let v = json(&bytes)?;
    let (manifest, v) = if is_index(&v) {
        let chosen = pick(&v, arch)?;
        if !INDEX_TYPES.contains(&media_type(&v).as_str()) && !media_type(&v).is_empty() {
            return Err(FlatError::MediaType(media_type(&v)));
        }
        let bytes = small(blobs, &chosen.digest, Some(chosen.size))?;
        (chosen.digest, json(&bytes)?)
    } else {
        (*top, v)
    };
    let mt = media_type(&v);
    if !mt.is_empty() && !MANIFEST_TYPES.contains(&mt.as_str()) {
        return Err(FlatError::MediaType(mt));
    }
    let config = descriptor(
        v.get("config")
            .ok_or(FlatError::Json("the manifest has no config"))?,
    )?;
    if !CONFIG_TYPES.contains(&config.media_type.as_str()) {
        return Err(FlatError::MediaType(config.media_type));
    }
    let layers = v
        .get("layers")
        .and_then(Value::as_array)
        .ok_or(FlatError::Json("the manifest has no layers"))?
        .iter()
        .map(descriptor)
        .collect::<Result<Vec<_>, _>>()?;
    if layers.len() > MAX_LAYERS {
        return Err(FlatError::Json("more than 128 layers"));
    }
    for l in &layers {
        if !LAYER_TYPES.contains(&l.media_type.as_str()) {
            return Err(FlatError::MediaType(l.media_type.clone()));
        }
    }
    let c = json(&small(blobs, &config.digest, Some(config.size))?)?;
    if c.get("os").and_then(Value::as_str) != Some("linux")
        || c.get("architecture").and_then(Value::as_str) != Some(arch.oci())
    {
        return Err(FlatError::Platform);
    }
    let diff_ids = c
        .get("rootfs")
        .and_then(|r| r.get("diff_ids"))
        .and_then(Value::as_array)
        .ok_or(FlatError::Json("the config has no diff ids"))?
        .iter()
        .map(|d| d.as_str().and_then(Digest::parse))
        .collect::<Option<Vec<_>>>()
        .ok_or(FlatError::Json("a diff id is not sha256"))?;
    if diff_ids.len() != layers.len() {
        return Err(FlatError::Json("the config's diff ids are not one a layer"));
    }
    let program = program(&c);

    let mut tree = tree::Tree::new(spill)?;
    let mut unpacked = 0u64;
    for (n, (layer, diff_id)) in layers.iter().zip(&diff_ids).enumerate() {
        // The blob is checked whole before any of it is unpacked.
        check(blobs, layer)?;
        let raw = blobs.open(&layer.digest)?.take(layer.size);
        let limit = MAX_UNPACKED.saturating_sub(unpacked);
        let (uncompressed_hash, uncompressed_len) = match layer.media_type.as_str() {
            t if t.ends_with("gzip") => {
                let dec = flate2::read::MultiGzDecoder::new(raw);
                tree.apply(Hashing::new(Limit::new(dec, limit)))?.finish().1
            }
            t if t.ends_with("+zstd") => {
                let dec = ZstdFrames::new(raw);
                tree.apply(Hashing::new(Limit::new(dec, limit)))?.finish().1
            }
            _ => tree.apply(Hashing::new(Limit::new(raw, limit)))?.finish().1,
        };
        if uncompressed_hash != diff_id.0 {
            return Err(FlatError::DiffId(n));
        }
        unpacked = unpacked.saturating_add(uncompressed_len);
    }

    let mut hashing = HashingWriter {
        out,
        ctx: Context::new(&SHA256),
    };
    let length = erofs::write(&mut tree, &mut hashing)?;
    let mut id = [0u8; 32];
    id.copy_from_slice(hashing.ctx.finish().as_ref());
    Ok(Flat {
        id: ImageId::from_digest(id),
        length,
        manifest,
        program,
        capabilities: tree
            .capable()
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect(),
    })
}

fn is_index(v: &Value) -> bool {
    INDEX_TYPES.contains(&media_type(v).as_str())
        || (v.get("manifests").is_some() && v.get("layers").is_none())
}

fn media_type(v: &Value) -> String {
    v.get("mediaType")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// The index's first manifest for Linux on `arch` (arm64 in any v8
/// variant or none).
fn pick(index: &Value, arch: Arch) -> Result<Descriptor, FlatError> {
    let list = index
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or(FlatError::Json("the index lists no manifests"))?;
    for m in list {
        let p = m.get("platform");
        let os = p.and_then(|p| p.get("os")).and_then(Value::as_str);
        let a = p
            .and_then(|p| p.get("architecture"))
            .and_then(Value::as_str);
        let variant = p.and_then(|p| p.get("variant")).and_then(Value::as_str);
        let variant_ok = match arch {
            Arch::Aarch64 => matches!(variant, None | Some("v8")),
            Arch::X86_64 => variant.is_none(),
        };
        if os == Some("linux") && a == Some(arch.oci()) && variant_ok {
            let d = descriptor(m)?;
            if !MANIFEST_TYPES.contains(&d.media_type.as_str()) {
                return Err(FlatError::MediaType(d.media_type));
            }
            return Ok(d);
        }
    }
    Err(FlatError::Platform)
}

fn program(c: &Value) -> Program {
    let cfg = c.get("config");
    let strings = |key: &str| -> Vec<String> {
        cfg.and_then(|c| c.get(key))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let string = |key: &str| -> String {
        cfg.and_then(|c| c.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Program {
        entrypoint: strings("Entrypoint"),
        cmd: strings("Cmd"),
        env: strings("Env"),
        user: string("User"),
        dir: string("WorkingDir"),
    }
}

/// A layer blob read once and checked against its descriptor.
fn check(blobs: &dyn Blobs, d: &Descriptor) -> Result<(), FlatError> {
    let mut h = Hashing::new(blobs.open(&d.digest)?.take(d.size.saturating_add(1)));
    io::copy(&mut h, &mut io::sink())?;
    let (_, (hash, len)) = h.finish();
    if len != d.size || hash != d.digest.0 {
        return Err(FlatError::Blob(d.digest));
    }
    Ok(())
}

/// Every zstd frame of a stream in turn, skippable frames skipped: a layer
/// may be several frames (zstd:chunked writes one per file).
struct ZstdFrames<R> {
    src: io::BufReader<R>,
    dec: ruzstd::decoding::FrameDecoder,
    active: bool,
}

impl<R: Read> ZstdFrames<R> {
    fn new(r: R) -> Self {
        Self {
            src: io::BufReader::new(r),
            dec: ruzstd::decoding::FrameDecoder::new(),
            active: false,
        }
    }
}

impl<R: Read> Read for ZstdFrames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use io::BufRead as _;
        use ruzstd::decoding::BlockDecodingStrategy;
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        loop {
            if self.active {
                if self.dec.can_collect() > 0 {
                    let n = self.dec.read(buf)?;
                    if n > 0 || buf.is_empty() {
                        return Ok(n);
                    }
                }
                if self.dec.is_finished() {
                    self.active = false;
                    continue;
                }
                // Until the frame's window is full there is nothing to collect
                // yet, and a window is often 8 MiB. Each call reads blocks or
                // fails, so this ends with the blob.
                self.dec
                    .decode_blocks(&mut self.src, BlockDecodingStrategy::UptoBytes(1 << 20))
                    .map_err(io::Error::other)?;
                continue;
            }
            if self.src.fill_buf()?.is_empty() {
                return Ok(0);
            }
            match self.dec.init(&mut self.src) {
                Ok(()) => self.active = true,
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let n = u64::from(length);
                    if io::copy(&mut (&mut self.src).take(n), &mut io::sink())? != n {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                }
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }
}

/// A reader that hashes and counts what passes through it.
struct Hashing<R> {
    inner: R,
    ctx: Context,
    len: u64,
}

impl<R> Hashing<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            ctx: Context::new(&SHA256),
            len: 0,
        }
    }

    fn finish(self) -> (R, ([u8; 32], u64)) {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.ctx.finish().as_ref());
        (self.inner, (out, self.len))
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.ctx.update(buf.get(..n).unwrap_or(&[]));
        self.len = self.len.saturating_add(n as u64);
        Ok(n)
    }
}

/// A reader that fails past `left` bytes, so a layer can't unpack past the
/// image's limit.
struct Limit<R> {
    inner: R,
    left: u64,
}

impl<R> Limit<R> {
    fn new(inner: R, left: u64) -> Self {
        Self { inner, left }
    }
}

impl<R: Read> Read for Limit<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left = self
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| io::Error::other("the image unpacks to more than 64 GiB"))?;
        Ok(n)
    }
}

struct HashingWriter<'a> {
    out: &'a mut dyn Write,
    ctx: Context,
}

impl Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.ctx.update(buf.get(..n).unwrap_or(&[]));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
