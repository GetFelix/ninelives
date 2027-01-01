//! `fx vm import`: bring a Proxmox backup (`vzdump` `.vma`, `.vma.zst`,
//! `.vma.gz`, or `--conf` + `--disk`) or an ESXi / VirtualBox `.ova` / `.ovf`
//! export onto NineLives (docs/components/vm-import.md, #341).
//!
//! With `--dry-run`, it reads the backup or export to its end, prints the
//! report (or JSON), writes no file, connects to nothing, and sends nothing.
//! Without `--dry-run`, it unpacks non-zero disks to sparse temporary files,
//! uploads each non-empty disk into the cluster's image library via signed
//! links (`import-<vm>-<n>`), and submits `ninelives:vm/create@1` with
//! `start: false` (invariant N6) and `from` provenance.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::{Live, Log};
use ninelives_start::Stopped;
use ninelives_start::typed::{self as sent, Request, Settled};
use ninelives_start::vm::{ImportDisk, ImportFrom, ImportNic, ImportVm, import_request};
use ninelives_start::writes::Requests;
use nl_vm_images::{ImageId, Kind};
use nl_vm_import::conf::{Conf, Firmware, Source};
use nl_vm_import::disk::{self, Format};
use nl_vm_import::export::{Export, Files};
use nl_vm_import::plan::{Found, Options, Plan};
use nl_vm_import::vma::{Device, Reader, Sink};
use nl_vm_placement::body::MAX_FROM_NOTES;
use ring::digest;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use serde_json::{Value, json};

use crate::config::{WAIT_SECS, conn};
use crate::image::{self, Cluster, Say, Upload};
use crate::render::escape;

/// The file that `vzdump` puts the configuration under.
const CONF: &str = "qemu-server.conf";
/// The library reads up to 1 MiB of a configuration.
const MAX_CONF: u64 = (1 << 20) + 1;
/// Default image library namespace for uploaded import images.
const DEFAULT_IMAGE_NAMESPACE: &str = "default";
/// Unique suffix counter for temporary work directories.
static WORK_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    /// The backup or export, or `-` for a backup on standard input.
    pub(crate) file: String,
    /// With `--conf`, `file` is a VM's configuration, and these are the files
    /// of its disks: `scsi0` and its path.
    pub(crate) disks: Option<BTreeMap<String, String>>,
    pub(crate) options: Options,
    pub(crate) dry_run: bool,
    pub(crate) json: bool,
    /// Image library namespace for uploaded import disks (`--image-namespace`).
    pub(crate) image_namespace: String,
    /// Directory under which sparse temporary disk files are unpacked (`--work`).
    pub(crate) work: Option<PathBuf>,
    /// Optional CA bundle for the cluster's object store (`--store-ca` / `FX_STORE_CA`).
    pub(crate) store_ca: Option<PathBuf>,
    /// Keep uploaded `import-<vm>-<n>` images (`--keep-images`).
    pub(crate) keep_images: bool,
    pub(crate) wait: Duration,
    /// Cluster connection settings (present unless `--dry-run`).
    pub(crate) conn: Option<Box<ninelives_reader::conn::Conn>>,
}

impl Default for Ask {
    fn default() -> Self {
        Self {
            file: String::new(),
            disks: None,
            options: Options::default(),
            dry_run: false,
            json: false,
            image_namespace: DEFAULT_IMAGE_NAMESPACE.to_owned(),
            work: None,
            store_ca: None,
            keep_images: false,
            wait: Duration::from_secs(WAIT_SECS),
            conn: None,
        }
    }
}

/// `fx vm import`'s words and flags, after the word `vm`. The other words
/// are [`crate::vm`]'s.
pub(crate) fn parse(args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Ask, String> {
    let mut args = args.iter();
    if args.next().map(String::as_str) != Some("import") {
        return Err("give fx vm import <file> [--dry-run]".to_owned());
    }
    let mut ask = Ask::default();
    let mut file = None;
    let mut conf = None;
    let mut disks = BTreeMap::new();
    let mut given_conn: Vec<(&str, String)> = Vec::new();
    let mut image_namespace: Option<String> = None;
    let mut store_ca: Option<String> = None;
    let mut wait: Option<String> = None;
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--dry-run" => ask.dry_run = true,
            "--json" => ask.json = true,
            "--notes" => ask.options.notes = true,
            "--keep-images" => ask.keep_images = true,
            "--name" => {
                if ask.options.name.replace(value()?.clone()).is_some() {
                    return Err("--name given twice".to_owned());
                }
            }
            "--network" => {
                let (bridge, network) = pair(value()?).ok_or(
                    "--network is <bridge>=<network>, such as vmbr0=office or vmbr0.20=guests",
                )?;
                if ask
                    .options
                    .networks
                    .insert(bridge.clone(), network)
                    .is_some()
                {
                    return Err(format!("--network {bridge} given twice"));
                }
            }
            "--address" => {
                let (card, address) = pair(value()?)
                    .and_then(|(card, address)| Some((card, address.parse().ok()?)))
                    .ok_or("--address is <card>=<IPv4 address>, such as net0=192.0.2.14")?;
                if ask
                    .options
                    .addresses
                    .insert(card.clone(), address)
                    .is_some()
                {
                    return Err(format!("--address {card} given twice"));
                }
            }
            "--conf" => {
                if conf.replace(value()?.clone()).is_some() {
                    return Err("--conf given twice".to_owned());
                }
            }
            "--disk" => {
                let (drive, path) =
                    pair(value()?).ok_or("--disk is <drive>=<file>, such as scsi0=disk.qcow2")?;
                if disks.insert(drive.clone(), path).is_some() {
                    return Err(format!("--disk {drive} given twice"));
                }
            }
            "--without" => {
                ask.options.without.insert(value()?.clone());
            }
            "--work" => {
                let dir = value()?.clone();
                if dir.is_empty() {
                    return Err("--work needs a directory path".to_owned());
                }
                if ask.work.replace(PathBuf::from(dir)).is_some() {
                    return Err("--work given twice".to_owned());
                }
            }
            "--image-namespace" => {
                let ns = value()?.clone();
                if !nl_vm_images::library::namespace_ok(&ns) {
                    return Err(format!(
                        "--image-namespace {:?}: 1 to 64 of a-z, 0-9 and '-'",
                        escape(ns.as_bytes())
                    ));
                }
                if image_namespace.replace(ns).is_some() {
                    return Err("--image-namespace given twice".to_owned());
                }
            }
            "--store-ca" => {
                if store_ca.replace(value()?.clone()).is_some() {
                    return Err("--store-ca given twice".to_owned());
                }
            }
            "--wait-secs" => {
                if wait.replace(value()?.clone()).is_some() {
                    return Err("--wait-secs given twice".to_owned());
                }
            }
            other if other.starts_with('-') && other != "-" => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == other) else {
                    return Err(format!("unknown flag {other:?}"));
                };
                if given_conn.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given_conn.push((flag, value()?.clone()));
            }
            path => {
                if file.replace(path.to_owned()).is_some() {
                    return Err("give one backup".to_owned());
                }
            }
        }
    }
    ask.file = match (file, conf) {
        (Some(_), Some(_)) => return Err("give a backup or --conf, not both".to_owned()),
        (Some(_), None) if !disks.is_empty() => {
            return Err("--disk goes with --conf: a backup has its disks in it".to_owned());
        }
        (Some(file), None) => file,
        (None, Some(conf)) => {
            ask.disks = Some(disks);
            conf
        }
        (None, None) => return Err(
            "give the backup or export, such as vzdump-qemu-104-2026_12_24.vma.zst or shop.ova, or --conf 104.conf"
                .to_owned(),
        ),
    };
    if let Some(ns) = image_namespace {
        ask.image_namespace = ns;
    }
    if let Some(v) = wait {
        let secs = v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?;
        ask.wait = Duration::from_secs(secs);
    }
    ask.store_ca = store_ca
        .or_else(|| env(image::STORE_CA))
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    if !ask.dry_run {
        ask.conn = Some(conn(&given_conn, env)?);
    }
    ask.options.id = match ask.disks {
        Some(_) => conf_id(&ask.file),
        None => vm_id(&ask.file),
    };
    Ok(ask)
}

fn pair(text: &str) -> Option<(String, String)> {
    let (left, right) = text.split_once('=')?;
    (!left.is_empty() && !right.is_empty()).then(|| (left.to_owned(), right.to_owned()))
}

/// The number in `vzdump-qemu-104-….vma.zst`.
fn vm_id(file: &str) -> Option<String> {
    let name = Path::new(file).file_name()?.to_str()?;
    is_id(name.strip_prefix("vzdump-qemu-")?.split('-').next()?)
}

/// The number in `/etc/pve/qemu-server/104.conf`.
fn conf_id(file: &str) -> Option<String> {
    let name = Path::new(file).file_name()?.to_str()?;
    is_id(name.strip_suffix(".conf")?)
}

fn is_id(id: &str) -> Option<String> {
    (!id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit()))
        .then(|| id.to_owned())
}

/// Deterministic image label `import-<vm>-<n>`, bounded to the 64-byte image
/// name limit.
pub(crate) fn image_label(vm: &str, index: usize) -> String {
    let suffix = format!("-{index}");
    let prefix = "import-";
    let room = 64usize.saturating_sub(prefix.len().saturating_add(suffix.len()));
    let stem: String = vm.chars().take(room).collect();
    let stem = stem.trim_end_matches('-');
    format!("{prefix}{stem}{suffix}")
}

/// Plain archive basename (no directory segments) for `from.file`.
fn source_basename(file: &str) -> Option<String> {
    if file == "-" {
        return None;
    }
    let name = Path::new(file).file_name()?.to_str()?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || !name.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return None;
    }
    Some(name.to_owned())
}

/// Sanitizes human-readable plan notes to printable ASCII bounded by `FromAsk` limits.
fn sanitize_notes(notes: &[String]) -> Vec<String> {
    notes
        .iter()
        .take(MAX_FROM_NOTES)
        .filter_map(|line| {
            let clean: String = line
                .chars()
                .map(|c| {
                    if c.is_ascii() && (0x20..=0x7e).contains(&(c as u32)) {
                        c
                    } else {
                        ' '
                    }
                })
                .take(256)
                .collect();
            let clean = clean.trim().to_owned();
            (!clean.is_empty()).then_some(clean)
        })
        .collect()
}

/// Reads the backup and decides (`--dry-run`). The text is the report, or JSON.
pub(crate) fn run(ask: &Ask) -> Result<(Plan, String), String> {
    let extracted = read_source(ask, None)?;
    let text = if ask.json {
        let mut text = json_of(&extracted.plan).to_string();
        text.push('\n');
        text
    } else {
        extracted.plan.text(80)
    };
    Ok((extracted.plan, text))
}

/// One extracted sparse raw disk on local disk before upload.
struct ExtractedDisk {
    path: PathBuf,
    non_zero: u64,
}

/// Result of reading a backup/export, optionally with extracted sparse disks.
struct Extracted {
    plan: Plan,
    sha256: Option<String>,
    disks: BTreeMap<String, ExtractedDisk>,
}

/// Temporary directory for unpacked sparse disks, always removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn new(base: Option<&Path>) -> Result<Self, String> {
        let root = base
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        if let Some(dir) = base
            && !dir.is_dir()
        {
            return Err(format!("{}: not a directory", dir.display()));
        }
        let seq = WORK_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("fx-import-{}-{seq}", std::process::id()));
        std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One uploaded disk image recorded in the import outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UploadedDisk {
    pub(crate) was: String,
    pub(crate) image: String,
    pub(crate) id: String,
    pub(crate) length: u64,
    pub(crate) reused: bool,
}

/// Outcome of a successful cluster import (`fx vm import` without `--dry-run`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Imported {
    pub(crate) plan: Plan,
    pub(crate) uploaded: Vec<UploadedDisk>,
    pub(crate) request: u64,
    pub(crate) decision: u64,
    pub(crate) host: Option<String>,
    pub(crate) body: Value,
}

/// Outcome of [`submit`]: either blocked by the plan (nothing sent, exit 1) or
/// uploaded and placed on the cluster (exit 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Blocked(Box<Plan>),
    Imported(Box<Imported>),
}

impl Outcome {
    pub(crate) fn code(&self) -> u8 {
        match self {
            Self::Blocked(_) => 1,
            Self::Imported(_) => 0,
        }
    }
}

/// Extracts disks, uploads each non-empty disk to the cluster image library,
/// and submits `ninelives:vm/create@1` with `start: false` and `from`
/// provenance.
pub(crate) async fn submit<L: Log + Live, R: Requests>(
    cluster: &Cluster<'_, L, R>,
    ask: &Ask,
    say: &Say,
) -> Result<Outcome, String> {
    let work = WorkDir::new(ask.work.as_deref())?;
    if !ask.json {
        say(&format!("reading {}", display_source(&ask.file)));
    }
    let extracted = read_source(ask, Some(work.path()))?;
    if !extracted.plan.possible() {
        return Ok(Outcome::Blocked(Box::new(extracted.plan)));
    }
    // Invariant N2: show the report before anything is sent to the cluster.
    if !ask.json {
        say(&extracted.plan.text(80));
    }

    let mut uploaded: Vec<UploadedDisk> = Vec::new();
    let mut disk_images: Vec<Option<String>> = Vec::with_capacity(extracted.plan.disks.len());
    for (i, disk) in extracted.plan.disks.iter().enumerate() {
        let Some(local) = extracted.disks.get(&disk.device) else {
            return Err(format!(
                "internal error: extracted disk {} missing",
                disk.device
            ));
        };
        if local.non_zero == 0 {
            if !ask.json {
                say(&format!(
                    "disk {} ({} GiB) holds only zeros; skipping image upload",
                    disk.was, disk.size_gib
                ));
            }
            disk_images.push(None);
            continue;
        }
        let label = image_label(&extracted.plan.name, i);
        let name = image::Name::parse(&format!("{}/{}", ask.image_namespace, label))?;
        if !ask.json {
            say(&format!("uploading disk {} as {}", disk.was, name.shown()));
        }
        let given = Upload {
            file: local.path.clone(),
            name: name.clone(),
            kind: Some(Kind::Disk),
            sha256: None,
            store_ca: ask.store_ca.clone(),
        };
        let done = image::upload(cluster, &given, say).await?;
        let shown = done.name.shown();
        uploaded.push(UploadedDisk {
            was: disk.was.to_string(),
            image: shown.clone(),
            id: done.id.to_string(),
            length: done.length,
            reused: done.there,
        });
        disk_images.push(Some(shown));
    }

    let request = build_create_request(
        &extracted.plan,
        &disk_images,
        extracted.sha256.as_deref(),
        source_basename(&ask.file),
    )?;
    if !ask.json {
        say(&format!("submitting VM {}", extracted.plan.name));
    }
    let sent = sent::send(cluster.control, cluster.intake, &request, cluster.wait)
        .await
        .map_err(|why| stopped("ninelives:vm/create@1", why))?;
    match sent.settled {
        Settled::Refused {
            reason,
            word,
            detail,
            ..
        } => Err(format!(
            "ninelives:vm/create@1: refused by admission: {}: {}",
            escape(word.unwrap_or(reason).as_bytes()),
            escape(detail.as_bytes())
        )),
        Settled::Granted { answer: None, .. } => Err(format!(
            "ninelives:vm/create@1 (request {}): granted, and {} did not answer within {} seconds",
            sent.request,
            sent.controller,
            cluster.wait.as_secs()
        )),
        Settled::Granted {
            decision,
            answer: Some(answer),
        } if answer.outcome == "placed" => {
            let host = answer
                .json
                .get("host")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Ok(Outcome::Imported(Box::new(Imported {
                plan: extracted.plan,
                uploaded,
                request: sent.request,
                decision,
                host,
                body: request.body,
            })))
        }
        Settled::Granted {
            answer: Some(answer),
            ..
        } => Err(format!(
            "ninelives:vm/create@1: refused by {}: {}: {}",
            sent.controller,
            escape(answer.word.as_deref().unwrap_or(&answer.outcome).as_bytes()),
            escape(answer.reason.as_deref().unwrap_or("").as_bytes())
        )),
    }
}

fn stopped(what: &str, why: Stopped) -> String {
    match why {
        Stopped::Unasked(why) => format!("{what}: {why:#}"),
        Stopped::MayHaveAsked { why, .. } | Stopped::Unsettled { why, .. } => {
            format!("{what}: {why:#}; the same command again goes on from there")
        }
    }
}

/// Builds the typed `ninelives:vm/create@1` request from a planned import.
pub(crate) fn build_create_request(
    plan: &Plan,
    disk_images: &[Option<String>],
    sha256: Option<&str>,
    file: Option<String>,
) -> Result<Request, String> {
    let vcpus = u16::try_from(plan.vcpus).map_err(|_| "vcpus out of range".to_owned())?;
    let firmware = match plan.firmware {
        Firmware::Bios => "bios",
        Firmware::Uefi => "uefi",
    };
    let mut disks = Vec::with_capacity(plan.disks.len());
    for (disk, image) in plan.disks.iter().zip(disk_images) {
        let size_gib = u32::try_from(disk.size_gib)
            .map_err(|_| format!("disk {} size_gib out of range", disk.was))?;
        disks.push(ImportDisk {
            size_gib,
            image: image.clone(),
            bus: disk.bus.name().to_owned(),
            boot: disk.boot,
        });
    }
    let nics = plan
        .cards
        .iter()
        .map(|c| {
            let mac = c.mac.map(|bytes| {
                let parts: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                parts.join(":")
            });
            ImportNic {
                network: c.network.clone(),
                mac,
                address: c.address,
            }
        })
        .collect();
    let kind = match plan.source {
        Source::Proxmox | Source::Files => "proxmox",
        Source::Ovf => "ovf",
    };
    let spec = ImportVm {
        name: plan.name.clone(),
        vcpus,
        memory_mib: plan.memory_mib,
        firmware: firmware.to_owned(),
        disks,
        nics,
        from: ImportFrom {
            kind: kind.to_owned(),
            id: plan.id.clone(),
            name: plan.was.clone(),
            taken: plan.taken,
            sha256: sha256.map(str::to_owned),
            file,
            differs: sanitize_notes(&plan.differs),
            stays: sanitize_notes(&plan.stays),
        },
    };
    import_request(&spec)
}

/// Formats [`Outcome`] as human text or JSON.
pub(crate) fn format_outcome(outcome: &Outcome, json: bool) -> String {
    match outcome {
        Outcome::Blocked(plan) => {
            if json {
                let mut text = json_of(plan).to_string();
                text.push('\n');
                text
            } else {
                plan.text(80)
            }
        }
        Outcome::Imported(done) => {
            if json {
                let images: Vec<Value> = done
                    .uploaded
                    .iter()
                    .map(|u| {
                        json!({
                            "was": u.was,
                            "image": u.image,
                            "id": u.id,
                            "bytes": u.length,
                            "reused": u.reused,
                        })
                    })
                    .collect();
                let mut out = json!({
                    "format": 1,
                    "imported": true,
                    "vm": done.plan.name,
                    "host": done.host,
                    "request": done.request,
                    "decision": done.decision,
                    "from": done.body.get("from").cloned().unwrap_or(Value::Null),
                    "uploaded_images": images,
                    "body": done.body,
                })
                .to_string();
                out.push('\n');
                out
            } else {
                let mut out = String::new();
                let where_on = done
                    .host
                    .as_deref()
                    .map(|h| format!(" on {h}"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "imported VM {}{where_on} (stopped, request {}, decision {})",
                    done.plan.name, done.request, done.decision
                );
                for u in &done.uploaded {
                    let note = if u.reused { " (already uploaded)" } else { "" };
                    let _ = writeln!(out, "  image {} -> {} ({}){note}", u.was, u.image, u.id);
                }
                if let Some(prov) = ninelives_reader::vms::provenance(&done.body) {
                    let _ = writeln!(out, "  {}", escape(prov.summary().as_bytes()));
                }
                let _ = writeln!(
                    out,
                    "Start it once the old VM is switched off: fx vm start {}",
                    done.plan.name
                );
                out
            }
        }
    }
}

fn display_source(file: &str) -> &str {
    if file == "-" { "standard input" } else { file }
}

fn read_source(ask: &Ask, extract_dir: Option<&Path>) -> Result<Extracted, String> {
    let result = if let Some(disks) = &ask.disks {
        read_files(&ask.file, disks, &ask.options, extract_dir)
    } else if ask.file == "-" {
        read_vma(io::stdin().lock(), &ask.options, extract_dir)
    } else if has_end(&ask.file, "ova") {
        let sha256 = extract_dir
            .is_some()
            .then(|| sha256_file(Path::new(&ask.file)))
            .transpose()?;
        File::open(&ask.file)
            .map_err(|e| e.to_string())
            .and_then(|file| Export::open_ova(BufReader::new(file)).map_err(|e| e.to_string()))
            .and_then(|export| read_export(export, &ask.options, extract_dir, sha256))
    } else if has_end(&ask.file, "ovf") {
        let path = Path::new(&ask.file);
        let sha256 = extract_dir
            .is_some()
            .then(|| sha256_file(path))
            .transpose()?;
        let folder = Folder(path.parent().unwrap_or(Path::new("")).to_owned());
        let name = path.file_name().and_then(|n| n.to_str());
        name.ok_or("its name isn't in UTF-8".to_owned())
            .and_then(|name| Export::open(folder, name).map_err(|e| e.to_string()))
            .and_then(|export| read_export(export, &ask.options, extract_dir, sha256))
    } else {
        let is_container = Path::new(&ask.file)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("vzdump-lxc-"));
        if is_container {
            return Err(nl_vm_import::conf::Error::Container.to_string());
        }
        let file = File::open(&ask.file).map_err(|e| format!("{}: {e}", ask.file))?;
        read_vma(file, &ask.options, extract_dir)
    };
    result.map_err(|e| format!("{}: {e}", display_source(&ask.file)))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        ctx.update(buf.get(..n).unwrap_or_default());
    }
    Ok(format_sha256(ctx.finish()))
}

fn format_sha256(sum: digest::Digest) -> String {
    let bytes = <[u8; 32]>::try_from(sum.as_ref()).unwrap_or([0; 32]);
    format!("sha256:{}", ImageId::from_digest(bytes))
}

/// Streams bytes through a shared SHA-256 context so compressed archives and
/// standard input are hashed in a single pass.
struct HashingReader<R> {
    inner: R,
    hasher: Rc<RefCell<digest::Context>>,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher
                .borrow_mut()
                .update(buf.get(..n).unwrap_or_default());
        }
        Ok(n)
    }
}

fn read_vma(
    from: impl Read,
    options: &Options,
    extract_dir: Option<&Path>,
) -> Result<Extracted, String> {
    let hasher = Rc::new(RefCell::new(digest::Context::new(&digest::SHA256)));
    let hashed = HashingReader {
        inner: from,
        hasher: Rc::clone(&hasher),
    };
    let reader = Reader::open(unpacked(hashed)?).map_err(|e| e.to_string())?;
    let header = reader.header().clone();
    let raw = header
        .config(CONF)
        .ok_or("the backup holds no configuration of a VM")?;
    let conf = Conf::parse(raw).map_err(|e| e.to_string())?;
    let mut writer = DiskWriter::new(extract_dir);
    for device in header.devices.iter().filter(|d| !d.is_memory()) {
        writer
            .prepare(&device.name, device.size)
            .map_err(|e| e.to_string())?;
    }
    reader.unpack(&mut writer).map_err(|e| e.to_string())?;
    let (data, disks) = writer.finish().map_err(|e| e.to_string())?;
    let sha256 = extract_dir.is_some().then(|| {
        let sum = hasher.borrow().clone().finish();
        format_sha256(sum)
    });
    let found = Found {
        devices: header
            .devices
            .iter()
            .filter(|d| !d.is_memory())
            .map(|d| (d.name.clone(), d.size))
            .collect(),
        taken: Some(header.taken),
        data: Some(data),
        unchecked: false,
    };
    let plan = Plan::of(&conf, &found, options);
    let disks = retain_plan_disks(disks, &plan);
    Ok(Extracted {
        plan,
        sha256,
        disks,
    })
}

#[cfg(test)]
fn plan(from: impl Read, options: &Options) -> Result<Plan, String> {
    read_vma(from, options, None).map(|e| e.plan)
}

/// A copied configuration, and its disks where they are: files, or the volumes
/// of a Proxmox machine that `fx` runs on.
fn read_files(
    conf_path: &str,
    disk_paths: &BTreeMap<String, String>,
    options: &Options,
    extract_dir: Option<&Path>,
) -> Result<Extracted, String> {
    let file = File::open(conf_path).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    // One more than is read, which tells a longer one.
    file.take(MAX_CONF)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let sha256 = extract_dir.is_some().then(|| {
        let sum = digest::digest(&digest::SHA256, &raw);
        format_sha256(sum)
    });
    let mut conf = Conf::parse(&raw).map_err(|e| e.to_string())?;
    conf.source = Source::Files;
    // A slip in a name is found before hours of reading.
    if let Some(drive) = disk_paths.keys().find(|d| !conf.takes_disk(d)) {
        return Err(format!("--disk {drive}: it has no such disk"));
    }
    let mut writer = DiskWriter::new(extract_dir);
    let mut found = Found::default();
    for (drive, path) in disk_paths {
        let device = conf.device(drive);
        let failed = |e: String| format!("the disk {drive}, {path}: {e}");
        let file = File::open(path).map_err(|e| failed(e.to_string()))?;
        let size = disk::unpack(Format::of(path), file, |offset, bytes| {
            writer.write_at(&device, offset, bytes)
        })
        .map_err(|e| failed(e.to_string()))?;
        writer
            .set_size(&device, size)
            .map_err(|e| failed(e.to_string()))?;
        found.devices.insert(device, size);
    }
    let (data, disks) = writer.finish().map_err(|e| e.to_string())?;
    found.data = Some(data);
    let plan = Plan::of(&conf, &found, options);
    let disks = retain_plan_disks(disks, &plan);
    Ok(Extracted {
        plan,
        sha256,
        disks,
    })
}

fn read_export(
    mut export: Export<impl Files>,
    options: &Options,
    extract_dir: Option<&Path>,
    sha256: Option<String>,
) -> Result<Extracted, String> {
    let mut writer = DiskWriter::new(extract_dir);
    let mut found = export
        .unpack(|disk, offset, bytes| writer.write_at(disk, offset, bytes))
        .map_err(|e| e.to_string())?;
    for (device, &size) in &found.devices {
        writer.set_size(device, size).map_err(|e| e.to_string())?;
    }
    let (data, disks) = writer.finish().map_err(|e| e.to_string())?;
    found.data = Some(data);
    let plan = Plan::of(&export.ovf.conf, &found, options);
    let disks = retain_plan_disks(disks, &plan);
    Ok(Extracted {
        plan,
        sha256,
        disks,
    })
}

/// Removes unpacked files for devices not selected by `plan.disks` (e.g.
/// `--without` disks or `efidisk0`).
fn retain_plan_disks(
    mut disks: BTreeMap<String, ExtractedDisk>,
    plan: &Plan,
) -> BTreeMap<String, ExtractedDisk> {
    let mut kept = BTreeMap::new();
    for disk in &plan.disks {
        if let Some(entry) = disks.remove(&disk.device) {
            kept.insert(disk.device.clone(), entry);
        }
    }
    for (_, unused) in disks {
        let _ = std::fs::remove_file(unused.path);
    }
    kept
}

fn has_end(file: &str, end: &str) -> bool {
    Path::new(file)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(end))
}

/// The folder that an `.ovf` is in. The library asks for file names only.
struct Folder(PathBuf);

impl Files for Folder {
    fn open(&mut self, name: &str) -> io::Result<Option<(Box<dyn Read + '_>, u64)>> {
        let path = self.0.join(name);
        let kind = match std::fs::symlink_metadata(&path) {
            Ok(kind) => kind,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        // An unpacked archive can hold a link to any file of this person's.
        if !kind.is_file() {
            return Err(io::Error::other("it is a link or a folder, not a file"));
        }
        let file = File::open(&path)?;
        let len = file.metadata()?.len();
        Ok(Some((Box::new(file), len)))
    }
}

/// Counts non-zero bytes per device and, when `dir` is `Some`, unpacks each
/// device into a sparse private raw file under `dir`.
struct DiskWriter {
    dir: Option<PathBuf>,
    counts: BTreeMap<String, u64>,
    non_zero: BTreeMap<String, u64>,
    sizes: BTreeMap<String, u64>,
    files: BTreeMap<String, (PathBuf, File)>,
    next_id: usize,
}

impl DiskWriter {
    fn new(dir: Option<&Path>) -> Self {
        Self {
            dir: dir.map(Path::to_path_buf),
            counts: BTreeMap::new(),
            non_zero: BTreeMap::new(),
            sizes: BTreeMap::new(),
            files: BTreeMap::new(),
            next_id: 0,
        }
    }

    fn prepare(&mut self, device: &str, size: u64) -> io::Result<()> {
        self.sizes.insert(device.to_owned(), size);
        if self.dir.is_some() {
            let _ = self.file_for(device)?;
        }
        Ok(())
    }

    fn set_size(&mut self, device: &str, size: u64) -> io::Result<()> {
        self.sizes.insert(device.to_owned(), size);
        if self.dir.is_some() {
            let _ = self.file_for(device)?;
        }
        Ok(())
    }

    fn file_for(&mut self, device: &str) -> io::Result<Option<&mut File>> {
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        if !self.files.contains_key(device) {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            let path = dir.join(format!("disk-{id}.raw"));
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            self.files.insert(device.to_owned(), (path, file));
        }
        Ok(self.files.get_mut(device).map(|(_, f)| f))
    }

    fn write_at(&mut self, device: &str, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        match self.counts.get_mut(device) {
            Some(sum) => *sum = sum.saturating_add(len),
            None => drop(self.counts.insert(device.to_owned(), len)),
        }
        if bytes.iter().any(|&b| b != 0) {
            match self.non_zero.get_mut(device) {
                Some(sum) => *sum = sum.saturating_add(len),
                None => drop(self.non_zero.insert(device.to_owned(), len)),
            }
            if let Some(file) = self.file_for(device)? {
                file.write_all_at(bytes, offset)?;
            }
        }
        Ok(())
    }

    fn finish(self) -> io::Result<(BTreeMap<String, u64>, BTreeMap<String, ExtractedDisk>)> {
        let block = Kind::Disk.block();
        let mut out = BTreeMap::new();
        for (device, (path, mut file)) in self.files {
            let raw_size = self.sizes.get(&device).copied().unwrap_or(0);
            let padded = raw_size.next_multiple_of(block).max(block);
            file.set_len(padded)?;
            file.flush()?;
            let non_zero = self.non_zero.get(&device).copied().unwrap_or(0);
            out.insert(device, ExtractedDisk { path, non_zero });
        }
        Ok((self.counts, out))
    }
}

impl Sink for DiskWriter {
    fn write(&mut self, device: &Device, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.write_at(&device.name, offset, bytes)
    }
}

/// The backup without its compression, told by its first bytes and not its
/// name, which a pipe doesn't have.
fn unpacked<'a>(from: impl Read + 'a) -> Result<Box<dyn Read + 'a>, String> {
    let mut from = BufReader::with_capacity(1 << 20, from);
    let mut magic = Vec::new();
    from.by_ref()
        .take(4)
        .read_to_end(&mut magic)
        .map_err(|e| e.to_string())?;
    let whole = io::Cursor::new(magic.clone()).chain(from);
    match magic.as_slice() {
        [0x28, 0xb5, 0x2f, 0xfd] => Ok(Box::new(BufReader::with_capacity(
            1 << 20,
            Zstd::new(whole).map_err(|e| e.to_string())?,
        ))),
        [0x1f, 0x8b, ..] => Ok(Box::new(BufReader::with_capacity(
            1 << 20,
            Gzip(flate2::read::MultiGzDecoder::new(whole)),
        ))),
        [0x89, b'L', b'Z', b'O'] => Err(
            "this is compressed with LZO, which fx can't read: run lzop -d on it first".to_owned(),
        ),
        _ => Ok(Box::new(whole)),
    }
}

/// One zstd frame, which is what `zstd` writes, and its checksum at the end.
struct Zstd<R: Read> {
    decoder: StreamingDecoder<R, FrameDecoder>,
    ended: bool,
}

impl<R: Read> Zstd<R> {
    fn new(from: R) -> io::Result<Self> {
        Ok(Zstd {
            decoder: StreamingDecoder::new(from).map_err(damaged)?,
            ended: false,
        })
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.ended || to.is_empty() {
            return Ok(0);
        }
        let n = self.decoder.read(to).map_err(damaged)?;
        if n == 0 {
            self.ended = true;
            let frame = &self.decoder.decoder;
            if frame
                .get_checksum_from_data()
                .is_some_and(|sum| frame.get_calculated_checksum() != Some(sum))
            {
                return Err(damaged("checksum"));
            }
            // What follows would be left out without a word.
            if self.decoder.get_mut().read(&mut [0])? != 0 {
                return Err(io::Error::other(
                    "it is several compressed files in one: run zstd -d on it first",
                ));
            }
        }
        Ok(n)
    }
}

struct Gzip<R: Read>(flate2::read::MultiGzDecoder<R>);

impl<R: Read> Read for Gzip<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.read(to).map_err(damaged)
    }
}

/// A decompressor's own words mean nothing to the person with the file.
fn damaged<E>(_: E) -> io::Error {
    io::Error::other("its compressed data is damaged or cut off")
}

/// The report as data, with what the request would ask for.
fn json_of(plan: &Plan) -> Value {
    let firmware = match plan.firmware {
        Firmware::Bios => "bios",
        Firmware::Uefi => "uefi",
    };
    let disks: Vec<Value> = plan
        .disks
        .iter()
        .map(|d| {
            json!({"was": d.was.to_string(), "bytes": d.size, "size_gib": d.size_gib,
                   "bus": d.bus.name(), "boot": d.boot})
        })
        .collect();
    let nics: Vec<Value> = plan
        .cards
        .iter()
        .map(|c| {
            let mut nic = BTreeMap::from([("was", json!(c.was)), ("network", json!(c.network))]);
            if let Some(mac) = c.mac {
                let mac: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
                nic.insert("mac", json!(mac.join(":")));
            }
            if let Some(address) = c.address {
                nic.insert("address", json!(address.to_string()));
            }
            json!(nic)
        })
        .collect();
    let blocked: Vec<Value> = plan
        .blocked
        .iter()
        .map(|b| json!({"reason": b.reason, "option": b.option}))
        .collect();
    let kind = match plan.source {
        Source::Proxmox | Source::Files => "proxmox",
        Source::Ovf => "ovf",
    };
    let mut out = json!({
        "format": 1,
        "from": {"kind": kind, "id": plan.id, "name": plan.was, "taken": plan.taken},
        "possible": plan.possible(),
        "vm": {"name": plan.name, "vcpus": plan.vcpus, "memory_mib": plan.memory_mib,
               "firmware": firmware, "boot_entries": plan.vars.is_some(),
               "disks": disks, "nics": nics},
        "comes_over": plan.comes,
        "will_differ": plan.differs,
        "stays_behind": plan.stays,
        "not_possible": blocked,
    });
    if let (Source::Ovf, Some(from)) = (
        plan.source,
        out.pointer_mut("/from").and_then(Value::as_object_mut),
    ) {
        from.insert("manifest".to_owned(), json!(!plan.unchecked));
    }
    if let (Some(notes), Some(out)) = (&plan.notes, out.as_object_mut()) {
        out.insert("notes".to_owned(), json!(notes.text()));
    }
    out
}

#[cfg(test)]
mod tests;
