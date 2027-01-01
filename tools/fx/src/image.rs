//! `fx image upload|list|delete` (vm-images.md, "fx"): a disk image or an ISO
//! from this computer into the cluster's image library, by a name that VMs and
//! volumes then use.
//!
//! The image is read, converted and encrypted here. Its record goes through
//! admission, as any typed request does ([`crate::typed`]), and the workload
//! `images` answers; its bytes go to the cluster's bucket by links that
//! `nl-links` signs, so fx has no key for the bucket. An upload that stopped
//! goes on where it was when the same file is uploaded again.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use felixd_core::names;
use felixd_core::views::{self, Value as ViewValue};
use nl_vm_backup::https::Tls;
use nl_vm_backup::s3::Endpoint;
use nl_vm_backup::upload::{self, Bucket as _, Image, Linked, UploadError};
use nl_vm_images::blocks::{BLOCK, ImageKey, scan};
use nl_vm_images::library::controller::{
    CREATE, DELETE, DELETE_LINK, ENTRY, FINISH, IMAGE, UPLOAD_LINKS,
};
use nl_vm_images::library::shown::{Shown, State};
use nl_vm_images::library::{IMAGES, MAX_ENTRY, OUT, body, key_of, read_entry};
use nl_vm_images::links::{
    Answer, Granted, Link, Opener, PARTS_PER_ANSWER, REPLY, Request as Links, What, split_reply,
};
use nl_vm_images::parts;
use nl_vm_images::present::{Present, object_len};
use nl_vm_images::qcow2::{self, Qcow2};
use nl_vm_images::{Entry, ImageId, Kind, MAX_LENGTH, Source, SourceFormat, name_ok};
use ring::digest;
use ring::rand::{SecureRandom as _, SystemRandom};
use serde_json::{Value, json};

use ninelives_reader::cluster::Caches;
use ninelives_reader::path::StreamRef;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::{Live, Log};
use ninelives_start::typed::{self as sent, For, Request, Settled};
use ninelives_start::writes::Requests;

use crate::computed::read_error;
use crate::config::{Command, WAIT_SECS, conn};
use crate::render::{escape, escaped};
use crate::typed::Stopped;

/// The namespace of a name that has none.
const NAMESPACE: &str = "default";

/// Where a computer keeps the CAs it trusts, in one file: Debian's, Fedora's,
/// and macOS's and Alpine's.
const TRUSTED: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// The variable that `--store-ca` stands in for.
pub(crate) const STORE_CA: &str = "FX_STORE_CA";

/// How long one try at a batch of parts may take. Its links are good for 15
/// minutes, but a part that began in time goes on.
const SENDING: Duration = Duration::from_secs(3600);

/// An image's name in the library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Name {
    pub(crate) namespace: String,
    pub(crate) label: String,
}

impl Name {
    /// `<namespace>/<name>`, or a name in `default`.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let (namespace, label) = text.split_once('/').unwrap_or((NAMESPACE, text));
        let name = Self {
            namespace: namespace.to_owned(),
            label: label.to_owned(),
        };
        let shown = name.shown();
        match nl_vm_images::library::namespace_ok(namespace) && name_ok(label) {
            true => Ok(name),
            false => Err(format!(
                "{} is not an image's name: <namespace>/<name>, or <name> for default/<name>, \
                 of a-z, 0-9 and '-', and '.' in the name",
                escape(shown.as_bytes())
            )),
        }
    }

    pub(crate) fn shown(&self) -> String {
        format!("{}/{}", self.namespace, self.label)
    }

    fn key(&self) -> String {
        key_of(&self.shown())
    }
}

/// A file to upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Upload {
    pub(crate) file: PathBuf,
    pub(crate) name: Name,
    /// What the file's own bytes say, if it isn't given.
    pub(crate) kind: Option<Kind>,
    /// What its publisher says it is.
    pub(crate) sha256: Option<[u8; 32]>,
    /// The CA of the cluster's bucket, where this computer doesn't trust it.
    pub(crate) store_ca: Option<PathBuf>,
}

/// An OCI layout directory to flatten into a deterministic read-only EROFS disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Flatten {
    pub(crate) oci_dir: PathBuf,
    pub(crate) output: PathBuf,
    pub(crate) arch: nl_vm_images::flat::Arch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    Upload(Upload),
    List,
    Delete {
        name: Name,
        store_ca: Option<PathBuf>,
    },
    Flatten(Flatten),
}

/// `fx image`, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) ask: Ask,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<ninelives_reader::conn::Conn>,
}

/// `fx image`'s words and flags, after the word `image`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut once: Vec<(&str, String)> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--name" | "--kind" | "--sha256" | "--store-ca" | "--wait-secs" | "--arch" => {
                if once.iter().any(|(f, _)| f == arg) {
                    return Err(format!("{arg} given twice"));
                }
                once.push((arg, value()?));
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx image",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let mut take = |flag: &str| {
        let at = once.iter().position(|(f, _)| *f == flag)?;
        Some(once.remove(at).1)
    };
    let wait = match take("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let mut store_ca = || {
        let from = take("--store-ca").or_else(|| env(STORE_CA));
        from.filter(|p| !p.is_empty()).map(PathBuf::from)
    };
    let ask = match words.as_slice() {
        ["upload", file] => {
            let store_ca = store_ca();
            let name = take("--name").ok_or("give it a name with --name, such as debian-13")?;
            Ask::Upload(Upload {
                file: PathBuf::from(file),
                name: Name::parse(&name)?,
                kind: match take("--kind").as_deref() {
                    None => None,
                    Some("disk") => Some(Kind::Disk),
                    Some("iso") => Some(Kind::Iso),
                    Some(_) => return Err("--kind is disk or iso".to_owned()),
                },
                sha256: match take("--sha256") {
                    None => None,
                    Some(hex) => Some(
                        ImageId::parse(&hex.to_ascii_lowercase())
                            .map(|id| *id.bytes())
                            .ok_or("--sha256 is 64 hex digits, as its publisher lists it")?,
                    ),
                },
                store_ca,
            })
        }
        ["list"] => Ask::List,
        ["delete", name] => Ask::Delete {
            name: Name::parse(name)?,
            store_ca: store_ca(),
        },
        ["flatten", oci_dir, output] => {
            let arch = match take("--arch").as_deref() {
                None => {
                    if cfg!(target_arch = "aarch64") {
                        nl_vm_images::flat::Arch::Aarch64
                    } else {
                        nl_vm_images::flat::Arch::X86_64
                    }
                }
                Some("amd64" | "x86_64") => nl_vm_images::flat::Arch::X86_64,
                Some("arm64" | "aarch64") => nl_vm_images::flat::Arch::Aarch64,
                Some(_) => return Err("--arch is amd64 or arm64".to_owned()),
            };
            Ask::Flatten(Flatten {
                oci_dir: PathBuf::from(oci_dir),
                output: PathBuf::from(output),
                arch,
            })
        }
        _ => {
            return Err(
                "give fx image upload <file> --name <name>, fx image list, fx image delete <name>, \
                 or fx image flatten <oci-dir> <output.erofs>"
                    .to_owned(),
            );
        }
    };
    if let Some((flag, _)) = once.first() {
        return Err(format!("{flag} is not for fx image {}", ask.word()));
    }
    Ok(Command::Image(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

impl Ask {
    pub(crate) fn word(&self) -> &'static str {
        match self {
            Ask::Upload(_) => "upload",
            Ask::List => "list",
            Ask::Delete { .. } => "delete",
            Ask::Flatten(_) => "flatten",
        }
    }
}

/// What fx says while it works, a line at a time.
pub(crate) type Say = Arc<dyn Fn(&str) + Send + Sync>;

/// A file, read and ready to send.
#[derive(Debug)]
struct Ready {
    /// The raw bytes.
    raw: File,
    kind: Kind,
    id: ImageId,
    length: u64,
    present: Present,
    source: Option<Source>,
}

/// Reads the file, checks it against its publisher's sum, and converts a qcow2
/// into a file of its raw bytes that is gone when fx ends.
fn ready(file: &Path, kind: Option<Kind>, sha256: Option<[u8; 32]>) -> Result<Ready, String> {
    let said = |e: io::Error| format!("{}: {e}", file.display());
    let mut from = File::open(file).map_err(said)?;
    let mut magic = [0; 4];
    let packed = from.read_exact_at(&mut magic, 0).is_ok() && &magic == b"QFI\xfb";
    let sum = match (sha256.is_some(), packed) {
        (false, false) => None,
        _ => {
            let (sum, length) = summed(&mut from).map_err(said)?;
            if sha256.is_some_and(|given| given != sum) {
                return Err(format!(
                    "{} has the SHA-256 {}, not the one given: it isn't the file its publisher \
                     lists, or not all of it is here",
                    file.display(),
                    ImageId::from_digest(sum)
                ));
            }
            Some((sum, length))
        }
    };
    let (mut raw, source) = match (packed, sum) {
        (true, Some((sha256, length))) => {
            let raw = unpacked(&from).map_err(|why| format!("{}: {why}", file.display()))?;
            let source = Source {
                format: SourceFormat::Qcow2,
                sha256,
                length,
            };
            (raw, Some(source))
        }
        _ => (from, None),
    };
    // Every CD's second volume descriptor area begins so.
    let mut mark = [0; 5];
    let cd = raw.read_exact_at(&mut mark, 0x8001).is_ok() && &mark == b"CD001";
    let kind = kind.unwrap_or(if cd { Kind::Iso } else { Kind::Disk });
    let length = raw.metadata().map_err(said)?.len();
    let block = kind.block();
    if length == 0 || length > MAX_LENGTH || length.checked_rem(block) != Some(0) {
        return Err(format!(
            "{} is {length} bytes: an image is at most 2 TiB, in whole blocks of {block}",
            file.display()
        ));
    }
    raw.rewind().map_err(said)?;
    let (id, length, present) = scan(io::BufReader::new(&raw)).map_err(said)?;
    if present.count() == 0 {
        return Err(format!("{} holds nothing but zeros", file.display()));
    }
    Ok(Ready {
        raw,
        kind,
        id,
        length,
        present,
        source,
    })
}

/// The file's SHA-256 and its length.
fn summed(file: &mut File) -> io::Result<([u8; 32], u64)> {
    file.rewind()?;
    let mut sum = digest::Context::new(&digest::SHA256);
    let mut length = 0u64;
    let mut piece = vec![0; 1 << 20];
    loop {
        let n = file.read(&mut piece)?;
        if n == 0 {
            break;
        }
        sum.update(piece.get(..n).unwrap_or_default());
        length = length.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    file.rewind()?;
    let sum = sum.finish();
    let sum = <[u8; 32]>::try_from(sum.as_ref()).map_err(io::Error::other)?;
    Ok((sum, length))
}

/// The raw bytes of a qcow2, in a file without a name where temporary files
/// go. What is zero stays a hole.
fn unpacked(from: &File) -> Result<File, String> {
    let mut image = Qcow2::open(from)
        .map_err(|e: qcow2::Error| e.to_string())?
        .raw();
    let dir = std::env::temp_dir();
    let path = dir.join(format!("fx-image-{}", std::process::id()));
    let told = |e: io::Error| {
        format!(
            "converted into a file in {}, which TMPDIR moves: {e}",
            dir.display()
        )
    };
    let mut to = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        // Nobody else opens it before its name is gone.
        .mode(0o600)
        .open(&path)
        .map_err(told)?;
    std::fs::remove_file(&path).map_err(told)?;
    let mut piece = vec![0; usize::try_from(BLOCK).unwrap_or(1 << 20)];
    let mut length = 0u64;
    loop {
        let mut have = 0usize;
        while have < piece.len() {
            let n = image
                .read(piece.get_mut(have..).unwrap_or_default())
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            have = have.saturating_add(n);
        }
        let got = piece.get(..have).unwrap_or_default();
        if got.is_empty() {
            break;
        }
        if got.iter().any(|b| *b != 0) {
            to.write_all_at(got, length).map_err(told)?;
        }
        length = length.saturating_add(u64::try_from(have).unwrap_or(0));
    }
    to.set_len(length).map_err(told)?;
    to.flush().map_err(told)?;
    Ok(to)
}

/// The image's state, as `images` last wrote it.
async fn shown<L: Log>(control: &L, name: &Name) -> Result<Option<Shown>, String> {
    let key = format!("{IMAGE}{}", name.shown());
    let Some(value) = viewed(control, &key).await? else {
        return Ok(None);
    };
    match Shown::read(&value) {
        Some(shown) => Ok(Some(shown)),
        None => Err(format!("the record {key} is one this fx does not read")),
    }
}

/// Whether the library has the image that `name` says, uploaded.
pub(crate) async fn there<L: Log>(control: &L, name: &str) -> bool {
    let Ok(name) = Name::parse(name) else {
        return false;
    };
    let shown = shown(control, &name).await;
    shown.is_ok_and(|shown| shown.is_some_and(|shown| matches!(shown.state, State::Uploaded)))
}

/// The name that the image `id` has in the namespace of `name`, unless its
/// upload was given up.
async fn named<L: Log>(control: &L, name: &Name, id: &ImageId) -> Result<Option<String>, String> {
    let key = format!("{ENTRY}{}/{id}", name.namespace);
    let Some(entry) = viewed(control, &key).await? else {
        return Ok(None);
    };
    let entry = read_entry(&entry).map_err(|why| format!("the record {key}: {why}"))?;
    let has = Name {
        namespace: name.namespace.clone(),
        label: entry.name,
    };
    let now = shown(control, &has).await?;
    let there = now.is_some_and(|now| now.id == *id && !matches!(now.state, State::Refused(_)));
    Ok(there.then(|| has.shown()))
}

/// What the view of `images` has for `key`.
async fn viewed<L: Log>(control: &L, key: &str) -> Result<Option<Vec<u8>>, String> {
    let at = views::entry_key(IMAGES, OUT, key);
    let raw = control.cache_get(names::VIEWS, &at).await;
    let raw = raw.map_err(|e| read_error(names::VIEWS, e))?;
    let Some(raw) = raw else { return Ok(None) };
    let entry = views::Entry::decode(&raw).map_err(|e| format!("{at}: {e:?}"))?;
    match entry.value {
        ViewValue::Payload(payload) => Ok(Some(payload)),
        ViewValue::Deleted => Ok(None),
        // Too large for the view, which says where on the stream it is.
        ViewValue::Elsewhere => {
            let stream = StreamRef::named(&names::output_stream(IMAGES));
            let end = entry.at.saturating_add(1);
            let read = ninelives_reader::walk::read(control, &stream, entry.at, end).await;
            let read = read.map_err(|e| read_error(&stream.name, e))?;
            let payload = read.first().and_then(|record| {
                let (_, out) = felixd_core::output::decode(&record.payload)
                    .ok()?
                    .output()?;
                (out.name == OUT && out.key == Some(key.as_bytes())).then(|| out.payload.to_vec())
            });
            match payload {
                Some(payload) => Ok(Some(payload)),
                None => Err(format!("{at} is not where the view says")),
            }
        }
    }
}

/// How `fx image` reaches the cluster.
pub(crate) struct Cluster<'a, L, R> {
    /// A reader of [`CONTROL`].
    pub(crate) control: &'a L,
    pub(crate) intake: &'a R,
    pub(crate) wait: Duration,
}

/// Why a typed request about an image came to nothing.
fn stopped(what: &str, why: Stopped) -> String {
    match why {
        Stopped::Unasked(why) => format!("{what}: {why:#}"),
        Stopped::MayHaveAsked { why, .. } | Stopped::Unsettled { why, .. } => {
            format!("{what}: {why:#}; the same command again goes on from there")
        }
    }
}

fn refused(what: &str, by: &str, word: &str, detail: &str) -> String {
    format!(
        "{what}: refused by {by}: {}: {}",
        escape(word.as_bytes()),
        escape(detail.as_bytes())
    )
}

impl<L: Log + Live, R: Requests> Cluster<'_, L, R> {
    /// Asks `images`, which has to answer with `outcome`.
    async fn asked(
        &self,
        name: &Name,
        kind: &str,
        body: Value,
        outcome: &str,
    ) -> Result<(), String> {
        let request = Request {
            kind: kind.to_owned(),
            key: name.key(),
            seen: None,
            body,
        };
        let sent = sent::send(self.control, self.intake, &request, self.wait).await;
        let sent = sent.map_err(|why| stopped(kind, why))?;
        match sent.settled {
            Settled::Refused {
                reason,
                word,
                detail,
                ..
            } => Err(refused(kind, "admission", &word.unwrap_or(reason), &detail)),
            Settled::Granted { answer: None, .. } => Err(format!(
                "{kind}: granted, and {} has not answered within {} seconds: is it running?",
                sent.controller,
                self.wait.as_secs()
            )),
            Settled::Granted {
                answer: Some(answer),
                ..
            } if answer.outcome == outcome => Ok(()),
            Settled::Granted {
                answer: Some(answer),
                ..
            } => Err(refused(
                kind,
                sent.controller,
                answer.word.as_deref().unwrap_or(&answer.outcome),
                answer.reason.as_deref().unwrap_or(""),
            )),
        }
    }

    /// Asks `nl-links`, whose answer only this request's key opens.
    async fn links(&self, name: &Name, image: ImageId, what: What) -> Result<Granted, String> {
        let random = SystemRandom::new();
        let no_random = || "this computer gives no random bytes".to_owned();
        let opener = Opener::new(&random).map_err(|_| no_random())?;
        let mut id = [0; 16];
        random.fill(&mut id).map_err(|_| no_random())?;
        let kind = match what {
            What::Delete => DELETE_LINK,
            _ => UPLOAD_LINKS,
        };
        let links = Links {
            request: id,
            what,
            namespace: name.namespace.clone(),
            image,
            key: opener.public(),
        };
        let request = Request {
            kind: kind.to_owned(),
            key: name.key(),
            seen: None,
            body: body::write_links(&links).ok_or("only a machine reads an image")?,
        };
        let replies = StreamRef::named(REPLY);
        let mine = |record: &[u8]| {
            let (request, sealed) = split_reply(record)?;
            (*request == id).then(|| sealed.to_vec())
        };
        let sent = sent::send_live(
            self.control,
            self.intake,
            &request,
            self.wait,
            &replies,
            mine,
        );
        let sealed = match sent.await.map_err(|why| stopped(kind, why))?.settled {
            For::Refused {
                reason,
                word,
                detail,
                ..
            } => {
                return Err(refused(kind, "admission", &word.unwrap_or(reason), &detail));
            }
            For::Granted { found: None, .. } => {
                return Err(format!(
                    "{kind}: granted, and nl-links has not answered on {REPLY} within {} seconds: \
                     is it running on a storage machine?",
                    self.wait.as_secs()
                ));
            }
            For::Granted {
                found: Some(sealed),
                ..
            } => sealed,
        };
        match opener.open(&id, &sealed) {
            Ok(Answer::Granted(granted)) => Ok(granted),
            Ok(Answer::Refused(why)) => Err(refused(kind, "nl-links", &why, meaning(&why))),
            Err(why) => Err(format!("{kind}: {why}")),
        }
    }
}

/// What a word of `nl-links`'s means.
fn meaning(word: &str) -> &'static str {
    match word {
        "grant" => "the upload is somebody else's",
        "state" => "the image isn't in a state for it",
        "record" => "the library has no such image",
        _ => "it could not",
    }
}

/// The bucket that links are for, and how it is trusted.
#[derive(Clone)]
struct Store {
    tls: Tls,
    endpoint: Endpoint,
}

impl Store {
    fn of(link: Option<&Link>, tls: &Tls) -> Result<Self, String> {
        let endpoint = link.and_then(|link| Endpoint::of_link(&link.url));
        Ok(Self {
            tls: tls.clone(),
            endpoint: endpoint.ok_or("nl-links's answer has no link fx can use")?,
        })
    }

    fn linked(&self) -> Linked<'_> {
        let now = Instant::now();
        Linked {
            tls: &self.tls,
            endpoint: &self.endpoint,
            until: now.checked_add(SENDING).unwrap_or(now),
        }
    }

    fn said(&self, why: &UploadError) -> String {
        let store = self.endpoint.host_header();
        match why {
            UploadError::Transport(e) if e.to_string().contains("certificate") => format!(
                "the cluster's bucket at {store}: {why}; --store-ca names its CA if this computer \
                 doesn't trust it"
            ),
            _ => format!("the cluster's bucket at {store}: {why}"),
        }
    }
}

/// The CAs that the bucket is trusted by.
fn trusted(given: Option<&Path>) -> Result<Tls, String> {
    let read = |path: &Path| {
        let pem = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Tls::from_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))
    };
    match given {
        Some(path) => read(path),
        None => {
            let found = TRUSTED.iter().map(Path::new).find(|p| p.is_file());
            read(found.ok_or("this computer's trusted CAs are in no file fx knows: --store-ca")?)
        }
    }
}

/// Off the thread that keeps the connection to Felix alive.
async fn aside<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or_else(|why| Err(format!("fx stopped halfway: {why}")))
}

/// What came of an upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Uploaded {
    pub(crate) name: Name,
    pub(crate) id: ImageId,
    pub(crate) kind: Kind,
    pub(crate) length: u64,
    /// The library had it.
    pub(crate) there: bool,
}

/// Uploads the image, or goes on with an upload of it.
pub(crate) async fn upload<L: Log + Live, R: Requests>(
    cluster: &Cluster<'_, L, R>,
    given: &Upload,
    say: &Say,
) -> Result<Uploaded, String> {
    let tls = trusted(given.store_ca.as_deref())?;
    let name = &given.name;
    say(&format!("reading {}", given.file.display()));
    let (file, kind, sha256) = (given.file.clone(), given.kind, given.sha256);
    let ready = Arc::new(aside(move || ready(&file, kind, sha256)).await?);
    let id = ready.id;
    let mut done = Uploaded {
        name: name.clone(),
        id,
        kind: ready.kind,
        length: ready.length,
        there: false,
    };
    let other = |now: &Shown| {
        format!(
            "{} is another image, {}: give this one another name, or delete that one first",
            name.shown(),
            now.id
        )
    };
    let going = match shown(cluster.control, name).await? {
        Some(now) if now.state == State::Uploaded && now.id == id => {
            done.there = true;
            return Ok(done);
        }
        Some(now) if now.id != id && !matches!(now.state, State::Refused(_)) => {
            return Err(other(&now));
        }
        Some(Shown {
            state: State::Uploading(upload),
            ..
        }) => Some(upload),
        _ => None,
    };
    let (entry, upload_id) = match going {
        Some(upload_id) => {
            say("an upload of it was begun before: going on with it");
            let key = format!("{ENTRY}{}/{id}", name.namespace);
            let entry = viewed(cluster.control, &key).await?;
            let entry = entry.ok_or_else(|| format!("the library has no {key}"))?;
            let entry = read_entry(&entry).map_err(|why| format!("the record {key}: {why}"))?;
            (entry, upload_id)
        }
        None => {
            if let Some(as_name) = named(cluster.control, name, &id).await? {
                return Err(format!(
                    "the library has this image already, as {as_name}: use that name, or delete \
                     it first"
                ));
            }
            begin(cluster, name, &ready, &tls, say).await?
        }
    };
    send(cluster, name, &ready, &entry, &upload_id, &tls, say).await?;
    let finish = json!({"id": id.to_string()});
    cluster.asked(name, FINISH, finish, "uploaded").await?;
    Ok(done)
}

/// Begins an upload at the store and makes the image's record.
async fn begin<L: Log + Live, R: Requests>(
    cluster: &Cluster<'_, L, R>,
    name: &Name,
    ready: &Arc<Ready>,
    tls: &Tls,
    say: &Say,
) -> Result<(Entry, String), String> {
    let count = parts::count(object_len(ready.length, &ready.present));
    let mut entry = Entry {
        id: ready.id,
        name: name.label.clone(),
        kind: ready.kind,
        length: ready.length,
        present: ready.present.clone(),
        key: vec![0; 60],
        parts: vec![[0; 32]; usize::try_from(count).unwrap_or(usize::MAX)],
        source: ready.source.clone(),
    };
    // Before anything is written: a store's upload id is short.
    let size = body::write_create(&entry, &"-".repeat(256))
        .to_string()
        .len();
    if size > MAX_ENTRY {
        return Err(format!(
            "the image is too large: its checksums take {size} bytes, and the library takes \
             {MAX_ENTRY}, about 100 GiB of image"
        ));
    }
    let begun = cluster.links(name, ready.id, What::Create).await?;
    let (Some(key), Some(wrapped)) = (begun.key, begun.wrapped) else {
        return Err("nl-links's answer has no key for the image".to_owned());
    };
    let store = Store::of(begun.links.first(), tls)?;
    say("encrypting it");
    let ready = ready.clone();
    let (upload_id, parts) = aside(move || {
        let link = begun.links.first().ok_or("no link")?;
        let upload_id = store.linked().create(link).map_err(|e| store.said(&e))?;
        let key = ImageKey(key);
        let image = Image::new(&ready.raw, ready.id, ready.length, &ready.present, &key);
        let parts = upload::object_parts(&image).map_err(|e| e.to_string())?;
        Ok((upload_id, parts.parts))
    })
    .await?;
    entry.key = wrapped;
    entry.parts = parts;
    let made = body::write_create(&entry, &upload_id);
    cluster.asked(name, CREATE, made, "written").await?;
    Ok((entry, upload_id))
}

/// Sends what the store hasn't got yet, a thousand parts at a time, and ends
/// the upload there.
async fn send<L: Log + Live, R: Requests>(
    cluster: &Cluster<'_, L, R>,
    name: &Name,
    ready: &Arc<Ready>,
    entry: &Entry,
    upload_id: &str,
    tls: &Tls,
    say: &Say,
) -> Result<(), String> {
    let parts = Arc::new(entry.record().object);
    let total = parts.parts.len();
    let mut etags: Vec<Option<String>> = vec![None; total];
    let mut first = 0u32;
    loop {
        let what = What::Upload {
            upload_id: upload_id.to_owned(),
            first,
        };
        let batch = cluster.links(name, ready.id, what).await?;
        let store = Store::of(batch.links.first(), tls)?;
        let have = etags.iter().filter(|e| e.is_some()).count();
        if have == 0 {
            let parts = if total == 1 { "part" } else { "parts" };
            say(&format!(
                "sending it, in {total} {parts} of at most 256 MiB"
            ));
        }
        let said = say.clone();
        let last =
            usize::try_from(first.saturating_add(PARTS_PER_ANSWER)).is_ok_and(|n| n >= total);
        let (ready, parts) = (ready.clone(), parts.clone());
        let mut held = etags;
        let (now, ended) = aside(move || {
            let key = ImageKey(
                batch
                    .key
                    .ok_or("nl-links's answer has no key for the image")?,
            );
            let image = Image::new(&ready.raw, ready.id, ready.length, &ready.present, &key);
            let linked = store.linked();
            let sent = upload::send_batch(
                &linked,
                &image,
                &parts,
                &batch,
                first,
                &mut held,
                &mut |have| said(&format!("{have} of {total} parts are there")),
            );
            let ended = sent.and_then(|()| match upload::complete_body(&parts, &held) {
                Some(body) if last => {
                    let link = batch.links.last().ok_or(UploadError::Link)?;
                    linked.complete(link, &body)
                }
                _ => Ok(()),
            });
            match ended {
                Ok(()) => Ok((held, true)),
                // The links are too old by now. What was sent is there.
                Err(UploadError::Answer(403)) => Ok((held, false)),
                Err(UploadError::Answer(404)) => Err(format!(
                    "the cluster's bucket at {} has no such upload any more: fx image delete it, \
                     and upload it again",
                    store.endpoint.host_header()
                )),
                Err(why) => Err(store.said(&why)),
            }
        })
        .await?;
        etags = now;
        let more = etags.iter().filter(|e| e.is_some()).count();
        match ended {
            true if last => return Ok(()),
            true => first = first.saturating_add(PARTS_PER_ANSWER),
            false if more > have => {}
            false => {
                return Err(
                    "the cluster's bucket refuses the links that nl-links signed: does it have \
                     the bucket's key and the right time?"
                        .to_owned(),
                );
            }
        }
    }
}

/// Deletes the image's record, and then its bytes.
pub(crate) async fn delete<L: Log + Live, R: Requests>(
    cluster: &Cluster<'_, L, R>,
    name: &Name,
    store_ca: Option<&Path>,
) -> Result<ImageId, String> {
    let tls = trusted(store_ca)?;
    let now = shown(cluster.control, name).await?;
    let now = now.ok_or_else(|| format!("the library has no image {}", name.shown()))?;
    // An upload's parts are no object yet. The store gives up what nobody ends,
    // so a refusal here is no reason to keep the record.
    if let State::Uploading(upload_id) = &now.state {
        let what = What::Abort {
            upload_id: upload_id.clone(),
        };
        if let Ok(granted) = cluster.links(name, now.id, what).await {
            gone(granted, &tls).await?;
        }
    }
    cluster.asked(name, DELETE, json!({}), "deleted").await?;
    let granted = cluster
        .links(name, now.id, What::Delete)
        .await
        .map_err(|why| {
            format!(
                "{} is gone from the library, and its bytes are still in the bucket: {why}",
                name.shown()
            )
        })?;
    gone(granted, &tls).await?;
    Ok(now.id)
}

/// Does the one delete that `granted` is for.
async fn gone(granted: Granted, tls: &Tls) -> Result<(), String> {
    let store = Store::of(granted.links.first(), tls)?;
    aside(move || {
        let link = granted.links.first().ok_or("no link")?;
        let until = store.linked().until;
        upload::delete(&store.tls, &store.endpoint, link, until).map_err(|e| store.said(&e))
    })
    .await
}

/// Every image of the library, by name, and how many records fx can't read.
pub(crate) async fn list<C: Caches>(control: &C) -> Result<(Vec<(String, Shown)>, usize), String> {
    let all = control.entries(names::VIEWS).await;
    let all = all.map_err(|e| read_error(names::VIEWS, e))?;
    let prefix = views::entry_key(IMAGES, OUT, IMAGE);
    let (mut images, mut unread) = (Vec::new(), 0usize);
    for (key, value) in all.range(prefix.clone()..) {
        let Some(name) = key.strip_prefix(&prefix) else {
            break;
        };
        match views::Entry::decode(value).map(|e| e.value) {
            Ok(ViewValue::Deleted) => {}
            Ok(ViewValue::Payload(payload)) if Shown::read(&payload).is_some() => {
                images.extend(Shown::read(&payload).map(|shown| (name.to_owned(), shown)));
            }
            _ => unread = unread.saturating_add(1),
        }
    }
    Ok((images, unread))
}

/// A length, for people.
fn size(bytes: u64) -> String {
    const UNITS: [(&str, u32); 3] = [("GiB", 30), ("MiB", 20), ("KiB", 10)];
    for (unit, shift) in UNITS {
        let one = 1u64 << shift;
        if bytes >= one {
            let tenths = u128::from(bytes).saturating_mul(10) >> shift;
            return format!("{}.{} {unit}", tenths / 10, tenths % 10);
        }
    }
    format!("{bytes} B")
}

/// How an image stands, in a word or two.
fn state(shown: &Shown) -> String {
    match &shown.state {
        State::Uploading(_) => "uploading".to_owned(),
        State::Uploaded => "uploaded".to_owned(),
        State::Refused(why) => format!("refused: {}", escape(why.as_bytes())),
    }
}

/// The list, for people.
pub(crate) fn listed(images: &[(String, Shown)], unread: usize) -> String {
    let mut out = String::new();
    if images.is_empty() {
        out.push_str("no images: fx image upload <file> --name <name> adds one\n");
    }
    let wide = images.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    for (name, shown) in images {
        let id = shown.id.to_string();
        let _ = writeln!(
            out,
            "{:wide$}  {:4}  {:>10}  {}  {}",
            escape(name.as_bytes()),
            shown.kind.word(),
            size(shown.length),
            id.get(..12).unwrap_or(&id),
            state(shown)
        );
    }
    if unread > 0 {
        let _ = writeln!(out, "{unread} more this fx does not read");
    }
    out
}

/// The list, as JSON.
pub(crate) fn listed_json(images: &[(String, Shown)], unread: usize) -> String {
    let images: Vec<Value> = images
        .iter()
        .map(|(name, shown)| {
            json!({"name": name, "id": shown.id.to_string(), "kind": shown.kind.word(),
                "length": shown.length, "bytes": shown.bytes, "owner": shown.owner,
                "state": state(shown)})
        })
        .collect();
    escaped(json!({"command": "image list", "images": images, "unread": unread})).to_string()
}

/// What an upload came to.
pub(crate) fn uploaded(done: &Uploaded, json: bool) -> String {
    let name = done.name.shown();
    if json {
        return json!({"command": "image upload", "name": name, "id": done.id.to_string(),
            "kind": done.kind.word(), "length": done.length, "there": done.there})
        .to_string();
    }
    let how = match done.there {
        true => "is in the library already",
        false => "is uploaded",
    };
    let next = match done.kind {
        Kind::Disk => format!("\nfx vm create <vm> --image {name} makes a VM from it"),
        Kind::Iso => String::new(),
    };
    format!(
        "{name} {how}: {}, {}, {}{next}",
        done.kind.word(),
        size(done.length),
        done.id
    )
}

/// What a delete came to.
pub(crate) fn deleted(name: &Name, id: ImageId, json: bool) -> String {
    let name = name.shown();
    match json {
        true => json!({"command": "image delete", "name": name, "id": id.to_string()}).to_string(),
        false => format!("{name} is deleted: {id}"),
    }
}

/// Flattens an OCI image layout directory on disk into one deterministic
/// uncompressed EROFS disk image (`FORMAT = 1`, `app-runner.md` R1).
pub(crate) fn flatten(given: &Flatten) -> Result<nl_vm_images::flat::Flat, String> {
    let oci = nl_vm_images::flat::OciDir(given.oci_dir.clone());
    let top = oci
        .top()
        .map_err(|e| format!("{}: {e}", given.oci_dir.display()))?;

    let dir = std::env::temp_dir();
    let spill_path = dir.join(format!("fx-flatten-spill-{}", std::process::id()));
    let spill = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&spill_path)
        .map_err(|e| format!("temporary spill file in {}: {e}", dir.display()))?;
    let _ = std::fs::remove_file(&spill_path);

    let out_file =
        File::create(&given.output).map_err(|e| format!("{}: {e}", given.output.display()))?;
    let mut writer = io::BufWriter::new(out_file);
    let done = nl_vm_images::flat::flatten(&oci, &top, given.arch, spill, &mut writer)
        .map_err(|e| format!("flatten {}: {e}", given.oci_dir.display()))?;
    writer
        .flush()
        .map_err(|e| format!("{}: {e}", given.output.display()))?;
    Ok(done)
}

/// Formats the result of `fx image flatten` as human text or JSON.
pub(crate) fn flattened(given: &Flatten, done: &nl_vm_images::flat::Flat, json: bool) -> String {
    if json {
        return json!({
            "command": "image flatten",
            "format": nl_vm_images::flat::FORMAT,
            "arch": given.arch.oci(),
            "output": given.output.display().to_string(),
            "id": done.id.to_string(),
            "length": done.length,
            "manifest": done.manifest.to_string(),
            "program": {
                "entrypoint": done.program.entrypoint,
                "cmd": done.program.cmd,
                "env": done.program.env,
                "user": done.program.user,
                "dir": done.program.dir,
            },
            "capabilities_stripped": done.capabilities,
        })
        .to_string();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "flattened {} -> {} ({}, {}, format {}, arch {})",
        given.oci_dir.display(),
        given.output.display(),
        size(done.length),
        done.id,
        nl_vm_images::flat::FORMAT,
        given.arch.oci()
    );
    let _ = writeln!(out, "manifest: {}", done.manifest);
    if !done.program.entrypoint.is_empty() {
        let _ = writeln!(out, "entrypoint: {:?}", done.program.entrypoint);
    }
    if !done.program.cmd.is_empty() {
        let _ = writeln!(out, "cmd: {:?}", done.program.cmd);
    }
    if !done.program.user.is_empty() {
        let _ = writeln!(out, "user: {}", done.program.user);
    }
    if !done.program.dir.is_empty() {
        let _ = writeln!(out, "dir: {}", done.program.dir);
    }
    if !done.capabilities.is_empty() {
        let _ = writeln!(
            out,
            "capabilities stripped ({}): {}",
            done.capabilities.len(),
            done.capabilities.join(", ")
        );
    }
    let _ = write!(
        out,
        "upload with: fx image upload {} --name <namespace>/<name> --sha256 {}",
        given.output.display(),
        done.id
    );
    out
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
