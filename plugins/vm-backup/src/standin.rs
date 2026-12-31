//! A bucket for tests, on this machine: HTTPS on a port of its own, with a
//! certificate that `openssl` makes for it, so that no key is kept in the
//! repository. It takes a request only by a link that was signed for it and
//! hasn't expired, and knows what an image needs: an upload in parts, each
//! checked against its header, a read of a range, and a delete; and what a
//! backup does: a look, a write where nothing is, a read and a list, two names
//! to a page.
//!
//! It keeps everything in memory, and each connection does one request.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nl_vm_images::blocks::{ImageKey, scan};
use nl_vm_images::links::{self, Answer, Granted, What};
use nl_vm_images::record::base64;
use nl_vm_images::{Entry, ImageId, Kind};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::https::Tls;
use crate::links::{Facts, Signer, State, Who};
use crate::s3::{
    Credentials, EMPTY_SHA256, Endpoint, Method, Request, amz_date, parse_iso8601, sha256_hex,
};
use crate::upload::{
    Bucket as _, Image, Linked, UploadError, complete_body, object_parts, send_batch,
};

/// Where a test's certificates are: `ca.pem`, `server.pem` and `server.key`
/// for localhost and 127.0.0.1, and `other.pem`, a CA that signed nothing.
/// The directory goes with this.
pub struct Pki {
    pub dir: PathBuf,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn openssl(dir: &Path, args: &[&str]) -> Result<(), String> {
    let done = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| format!("openssl, which this test needs: {e}"))?;
    match done.status.success() {
        true => Ok(()),
        false => Err(format!("openssl {args:?}")),
    }
}

impl Pki {
    pub fn new(name: &str) -> Result<Pki, String> {
        let dir = std::env::temp_dir().join(format!("nl-standin-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let pki = Pki { dir };
        const EC: [&str; 5] = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        for (ca, cn) in [("ca", "test CA"), ("other", "another CA")] {
            let (key, pem) = (format!("{ca}.key"), format!("{ca}.pem"));
            let subject = format!("/CN={cn}");
            let mut args = vec!["req", "-x509"];
            args.extend(EC);
            args.extend(["-keyout", &key, "-out", &pem, "-days", "2", "-subj"]);
            args.extend([&subject, "-addext"]);
            args.extend(["basicConstraints=critical,CA:TRUE", "-addext"]);
            args.push("keyUsage=critical,keyCertSign");
            openssl(&pki.dir, &args)?;
        }
        let mut args = vec!["req"];
        args.extend(EC);
        args.extend(["-keyout", "server.key", "-out", "server.csr"]);
        args.extend(["-subj", "/CN=localhost"]);
        openssl(&pki.dir, &args)?;
        let extensions = "subjectAltName=DNS:localhost,IP:127.0.0.1\n\
             basicConstraints=critical,CA:FALSE\n\
             extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n";
        std::fs::write(pki.dir.join("ext.cnf"), extensions).map_err(|e| e.to_string())?;
        let mut args = vec!["x509", "-req", "-in", "server.csr"];
        args.extend(["-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial"]);
        args.extend(["-out", "server.pem", "-days", "2", "-extfile", "ext.cnf"]);
        openssl(&pki.dir, &args)?;
        Ok(pki)
    }

    /// What a server takes connections with.
    pub fn server(&self) -> Result<Arc<ServerConfig>, String> {
        let said = |e: &dyn std::fmt::Display| e.to_string();
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(self.dir.join("server.pem"))
                .map_err(|e| said(&e))?
                .collect::<Result<_, _>>()
                .map_err(|e| said(&e))?;
        let key =
            PrivateKeyDer::from_pem_file(self.dir.join("server.key")).map_err(|e| said(&e))?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| said(&e))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| said(&e))?;
        Ok(Arc::new(config))
    }
}

/// `nl-links` in a test, with the bucket's own key.
pub struct Links(Signer);

impl Links {
    /// Its answer to `who` about `entry`, whose record says `state`.
    pub fn answer(
        &self,
        request: &links::Request,
        who: &Who,
        entry: Option<&Entry>,
        state: Option<&State>,
    ) -> Answer {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        let facts = Facts { entry, state };
        self.0
            .answer(request, who, facts, now, &SystemRandom::new())
    }

    /// What it grants somebody who may do everything with images.
    pub fn granted(
        &self,
        namespace: &str,
        image: ImageId,
        what: What,
        entry: Option<(&Entry, State)>,
    ) -> Result<Granted, String> {
        let request = links::Request {
            request: [1; 16],
            namespace: namespace.to_owned(),
            image,
            key: [2; 32],
            what,
        };
        let who = Who {
            principal: UPLOADER.to_owned(),
            machine: request.what == What::Read,
            upload: true,
            delete: true,
        };
        let state = entry.as_ref().map(|(_, state)| state);
        let entry = entry.as_ref().map(|(entry, _)| *entry);
        match self.answer(&request, &who, entry, state) {
            Answer::Granted(granted) => Ok(granted),
            Answer::Refused(why) => Err(why),
        }
    }
}

const UPLOADER: &str = "p:ann";

/// An upload under way: its object, and the parts by number.
#[derive(Default)]
struct Upload {
    object: String,
    parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Default)]
struct Held {
    objects: BTreeMap<String, Vec<u8>>,
    uploads: BTreeMap<String, Upload>,
    /// The objects that are older than they are, by how many seconds.
    aged: BTreeMap<String, i64>,
    begun: u32,
    /// Where the next read of an object ends too soon.
    cut: Option<usize>,
    /// The method and the status of each request.
    log: Vec<String>,
}

/// The bucket. Its thread goes on until the test's process ends.
pub struct Bucket {
    pub pki: Pki,
    pub endpoint: Endpoint,
    creds: Credentials,
    held: Arc<Mutex<Held>>,
}

impl Bucket {
    /// A bucket for the test `name`.
    pub fn start(name: &str) -> Result<Bucket, String> {
        let creds = Credentials::new("AKIDEXAMPLE", "not-a-secret");
        let pki = Pki::new(name)?;
        let tls = pki.server()?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let endpoint = Endpoint {
            host: "localhost".to_owned(),
            port: Some(port),
            region: "us-east-1".to_owned(),
            bucket: "images".to_owned(),
        };
        let held = Arc::new(Mutex::new(Held::default()));
        let (shared, at, key) = (held.clone(), endpoint.clone(), creds.clone());
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (tls, held) = (tls.clone(), shared.clone());
                let (at, creds) = (at.clone(), key.clone());
                std::thread::spawn(move || serve(tcp, tls, &at, &creds, &held));
            }
        });
        Ok(Bucket {
            pki,
            endpoint,
            creds,
            held,
        })
    }

    /// What `nl-links` signs with, for this bucket. Objects are under
    /// `c/images`.
    pub fn signer(&self) -> Signer {
        Signer {
            endpoint: self.endpoint.clone(),
            creds: self.creds.clone(),
            prefix: "c".to_owned(),
            images_key: [7; 32],
            repository_key: Some([9; 32]),
        }
    }

    pub fn links(&self) -> Links {
        Links(self.signer())
    }

    pub fn tls(&self) -> Result<Tls, String> {
        let ca = std::fs::read(self.ca()).map_err(|e| e.to_string())?;
        Tls::from_pem(&ca).map_err(|e| e.to_string())
    }

    /// The lines that a config of `nl-backup` has for it. There is no key at
    /// the paths of the keys.
    pub fn config(&self) -> String {
        let at = &self.endpoint;
        format!(
            "endpoint {}\nport {}\nregion {}\nbucket {}\nprefix c\nca {}\n\
             access-key-file /none/a\nsecret-key-file /none/s\nrepository-key-file /none/r\n",
            at.host,
            at.port.unwrap_or(443),
            at.region,
            at.bucket,
            self.ca().display()
        )
    }

    /// Sends the raw image in `file` as fx does, and gives its entry.
    pub fn upload(&self, namespace: &str, name: &str, file: &File) -> Result<Entry, String> {
        let said = |e: UploadError| e.to_string();
        let (id, length, present) =
            scan(&mut io::BufReader::new(file)).map_err(|e| e.to_string())?;
        let tls = self.tls()?;
        let until = Instant::now().checked_add(Duration::from_secs(60));
        let store = Linked {
            tls: &tls,
            endpoint: &self.endpoint,
            until: until.ok_or("no such time")?,
        };
        let links = self.links();
        let begin = links.granted(namespace, id, What::Create, None)?;
        let key = ImageKey(begin.key.ok_or("no key")?);
        let upload_id = store
            .create(begin.links.first().ok_or("no link")?)
            .map_err(said)?;
        let image = Image::new(file, id, length, &present, &key);
        let parts = object_parts(&image).map_err(said)?;
        let entry = Entry {
            id,
            name: name.to_owned(),
            kind: Kind::Disk,
            length,
            present: present.clone(),
            key: begin.wrapped.ok_or("no wrapped key")?,
            parts: parts.parts.clone(),
            source: None,
        };
        entry.check().map_err(|e| format!("{e:?}"))?;
        let what = What::Upload {
            upload_id,
            first: 0,
        };
        let state = State::Uploading {
            writer: UPLOADER.to_owned(),
        };
        let batch = links.granted(namespace, id, what, Some((&entry, state)))?;
        let mut etags = vec![None; parts.parts.len()];
        send_batch(&store, &image, &parts, &batch, 0, &mut etags, &mut |_| {}).map_err(said)?;
        let body = complete_body(&parts, &etags).ok_or("a part is missing")?;
        let complete = batch.links.last().ok_or("no link")?;
        store.complete(complete, &body).map_err(said)?;
        Ok(entry)
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        lock(&self.held)
    }

    /// The CA that a client trusts it by.
    pub fn ca(&self) -> PathBuf {
        self.pki.dir.join("ca.pem")
    }

    /// The objects' names, without the bucket's.
    pub fn objects(&self) -> Vec<String> {
        self.held().objects.keys().cloned().collect()
    }

    pub fn object(&self, name: &str) -> Option<Vec<u8>> {
        self.held().objects.get(name).cloned()
    }

    /// Changes an object as a bucket never should.
    pub fn change(&self, name: &str, how: impl FnOnce(&mut Vec<u8>)) {
        if let Some(object) = self.held().objects.get_mut(name) {
            how(object);
        }
    }

    /// Makes every object there is this many seconds older.
    pub fn age(&self, seconds: i64) {
        let mut held = self.held();
        let names: Vec<String> = held.objects.keys().cloned().collect();
        for name in names {
            held.aged.insert(name, seconds);
        }
    }

    /// Breaks the connection of the next read after `bytes` of its body.
    pub fn cut_after(&self, bytes: usize) {
        self.held().cut = Some(bytes);
    }

    /// Each request so far, as `PUT 200`.
    pub fn log(&self) -> Vec<String> {
        self.held().log.clone()
    }

    /// How many uploads are neither finished nor given up.
    pub fn uploads(&self) -> usize {
        self.held().uploads.len()
    }
}

fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A request as it came.
struct Asked {
    method: String,
    /// The path and the query, as sent.
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

/// An answer: the status, headers and a body.
type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

fn serve(
    tcp: TcpStream,
    tls: Arc<ServerConfig>,
    at: &Endpoint,
    creds: &Credentials,
    held: &Mutex<Held>,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let Ok(conn) = ServerConnection::new(tls) else {
        return;
    };
    let mut stream = StreamOwned::new(conn, tcp);
    let Some(asked) = read(&mut stream) else {
        return;
    };
    let long = matches!(asked.method.as_str(), "GET" | "HEAD" | "DELETE")
        || asked.headers.contains_key("content-length");
    let (status, headers, body) = match signed(&asked, at, creds) {
        // What follows the head is anybody's guess.
        _ if !long => (411, Vec::new(), Vec::new()),
        Some((path, query)) => {
            let mut held = lock(held);
            let answer = answer(&mut held, &asked, &path, &query);
            answer.unwrap_or((400, Vec::new(), Vec::new()))
        }
        None => (403, Vec::new(), Vec::new()),
    };
    let cut = {
        let mut held = lock(held);
        held.log.push(format!("{} {status}", asked.method));
        (status == 206).then(|| held.cut.take()).flatten()
    };
    let mut out = format!(
        "HTTP/1.1 {status} Answer\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.write_all(body.get(..cut.unwrap_or(body.len())).unwrap_or(&body));
    let _ = stream.flush();
    stream.conn.send_close_notify();
    let _ = stream.flush();
    let _ = stream.sock.shutdown(std::net::Shutdown::Write);
    let _ = stream.sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut drain = [0u8; 256];
    while matches!(stream.sock.read(&mut drain), Ok(n) if n > 0) {}
}

fn read(stream: &mut StreamOwned<ServerConnection, TcpStream>) -> Option<Asked> {
    let mut got = Vec::new();
    let mut buf = vec![0; 64 << 10];
    let end = loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        let n = stream.read(&mut buf).ok().filter(|n| *n > 0)?;
        got.extend_from_slice(buf.get(..n)?);
    };
    let head = String::from_utf8(got.get(..end)?.to_vec()).ok()?;
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length = headers.get("content-length");
    let length: usize = length.map_or(Some(0), |n| n.parse().ok())?;
    let mut body = got.split_off(end.checked_add(4)?);
    while body.len() < length {
        let n = stream.read(&mut buf).ok().filter(|n| *n > 0)?;
        body.extend_from_slice(buf.get(..n)?);
    }
    Some(Asked {
        method,
        target,
        headers,
        body,
    })
}

/// The object's name and the query without the signature's part, if the
/// request is by a link of ours that is still good. The link is made again
/// from what came, and has to be the same.
fn signed(
    asked: &Asked,
    at: &Endpoint,
    creds: &Credentials,
) -> Option<(String, BTreeMap<String, String>)> {
    let (path, query) = asked.target.split_once('?')?;
    let mut query: BTreeMap<String, String> = query
        .split('&')
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| Some((decoded(name)?, decoded(value)?)))
        .collect::<Option<_>>()?;
    let mut amz = |name: &str| query.remove(name);
    let (date, expires) = (amz("X-Amz-Date")?, amz("X-Amz-Expires")?);
    let names = amz("X-Amz-SignedHeaders")?;
    let _ = (amz("X-Amz-Algorithm"), amz("X-Amz-Credential"));
    amz("X-Amz-Signature")?;
    let part = |range: std::ops::Range<usize>| date.get(range);
    let time = parse_iso8601(&format!(
        "{}-{}-{}T{}:{}:{}Z",
        part(0..4)?,
        part(4..6)?,
        part(6..8)?,
        part(9..11)?,
        part(11..13)?,
        part(13..15)?
    ))?;
    let expires: u32 = expires.parse().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let now = i64::try_from(now).ok()?;
    if now > time.checked_add(expires.into())? {
        return None;
    }
    let headers = names
        .split(';')
        .filter(|name| *name != "host")
        .map(|name| Some((name.to_owned(), asked.headers.get(name)?.clone())))
        .collect::<Option<_>>()?;
    let methods = [
        Method::Get,
        Method::Head,
        Method::Put,
        Method::Post,
        Method::Delete,
    ];
    let again = Request {
        method: methods.into_iter().find(|m| m.as_str() == asked.method)?,
        path: path.to_owned(),
        query: query.clone().into_iter().collect(),
        headers,
        payload_sha256: EMPTY_SHA256.to_owned(),
        length: 0,
    };
    let link = again.presign(at, creds, time, expires).ok()?;
    let came = format!("https://{}{}", at.host_header(), asked.target);
    let object = decoded(path)?;
    // A list is of the bucket itself.
    let object = object.strip_prefix(&format!("/{}", at.bucket))?;
    let object = match object.strip_prefix('/') {
        Some(object) => object.to_owned(),
        None if object.is_empty() => String::new(),
        None => return None,
    };
    (link == came).then_some((object, query))
}

fn decoded(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let hex = [bytes.next()?, bytes.next()?];
                u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?
            }
            b => b,
        });
    }
    String::from_utf8(out).ok()
}

fn sum(bytes: &[u8]) -> String {
    base64(digest(&SHA256, bytes).as_ref())
}

/// `None` for what this bucket doesn't do.
fn answer(
    held: &mut Held,
    asked: &Asked,
    object: &str,
    query: &BTreeMap<String, String>,
) -> Option<Reply> {
    let xml = |body: String| Some((200, Vec::new(), body.into_bytes()));
    let empty = |status: u16| Some((status, Vec::new(), Vec::new()));
    let upload = query.get("uploadId");
    if let Some(id) = upload
        && held.uploads.get(id).is_none_or(|u| u.object != object)
    {
        return empty(404);
    }
    match (asked.method.as_str(), upload) {
        ("POST", None) if query.contains_key("uploads") => {
            held.begun = held.begun.checked_add(1)?;
            let id = format!("upload/{}+=", held.begun);
            let upload = Upload {
                object: object.to_owned(),
                ..Upload::default()
            };
            held.uploads.insert(id.clone(), upload);
            xml(format!(
                "<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>"
            ))
        }
        ("PUT", Some(id)) => {
            let said = asked.headers.get("x-amz-checksum-sha256")?;
            if *said != sum(&asked.body) {
                return empty(400);
            }
            let number = query.get("partNumber")?.parse().ok()?;
            let etag = format!("\"{}\"", sha256_hex(&asked.body));
            let upload = held.uploads.get_mut(id)?;
            upload.parts.insert(number, asked.body.clone());
            Some((200, vec![("ETag", etag)], Vec::new()))
        }
        ("GET", Some(id)) => {
            let after: u32 = query.get("part-number-marker")?.parse().ok()?;
            let most: usize = query.get("max-parts")?.parse().ok()?;
            let parts = held.uploads.get(id)?.parts.iter();
            let parts: String = parts
                .filter(|(n, _)| **n > after)
                .take(most)
                .map(|(n, body)| part(*n, body))
                .collect();
            xml(format!("<ListPartsResult>{parts}</ListPartsResult>"))
        }
        ("POST", Some(id)) => {
            let upload = held.uploads.get(id)?;
            let parts: String = upload.parts.iter().map(|(n, b)| part(*n, b)).collect();
            let whole = format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>");
            if asked.body != whole.as_bytes() {
                return empty(400);
            }
            let upload = held.uploads.remove(id)?;
            let bytes: Vec<u8> = upload.parts.into_values().flatten().collect();
            held.objects.insert(upload.object, bytes);
            xml("<CompleteMultipartUploadResult></CompleteMultipartUploadResult>".to_owned())
        }
        ("DELETE", Some(id)) => {
            held.uploads.remove(id);
            empty(204)
        }
        ("DELETE", None) => {
            held.objects.remove(object);
            empty(204)
        }
        ("GET", None) if object.is_empty() => list(held, query),
        ("HEAD", None) => empty(match held.objects.contains_key(object) {
            true => 200,
            false => 404,
        }),
        ("PUT", None) => {
            // Signed or not, the store goes by the header.
            let new = asked.headers.get("if-none-match")? == "*";
            if new && held.objects.contains_key(object) {
                return empty(412);
            }
            held.aged.remove(object);
            held.objects.insert(object.to_owned(), asked.body.clone());
            empty(200)
        }
        ("GET", None) => {
            let Some(object) = held.objects.get(object) else {
                return empty(404);
            };
            let Some(range) = asked.headers.get("range") else {
                return Some((200, Vec::new(), object.clone()));
            };
            let range = range.strip_prefix("bytes=")?;
            let (from, to) = range.split_once('-')?;
            let (from, to): (usize, usize) = (from.parse().ok()?, to.parse().ok()?);
            Some((206, Vec::new(), object.get(from..=to)?.to_vec()))
        }
        _ => None,
    }
}

/// A page of ListObjectsV2.
fn list(held: &Held, query: &BTreeMap<String, String>) -> Option<Reply> {
    const PAGE: usize = 2;
    let prefix = query.get("prefix")?;
    let after = query.get("continuation-token");
    let mut names = held
        .objects
        .keys()
        .filter(|name| name.starts_with(prefix) && after.is_none_or(|after| *name > after));
    let page: Vec<&String> = names.by_ref().take(PAGE).collect();
    let more = names.next().is_some();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let now = i64::try_from(now).ok()?;
    let mut xml = format!("<ListBucketResult><IsTruncated>{more}</IsTruncated>");
    for name in &page {
        let at = now.checked_sub(held.aged.get(*name).copied().unwrap_or(0))?;
        let date = amz_date(at).ok()?;
        let part = |range: std::ops::Range<usize>| date.get(range);
        xml.push_str(&format!(
            "<Contents><Key>{name}</Key><LastModified>{}-{}-{}T{}:{}:{}.000Z</LastModified></Contents>",
            part(0..4)?,
            part(4..6)?,
            part(6..8)?,
            part(9..11)?,
            part(11..13)?,
            part(13..15)?
        ));
    }
    if let Some(last) = page.last().filter(|_| more) {
        xml.push_str(&format!(
            "<NextContinuationToken>{last}</NextContinuationToken>"
        ));
    }
    xml.push_str("</ListBucketResult>");
    Some((200, vec![("Date", http_date(now)?)], xml.into_bytes()))
}

/// `Sun, 27 Dec 2026 18:00:00 GMT`.
fn http_date(now: i64) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let date = amz_date(now).ok()?;
    let part = |range: std::ops::Range<usize>| date.get(range);
    let month: usize = part(4..6)?.parse().ok()?;
    let day = usize::try_from(now.checked_div(24 * 3600)?.checked_rem(7)?).ok()?;
    Some(format!(
        "{}, {} {} {} {}:{}:{} GMT",
        DAYS.get(day)?,
        part(6..8)?,
        MONTHS.get(month.checked_sub(1)?)?,
        part(0..4)?,
        part(9..11)?,
        part(11..13)?,
        part(13..15)?
    ))
}

/// A part as the store lists it and as the end of an upload names it.
fn part(number: u32, body: &[u8]) -> String {
    format!(
        "<Part><PartNumber>{number}</PartNumber><ETag>&quot;{}&quot;</ETag><ChecksumSHA256>{}</ChecksumSHA256></Part>",
        sha256_hex(body),
        sum(body)
    )
}
