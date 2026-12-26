//! S3 requests, signed with AWS Signature Version 4, and the answers
//! `nl-backup` reads (vm-backup.md, "The repository in the bucket"). No
//! I/O: the transport sends what [`Request::http_head`] renders and hands the
//! status and body back here.
//!
//! Requests are path-style (`/<bucket>/<key>` on the endpoint's host),
//! which every S3-compatible store takes; virtual-hosted names would need
//! the bucket in DNS and in the certificate.

use std::fmt::{self, Write as _};

use ring::digest::{SHA256, digest};
use ring::hmac::{self, HMAC_SHA256};

use crate::retention::{DAY, MAX_TIME, civil, days_from_civil};

/// SHA-256 of an empty payload, hex.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Most keys one list page asks for (S3's own limit).
pub const LIST_PAGE: u32 = 1000;
/// Longest list or error body read, so a wrong or hostile endpoint cannot
/// make `nl-backup` hold more: a full page of 1000 keys of 1 KiB each, with
/// room for the XML around them.
pub const MAX_LIST_BODY: usize = 2 << 20;

/// Where the repository is: an HTTPS endpoint, its region and the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// DNS name or address, no scheme, no port.
    pub host: String,
    /// When not 443.
    pub port: Option<u16>,
    /// The signing region: `us-east-1` for stores that take any.
    pub region: String,
    pub bucket: String,
}

impl Endpoint {
    /// The `Host` header: with the port only when it is not 443.
    pub fn host_header(&self) -> String {
        match self.port {
            Some(p) if p != 443 => format!("{}:{p}", self.host),
            _ => self.host.clone(),
        }
    }

    /// Checks what goes into a request line or a header: a host name of
    /// letters, digits, `.` and `-`, or an IPv6 address in brackets (a `:`
    /// anywhere else would be a second port), a region and a bucket name as
    /// S3 allows them.
    pub fn check(&self) -> Result<(), S3Error> {
        let v6 = self
            .host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'));
        let host_ok = match v6 {
            Some(address) => address.parse::<std::net::Ipv6Addr>().is_ok(),
            None => {
                !self.host.is_empty()
                    && self.host.len() <= 253
                    && self
                        .host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            }
        };
        let region_ok = !self.region.is_empty()
            && self.region.len() <= 64
            && self
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let bucket_ok = (3..=63).contains(&self.bucket.len())
            && self
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
            && !self.bucket.starts_with(['.', '-'])
            && !self.bucket.ends_with(['.', '-']);
        match (host_ok, region_ok, bucket_ok, self.port) {
            (false, ..) => Err(S3Error::Config("host")),
            (_, false, ..) => Err(S3Error::Config("region")),
            (_, _, false, _) => Err(S3Error::Config("bucket")),
            (.., Some(0)) => Err(S3Error::Config("port")),
            _ => Ok(()),
        }
    }
}

impl Endpoint {
    /// The endpoint and the bucket that a signed link is for. It has no region,
    /// which only signing needs.
    pub fn of_link(link: &str) -> Option<Self> {
        let rest = link.strip_prefix("https://")?;
        let (authority, path) = rest.split_once('/')?;
        let (bucket, _) = path.split_once('/')?;
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, Some(port.parse().ok()?)),
            _ => (authority, None),
        };
        let endpoint = Self {
            host: host.to_owned(),
            port,
            region: "none".to_owned(),
            bucket: bucket.to_owned(),
        };
        endpoint.check().is_ok().then_some(endpoint)
    }
}

/// An access key and its secret. The secret never prints.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key: String,
    secret_key: String,
}

impl Credentials {
    pub fn new(access_key: &str, secret_key: &str) -> Self {
        Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
        }
    }

    /// Refuses a key that is empty or holds anything but printable ASCII,
    /// such as the newline a secret file ends with: in the access key it
    /// would end the `authorization` header early, and in the secret it
    /// would only show as a signature the store refuses.
    pub fn check(&self) -> Result<(), S3Error> {
        let ok = |k: &str| !k.is_empty() && k.bytes().all(|b| b.is_ascii_graphic());
        if !ok(&self.access_key) {
            return Err(S3Error::Config("access key"));
        }
        if !ok(&self.secret_key) {
            return Err(S3Error::Config("secret key"));
        }
        Ok(())
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key", &self.access_key)
            .finish_non_exhaustive()
    }
}

/// Why a request could not be made or its answer read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3Error {
    /// An endpoint field or a key S3 or HTTP would not take.
    Config(&'static str),
    /// A time before 1970 or after 9999.
    Time,
    /// The store answered with an error: the status and S3's code, if any.
    Status(u16, Option<String>),
    /// A body that is not what S3 sends, and why.
    Body(&'static str),
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(what) => write!(f, "S3 {what} not usable"),
            Self::Time => f.write_str("time out of range"),
            Self::Status(s, Some(code)) => write!(f, "S3 answered {s} {code}"),
            Self::Status(s, None) => write!(f, "S3 answered {s}"),
            Self::Body(why) => write!(f, "S3 body: {why}"),
        }
    }
}

impl std::error::Error for S3Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Put,
    Head,
    Delete,
    /// For a signed link only: a multipart upload's create and complete.
    Post,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
            Self::Post => "POST",
        }
    }
}

/// One request, before and after signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    /// The path as sent: already URI-encoded.
    pub path: String,
    /// Query parameters, not encoded.
    pub query: Vec<(String, String)>,
    /// Header names in lower case. Signing adds `host`, `x-amz-date`,
    /// `x-amz-content-sha256` and `authorization`.
    pub headers: Vec<(String, String)>,
    /// Hex SHA-256 of the body.
    pub payload_sha256: String,
    /// The body's length, for `content-length`.
    pub length: usize,
}

/// `s` encoded as SigV4 asks: everything but `A-Z a-z 0-9 - _ . ~` as
/// `%XX` in upper case, and `/` kept when `slash` is set.
pub fn uri_encode(s: &str, slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (slash && b == b'/')
        {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest(&SHA256, bytes).as_ref())
}

fn hmac(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(HMAC_SHA256, key), data)
}

/// `time` (seconds since 1970) as SigV4's `x-amz-date`, `YYYYMMDDTHHMMSSZ`.
pub fn amz_date(time: i64) -> Result<String, S3Error> {
    if !(0..=MAX_TIME).contains(&time) {
        return Err(S3Error::Time);
    }
    let (year, month, day) = civil(time.div_euclid(DAY));
    let secs = time.rem_euclid(DAY);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    Ok(format!("{year:04}{month:02}{day:02}T{h:02}{m:02}{s:02}Z"))
}

impl Request {
    fn object(endpoint: &Endpoint, method: Method, key: &str) -> Self {
        Self {
            method,
            path: format!("/{}/{}", endpoint.bucket, uri_encode(key, true)),
            query: Vec::new(),
            headers: Vec::new(),
            payload_sha256: EMPTY_SHA256.to_owned(),
            length: 0,
        }
    }

    /// PutObject of `body` at `key`.
    pub fn put(endpoint: &Endpoint, key: &str, body: &[u8]) -> Self {
        Self {
            payload_sha256: sha256_hex(body),
            length: body.len(),
            ..Self::object(endpoint, Method::Put, key)
        }
    }

    /// PutObject that applies only if nothing is at `key` (`If-None-Match:
    /// *`): for the repository's `config`, which two machines may race to
    /// write. A store that already has it answers 412. Some S3-compatible
    /// stores ignore the header and overwrite, so the writer reads `config`
    /// back before it uses the repository.
    pub fn put_new(endpoint: &Endpoint, key: &str, body: &[u8]) -> Self {
        let mut r = Self::put(endpoint, key, body);
        r.headers.push(("if-none-match".to_owned(), "*".to_owned()));
        r
    }

    pub fn get(endpoint: &Endpoint, key: &str) -> Self {
        Self::object(endpoint, Method::Get, key)
    }

    /// HeadObject: whether a chunk is there already, without its bytes.
    pub fn head(endpoint: &Endpoint, key: &str) -> Self {
        Self::object(endpoint, Method::Head, key)
    }

    pub fn delete(endpoint: &Endpoint, key: &str) -> Self {
        Self::object(endpoint, Method::Delete, key)
    }

    /// ListObjectsV2 of keys under `prefix`, from `after` (a page's
    /// [`ListPage::next`]).
    pub fn list(endpoint: &Endpoint, prefix: &str, after: Option<&str>) -> Self {
        let mut query = vec![
            ("list-type".to_owned(), "2".to_owned()),
            ("max-keys".to_owned(), LIST_PAGE.to_string()),
            ("prefix".to_owned(), prefix.to_owned()),
        ];
        if let Some(token) = after {
            query.push(("continuation-token".to_owned(), token.to_owned()));
        }
        Self {
            method: Method::Get,
            path: format!("/{}", endpoint.bucket),
            query,
            headers: Vec::new(),
            payload_sha256: EMPTY_SHA256.to_owned(),
            length: 0,
        }
    }

    /// The query as sent and as signed: encoded, sorted by name then value.
    pub fn query_string(&self) -> String {
        let mut pairs: Vec<(String, String)> = self
            .query
            .iter()
            .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
            .collect();
        pairs.sort();
        pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    }

    /// Signs for `time`, adding `host`, `x-amz-date`, `x-amz-content-sha256`
    /// and `authorization` to the headers. Every header is signed.
    pub fn sign(
        &mut self,
        endpoint: &Endpoint,
        creds: &Credentials,
        time: i64,
    ) -> Result<(), S3Error> {
        endpoint.check()?;
        creds.check()?;
        let date = amz_date(time)?;
        self.headers.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "host" | "x-amz-date" | "x-amz-content-sha256" | "authorization"
            )
        });
        self.headers
            .push(("host".to_owned(), endpoint.host_header()));
        self.headers.push(("x-amz-date".to_owned(), date.clone()));
        self.headers.push((
            "x-amz-content-sha256".to_owned(),
            self.payload_sha256.clone(),
        ));
        let auth = authorization(
            self.method.as_str(),
            &self.path,
            &self.query_string(),
            &self.headers,
            &self.payload_sha256,
            creds,
            &endpoint.region,
            &date,
        );
        self.headers.push(("authorization".to_owned(), auth));
        Ok(())
    }

    /// The request as a link that whoever holds it may send until
    /// `expires` seconds after `time`: SigV4's query form. Headers already
    /// on the request, such as `x-amz-checksum-sha256` for an upload's part,
    /// are signed with `host` and must be sent as they are. The payload is
    /// not signed (`UNSIGNED-PAYLOAD`), so a header like that is what binds
    /// the body. `expires` is 1 s to 7 days, as S3 allows.
    pub fn presign(
        &self,
        endpoint: &Endpoint,
        creds: &Credentials,
        time: i64,
        expires: u32,
    ) -> Result<String, S3Error> {
        endpoint.check()?;
        creds.check()?;
        if !(1..=604_800).contains(&expires) {
            return Err(S3Error::Config("expires"));
        }
        let date = amz_date(time)?;
        let day = date.get(..8).unwrap_or_default();
        let scope = format!("{day}/{}/s3/aws4_request", endpoint.region);
        let mut headers: Vec<(String, String)> = self
            .headers
            .iter()
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "host" | "x-amz-date" | "x-amz-content-sha256" | "authorization"
                )
            })
            .cloned()
            .collect();
        headers.push(("host".to_owned(), endpoint.host_header()));
        let (canonical_headers, signed) = canonical_headers(&headers);
        let mut query = self.query.clone();
        query.push(("X-Amz-Algorithm".to_owned(), "AWS4-HMAC-SHA256".to_owned()));
        query.push((
            "X-Amz-Credential".to_owned(),
            format!("{}/{scope}", creds.access_key),
        ));
        query.push(("X-Amz-Date".to_owned(), date.clone()));
        query.push(("X-Amz-Expires".to_owned(), expires.to_string()));
        query.push(("X-Amz-SignedHeaders".to_owned(), signed.clone()));
        let query = Self {
            query,
            ..self.clone()
        }
        .query_string();
        let canonical = format!(
            "{}\n{}\n{query}\n{canonical_headers}\n{signed}\nUNSIGNED-PAYLOAD",
            self.method.as_str(),
            self.path
        );
        let signature = signature(&canonical, creds, &endpoint.region, &date);
        Ok(format!(
            "https://{}{}?{query}&X-Amz-Signature={signature}",
            endpoint.host_header(),
            self.path
        ))
    }

    /// The HTTP/1.1 request line and headers, up to and including the blank
    /// line, for a signed request. The body, if any, follows.
    pub fn http_head(&self) -> String {
        let mut s = String::new();
        let query = self.query_string();
        let _ = write!(s, "{} {}", self.method.as_str(), self.path);
        if !query.is_empty() {
            let _ = write!(s, "?{query}");
        }
        s.push_str(" HTTP/1.1\r\n");
        for (k, v) in &self.headers {
            let _ = write!(s, "{k}: {v}\r\n");
        }
        // A POST without a body has a length too: a store may refuse one that
        // doesn't say.
        if matches!(self.method, Method::Put | Method::Post) {
            let _ = write!(s, "content-length: {}\r\n", self.length);
        }
        s.push_str("\r\n");
        s
    }
}

/// The `Authorization` header for a request with these parts. `headers`
/// are lower-case names, all signed; `date` is the `x-amz-date` value.
#[expect(clippy::too_many_arguments, reason = "SigV4's own inputs, each needed")]
pub fn authorization(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload_sha256: &str,
    creds: &Credentials,
    region: &str,
    date: &str,
) -> String {
    let (canonical_headers, signed) = canonical_headers(headers);
    let canonical =
        format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{payload_sha256}");
    let day = date.get(..8).unwrap_or_default();
    let scope = format!("{day}/{region}/s3/aws4_request");
    let signature = signature(&canonical, creds, region, date);
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        creds.access_key
    )
}

/// The canonical headers block and the signed header names, from
/// lower-case names, values with their runs of space made one.
fn canonical_headers(headers: &[(String, String)]) -> (String, String) {
    let mut sorted: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                v.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    sorted.sort();
    let mut block = String::new();
    for (k, v) in &sorted {
        let _ = writeln!(block, "{k}:{v}");
    }
    let signed = sorted
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    (block, signed)
}

/// SigV4's signature of a canonical request, hex.
fn signature(canonical: &str, creds: &Credentials, region: &str, date: &str) -> String {
    let day = date.get(..8).unwrap_or_default();
    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let k_date = hmac(
        format!("AWS4{}", creds.secret_key).as_bytes(),
        day.as_bytes(),
    );
    let k_region = hmac(k_date.as_ref(), region.as_bytes());
    let k_service = hmac(k_region.as_ref(), b"s3");
    let k_signing = hmac(k_service.as_ref(), b"aws4_request");
    hex(hmac(k_signing.as_ref(), to_sign.as_bytes()).as_ref())
}

/// One object in a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub key: String,
    /// When it was last written, seconds since 1970, by the bucket's clock.
    pub modified: i64,
}

/// One page of a ListObjectsV2 answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListPage {
    pub objects: Vec<Listed>,
    /// The token for the next page, when the listing goes on.
    pub next: Option<String>,
}

/// What is inside every `<name>…</name>` in `xml`, as it stands.
fn inner<'a>(xml: &'a str, name: &str) -> Result<Vec<&'a str>, S3Error> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find(&open) {
        let after = rest
            .get(at.saturating_add(open.len())..)
            .unwrap_or_default();
        let end = after
            .find(&close)
            .ok_or(S3Error::Body("unclosed element"))?;
        out.push(after.get(..end).unwrap_or_default());
        rest = after
            .get(end.saturating_add(close.len())..)
            .unwrap_or_default();
    }
    Ok(out)
}

/// The text of every `<name>…</name>` in `xml` that holds only text,
/// entities decoded.
fn elements(xml: &str, name: &str) -> Result<Vec<String>, S3Error> {
    inner(xml, name)?.into_iter().map(unescape).collect()
}

/// XML's five named entities and character references.
fn unescape(text: &str) -> Result<String, S3Error> {
    if text.contains('<') {
        return Err(S3Error::Body("markup inside a value"));
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(rest.get(..at).unwrap_or_default());
        let after = rest.get(at.saturating_add(1)..).unwrap_or_default();
        let end = after.find(';').ok_or(S3Error::Body("bad entity"))?;
        let entity = after.get(..end).unwrap_or_default();
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(h) = entity.strip_prefix("#x") {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = entity.strip_prefix('#') {
                    d.parse().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32)
                    .ok_or(S3Error::Body("bad entity"))?
            }
        };
        out.push(c);
        rest = after.get(end.saturating_add(1)..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

/// Reads a ListObjectsV2 answer's body. Refuses one that says it is
/// truncated without a token, which would end the listing early: a
/// collection that missed keys would delete chunks still in use.
pub fn parse_list(body: &[u8]) -> Result<ListPage, S3Error> {
    if body.len() > MAX_LIST_BODY {
        return Err(S3Error::Body("too long"));
    }
    let xml = std::str::from_utf8(body).map_err(|_| S3Error::Body("not UTF-8"))?;
    if !xml.contains("<ListBucketResult") {
        return Err(S3Error::Body("not a ListBucketResult"));
    }
    let mut objects = Vec::new();
    for contents in inner(xml, "Contents")? {
        let key = elements(contents, "Key")?;
        let modified = elements(contents, "LastModified")?;
        match (key.as_slice(), modified.as_slice()) {
            ([k], [m]) => objects.push(Listed {
                key: k.clone(),
                modified: parse_iso8601(m).ok_or(S3Error::Body("LastModified"))?,
            }),
            _ => return Err(S3Error::Body("Contents without one Key and LastModified")),
        }
    }
    let truncated = match elements(xml, "IsTruncated")?.as_slice() {
        [t] if t == "true" => true,
        [t] if t == "false" => false,
        _ => return Err(S3Error::Body("IsTruncated")),
    };
    let next = match (truncated, elements(xml, "NextContinuationToken")?.pop()) {
        (true, Some(t)) if !t.is_empty() => Some(t),
        (true, _) => return Err(S3Error::Body("truncated without a token")),
        (false, _) => None,
    };
    Ok(ListPage { objects, next })
}

fn digits(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn at(days: i64, h: i64, m: i64, sec: i64) -> Option<i64> {
    if !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..61).contains(&sec) {
        return None;
    }
    days.checked_mul(DAY)?
        .checked_add(h.checked_mul(3600)?)?
        .checked_add(m.checked_mul(60)?)?
        .checked_add(sec.min(59))
}

/// S3's `LastModified`, `2026-12-23T21:34:17.000Z`, as seconds since 1970.
/// Fractions of a second are dropped; only `Z` is taken as a zone.
pub fn parse_iso8601(s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let time = time.split_once('.').map_or(time, |(t, frac)| {
        if frac.bytes().all(|b| b.is_ascii_digit()) {
            t
        } else {
            ""
        }
    });
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split(':').collect();
    match (d.as_slice(), t.as_slice()) {
        ([y, mo, da], [h, mi, se]) if y.len() == 4 && mo.len() == 2 && da.len() == 2 => {
            let days = days_from_civil(digits(y)?, digits(mo)?, digits(da)?)?;
            at(days, digits(h)?, digits(mi)?, digits(se)?)
        }
        _ => None,
    }
}

/// An HTTP `Date` header, `Wed, 23 Dec 2026 21:34:17 GMT` (RFC 9110's
/// IMF-fixdate, which every S3 store sends), as seconds since 1970.
pub fn parse_http_date(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = s.split(' ').collect();
    let [_, day, month, year, time, "GMT"] = parts.as_slice() else {
        return None;
    };
    let month = MONTHS.iter().position(|m| m == month)?;
    let month = i64::try_from(month).ok()?.checked_add(1)?;
    let t: Vec<&str> = time.split(':').collect();
    let [h, m, sec] = t.as_slice() else {
        return None;
    };
    let days = days_from_civil(digits(year)?, month, digits(day)?)?;
    at(days, digits(h)?, digits(m)?, digits(sec)?)
}

/// What a status and an error body mean: `Ok` for 2xx; otherwise the
/// status with S3's `<Code>`, if the body has one.
pub fn check_status(status: u16, body: &[u8]) -> Result<(), S3Error> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let code = std::str::from_utf8(
        body.get(..body.len().min(MAX_LIST_BODY))
            .unwrap_or_default(),
    )
    .ok()
    .and_then(|x| elements(x, "Code").ok())
    .and_then(|mut c| c.pop())
    .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric()));
    Err(S3Error::Status(status, code))
}

#[cfg(test)]
mod tests;
