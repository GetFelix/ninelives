//! Request specifications for `ninelives:web/open@1`, `ninelives:web/close@1`,
//! and `ninelives:web/sign-out@1` (docs/components/web-gateway.md, ADR 0030).

use std::fmt;

use serde_json::{Map, Value, json};

/// Admission request type to open or update a web address.
pub const OPEN: &str = "ninelives:web/open@1";
/// Admission request type to close an open web address.
pub const CLOSE: &str = "ninelives:web/close@1";
/// Record type that signs a person out across every edge gateway.
pub const SIGN_OUT: &str = "ninelives:web/sign-out@1";

/// Grant required on the host name to open a web address.
pub const WEB_OPEN_GRANT: &str = "web.open";
/// Grant required on the host name to close a web address.
pub const WEB_CLOSE_GRANT: &str = "web.close";
/// Grant required on the target app when opening or closing its web address.
pub const APP_UPDATE_GRANT: &str = "app.update";

/// Default maximum request body size in KiB for Wasm app calls (1 MiB).
pub const DEFAULT_BODY_KIB: u32 = 1024;
/// Maximum allowed request body size in KiB for Wasm app calls (4 MiB).
pub const MAX_BODY_KIB: u32 = 4096;
/// Default per-person requests-per-second rate limit.
pub const DEFAULT_PER_PERSON_S: u32 = 20;
/// Maximum call deadline in seconds.
pub const MAX_TIMEOUT_S: u32 = 30;
/// Maximum number of `calls` routes per open address.
pub const MAX_CALLS: usize = 64;
/// Maximum number of `live` routes per open address.
pub const MAX_LIVE: usize = 64;
/// Maximum number of groups listed in `who.groups`.
pub const MAX_GROUPS: usize = 64;
/// Maximum number of extra forwarded headers per call route.
pub const MAX_EXTRA_HEADERS: usize = 16;

/// Headers that must never be forwarded into a call record (invariant W4).
const FORBIDDEN_CALL_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "host",
];

/// Why a web address request body was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecError {
    pub detail: String,
}

impl SpecError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SpecError {}

/// Validates an app, program, or VM identifier: 1..=64 bytes of lowercase
/// ASCII letters, digits, and `-` (matching `felixd_core::names::validate_id`).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Who may use an open web address. There is no default (invariant W7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    /// Anyone on the web without signing in (`auth: "public"`).
    Anyone,
    /// Any person signed in through the cluster's OIDC identity provider.
    People,
    /// Signed-in people who belong to at least one of these groups.
    Groups(Vec<String>),
}

impl Who {
    /// Returns the authentication mode implied by this access policy.
    pub fn auth_mode(&self) -> AuthMode {
        match self {
            Who::Anyone => AuthMode::Public,
            Who::People | Who::Groups(_) => AuthMode::Oidc,
        }
    }

    /// Encodes `who` into its canonical JSON representation.
    pub fn to_value(&self) -> Value {
        match self {
            Who::Anyone => Value::String("anyone".to_owned()),
            Who::People => json!({"people": true}),
            Who::Groups(groups) => json!({"groups": groups}),
        }
    }
}

/// Authentication mode for a web address (`public` or `oidc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    Public,
    Oidc,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Public => "public",
            AuthMode::Oidc => "oidc",
        }
    }

    pub fn parse(text: &str) -> Result<Self, SpecError> {
        match text {
            "public" => Ok(AuthMode::Public),
            "oidc" => Ok(AuthMode::Oidc),
            other => Err(SpecError::new(format!(
                "unknown auth mode {other:?}: expected \"oidc\" or \"public\""
            ))),
        }
    }
}

/// TLS certificate acquisition mode for a web address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TlsMode {
    /// ACME HTTP-01 challenge answered on port 80 (`acme-http01`).
    #[default]
    AcmeHttp01,
    /// ACME DNS-01 challenge for names not reachable from the public internet (`acme-dns01`).
    AcmeDns01,
    /// Certificate and private key loaded from a local file on the edge machine (`cert-file`).
    CertFile,
}

impl TlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TlsMode::AcmeHttp01 => "acme-http01",
            TlsMode::AcmeDns01 => "acme-dns01",
            TlsMode::CertFile => "cert-file",
        }
    }

    pub fn parse(text: &str) -> Result<Self, SpecError> {
        match text {
            "acme-http01" => Ok(TlsMode::AcmeHttp01),
            "acme-dns01" => Ok(TlsMode::AcmeDns01),
            "cert-file" => Ok(TlsMode::CertFile),
            other => Err(SpecError::new(format!(
                "unknown tls mode {other:?}: expected \"acme-http01\", \"acme-dns01\", or \"cert-file\""
            ))),
        }
    }
}

/// A path prefix routed to a Wasm workload's input stream as a recorded call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRoute {
    pub path: String,
    pub to: String,
    pub what: String,
    pub timeout_s: Option<u32>,
    pub headers: Vec<String>,
}

impl CallRoute {
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("path".to_owned(), Value::String(self.path.clone()));
        map.insert("to".to_owned(), Value::String(self.to.clone()));
        map.insert("what".to_owned(), Value::String(self.what.clone()));
        if let Some(timeout_s) = self.timeout_s {
            map.insert("timeout_s".to_owned(), Value::from(timeout_s));
        }
        if !self.headers.is_empty() {
            map.insert(
                "headers".to_owned(),
                Value::Array(
                    self.headers
                        .iter()
                        .map(|h| Value::String(h.clone()))
                        .collect(),
                ),
            );
        }
        Value::Object(map)
    }
}

/// A path prefix serving a program's live view as server-sent events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveRoute {
    pub path: String,
    pub program: String,
    pub view: String,
}

impl LiveRoute {
    pub fn to_value(&self) -> Value {
        json!({
            "path": self.path,
            "program": self.program,
            "view": self.view,
        })
    }
}

/// A VM and port served by reverse-proxy pass-through (ADR 0030).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagesTarget {
    pub to: String,
    pub port: u16,
}

impl PagesTarget {
    pub fn to_value(&self) -> Value {
        json!({
            "to": self.to,
            "port": self.port,
        })
    }
}

/// Per-address rate and body limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub per_person_s: u32,
    pub body_kib: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_person_s: DEFAULT_PER_PERSON_S,
            body_kib: DEFAULT_BODY_KIB,
        }
    }
}

impl Limits {
    pub fn max_body_bytes(self) -> usize {
        usize::try_from(self.body_kib)
            .unwrap_or(usize::MAX)
            .saturating_mul(1024)
    }

    pub fn to_value(self) -> Value {
        json!({
            "per_person_s": self.per_person_s,
            "body_kib": self.body_kib,
        })
    }
}

/// What sits behind an open web address: either an app on the log (`site`,
/// `calls`, `live`) or web software in a VM (`pages`, ADR 0030).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    App {
        site: Option<String>,
        calls: Vec<CallRoute>,
        live: Vec<LiveRoute>,
    },
    Pages(PagesTarget),
}

/// Validated body of `ninelives:web/open@1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSpec {
    pub app: String,
    pub target: Target,
    pub who: Who,
    pub auth: AuthMode,
    pub tls: TlsMode,
    pub cert_file: Option<String>,
    /// True for apps on the log (ADR 0027); MUST be explicitly `false` for VM
    /// passthrough (`pages`, ADR 0030).
    pub recorded: bool,
    pub limits: Limits,
}

impl OpenSpec {
    /// Parses and validates a `ninelives:web/open@1` body.
    pub fn parse(body: &Value) -> Result<Self, SpecError> {
        let obj = body
            .as_object()
            .ok_or_else(|| SpecError::new("web/open body must be a JSON object"))?;
        check_unknown_fields(
            obj,
            &[
                "app",
                "site",
                "calls",
                "live",
                "pages",
                "who",
                "auth",
                "tls",
                "cert_file",
                "recorded",
                "limits",
            ],
            "web/open",
        )?;

        let app = obj
            .get("app")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("web/open requires \"app\" (string)"))?;
        if !valid_id(app) || app.len() > 48 {
            return Err(SpecError::new(
                "\"app\" must be 1 to 48 characters of a-z, 0-9 and '-'",
            ));
        }

        let who_val = obj.get("who").ok_or_else(|| {
            SpecError::new(
                "web/open requires \"who\" (\"anyone\", {\"people\": true}, or {\"groups\": [...]}); \
                 there is no default (W7)",
            )
        })?;
        let who = parse_who(who_val)?;

        let auth = match obj.get("auth") {
            None => who.auth_mode(),
            Some(v) => {
                let raw = v
                    .as_str()
                    .ok_or_else(|| SpecError::new("\"auth\" must be \"oidc\" or \"public\""))?;
                let parsed = AuthMode::parse(raw)?;
                if parsed != who.auth_mode() {
                    return Err(SpecError::new(format!(
                        "\"auth\": {:?} conflicts with \"who\" (expected {:?})",
                        parsed.as_str(),
                        who.auth_mode().as_str()
                    )));
                }
                parsed
            }
        };

        let tls = match obj.get("tls") {
            None => TlsMode::AcmeHttp01,
            Some(v) => {
                let raw = v
                    .as_str()
                    .ok_or_else(|| SpecError::new("\"tls\" must be a string"))?;
                TlsMode::parse(raw)?
            }
        };

        let cert_file = match obj.get("cert_file") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let path = v
                    .as_str()
                    .ok_or_else(|| SpecError::new("\"cert_file\" must be a string path"))?;
                validate_cert_file(path)?;
                Some(path.to_owned())
            }
        };
        if tls == TlsMode::CertFile && cert_file.is_none() {
            return Err(SpecError::new(
                "\"tls\": \"cert-file\" requires \"cert_file\" naming the local PEM path",
            ));
        }
        if tls != TlsMode::CertFile && cert_file.is_some() {
            return Err(SpecError::new(
                "\"cert_file\" is only allowed with \"tls\": \"cert-file\"",
            ));
        }

        let has_pages = obj.contains_key("pages") && !matches!(obj.get("pages"), Some(Value::Null));
        let has_site = obj.contains_key("site") && !matches!(obj.get("site"), Some(Value::Null));
        let has_calls = obj.contains_key("calls") && !matches!(obj.get("calls"), Some(Value::Null));
        let has_live = obj.contains_key("live") && !matches!(obj.get("live"), Some(Value::Null));

        let (target, recorded) = if has_pages {
            if has_site || has_calls || has_live {
                return Err(SpecError::new(
                    "\"pages\" (VM pass-through) cannot be combined with \"site\", \"calls\", or \"live\"",
                ));
            }
            let pages = parse_pages(
                obj.get("pages")
                    .ok_or_else(|| SpecError::new("missing \"pages\""))?,
            )?;
            // ADR 0030: VM passthrough requests are not recorded; callers must
            // acknowledge this explicitly with `"recorded": false`.
            match obj.get("recorded").and_then(Value::as_bool) {
                Some(false) => {}
                Some(true) => {
                    return Err(SpecError::new(
                        "VM pass-through (\"pages\") does not record requests on the log \
                         (ADR 0030); set \"recorded\": false",
                    ));
                }
                None => {
                    return Err(SpecError::new(
                        "VM pass-through (\"pages\") requires explicit \"recorded\": false to \
                         acknowledge that requests are not recorded on the log (ADR 0030)",
                    ));
                }
            }
            (Target::Pages(pages), false)
        } else {
            let site = match obj.get("site") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let s = v
                        .as_str()
                        .ok_or_else(|| SpecError::new("\"site\" must be \"sha256:<64 hex>\""))?;
                    validate_sha256_ref(s)?;
                    Some(s.to_owned())
                }
            };
            let calls = match obj.get("calls") {
                None | Some(Value::Null) => Vec::new(),
                Some(v) => parse_calls(v)?,
            };
            let live = match obj.get("live") {
                None | Some(Value::Null) => Vec::new(),
                Some(v) => parse_live(v)?,
            };
            if site.is_none() && calls.is_empty() && live.is_empty() {
                return Err(SpecError::new(
                    "web/open must name at least one of \"site\", \"calls\", \"live\", or \"pages\"",
                ));
            }
            // ADR 0027 / 0030: Wasm apps on the log are always recorded.
            if obj.get("recorded").and_then(Value::as_bool) == Some(false) {
                return Err(SpecError::new(
                    "\"recorded\": false is only valid for VM pass-through (\"pages\"), \
                     never for Wasm apps (ADR 0027, ADR 0030)",
                ));
            }
            if let Some(v) = obj.get("recorded")
                && !v.is_boolean()
            {
                return Err(SpecError::new("\"recorded\" must be a boolean"));
            }
            (Target::App { site, calls, live }, true)
        };

        let limits = match obj.get("limits") {
            None | Some(Value::Null) => Limits::default(),
            Some(v) => parse_limits(v)?,
        };

        Ok(OpenSpec {
            app: app.to_owned(),
            target,
            who,
            auth,
            tls,
            cert_file,
            recorded,
            limits,
        })
    }

    /// Serializes this validated spec to its canonical JSON representation.
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("app".to_owned(), Value::String(self.app.clone()));
        match &self.target {
            Target::App { site, calls, live } => {
                if let Some(site) = site {
                    map.insert("site".to_owned(), Value::String(site.clone()));
                }
                if !calls.is_empty() {
                    map.insert(
                        "calls".to_owned(),
                        Value::Array(calls.iter().map(CallRoute::to_value).collect()),
                    );
                }
                if !live.is_empty() {
                    map.insert(
                        "live".to_owned(),
                        Value::Array(live.iter().map(LiveRoute::to_value).collect()),
                    );
                }
            }
            Target::Pages(pages) => {
                map.insert("pages".to_owned(), pages.to_value());
            }
        }
        map.insert("who".to_owned(), self.who.to_value());
        map.insert(
            "auth".to_owned(),
            Value::String(self.auth.as_str().to_owned()),
        );
        map.insert(
            "tls".to_owned(),
            Value::String(self.tls.as_str().to_owned()),
        );
        if let Some(cert_file) = &self.cert_file {
            map.insert("cert_file".to_owned(), Value::String(cert_file.clone()));
        }
        map.insert("recorded".to_owned(), Value::Bool(self.recorded));
        map.insert("limits".to_owned(), self.limits.to_value());
        Value::Object(map)
    }
}

/// Validated body of `ninelives:web/close@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloseSpec {
    pub reason: Option<String>,
}

impl CloseSpec {
    pub fn parse(body: &Value) -> Result<Self, SpecError> {
        let obj = body
            .as_object()
            .ok_or_else(|| SpecError::new("web/close body must be a JSON object"))?;
        check_unknown_fields(obj, &["reason"], "web/close")?;
        let reason = match obj.get("reason") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| SpecError::new("\"reason\" must be a string"))?;
                if s.len() > 256 || s.chars().any(char::is_control) {
                    return Err(SpecError::new(
                        "\"reason\" must be at most 256 printable characters",
                    ));
                }
                Some(s.to_owned())
            }
        };
        Ok(CloseSpec { reason })
    }

    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        if let Some(reason) = &self.reason {
            map.insert("reason".to_owned(), Value::String(reason.clone()));
        }
        Value::Object(map)
    }
}

/// Validated body of `ninelives:web/sign-out@1` (global sign-out watermark).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignOutSpec {
    pub person: String,
    /// Unix timestamp in seconds; every session issued at or before `at` is rejected.
    pub at: u64,
}

impl SignOutSpec {
    pub fn parse(body: &Value) -> Result<Self, SpecError> {
        let obj = body
            .as_object()
            .ok_or_else(|| SpecError::new("web/sign-out body must be a JSON object"))?;
        check_unknown_fields(obj, &["person", "at"], "web/sign-out")?;
        let person = obj
            .get("person")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("web/sign-out requires \"person\" (string)"))?;
        if person.is_empty() || person.len() > 256 || person.chars().any(char::is_control) {
            return Err(SpecError::new(
                "\"person\" must be 1 to 256 printable characters",
            ));
        }
        let at = obj
            .get("at")
            .and_then(Value::as_u64)
            .ok_or_else(|| SpecError::new("web/sign-out requires \"at\" (unix seconds)"))?;
        Ok(SignOutSpec {
            person: person.to_owned(),
            at,
        })
    }
}

fn check_unknown_fields(
    obj: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), SpecError> {
    if let Some(key) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(SpecError::new(format!("{what} has unknown field {key:?}")));
    }
    Ok(())
}

fn parse_who(val: &Value) -> Result<Who, SpecError> {
    if let Some(s) = val.as_str() {
        if s == "anyone" {
            return Ok(Who::Anyone);
        }
        return Err(SpecError::new(format!(
            "\"who\" string must be \"anyone\", not {s:?}"
        )));
    }
    let obj = val.as_object().ok_or_else(|| {
        SpecError::new("\"who\" must be \"anyone\", {\"people\": true}, or {\"groups\": [...]}")
    })?;
    check_unknown_fields(obj, &["people", "groups"], "who")?;
    let has_people = obj.contains_key("people");
    let has_groups = obj.contains_key("groups");
    match (has_people, has_groups) {
        (true, false) => {
            if obj.get("people").and_then(Value::as_bool) != Some(true) {
                return Err(SpecError::new("\"who.people\" must be true"));
            }
            Ok(Who::People)
        }
        (false, true) => {
            let arr = obj
                .get("groups")
                .and_then(Value::as_array)
                .ok_or_else(|| SpecError::new("\"who.groups\" must be an array of strings"))?;
            if arr.is_empty() || arr.len() > MAX_GROUPS {
                return Err(SpecError::new(format!(
                    "\"who.groups\" must have 1 to {MAX_GROUPS} groups"
                )));
            }
            let mut groups = Vec::with_capacity(arr.len());
            for item in arr {
                let g = item.as_str().ok_or_else(|| {
                    SpecError::new("each entry of \"who.groups\" must be a string")
                })?;
                if g.is_empty() || g.len() > 128 || g.chars().any(char::is_control) {
                    return Err(SpecError::new(
                        "each group name must be 1 to 128 printable characters",
                    ));
                }
                if !groups.iter().any(|existing| existing == g) {
                    groups.push(g.to_owned());
                }
            }
            Ok(Who::Groups(groups))
        }
        _ => Err(SpecError::new(
            "\"who\" object must have exactly one of \"people\": true or \"groups\": [...]",
        )),
    }
}

fn parse_pages(val: &Value) -> Result<PagesTarget, SpecError> {
    let obj = val.as_object().ok_or_else(|| {
        SpecError::new("\"pages\" must be {\"to\": \"<vm>\", \"port\": <1..65535>}")
    })?;
    check_unknown_fields(obj, &["to", "port"], "pages")?;
    let to = obj
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(|| SpecError::new("\"pages.to\" must be a VM name"))?;
    if !valid_id(to) {
        return Err(SpecError::new(
            "\"pages.to\" must be 1 to 64 characters of a-z, 0-9 and '-'",
        ));
    }
    let port_u64 = obj
        .get("port")
        .and_then(Value::as_u64)
        .ok_or_else(|| SpecError::new("\"pages.port\" must be a TCP port 1..=65535"))?;
    let port = u16::try_from(port_u64)
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| SpecError::new("\"pages.port\" must be 1..=65535"))?;
    Ok(PagesTarget {
        to: to.to_owned(),
        port,
    })
}

fn parse_calls(val: &Value) -> Result<Vec<CallRoute>, SpecError> {
    let arr = val
        .as_array()
        .ok_or_else(|| SpecError::new("\"calls\" must be an array"))?;
    if arr.len() > MAX_CALLS {
        return Err(SpecError::new(format!(
            "\"calls\" may have at most {MAX_CALLS} routes"
        )));
    }
    let mut routes = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item
            .as_object()
            .ok_or_else(|| SpecError::new("each \"calls\" route must be an object"))?;
        check_unknown_fields(
            obj,
            &["path", "to", "what", "timeout_s", "headers"],
            "calls",
        )?;
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("\"calls[].path\" must be a string"))?;
        validate_route_path(path)?;
        if routes.iter().any(|r: &CallRoute| r.path == path) {
            return Err(SpecError::new(format!("duplicate call path {path:?}")));
        }
        let to = obj
            .get("to")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("\"calls[].to\" must be a program name"))?;
        if !valid_id(to) {
            return Err(SpecError::new(
                "\"calls[].to\" must be 1 to 64 characters of a-z, 0-9 and '-'",
            ));
        }
        let what = obj
            .get("what")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("\"calls[].what\" must be a call type string"))?;
        if what.is_empty() || what.len() > 128 || what.chars().any(char::is_control) {
            return Err(SpecError::new(
                "\"calls[].what\" must be 1 to 128 printable characters",
            ));
        }
        let timeout_s = match obj.get("timeout_s") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let raw = v.as_u64().ok_or_else(|| {
                    SpecError::new("\"calls[].timeout_s\" must be an integer 1..=30")
                })?;
                let secs = u32::try_from(raw)
                    .ok()
                    .filter(|&s| (1..=MAX_TIMEOUT_S).contains(&s))
                    .ok_or_else(|| {
                        SpecError::new(format!("\"calls[].timeout_s\" must be 1..={MAX_TIMEOUT_S}"))
                    })?;
                Some(secs)
            }
        };
        let headers = match obj.get("headers") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => parse_extra_headers(v)?,
        };
        routes.push(CallRoute {
            path: path.to_owned(),
            to: to.to_owned(),
            what: what.to_owned(),
            timeout_s,
            headers,
        });
    }
    Ok(routes)
}

fn parse_extra_headers(val: &Value) -> Result<Vec<String>, SpecError> {
    let arr = val
        .as_array()
        .ok_or_else(|| SpecError::new("\"calls[].headers\" must be an array of header names"))?;
    if arr.len() > MAX_EXTRA_HEADERS {
        return Err(SpecError::new(format!(
            "\"calls[].headers\" may list at most {MAX_EXTRA_HEADERS} headers"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item
            .as_str()
            .ok_or_else(|| SpecError::new("each header name must be a string"))?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SpecError::new(format!(
                "header name {name:?} must be lowercase ASCII letters, digits, or '-'"
            )));
        }
        if FORBIDDEN_CALL_HEADERS.contains(&name) {
            return Err(SpecError::new(format!(
                "header {name:?} may never be forwarded into a call record (W4)"
            )));
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

fn parse_live(val: &Value) -> Result<Vec<LiveRoute>, SpecError> {
    let arr = val
        .as_array()
        .ok_or_else(|| SpecError::new("\"live\" must be an array"))?;
    if arr.len() > MAX_LIVE {
        return Err(SpecError::new(format!(
            "\"live\" may have at most {MAX_LIVE} routes"
        )));
    }
    let mut routes = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item
            .as_object()
            .ok_or_else(|| SpecError::new("each \"live\" route must be an object"))?;
        check_unknown_fields(obj, &["path", "program", "view"], "live")?;
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("\"live[].path\" must be a string"))?;
        validate_route_path(path)?;
        if routes.iter().any(|r: &LiveRoute| r.path == path) {
            return Err(SpecError::new(format!("duplicate live path {path:?}")));
        }
        let program = obj
            .get("program")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("\"live[].program\" must be a program name"))?;
        if !valid_id(program) {
            return Err(SpecError::new(
                "\"live[].program\" must be 1 to 64 characters of a-z, 0-9 and '-'",
            ));
        }
        let view = obj
            .get("view")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::new("\"live[].view\" must be a view name"))?;
        if !valid_id(view) {
            return Err(SpecError::new(
                "\"live[].view\" must be 1 to 64 characters of a-z, 0-9 and '-'",
            ));
        }
        routes.push(LiveRoute {
            path: path.to_owned(),
            program: program.to_owned(),
            view: view.to_owned(),
        });
    }
    Ok(routes)
}

fn parse_limits(val: &Value) -> Result<Limits, SpecError> {
    let obj = val
        .as_object()
        .ok_or_else(|| SpecError::new("\"limits\" must be an object"))?;
    check_unknown_fields(obj, &["per_person_s", "body_kib"], "limits")?;
    let mut limits = Limits::default();
    if let Some(v) = obj.get("per_person_s") {
        let raw = v
            .as_u64()
            .ok_or_else(|| SpecError::new("\"limits.per_person_s\" must be a positive integer"))?;
        limits.per_person_s = u32::try_from(raw)
            .ok()
            .filter(|&n| (1..=10_000).contains(&n))
            .ok_or_else(|| SpecError::new("\"limits.per_person_s\" must be 1..=10000"))?;
    }
    if let Some(v) = obj.get("body_kib") {
        let raw = v
            .as_u64()
            .ok_or_else(|| SpecError::new("\"limits.body_kib\" must be an integer"))?;
        limits.body_kib = u32::try_from(raw)
            .ok()
            .filter(|&n| (1..=MAX_BODY_KIB).contains(&n))
            .ok_or_else(|| {
                SpecError::new(format!("\"limits.body_kib\" must be 1..={MAX_BODY_KIB}"))
            })?;
    }
    Ok(limits)
}

fn validate_route_path(path: &str) -> Result<(), SpecError> {
    if !path.starts_with('/')
        || path.len() > 256
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(SpecError::new(format!(
            "route path {path:?} must start with '/' and contain no query, control, or '..' segments"
        )));
    }
    Ok(())
}

fn validate_sha256_ref(s: &str) -> Result<(), SpecError> {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return Err(SpecError::new(
            "\"site\" must be \"sha256:<64 lowercase hex characters>\"",
        ));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(SpecError::new(
            "\"site\" must be \"sha256:<64 lowercase hex characters>\"",
        ));
    }
    Ok(())
}

fn validate_cert_file(path: &str) -> Result<(), SpecError> {
    if path.is_empty()
        || path.len() > 256
        || path.chars().any(char::is_control)
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(SpecError::new(
            "\"cert_file\" must be a non-empty path with no '..' or control characters",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    #[test]
    fn parses_app_open_spec() {
        let body = json!({
            "app": "receipts",
            "site": hash(),
            "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
            "live": [{"path": "/live/totals", "program": "desk", "view": "totals"}],
            "who": {"groups": ["accounting"]},
            "limits": {"per_person_s": 20, "body_kib": 1024}
        });
        let spec = OpenSpec::parse(&body).unwrap();
        assert_eq!(spec.app, "receipts");
        assert_eq!(spec.auth, AuthMode::Oidc);
        assert_eq!(spec.tls, TlsMode::AcmeHttp01);
        assert!(spec.recorded);
        // Round-trip through canonical JSON
        assert_eq!(OpenSpec::parse(&spec.to_value()).unwrap(), spec);
    }

    #[test]
    fn requires_explicit_who_w7() {
        let body = json!({
            "app": "receipts",
            "site": hash()
        });
        assert!(OpenSpec::parse(&body).is_err());
    }

    #[test]
    fn enforces_adr_0030_recorded_false_for_vm_pages() {
        // Missing recorded: false -> refused
        let missing = json!({
            "app": "cloud",
            "pages": {"to": "nextcloud", "port": 80},
            "who": {"people": true}
        });
        assert!(OpenSpec::parse(&missing).is_err());

        // recorded: true on pages -> refused
        let wrong = json!({
            "app": "cloud",
            "pages": {"to": "nextcloud", "port": 80},
            "who": {"people": true},
            "recorded": true
        });
        assert!(OpenSpec::parse(&wrong).is_err());

        // recorded: false on pages -> accepted
        let ok = json!({
            "app": "cloud",
            "pages": {"to": "nextcloud", "port": 80},
            "who": {"people": true},
            "recorded": false
        });
        let parsed = OpenSpec::parse(&ok).unwrap();
        assert!(!parsed.recorded);
        assert_eq!(parsed.auth, AuthMode::Oidc);

        // recorded: false on Wasm app -> refused
        let wasm_unrecorded = json!({
            "app": "receipts",
            "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
            "who": "anyone",
            "recorded": false
        });
        assert!(OpenSpec::parse(&wasm_unrecorded).is_err());
    }

    #[test]
    fn validates_auth_and_tls_modes() {
        let conflict = json!({
            "app": "receipts",
            "site": hash(),
            "who": "anyone",
            "auth": "oidc"
        });
        assert!(OpenSpec::parse(&conflict).is_err());

        let cert_missing = json!({
            "app": "receipts",
            "site": hash(),
            "who": "anyone",
            "tls": "cert-file"
        });
        assert!(OpenSpec::parse(&cert_missing).is_err());

        let cert_ok = json!({
            "app": "receipts",
            "site": hash(),
            "who": "anyone",
            "auth": "public",
            "tls": "cert-file",
            "cert_file": "/etc/nl-web/receipts.example.org.pem"
        });
        let parsed = OpenSpec::parse(&cert_ok).unwrap();
        assert_eq!(parsed.tls, TlsMode::CertFile);
        assert_eq!(parsed.auth, AuthMode::Public);
    }

    #[test]
    fn forbids_secret_headers_in_call_routes_w4() {
        for forbidden in ["cookie", "authorization", "x-forwarded-for", "host"] {
            let body = json!({
                "app": "receipts",
                "calls": [{
                    "path": "/api/",
                    "to": "desk",
                    "what": "receipts:desk/web@1",
                    "headers": [forbidden]
                }],
                "who": "anyone"
            });
            assert!(
                OpenSpec::parse(&body).is_err(),
                "expected refusal for header {forbidden}"
            );
        }
    }
}
