//! Edge web gateway server and request dispatch engine (`nl-web`,
//! docs/components/web-gateway.md, ADR 0030, #548).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nl_web::certs::port80::{self, Answer as Port80Answer};
use nl_web::files;
use nl_web::headers;
use nl_web::host;
use nl_web::live::{self, Follower, View};
use nl_web::site::Site;
use nl_web_routes::{MatchedRoute, WebState};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;

use crate::calls::{CallLog, InMemoryCallLog, build_call_record, outcome_to_response};
use crate::http::{HttpRequest, HttpResponse, ParseError, read_request};
use crate::proxy;
use crate::session::{
    JwksVerifier, LOGIN_COOKIE, SessionError, SessionKey, authenticate, sign_in_redirect,
};
use crate::tls::CertStore;

/// Maximum time a client has to send its HTTP request head (10 s, `web-gateway.md`).
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent in-flight Wasm calls per open address before answering `503`.
pub const MAX_IN_FLIGHT_PER_HOST: usize = 256;
/// Maximum HTTP request body accepted by the parser before per-route caps are checked (64 MiB for VM uploads).
const PARSER_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Listener poll interval so `shutdown()` stops cleanly without blocking.
const ACCEPT_POLL: Duration = Duration::from_millis(25);

/// Aggregate per-host counters recorded by the gateway (ADR 0030: never holds
/// paths, queries, headers, or bodies).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostStats {
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub errors: u64,
}

/// Configuration for a [`Gateway`] instance.
pub struct GatewayConfig {
    pub state: Arc<RwLock<WebState>>,
    pub certs: Arc<CertStore>,
    pub call_log: Arc<dyn CallLog>,
    pub session_key: Option<SessionKey>,
    pub jwks: Option<JwksVerifier>,
    /// Optional `sign-in.<domain>` host used to redirect unauthenticated browsers (`302`).
    pub sign_in_host: Option<String>,
    /// Allow `http://<host>` `Origin` headers (used in local non-TLS tests).
    pub allow_http_origin: bool,
    /// Optional fixed clock override for deterministic tests (Unix seconds).
    pub clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            state: Arc::new(RwLock::new(WebState::new())),
            certs: Arc::new(CertStore::new()),
            call_log: InMemoryCallLog::new(),
            session_key: None,
            jwks: None,
            sign_in_host: None,
            allow_http_origin: false,
            clock: None,
        }
    }
}

type SharedView = Arc<RwLock<View>>;
type ViewMap = BTreeMap<(String, String), SharedView>;

/// Running edge gateway state shared across connection worker threads.
pub struct Gateway {
    state: Arc<RwLock<WebState>>,
    certs: Arc<CertStore>,
    call_log: Arc<dyn CallLog>,
    session_key: Option<SessionKey>,
    jwks: Option<JwksVerifier>,
    sign_in_host: Option<String>,
    allow_http_origin: bool,
    dev_mode: AtomicBool,
    clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    sites: RwLock<BTreeMap<String, Arc<Site>>>,
    views: RwLock<ViewMap>,
    vm_leases: RwLock<BTreeMap<(String, u16), SocketAddr>>,
    in_flight: Mutex<BTreeMap<String, Arc<AtomicUsize>>>,
    rate_windows: Mutex<BTreeMap<(String, String), (u64, u32)>>,
    stats: Mutex<BTreeMap<String, HostStats>>,
}

impl Gateway {
    /// Creates a new [`Gateway`] wrapped in an [`Arc`].
    pub fn new(config: GatewayConfig) -> Arc<Self> {
        Arc::new(Self {
            state: config.state,
            certs: config.certs,
            call_log: config.call_log,
            session_key: config.session_key,
            jwks: config.jwks,
            sign_in_host: config.sign_in_host,
            allow_http_origin: config.allow_http_origin,
            dev_mode: AtomicBool::new(false),
            clock: config.clock,
            sites: RwLock::new(BTreeMap::new()),
            views: RwLock::new(BTreeMap::new()),
            vm_leases: RwLock::new(BTreeMap::new()),
            in_flight: Mutex::new(BTreeMap::new()),
            rate_windows: Mutex::new(BTreeMap::new()),
            stats: Mutex::new(BTreeMap::new()),
        })
    }

    /// Enables or disables local plain-HTTP dev mode (`*.localhost`).
    ///
    /// In dev mode the gateway forwards `x-forwarded-proto: http` and preserves
    /// the `:port` on `Host`/`X-Forwarded-Host`, omits `Strict-Transport-Security`,
    /// and includes active hosts in 404 responses for local developer ergonomics.
    pub fn set_dev_mode(&self, enabled: bool) {
        self.dev_mode.store(enabled, Ordering::Relaxed);
    }

    /// Returns whether local plain-HTTP dev mode is enabled.
    pub fn is_dev_mode(&self) -> bool {
        self.dev_mode.load(Ordering::Relaxed)
    }

    /// Returns the shared route/binding state.
    pub fn state(&self) -> &Arc<RwLock<WebState>> {
        &self.state
    }

    /// Atomically replaces the active `/web/<host>` bindings in [`WebState`],
    /// preserving any existing certificate metadata for hosts that remain open.
    pub fn replace_state(&self, mut next: WebState) {
        if let Ok(mut guard) = self.state.write() {
            let prev_certs: Vec<(String, _)> = guard
                .list()
                .map(|b| (b.host.clone(), b.cert.clone()))
                .collect();
            for (host, cert) in prev_certs {
                next.set_cert_status(&host, cert);
            }
            *guard = next;
        }
    }

    /// Returns a sorted list of currently open host names.
    pub fn open_hosts(&self) -> Vec<String> {
        self.state
            .read()
            .map(|g| g.list().map(|b| b.host.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns the SNI certificate store.
    pub fn certs(&self) -> &Arc<CertStore> {
        &self.certs
    }

    /// Registers a verified static [`Site`] tar for `host` (zero log writes).
    pub fn set_site(&self, host: impl Into<String>, site: Site) {
        if let Ok(mut guard) = self.sites.write() {
            guard.insert(host.into(), Arc::new(site));
        }
    }

    /// Registers a live [`View`] for `(program, view)` (zero log writes).
    pub fn set_view(
        &self,
        program: impl Into<String>,
        view_name: impl Into<String>,
        view: Arc<RwLock<View>>,
    ) {
        if let Ok(mut guard) = self.views.write() {
            guard.insert((program.into(), view_name.into()), view);
        }
    }

    /// Registers a VM's leased backend `SocketAddr` for `(vm_name, port)` (W8).
    pub fn set_vm_lease(&self, vm_name: impl Into<String>, port: u16, addr: SocketAddr) {
        if let Ok(mut guard) = self.vm_leases.write() {
            guard.insert((vm_name.into(), port), addr);
        }
    }

    /// Atomically replaces the entire VM lease table (used during live route
    /// file reloads).
    pub fn replace_vm_leases(&self, leases: BTreeMap<(String, u16), SocketAddr>) {
        if let Ok(mut guard) = self.vm_leases.write() {
            *guard = leases;
        }
    }

    /// Returns a snapshot of the current VM lease table.
    pub fn vm_leases_snapshot(&self) -> BTreeMap<(String, u16), SocketAddr> {
        self.vm_leases.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns aggregate stats recorded for `host`.
    pub fn host_stats(&self, host: &str) -> HostStats {
        self.stats
            .lock()
            .ok()
            .and_then(|g| g.get(host).cloned())
            .unwrap_or_default()
    }

    fn now_secs(&self) -> u64 {
        if let Some(clock) = &self.clock {
            return clock();
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn now_micros(&self) -> u64 {
        if let Some(clock) = &self.clock {
            return clock().saturating_mul(1_000_000);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
    }

    /// Starts the port 80 HTTP listener (ACME HTTP-01 challenges + HTTPS 308
    /// redirects for open hosts + 404 for unknown hosts).
    pub fn spawn_http(self: &Arc<Self>, addr: SocketAddr) -> io::Result<GatewayHandle> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let gw = Arc::clone(self);
        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let gw_conn = Arc::clone(&gw);
                        let _ = thread::spawn(move || {
                            let _ = gw_conn.handle_port80_stream(stream);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL);
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(GatewayHandle {
            addr: local,
            stop,
            thread: Some(thread),
        })
    }

    /// Starts the HTTPS (rustls SNI) app listener.
    pub fn spawn_https(self: &Arc<Self>, addr: SocketAddr) -> io::Result<GatewayHandle> {
        let tls_cfg = self.certs.server_config().map_err(io::Error::other)?;
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let gw = Arc::clone(self);
        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let gw_conn = Arc::clone(&gw);
                        let cfg = Arc::clone(&tls_cfg);
                        let _ = thread::spawn(move || {
                            let _ = gw_conn.handle_https_stream(stream, peer.ip(), cfg);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL);
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(GatewayHandle {
            addr: local,
            stop,
            thread: Some(thread),
        })
    }

    /// Starts a plain-TCP app listener (useful for local loopback integration
    /// tests without TLS ceremony).
    pub fn spawn_plain_app(self: &Arc<Self>, addr: SocketAddr) -> io::Result<GatewayHandle> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let gw = Arc::clone(self);
        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        let gw_conn = Arc::clone(&gw);
                        let _ = thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(HEAD_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(HEAD_TIMEOUT));
                            let _ = gw_conn.serve_one_io(&mut stream, peer.ip());
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL);
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(GatewayHandle {
            addr: local,
            stop,
            thread: Some(thread),
        })
    }

    fn handle_port80_stream(&self, mut stream: TcpStream) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(HEAD_TIMEOUT))?;
        stream.set_write_timeout(Some(HEAD_TIMEOUT))?;
        let req = match read_request(&mut stream, 0) {
            Ok(req) => req,
            Err(ParseError::Eof) => return Ok(()),
            Err(ParseError::HeadersTooLarge) => {
                return HttpResponse::plain(431, b"Headers too large.\n").write_to(&mut stream);
            }
            Err(_) => {
                return HttpResponse::plain(400, b"Bad request.\n").write_to(&mut stream);
            }
        };
        let resp = self.dispatch_port80(&req);
        resp.write_to(&mut stream)
    }

    fn handle_https_stream(
        &self,
        stream: TcpStream,
        client_ip: IpAddr,
        tls_cfg: Arc<ServerConfig>,
    ) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(HEAD_TIMEOUT))?;
        stream.set_write_timeout(Some(HEAD_TIMEOUT))?;
        let conn = ServerConnection::new(tls_cfg).map_err(io::Error::other)?;
        let mut tls = StreamOwned::new(conn, stream);
        self.serve_one_io(&mut tls, client_ip)
    }

    fn serve_one_io<S: Read + Write>(&self, stream: &mut S, client_ip: IpAddr) -> io::Result<()> {
        let req = match read_request(&mut *stream, PARSER_MAX_BODY_BYTES) {
            Ok(req) => req,
            Err(ParseError::Eof) => return Ok(()),
            Err(ParseError::HeadersTooLarge) => {
                return HttpResponse::plain(431, b"Request headers too large.\n").write_to(stream);
            }
            Err(ParseError::PayloadTooLarge) => {
                return HttpResponse::plain(413, b"Request body too large.\n").write_to(stream);
            }
            Err(ParseError::BadRequest(why)) => {
                return HttpResponse::plain(400, format!("Bad request: {why}\n")).write_to(stream);
            }
            Err(ParseError::Io(_)) => return Ok(()),
        };
        let resp = self.dispatch(&req, client_ip);
        resp.write_to(stream)
    }

    /// Dispatches a port-80 request via `nl_web::certs::port80::answer`.
    pub fn dispatch_port80(&self, req: &HttpRequest) -> HttpResponse {
        let state = match self.state.read() {
            Ok(g) => g,
            Err(_) => return HttpResponse::plain(503, b"Gateway state unavailable.\n"),
        };
        let answer = port80::answer(
            req.header("host"),
            &req.target,
            |h| state.is_open(h),
            |tok| state.challenge(tok).map(str::to_owned),
        );
        match answer {
            Port80Answer::Challenge(auth) => HttpResponse {
                status: 200,
                headers: vec![
                    (
                        "content-type".to_owned(),
                        "application/octet-stream".to_owned(),
                    ),
                    ("cache-control".to_owned(), "no-store".to_owned()),
                ],
                body: auth.into_bytes(),
            },
            Port80Answer::Https(location) => HttpResponse {
                status: 308,
                headers: vec![
                    ("location".to_owned(), location),
                    ("cache-control".to_owned(), "no-store".to_owned()),
                ],
                body: Vec::new(),
            },
            Port80Answer::Nothing => HttpResponse::plain(404, b"Not found.\n"),
        }
    }

    /// Dispatches one parsed HTTP/1.1 request against the open `/web/<host>` bindings.
    pub fn dispatch(&self, req: &HttpRequest, client_ip: IpAddr) -> HttpResponse {
        let dev_mode = self.is_dev_mode();
        let Some(host_name) = req.header("host").and_then(host::asked) else {
            return HttpResponse::plain(400, b"Missing or invalid Host header.\n");
        };

        let (binding, sign_out_cutoff_map) = {
            let state = match self.state.read() {
                Ok(g) => g,
                Err(_) => return HttpResponse::plain(503, b"Gateway state unavailable.\n"),
            };
            let Some(binding) = state.get(&host_name).cloned() else {
                if dev_mode {
                    let hosts: Vec<String> = state.list().map(|b| b.host.clone()).collect();
                    let body = if hosts.is_empty() {
                        format!("No open address for {host_name}.\nNo routes are currently open.\n")
                    } else {
                        let list = hosts
                            .iter()
                            .map(|h| format!("  - http://{h}"))
                            .collect::<Vec<_>>()
                            .join("\n");
                        format!("No open address for {host_name}.\n\nActive routes:\n{list}\n")
                    };
                    return HttpResponse::plain(404, body);
                }
                return HttpResponse::plain(404, b"No open address for this host.\n");
            };
            let state_clone = state.clone();
            (binding, state_clone)
        };

        let now = self.now_secs();
        let cookies: Vec<&str> = req.headers_named("cookie").collect();
        let caller = match authenticate(
            &host_name,
            &req.method,
            &binding.spec.who,
            &cookies,
            req.header("authorization"),
            req.header("origin"),
            self.allow_http_origin,
            self.session_key.as_ref(),
            self.jwks.as_ref(),
            now,
            |p| sign_out_cutoff_map.sign_out_before(p),
        ) {
            Ok(caller) => caller,
            Err(SessionError::Forbidden(why)) => {
                self.record_stats(&host_name, req.body.len(), 0, true);
                return HttpResponse::plain(403, format!("Forbidden: {why}\n"));
            }
            Err(SessionError::CsrfOriginMismatch) => {
                self.record_stats(&host_name, req.body.len(), 0, true);
                return HttpResponse::plain(
                    403,
                    b"Forbidden: Origin header does not match this address.\n",
                );
            }
            Err(_) => {
                self.record_stats(&host_name, req.body.len(), 0, true);
                let wants_html = req
                    .header("accept")
                    .is_some_and(|a| a.contains("text/html"));
                if wants_html && let Some(sign_in) = &self.sign_in_host {
                    let location = sign_in_redirect(sign_in, &host_name, &req.target);
                    return HttpResponse::plain(302, b"Sign in required.\n")
                        .with_header("location", location)
                        .with_header(
                            "set-cookie",
                            format!(
                                "{LOGIN_COOKIE}=pending; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60"
                            ),
                        );
                }
                return HttpResponse::plain(401, b"Authentication required.\n")
                    .with_header("www-authenticate", format!("Bearer realm=\"{host_name}\""));
            }
        };

        // Per-person rate limit enforcement (T134).
        if !self.check_rate_limit(
            &host_name,
            &caller.principal,
            now,
            binding.spec.limits.per_person_s,
        ) {
            self.record_stats(&host_name, req.body.len(), 0, true);
            return HttpResponse::plain(429, b"Too many requests.\n")
                .with_header("retry-after", "1");
        }

        let (path, _query) = req.path_and_query();
        let resp = match binding.match_route(path) {
            MatchedRoute::Call(route) => {
                if req.body.len() > binding.spec.limits.max_body_bytes() {
                    HttpResponse::plain(413, b"Request body exceeds address limit.\n")
                } else if let Some(_guard) = self.acquire_in_flight(&host_name) {
                    let call =
                        build_call_record(&host_name, route, &caller, req, self.now_micros());
                    let outcome = self.call_log.publish_and_wait(&route.to, &call);
                    outcome_to_response(&call.id, outcome)
                } else {
                    HttpResponse::json(
                        503,
                        &json!({"detail": "too many requests waiting for this address"}),
                    )
                }
            }
            MatchedRoute::Live(route) => {
                if req.method != "GET" && req.method != "HEAD" {
                    HttpResponse::plain(405, b"Live views only accept GET or HEAD.\n")
                        .with_header("allow", "GET, HEAD")
                } else {
                    self.serve_live_view(&route.program, &route.view, req.method == "HEAD")
                }
            }
            MatchedRoute::Site(_) => self.serve_site(&host_name, req),
            MatchedRoute::Pages(pages) => {
                let full_vm = format!("{}-{}", binding.spec.app, pages.to);
                let upstream = self.vm_leases.read().ok().and_then(|g| {
                    g.get(&(full_vm.clone(), pages.port))
                        .or_else(|| g.get(&(pages.to.clone(), pages.port)))
                        .copied()
                });
                match upstream {
                    Some(addr) => match proxy::forward_to_vm_with_options(
                        addr,
                        &host_name,
                        client_ip,
                        req,
                        proxy::ProxyOptions { dev_http: dev_mode },
                    ) {
                        Ok(resp) => resp,
                        Err(_) if dev_mode => HttpResponse::plain(
                            502,
                            format!(
                                "VM backend {full_vm}:{} is unreachable (the app inside the VM may still be starting).\n",
                                pages.port
                            ),
                        )
                        .with_header("retry-after", "2"),
                        Err(_) => HttpResponse::plain(502, b"VM backend unreachable.\n"),
                    },
                    None if dev_mode => HttpResponse::plain(
                        503,
                        format!(
                            "VM backend {full_vm}:{} has no leased address yet (the VM may still be booting).\n",
                            pages.port
                        ),
                    )
                    .with_header("retry-after", "2"),
                    None => HttpResponse::plain(503, b"VM backend address not leased yet.\n"),
                }
            }
            MatchedRoute::None => HttpResponse::plain(404, b"Nothing matches this path.\n"),
        };

        let is_err = resp.status >= 500;
        self.record_stats(&host_name, req.body.len(), resp.body.len(), is_err);
        resp
    }

    fn serve_site(&self, host: &str, req: &HttpRequest) -> HttpResponse {
        let site = self.sites.read().ok().and_then(|g| g.get(host).cloned());
        let Some(site) = site else {
            return HttpResponse::plain(503, b"Site files not loaded yet.\n");
        };
        let answer = files::answer(&site, &req.method, &req.target, req.header("if-none-match"));
        HttpResponse {
            status: answer.status,
            headers: answer
                .headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            body: answer.body.to_vec(),
        }
    }

    fn serve_live_view(&self, program: &str, view_name: &str, head: bool) -> HttpResponse {
        let view = self
            .views
            .read()
            .ok()
            .and_then(|g| g.get(&(program.to_owned(), view_name.to_owned())).cloned());
        let Some(view) = view else {
            return HttpResponse::plain(503, b"Live view is not available.\n");
        };
        let body = if head {
            Vec::new()
        } else {
            let Ok(guard) = view.read() else {
                return HttpResponse::plain(503, b"Live view unavailable.\n");
            };
            let mut follower = Follower::new(&guard);
            let mut sse = String::new();
            while let Some(ev) = follower.next(&guard) {
                sse.push_str(&ev);
            }
            sse.into_bytes()
        };
        let mut hdrs: Vec<(String, String)> = headers::ALWAYS
            .into_iter()
            .chain([headers::POLICY])
            .chain(live::HEADERS)
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        hdrs.push(("x-ninelives-recorded".to_owned(), "false".to_owned()));
        HttpResponse {
            status: 200,
            headers: hdrs,
            body,
        }
    }

    fn check_rate_limit(&self, host: &str, principal: &str, now: u64, limit: u32) -> bool {
        let Ok(mut guard) = self.rate_windows.lock() else {
            return true;
        };
        let entry = guard
            .entry((host.to_owned(), principal.to_owned()))
            .or_insert((now, 0));
        if entry.0 != now {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= limit {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }

    fn acquire_in_flight(&self, host: &str) -> Option<InFlightGuard> {
        let counter = {
            let mut guard = self.in_flight.lock().ok()?;
            Arc::clone(
                guard
                    .entry(host.to_owned())
                    .or_insert_with(|| Arc::new(AtomicUsize::new(0))),
            )
        };
        let prev = counter.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_IN_FLIGHT_PER_HOST {
            counter.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(InFlightGuard { counter })
    }

    fn record_stats(&self, host: &str, bytes_in: usize, bytes_out: usize, is_err: bool) {
        if let Ok(mut guard) = self.stats.lock() {
            let entry = guard.entry(host.to_owned()).or_default();
            entry.requests = entry.requests.saturating_add(1);
            entry.bytes_in = entry
                .bytes_in
                .saturating_add(u64::try_from(bytes_in).unwrap_or(u64::MAX));
            entry.bytes_out = entry
                .bytes_out
                .saturating_add(u64::try_from(bytes_out).unwrap_or(u64::MAX));
            if is_err {
                entry.errors = entry.errors.saturating_add(1);
            }
        }
    }
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Handle to a running gateway TCP listener thread.
pub struct GatewayHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl GatewayHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals the listener thread to stop and waits for it to exit cleanly.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Convenience helper returning `127.0.0.1` for local tests.
pub fn loopback_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}
