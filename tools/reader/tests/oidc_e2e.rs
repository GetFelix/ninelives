//! End-to-end integration tests for OIDC PKCE (S256) sign-in -> loopback
//! callback -> authorization code exchange -> Felix control-plane token
//! exchange -> live group-scoped RBAC reads (#338).

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ninelives_reader::access::{
    AccessError, ControlPlaneConfig, RbacGrouping, RbacPolicy, read_rbac,
};
use ninelives_reader::conn;
use ninelives_reader::oidc::{
    LoopbackListener, OidcConfig, PkceChallenge, build_authorize_url, compute_s256_challenge,
    discover, exchange_code, sign_in_blocking, write_private_token,
};
use zeroize::Zeroizing;

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn make_jwt(payload: &serde_json::Value) -> String {
    let header = b64url(br#"{"alg":"ES256","typ":"JWT","kid":"mock-k1"}"#);
    let body = b64url(payload.to_string().as_bytes());
    let sig = b64url(b"mock-signature");
    format!("{header}.{body}.{sig}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn decode_query_or_form(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(pct_decode(k), pct_decode(v));
    }
    out
}

fn pct_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes.get(i) {
            Some(b'+') => {
                out.push(b' ');
                i = i.saturating_add(1);
            }
            Some(b'%') => {
                let hex = |b: u8| match b {
                    b'0'..=b'9' => Some(b.saturating_sub(b'0')),
                    b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
                    b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
                    _ => None,
                };
                let hi = bytes.get(i.saturating_add(1)).and_then(|&b| hex(b));
                let lo = bytes.get(i.saturating_add(2)).and_then(|&b| hex(b));
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h << 4) | l);
                    i = i.saturating_add(3);
                } else {
                    out.push(b'%');
                    i = i.saturating_add(1);
                }
            }
            Some(&b) => {
                out.push(b);
                i = i.saturating_add(1);
            }
            None => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct HttpReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_req(stream: &mut TcpStream) -> Option<HttpReq> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            break;
        }
    }
    let head = std::str::from_utf8(buf.get(..head_end)?).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = head_end.saturating_add(4);
    let mut body = buf.get(body_start..).unwrap_or_default().to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            body.extend_from_slice(slice);
        }
    }
    body.truncate(content_len);
    Some(HttpReq {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_resp(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Stored authorization code state inside the in-process mock OIDC IdP.
#[derive(Clone)]
struct IssuedCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    nonce: String,
}

#[derive(Clone)]
struct MockUser {
    sub: String,
    email: String,
    name: String,
    groups: Vec<String>,
    override_nonce: Option<String>,
}

struct MockIdp {
    issuer: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MockIdp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl MockIdp {
    fn start(user: MockUser) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let issuer = format!("http://127.0.0.1:{}", addr.port());
        let issuer_clone = issuer.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let codes: Arc<Mutex<HashMap<String, IssuedCode>>> = Arc::new(Mutex::new(HashMap::new()));
        let handle = std::thread::spawn(move || {
            let mut seq = 0u64;
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let Some(req) = read_http_req(&mut stream) else {
                            continue;
                        };
                        let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
                        match (req.method.as_str(), path) {
                            ("GET", "/.well-known/openid-configuration") => {
                                let doc = serde_json::json!({
                                    "issuer": issuer_clone,
                                    "authorization_endpoint": format!("{issuer_clone}/authorize"),
                                    "token_endpoint": format!("{issuer_clone}/token"),
                                    "jwks_uri": format!("{issuer_clone}/jwks.json"),
                                });
                                write_http_resp(
                                    &mut stream,
                                    200,
                                    "application/json",
                                    doc.to_string().as_bytes(),
                                );
                            }
                            ("GET", "/authorize") => {
                                let params = decode_query_or_form(query);
                                let method_ok = params
                                    .get("code_challenge_method")
                                    .is_some_and(|m| m == "S256");
                                let (
                                    Some(client_id),
                                    Some(redirect_uri),
                                    Some(challenge),
                                    Some(state),
                                    Some(nonce),
                                ) = (
                                    params.get("client_id"),
                                    params.get("redirect_uri"),
                                    params.get("code_challenge"),
                                    params.get("state"),
                                    params.get("nonce"),
                                )
                                else {
                                    write_http_resp(
                                        &mut stream,
                                        400,
                                        "text/plain",
                                        b"missing authorize params",
                                    );
                                    continue;
                                };
                                if !method_ok {
                                    write_http_resp(
                                        &mut stream,
                                        400,
                                        "text/plain",
                                        b"PKCE S256 required",
                                    );
                                    continue;
                                }
                                seq = seq.saturating_add(1);
                                let code = format!("authcode-{seq}");
                                if let Ok(mut guard) = codes.lock() {
                                    guard.insert(
                                        code.clone(),
                                        IssuedCode {
                                            client_id: client_id.clone(),
                                            redirect_uri: redirect_uri.clone(),
                                            code_challenge: challenge.clone(),
                                            nonce: nonce.clone(),
                                        },
                                    );
                                }
                                let location = format!("{redirect_uri}?code={code}&state={state}");
                                let resp = format!(
                                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                let _ = stream.flush();
                            }
                            ("POST", "/token") => {
                                let form_str = String::from_utf8_lossy(&req.body);
                                let form = decode_query_or_form(&form_str);
                                let code = form.get("code").cloned().unwrap_or_default();
                                let verifier =
                                    form.get("code_verifier").cloned().unwrap_or_default();
                                let client_id = form.get("client_id").cloned().unwrap_or_default();
                                let redirect_uri =
                                    form.get("redirect_uri").cloned().unwrap_or_default();
                                let stored = codes.lock().ok().and_then(|mut g| g.remove(&code));
                                let Some(stored) = stored else {
                                    write_http_resp(
                                        &mut stream,
                                        400,
                                        "application/json",
                                        br#"{"error":"invalid_grant","error_description":"unknown code"}"#,
                                    );
                                    continue;
                                };
                                let computed = compute_s256_challenge(&verifier);
                                if stored.code_challenge != computed
                                    || stored.client_id != client_id
                                    || stored.redirect_uri != redirect_uri
                                {
                                    write_http_resp(
                                        &mut stream,
                                        400,
                                        "application/json",
                                        br#"{"error":"invalid_grant","error_description":"PKCE code_verifier mismatch"}"#,
                                    );
                                    continue;
                                }
                                let nonce = user.override_nonce.clone().unwrap_or(stored.nonce);
                                let id_token = make_jwt(&serde_json::json!({
                                    "iss": issuer_clone,
                                    "sub": user.sub,
                                    "aud": client_id,
                                    "nonce": nonce,
                                    "exp": now_secs().saturating_add(3600),
                                    "email": user.email,
                                    "name": user.name,
                                    "groups": user.groups,
                                }));
                                let body = serde_json::json!({
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "id_token": id_token,
                                    "access_token": "idp-access-ephemeral"
                                });
                                write_http_resp(
                                    &mut stream,
                                    200,
                                    "application/json",
                                    body.to_string().as_bytes(),
                                );
                            }
                            _ => {
                                write_http_resp(&mut stream, 404, "text/plain", b"not found");
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            issuer,
            stop,
            handle: Some(handle),
        })
    }
}

struct MockControlPlane {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MockControlPlane {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl MockControlPlane {
    fn start(
        tenant: String,
        policies: Vec<RbacPolicy>,
        groupings: Vec<RbacGrouping>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let exchange_path = format!("/v1/tenants/{tenant}/token/exchange");
            let policies_path = format!("/v1/tenants/{tenant}/rbac/policies");
            let groupings_path = format!("/v1/tenants/{tenant}/rbac/groupings");
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let Some(req) = read_http_req(&mut stream) else {
                            continue;
                        };
                        let bearer = req
                            .headers
                            .get("authorization")
                            .and_then(|v| v.strip_prefix("Bearer "))
                            .unwrap_or_default();
                        let Some(claims) = ninelives_reader::access::TokenClaims::parse(bearer)
                        else {
                            write_http_resp(
                                &mut stream,
                                401,
                                "application/json",
                                br#"{"error":"invalid_token"}"#,
                            );
                            continue;
                        };
                        if req.method == "POST" && req.target == exchange_path {
                            let body: serde_json::Value =
                                serde_json::from_slice(&req.body).unwrap_or_default();
                            let audience = body
                                .get("audience")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("felix-broker");
                            let iss = claims.iss.unwrap_or_default();
                            let sub = claims.sub.unwrap_or_default();
                            let principal = ninelives_issuer::cert::principal_id(&iss, &sub);
                            let mut subjects = vec![principal.clone()];
                            for g in &claims.groups {
                                subjects.push(format!("group:{iss}#{g}"));
                            }
                            let mut roles = Vec::new();
                            for g in &groupings {
                                if subjects.contains(&g.user) && !roles.contains(&g.role) {
                                    roles.push(g.role.clone());
                                }
                            }
                            let mut perms = Vec::new();
                            for p in &policies {
                                let matches_subject =
                                    roles.contains(&p.subject) || subjects.contains(&p.subject);
                                if !matches_subject {
                                    continue;
                                }
                                let is_cp_action = p.action.starts_with("rbac.")
                                    || p.action == "tenant.manage"
                                    || p.action == "audit.view";
                                let matches_aud = match audience {
                                    "felix-controlplane" => is_cp_action,
                                    _ => !is_cp_action,
                                };
                                if matches_aud {
                                    let grant = format!("{}:{}", p.action, p.object);
                                    if !perms.contains(&grant) {
                                        perms.push(grant);
                                    }
                                }
                            }
                            if perms.is_empty() {
                                write_http_resp(
                                    &mut stream,
                                    403,
                                    "application/json",
                                    br#"{"error":"forbidden","message":"no permissions for this tenant"}"#,
                                );
                                continue;
                            }
                            let felix_jwt = make_jwt(&serde_json::json!({
                                "sub": principal,
                                "iss": iss,
                                "tid": tenant,
                                "aud": audience,
                                "perms": perms,
                                "groups": claims.groups,
                                "exp": now_secs().saturating_add(900),
                            }));
                            let resp = serde_json::json!({
                                "felix_token": felix_jwt,
                                "refresh_token": "rt1.secretvalue",
                                "expires_in": 900,
                                "token_type": "Bearer"
                            });
                            write_http_resp(
                                &mut stream,
                                200,
                                "application/json",
                                resp.to_string().as_bytes(),
                            );
                        } else if req.method == "GET" && req.target == policies_path {
                            let need = format!("rbac.view:tenant:{tenant}");
                            if !claims.perms.contains(&need) {
                                write_http_resp(
                                    &mut stream,
                                    403,
                                    "application/json",
                                    br#"{"error":"forbidden"}"#,
                                );
                                continue;
                            }
                            let arr: Vec<_> = policies
                                .iter()
                                .map(|p| {
                                    serde_json::json!({
                                        "subject": p.subject,
                                        "object": p.object,
                                        "action": p.action,
                                    })
                                })
                                .collect();
                            write_http_resp(
                                &mut stream,
                                200,
                                "application/json",
                                serde_json::Value::Array(arr).to_string().as_bytes(),
                            );
                        } else if req.method == "GET" && req.target == groupings_path {
                            let need = format!("rbac.view:tenant:{tenant}");
                            if !claims.perms.contains(&need) {
                                write_http_resp(
                                    &mut stream,
                                    403,
                                    "application/json",
                                    br#"{"error":"forbidden"}"#,
                                );
                                continue;
                            }
                            let arr: Vec<_> = groupings
                                .iter()
                                .map(|g| {
                                    serde_json::json!({
                                        "user": g.user,
                                        "role": g.role,
                                    })
                                })
                                .collect();
                            write_http_resp(
                                &mut stream,
                                200,
                                "application/json",
                                serde_json::Value::Array(arr).to_string().as_bytes(),
                            );
                        } else {
                            write_http_resp(&mut stream, 404, "text/plain", b"not found");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            base_url,
            stop,
            handle: Some(handle),
        })
    }
}

/// Simulates a user's browser visiting `authorize_url` and following its 302
/// redirect to the local loopback callback listener on `127.0.0.1:<port>/cb`.
fn simulate_browser_redirect(authorize_url: &str) -> Result<String, String> {
    let rest = authorize_url
        .strip_prefix("http://")
        .ok_or("expected loopback http:// authorize URL")?;
    let (host_port, path_query) = rest.split_once('/').ok_or("missing path")?;
    let addr: SocketAddr = host_port.parse().map_err(|e| format!("{e}"))?;
    let mut s1 = TcpStream::connect(addr).map_err(|e| format!("{e}"))?;
    let req =
        format!("GET /{path_query} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    s1.write_all(req.as_bytes()).map_err(|e| format!("{e}"))?;
    let mut raw = String::new();
    let _ = s1.read_to_string(&mut raw);
    let location = raw
        .lines()
        .find_map(|l| {
            l.strip_prefix("Location: ")
                .or_else(|| l.strip_prefix("location: "))
        })
        .map(str::trim)
        .ok_or_else(|| format!("IdP authorize did not redirect: {raw}"))?
        .to_owned();

    // Also send a browser /favicon.ico probe first to verify the loopback listener ignores it!
    let cb_rest = location
        .strip_prefix("http://")
        .ok_or("expected http:// loopback redirect")?;
    let (cb_host, cb_path) = cb_rest.split_once('/').ok_or("missing cb path")?;
    let cb_addr: SocketAddr = cb_host.parse().map_err(|e| format!("{e}"))?;
    if let Ok(mut fav) = TcpStream::connect(cb_addr) {
        let _ = fav.write_all(
            format!("GET /favicon.ico HTTP/1.1\r\nHost: {cb_host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        let mut sink = String::new();
        let _ = fav.read_to_string(&mut sink);
    }

    let mut s2 = TcpStream::connect(cb_addr).map_err(|e| format!("{e}"))?;
    let cb_req = format!("GET /{cb_path} HTTP/1.1\r\nHost: {cb_host}\r\nConnection: close\r\n\r\n");
    s2.write_all(cb_req.as_bytes())
        .map_err(|e| format!("{e}"))?;
    let mut cb_resp = String::new();
    let _ = s2.read_to_string(&mut cb_resp);
    Ok(cb_resp)
}

fn sample_policies(tenant: &str) -> Vec<RbacPolicy> {
    vec![
        RbacPolicy {
            subject: "role:viewer".into(),
            object: format!("stream:{tenant}/*/*"),
            action: "stream.subscribe".into(),
        },
        RbacPolicy {
            subject: "role:viewer".into(),
            object: format!("cache:{tenant}/*/*"),
            action: "cache.read".into(),
        },
        RbacPolicy {
            subject: "role:operator".into(),
            object: format!("stream:{tenant}/felixd/sys.intake"),
            action: "stream.publish".into(),
        },
        RbacPolicy {
            subject: "role:tenant-admin".into(),
            object: format!("tenant:{tenant}"),
            action: "rbac.view".into(),
        },
        RbacPolicy {
            subject: "role:tenant-admin".into(),
            object: format!("tenant:{tenant}"),
            action: "tenant.manage".into(),
        },
    ]
}

fn sample_groupings(issuer: &str) -> Vec<RbacGrouping> {
    vec![
        RbacGrouping {
            user: format!("group:{issuer}#engineering"),
            role: "role:viewer".into(),
        },
        RbacGrouping {
            user: format!("group:{issuer}#platform-leads"),
            role: "role:viewer".into(),
        },
        RbacGrouping {
            user: format!("group:{issuer}#platform-leads"),
            role: "role:tenant-admin".into(),
        },
    ]
}

#[test]
fn viewer_group_gets_only_mapped_grants_and_cannot_read_rbac() {
    let idp = MockIdp::start(MockUser {
        sub: "user-ada".into(),
        email: "ada@getfelix.dev".into(),
        name: "Ada Lovelace".into(),
        groups: vec!["engineering".into()],
        override_nonce: None,
    });
    assert!(idp.is_ok());
    let Ok(idp) = idp else { return };

    let cp = MockControlPlane::start(
        "getfelix".into(),
        sample_policies("getfelix"),
        sample_groupings(&idp.issuer),
    );
    assert!(cp.is_ok());
    let Ok(cp) = cp else { return };

    let cfg = OidcConfig::new(
        idp.issuer.clone(),
        "mc-desktop".into(),
        cp.base_url.clone(),
        "getfelix".into(),
    );

    let session = sign_in_blocking(&cfg, None, |auth_url| {
        std::thread::spawn(move || {
            let _ = simulate_browser_redirect(&auth_url);
        });
    });
    assert!(session.is_ok(), "viewer sign-in failed: {session:?}");
    let Ok(session) = session else { return };

    // Done-when for #338: viewer group receives ONLY stream.subscribe and cache.read.
    assert_eq!(session.identity.email.as_deref(), Some("ada@getfelix.dev"));
    assert_eq!(session.identity.groups, vec!["engineering"]);
    assert_eq!(
        session.merged_claims.perms,
        vec![
            "stream.subscribe:stream:getfelix/*/*",
            "cache.read:cache:getfelix/*/*",
        ]
    );
    assert!(
        !session
            .merged_claims
            .perms
            .iter()
            .any(|p| p.starts_with("stream.publish:") || p.starts_with("rbac.")),
        "viewer must not get publish or rbac grants"
    );
    // Control-plane audience returned 403 -> cleanly None (not fatal).
    assert!(session.controlplane.is_none());

    // Broker token written privately passes conn::read_token (0600 check).
    let dir = std::env::temp_dir().join(format!("nl-oidc-e2e-{}", std::process::id()));
    let tok_path = dir.join("broker.jwt");
    let wrote = write_private_token(&tok_path, &session.broker.access_token);
    assert!(wrote.is_ok());
    let read_back = conn::read_token(&tok_path);
    assert_eq!(
        read_back.as_deref(),
        Ok(session.broker.access_token.as_str())
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Attempting to read RBAC with the viewer's broker token is refused (403).
    let rbac_res = read_rbac(&ControlPlaneConfig {
        address: cp.base_url.clone(),
        tenant: "getfelix".into(),
        bearer_token: session.broker.access_token.clone(),
        ca_file: None,
        identity: None,
        timeout: Duration::from_secs(5),
    });
    assert!(matches!(rbac_res, Err(AccessError::Refused(_))));
}

#[test]
fn tenant_admin_group_exchanges_both_audiences_and_reads_live_rbac() {
    let idp = MockIdp::start(MockUser {
        sub: "user-lee".into(),
        email: "lee@getfelix.dev".into(),
        name: "Lee Admin".into(),
        groups: vec!["platform-leads".into()],
        override_nonce: None,
    });
    assert!(idp.is_ok());
    let Ok(idp) = idp else { return };

    let cp = MockControlPlane::start(
        "getfelix".into(),
        sample_policies("getfelix"),
        sample_groupings(&idp.issuer),
    );
    assert!(cp.is_ok());
    let Ok(cp) = cp else { return };

    let cfg = OidcConfig::new(
        idp.issuer.clone(),
        "mc-desktop".into(),
        cp.base_url.clone(),
        "getfelix".into(),
    );

    let session = sign_in_blocking(&cfg, None, |auth_url| {
        std::thread::spawn(move || {
            let _ = simulate_browser_redirect(&auth_url);
        });
    });
    assert!(session.is_ok(), "admin sign-in failed: {session:?}");
    let Ok(session) = session else { return };

    assert!(session.controlplane.is_some());
    assert!(
        session
            .merged_claims
            .perms
            .contains(&"rbac.view:tenant:getfelix".to_owned())
    );
    assert!(
        session
            .merged_claims
            .perms
            .contains(&"stream.subscribe:stream:getfelix/*/*".to_owned())
    );

    let Some(cp_pair) = session.controlplane else {
        return;
    };
    let rbac = read_rbac(&ControlPlaneConfig {
        address: cp.base_url.clone(),
        tenant: "getfelix".into(),
        bearer_token: cp_pair.access_token.clone(),
        ca_file: None,
        identity: None,
        timeout: Duration::from_secs(5),
    });
    assert!(rbac.is_ok(), "live RBAC read failed: {rbac:?}");
    let Ok(rbac) = rbac else { return };

    assert_eq!(rbac.tenant, "getfelix");
    assert_eq!(rbac.policies.len(), 5);
    assert_eq!(rbac.groupings.len(), 3);
    assert_eq!(rbac.issuers, vec![idp.issuer.clone()]);
    assert!(
        rbac.roles
            .iter()
            .any(|r| r.role == "role:tenant-admin" && r.wide)
    );
    assert!(
        rbac.roles
            .iter()
            .any(|r| r.role == "role:viewer" && !r.wide)
    );
    assert_eq!(
        rbac.grants_for(&format!("group:{}#engineering", idp.issuer)),
        vec![
            "stream.subscribe:stream:getfelix/*/*",
            "cache.read:cache:getfelix/*/*",
        ]
    );
}

#[test]
fn rejects_state_mismatch_nonce_mismatch_wrong_pkce_verifier_and_unmapped_group() {
    // 1. State mismatch on loopback callback.
    let listener = LoopbackListener::bind();
    assert!(listener.is_ok());
    if let Ok(listener) = listener {
        let port = listener.port();
        std::thread::spawn(move || {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                let _ = s.write_all(
                    format!(
                        "GET /cb?code=abc&state=evil-state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                );
                let mut sink = String::new();
                let _ = s.read_to_string(&mut sink);
            }
        });
        let cb = listener.wait_for_callback("expected-state", Duration::from_secs(3), None);
        assert!(cb.is_err());
    }

    // 2. Nonce mismatch in ID token.
    let bad_nonce_idp = MockIdp::start(MockUser {
        sub: "u1".into(),
        email: "u1@example.com".into(),
        name: "U1".into(),
        groups: vec!["engineering".into()],
        override_nonce: Some("tampered-nonce".into()),
    });
    if let Ok(idp) = bad_nonce_idp {
        let cp = MockControlPlane::start(
            "getfelix".into(),
            sample_policies("getfelix"),
            sample_groupings(&idp.issuer),
        );
        if let Ok(cp) = cp {
            let cfg = OidcConfig::new(
                idp.issuer.clone(),
                "mc-desktop".into(),
                cp.base_url.clone(),
                "getfelix".into(),
            );
            let res = sign_in_blocking(&cfg, None, |auth_url| {
                std::thread::spawn(move || {
                    let _ = simulate_browser_redirect(&auth_url);
                });
            });
            assert!(res.is_err());
            if let Err(msg) = res {
                assert!(msg.contains("nonce"), "unexpected error: {msg}");
            }
        }
    }

    // 3. Wrong PKCE code_verifier is rejected by IdP.
    let idp = MockIdp::start(MockUser {
        sub: "u2".into(),
        email: "u2@example.com".into(),
        name: "U2".into(),
        groups: vec!["engineering".into()],
        override_nonce: None,
    });
    if let Ok(idp) = idp {
        let cfg = OidcConfig::new(
            idp.issuer.clone(),
            "mc-desktop".into(),
            "http://127.0.0.1:1".into(),
            "getfelix".into(),
        );
        let doc = discover(&cfg);
        assert!(doc.is_ok());
        if let Ok(doc) = doc {
            let pkce = PkceChallenge::from_parts(
                "real-verifier-123456789012345678901234567890".into(),
                "st1".into(),
                "nc1".into(),
            );
            let listener = LoopbackListener::bind();
            if let Ok(listener) = listener {
                let redirect_uri = listener.redirect_uri();
                let auth_url = build_authorize_url(&doc, &cfg, &redirect_uri, &pkce);
                std::thread::spawn(move || {
                    let _ = simulate_browser_redirect(&auth_url);
                });
                let cb = listener.wait_for_callback(pkce.state(), Duration::from_secs(3), None);
                assert!(cb.is_ok());
                if let Ok(cb) = cb {
                    let wrong_pkce = PkceChallenge::from_parts(
                        "wrong-verifier-99999999999999999999999999999".into(),
                        "st1".into(),
                        "nc1".into(),
                    );
                    let exchanged = exchange_code(&doc, &cfg, &redirect_uri, &cb.code, &wrong_pkce);
                    assert!(exchanged.is_err());
                    if let Err(msg) = exchanged {
                        assert!(msg.contains("invalid_grant"), "unexpected error: {msg}");
                    }
                }
            }
        }
    }

    // 4. Unmapped group is refused by Felix control plane (403).
    let unmapped_idp = MockIdp::start(MockUser {
        sub: "u3".into(),
        email: "outsider@example.com".into(),
        name: "Outsider".into(),
        groups: vec!["unmapped-team".into()],
        override_nonce: None,
    });
    if let Ok(idp) = unmapped_idp {
        let cp = MockControlPlane::start(
            "getfelix".into(),
            sample_policies("getfelix"),
            sample_groupings(&idp.issuer),
        );
        if let Ok(cp) = cp {
            let cfg = OidcConfig::new(
                idp.issuer.clone(),
                "mc-desktop".into(),
                cp.base_url.clone(),
                "getfelix".into(),
            );
            let res = sign_in_blocking(&cfg, None, |auth_url| {
                std::thread::spawn(move || {
                    let _ = simulate_browser_redirect(&auth_url);
                });
            });
            assert!(res.is_err());
            if let Err(msg) = res {
                assert!(msg.contains("403"), "unexpected error: {msg}");
            }
        }
    }

    // 5. Remote cleartext http:// issuer is refused before network I/O.
    let bad_cfg = OidcConfig::new(
        "http://idp.example.com".into(),
        "mc-desktop".into(),
        "cp.example.com:8443".into(),
        "getfelix".into(),
    );
    assert!(bad_cfg.validate().is_err());
    // Ensure Zeroizing token helper compiles cleanly.
    let _tok = Zeroizing::new("ephemeral".to_owned());
}
