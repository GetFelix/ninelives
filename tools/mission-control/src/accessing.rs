//! Desktop-only OIDC PKCE sign-in and live `/access` reader (I2: excluded
//! from `wasm32` web builds).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ninelives_reader::access::{
    AccessError, ControlPlaneConfig, QuotaRow, QuotasSnapshot, RbacSnapshot, TokenClaims,
    read_quotas_once, read_rbac_async,
};
use ninelives_reader::conn;
use ninelives_reader::oidc::{OidcConfig, open_system_browser, write_private_token};
use ninelives_reader::walk::ReadError;

use crate::access::{
    LiveAccessData, LiveGroupMapping, LivePrincipalAssignment, LiveQuotaRow, LiveQuotasState,
    LiveRbacState, LiveRole, parse_live_grants,
};
use crate::connect::{FIELDS, Form, OidcDraft};
use crate::follow::clean;
use crate::teams::LiveSession;

/// Timeout for live `/access` control-plane and quota reads.
const WITHIN: Duration = Duration::from_secs(30);

/// Reads `FX_CONTROL_PLANE` from the environment if set.
fn env_control_plane() -> Option<String> {
    std::env::var("FX_CONTROL_PLANE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reads an optional dedicated control-plane token from `FX_CONTROL_PLANE_TOKEN_FILE`.
fn env_control_plane_token() -> Option<String> {
    let path = std::env::var_os("FX_CONTROL_PLANE_TOKEN_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)?;
    conn::read_token(&path).ok()
}

/// Builds the initial [`LiveSession`] when entering the console on a live
/// cluster: preserves OIDC session metadata when signed in through OIDC, or
/// extracts principal/grants from the configured Felix token file.
pub(crate) fn initial_live_session(form: &Form, oidc: Option<LiveSession>) -> LiveSession {
    if let Some(session) = oidc {
        return session;
    }
    let mut claims = crate::live::conn(form)
        .ok()
        .and_then(|c| conn::read_token(&c.token_file).ok())
        .and_then(|t| TokenClaims::parse(&t))
        .unwrap_or_default();
    let cp_token = env_control_plane_token();
    if let Some(ref tok) = cp_token
        && let Some(cp_claims) = TokenClaims::parse(tok)
    {
        claims.merge_perms(&cp_claims);
    }
    let grants = parse_live_grants(&claims.perms);
    LiveSession {
        principal_id: claims.sub.map(|s| clean(&s)),
        display_name: None,
        email: None,
        issuer: claims.iss.map(|s| clean(&s)),
        groups: claims.groups.into_iter().map(|g| clean(&g)).collect(),
        control_plane: env_control_plane(),
        control_plane_token: cp_token,
        token_exp: claims.exp,
        grants,
    }
}

/// Reads live token claims, Felix control-plane RBAC policies & groupings, and
/// tenant quotas/usage from `system` (`vm-placement` + `ipam`).
pub(crate) async fn read_access(form: &Form, live: Option<&LiveSession>) -> LiveAccessData {
    let conn = crate::live::conn(form).ok();
    let tenant = conn
        .as_ref()
        .map(|c| c.tenant.clone())
        .or_else(|| form.get("FX_TENANT"))
        .unwrap_or_default();

    let broker_token = conn
        .as_ref()
        .and_then(|c| conn::read_token(&c.token_file).ok());
    let mut claims = broker_token
        .as_deref()
        .and_then(TokenClaims::parse)
        .unwrap_or_default();

    let cp_token = live
        .and_then(|s| s.control_plane_token.clone())
        .or_else(env_control_plane_token);
    if let Some(ref tok) = cp_token
        && let Some(cp_claims) = TokenClaims::parse(tok)
    {
        claims.merge_perms(&cp_claims);
    }

    let mut grants = parse_live_grants(&claims.perms);
    if grants.is_empty()
        && let Some(s) = live
    {
        grants = s.grants.clone();
    }

    let control_plane = live
        .and_then(|s| s.control_plane.clone())
        .or_else(env_control_plane);

    let rbac = match (
        &control_plane,
        cp_token.as_deref().or(broker_token.as_deref()),
    ) {
        (None, _) => LiveRbacState::NotConfigured,
        (Some(_), None) => LiveRbacState::Refused(
            "No Felix token available to read RBAC from the control plane.".to_string(),
        ),
        (Some(address), Some(bearer)) => {
            let cp_cfg = ControlPlaneConfig {
                address: address.clone(),
                tenant: tenant.clone(),
                bearer_token: bearer.to_string().into(),
                ca_file: conn.as_ref().map(|c| c.ca_file.clone()),
                identity: conn.as_ref().and_then(|c| c.identity.clone()),
                timeout: WITHIN,
            };
            match read_rbac_async(cp_cfg).await {
                Ok(snap) => map_rbac(snap),
                Err(AccessError::Refused(msg)) => LiveRbacState::Refused(clean(&msg)),
                Err(AccessError::Failed(msg)) => LiveRbacState::Failed(clean(&msg)),
            }
        }
    };

    let quotas = match &conn {
        Some(c) => match read_quotas_once(c, WITHIN).await {
            Ok(snap) => map_quotas(snap),
            Err(ReadError::Refused(_)) => LiveQuotasState::Refused(
                "Needs stream.subscribe on system/wl.vm-placement.out and system/wl.ipam.out (Felix)."
                    .to_string(),
            ),
            Err(err) => LiveQuotasState::Failed(crate::follow::said(&err)),
        },
        None => LiveQuotasState::Failed("Cluster connection settings are incomplete.".to_string()),
    };

    let principal_id = live
        .and_then(|s| s.principal_id.clone())
        .or_else(|| claims.sub.map(|s| clean(&s)));
    let issuer = live
        .and_then(|s| s.issuer.clone())
        .or_else(|| claims.iss.map(|s| clean(&s)));
    let mut groups: Vec<String> = live.map(|s| s.groups.clone()).unwrap_or_default();
    for g in claims.groups {
        let g = clean(&g);
        if !groups.contains(&g) {
            groups.push(g);
        }
    }

    LiveAccessData {
        tenant: clean(&tenant),
        principal_id,
        display_name: live.and_then(|s| s.display_name.clone()),
        email: live.and_then(|s| s.email.clone()),
        issuer,
        groups,
        control_plane: control_plane.map(|s| clean(&s)),
        token_exp: live.and_then(|s| s.token_exp).or(claims.exp),
        grants,
        rbac,
        quotas,
    }
}

fn map_rbac(snap: RbacSnapshot) -> LiveRbacState {
    let tenant = snap.tenant;
    let roles = snap
        .roles
        .into_iter()
        .map(|r| LiveRole {
            role: clean(&r.role),
            short_name: clean(&r.short_name),
            holders: r.holders.into_iter().map(|h| clean(&h)).collect(),
            policy_lines: r
                .policies
                .iter()
                .map(|p| clean(&p.policy_line(&tenant)))
                .collect(),
            wide: r.wide,
        })
        .collect();
    let group_mappings = snap
        .group_mappings
        .into_iter()
        .map(|m| LiveGroupMapping {
            issuer: clean(&m.issuer),
            group: clean(&m.group),
            raw_holder: clean(&m.raw_holder),
            role: clean(&m.role),
            grouping_line: clean(&format!("g, {}, {}, {tenant}", m.raw_holder, m.role)),
            wide: m.wide,
        })
        .collect();
    let principal_assignments = snap
        .principal_assignments
        .into_iter()
        .map(|a| LivePrincipalAssignment {
            principal: clean(&a.principal),
            role: clean(&a.role),
            grouping_line: clean(&format!("g, {}, {}, {tenant}", a.principal, a.role)),
            wide: a.wide,
        })
        .collect();
    let issuers = snap.issuers.into_iter().map(|i| clean(&i)).collect();
    LiveRbacState::Ready {
        roles,
        group_mappings,
        principal_assignments,
        issuers,
    }
}

fn map_quotas(snap: QuotasSnapshot) -> LiveQuotasState {
    let default_row = snap.default_quota.map(|q| LiveQuotaRow {
        principal: "everyone".to_string(),
        custom: false,
        vms_used: 0,
        vms_limit: q.vms,
        vcpus_used: 0,
        vcpus_limit: q.vcpus,
        memory_mib_used: 0,
        memory_mib_limit: q.memory_mib,
        volumes_used: 0,
        volumes_limit: q.volumes,
        volumes_gib_used: 0,
        volumes_gib_limit: q.volumes_gib,
        networks_used: 0,
        networks_limit: q.networks,
    });
    let rows = snap.rows.into_iter().map(map_quota_row).collect();
    LiveQuotasState::Ready {
        default_row,
        rows,
        whole: snap.whole,
    }
}

fn map_quota_row(row: QuotaRow) -> LiveQuotaRow {
    LiveQuotaRow {
        principal: clean(&row.principal),
        custom: row.custom_quota,
        vms_used: row.used.vms,
        vms_limit: row.quota.vms,
        vcpus_used: row.used.vcpus,
        vcpus_limit: row.quota.vcpus,
        memory_mib_used: row.used.memory_mib,
        memory_mib_limit: row.quota.memory_mib,
        volumes_used: row.used.volumes,
        volumes_limit: row.quota.volumes,
        volumes_gib_used: row.used.volumes_gib,
        volumes_gib_limit: row.quota.volumes_gib,
        networks_used: row.used.networks,
        networks_limit: row.quota.networks,
    }
}

/// Active OIDC PKCE sign-in waiting for the browser callback on `127.0.0.1`.
pub(crate) struct PendingOidcSignIn {
    pub(crate) authorize_url: String,
    redirect_uri: String,
    tenant: String,
    base_form: Form,
    config: OidcConfig,
    discovery: ninelives_reader::oidc::DiscoveryDocument,
    pkce: ninelives_reader::oidc::PkceChallenge,
    listener: ninelives_reader::oidc::LoopbackListener,
}

/// Step 1 of desktop OIDC PKCE sign-in: validates settings, fetches OIDC
/// discovery, generates PKCE S256 verifier/state/nonce, binds `127.0.0.1:0`,
/// and launches the system browser.
pub(crate) async fn prepare_oidc_sign_in(
    draft: OidcDraft,
    base_form: Form,
) -> Result<PendingOidcSignIn, String> {
    let tenant_raw = draft.tenant.trim().to_string();
    let tenant = if tenant_raw.is_empty() {
        base_form.get("FX_TENANT").unwrap_or_default()
    } else {
        tenant_raw
    };
    let mut cfg = OidcConfig::new(
        draft.issuer_url.trim().to_string(),
        draft.client_id.trim().to_string(),
        draft.control_plane.trim().to_string(),
        tenant.clone(),
    );
    if !draft.groups_claim.trim().is_empty() {
        cfg.groups_claim = draft.groups_claim.trim().to_string();
    }
    cfg.ca_file = base_form.get("FX_CA_FILE").map(PathBuf::from);
    if let (Some(cert), Some(key)) = (
        base_form.get("FX_CERT_FILE").map(PathBuf::from),
        base_form.get("FX_KEY_FILE").map(PathBuf::from),
    ) {
        cfg.identity = Some((cert, key));
    }
    cfg.validate()?;

    let cfg_for_thread = cfg.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("nl-oidc-discover".to_owned())
        .spawn(move || {
            let res = (|| {
                let discovery = ninelives_reader::oidc::discover(&cfg_for_thread)?;
                let pkce = ninelives_reader::oidc::PkceChallenge::generate()?;
                let listener = ninelives_reader::oidc::LoopbackListener::bind()?;
                let redirect_uri = listener.redirect_uri();
                let authorize_url = ninelives_reader::oidc::build_authorize_url(
                    &discovery,
                    &cfg_for_thread,
                    &redirect_uri,
                    &pkce,
                );
                let _ = open_system_browser(&authorize_url);
                Ok::<_, String>((discovery, pkce, listener, redirect_uri, authorize_url))
            })();
            let _ = tx.send(res);
        })
        .map_err(|e| format!("failed to start OIDC discovery worker: {e}"))?;

    let (discovery, pkce, listener, redirect_uri, authorize_url) = loop {
        match rx.try_recv() {
            Ok(res) => break res?,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("OIDC discovery worker ended unexpectedly".to_string());
            }
        }
    };

    Ok(PendingOidcSignIn {
        authorize_url,
        redirect_uri,
        tenant,
        base_form,
        config: cfg,
        discovery,
        pkce,
        listener,
    })
}

/// Step 2 of desktop OIDC PKCE sign-in: waits for the loopback callback,
/// validates state/nonce, exchanges code -> ID token -> Felix broker &
/// control-plane tokens, writes the short-lived broker token to a `0600` file,
/// and drops the ID token (I6).
pub(crate) async fn complete_oidc_sign_in(
    pending: PendingOidcSignIn,
    cancel: Arc<AtomicBool>,
) -> Result<(Form, LiveSession), String> {
    let PendingOidcSignIn {
        redirect_uri,
        tenant,
        base_form,
        config,
        discovery,
        pkce,
        listener,
        ..
    } = pending;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("nl-oidc-callback".to_owned())
        .spawn(move || {
            let res = (|| {
                let cb = listener.wait_for_callback(
                    pkce.state(),
                    config.callback_timeout,
                    Some(cancel.as_ref()),
                )?;
                let oidc_tokens = ninelives_reader::oidc::exchange_code(
                    &discovery,
                    &config,
                    &redirect_uri,
                    &cb.code,
                    &pkce,
                )?;
                let session = ninelives_reader::oidc::exchange_for_felix_tokens(
                    &config,
                    &oidc_tokens.id_token,
                    oidc_tokens.identity,
                )?;
                drop(oidc_tokens.id_token);
                drop(oidc_tokens.access_token);
                Ok::<_, String>(session)
            })();
            let _ = tx.send(res);
        })
        .map_err(|e| format!("failed to start OIDC callback worker: {e}"))?;

    let session = loop {
        match rx.try_recv() {
            Ok(res) => break res?,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("OIDC callback worker ended unexpectedly".to_string());
            }
        }
    };

    let token_path = crate::live::oidc_token_path(&tenant)
        .ok_or_else(|| "cannot locate user state directory for OIDC token file".to_string())?;
    write_private_token(&token_path, &session.broker.access_token)?;

    let mut updated = base_form;
    for (field, val) in FIELDS.iter().zip(updated.values.iter_mut()) {
        match field.var {
            "FX_TOKEN_FILE" => *val = token_path.to_string_lossy().into_owned(),
            "FX_TENANT" if !tenant.is_empty() => *val = tenant.clone(),
            _ => {}
        }
    }

    let grants = parse_live_grants(&session.merged_claims.perms);
    let live_session = LiveSession {
        principal_id: Some(clean(&session.identity.principal_id)),
        display_name: session.identity.name.map(|s| clean(&s)),
        email: session.identity.email.map(|s| clean(&s)),
        issuer: Some(clean(&session.identity.issuer)),
        groups: session
            .identity
            .groups
            .into_iter()
            .map(|g| clean(&g))
            .collect(),
        control_plane: Some(clean(&session.control_plane)),
        control_plane_token: session.controlplane.map(|cp| cp.access_token.to_string()),
        token_exp: session.merged_claims.exp,
        grants,
    };

    Ok((updated, live_session))
}
