//! Deterministic web-route state and controller for `/web/<host>` bindings,
//! longest-prefix route matching, certificate status, ACME HTTP-01 challenges,
//! and global sign-out watermarks.

use std::collections::BTreeMap;

use crate::host::valid_host;
use crate::spec::{CallRoute, LiveRoute, OpenSpec, PagesTarget, Target};

/// Observed certificate lifecycle state for an open host name (never holds
/// private keys — invariant W6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CertStatus {
    /// Waiting for an initial certificate order or file load.
    #[default]
    Pending,
    /// Valid certificate active for this host.
    Active {
        issuer: String,
        not_before: u64,
        not_after: u64,
    },
    /// Valid certificate currently served while renewal is in progress.
    Renewing {
        issuer: String,
        not_before: u64,
        not_after: u64,
    },
    /// Last certificate order or load failed.
    Failed { detail: String, at: u64 },
}

impl CertStatus {
    pub fn label(&self) -> &'static str {
        match self {
            CertStatus::Pending => "pending",
            CertStatus::Active { .. } => "active",
            CertStatus::Renewing { .. } => "renewing",
            CertStatus::Failed { .. } => "failed",
        }
    }
}

/// One open `/web/<host>` binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub host: String,
    pub spec: OpenSpec,
    pub opened_by: String,
    /// Decision offset (or logical sequence number) that opened or updated it.
    pub opened_at: u64,
    pub cert: CertStatus,
}

/// What a request path on an open host resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchedRoute<'a> {
    /// Forward as a recorded call to a Wasm workload.
    Call(&'a CallRoute),
    /// Stream a program's live view as server-sent events (no log write).
    Live(&'a LiveRoute),
    /// Serve a static file from the app's tar site (no log write).
    Site(&'a str),
    /// Reverse-proxy to a VM's web software port (unrecorded per ADR 0030).
    Pages(&'a PagesTarget),
    /// No route on this address matches the path (404).
    None,
}

impl Binding {
    /// Whether requests to this address are recorded on the Felix log
    /// (`false` for VM passthrough `pages` per ADR 0030).
    pub fn is_recorded(&self) -> bool {
        self.spec.recorded
    }

    /// Matches `path` against this address's routes using longest-prefix
    /// matching across `calls` and `live`, falling back to `site` or `pages`.
    pub fn match_route(&self, path: &str) -> MatchedRoute<'_> {
        match &self.spec.target {
            Target::Pages(pages) => MatchedRoute::Pages(pages),
            Target::App { site, calls, live } => {
                let best_call = calls
                    .iter()
                    .filter(|r| path_matches(&r.path, path))
                    .max_by_key(|r| r.path.len());
                let best_live = live
                    .iter()
                    .filter(|r| path_matches(&r.path, path))
                    .max_by_key(|r| r.path.len());
                match (best_call, best_live) {
                    (Some(c), Some(l)) => {
                        if c.path.len() >= l.path.len() {
                            MatchedRoute::Call(c)
                        } else {
                            MatchedRoute::Live(l)
                        }
                    }
                    (Some(c), None) => MatchedRoute::Call(c),
                    (None, Some(l)) => MatchedRoute::Live(l),
                    (None, None) => match site.as_deref() {
                        Some(hash) => MatchedRoute::Site(hash),
                        None => MatchedRoute::None,
                    },
                }
            }
        }
    }
}

/// Checks whether a route prefix `prefix` matches request `path` at a path
/// boundary (`/` prefix matches anything under it; `/api/v1` matches `/api/v1`
/// or `/api/v1/...`, not `/api/v10`).
fn path_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Deterministic state of all `/web/<host>` bindings, certificate states,
/// observed ACME HTTP-01 challenges, and per-person sign-out watermarks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebState {
    bindings: BTreeMap<String, Binding>,
    sign_outs: BTreeMap<String, u64>,
    challenges: BTreeMap<String, String>,
}

impl WebState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies an accepted `ninelives:web/open@1` decision for `host`.
    /// Preserves any existing certificate status if the host was already open.
    pub fn apply_open(
        &mut self,
        host: &str,
        spec: OpenSpec,
        opened_by: impl Into<String>,
        opened_at: u64,
    ) -> Result<(), &'static str> {
        if !valid_host(host) {
            return Err("invalid host name");
        }
        let cert = self
            .bindings
            .get(host)
            .map(|b| b.cert.clone())
            .unwrap_or_default();
        self.bindings.insert(
            host.to_owned(),
            Binding {
                host: host.to_owned(),
                spec,
                opened_by: opened_by.into(),
                opened_at,
                cert,
            },
        );
        Ok(())
    }

    /// Applies an accepted `ninelives:web/close@1` decision for `host`.
    /// Returns `true` if the host was open and removed.
    pub fn apply_close(&mut self, host: &str) -> bool {
        self.bindings.remove(host).is_some()
    }

    /// Records a `ninelives:web/sign-out@1` watermark for `person`, taking the
    /// maximum timestamp so older records never move a sign-out backwards.
    pub fn apply_sign_out(&mut self, person: &str, at: u64) {
        let entry = self.sign_outs.entry(person.to_owned()).or_insert(0);
        if at > *entry {
            *entry = at;
        }
    }

    /// Returns the sign-out cutoff timestamp for `person`, if any.
    pub fn sign_out_before(&self, person: &str) -> Option<u64> {
        self.sign_outs.get(person).copied()
    }

    /// Returns whether a session for `person` issued at `issued_at` has been
    /// invalidated by a `web/sign-out@1` record.
    pub fn is_signed_out(&self, person: &str, issued_at: u64) -> bool {
        self.sign_outs
            .get(person)
            .is_some_and(|&cutoff| issued_at <= cutoff)
    }

    /// Updates observed certificate metadata for an open host.
    pub fn set_cert_status(&mut self, host: &str, status: CertStatus) -> bool {
        let Some(binding) = self.bindings.get_mut(host) else {
            return false;
        };
        binding.cert = status;
        true
    }

    /// Publishes a non-secret ACME HTTP-01 challenge response (`token` ->
    /// `key_authorization`).
    pub fn set_challenge(
        &mut self,
        token: impl Into<String>,
        key_authorization: impl Into<String>,
    ) {
        self.challenges
            .insert(token.into(), key_authorization.into());
    }

    /// Removes a completed ACME HTTP-01 challenge token.
    pub fn remove_challenge(&mut self, token: &str) {
        self.challenges.remove(token);
    }

    /// Looks up the active HTTP-01 challenge key-authorization for `token`.
    pub fn challenge(&self, token: &str) -> Option<&str> {
        self.challenges.get(token).map(String::as_str)
    }

    /// Looks up `/web/<host>`.
    pub fn get(&self, host: &str) -> Option<&Binding> {
        self.bindings.get(host)
    }

    /// Returns whether `host` is currently open.
    pub fn is_open(&self, host: &str) -> bool {
        self.bindings.contains_key(host)
    }

    /// Iterates over all open `/web/<host>` bindings in deterministic sorted order.
    pub fn list(&self) -> impl Iterator<Item = &Binding> {
        self.bindings.values()
    }

    /// Number of currently open addresses.
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_app_spec() -> OpenSpec {
        OpenSpec::parse(&json!({
            "app": "receipts",
            "site": format!("sha256:{}", "b".repeat(64)),
            "calls": [
                {"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"},
                {"path": "/api/admin/", "to": "admin", "what": "receipts:admin/web@1"}
            ],
            "live": [
                {"path": "/live/totals", "program": "desk", "view": "totals"}
            ],
            "who": {"groups": ["accounting"]}
        }))
        .unwrap()
    }

    #[test]
    fn longest_prefix_route_matching() {
        let mut state = WebState::new();
        state
            .apply_open("receipts.example.org", sample_app_spec(), "p:ana", 10)
            .unwrap();
        let b = state.get("receipts.example.org").unwrap();
        assert!(b.is_recorded());

        match b.match_route("/api/admin/users") {
            MatchedRoute::Call(c) => assert_eq!(c.to, "admin"),
            other => panic!("expected admin call route, got {other:?}"),
        }
        match b.match_route("/api/receipts") {
            MatchedRoute::Call(c) => assert_eq!(c.to, "desk"),
            other => panic!("expected desk call route, got {other:?}"),
        }
        match b.match_route("/live/totals") {
            MatchedRoute::Live(l) => assert_eq!(l.view, "totals"),
            other => panic!("expected live route, got {other:?}"),
        }
        // Boundary check: /live/totals2 should NOT match /live/totals
        assert!(matches!(
            b.match_route("/live/totals2"),
            MatchedRoute::Site(_)
        ));
        assert!(matches!(
            b.match_route("/index.html"),
            MatchedRoute::Site(_)
        ));
    }

    #[test]
    fn open_close_sign_out_and_cert_status() {
        let mut state = WebState::new();
        state
            .apply_open("receipts.example.org", sample_app_spec(), "p:ana", 10)
            .unwrap();
        assert!(state.set_cert_status(
            "receipts.example.org",
            CertStatus::Active {
                issuer: "Let's Encrypt".to_owned(),
                not_before: 100,
                not_after: 900,
            }
        ));
        assert_eq!(
            state.get("receipts.example.org").unwrap().cert.label(),
            "active"
        );

        state.apply_sign_out("p:okta|ana", 500);
        state.apply_sign_out("p:okta|ana", 400); // older watermark ignored
        assert!(state.is_signed_out("p:okta|ana", 500));
        assert!(!state.is_signed_out("p:okta|ana", 501));

        state.set_challenge("tok-1", "tok-1.thumb");
        assert_eq!(state.challenge("tok-1"), Some("tok-1.thumb"));
        state.remove_challenge("tok-1");
        assert_eq!(state.challenge("tok-1"), None);

        assert!(state.apply_close("receipts.example.org"));
        assert!(!state.is_open("receipts.example.org"));
    }
}
