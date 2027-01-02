//! NineLives edge web gateway (`nl-web`; docs/components/web-gateway.md,
//! ADR 0030, #548).
//!
//! - [`http`]: bounded, strict, zero-unsafe HTTP/1.1 parser and writer.
//! - [`session`]: stateless AEAD `__Host-nl` session cookies, OIDC JWKS Bearer
//!   JWT verification, global sign-out watermarks, and CSRF `Origin` checks.
//! - [`tls`]: rustls SNI certificate store and key-local ACME certificate
//!   manager state machine (invariant W6).
//! - [`calls`]: Wasm app call record construction, deterministic
//!   `Idempotency-Key` SHA-256 derivation, W4 secret scrubbing, and
//!   deduplicating call log interface (invariants W1, W4, W5).
//! - [`proxy`]: VM web software reverse-proxy pass-through with rewritten
//!   HTTP/1.1 requests and explicit `x-ninelives-recorded: false` disclosure
//!   (ADR 0030, invariant W8).
//! - [`gateway`]: HTTP (port 80 ACME HTTP-01 + redirect) and HTTPS (rustls)
//!   listeners and full request dispatch engine.

#![deny(unsafe_code)]

pub mod calls;
pub mod gateway;
pub mod http;
pub mod proxy;
pub mod routes_file;
pub mod session;
pub mod tls;

pub use calls::{CallAnswer, CallLog, CallOutcome, CallRecord, InMemoryCallLog};
pub use gateway::{Gateway, GatewayConfig, GatewayHandle, HostStats};
pub use routes_file::{RoutesSnapshot, RoutesWatcher};
pub use session::{Caller, JwkPublicKey, JwksVerifier, SessionClaims, SessionError, SessionKey};
pub use tls::{CertManager, CertPublicReport, CertStore};
