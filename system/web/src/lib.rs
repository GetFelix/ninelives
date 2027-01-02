//! Deterministic web address specifications, `/web/<host>` bindings, route
//! matching, and certificate state for NineLives' web gateway
//! ([web-gateway.md], [0030], #548).
//!
//! This crate has no sockets, no clock, and no filesystem access so admission
//! (compiled to `wasm32-unknown-unknown`), `ninelives-reader`, `fx`, and
//! `nl-web` all validate and fold web address decisions identically.
//!
//! [web-gateway.md]: ../../docs/components/web-gateway.md
//! [0030]: ../../docs/decisions/0030-web-software-in-a-vm.md

#![deny(unsafe_code)]

pub mod host;
pub mod spec;
pub mod state;

pub use host::{asked_host, valid_host};
pub use spec::{
    APP_UPDATE_GRANT, AuthMode, CLOSE, CallRoute, CloseSpec, DEFAULT_BODY_KIB,
    DEFAULT_PER_PERSON_S, Limits, LiveRoute, MAX_BODY_KIB, MAX_TIMEOUT_S, OPEN, OpenSpec,
    PagesTarget, SIGN_OUT, SignOutSpec, SpecError, Target, TlsMode, WEB_CLOSE_GRANT,
    WEB_OPEN_GRANT, Who, valid_id,
};
pub use state::{Binding, CertStatus, MatchedRoute, WebState};
