//! `nl-people` (sign-in.md, "`nl-people`" and "Operators' certificates"):
//! the People CA's online intermediate, on the issuer machine at its own
//! uid, port 7444.
//!
//! It shares this crate's code with `nl-issuer`, not its files: its keys are
//! made and kept in `$DATA/people/`, which `nl-issuer` cannot read, and it
//! cannot read `$DATA/issuer/keys/`.
//!
//! - [`provision`]: the ceremony's request, the block of public keys it
//!   shows and the signed answer, in the issuer's partition layout under
//!   their own magic.
//! - [`install`]: the files under `$DATA/people/`, the provisioning step
//!   that makes them, and loading them to serve.
//! - [`roster`]: its own copy of the root-signed operator list, with the
//!   removals made under it, which Operators and Remove operator change.
//! - [`cert`]: the one certificate profile it signs, read back and checked
//!   before it leaves.
//! - [`certify`]: Certify, an operator's certificate for their listed key.
//! - [`idtoken`]: Person's checks of an ID token, as a pure function.
//! - [`serve`]: the port: TLS, one request per connection, the limits.

pub mod cert;
pub mod certify;
pub mod idtoken;
pub mod install;
pub mod json;
pub mod provision;
pub mod roster;
pub mod serve;

#[cfg(test)]
pub(crate) mod fixture;

/// `nl-people`'s port (sign-in.md).
pub const PORT: u16 = 7444;

/// The first label of the name on `nl-people`'s server certificate,
/// before the cluster's issuer name: never the issuer's own name, so the
/// certificate cannot pass a joining machine's check of the issuer.
pub const SERVER_LABEL: &str = "people";

/// The name on `nl-people`'s server certificate for the issuer `issuer`.
#[must_use]
pub fn server_name(issuer: &str) -> String {
    format!("{SERVER_LABEL}.{issuer}")
}

/// The subject an operator's assertions and certificate name: `op/<name>`
/// (formation.md, "Operators' Felix access").
#[must_use]
pub fn operator_subject(name: &str) -> String {
    format!("op/{name}")
}
