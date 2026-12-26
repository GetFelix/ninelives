//! The web gateway ([web-gateway.md], #548): what it serves without asking a
//! program anything.
//!
//! - [`site`]: a tar of files to a [`Site`], or why it isn't one.
//! - [`files`]: a browser's request to one of those files.
//! - [`live`]: a program's view, followed by any number of pages as
//!   server-sent events.
//! - [`headers`]: what every answer carries.
//! - [`certs`]: a certificate for each address (`nl-web-certs`).
//! - [`host`]: which names an address can have.
//! - [`request`]: a browser's request, read strictly.
//! - [`call`]: a request under a `calls` path as a call to a program, and its
//!   answer as what the browser gets.
//! - [`opened`]: the open addresses, as admission's decisions say.
//! - [`serve`]: one connection, with the log behind a trait.
//!
//! Neither files nor live views write to the log. Everything here but
//! [`certs`] and [`serve`]'s connection is a function of its arguments: no
//! socket, no clock, no file. `nl-web`, the service (the `service` feature),
//! listens and reaches the log for [`serve`].
//!
//! [web-gateway.md]: ../../docs/components/web-gateway.md
//! [`Site`]: site::Site

#![deny(unsafe_code)]

pub mod call;
pub mod certs;
pub mod files;
pub mod headers;
pub mod host;
pub mod live;
pub mod opened;
pub mod request;
pub mod serve;
pub mod site;
mod tar;
