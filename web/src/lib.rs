//! The web gateway ([web-gateway.md], #548): what it serves without asking a
//! program anything.
//!
//! - [`site`]: a tar of files to a [`Site`], or why it isn't one.
//! - [`files`]: a browser's request to one of those files.
//! - [`live`]: a program's view, followed by any number of pages as
//!   server-sent events.
//! - [`headers`]: what every answer carries.
//!
//! Neither files nor live views write to the log. Everything here is a
//! function of its arguments: no socket, no clock, no file. The service that
//! listens, checks who is there and sends calls comes with requests that have
//! answers (GetFelix/felixd#457).
//!
//! [web-gateway.md]: ../../docs/components/web-gateway.md
//! [`Site`]: site::Site

#![deny(unsafe_code)]

pub mod files;
pub mod headers;
pub mod live;
pub mod site;
mod tar;
