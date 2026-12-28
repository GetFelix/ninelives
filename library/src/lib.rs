//! The workload library's entries ([library.md], decision 0024): a manifest
//! read from TOML and checked, and the entry every client draws from.
//!
//! - [`manifest`]: a manifest's bytes to an [`Entry`], or everything that is
//!   wrong with it.
//! - [`entry`]: what an entry holds.
//! - [`settings`]: what a person gave a program, checked against what its
//!   entry asks for, before anything is sent.
//! - [`request`]: what a person may ask about the library and about apps, as
//!   admission checks it.
//! - [`app`]: what each app is, from admission's decisions, and what an update
//!   changes.
//! - [`drive`]: the program that carries out the updates of apps, and [`carry`]:
//!   the same over the records it reads and writes.
//! - [`rule`]: the small comparisons an entry may write, and nothing more.
//! - [`start`]: from an entry and what a person filled in to the request that
//!   starts it.
//! - [`shipped`]: the entries that come with NineLives.
//! - [`state`]: the library itself, folded from the log: what is offered now.
//! - [`view`]: the entry as the JSON that clients read.
//!
//! Everything here is a function of its arguments: no file, no clock, no
//! network. So the check gives the same answer in CI, in the `library`
//! program that runs it on the log, and in a replay of that program.
//!
//! [library.md]: ../../docs/components/library.md

#![deny(unsafe_code)]

pub mod app;
pub mod carry;
pub mod drive;
pub mod entry;
mod kept;
pub mod links;
pub mod manifest;
pub mod places;
pub mod request;
pub mod rule;
pub mod settings;
pub mod shipped;
pub mod start;
pub mod state;
mod text;
mod time;
pub mod view;

pub use entry::Entry;
pub use manifest::read;

/// One thing wrong, and where: a path such as `program.alert.setting.above.min`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub at: String,
    pub what: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.at.is_empty() {
            f.write_str(&self.what)
        } else {
            write!(f, "{}: {}", self.at, self.what)
        }
    }
}
