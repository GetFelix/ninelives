//! The module's exports.

use nl_workload_shell::Shell;

use crate::Figures;

// The layout of its snapshots, so that a later module that keeps the same
// state can start from them.
// SAFETY: the static only places these bytes in a custom section of the
// module, which nothing executes; felixd reads it as JSON.
#[used]
#[unsafe(link_section = "felixd.snapshot")]
static SNAPSHOT_LAYOUT: [u8; 43] = *br#"{"format":"ninelives.figures/1","reads":[]}"#;

type Component = Shell<Figures>;

nl_workload_shell::sys::export!(Component with_types_in nl_workload_shell::sys);
