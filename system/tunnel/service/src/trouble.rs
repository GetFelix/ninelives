//! What the init's log says of this service.

use nl_machine_felix::trouble::{self, Trouble};

const NAME: &str = "nl-tunnel";

/// Something that fails until it works again.
pub fn trouble(what: &'static str) -> Trouble {
    Trouble::new(NAME, what)
}

/// A line for the init's log.
pub fn say(line: &str) {
    trouble::say(NAME, line);
}
