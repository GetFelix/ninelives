//! `nl-guest`: host-side end of the `nl-runner` virtio-serial channel
//! (`docs/components/app-runner.md`, "`nl-guest`").
//!
//! - Connects to the VM driver's `/run/ninelives/vm-driver/app` socket
//!   (`nl_vm_console::driver::APP_SOCKET`) asking for `Which::App`.
//! - Decodes bounded `nl_runner::channel::FromGuest` frames (R6, R7).
//! - Rate-limits guest logs to 1 MiB/minute per VM (`log_budget`), folding
//!   dropped byte counts into the next emitted log record.
//! - Emits canonical JSON records for `plg.vm.app.<vm>.state` and
//!   `plg.vm.app.<vm>.log` without ever allowing guest bytes to choose stream
//!   names, keys, or admission requests (R6).

#![deny(unsafe_code)]

pub mod channel;
pub mod log_budget;
pub mod router;
