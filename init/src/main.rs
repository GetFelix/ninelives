//! The NineLives init, PID 1. The design is
//! [docs/components/init.md](../../docs/components/init.md); this slice
//! implements the part the M0 image needs (see README.md).
//!
//! The decision logic (`machine`, `signals`, `mounts`, `record`) is pure and
//! builds on any OS. The rest is Linux-only and talks to the kernel; all of
//! its `unsafe` is in `sys`.

#![deny(unsafe_code)]
#![cfg_attr(all(target_os = "linux", not(test)), no_main)]
#![cfg_attr(any(test, not(target_os = "linux")), allow(dead_code))]

mod banner;
mod boot_plan;
mod cgroups;
mod cli;
mod config;
mod data;
mod event_loop;
mod firewall;
mod launch;
mod launcher;
mod machine;
mod mounts;
mod phases;
mod power;
mod privilege;
mod record;
mod request;
mod runtime;
mod sandbox;
mod select;
mod service;
mod signals;
mod start;

#[cfg(all(target_os = "linux", not(test)))]
mod boot;
#[cfg(all(target_os = "linux", not(test)))]
mod clock;
#[cfg(all(target_os = "linux", not(test)))]
mod console;
#[cfg(all(target_os = "linux", not(test)))]
mod host;
#[cfg(all(target_os = "linux", not(test)))]
#[allow(unsafe_code)]
mod sys;

/// Called from `sys::main`. As PID 1 the init ignores its arguments and
/// environment: the kernel fills them from the command line, which must not
/// change what the init does. Only a process that is not PID 1 reads them.
/// The one exception is `TERM`, which can only turn the console banner's
/// colour off (init.md, "Console banner").
#[cfg(all(target_os = "linux", not(test)))]
fn entry() -> ! {
    refuse_unless_pid1();
    console::install_panic_hook();
    let booted = boot::run();
    // TODO(#4): the shutdown `syncfs` on it; until then it is only held.
    let _data = booted.data;
    let mut os = host::LinuxOs::new(
        booted.console,
        booted.signals,
        booted.buttons,
        booted.request,
        booted.launchers,
    );
    let (mut machine, first) = machine::Machine::start(booted.outcome, event_loop::Os::now(&os));
    event_loop::run(&mut os, &mut machine, first)
}

/// Started any other way, the init would mount over the host's /dev and
/// reboot it, so it does only what `cli` offers (`init check`) and exits.
/// This and the non-Linux `main` are the only places it may exit (I1).
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::exit)]
fn refuse_unless_pid1() {
    if !rustix::process::getpid().is_init() {
        std::process::exit(cli::run(std::env::args_os().skip(1)));
    }
}

#[cfg(all(not(target_os = "linux"), not(test)))]
#[allow(clippy::exit)]
fn main() {
    std::process::exit(cli::run(std::env::args_os().skip(1)));
}
