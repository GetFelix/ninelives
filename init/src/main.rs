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

mod accounts;
mod approval;
mod backlog;
mod banner;
mod boot_plan;
mod boot_slot;
mod brokers;
mod cgroups;
mod cli;
mod clock_watch;
mod config;
mod config_partition;
mod data;
mod devices;
mod event_loop;
#[cfg(feature = "test-image")]
mod fault;
mod filters;
mod firewall;
mod iocost;
mod lan;
mod launch;
mod launcher;
mod link;
mod machine;
mod mounts;
mod output;
mod own_filter;
mod phase0;
mod phases;
mod power;
mod privilege;
#[cfg(feature = "test-image")]
mod probe;
mod provisioning;
mod ptp;
mod record;
mod relay;
mod request;
mod runtime;
mod sandbox;
mod sealed;
mod select;
mod service;
mod service_filter;
mod signals;
mod slot;
mod start;
mod state;
mod tpm;
mod volumes;
mod watchdog;

#[cfg(all(target_os = "linux", not(test)))]
mod boot;
#[cfg(all(target_os = "linux", not(test)))]
mod clock;
#[cfg(all(target_os = "linux", not(test)))]
mod console;
#[cfg(all(target_os = "linux", not(test)))]
mod host;
#[cfg(target_os = "linux")]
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
    let mut booted = boot::run();
    // Held for the life of the machine: the worker reads the role through
    // it after the join, and runs the shutdown `syncfs` on it.
    let data = booted.data.take().map(std::sync::Arc::new);
    let (phases, units) = services(&mut booted);
    let mut os = host::LinuxOs::new(
        booted.console,
        booted.signals,
        booted.buttons,
        booted.request,
        units,
        data,
        booted.config,
    )
    .with_watchdog(booted.watchdog)
    .with_kernel_log(booted.kernel_log)
    .with_restarts(std::mem::take(&mut booted.restarts));
    #[cfg(feature = "test-image")]
    {
        os = os
            .with_flood(booted.switch.flood())
            .with_fire(booted.switch.fire())
            .with_skip_sync(booted.switch.skip_sync());
    }
    // The drop's step 6, once the worker thread runs, so one load covers
    // it too: from here on PID 1 makes only the calls its loop needs. A
    // failed load powers off, as any failed step of the drop does, unless
    // the boot is powering off already for its own failure.
    let loaded = own_filter::linux::load();
    #[cfg(feature = "test-image")]
    let filtered = loaded.is_ok();
    let (outcome, record) = own_filter::after_load(booted.outcome, loaded);
    if let Some(r) = &record {
        event_loop::Os::record(&mut os, r);
    }
    // The same attempts again, now refused by the filter too.
    #[cfg(feature = "test-image")]
    if filtered {
        let uid = booted
            .config
            .and_then(|c| c.services.first())
            .map(|s| s.uid);
        for r in fault::run(fault::AFTER_FILTER, uid) {
            event_loop::Os::record(&mut os, &r);
        }
    }
    let now = event_loop::Os::now(&os);
    let (mut machine, first) = machine::Machine::with_services(outcome, phases, now);
    machine.set_clock_bounds(clock_watch::BUILD_TIME, clock_watch::MAX_FORWARD_FROM_BUILD);
    event_loop::run(&mut os, &mut machine, first)
}

/// This boot's services (init.md, "Phases"), and the host's side of each,
/// in the same order. Only a machine that came up, or came up without its
/// data partition, starts any: an emergency or a power-off never does. Each
/// unit with a `join_env` list gets its values here when the env was read
/// at boot; a refused env is reported when the phases start.
#[cfg(all(target_os = "linux", not(test)))]
fn services(booted: &mut boot::Booted) -> (phases::Phases, Vec<host::Unit>) {
    let none = (phases::Phases::new(Vec::new(), 0), Vec::new());
    let Some(config) = booted.config else {
        return none;
    };
    if !matches!(
        booted.outcome,
        machine::BootOutcome::Up | machine::BootOutcome::Degraded(_)
    ) {
        return none;
    }
    let (specs, role) = select::this_boot(config, booted.role, booted.clock);
    let env = booted.env.take();
    let mut launchers = std::mem::take(&mut booted.launchers);
    let units = specs
        .iter()
        .map(|spec| {
            let launcher = config
                .services
                .iter()
                .position(|s| s.name == spec.name)
                .and_then(|i| launchers.get_mut(i))
                .and_then(Option::take);
            let join_env = config
                .services
                .iter()
                .find(|s| s.name == spec.name)
                .map_or(&[][..], |s| s.join_env.as_slice());
            let mut unit = host::Unit::new(spec.name, join_env, launcher);
            if let Some(Ok(env)) = &env {
                unit.give(env);
            }
            unit
        })
        .collect::<Vec<_>>();
    // A launcher no spec takes (another role's, the join's on a later
    // boot) is dropped here: its socket closes and it exits.
    drop(launchers);
    // On a first boot `env` is `None`: the values are read with the role
    // after the join, and the services that need them wait until then.
    let phases = phases::Phases::new(specs, config.machine.shutdown_budget_s)
        .with_role(role)
        .with_env(match env {
            Some(Err(why)) => Err(why),
            Some(Ok(_)) | None => Ok(()),
        });
    (phases, units)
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
