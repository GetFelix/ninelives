//! `tunnel`: which machines guest networks go to, from what each machine says
//! of its key (docs/components/tunnel.md). What it does is
//! `nl_tunnel_list::list`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_tunnel_list::list::List;
use nl_tunnel_list::{machines, report};

thread_local! {
    static STATE: RefCell<List> = RefCell::default();
    static SETTINGS: RefCell<Option<Settings>> = const { RefCell::new(None) };
}

/// The name of the cluster's issuer, as its assertions have it.
struct Settings {
    issuer: String,
}

struct Tunnel;

impl Program for Tunnel {
    type State = List;
    type Settings = Settings;

    fn state() -> &'static LocalKey<RefCell<List>> {
        &STATE
    }

    fn settings() -> &'static LocalKey<RefCell<Option<Settings>>> {
        &SETTINGS
    }

    fn configure(set: &[(&str, &str)]) -> Result<Settings, String> {
        match set {
            [("issuer", issuer)] if !issuer.is_empty() => Ok(Settings {
                issuer: (*issuer).to_owned(),
            }),
            _ => Err("it has one setting, issuer, the name of the cluster's issuer".to_owned()),
        }
    }

    fn inspect(list: &List) -> String {
        list.inspect().to_string()
    }

    fn step(list: &mut List, settings: &Settings, input: Input) -> Result<Vec<Output>, StepError> {
        let at_ms = input.timestamp_micros / 1000;
        let InputBody::Record(said) = input.body else {
            return Err(StepError::Poison("tunnel asks for no effects".to_owned()));
        };
        if input.source.stream != report::STREAM {
            let why = format!("tunnel doesn't read {}", input.source.stream);
            return Err(StepError::Poison(why));
        }
        let publisher = said.publisher.unwrap_or_default();
        let list = list
            .step(&said.payload, &settings.issuer, &publisher, at_ms)
            .map_err(|refused| unreadable(refused.word()))?;
        let written = list.map(|list| {
            let key = machines::KEY.to_owned();
            record(machines::OUTPUT, key, Some(list.write().into_bytes()))
        });
        Ok(written.into_iter().collect())
    }
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
