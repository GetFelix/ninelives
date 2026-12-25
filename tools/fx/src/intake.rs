//! The only code in fx that writes to Felix, and only `fx run`, `fx bind` and
//! `fx unbind` reach it (I13).
//!
//! It has three write methods: a cache put on `modules`, under a key the
//! module store names by the content's hash, a conditional publish on
//! `sys.intake`, and a conditional publish on `sys.names.in`. Nothing else in
//! fx names this module but `fx run`'s and `fx bind`'s, and a test fails if
//! this file calls anything else that writes.

use std::sync::Arc;
use std::time::Duration;

use felix_client::{Client, ConditionalWrite};
use felixd_core::names;
use nl_names::REQUESTS;

use ninelives_reader::conn::Conn;
use ninelives_reader::felix::read_error;
use ninelives_reader::walk::ReadError;

/// What a conditional publish on `sys.intake` or `sys.names.in` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Published {
    /// Written at this offset.
    Written(u64),
    /// Not written, because the stream's next offset is this.
    Refused(u64),
}

/// Why a write failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WriteError {
    /// Felix answered that nothing was written: refused, or not served yet.
    NotWritten(ReadError),
    /// No answer came, so the write may have landed.
    Unknown(String),
}

/// Writes for `fx run`, `fx bind` and `fx unbind`, and nothing else.
pub(crate) trait Intake {
    /// Stores `value` under `key` in the `modules` cache.
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError>;

    /// Publishes `payload` on `sys.intake` if its next offset is `expected`.
    async fn publish_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError>;

    /// Publishes `payload` on `sys.names.in` if its next offset is
    /// `expected`: a request to the name service, for `fx bind` and
    /// `fx unbind`.
    async fn publish_name_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError>;
}

/// [`Intake`] on Felix, as the user.
pub(crate) struct Submitter {
    client: Arc<Client>,
    tenant: String,
    namespace: String,
    system: String,
    timeout: Duration,
}

impl Submitter {
    /// Writes through `client`, a connection [`ninelives_reader::felix::client`] made.
    pub(crate) fn over(client: Arc<Client>, conn: &Conn) -> Submitter {
        Submitter {
            client,
            tenant: conn.tenant.clone(),
            namespace: conn.namespace.clone(),
            system: format!("{}.sys", conn.namespace),
            timeout: conn.timeout,
        }
    }

    fn lost(&self) -> WriteError {
        WriteError::Unknown(format!(
            "no answer within {} seconds",
            self.timeout.as_secs()
        ))
    }
}

/// An error Felix answered with, which says nothing was written; anything
/// else may have been.
fn answered(error: &anyhow::Error) -> WriteError {
    match read_error(error) {
        ReadError::Failed(why) | ReadError::Refused(why) => WriteError::Unknown(why),
        refused => WriteError::NotWritten(refused),
    }
}

impl Intake for Submitter {
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        let put = self.client.cache_put(
            &self.tenant,
            &self.namespace,
            names::MODULES,
            key,
            value.into(),
            None,
        );
        match tokio::time::timeout(self.timeout, put).await {
            Err(_) => Err(self.lost()),
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(answered(&error)),
        }
    }

    async fn publish_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let publish = self.client.publish_if(
            &self.tenant,
            &self.system,
            names::INTAKE,
            None,
            vec![payload],
            expected,
        );
        self.conditional(publish).await
    }

    async fn publish_name_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let publish = self.client.publish_if(
            &self.tenant,
            &self.system,
            REQUESTS,
            None,
            vec![payload],
            expected,
        );
        self.conditional(publish).await
    }
}

impl Submitter {
    /// What a conditional publish answered, within the timeout.
    async fn conditional(
        &self,
        publish: impl Future<Output = anyhow::Result<ConditionalWrite>>,
    ) -> Result<Published, WriteError> {
        match tokio::time::timeout(self.timeout, publish).await {
            Err(_) => Err(self.lost()),
            Ok(Ok(ConditionalWrite::Written { offset })) => Ok(Published::Written(offset)),
            Ok(Ok(ConditionalWrite::Refused { tail })) => Ok(Published::Refused(tail)),
            Ok(Err(error)) => Err(answered(&error)),
        }
    }
}

#[cfg(test)]
mod tests {
    /// The code of a source file, without its tests.
    fn code(source: &str) -> String {
        source
            .split("#[cfg(test)]")
            .next()
            .unwrap()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    #[test]
    fn i13_fx_writes_only_modules_an_intake_request_and_a_names_request() {
        let code = code(include_str!("intake.rs"));
        // The only calls on the client are these three, each to its one place.
        let calls: Vec<&str> = code
            .match_indices("self.client.")
            .map(|(i, _)| {
                let rest = &code[i + "self.client.".len()..];
                &rest[..rest.find('(').unwrap()]
            })
            .collect();
        assert_eq!(calls, ["cache_put", "publish_if", "publish_if"]);
        assert!(code.contains("&self.namespace,names::MODULES,key,"));
        assert!(code.contains("&self.system,names::INTAKE,None,vec![payload],expected,"));
        assert!(code.contains("&self.system,REQUESTS,None,vec![payload],expected,"));
        assert_eq!(nl_names::REQUESTS, "sys.names.in");
        // A conditional publish of one record, never an append.
        for other in [
            "publish(",
            "publish_batch",
            "commit",
            "cache_delete",
            "trim",
            "lease",
        ] {
            assert!(!code.contains(other), "intake.rs names {other}");
        }
    }

    #[test]
    fn i13_only_fx_run_and_bind_reach_the_writes() {
        for (file, source) in [
            ("at.rs", include_str!("at.rs")),
            ("cat.rs", include_str!("cat.rs")),
            ("ls.rs", include_str!("ls.rs")),
            ("names.rs", include_str!("../../reader/src/names.rs")),
            ("config.rs", include_str!("config.rs")),
            ("conn.rs", include_str!("../../reader/src/conn.rs")),
            ("felix.rs", include_str!("../../reader/src/felix.rs")),
            ("path.rs", include_str!("../../reader/src/path.rs")),
            ("formats.rs", include_str!("../../reader/src/formats.rs")),
            ("render.rs", include_str!("render.rs")),
            ("walk.rs", include_str!("../../reader/src/walk.rs")),
            ("whatif.rs", include_str!("whatif.rs")),
        ] {
            let code = code(source);
            for name in [
                "intake::",
                "Intake",
                "Submitter",
                "put_module",
                "publish_request",
                "publish_name_request",
            ] {
                assert!(!code.contains(name), "{file} names {name}");
            }
        }
        // run.rs publishes only on sys.intake, bind.rs only on
        // sys.names.in, and neither puts what the other does.
        let run = code(include_str!("run.rs"));
        assert!(!run.contains("publish_name_request"));
        let bind = code(include_str!("bind.rs"));
        for other in ["put_module", "publish_request("] {
            assert!(!bind.contains(other), "bind.rs names {other}");
        }
        assert!(bind.contains("publish_name_request"));
        // main.rs makes the writer only for fx run and fx bind or unbind.
        let main = code(include_str!("main.rs"));
        assert_eq!(main.matches("Submitter::over").count(), 2);
        assert_eq!(main.matches("felix::client(").count(), 2);
        let arm = |start: &str| {
            let rest = &main[main.find(start).unwrap() + start.len()..];
            rest[..rest.find("Command::").unwrap_or(rest.len())].to_owned()
        };
        let (run_arm, bind_arm) = (arm("Command::Run{"), arm("Command::Bind{"));
        for arm in [&run_arm, &bind_arm] {
            assert!(arm.contains("Submitter::over"));
            assert!(arm.contains("felix::client("));
        }
    }
}
