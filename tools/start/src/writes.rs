//! The only code in this crate that writes to Felix (I13).
//!
//! It has four write methods: a cache put on `modules`, under a key the
//! module store names by the content's hash, a conditional publish on
//! `sys.intake`, and a conditional publish on `sys.intake` of the namespace
//! the controllers run in, for a typed request, and a cache put on
//! `credentials` there, of a value that is sealed already. Tests fail if this file calls
//! anything else that writes, or if another file names the client.

use std::sync::Arc;
use std::time::Duration;

use felix_client::{AckMode, Client, ConditionalWrite};
use felixd_core::names;
use ninelives_reader::conn::Conn;
use ninelives_reader::credentials::CACHE;
use ninelives_reader::felix::{self, Felix, read_error};
use ninelives_reader::path::valid_id;
use ninelives_reader::walk::ReadError;

/// Namespace where `nl-vm-console` reads console session input frames.
pub const CONSOLE_NAMESPACE: &str = "system-consoles";

/// What a conditional publish did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Published {
    /// Written at this offset.
    Written(u64),
    /// Not written, because the stream's next offset is this.
    Refused(u64),
}

/// Why a write failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Felix answered that nothing was written: refused, or not served yet.
    NotWritten(ReadError),
    /// No answer came, so the write may have landed.
    Unknown(String),
}

/// What asking for a workload writes, and nothing else.
#[allow(async_fn_in_trait)] // As the reader's `Log`.
pub trait Intake {
    /// Stores `value` under `key` in the `modules` cache.
    async fn put_module(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError>;

    /// Publishes `payload` on `sys.intake` if its next offset is `expected`.
    async fn publish_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError>;
}

/// What a typed request writes, and nothing else.
#[allow(async_fn_in_trait)] // As the reader's `Log`.
pub trait Requests {
    /// Publishes `payload` on `sys.intake` of the namespace the controllers
    /// run in ([`crate::typed::CONTROL`]) if its next offset is `expected`.
    async fn publish_typed(&self, payload: Vec<u8>, expected: u64)
    -> Result<Published, WriteError>;
}

/// What setting a credential writes beside its request, and nothing else.
#[allow(async_fn_in_trait)] // As the reader's `Log`.
pub trait Values {
    /// Stores `value`, which is sealed, under `key` in the `credentials` cache
    /// of the namespace the controllers run in, for a day. A core machine that
    /// takes the request puts it there for good.
    async fn put_sealed(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError>;
}

/// What a VM serial console session writes, and nothing else.
#[allow(async_fn_in_trait)] // As the reader's `Log`.
pub trait Console {
    /// Publishes one session input frame on `plg.vm.console.<vm>.in` in
    /// [`CONSOLE_NAMESPACE`] (`system-consoles`).
    async fn publish_console(&self, vm: &str, payload: Vec<u8>) -> Result<(), WriteError>;
}

/// What draining or undraining a machine writes, and nothing else.
#[allow(async_fn_in_trait)] // As the reader's `Log`.
pub trait Drains {
    /// Stores a drain mark under `node` in felixd's `drains` cache (with no TTL).
    async fn put_drain(
        &self,
        namespace: Option<&str>,
        node: &str,
        value: Vec<u8>,
    ) -> Result<(), WriteError>;

    /// Removes `node`'s drain mark from felixd's `drains` cache.
    async fn delete_drain(&self, namespace: Option<&str>, node: &str) -> Result<(), WriteError>;
}

/// How long a sealed value waits for its request.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Connects as the user, to read and to ask.
pub async fn connect(conn: &Conn) -> anyhow::Result<(Felix, Submitter)> {
    let client = felix::client(conn).await?;
    let submitter = Submitter {
        client: Arc::clone(&client),
        tenant: conn.tenant.clone(),
        namespace: conn.namespace.clone(),
        system: format!("{}.sys", conn.namespace),
        control: format!("{}.sys", crate::typed::CONTROL),
        timeout: conn.timeout,
    };
    Ok((Felix::over(client, conn), submitter))
}

/// [`Intake`] on Felix, as the user.
pub struct Submitter {
    client: Arc<Client>,
    tenant: String,
    namespace: String,
    system: String,
    /// The system namespace of the controllers' namespace.
    control: String,
    timeout: Duration,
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
        within(self.timeout, put).await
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
        within(self.timeout, publish).await.map(Published::from)
    }
}

impl Requests for Submitter {
    async fn publish_typed(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let publish = self.client.publish_if(
            &self.tenant,
            &self.control,
            names::INTAKE,
            None,
            vec![payload],
            expected,
        );
        within(self.timeout, publish).await.map(Published::from)
    }
}

impl Values for Submitter {
    async fn put_sealed(&self, key: &str, value: Vec<u8>) -> Result<(), WriteError> {
        let put = self.client.cache_put(
            &self.tenant,
            crate::typed::CONTROL,
            CACHE,
            key,
            value.into(),
            Some(DAY_MS),
        );
        within(self.timeout, put).await
    }
}

impl Console for Submitter {
    async fn publish_console(&self, vm: &str, payload: Vec<u8>) -> Result<(), WriteError> {
        if !valid_id(vm) {
            return Err(WriteError::NotWritten(ReadError::Refused(
                "not a valid VM name".to_owned(),
            )));
        }
        let stream = format!("plg.vm.console.{vm}.in");
        let pub_call = self.client.publish(
            &self.tenant,
            CONSOLE_NAMESPACE,
            &stream,
            payload,
            AckMode::PerMessage,
        );
        within(self.timeout, pub_call).await.map(|_| ())
    }
}

impl Drains for Submitter {
    async fn put_drain(
        &self,
        namespace: Option<&str>,
        node: &str,
        value: Vec<u8>,
    ) -> Result<(), WriteError> {
        if !valid_id(node) {
            return Err(WriteError::NotWritten(ReadError::Refused(
                "not a valid machine id".to_owned(),
            )));
        }
        let ns = namespace.unwrap_or(&self.namespace);
        let put = self
            .client
            .cache_put(&self.tenant, ns, names::DRAINS, node, value.into(), None);
        within(self.timeout, put).await
    }

    async fn delete_drain(&self, namespace: Option<&str>, node: &str) -> Result<(), WriteError> {
        if !valid_id(node) {
            return Err(WriteError::NotWritten(ReadError::Refused(
                "not a valid machine id".to_owned(),
            )));
        }
        let ns = namespace.unwrap_or(&self.namespace);
        let del = self
            .client
            .cache_delete(&self.tenant, ns, names::DRAINS, node);
        within(self.timeout, del).await.map(|_| ())
    }
}

impl From<ConditionalWrite> for Published {
    fn from(write: ConditionalWrite) -> Self {
        match write {
            ConditionalWrite::Written { offset } => Published::Written(offset),
            ConditionalWrite::Refused { tail } => Published::Refused(tail),
        }
    }
}

/// What the write `call` answered within `timeout`. An error Felix answered
/// with says nothing was written; after anything else it may have been.
pub async fn within<T>(
    timeout: Duration,
    call: impl Future<Output = anyhow::Result<T>>,
) -> Result<T, WriteError> {
    match tokio::time::timeout(timeout, call).await {
        Err(_) => Err(WriteError::Unknown(format!(
            "no answer within {} seconds",
            timeout.as_secs()
        ))),
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(error)) => Err(match read_error(&error) {
            ReadError::Failed(why) | ReadError::Refused(why) => WriteError::Unknown(why),
            refused => WriteError::NotWritten(refused),
        }),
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
    fn i13_it_writes_only_modules_sealed_values_intake_requests_vm_console_and_drains() {
        let code = code(include_str!("writes.rs"));
        // The only calls on the client are these seven, each to its one place.
        let calls: Vec<&str> = code
            .match_indices("self.client.")
            .map(|(i, _)| {
                let rest = &code[i + "self.client.".len()..];
                &rest[..rest.find('(').unwrap()]
            })
            .collect();
        assert_eq!(
            calls,
            [
                "cache_put",
                "publish_if",
                "publish_if",
                "cache_put",
                "publish",
                "cache_put",
                "cache_delete",
            ]
        );
        // Nor does it go round `self.client`: `connect` makes the client and
        // hands it on without calling it.
        assert_eq!(code.matches("client.").count(), calls.len() + 1);
        assert!(code.contains("client:Arc::clone(&client),"));
        assert!(code.contains("letclient=felix::client(conn).await?;"));
        assert!(code.contains("&self.namespace,names::MODULES,key,"));
        assert!(code.contains("&self.system,names::INTAKE,None,vec![payload],expected,"));
        assert!(code.contains("&self.control,names::INTAKE,None,vec![payload],expected,"));
        assert!(code.contains("control:format!(\"{}.sys\",crate::typed::CONTROL),"));
        assert!(code.contains("&self.tenant,crate::typed::CONTROL,CACHE,key,"));
        assert!(code.contains("letstream=format!(\"plg.vm.console.{vm}.in\");"));
        assert!(
            code.contains("&self.tenant,CONSOLE_NAMESPACE,&stream,payload,AckMode::PerMessage,")
        );
        assert!(code.contains(".cache_put(&self.tenant,ns,names::DRAINS,node,value.into(),None)"));
        assert!(code.contains(".cache_delete(&self.tenant,ns,names::DRAINS,node)"));
        assert_eq!(
            (
                crate::typed::CONTROL,
                super::CACHE,
                super::CONSOLE_NAMESPACE,
                felixd_core::names::DRAINS,
            ),
            ("system", "credentials", "system-consoles", "drains")
        );
        for other in ["publish_batch", "commit", "trim", "lease"] {
            assert!(!code.contains(other), "writes.rs names {other}");
        }
    }

    #[test]
    fn i13_only_asking_reaches_the_writes() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut seen = Vec::new();
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                // Beside a module there are only its tests, so no code is
                // left out here.
                let mut inside = std::fs::read_dir(&path).unwrap();
                assert!(inside.all(|f| f.unwrap().file_name() == "tests.rs"));
                continue;
            }
            if file == "writes.rs" {
                continue;
            }
            let code = code(&std::fs::read_to_string(&path).unwrap());
            for name in ["felix_client", "felix::", "Submitter"] {
                assert!(!code.contains(name), "{file} names {name}");
            }
            // One file asks for a workload, one sends a typed request, one
            // puts a sealed value, one writes console input frames, and one
            // writes/deletes drain marks; the check before a start can do none.
            for write in [".put_module(", ".publish_request("] {
                assert!(
                    file == "ask.rs" || !code.contains(write),
                    "{file} calls {write}"
                );
            }
            for (write, by) in [
                (".publish_typed(", "typed.rs"),
                (".put_sealed(", "credential.rs"),
                (".publish_console(", "console.rs"),
                (".put_drain(", "drain.rs"),
                (".delete_drain(", "drain.rs"),
            ] {
                assert!(file == by || !code.contains(write), "{file} calls {write}");
            }
            if file == "ready.rs" {
                for name in ["Intake", "crate::writes", "ask("] {
                    assert!(!code.contains(name), "{file} names {name}");
                }
            }
            seen.push(file);
        }
        seen.sort();
        assert_eq!(
            seen,
            [
                "ask.rs",
                "backup.rs",
                "console.rs",
                "contract.rs",
                "credential.rs",
                "drain.rs",
                "expect.rs",
                "lib.rs",
                "library.rs",
                "ready.rs",
                "run.rs",
                "start.rs",
                "stop.rs",
                "typed.rs",
                "vm.rs"
            ]
        );
    }
}
