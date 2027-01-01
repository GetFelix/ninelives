use std::sync::Mutex;

use felixd_core::node::Drain;
use ninelives_reader::walk::ReadError;

use super::*;

type PutCall = (Option<String>, String, Vec<u8>);

#[derive(Default)]
struct FakeDrains {
    puts: Mutex<Vec<PutCall>>,
    deletes: Mutex<Vec<(Option<String>, String)>>,
}

impl Drains for FakeDrains {
    async fn put_drain(
        &self,
        namespace: Option<&str>,
        node: &str,
        value: Vec<u8>,
    ) -> Result<(), WriteError> {
        self.puts
            .lock()
            .unwrap()
            .push((namespace.map(str::to_owned), node.to_owned(), value));
        Ok(())
    }

    async fn delete_drain(&self, namespace: Option<&str>, node: &str) -> Result<(), WriteError> {
        self.deletes
            .lock()
            .unwrap()
            .push((namespace.map(str::to_owned), node.to_owned()));
        Ok(())
    }
}

#[test]
fn encode_mark_round_trips_and_forces_nonzero_nonce() {
    let plain = Drain::decode(&encode_mark(0, false)).unwrap();
    assert_ne!(plain.nonce, 0);
    assert!(!plain.returning);

    let returning = Drain::decode(&encode_mark(42, true)).unwrap();
    assert_eq!(returning.nonce, 43);
    assert!(returning.returning);
}

#[tokio::test]
async fn mark_and_lift_validate_node_id_and_write_expected_payload() {
    let fake = FakeDrains::default();
    let err = mark(&fake, None, "bad/node", 10, false).await.unwrap_err();
    assert!(matches!(err, WriteError::NotWritten(ReadError::Refused(_))));

    mark(&fake, Some("default"), "worker-1", 100, true)
        .await
        .unwrap();
    lift(&fake, Some("default"), "worker-1").await.unwrap();

    let puts = fake.puts.lock().unwrap();
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].0.as_deref(), Some("default"));
    assert_eq!(puts[0].1, "worker-1");
    let decoded = Drain::decode(&puts[0].2).unwrap();
    assert_eq!(decoded.nonce, 101);
    assert!(decoded.returning);

    let deletes = fake.deletes.lock().unwrap();
    assert_eq!(
        deletes.as_slice(),
        [(Some("default".to_owned()), "worker-1".to_owned())]
    );
}
