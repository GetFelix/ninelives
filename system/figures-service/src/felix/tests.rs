use super::*;
use crate::machine::tests::Machine;

/// Its files are read at each new connection, and an error names the file and
/// nothing that is in it.
#[tokio::test]
async fn files_that_cannot_be_used() {
    let dir = Machine::new();
    dir.write("ca", "SECRET");
    let mut sender = Sender::new(Felix {
        brokers: vec!["127.0.0.1:1".parse().unwrap()],
        server_name: "localhost".to_owned(),
        tenant: "cluster".to_owned(),
        namespace: "system".to_owned(),
        token_file: dir.0.join("token"),
        ca_file: dir.0.join("ca"),
        identity: None,
    });
    let why = format!("{:#}", sender.send(b"{}".to_vec()).await.unwrap_err());
    assert!(why.contains("/ca") && !why.contains("SECRET"), "{why}");
}
