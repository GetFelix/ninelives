use super::*;
use crate::machine::tests::Machine;

#[test]
fn the_token_is_read_anew() {
    let dir = Machine::new();
    dir.write("token", "one\n");
    let file = TokenFile(dir.0.join("token"));
    assert_eq!(read_token(&file.0).unwrap(), "one");
    dir.write("token", "two");
    assert_eq!(read_token(&file.0).unwrap(), "two");
    for bad in ["", " \n", &"x".repeat(MAX_TOKEN + 1)] {
        dir.write("token", bad);
        let why = read_token(&file.0).unwrap_err().to_string();
        assert!(why.ends_with("holds no token"), "{why}");
    }
}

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
