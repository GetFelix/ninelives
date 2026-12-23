//! TPM transports for tests: swtpm's command port, recording as it goes,
//! and a transcript played back; and credentials made by tpm2-tools.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io::{self, Read, Write};
use std::net::TcpStream;

use super::Public;
use super::command::Transport;

/// A credential for `ak` under `ek`. Live, tpm2-tools makes it in
/// software and it is kept in `vectors/credential.bin` when recording;
/// replayed, the kept one is used, so the command matches the transcript.
pub(crate) fn credential(
    ek: &Public,
    ak: &Public,
    secret: &[u8; 32],
    recorded: &[u8],
    kept_as: &str,
) -> (Vec<u8>, Vec<u8>) {
    let file = if std::env::var("NINELIVES_SWTPM").is_ok() {
        let dir = std::env::temp_dir().join(format!("nl-mkcred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut sized_ek = (ek.encoded.len() as u16).to_be_bytes().to_vec();
        sized_ek.extend_from_slice(&ek.encoded);
        std::fs::write(dir.join("ek.pub"), sized_ek).unwrap();
        std::fs::write(dir.join("secret"), secret).unwrap();
        let name: String = ak.name().iter().map(|b| format!("{b:02x}")).collect();
        let status = std::process::Command::new("tpm2_makecredential")
            .args(["-T", "none", "-e"])
            .arg(dir.join("ek.pub"))
            .arg("-s")
            .arg(dir.join("secret"))
            .args(["-n", &name, "-o"])
            .arg(dir.join("cred"))
            .status()
            .unwrap();
        assert!(status.success());
        let file = std::fs::read(dir.join("cred")).unwrap();
        if let Ok(path) = std::env::var("NINELIVES_SWTPM_RECORD") {
            let kept = std::path::Path::new(&path).with_file_name(kept_as);
            std::fs::write(kept, &file).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
        file
    } else {
        recorded.to_vec()
    };
    // tpm2-tools' file: a magic, a version, then the TPM2B_ID_OBJECT and
    // the TPM2B_ENCRYPTED_SECRET.
    let mut r = crate::tpm::Reader::new(&file[8..]);
    let blob = r.sized(1024).unwrap().to_vec();
    let secret = r.sized(1024).unwrap().to_vec();
    r.end().unwrap();
    (blob, secret)
}

/// swtpm's command port: raw commands, each answered whole.
pub(crate) struct Swtpm {
    pub(crate) stream: TcpStream,
    pub(crate) record: Option<Vec<u8>>,
}

impl Transport for Swtpm {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.stream.write_all(command)?;
        let mut header = [0u8; 10];
        self.stream.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
        let mut rest = vec![0u8; size.saturating_sub(10)];
        self.stream.read_exact(&mut rest)?;
        let mut response = header.to_vec();
        response.extend_from_slice(&rest);
        if let Some(record) = &mut self.record {
            for part in [command, &response] {
                record.extend_from_slice(&(part.len() as u32).to_be_bytes());
                record.extend_from_slice(part);
            }
        }
        Ok(response)
    }
}

/// The transcript, played back: each command must be the recorded one.
pub(crate) struct Replay<'a> {
    pub(crate) rest: &'a [u8],
}

impl Replay<'_> {
    pub(crate) fn next(&mut self) -> Vec<u8> {
        let len = u32::from_be_bytes(self.rest[..4].try_into().unwrap()) as usize;
        let part = self.rest[4..4 + len].to_vec();
        self.rest = &self.rest[4 + len..];
        part
    }
}

impl Transport for Replay<'_> {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        let expected = self.next();
        assert_eq!(
            command,
            expected.as_slice(),
            "a command differs from the transcript"
        );
        Ok(self.next())
    }
}
