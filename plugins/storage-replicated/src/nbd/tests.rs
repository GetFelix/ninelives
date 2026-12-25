#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Cursor;
use std::os::unix::net::UnixStream;
use std::thread;

use super::*;

struct Mem {
    bytes: Vec<u8>,
    flushes: usize,
    fail: Option<u32>,
}

impl Disk for Mem {
    fn length(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        let o = offset as usize;
        data.copy_from_slice(&self.bytes[o..o + data.len()]);
        Ok(())
    }
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
        if let Some(e) = self.fail {
            return Err(e);
        }
        let o = offset as usize;
        self.bytes[o..o + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
        let o = offset as usize;
        self.bytes[o..o + length as usize].fill(0);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), u32> {
        self.flushes += 1;
        Ok(())
    }
}

const LEN: u64 = 1 << 20;

fn option(code: u32, body: &[u8]) -> Vec<u8> {
    let mut out = IHAVEOPT.to_be_bytes().to_vec();
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn go(name: &str, infos: &[u16]) -> Vec<u8> {
    let mut body = (name.len() as u32).to_be_bytes().to_vec();
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&(infos.len() as u16).to_be_bytes());
    for i in infos {
        body.extend_from_slice(&i.to_be_bytes());
    }
    option(OPT_GO, &body)
}

/// Option replies: (option, type, data), read from what the server wrote
/// after its 18-byte greeting.
fn replies(mut out: &[u8]) -> Vec<(u32, u32, Vec<u8>)> {
    let mut got = Vec::new();
    while out.len() >= 20 {
        assert_eq!(
            u64::from_be_bytes(out[..8].try_into().unwrap()),
            OPT_REPLY_MAGIC
        );
        let option = u32::from_be_bytes(out[8..12].try_into().unwrap());
        let kind = u32::from_be_bytes(out[12..16].try_into().unwrap());
        let len = u32::from_be_bytes(out[16..20].try_into().unwrap()) as usize;
        got.push((option, kind, out[20..20 + len].to_vec()));
        out = &out[20 + len..];
    }
    got
}

struct Script {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn script(parts: &[Vec<u8>]) -> Script {
    Script {
        input: Cursor::new(parts.concat()),
        output: Vec::new(),
    }
}

const FLAGS: [u8; 4] = [0, 0, 0, 3];

#[test]
fn go_names_the_export_and_offers_the_block_size() {
    let mut s = script(&[
        FLAGS.to_vec(),
        option(99, &[]),
        go("other", &[]),
        go("v1", &[INFO_BLOCK_SIZE]),
    ]);
    negotiate(&mut s, "v1", LEN).unwrap();
    assert_eq!(&s.output[..8], b"NBDMAGIC");
    let got = replies(&s.output[18..]);
    assert_eq!(got[0].1, REP_ERR_UNSUP);
    assert_eq!(got[1].1, REP_ERR_UNKNOWN);
    assert_eq!(got[2], (OPT_GO, REP_INFO, info_export(LEN)));
    assert_eq!(got[3], (OPT_GO, REP_INFO, info_block_size()));
    assert_eq!(got[4].1, REP_ACK);
    assert_eq!(
        u32::from_be_bytes(got[3].2[10..14].try_into().unwrap()),
        MAX_PAYLOAD
    );
}

#[test]
fn negotiation_refuses_what_it_does_not_expect() {
    // A malformed GO gets an error and the client may go on; an option
    // body past the limit, an old-style client and a wrong export name
    // with EXPORT_NAME close the connection.
    let mut bad_go = go("v1", &[]);
    bad_go.push(0);
    let fixed = (bad_go.len() - 16) as u32;
    bad_go[12..16].copy_from_slice(&fixed.to_be_bytes());
    let mut s = script(&[FLAGS.to_vec(), bad_go, go("v1", &[])]);
    negotiate(&mut s, "v1", LEN).unwrap();
    assert_eq!(replies(&s.output[18..])[0].1, REP_ERR_INVALID);

    let mut long = IHAVEOPT.to_be_bytes().to_vec();
    long.extend_from_slice(&OPT_GO.to_be_bytes());
    long.extend_from_slice(&(MAX_OPTION + 1).to_be_bytes());
    assert!(matches!(
        negotiate(&mut script(&[FLAGS.to_vec(), long]), "v1", LEN),
        Err(Ended::Protocol(_))
    ));
    assert!(matches!(
        negotiate(&mut script(&[vec![0, 0, 0, 0]]), "v1", LEN),
        Err(Ended::Protocol(_))
    ));
    assert!(matches!(
        negotiate(&mut script(&[vec![0, 0, 0, 9]]), "v1", LEN),
        Err(Ended::Protocol(_))
    ));
    let s = &mut script(&[FLAGS.to_vec(), option(OPT_EXPORT_NAME, b"v2")]);
    assert!(matches!(negotiate(s, "v1", LEN), Err(Ended::Protocol(_))));
    let s = &mut script(&[FLAGS.to_vec(), option(OPT_ABORT, &[])]);
    assert!(matches!(negotiate(s, "v1", LEN), Err(Ended::Disconnected)));
}

#[test]
fn export_name_sends_the_padding_only_to_a_client_that_wants_it() {
    let mut s = script(&[vec![0, 0, 0, 1], option(OPT_EXPORT_NAME, b"v1")]);
    negotiate(&mut s, "v1", LEN).unwrap();
    assert_eq!(s.output.len(), 18 + 10 + 124);
    let mut s = script(&[FLAGS.to_vec(), option(OPT_EXPORT_NAME, b"v1")]);
    negotiate(&mut s, "v1", LEN).unwrap();
    assert_eq!(s.output.len(), 18 + 10);
}

fn request(flags: u16, command: u16, handle: u64, offset: u64, length: u32) -> Vec<u8> {
    let mut out = REQUEST_MAGIC.to_be_bytes().to_vec();
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&command.to_be_bytes());
    out.extend_from_slice(&handle.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out
}

/// (error, handle) of each simple reply, and the data after each read's.
fn answers(mut out: &[u8], reads: &[usize]) -> Vec<(u32, u64, Vec<u8>)> {
    let mut got = Vec::new();
    let mut reads = reads.iter();
    while out.len() >= 16 {
        assert_eq!(
            u32::from_be_bytes(out[..4].try_into().unwrap()),
            SIMPLE_REPLY_MAGIC
        );
        let error = u32::from_be_bytes(out[4..8].try_into().unwrap());
        let handle = u64::from_be_bytes(out[8..16].try_into().unwrap());
        out = &out[16..];
        let n = if handle >= 100 && error == 0 {
            *reads.next().unwrap()
        } else {
            0
        };
        got.push((error, handle, out[..n].to_vec()));
        out = &out[n..];
    }
    got
}

fn mem() -> Mem {
    Mem {
        bytes: vec![0; LEN as usize],
        flushes: 0,
        fail: None,
    }
}

#[test]
fn requests_are_applied_and_answered_in_order() {
    let mut write = request(CMD_FLAG_FUA, CMD_WRITE, 1, 10, 4);
    write.extend_from_slice(&[1, 2, 3, 4]);
    let mut s = script(&[
        write,
        request(0, CMD_WRITE_ZEROES, 2, 11, 2),
        request(0, CMD_FLUSH, 3, 0, 0),
        request(0, CMD_READ, 100, 10, 4),
        request(0, CMD_DISC, 4, 0, 0),
    ]);
    let mut disk = mem();
    assert!(matches!(transmit(&mut s, &mut disk), Ended::Disconnected));
    let got = answers(&s.output, &[4]);
    assert_eq!(
        got.iter().map(|a| (a.0, a.1)).collect::<Vec<_>>(),
        vec![(0, 1), (0, 2), (0, 3), (0, 100)]
    );
    assert_eq!(got[3].2, vec![1, 0, 0, 4]);
    assert_eq!(disk.flushes, 2);
}

#[test]
fn errors_keep_the_stream_in_step_and_overlong_requests_close_it() {
    let mut past = request(0, CMD_WRITE, 1, LEN - 2, 4);
    past.extend_from_slice(&[9; 4]);
    let mut failing = request(0, CMD_WRITE, 5, 0, 1);
    failing.push(1);
    let mut s = script(&[
        past,
        request(0, CMD_READ, 2, LEN, 1),
        request(0, CMD_WRITE_ZEROES, 3, u64::MAX, 2),
        request(0, 4, 4, 0, 1),
        request(0, CMD_FLUSH, 6, 1, 0),
        failing,
        request(0, CMD_DISC, 7, 0, 0),
    ]);
    let mut disk = mem();
    disk.fail = Some(EIO);
    assert!(matches!(transmit(&mut s, &mut disk), Ended::Disconnected));
    let got: Vec<_> = answers(&s.output, &[])
        .into_iter()
        .map(|a| (a.0, a.1))
        .collect();
    assert_eq!(
        got,
        vec![
            (ENOSPC, 1),
            (EINVAL, 2),
            (ENOSPC, 3),
            (EINVAL, 4),
            (EINVAL, 6),
            (EIO, 5)
        ]
    );

    for overlong in [
        request(0, CMD_WRITE, 1, 0, MAX_PAYLOAD + 1),
        request(0, CMD_READ, 1, 0, MAX_PAYLOAD + 1),
    ] {
        let mut s = script(&[overlong]);
        assert!(matches!(transmit(&mut s, &mut mem()), Ended::Protocol(_)));
        assert!(s.output.is_empty());
    }
    let mut s = script(&[request(8, CMD_WRITE, 1, 0, 0)]);
    assert!(matches!(transmit(&mut s, &mut mem()), Ended::Protocol(_)));
    let mut bad = request(0, CMD_FLUSH, 1, 0, 0);
    bad[0] = 0;
    assert!(matches!(
        transmit(&mut script(&[bad]), &mut mem()),
        Ended::Protocol(_)
    ));
}

#[test]
fn over_a_socket() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    let served = thread::spawn(move || {
        negotiate(&mut server, "v1", LEN).unwrap();
        let mut disk = mem();
        let ended = transmit(&mut server, &mut disk);
        (ended, disk.bytes[..3].to_vec())
    });
    let mut greeting = [0u8; 18];
    client.read_exact(&mut greeting).unwrap();
    client.write_all(&FLAGS).unwrap();
    client.write_all(&go("v1", &[])).unwrap();
    let mut reply = vec![0u8; 3 * 20 + 12 + 14];
    client.read_exact(&mut reply).unwrap();
    let mut write = request(0, CMD_WRITE, 1, 0, 3);
    write.extend_from_slice(&[7, 8, 9]);
    client.write_all(&write).unwrap();
    let mut answer = [0u8; 16];
    client.read_exact(&mut answer).unwrap();
    assert_eq!(&answer[4..8], &[0; 4]);
    client.write_all(&request(0, CMD_DISC, 2, 0, 0)).unwrap();
    let (ended, bytes) = served.join().unwrap();
    assert!(matches!(ended, Ended::Disconnected));
    assert_eq!(bytes, vec![7, 8, 9]);
}

fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn garbage_ends_the_connection_without_a_panic() {
    for seed in 0..5_000u64 {
        // After a real handshake prefix, so the option parser is reached.
        let mut s = script(&[
            FLAGS.to_vec(),
            IHAVEOPT.to_be_bytes().to_vec(),
            noise(seed, 40),
        ]);
        let _ = negotiate(&mut s, "v1", LEN);
        // A request header with a real magic, then noise.
        let mut s = script(&[REQUEST_MAGIC.to_be_bytes().to_vec(), noise(seed, 60)]);
        let _ = transmit(&mut s, &mut mem());
    }
}
