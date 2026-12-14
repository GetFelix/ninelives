use super::*;

#[test]
fn output_is_held_up_to_the_bound_and_the_rest_is_counted() {
    let mut held = Held::default();
    assert!(!held.keep(b"hello\n"));
    assert_eq!(held.bytes(), b"hello\n");
    assert_eq!(held.dropped(), 0);

    let big = vec![b'x'; HELD_MAX];
    assert!(held.keep(&big), "the first loss is reported");
    assert_eq!(held.bytes().len(), HELD_MAX);
    assert_eq!(held.dropped(), 6);
    assert!(
        held.bytes().starts_with(b"hello\n"),
        "the oldest bytes stay"
    );

    assert!(!held.keep(b"more"), "a later loss is only counted");
    assert_eq!(held.dropped(), 10);
    assert_eq!(held.bytes().len(), HELD_MAX);
}

#[test]
fn an_empty_read_changes_nothing() {
    let mut held = Held::default();
    assert!(!held.keep(b""));
    assert!(held.bytes().is_empty());
    assert_eq!(held.dropped(), 0);
}

#[test]
fn a_wakeup_reads_a_bounded_amount() {
    assert!(READ_BYTES.saturating_mul(MAX_READS) <= HELD_MAX);
}

#[test]
fn held_output_is_handed_over_with_its_loss_and_then_empty() {
    let mut held = Held::default();
    assert_eq!(held.take(PENDING_MAX), None);
    held.keep(&vec![b'a'; HELD_MAX]);
    held.keep(b"lost");
    assert_eq!(held.take(HELD_MAX - 1), None, "no room yet: kept");
    let chunk = held.take(HELD_MAX);
    assert_eq!(
        chunk.as_ref().map(|c| (c.dropped, c.bytes.len())),
        Some((4, HELD_MAX))
    );
    assert!(held.bytes().is_empty());
    assert_eq!(held.take(PENDING_MAX), None);
    assert_eq!(held.dropped(), 4, "the total is kept");

    held.keep(b"next");
    let chunk = held.take(PENDING_MAX);
    assert_eq!(chunk.map(|c| c.dropped), Some(0), "the loss is told once");
}

#[test]
fn a_chunk_after_a_loss_says_so_first() {
    let lossless = Chunk {
        dropped: 0,
        bytes: b"line\n".to_vec(),
    };
    assert_eq!(lossless.file_bytes(), b"line\n");
    let lossy = Chunk {
        dropped: 12,
        bytes: b"line\n".to_vec(),
    };
    assert_eq!(
        lossy.file_bytes(),
        b"\nninelives-init: dropped 12 bytes of output\nline\n"
    );
}

#[test]
fn a_file_rotates_before_it_passes_the_bound() {
    assert!(
        !rotate(0, HELD_MAX, FILE_MAX),
        "an empty file is never rotated"
    );
    assert!(!rotate(FILE_MAX - 10, 10, FILE_MAX));
    assert!(rotate(FILE_MAX - 10, 11, FILE_MAX));
    assert!(rotate(FILE_MAX, 1, FILE_MAX));
    assert!(!rotate(1, 0, FILE_MAX));
    // Two files of at most one bound and one chunk each: I15's 32 MiB.
    assert!((FILE_MAX + HELD_MAX as u64 + 64) * 2 <= 33 << 20);
}

/// A scratch `$DATA` with `init/output` in it, removed when dropped.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("ninelives-output-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("init/output")).unwrap();
        Scratch(dir)
    }

    fn fd(&self) -> std::os::fd::OwnedFd {
        std::fs::File::open(&self.0).unwrap().into()
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.0.join("init/output").join(name)).ok()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn chunks_append_to_the_services_file_and_say_what_was_lost() {
    let scratch = Scratch::new("append");
    let mut files = files::Files::output(&scratch.fd()).unwrap();
    let chunk = |dropped, bytes: &[u8]| Chunk {
        dropped,
        bytes: bytes.to_vec(),
    };
    files.write("time", &chunk(0, b"one\n")).unwrap();
    files.write("time", &chunk(5, b"two\n")).unwrap();
    files.write("network", &chunk(0, b"up\n")).unwrap();
    assert_eq!(
        scratch.read("time").unwrap(),
        b"one\n\nninelives-init: dropped 5 bytes of output\ntwo\n"
    );
    assert_eq!(scratch.read("network").unwrap(), b"up\n");
    assert_eq!(scratch.read("time.1"), None);
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_file_rotates_and_the_older_one_is_replaced() {
    let scratch = Scratch::new("rotate");
    let mut files = files::Files::output(&scratch.fd()).unwrap();
    let big = Chunk {
        dropped: 0,
        bytes: vec![b'a'; usize::try_from(FILE_MAX).unwrap()],
    };
    files.write("time", &big).unwrap();
    let small = |b: u8| Chunk {
        dropped: 0,
        bytes: vec![b; 3],
    };
    files.write("time", &small(b'b')).unwrap();
    assert_eq!(scratch.read("time").unwrap(), b"bbb");
    assert_eq!(scratch.read("time.1").unwrap().len(), big.bytes.len());

    // A file opened afresh, as after a worker restart, keeps its size.
    let mut again = files::Files::output(&scratch.fd()).unwrap();
    again.write("time", &big).unwrap();
    assert_eq!(scratch.read("time").unwrap().len(), big.bytes.len());
    assert_eq!(scratch.read("time.1").unwrap(), b"bbb");
}

#[cfg(target_os = "linux")]
#[test]
fn a_link_in_place_of_a_file_is_refused() {
    let scratch = Scratch::new("link");
    std::os::unix::fs::symlink("/etc/hostname", scratch.0.join("init/output/time")).unwrap();
    let mut files = files::Files::output(&scratch.fd()).unwrap();
    let chunk = Chunk {
        dropped: 0,
        bytes: b"x".to_vec(),
    };
    assert!(files.write("time", &chunk).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn records_append_to_their_file_and_rotate_at_their_own_bound() {
    use crate::record::journal;
    let scratch = Scratch::new("records");
    let mut files = files::Files::open(&scratch.fd(), "init", 8).unwrap();
    files.append(journal::FILE, b"one\n").unwrap();
    files.append(journal::FILE, b"two\n").unwrap();
    files.append(journal::FILE, b"three\n").unwrap();
    let read = |name: &str| std::fs::read(scratch.0.join("init").join(name)).ok();
    assert_eq!(read(journal::FILE).unwrap(), b"three\n");
    assert_eq!(read(journal::OLDER).unwrap(), b"one\ntwo\n");
    let mode = std::fs::metadata(scratch.0.join("init").join(journal::FILE)).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
        0o600
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_durable_sync_needs_a_file_written_to() {
    use crate::record::journal;
    let scratch = Scratch::new("durable");
    let mut files = files::Files::open(&scratch.fd(), "init", journal::FILE_MAX).unwrap();
    // Nothing appended, so nothing of a record can be on the disk.
    assert_eq!(
        files.sync_durable(journal::FILE),
        Err(rustix::io::Errno::BADF)
    );
    files.append(journal::FILE, b"one\n").unwrap();
    assert_eq!(files.sync_durable(journal::FILE), Ok(()));
}

#[test]
fn the_launcher_loss_count_reads_both_records_files_whole() {
    use crate::record::journal;
    const { assert!(journal::READ_MAX >= journal::FILE_MAX + PENDING_MAX as u64) };
}

#[test]
fn two_records_files_stay_under_the_inits_quota() {
    use crate::record::journal;
    // I15: 8 MiB of records, with room left for the blocks that are not
    // the records themselves.
    const { assert!(journal::FILE_MAX * 2 + (64 << 10) <= 8 << 20) };
    const { assert!(PENDING_MAX as u64 <= journal::FILE_MAX) };
}

#[cfg(target_os = "linux")]
#[test]
fn the_end_of_the_records_file_is_read_before_it_is_appended_to() {
    use crate::record::journal;
    let scratch = Scratch::new("tail");
    let mut files = files::Files::open(&scratch.fd(), "init", journal::FILE_MAX).unwrap();
    assert_eq!(files.tail(journal::FILE, 4).unwrap(), None);
    files.append(journal::FILE, b"one\ntwo\n").unwrap();
    files.sync(journal::FILE).unwrap();
    assert_eq!(
        files.tail(journal::FILE, 4).unwrap(),
        Some((b"two\n".to_vec(), false))
    );
    assert_eq!(
        files.tail(journal::FILE, 64).unwrap(),
        Some((b"one\ntwo\n".to_vec(), true))
    );
    std::os::unix::fs::symlink("/etc/hostname", scratch.0.join("init/link")).unwrap();
    assert!(files.tail("link", 64).is_err());
}
