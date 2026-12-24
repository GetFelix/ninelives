//! Backing a sparse file up into chunks and restoring it, on a real file.

#![cfg(all(feature = "host", target_os = "linux"))]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::MetadataExt as _;

use nl_vm_backup::{CHUNK, ChunkId, RepoKey, stored_chunks, write_chunk};

fn temp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("nl-vm-backup-{}-{name}", std::process::id()))
}

fn write_at(f: &mut File, at: u64, b: &[u8]) {
    f.seek(SeekFrom::Start(at)).unwrap();
    f.write_all(b).unwrap();
}

#[test]
fn back_up_and_restore_a_sparse_disk() {
    let src_path = temp("src");
    let length = 8 * CHUNK + 8192;
    let mut src = File::create(&src_path).unwrap();
    src.set_len(length).unwrap();
    write_at(&mut src, 10, b"boot sector");
    write_at(&mut src, 3 * CHUNK, &vec![0u8; 65536]); // written, but zeros
    write_at(&mut src, 5 * CHUNK + 7, b"middle");
    write_at(&mut src, 8 * CHUNK + 100, b"tail");
    src.sync_all().unwrap();
    let src = File::open(&src_path).unwrap();

    let key = RepoKey::new(&[7; 32]).unwrap();
    let mut bucket: HashMap<ChunkId, Vec<u8>> = HashMap::new();
    let mut listed = Vec::new();
    stored_chunks(&src, length, |offset, bytes| {
        let (id, object) = key.seal_chunk(bytes).unwrap();
        bucket.insert(id, object);
        listed.push((offset, id));
        Ok(())
    })
    .unwrap();
    // The zero chunk and the holes are not stored; the last chunk is short.
    let offsets: Vec<u64> = listed.iter().map(|(o, _)| *o).collect();
    assert_eq!(offsets, [0, 5 * CHUNK, 8 * CHUNK]);
    let last = key
        .open_chunk(&listed[2].1, bucket[&listed[2].1].clone())
        .unwrap();
    assert_eq!(last.len(), 8192);

    let dst_path = temp("dst");
    let dst = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&dst_path)
        .unwrap();
    dst.set_len(length).unwrap();
    for (offset, id) in &listed {
        let bytes = key.open_chunk(id, bucket[id].clone()).unwrap();
        write_chunk(&dst, *offset, &bytes).unwrap();
    }
    dst.sync_all().unwrap();
    assert_eq!(fs::read(&src_path).unwrap(), fs::read(&dst_path).unwrap());
    // The restored file keeps the holes: three chunks written, not nine.
    assert!(fs::metadata(&dst_path).unwrap().blocks() * 512 <= 3 * CHUNK);

    // A second backup of an unchanged disk names the same chunks, so it
    // uploads nothing new.
    let mut again = Vec::new();
    stored_chunks(&src, length, |offset, bytes| {
        again.push((offset, key.chunk_id(bytes)));
        Ok(())
    })
    .unwrap();
    assert_eq!(again, listed);
    let _ = fs::remove_file(src_path);
    let _ = fs::remove_file(dst_path);
}
