//! Writes `vma` files as the format's description has them, so that a test
//! can make any one thing in them wrong.

use crate::md5::md5;

pub(crate) const UUID: [u8; 16] = *b"0123456789abcdef";

/// Bytes of an extent's cluster: its device, its number, and 64 KiB or less.
pub(crate) struct Cluster(pub(crate) u8, pub(crate) u32, pub(crate) Vec<u8>);

pub(crate) struct File {
    pub(crate) head: Vec<u8>,
    pub(crate) extents: Vec<Vec<u8>>,
}

fn put(raw: &mut [u8], at: usize, bytes: &[u8]) {
    raw[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Sums `raw` again, with its MD5 at `at`.
pub(crate) fn sum(raw: &mut [u8], at: usize) {
    raw[at..at + 16].fill(0);
    let sum = md5(raw);
    put(raw, at, &sum);
}

pub(crate) fn head(configs: &[(&str, &[u8])], devices: &[(u8, &str, u64)]) -> Vec<u8> {
    let mut raw = vec![0; 12288];
    put(&mut raw, 0, b"VMA\0");
    put(&mut raw, 4, &1_u32.to_be_bytes());
    put(&mut raw, 8, &UUID);
    put(&mut raw, 24, &1_798_146_240_i64.to_be_bytes());
    // The first byte is unused, so that no blob is at 0.
    let mut blobs = vec![0];
    let mut blob = |bytes: &[u8]| {
        let at = u32::try_from(blobs.len()).unwrap();
        blobs.extend(u16::try_from(bytes.len()).unwrap().to_le_bytes());
        blobs.extend(bytes);
        at.to_be_bytes()
    };
    for (i, (name, data)) in configs.iter().enumerate() {
        let name = blob(format!("{name}\0").as_bytes());
        put(&mut raw, 2044 + i * 4, &name);
        let data = blob(data);
        put(&mut raw, 3068 + i * 4, &data);
    }
    for (id, name, size) in devices {
        let at = 4096 + usize::from(*id) * 32;
        let name = blob(format!("{name}\0").as_bytes());
        put(&mut raw, at, &name);
        put(&mut raw, at + 8, &size.to_be_bytes());
    }
    blobs.resize(blobs.len().next_multiple_of(512), 0);
    put(&mut raw, 48, &12288_u32.to_be_bytes());
    put(
        &mut raw,
        52,
        &u32::try_from(blobs.len()).unwrap().to_be_bytes(),
    );
    raw.extend(blobs);
    let len = u32::try_from(raw.len()).unwrap();
    put(&mut raw, 56, &len.to_be_bytes());
    sum(&mut raw, 32);
    raw
}

pub(crate) fn extent(clusters: &[Cluster]) -> Vec<u8> {
    let mut raw = vec![0; 512];
    put(&mut raw, 0, b"VMAE");
    put(&mut raw, 8, &UUID);
    let mut data = Vec::new();
    for (i, Cluster(id, number, bytes)) in clusters.iter().enumerate() {
        let mut mask = 0_u16;
        for (b, block) in bytes.chunks(4096).enumerate() {
            if block.iter().any(|b| *b != 0) {
                mask |= 1 << b;
                data.extend(block);
                data.resize(data.len().next_multiple_of(4096), 0);
            }
        }
        put(&mut raw, 40 + i * 8, &mask.to_be_bytes());
        raw[43 + i * 8] = *id;
        put(&mut raw, 44 + i * 8, &number.to_be_bytes());
    }
    let blocks = u16::try_from(data.len() / 4096).unwrap();
    put(&mut raw, 6, &blocks.to_be_bytes());
    sum(&mut raw, 24);
    raw.extend(data);
    raw
}

impl File {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut raw = self.head.clone();
        raw.extend(self.extents.concat());
        raw
    }
}

/// Bytes that aren't the same anywhere, with holes of zeros.
pub(crate) fn disk(len: usize, seed: u32) -> Vec<u8> {
    let mut n = seed;
    let mut raw: Vec<u8> = (0..len)
        .map(|_| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12345);
            n.to_be_bytes()[0] | 1
        })
        .collect();
    for (i, block) in raw.chunks_mut(4096).enumerate() {
        if i % 5 == 1 || (32..64).contains(&i) {
            block.fill(0);
        }
    }
    raw
}

/// The clusters of a disk, first to last.
pub(crate) fn clusters(id: u8, disk: &[u8]) -> Vec<Cluster> {
    disk.chunks(65536)
        .enumerate()
        .map(|(i, c)| Cluster(id, u32::try_from(i).unwrap(), c.to_vec()))
        .collect()
}
