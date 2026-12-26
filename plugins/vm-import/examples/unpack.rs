//! `unpack FROM TO`: writes a disk image, by its name a qcow2, VMDK or raw
//! one, to a new raw file. Blocks of zeros stay holes. CI gives the cluster
//! test (`scripts/vm_cluster_test.py`) its guest with it.

use std::error::Error;
use std::fs::File;
use std::os::unix::fs::FileExt;

use nl_vm_import::disk::{Format, unpack};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [from, to] = args.as_slice() else {
        return Err("unpack FROM TO".into());
    };
    let out = File::create_new(to)?;
    let length = unpack(Format::of(from), File::open(from)?, |at, bytes| {
        out.write_all_at(bytes, at)
    })?;
    out.set_len(length)?;
    Ok(())
}
