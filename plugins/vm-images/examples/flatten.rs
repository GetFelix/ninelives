//! Flattens the image in an OCI layout directory into an EROFS disk:
//!
//! ```sh
//! skopeo copy docker://docker.io/library/postgres@sha256:… oci:/tmp/pg
//! cargo run --features flat --example flatten -- /tmp/pg amd64 /tmp/pg.erofs
//! ```
//!
//! It prints the disk's id and length, the program the config names, and
//! the files whose capabilities were dropped.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::fs::{self, File, OpenOptions};
use std::io::BufWriter;
use std::path::PathBuf;
use std::process::ExitCode;

use nl_vm_images::flat::{Arch, OciDir, flatten};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, dir, arch, out] = args.as_slice() else {
        eprintln!("usage: flatten OCI-DIR amd64|arm64 OUT");
        return ExitCode::from(2);
    };
    let arch = match arch.as_str() {
        "amd64" => Arch::X86_64,
        "arm64" => Arch::Aarch64,
        _ => {
            eprintln!("flatten: architecture is amd64 or arm64");
            return ExitCode::from(2);
        }
    };
    match run(PathBuf::from(dir), arch, PathBuf::from(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flatten: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: PathBuf, arch: Arch, out: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let blobs = OciDir(dir);
    let top = blobs.top()?;
    let spill_path = out.with_extension("spill");
    let spill = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&spill_path)?;
    let mut disk = BufWriter::new(File::create(&out)?);
    let result = flatten(&blobs, &top, arch, spill, &mut disk);
    fs::remove_file(&spill_path)?;
    let flat = result?;
    disk.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    println!("id={}", flat.id);
    println!("length={}", flat.length);
    println!("manifest={}", flat.manifest);
    println!("entrypoint={:?}", flat.program.entrypoint);
    println!("cmd={:?}", flat.program.cmd);
    println!("env={:?}", flat.program.env);
    println!("user={:?}", flat.program.user);
    println!("dir={:?}", flat.program.dir);
    for path in flat.capabilities {
        println!("capabilities-dropped={path}");
    }
    Ok(())
}
