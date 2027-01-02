//! Production Linux backends for S16 data partition encryption:
//!
//! - [`LinuxTpmTransport`]: exchanges TPM 2.0 wire frames directly with the
//!   kernel's resource manager `/dev/tpmrm0` (verified against sysfs
//!   `major:minor` before opening).
//! - [`LinuxCryptBackend`]: invokes `cryptsetup` (LUKS2, `aes-xts-plain64`,
//!   512-bit key, 4096-byte sectors, Argon2id, optional `hmac-sha256`
//!   integrity), pipes raw binary key material strictly over `stdin` (never
//!   `argv`, env, or temp files) and wipes buffers immediately, imports/exports
//!   the TPM2 sealed blob as a LUKS2 JSON token, formats hardened ext4 per
//!   `docs/components/data.md`, and performs S25 cryptographic wipe.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fstat, fsync, major, minor, open, renameat, unlinkat,
};
use rustix::io::{Errno, pread, pwrite, read, write};
use rustix::rand::{GetRandomFlags, getrandom};

use super::crypt::{
    CryptBackend, CryptError, LUKS2_HEADER_SIZE, LuksFormatSpec, VOLUME_KEY_LEN, VolumeKey,
    WIPED_MARKER, decode_luks2_token, encode_luks2_token,
};
use super::tpm_seal::{MAX_RESPONSE, SealedKeyBlob, TpmTransport, TpmTransportError};
use crate::sealed::wipe;
use crate::tpm::{DEVICE, DEVICE_NUMBER, DEVICE_NUMBER_MAX, parse_device_number};

const EIO: i32 = 5;
const ENOENT: i32 = 2;
const EINVAL: i32 = 22;

/// Candidate paths for `cryptsetup` on Debian / NineLives roots.
const CRYPTSETUP_PATHS: &[&str] = &[
    "/usr/sbin/cryptsetup",
    "/sbin/cryptsetup",
    "/usr/bin/cryptsetup",
];
/// Candidate paths for `mke2fs` on Debian / NineLives roots.
const MKE2FS_PATHS: &[&str] = &["/usr/sbin/mke2fs", "/sbin/mke2fs", "/usr/bin/mke2fs"];

/// Hardened ext4 feature list from `docs/components/data.md`.
const EXT4_FEATURES: &str = "has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,\
flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum,quota,project";

/// Production TPM 2.0 transport over `/dev/tpmrm0`.
#[derive(Default)]
pub(crate) struct LinuxTpmTransport {
    fd: Option<OwnedFd>,
}

impl LinuxTpmTransport {
    fn open_device(&mut self) -> Result<&OwnedFd, TpmTransportError> {
        if self.fd.is_none() {
            let fd = open(
                DEVICE,
                OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                if e == Errno::NOENT {
                    TpmTransportError::Absent
                } else {
                    TpmTransportError::Io(e.raw_os_error())
                }
            })?;
            let st = fstat(&fd).map_err(|e| TpmTransportError::Io(e.raw_os_error()))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
                return Err(TpmTransportError::Io(Errno::NOTTY.raw_os_error()));
            }
            let num_text = read_small_file(DEVICE_NUMBER, DEVICE_NUMBER_MAX)
                .map_err(|e| TpmTransportError::Io(e.raw_os_error()))?;
            let want = parse_device_number(&num_text).ok_or(TpmTransportError::Io(EINVAL))?;
            if (major(st.st_rdev), minor(st.st_rdev)) != want {
                return Err(TpmTransportError::Io(Errno::NODEV.raw_os_error()));
            }
            self.fd = Some(fd);
        }
        self.fd.as_ref().ok_or(TpmTransportError::Absent)
    }
}

impl TpmTransport for LinuxTpmTransport {
    fn is_available(&mut self) -> bool {
        self.open_device().is_ok()
    }

    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmTransportError> {
        let fd = self.open_device()?;
        let mut written = 0usize;
        while let Some(rest) = command.get(written..)
            && !rest.is_empty()
        {
            match write(fd, rest) {
                Ok(0) => return Err(TpmTransportError::Io(EIO)),
                Ok(n) => written = written.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => return Err(TpmTransportError::Io(e.raw_os_error())),
            }
        }
        let mut response = vec![0u8; MAX_RESPONSE];
        loop {
            match read(fd, &mut response) {
                Ok(n) => {
                    response.truncate(n);
                    return Ok(response);
                }
                Err(Errno::INTR) => {}
                Err(e) => return Err(TpmTransportError::Io(e.raw_os_error())),
            }
        }
    }
}

fn read_small_file(path: &str, max: usize) -> Result<Vec<u8>, Errno> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let mut buf = vec![0u8; max];
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..)
        && !rest.is_empty()
    {
        match read(&fd, rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Production Linux LUKS2 / `dm-crypt` backend invoking `cryptsetup` and `mke2fs`.
#[derive(Default)]
pub(crate) struct LinuxCryptBackend;

fn find_program(candidates: &[&'static str]) -> Result<&'static str, i32> {
    for &path in candidates {
        if Path::new(path).is_file() {
            return Ok(path);
        }
    }
    Err(ENOENT)
}

fn dev_path(device: &str) -> Result<String, CryptError> {
    let valid = !device.is_empty()
        && !device.starts_with('/')
        && !device.contains("..")
        && !device.contains('\0')
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'/');
    if !valid {
        return Err(CryptError::ProbeIo(EINVAL));
    }
    Ok(format!("/dev/{device}"))
}

fn run_with_stdin(program: &str, args: &[&str], stdin_bytes: &[u8]) -> Result<Vec<u8>, i32> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(stdin_bytes)
            .and_then(|()| pipe.flush())
            .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        drop(pipe);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
    if !output.status.success() {
        return Err(EIO);
    }
    Ok(output.stdout)
}

impl CryptBackend for LinuxCryptBackend {
    fn probe_header(&mut self, device: &str) -> Result<[u8; LUKS2_HEADER_SIZE], CryptError> {
        let path = dev_path(device)?;
        let fd = open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| CryptError::ProbeIo(e.raw_os_error()))?;
        let st = fstat(&fd).map_err(|e| CryptError::ProbeIo(e.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
            return Err(CryptError::ProbeIo(Errno::NOTBLK.raw_os_error()));
        }
        let mut buf = [0u8; LUKS2_HEADER_SIZE];
        let mut filled = 0usize;
        while let Some(rest) = buf.get_mut(filled..)
            && !rest.is_empty()
        {
            let offset = u64::try_from(filled).map_err(|_| CryptError::ProbeIo(EINVAL))?;
            match pread(&fd, rest, offset) {
                Ok(0) => return Err(CryptError::ProbeIo(EIO)),
                Ok(n) => filled = filled.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => return Err(CryptError::ProbeIo(e.raw_os_error())),
            }
        }
        Ok(buf)
    }

    fn random_key(&mut self) -> Result<VolumeKey, CryptError> {
        let mut raw = [0u8; VOLUME_KEY_LEN];
        let mut filled = 0usize;
        while let Some(rest) = raw.get_mut(filled..)
            && !rest.is_empty()
        {
            match getrandom(rest, GetRandomFlags::empty()) {
                Ok(n) => filled = filled.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => {
                    wipe(&mut raw);
                    return Err(CryptError::RandomFailed(e.raw_os_error()));
                }
            }
        }
        VolumeKey::from_bytes(raw)
    }

    fn luks_format(
        &mut self,
        device: &str,
        key: &VolumeKey,
        spec: &LuksFormatSpec,
        sealed_token: Option<&SealedKeyBlob>,
    ) -> Result<(), CryptError> {
        let cryptsetup = find_program(CRYPTSETUP_PATHS).map_err(CryptError::FormatFailed)?;
        let path = dev_path(device)?;
        let key_bits = spec.key_bits.to_string();
        let sector_size = spec.sector_size.to_string();
        let mut args: Vec<&str> = vec![
            "luksFormat",
            "--type",
            "luks2",
            "--cipher",
            spec.cipher,
            "--key-size",
            &key_bits,
            "--sector-size",
            &sector_size,
            "--pbkdf",
            spec.pbkdf,
            "--label",
            &spec.label,
            "--subsystem",
            "ninelives",
            "--batch-mode",
            "--key-file",
            "-",
        ];
        if let Some(integrity) = spec.integrity {
            args.push("--integrity");
            args.push(integrity);
        }
        args.push(&path);
        run_with_stdin(cryptsetup, &args, key.as_bytes()).map_err(CryptError::FormatFailed)?;

        if let Some(blob) = sealed_token {
            let token_json = encode_luks2_token(blob)?;
            run_with_stdin(
                cryptsetup,
                &["token", "import", "--token-id", "0", &path],
                token_json.as_bytes(),
            )
            .map_err(CryptError::FormatFailed)?;
        }
        Ok(())
    }

    fn read_sealed_token(&mut self, device: &str) -> Result<Option<SealedKeyBlob>, CryptError> {
        let cryptsetup = find_program(CRYPTSETUP_PATHS).map_err(CryptError::OpenFailed)?;
        let path = dev_path(device)?;
        let out = Command::new(cryptsetup)
            .args(["token", "export", "--token-id", "0", &path])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| CryptError::OpenFailed(e.raw_os_error().unwrap_or(EIO)))?;
        if !out.status.success() {
            return Ok(None);
        }
        let text = std::str::from_utf8(&out.stdout).map_err(|_| CryptError::CorruptedToken)?;
        decode_luks2_token(text).map(Some)
    }

    fn luks_open(
        &mut self,
        device: &str,
        mapping_name: &str,
        key: &VolumeKey,
    ) -> Result<String, CryptError> {
        let cryptsetup = find_program(CRYPTSETUP_PATHS).map_err(CryptError::OpenFailed)?;
        let path = dev_path(device)?;
        let mut child = Command::new(cryptsetup)
            .args([
                "open",
                "--type",
                "luks2",
                "--key-file",
                "-",
                &path,
                mapping_name,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| CryptError::OpenFailed(e.raw_os_error().unwrap_or(EIO)))?;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(key.as_bytes())
                .and_then(|()| pipe.flush())
                .map_err(|e| CryptError::OpenFailed(e.raw_os_error().unwrap_or(EIO)))?;
            drop(pipe);
        }
        let status = child
            .wait()
            .map_err(|e| CryptError::OpenFailed(e.raw_os_error().unwrap_or(EIO)))?;
        if status.success() {
            return Ok(format!("mapper/{mapping_name}"));
        }
        // cryptsetup exit code 2: no permission / bad passphrase / no matching keyslot.
        if status.code() == Some(2) {
            return Err(CryptError::KeyslotErased);
        }
        Err(CryptError::OpenFailed(EIO))
    }

    fn format_filesystem(&mut self, mapped_device: &str) -> Result<(), CryptError> {
        let mke2fs = find_program(MKE2FS_PATHS).map_err(CryptError::FilesystemFormatFailed)?;
        let path = dev_path(mapped_device)?;
        let status = Command::new(mke2fs)
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-m",
                "2",
                "-e",
                "remount-ro",
                "-O",
                EXT4_FEATURES,
                "-L",
                "ninelives-data",
                "-E",
                "quotatype=prjquota,root_owner=0:0,nodiscard",
                &path,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| CryptError::FilesystemFormatFailed(e.raw_os_error().unwrap_or(EIO)))?;
        if !status.success() {
            return Err(CryptError::FilesystemFormatFailed(EIO));
        }
        Ok(())
    }

    fn luks_close(&mut self, mapping_name: &str) -> Result<(), CryptError> {
        let Ok(cryptsetup) = find_program(CRYPTSETUP_PATHS) else {
            return Ok(());
        };
        let status = Command::new(cryptsetup)
            .args(["close", mapping_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| CryptError::CloseFailed(e.raw_os_error().unwrap_or(EIO)))?;
        if !status.success() {
            return Err(CryptError::CloseFailed(EIO));
        }
        Ok(())
    }

    fn luks_wipe(&mut self, device: &str) -> Result<(), CryptError> {
        let path = dev_path(device)?;
        if let Ok(cryptsetup) = find_program(CRYPTSETUP_PATHS) {
            let _ = Command::new(cryptsetup)
                .args(["erase", "--batch-mode", &path])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        // Overwrite primary header area (first 16 KiB) with zeros and write the
        // wiped tombstone at offset 0 so the partition is permanently
        // unrecoverable and never mistaken for blank.
        let fd = open(
            path.as_str(),
            OFlags::RDWR | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| CryptError::WipeFailed(e.raw_os_error()))?;
        let mut block = [0u8; LUKS2_HEADER_SIZE];
        if let Some(dst) = block.get_mut(..WIPED_MARKER.len()) {
            dst.copy_from_slice(WIPED_MARKER);
        }
        write_all_at(&fd, 0, &block).map_err(CryptError::WipeFailed)?;
        let zeros = [0u8; LUKS2_HEADER_SIZE];
        for i in 1u64..4 {
            let off = i.saturating_mul(LUKS2_HEADER_SIZE as u64);
            write_all_at(&fd, off, &zeros).map_err(CryptError::WipeFailed)?;
        }
        fsync(&fd).map_err(|e| CryptError::WipeFailed(e.raw_os_error()))
    }

    fn read_dev_keyfile(&mut self, path: &str) -> Result<Option<VolumeKey>, CryptError> {
        let fd = match open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(CryptError::KeyfileIo(e.raw_os_error())),
        };
        let st = fstat(&fd).map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(CryptError::KeyfileIo(EINVAL));
        }
        let mut raw = Vec::with_capacity(VOLUME_KEY_LEN.saturating_add(1));
        std::fs::File::from(fd)
            .take(u64::try_from(VOLUME_KEY_LEN.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut raw)
            .map_err(|e| CryptError::KeyfileIo(e.raw_os_error().unwrap_or(EIO)))?;
        let parsed = <[u8; VOLUME_KEY_LEN]>::try_from(raw.as_slice())
            .map_err(|_| CryptError::KeyfileIo(EINVAL))
            .and_then(VolumeKey::from_bytes);
        wipe(&mut raw);
        parsed.map(Some)
    }

    fn write_dev_keyfile(&mut self, path: &str, key: &VolumeKey) -> Result<(), CryptError> {
        let p = Path::new(path);
        let parent = p.parent().ok_or(CryptError::KeyfileIo(EINVAL))?;
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(CryptError::KeyfileIo(EINVAL))?;
        let dir = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))?;
        let tmp = format!("{name}.new");
        let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
        let fd = rustix::fs::openat(
            &dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o400),
        )
        .map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))?;
        fchmod(&fd, Mode::from_raw_mode(0o400))
            .map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))?;
        let mut done = 0usize;
        let bytes = key.as_bytes();
        while let Some(rest) = bytes.get(done..)
            && !rest.is_empty()
        {
            match write(&fd, rest) {
                Ok(0) => return Err(CryptError::KeyfileIo(EIO)),
                Ok(n) => done = done.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => return Err(CryptError::KeyfileIo(e.raw_os_error())),
            }
        }
        fsync(&fd).map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))?;
        drop(fd);
        renameat(&dir, tmp.as_str(), &dir, name)
            .map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))?;
        fsync(&dir).map_err(|e| CryptError::KeyfileIo(e.raw_os_error()))
    }

    fn remove_dev_keyfile(&mut self, path: &str) -> Result<(), CryptError> {
        let p = Path::new(path);
        let Some(parent) = p.parent() else {
            return Ok(());
        };
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            return Ok(());
        };
        let Ok(dir) = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) else {
            return Ok(());
        };
        match unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {
                fsync(&dir).map_err(|e| CryptError::WipeFailed(e.raw_os_error()))
            }
            Err(e) => Err(CryptError::WipeFailed(e.raw_os_error())),
        }
    }
}

fn write_all_at(fd: &OwnedFd, at: u64, bytes: &[u8]) -> Result<(), i32> {
    let mut done = 0usize;
    while let Some(rest) = bytes.get(done..)
        && !rest.is_empty()
    {
        let off = at
            .checked_add(u64::try_from(done).map_err(|_| EINVAL)?)
            .ok_or(EINVAL)?;
        match pwrite(fd, rest, off) {
            Ok(0) => return Err(EIO),
            Ok(n) => done = done.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
    }
    Ok(())
}
