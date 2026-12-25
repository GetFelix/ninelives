//! The kernel's key retention service, the one place fx calls the kernel
//! itself (decision 0005: `unsafe` lives in `sys` alone). `fx login` keeps
//! a person's device key there, never in a file (sign-in.md, I2): a key in
//! the user's keyring is gone at reboot and when its timeout passes, and
//! readable only by the user.
//!
//! Three calls: `add_key(2)` into the user keyring, then `keyctl(2)` to set
//! its permissions and timeout; `keyctl(KEYCTL_SEARCH)` and
//! `keyctl(KEYCTL_READ)` to read it back, or `keyctl(KEYCTL_INVALIDATE)` to
//! remove it. A person's Felix tokens are kept the same way (sign-in.md,
//! I6).

use std::ffi::CString;
use std::io;

use zeroize::Zeroizing;

/// The user's keyring.
const KEY_SPEC_USER_KEYRING: libc::c_long = -4;
const KEYCTL_SETPERM: libc::c_long = 5;
const KEYCTL_SEARCH: libc::c_long = 10;
const KEYCTL_READ: libc::c_long = 11;
const KEYCTL_SET_TIMEOUT: libc::c_long = 15;
const KEYCTL_INVALIDATE: libc::c_long = 21;
/// Every right for the possessor and for the user, none for the group or
/// others: `KEY_POS_ALL | KEY_USR_ALL`.
const PERMISSIONS: libc::c_long = 0x3f3f_0000;
/// The kernel's type for opaque bytes.
const KEY_TYPE: &str = "user";

fn text(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Adds `payload` as `description` to the user keyring, replacing a key of
/// that description, readable only by this user, removed after `timeout`
/// seconds.
pub(crate) fn put(description: &str, payload: &[u8], timeout: u32) -> io::Result<()> {
    let kind = text(KEY_TYPE)?;
    let desc = text(description)?;
    // SAFETY: both strings are NUL-terminated and live across the call;
    // the payload pointer and length describe one live slice the kernel
    // only reads.
    let serial = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            kind.as_ptr(),
            desc.as_ptr(),
            payload.as_ptr(),
            payload.len(),
            KEY_SPEC_USER_KEYRING,
        )
    };
    if serial < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: keyctl with integer arguments only.
    if unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SETPERM, serial, PERMISSIONS) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let timeout = libc::c_long::from(timeout);
    // SAFETY: keyctl with integer arguments only.
    if unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SET_TIMEOUT, serial, timeout) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The serial of the key `description` in the user keyring, or `None` when
/// there is none (or it has expired).
fn search(description: &str) -> io::Result<Option<libc::c_long>> {
    let kind = text(KEY_TYPE)?;
    let desc = text(description)?;
    // Search only, link it nowhere.
    let destination: libc::c_long = 0;
    // SAFETY: both strings are NUL-terminated and live across the call.
    let serial = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_SEARCH,
            KEY_SPEC_USER_KEYRING,
            kind.as_ptr(),
            desc.as_ptr(),
            destination,
        )
    };
    if serial < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOKEY | libc::EKEYEXPIRED | libc::EKEYREVOKED) => Ok(None),
            _ => Err(e),
        };
    }
    Ok(Some(serial))
}

/// Removes the key `description` from the user keyring, if it is there.
pub(crate) fn remove(description: &str) -> io::Result<()> {
    let Some(serial) = search(description)? else {
        return Ok(());
    };
    // SAFETY: keyctl with integer arguments only.
    if unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_INVALIDATE, serial) } < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOKEY | libc::EKEYEXPIRED | libc::EKEYREVOKED) => Ok(()),
            _ => Err(e),
        };
    }
    Ok(())
}

/// The payload of the key `description` in the user keyring, or `None`
/// when there is none (or it has expired). At most `limit` bytes are read.
pub(crate) fn get(description: &str, limit: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(serial) = search(description)? else {
        return Ok(None);
    };
    let mut buf = Zeroizing::new(vec![0u8; limit]);
    // SAFETY: the buffer is live, writable and `buf.len()` bytes long; the
    // kernel writes at most that many.
    let n = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            serial,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = usize::try_from(n).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if n > buf.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    buf.truncate(n);
    Ok(Some(buf))
}
