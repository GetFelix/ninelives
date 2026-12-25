//! A person's key and Felix tokens in the macOS login keychain (sign-in.md,
//! I2 and I6): one generic password item each, of service `ninelives-fx`,
//! whose account is the name fx gives it in any key store
//! ([`crate::login::key_name`], [`crate::session::token_name`]).
//!
//! The kernel keyring removes a key when its timeout passes; the Keychain
//! keeps an item until someone deletes it. So each item holds its end time
//! ahead of its bytes ([`seal`]), and a read at or past that end deletes
//! the item and finds nothing, as the keyring would. An item that does not
//! read as one fx sealed is deleted the same way: it is a sign-in to do
//! again, never bytes to present. A put replaces an item of that name.
//!
//! The Keychain is behind [`Items`], so these rules run on any system
//! against a fake. [`Login`], on macOS only, is the real one, through
//! security-framework's safe API: no `unsafe` here.

use zeroize::Zeroizing;

use crate::login::KeyStore;

/// What an item starts with.
const MAGIC: [u8; 4] = *b"nlfx";
/// The layout of what follows: the end time, then the secret.
const VERSION: u8 = 1;
/// The magic, the version and the end time, big-endian seconds.
pub(crate) const HEADER: usize = 13;

/// An item's bytes: the header, then `secret`.
pub(crate) fn seal(end: u64, secret: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut item = Zeroizing::new(Vec::with_capacity(HEADER.saturating_add(secret.len())));
    item.extend_from_slice(&MAGIC);
    item.push(VERSION);
    item.extend_from_slice(&end.to_be_bytes());
    item.extend_from_slice(secret);
    item
}

/// An item's end time and secret, if it is one [`seal`] made.
pub(crate) fn open(item: &[u8]) -> Option<(u64, &[u8])> {
    let (magic, rest) = item.split_first_chunk::<4>()?;
    let (version, rest) = rest.split_first()?;
    let (end, secret) = rest.split_first_chunk::<8>()?;
    (*magic == MAGIC && *version == VERSION).then_some((u64::from_be_bytes(*end), secret))
}

/// The Keychain's generic password items of one service, by account.
/// Tests use a fake.
pub(crate) trait Items {
    /// Writes `item` as `account`, replacing one there.
    fn set(&mut self, account: &str, item: &[u8]) -> Result<(), String>;
    /// The item kept as `account`, if there is one.
    fn find(&mut self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    /// Deletes the item kept as `account`; none there is no error.
    fn delete(&mut self, account: &str) -> Result<(), String>;
}

/// A key store on Keychain items, each ending at the time sealed in it.
pub(crate) struct Keychain<I> {
    items: I,
    /// Seconds since the epoch.
    now: Box<dyn Fn() -> u64>,
}

impl<I: Items> Keychain<I> {
    pub(crate) fn new(items: I, now: Box<dyn Fn() -> u64>) -> Keychain<I> {
        Keychain { items, now }
    }
}

impl<I: Items> KeyStore for Keychain<I> {
    fn put(&mut self, name: &str, key: &[u8], ttl: u32) -> Result<(), String> {
        // The keyring reads a timeout of 0 as none; nothing fx keeps may
        // last for ever.
        if ttl == 0 {
            return Err("fx keeps nothing in the login keychain without an end".to_owned());
        }
        let end = (self.now)()
            .checked_add(u64::from(ttl))
            .ok_or("the clock is past what fx can keep a key until")?;
        self.items.set(name, &seal(end, key))
    }

    fn get(&mut self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let Some(item) = self.items.find(name)? else {
            return Ok(None);
        };
        let now = (self.now)();
        // fx never puts an item for longer than a u32 of seconds, so an end
        // beyond that is not one it put.
        let latest = now.saturating_add(u64::from(u32::MAX));
        match open(&item) {
            Some((end, secret)) if now < end && end <= latest => {
                Ok(Some(Zeroizing::new(secret.to_vec())))
            }
            _ => {
                self.items.delete(name)?;
                Ok(None)
            }
        }
    }

    fn remove(&mut self, name: &str) -> Result<(), String> {
        self.items.delete(name)
    }
}

/// The user's login keychain, through security-framework: generic password
/// items of one service.
#[cfg(target_os = "macos")]
pub(crate) struct Login {
    service: String,
}

#[cfg(target_os = "macos")]
impl Login {
    /// The service fx's items are kept under.
    pub(crate) const SERVICE: &str = "ninelives-fx";

    /// fx's own items.
    pub(crate) fn fx() -> Login {
        Login::of(Login::SERVICE)
    }

    /// Another service's items: the tests', so they never touch fx's own.
    pub(crate) fn of(service: &str) -> Login {
        Login {
            service: service.to_owned(),
        }
    }
}

/// `errSecItemNotFound` (Security/SecBase.h).
#[cfg(target_os = "macos")]
const NOT_FOUND: i32 = -25300;

#[cfg(target_os = "macos")]
impl Items for Login {
    fn set(&mut self, account: &str, item: &[u8]) -> Result<(), String> {
        security_framework::passwords::set_generic_password(&self.service, account, item)
            .map_err(|e| format!("the login keychain did not take the key: {e}"))
    }

    fn find(&mut self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        use security_framework::passwords::{PasswordOptions, generic_password};
        match generic_password(PasswordOptions::new_generic_password(
            &self.service,
            account,
        )) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(format!("the login keychain: {e}")),
        }
    }

    fn delete(&mut self, account: &str) -> Result<(), String> {
        match security_framework::passwords::delete_generic_password(&self.service, account) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err(format!("the login keychain: {e}")),
        }
    }
}

#[cfg(test)]
mod tests;
