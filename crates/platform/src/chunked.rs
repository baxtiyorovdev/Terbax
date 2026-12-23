//! Splits large secrets across several entries of a store that limits their size.
//!
//! Windows Credential Manager caps a credential at 2560 bytes, which an RSA-4096 key in
//! OpenSSH format exceeds. Small secrets are stored as they are; larger ones become
//! numbered chunk entries plus a manifest under the account's own name.
//!
//! The logic is separate from the Windows bindings so that it can be tested everywhere.

use crate::PlatformError;
use crypto::SecretBytes;
use zeroize::Zeroizing;

const DIRECT_LIMIT: usize = 1800;
const CHUNK_SIZE: usize = 1536;
const MAX_CHUNKS: usize = 64;
const MANIFEST_PREFIX: &str = "TBX_WINCRED_CHUNKS_V1:";

/// Entries of one service in the underlying store.
pub(crate) trait RawEntries {
    fn read(&self, account: &str) -> Result<Option<Vec<u8>>, PlatformError>;
    fn write(&self, account: &str, secret: &[u8]) -> Result<(), PlatformError>;
    /// Deleting a missing entry succeeds.
    fn delete(&self, account: &str) -> Result<(), PlatformError>;
}

fn chunk_account(account: &str, index: usize) -> String {
    format!("{account}::chunk::{index}")
}

fn parse_manifest(raw: &[u8]) -> Option<usize> {
    let rest = raw.strip_prefix(MANIFEST_PREFIX.as_bytes())?;
    let count: usize = std::str::from_utf8(rest).ok()?.trim().parse().ok()?;
    (1..=MAX_CHUNKS).contains(&count).then_some(count)
}

/// Reads a secret, joining its chunks.
pub(crate) fn load(
    entries: &impl RawEntries,
    account: &str,
) -> Result<Option<SecretBytes>, PlatformError> {
    let Some(raw) = entries.read(account)? else {
        return Ok(None);
    };
    let Some(count) = parse_manifest(&raw) else {
        return Ok(Some(SecretBytes::new(raw)));
    };

    // Reserved up front: growing the buffer would leave copies of the secret in memory.
    let mut joined = Zeroizing::new(Vec::with_capacity(count * CHUNK_SIZE));
    for index in 0..count {
        let chunk = entries.read(&chunk_account(account, index))?;
        let chunk = Zeroizing::new(chunk.ok_or_else(|| {
            PlatformError::SecretStore(format!(
                "missing chunk {index} of chunked Windows credential `{account}`"
            ))
        })?);
        joined.extend_from_slice(&chunk);
    }
    Ok(Some(SecretBytes::new(std::mem::take(&mut *joined))))
}

/// Stores or replaces a secret. If that fails, the previous secret stays in place.
pub(crate) fn store(
    entries: &impl RawEntries,
    account: &str,
    secret: &[u8],
) -> Result<(), PlatformError> {
    if secret.len() > MAX_CHUNKS * CHUNK_SIZE {
        return Err(PlatformError::SecretStore(
            "secret exceeds maximum supported Windows Credential Manager chunked size".to_owned(),
        ));
    }
    let old_chunks = chunk_count(entries, account)?;
    // An unreadable old secret cannot be restored, but must not block replacing it.
    let previous = load(entries, account).unwrap_or_default();

    if let Err(err) = write(entries, account, secret) {
        match previous {
            Some(previous) => {
                let _ = write(entries, account, previous.as_slice());
                delete_chunks(entries, account, old_chunks..needed_chunks(secret));
            }
            None if old_chunks == 0 => {
                let _ = entries.delete(account);
                delete_chunks(entries, account, 0..needed_chunks(secret));
            }
            None => {}
        }
        return Err(err);
    }
    // The new secret is complete, so leftovers of a longer old one are only clutter.
    delete_chunks(entries, account, needed_chunks(secret)..old_chunks);
    Ok(())
}

/// Deletes a secret with all its chunks.
pub(crate) fn delete(entries: &impl RawEntries, account: &str) -> Result<(), PlatformError> {
    for index in 0..chunk_count(entries, account)? {
        entries.delete(&chunk_account(account, index))?;
    }
    entries.delete(account)
}

fn chunk_count(entries: &impl RawEntries, account: &str) -> Result<usize, PlatformError> {
    let raw = entries.read(account)?.map(Zeroizing::new);
    Ok(raw.and_then(|raw| parse_manifest(&raw)).unwrap_or(0))
}

/// Number of chunk entries for a secret, `0` if it fits into the main entry.
fn needed_chunks(secret: &[u8]) -> usize {
    if secret.len() <= DIRECT_LIMIT && !secret.starts_with(MANIFEST_PREFIX.as_bytes()) {
        0
    } else {
        secret.len().div_ceil(CHUNK_SIZE)
    }
}

fn write(entries: &impl RawEntries, account: &str, secret: &[u8]) -> Result<(), PlatformError> {
    let count = needed_chunks(secret);
    if count == 0 {
        return entries.write(account, secret);
    }
    for (index, chunk) in secret.chunks(CHUNK_SIZE).enumerate() {
        entries.write(&chunk_account(account, index), chunk)?;
    }
    entries.write(account, format!("{MANIFEST_PREFIX}{count}").as_bytes())
}

fn delete_chunks(entries: &impl RawEntries, account: &str, indexes: std::ops::Range<usize>) {
    for index in indexes {
        let _ = entries.delete(&chunk_account(account, index));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FakeEntries {
        map: RefCell<BTreeMap<String, Vec<u8>>>,
        /// The write with this number fails, counting down to zero.
        fail_after: Cell<Option<usize>>,
    }

    impl RawEntries for FakeEntries {
        fn read(&self, account: &str) -> Result<Option<Vec<u8>>, PlatformError> {
            Ok(self.map.borrow().get(account).cloned())
        }

        fn write(&self, account: &str, secret: &[u8]) -> Result<(), PlatformError> {
            assert!(secret.len() <= 2560, "over the Windows limit");
            match self.fail_after.get() {
                Some(0) => {
                    self.fail_after.set(None);
                    return Err(PlatformError::SecretStore("full".to_owned()));
                }
                left => self.fail_after.set(left.map(|n| n - 1)),
            }
            let mut map = self.map.borrow_mut();
            map.insert(account.to_owned(), secret.to_vec());
            Ok(())
        }

        fn delete(&self, account: &str) -> Result<(), PlatformError> {
            self.map.borrow_mut().remove(account);
            Ok(())
        }
    }

    fn secret(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| ((i + seed) % 251) as u8).collect()
    }

    fn assert_stored(entries: &FakeEntries, expected: &[u8]) {
        let loaded = load(entries, "key").unwrap().unwrap();
        assert_eq!(loaded.as_slice(), expected);
        let count = needed_chunks(expected);
        assert_eq!(entries.map.borrow().len(), count + 1, "no leftover entries");
    }

    #[test]
    fn replaces_secrets_of_any_size() {
        let entries = FakeEntries::default();
        let tricky = format!("{MANIFEST_PREFIX}3").into_bytes();
        for value in [
            secret(100, 1),
            secret(DIRECT_LIMIT, 2),
            secret(CHUNK_SIZE * 3, 3),
            tricky,
            secret(CHUNK_SIZE * 2 + 1, 4),
            Vec::new(),
        ] {
            store(&entries, "key", &value).unwrap();
            assert_stored(&entries, &value);
        }
        delete(&entries, "key").unwrap();
        assert!(entries.map.borrow().is_empty());
        assert!(load(&entries, "key").unwrap().is_none());
    }

    #[test]
    fn failed_replacement_keeps_the_old_secret() {
        let sizes = [10, CHUNK_SIZE * 2, CHUNK_SIZE * 4];
        for old in sizes.map(|len| secret(len, 1)) {
            for new in sizes.map(|len| secret(len, 2)) {
                for fail_at in 0..=needed_chunks(&new) {
                    let entries = FakeEntries::default();
                    store(&entries, "key", &old).unwrap();
                    entries.fail_after.set(Some(fail_at));
                    assert!(store(&entries, "key", &new).is_err());
                    assert_stored(&entries, &old);
                }
            }
        }
    }

    #[test]
    fn failed_first_write_leaves_nothing_behind() {
        let entries = FakeEntries::default();
        entries.fail_after.set(Some(2));
        assert!(store(&entries, "key", &secret(CHUNK_SIZE * 4, 1)).is_err());
        assert!(entries.map.borrow().is_empty());

        assert!(store(&entries, "key", &secret(CHUNK_SIZE * MAX_CHUNKS + 1, 1)).is_err());
        assert!(entries.map.borrow().is_empty());
    }

    #[test]
    fn missing_chunk_is_an_error_but_can_be_replaced() {
        let entries = FakeEntries::default();
        store(&entries, "key", &secret(CHUNK_SIZE * 3, 1)).unwrap();
        entries.delete(&chunk_account("key", 1)).unwrap();
        assert!(load(&entries, "key").is_err());

        store(&entries, "key", b"new").unwrap();
        assert_stored(&entries, b"new");
    }
}
