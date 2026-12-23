//! Explicit passphrase-protected encrypted-file fallback implementing [`SecureSecretStore`].
//!
//! Used ONLY when an OS native secure store is unavailable (for example, headless Linux
//! without a Secret Service daemon) or when explicitly selected by the user.
//!
//! # Security Properties
//! - Protected by a user-supplied passphrase via Argon2id + XChaCha20-Poly1305 (`TBX1` envelope).
//! - Starts in a **locked** state; all read/write operations fail with
//!   [`PlatformError::SecretStoreLocked`] until explicitly initialized or unlocked.
//! - Every mutation re-encrypts with a fresh 256-bit random salt and 192-bit random nonce
//!   and commits atomically via temp-file + sync + rename.
//! - Restricts vault file permissions to `0600` on Unix systems.
//! - Never writes plaintext secrets to disk.

use crate::secret_store::validate_secret_locator;
use crate::{PlatformError, SecretStoreBackend, SecureSecretStore};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use crypto::{CryptoError, KdfParams, SecretBytes, open_with_passphrase, seal_with_passphrase};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

/// Domain-separation context bound as AEAD associated data for encrypted secret vault files.
const VAULT_ENVELOPE_CONTEXT: &[u8] = b"terbax.encrypted-secret-store.v1";

/// Current JSON payload schema version inside the encrypted vault envelope.
const VAULT_PAYLOAD_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct VaultPayload {
    version: u32,
    entries: BTreeMap<String, String>,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.entries.values_mut().for_each(Zeroize::zeroize);
    }
}

struct UnlockedVaultState {
    passphrase: SecretBytes,
    entries: BTreeMap<String, SecretBytes>,
}

impl Drop for UnlockedVaultState {
    fn drop(&mut self) {
        self.passphrase.zeroize();
        for (_, mut secret) in std::mem::take(&mut self.entries) {
            secret.zeroize();
        }
    }
}

/// Passphrase-protected local encrypted file implementation of [`SecureSecretStore`].
pub struct EncryptedFileSecretStore {
    path: PathBuf,
    kdf_params: KdfParams,
    state: RwLock<Option<UnlockedVaultState>>,
}

impl fmt::Debug for EncryptedFileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileSecretStore")
            .field("path", &self.path)
            .field("unlocked", &self.is_unlocked())
            .finish()
    }
}

impl EncryptedFileSecretStore {
    /// Creates a handle to an encrypted secret vault file at `path` (initially locked).
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            kdf_params: KdfParams::interactive(),
            state: RwLock::new(None),
        }
    }

    /// Creates a handle with custom [`KdfParams`] (useful for fast automated tests).
    #[must_use]
    pub fn with_kdf_params(path: PathBuf, kdf_params: KdfParams) -> Self {
        Self {
            path,
            kdf_params,
            state: RwLock::new(None),
        }
    }

    /// Returns the filesystem path of the encrypted vault file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if the encrypted vault file already exists on disk.
    #[must_use]
    pub fn vault_exists(&self) -> bool {
        self.path.is_file()
    }

    /// Returns `true` if the vault is currently unlocked in memory.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.state.read().is_ok_and(|guard| guard.is_some())
    }

    /// Creates and unlocks a brand-new encrypted vault protected by `passphrase`.
    ///
    /// Fails if `passphrase` is empty or if a vault file already exists at `path`.
    pub fn initialize(&self, passphrase: &SecretBytes) -> Result<(), PlatformError> {
        if passphrase.is_empty() {
            return Err(PlatformError::InvalidPassphrase);
        }
        if self.path.exists() {
            return Err(PlatformError::SecretStore(format!(
                "encrypted vault already exists at `{}`; unlock it instead",
                self.path.display()
            )));
        }

        let mut guard = self
            .state
            .write()
            .map_err(|_| PlatformError::SecretStore("encrypted vault lock poisoned".to_owned()))?;
        let new_state = UnlockedVaultState {
            passphrase: passphrase.clone(),
            entries: BTreeMap::new(),
        };
        self.persist_locked(&new_state)?;
        *guard = Some(new_state);
        Ok(())
    }

    /// Unlocks an existing encrypted vault on disk using `passphrase`.
    ///
    /// Returns [`PlatformError::InvalidPassphrase`] if authentication fails.
    pub fn unlock(&self, passphrase: &SecretBytes) -> Result<(), PlatformError> {
        if passphrase.is_empty() {
            return Err(PlatformError::InvalidPassphrase);
        }
        let ciphertext = fs::read(&self.path).map_err(|err| {
            PlatformError::SecretStore(format!(
                "failed to read encrypted vault `{}`: {err}",
                self.path.display()
            ))
        })?;

        let plaintext = open_with_passphrase(passphrase, &ciphertext, VAULT_ENVELOPE_CONTEXT)
            .map_err(|err| match err {
                CryptoError::AuthenticationFailed => PlatformError::InvalidPassphrase,
                other => PlatformError::SecretStore(format!(
                    "encrypted vault `{}` is corrupted or unsupported: {other}",
                    self.path.display()
                )),
            })?;

        let payload: VaultPayload =
            serde_json::from_slice(plaintext.as_slice()).map_err(|err| {
                PlatformError::SecretStore(format!("corrupted encrypted vault payload: {err}"))
            })?;

        if payload.version != VAULT_PAYLOAD_VERSION {
            return Err(PlatformError::SecretStore(format!(
                "unsupported encrypted vault payload version: {}",
                payload.version
            )));
        }

        let mut entries = BTreeMap::new();
        for (key, encoded) in &payload.entries {
            let decoded = BASE64_STANDARD.decode(encoded).map_err(|err| {
                PlatformError::SecretStore(format!(
                    "corrupted secret encoding in encrypted vault: {err}"
                ))
            })?;
            entries.insert(key.clone(), SecretBytes::new(decoded));
        }

        let mut guard = self
            .state
            .write()
            .map_err(|_| PlatformError::SecretStore("encrypted vault lock poisoned".to_owned()))?;
        *guard = Some(UnlockedVaultState {
            passphrase: passphrase.clone(),
            entries,
        });
        Ok(())
    }

    /// Unlocks the vault if it exists, or initializes a new vault with `passphrase`.
    pub fn unlock_or_initialize(&self, passphrase: &SecretBytes) -> Result<(), PlatformError> {
        if self.vault_exists() {
            self.unlock(passphrase)
        } else {
            self.initialize(passphrase)
        }
    }

    /// Locks the vault and zeroes all cached secrets and the passphrase from memory.
    pub fn lock(&self) {
        if let Ok(mut guard) = self.state.write() {
            *guard = None;
        }
    }

    fn composite_key(service: &str, account: &str) -> String {
        format!("{service}\0{account}")
    }

    fn persist_locked(&self, state: &UnlockedVaultState) -> Result<(), PlatformError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                PlatformError::SecretStore(format!(
                    "failed to create encrypted vault directory `{}`: {err}",
                    parent.display()
                ))
            })?;
        }

        let mut encoded_entries = BTreeMap::new();
        for (key, secret) in &state.entries {
            encoded_entries.insert(key.clone(), BASE64_STANDARD.encode(secret.as_slice()));
        }
        let payload = VaultPayload {
            version: VAULT_PAYLOAD_VERSION,
            entries: encoded_entries,
        };
        // Reserved up front: growing the buffer would leave copies of secrets in memory.
        // An escaped character takes at most six bytes.
        let entry_size = |(key, value): (&String, &String)| key.len() * 6 + value.len() + 8;
        let size: usize = payload.entries.iter().map(entry_size).sum();
        let mut plaintext = Zeroizing::new(Vec::with_capacity(size + 64));
        serde_json::to_writer(&mut *plaintext, &payload).map_err(|err| {
            PlatformError::SecretStore(format!("failed to serialize encrypted vault: {err}"))
        })?;

        let sealed = seal_with_passphrase(
            &state.passphrase,
            &plaintext,
            VAULT_ENVELOPE_CONTEXT,
            self.kdf_params,
        );
        let envelope = sealed.map_err(|err| {
            PlatformError::SecretStore(format!("failed to encrypt secret vault: {err}"))
        })?;

        write_file_atomically(&self.path, &envelope)
    }
}

impl SecureSecretStore for EncryptedFileSecretStore {
    fn backend(&self) -> SecretStoreBackend {
        SecretStoreBackend::EncryptedFileVault
    }

    fn is_available(&self) -> bool {
        self.is_unlocked()
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &SecretBytes,
    ) -> Result<(), PlatformError> {
        validate_secret_locator(service, account)?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| PlatformError::SecretStore("encrypted vault lock poisoned".to_owned()))?;
        let state = guard.as_mut().ok_or(PlatformError::SecretStoreLocked)?;

        let key = Self::composite_key(service, account);
        let previous = state.entries.insert(key.clone(), secret.clone());

        if let Err(err) = self.persist_locked(state) {
            // Roll back in-memory mutation if atomic persistence fails.
            match previous {
                Some(old) => {
                    state.entries.insert(key, old);
                }
                None => {
                    state.entries.remove(&key);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, PlatformError> {
        validate_secret_locator(service, account)?;
        let guard = self
            .state
            .read()
            .map_err(|_| PlatformError::SecretStore("encrypted vault lock poisoned".to_owned()))?;
        let state = guard.as_ref().ok_or(PlatformError::SecretStoreLocked)?;
        Ok(state
            .entries
            .get(&Self::composite_key(service, account))
            .cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
        validate_secret_locator(service, account)?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| PlatformError::SecretStore("encrypted vault lock poisoned".to_owned()))?;
        let state = guard.as_mut().ok_or(PlatformError::SecretStoreLocked)?;

        let key = Self::composite_key(service, account);
        let Some(removed) = state.entries.remove(&key) else {
            return Ok(());
        };

        if let Err(err) = self.persist_locked(state) {
            state.entries.insert(key, removed);
            return Err(err);
        }
        Ok(())
    }
}

/// Writes `bytes` to a unique temporary file in the same directory, applies owner-only
/// permissions (`0600`) on Unix, fsyncs, and atomically replaces `target`.
fn write_file_atomically(target: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    let suffix_bytes = crypto::random_bytes(8).map_err(|err| {
        PlatformError::SecretStore(format!("failed to generate temp file suffix: {err}"))
    })?;
    let mut suffix = String::with_capacity(16);
    for b in suffix_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let tmp_path = target.with_file_name(format!(".{file_name}.tmp.{suffix}"));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let write_result = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(PlatformError::SecretStore(format!(
            "failed to write encrypted vault temp file `{}`: {err}",
            tmp_path.display()
        )));
    }

    // On Windows, `fs::rename` replaces an existing target file since Rust 1.x via MoveFileExW
    // (`MOVEFILE_REPLACE_EXISTING`), though we remove cleanly if needed on rare FS errors.
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PlatformError::SecretStore(format!(
            "failed to commit encrypted vault `{}`: {err}",
            target.display()
        )));
    }

    // Without this the rename itself could be lost in a power failure. The vault is
    // already in place, so a file system that cannot sync directories is not an error.
    #[cfg(unix)]
    if let Some(parent) = target.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }

    Ok(())
}
