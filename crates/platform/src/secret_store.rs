//! `SecureSecretStore` abstraction and OS-native credential storage providers.
//!
//! Supported platform providers:
//! - Windows: Windows Credential Manager (`windows-native-keyring-store`)
//! - macOS: macOS Keychain (`apple-native-keyring-store` with `keychain` feature)
//! - Linux: FreeDesktop Secret Service over D-Bus (`zbus-secret-service-keyring-store`)
//! - Android: Android Keystore + Encrypted SharedPreferences (`android-native-keyring-store`,
//!   requires Android `ndk-context` initialization by the host activity)
//! - iOS: Apple Data Protection Keychain (`apple-native-keyring-store` with `protected` feature,
//!   requires valid iOS code signing and Keychain access entitlements)
//!
//! When no native OS secure store is available, callers must explicitly configure
//! [`crate::EncryptedFileSecretStore`] protected by a user passphrase. Plaintext
//! fallback is strictly forbidden.

use crate::PlatformError;
use crypto::SecretBytes;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

/// Identifies the concrete backend implementing [`SecureSecretStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretStoreBackend {
    /// Windows Credential Manager (Win32 `CredWriteW`/`CredReadW`).
    WindowsCredentialManager,
    /// macOS Keychain (Security Framework).
    MacOsKeychain,
    /// Linux FreeDesktop Secret Service (D-Bus: GNOME Keyring, KWallet, etc.).
    LinuxSecretService,
    /// Android Keystore backed credential store.
    AndroidKeystore,
    /// iOS Data Protection Keychain.
    IosKeychain,
    /// Explicit passphrase-protected local encrypted vault file (Argon2id + XChaCha20-Poly1305).
    EncryptedFileVault,
    /// Non-persistent in-memory store strictly for automated tests.
    InMemoryTest,
}

impl SecretStoreBackend {
    /// Human-readable name displayed in UI security indicators and diagnostics.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::WindowsCredentialManager => "Windows Credential Manager",
            Self::MacOsKeychain => "macOS Keychain",
            Self::LinuxSecretService => "Linux Secret Service",
            Self::AndroidKeystore => "Android Keystore",
            Self::IosKeychain => "iOS Keychain",
            Self::EncryptedFileVault => "Encrypted File Vault (Passphrase)",
            Self::InMemoryTest => "In-Memory (Test Only)",
        }
    }

    /// Returns `true` if this backend delegates directly to an OS-managed credential vault.
    #[must_use]
    pub const fn is_os_native(self) -> bool {
        matches!(
            self,
            Self::WindowsCredentialManager
                | Self::MacOsKeychain
                | Self::LinuxSecretService
                | Self::AndroidKeystore
                | Self::IosKeychain
        )
    }
}

/// Secure secret storage contract for private SSH keys and sensitive credentials.
///
/// Implementations must NEVER persist plaintext secrets to SQLite or unencrypted files.
pub trait SecureSecretStore: Send + Sync {
    /// Identifies the active storage backend.
    fn backend(&self) -> SecretStoreBackend;

    /// Returns `true` when the store is unlocked and ready for read/write operations.
    fn is_available(&self) -> bool {
        true
    }

    /// Stores or replaces `secret` under `(service, account)`.
    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &SecretBytes,
    ) -> Result<(), PlatformError>;

    /// Retrieves the secret stored under `(service, account)`, or `Ok(None)` if absent.
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, PlatformError>;

    /// Permanently deletes the secret stored under `(service, account)`.
    ///
    /// Deleting a non-existent secret succeeds idempotently (`Ok(())`).
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError>;
}

/// Validates that service and account identifiers are non-empty and safe.
pub(crate) fn validate_secret_locator(service: &str, account: &str) -> Result<(), PlatformError> {
    if service.trim().is_empty() {
        return Err(PlatformError::SecretStore(
            "secret service identifier must not be empty".to_owned(),
        ));
    }
    if account.trim().is_empty() {
        return Err(PlatformError::SecretStore(
            "secret account identifier must not be empty".to_owned(),
        ));
    }
    if service.contains('\0') || account.contains('\0') {
        return Err(PlatformError::SecretStore(
            "secret identifiers must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Maps `keyring_core::Error` into typed [`PlatformError`] variants.
#[allow(dead_code)]
fn map_keyring_error(err: keyring_core::Error) -> PlatformError {
    match err {
        keyring_core::Error::NoStorageAccess(inner) => PlatformError::SecretStoreUnavailable(
            format!("OS credential storage is unavailable or locked: {inner}"),
        ),
        keyring_core::Error::PlatformFailure(inner) => {
            PlatformError::SecretStore(format!("OS credential store failure: {inner}"))
        }
        keyring_core::Error::TooLong(field, max) => PlatformError::SecretStore(format!(
            "secret attribute `{field}` exceeds OS limit ({max} bytes)"
        )),
        keyring_core::Error::Invalid(field, reason) => {
            PlatformError::SecretStore(format!("invalid secret field `{field}`: {reason}"))
        }
        keyring_core::Error::Ambiguous(_) => PlatformError::SecretStore(
            "ambiguous credential entries matched service/account".to_owned(),
        ),
        keyring_core::Error::NoEntry => PlatformError::SecretStore("entry not found".to_owned()),
        other => PlatformError::SecretStore(other.to_string()),
    }
}

// ============================================================================
// Windows Credential Manager Provider
// ============================================================================

#[cfg(target_os = "windows")]
mod windows_store {
    use super::{
        PlatformError, SecretStoreBackend, SecureSecretStore, map_keyring_error,
        validate_secret_locator,
    };
    use crypto::SecretBytes;
    use keyring_core::api::CredentialStoreApi;
    use std::fmt;
    use std::sync::Arc;
    use zeroize::Zeroize;

    /// Windows Credential Manager caps `CRED_MAX_CREDENTIAL_BLOB_SIZE` at 2560 bytes.
    /// We store secrets up to 1800 bytes directly in a single generic credential,
    /// and transparently split larger secrets (such as RSA-4096 OpenSSH PEMs) across
    /// indexed chunk credentials with a manifest at the primary account key.
    const WINDOWS_DIRECT_LIMIT: usize = 1800;
    const WINDOWS_CHUNK_SIZE: usize = 1536;
    const CHUNK_MANIFEST_PREFIX: &[u8] = b"TBX_WINCRED_CHUNKS_V1:";

    /// [`SecureSecretStore`] backed by the native Windows Credential Manager.
    pub struct WindowsCredentialManagerStore {
        store: Arc<windows_native_keyring_store::Store>,
    }

    impl fmt::Debug for WindowsCredentialManagerStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("WindowsCredentialManagerStore")
                .field("backend", &SecretStoreBackend::WindowsCredentialManager)
                .finish()
        }
    }

    impl WindowsCredentialManagerStore {
        /// Connects to the Windows Credential Manager for the current user session.
        pub fn new() -> Result<Self, PlatformError> {
            let store = windows_native_keyring_store::Store::new().map_err(|err| {
                PlatformError::SecretStoreUnavailable(format!(
                    "Windows Credential Manager unavailable: {err}"
                ))
            })?;
            Ok(Self { store })
        }

        fn chunk_account(account: &str, index: usize) -> String {
            format!("{account}::chunk::{index}")
        }

        fn parse_chunk_manifest(raw: &[u8]) -> Option<usize> {
            let rest = raw.strip_prefix(CHUNK_MANIFEST_PREFIX)?;
            let text = std::str::from_utf8(rest).ok()?;
            let count: usize = text.trim().parse().ok()?;
            if count == 0 || count > 64 {
                return None;
            }
            Some(count)
        }

        fn delete_entry_if_present(
            &self,
            service: &str,
            account: &str,
        ) -> Result<(), PlatformError> {
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }

        fn cleanup_existing_chunks(
            &self,
            service: &str,
            account: &str,
        ) -> Result<(), PlatformError> {
            let primary = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match primary.get_secret() {
                Ok(mut existing) => {
                    let count = Self::parse_chunk_manifest(&existing);
                    existing.zeroize();
                    if let Some(chunk_count) = count {
                        for idx in 0..chunk_count {
                            self.delete_entry_if_present(
                                service,
                                &Self::chunk_account(account, idx),
                            )?;
                        }
                    }
                    Ok(())
                }
                Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
    }

    impl SecureSecretStore for WindowsCredentialManagerStore {
        fn backend(&self) -> SecretStoreBackend {
            SecretStoreBackend::WindowsCredentialManager
        }

        fn set_secret(
            &self,
            service: &str,
            account: &str,
            secret: &SecretBytes,
        ) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            // Clean up any stale chunks from an earlier write before replacing.
            self.cleanup_existing_chunks(service, account)?;

            let payload = secret.as_slice();
            if payload.len() <= WINDOWS_DIRECT_LIMIT && !payload.starts_with(CHUNK_MANIFEST_PREFIX)
            {
                let entry = self
                    .store
                    .build(service, account, None)
                    .map_err(map_keyring_error)?;
                entry.set_secret(payload).map_err(map_keyring_error)?;
                return Ok(());
            }

            let chunks: Vec<&[u8]> = payload.chunks(WINDOWS_CHUNK_SIZE).collect();
            if chunks.len() > 64 {
                return Err(PlatformError::SecretStore(
                    "secret exceeds maximum supported Windows Credential Manager chunked size"
                        .to_owned(),
                ));
            }

            for (idx, chunk) in chunks.iter().enumerate() {
                let chunk_acct = Self::chunk_account(account, idx);
                let chunk_entry = self
                    .store
                    .build(service, &chunk_acct, None)
                    .map_err(map_keyring_error)?;
                if let Err(err) = chunk_entry.set_secret(chunk) {
                    // Best-effort cleanup of already-written chunks on failure.
                    for rollback_idx in 0..idx {
                        let _ = self.delete_entry_if_present(
                            service,
                            &Self::chunk_account(account, rollback_idx),
                        );
                    }
                    return Err(map_keyring_error(err));
                }
            }

            let manifest = format!(
                "{}{}",
                std::str::from_utf8(CHUNK_MANIFEST_PREFIX).unwrap_or("TBX_WINCRED_CHUNKS_V1:"),
                chunks.len()
            );
            let primary = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            if let Err(err) = primary.set_secret(manifest.as_bytes()) {
                for rollback_idx in 0..chunks.len() {
                    let _ = self.delete_entry_if_present(
                        service,
                        &Self::chunk_account(account, rollback_idx),
                    );
                }
                return Err(map_keyring_error(err));
            }

            Ok(())
        }

        fn get_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretBytes>, PlatformError> {
            validate_secret_locator(service, account)?;
            let primary = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            let raw = match primary.get_secret() {
                Ok(bytes) => bytes,
                Err(keyring_core::Error::NoEntry) => return Ok(None),
                Err(err) => return Err(map_keyring_error(err)),
            };

            if let Some(chunk_count) = Self::parse_chunk_manifest(&raw) {
                let mut reassembled = Vec::new();
                for idx in 0..chunk_count {
                    let chunk_acct = Self::chunk_account(account, idx);
                    let chunk_entry = self
                        .store
                        .build(service, &chunk_acct, None)
                        .map_err(map_keyring_error)?;
                    let mut chunk = chunk_entry.get_secret().map_err(|err| {
                        reassembled.zeroize();
                        match err {
                            keyring_core::Error::NoEntry => PlatformError::SecretStore(format!(
                                "missing chunk {idx} of chunked Windows credential `{account}`"
                            )),
                            other => map_keyring_error(other),
                        }
                    })?;
                    reassembled.extend_from_slice(&chunk);
                    chunk.zeroize();
                }
                return Ok(Some(SecretBytes::new(reassembled)));
            }

            Ok(Some(SecretBytes::new(raw)))
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            self.cleanup_existing_chunks(service, account)?;
            self.delete_entry_if_present(service, account)
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows_store::WindowsCredentialManagerStore;

// ============================================================================
// macOS Keychain Provider
// ============================================================================

#[cfg(target_os = "macos")]
mod macos_store {
    use super::{
        PlatformError, SecretStoreBackend, SecureSecretStore, map_keyring_error,
        validate_secret_locator,
    };
    use crypto::SecretBytes;
    use keyring_core::api::CredentialStoreApi;
    use std::fmt;
    use std::sync::Arc;

    /// [`SecureSecretStore`] backed by the macOS Keychain (Security Framework).
    pub struct MacOsKeychainStore {
        store: Arc<apple_native_keyring_store::keychain::Store>,
    }

    impl fmt::Debug for MacOsKeychainStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MacOsKeychainStore")
                .field("backend", &SecretStoreBackend::MacOsKeychain)
                .finish()
        }
    }

    impl MacOsKeychainStore {
        /// Connects to the user's macOS Keychain.
        pub fn new() -> Result<Self, PlatformError> {
            let store = apple_native_keyring_store::keychain::Store::new().map_err(|err| {
                PlatformError::SecretStoreUnavailable(format!("macOS Keychain unavailable: {err}"))
            })?;
            Ok(Self { store })
        }
    }

    impl SecureSecretStore for MacOsKeychainStore {
        fn backend(&self) -> SecretStoreBackend {
            SecretStoreBackend::MacOsKeychain
        }

        fn set_secret(
            &self,
            service: &str,
            account: &str,
            secret: &SecretBytes,
        ) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            entry
                .set_secret(secret.as_slice())
                .map_err(map_keyring_error)
        }

        fn get_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretBytes>, PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_store::MacOsKeychainStore;

// ============================================================================
// Linux Secret Service Provider
// ============================================================================

#[cfg(target_os = "linux")]
mod linux_store {
    use super::{
        PlatformError, SecretStoreBackend, SecureSecretStore, map_keyring_error,
        validate_secret_locator,
    };
    use crypto::SecretBytes;
    use keyring_core::api::CredentialStoreApi;
    use std::fmt;
    use std::sync::Arc;

    /// [`SecureSecretStore`] backed by Linux FreeDesktop Secret Service over D-Bus
    /// (e.g., GNOME Keyring or KWallet).
    ///
    /// Requires an active D-Bus session and unlocked Secret Service daemon.
    /// In headless/SSH environments without a Secret Service provider, initialization
    /// returns [`PlatformError::SecretStoreUnavailable`] so the caller can explicitly
    /// configure [`crate::EncryptedFileSecretStore`].
    pub struct LinuxSecretServiceStore {
        store: Arc<zbus_secret_service_keyring_store::Store>,
    }

    impl fmt::Debug for LinuxSecretServiceStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("LinuxSecretServiceStore")
                .field("backend", &SecretStoreBackend::LinuxSecretService)
                .finish()
        }
    }

    impl LinuxSecretServiceStore {
        /// Connects to the active Linux FreeDesktop Secret Service daemon.
        pub fn new() -> Result<Self, PlatformError> {
            let store = zbus_secret_service_keyring_store::Store::new().map_err(|err| {
                PlatformError::SecretStoreUnavailable(format!(
                    "Linux Secret Service daemon unavailable: {err}"
                ))
            })?;
            Ok(Self { store })
        }
    }

    impl SecureSecretStore for LinuxSecretServiceStore {
        fn backend(&self) -> SecretStoreBackend {
            SecretStoreBackend::LinuxSecretService
        }

        fn set_secret(
            &self,
            service: &str,
            account: &str,
            secret: &SecretBytes,
        ) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            entry
                .set_secret(secret.as_slice())
                .map_err(map_keyring_error)
        }

        fn get_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretBytes>, PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_store::LinuxSecretServiceStore;

// ============================================================================
// Android Keystore Provider
// ============================================================================

#[cfg(target_os = "android")]
mod android_store {
    use super::{
        PlatformError, SecretStoreBackend, SecureSecretStore, map_keyring_error,
        validate_secret_locator,
    };
    use crypto::SecretBytes;
    use keyring_core::api::CredentialStoreApi;
    use std::fmt;
    use std::sync::Arc;

    /// [`SecureSecretStore`] backed by Android Keystore and encrypted SharedPreferences.
    ///
    /// # Android Runtime Requirements
    /// The Android host application must initialize `ndk-context` (or supply an
    /// `AndroidContext`) before constructing this store. Hardware-backed / StrongBox
    /// key storage depends on the Android device's TEE/StrongBox support.
    pub struct AndroidKeystoreStore {
        store: Arc<android_native_keyring_store::Store>,
    }

    impl fmt::Debug for AndroidKeystoreStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AndroidKeystoreStore")
                .field("backend", &SecretStoreBackend::AndroidKeystore)
                .finish()
        }
    }

    impl AndroidKeystoreStore {
        /// Connects to the Android Keystore credential store using the initialized NDK context.
        pub fn new() -> Result<Self, PlatformError> {
            let store = android_native_keyring_store::Store::new().map_err(|err| {
                PlatformError::SecretStoreUnavailable(format!(
                    "Android Keystore unavailable (verify ndk-context initialization): {err}"
                ))
            })?;
            Ok(Self { store })
        }
    }

    impl SecureSecretStore for AndroidKeystoreStore {
        fn backend(&self) -> SecretStoreBackend {
            SecretStoreBackend::AndroidKeystore
        }

        fn set_secret(
            &self,
            service: &str,
            account: &str,
            secret: &SecretBytes,
        ) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            entry
                .set_secret(secret.as_slice())
                .map_err(map_keyring_error)
        }

        fn get_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretBytes>, PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
    }
}

#[cfg(target_os = "android")]
pub use android_store::AndroidKeystoreStore;

// ============================================================================
// iOS Keychain Provider
// ============================================================================

#[cfg(target_os = "ios")]
mod ios_store {
    use super::{
        PlatformError, SecretStoreBackend, SecureSecretStore, map_keyring_error,
        validate_secret_locator,
    };
    use crypto::SecretBytes;
    use keyring_core::api::CredentialStoreApi;
    use std::fmt;
    use std::sync::Arc;

    /// [`SecureSecretStore`] backed by the iOS Data Protection Keychain.
    ///
    /// # iOS Runtime Requirements
    /// Requires a properly signed iOS application bundle with Keychain access
    /// entitlements. Keychain items are not accessible in unsigned simulator/CLI
    /// harnesses without entitlements.
    pub struct IosKeychainStore {
        store: Arc<apple_native_keyring_store::protected::Store>,
    }

    impl fmt::Debug for IosKeychainStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("IosKeychainStore")
                .field("backend", &SecretStoreBackend::IosKeychain)
                .finish()
        }
    }

    impl IosKeychainStore {
        /// Connects to the iOS Data Protection Keychain.
        pub fn new() -> Result<Self, PlatformError> {
            let store = apple_native_keyring_store::protected::Store::new().map_err(|err| {
                PlatformError::SecretStoreUnavailable(format!("iOS Keychain unavailable: {err}"))
            })?;
            Ok(Self { store })
        }
    }

    impl SecureSecretStore for IosKeychainStore {
        fn backend(&self) -> SecretStoreBackend {
            SecretStoreBackend::IosKeychain
        }

        fn set_secret(
            &self,
            service: &str,
            account: &str,
            secret: &SecretBytes,
        ) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            entry
                .set_secret(secret.as_slice())
                .map_err(map_keyring_error)
        }

        fn get_secret(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<SecretBytes>, PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        }

        fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
            validate_secret_locator(service, account)?;
            let entry = self
                .store
                .build(service, account, None)
                .map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
    }
}

#[cfg(target_os = "ios")]
pub use ios_store::IosKeychainStore;

// ============================================================================
// Platform Factory (Never Silently Falls Back to Plaintext)
// ============================================================================

/// Attempts to initialize the native OS [`SecureSecretStore`] for the compiled target.
///
/// If no native OS secure store is available or accessible, this returns
/// `Err(PlatformError::SecretStoreUnavailable(_))`. Callers must NEVER silently
/// fall back to plaintext storage; instead they should explicitly prompt the user
/// for a passphrase and initialize [`crate::EncryptedFileSecretStore`].
pub fn platform_secure_secret_store() -> Result<Arc<dyn SecureSecretStore>, PlatformError> {
    #[cfg(target_os = "windows")]
    {
        Ok(Arc::new(WindowsCredentialManagerStore::new()?))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Arc::new(MacOsKeychainStore::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(LinuxSecretServiceStore::new()?))
    }
    #[cfg(target_os = "android")]
    {
        Ok(Arc::new(AndroidKeystoreStore::new()?))
    }
    #[cfg(target_os = "ios")]
    {
        Ok(Arc::new(IosKeychainStore::new()?))
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        Err(PlatformError::SecretStoreUnavailable(
            "no native OS secure credential store is implemented for this target platform; \
             configure EncryptedFileSecretStore with a user passphrase"
                .to_owned(),
        ))
    }
}

// ============================================================================
// Non-Persistent In-Memory Store (Explicitly for Automated Tests Only)
// ============================================================================

/// Non-persistent in-memory [`SecureSecretStore`] intended strictly for unit and
/// integration tests. Never selected automatically in production code.
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: RwLock<HashMap<(String, String), SecretBytes>>,
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.read().map_or(0, |g| g.len());
        f.debug_struct("InMemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl InMemorySecretStore {
    /// Creates an empty in-memory test secret store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of currently stored secrets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().map_or(0, |g| g.len())
    }

    /// Returns `true` if no secrets are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for InMemorySecretStore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.entries.write() {
            for (_, mut val) in guard.drain() {
                val.zeroize();
            }
        }
    }
}

impl SecureSecretStore for InMemorySecretStore {
    fn backend(&self) -> SecretStoreBackend {
        SecretStoreBackend::InMemoryTest
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &SecretBytes,
    ) -> Result<(), PlatformError> {
        validate_secret_locator(service, account)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| PlatformError::SecretStore("in-memory store lock poisoned".to_owned()))?;
        guard.insert((service.to_owned(), account.to_owned()), secret.clone());
        Ok(())
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, PlatformError> {
        validate_secret_locator(service, account)?;
        let guard = self
            .entries
            .read()
            .map_err(|_| PlatformError::SecretStore("in-memory store lock poisoned".to_owned()))?;
        Ok(guard
            .get(&(service.to_owned(), account.to_owned()))
            .cloned())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
        validate_secret_locator(service, account)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| PlatformError::SecretStore("in-memory store lock poisoned".to_owned()))?;
        if let Some(mut removed) = guard.remove(&(service.to_owned(), account.to_owned())) {
            removed.zeroize();
        }
        Ok(())
    }
}
