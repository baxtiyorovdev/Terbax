//! Platform abstraction layer for Desktop (Windows, macOS, Linux), Android, and iOS.
//!
//! All OS-specific concerns (data directories, system keychain / secure enclave,
//! clipboard access, runtime target metadata) live behind traits here so core
//! business crates remain portable across desktop and mobile targets.

mod encrypted_vault;
mod mobile;
mod secret_store;

pub use encrypted_vault::EncryptedFileSecretStore;
pub use mobile::{
    AndroidPlatformPaths, AppLifecycleState, BridgeClipboard, CallbackDocumentPicker,
    CallbackShareService, ClipboardReadFn, ClipboardWriteFn, DocumentFilter, DocumentPicker,
    InMemoryClipboard, IosPlatformPaths, MemoryPressureLevel, NetworkConnectivity,
    NetworkTransport, PickOpenFn, PickSaveFn, PickedDocument, SaveDocumentRequest,
    SaveDocumentResult, ShareFileFn, SharePayload, ShareService, SoftKeyboardMetrics,
    StaticPlatformPaths, UnsupportedDocumentPicker, UnsupportedShareService,
    ensure_app_directories,
};
pub use secret_store::{
    InMemorySecretStore, SecretStoreBackend, SecureSecretStore, platform_secure_secret_store,
};

#[cfg(target_os = "android")]
pub use secret_store::AndroidKeystoreStore;
#[cfg(target_os = "ios")]
pub use secret_store::IosKeychainStore;
#[cfg(target_os = "linux")]
pub use secret_store::LinuxSecretServiceStore;
#[cfg(target_os = "macos")]
pub use secret_store::MacOsKeychainStore;
#[cfg(target_os = "windows")]
pub use secret_store::WindowsCredentialManagerStore;

/// Backwards-compatible alias for [`SecureSecretStore`].
pub use secret_store::SecureSecretStore as SecretStore;

use std::env;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors returned by platform services.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformError {
    /// Required OS directory or environment location could not be resolved.
    #[error("unable to resolve platform directory: {0}")]
    DirectoryUnavailable(&'static str),

    /// Native OS secure storage is unavailable or inaccessible on this environment.
    #[error("OS secure storage unavailable: {0}")]
    SecretStoreUnavailable(String),

    /// Passphrase-protected secret store is currently locked and must be unlocked first.
    #[error("secure secret store is locked; unlock it with your passphrase first")]
    SecretStoreLocked,

    /// Supplied passphrase failed to authenticate the encrypted secret store.
    #[error("invalid passphrase for encrypted secret store")]
    InvalidPassphrase,

    /// OS secret store / keychain operation failed.
    #[error("secure store error: {0}")]
    SecretStore(String),

    /// Clipboard operation failed.
    #[error("clipboard error: {0}")]
    Clipboard(String),

    /// Document picker or share sheet operation failed.
    #[error("document picker error: {0}")]
    DocumentPicker(String),

    /// Interactive platform dialog was cancelled by the user.
    #[error("operation cancelled by user")]
    Cancelled,

    /// Platform capability is unavailable on the current target.
    #[error("unsupported on this platform: {0}")]
    Unsupported(&'static str),
}

/// High-level runtime platform classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformKind {
    /// Desktop Windows (`windows`).
    DesktopWindows,
    /// Desktop macOS (`macos`).
    DesktopMacOs,
    /// Desktop Linux (`linux`).
    DesktopLinux,
    /// Mobile Android (`android`).
    Android,
    /// Mobile iOS (`ios`).
    Ios,
    /// Any other target platform.
    Other,
}

impl PlatformKind {
    /// Detects the compiled target platform.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::DesktopWindows
        } else if cfg!(target_os = "macos") {
            Self::DesktopMacOs
        } else if cfg!(target_os = "linux") {
            Self::DesktopLinux
        } else if cfg!(target_os = "android") {
            Self::Android
        } else if cfg!(target_os = "ios") {
            Self::Ios
        } else {
            Self::Other
        }
    }

    /// Returns a human-readable platform label suitable for diagnostics and UI display.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::DesktopWindows => "Windows Desktop",
            Self::DesktopMacOs => "macOS Desktop",
            Self::DesktopLinux => "Linux Desktop",
            Self::Android => "Android",
            Self::Ios => "iOS",
            Self::Other => "Unknown Platform",
        }
    }

    /// Returns `true` for mobile form-factor platforms.
    #[must_use]
    pub const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }
}

/// Resolved application directories for the current platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDirectories {
    /// Directory for user-editable configuration files.
    pub config_dir: PathBuf,
    /// Directory for persistent application data (databases, encrypted vaults).
    pub data_dir: PathBuf,
    /// Directory for disposable cache data.
    pub cache_dir: PathBuf,
}

/// Provides platform-appropriate storage directories.
pub trait PlatformPaths: Send + Sync {
    /// Resolves configuration, data, and cache directories for `app_id`.
    fn directories(&self, app_id: &str) -> Result<AppDirectories, PlatformError>;
}

/// Provides system clipboard read/write access.
pub trait ClipboardService: Send + Sync {
    /// Reads plain UTF-8 text from the clipboard, if available.
    fn read_text(&self) -> Result<Option<String>, PlatformError>;

    /// Writes plain UTF-8 text to the clipboard.
    fn write_text(&self, text: &str) -> Result<(), PlatformError>;
}

/// Desktop OS clipboard adapter backed by `arboard`.
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopClipboard;

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
impl ClipboardService for DesktopClipboard {
    fn read_text(&self) -> Result<Option<String>, PlatformError> {
        let mut clipboard =
            arboard::Clipboard::new().map_err(|err| PlatformError::Clipboard(err.to_string()))?;
        match clipboard.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(err) => Err(PlatformError::Clipboard(err.to_string())),
        }
    }

    fn write_text(&self, text: &str) -> Result<(), PlatformError> {
        let mut clipboard =
            arboard::Clipboard::new().map_err(|err| PlatformError::Clipboard(err.to_string()))?;
        clipboard
            .set_text(text.to_owned())
            .map_err(|err| PlatformError::Clipboard(err.to_string()))
    }
}

/// Bundles runtime platform metadata and path resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformContext {
    kind: PlatformKind,
    directories: AppDirectories,
}

impl PlatformContext {
    /// Constructs a new platform context from explicit metadata and directories.
    #[must_use]
    pub fn new(kind: PlatformKind, directories: AppDirectories) -> Self {
        Self { kind, directories }
    }

    /// Returns the detected platform kind.
    #[must_use]
    pub const fn kind(&self) -> PlatformKind {
        self.kind
    }

    /// Returns resolved application directories.
    #[must_use]
    pub fn directories(&self) -> &AppDirectories {
        &self.directories
    }

    /// Returns the config directory path.
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.directories.config_dir
    }
}

/// Standard desktop path resolver built purely on OS environment conventions.
#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopPlatformPaths;

impl DesktopPlatformPaths {
    /// Builds a [`PlatformContext`] for the current desktop environment.
    pub fn resolve_context(&self, app_id: &str) -> Result<PlatformContext, PlatformError> {
        let directories = self.directories(app_id)?;
        Ok(PlatformContext::new(PlatformKind::current(), directories))
    }
}

impl PlatformPaths for DesktopPlatformPaths {
    fn directories(&self, app_id: &str) -> Result<AppDirectories, PlatformError> {
        if cfg!(target_os = "windows") {
            let roaming = env::var_os("APPDATA")
                .map(PathBuf::from)
                .ok_or(PlatformError::DirectoryUnavailable("APPDATA"))?;
            let local = env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| roaming.clone());

            Ok(AppDirectories {
                config_dir: roaming.join(app_id).join("config"),
                data_dir: local.join(app_id).join("data"),
                cache_dir: local.join(app_id).join("cache"),
            })
        } else if cfg!(target_os = "macos") {
            let home = env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or(PlatformError::DirectoryUnavailable("HOME"))?;
            let app_support = home
                .join("Library")
                .join("Application Support")
                .join(app_id);

            Ok(AppDirectories {
                config_dir: app_support.join("config"),
                data_dir: app_support.join("data"),
                cache_dir: home.join("Library").join("Caches").join(app_id),
            })
        } else {
            let home = env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or(PlatformError::DirectoryUnavailable("HOME"))?;
            let config_base = env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            let data_base = env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local").join("share"));
            let cache_base = env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".cache"));

            Ok(AppDirectories {
                config_dir: config_base.join(app_id),
                data_dir: data_base.join(app_id),
                cache_dir: cache_base.join(app_id),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DesktopPlatformPaths, EncryptedFileSecretStore, PlatformError, PlatformKind, PlatformPaths,
        SecretStoreBackend, SecureSecretStore,
    };
    use crypto::{KdfParams, SecretBytes};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn desktop_paths_resolve_for_current_os() {
        let resolver = DesktopPlatformPaths;
        let dirs = resolver
            .directories("terbax")
            .expect("current host should provide standard user directories");
        assert!(dirs.config_dir.ends_with("terbax") || dirs.config_dir.ends_with("config"));
        assert!(!PlatformKind::current().display_name().is_empty());
    }

    #[test]
    fn android_and_ios_platform_paths_resolve_sandboxed_directories() {
        use super::{
            AndroidPlatformPaths, IosPlatformPaths, ensure_app_directories,
        };

        let tmp = TempDir::new().expect("tempdir");
        let files_dir = tmp.path().join("files");
        let cache_dir = tmp.path().join("cache");

        let android = AndroidPlatformPaths::new(&files_dir, &cache_dir);
        let android_ctx = android.resolve_context("terbax").expect("android context");
        assert_eq!(android_ctx.kind(), PlatformKind::Android);
        assert!(android_ctx.kind().is_mobile());
        assert_eq!(android_ctx.directories().data_dir, files_dir.join("terbax/data"));
        assert_eq!(android_ctx.directories().cache_dir, cache_dir.join("terbax"));
        ensure_app_directories(android_ctx.directories()).expect("create android dirs");
        assert!(android_ctx.directories().data_dir.is_dir());

        let ios_container = tmp.path().join("ios-container");
        let ios = IosPlatformPaths::from_container(&ios_container);
        let ios_ctx = ios.resolve_context("terbax").expect("ios context");
        assert_eq!(ios_ctx.kind(), PlatformKind::Ios);
        assert!(ios_ctx.kind().is_mobile());
        assert_eq!(
            ios_ctx.directories().data_dir,
            ios_container.join("Library/Application Support/terbax/data")
        );
        assert_eq!(
            ios_ctx.directories().cache_dir,
            ios_container.join("Library/Caches/terbax")
        );
        ensure_app_directories(ios_ctx.directories()).expect("create ios dirs");
        assert!(ios_ctx.directories().config_dir.is_dir());

        // Path traversal app_id is rejected
        assert_eq!(
            android.directories("../escape"),
            Err(PlatformError::DirectoryUnavailable("invalid app_id"))
        );
    }

    #[test]
    fn mobile_clipboard_document_picker_and_share_bridges_roundtrip() {
        use super::{
            AppLifecycleState, BridgeClipboard, CallbackDocumentPicker, CallbackShareService,
            ClipboardService, DocumentFilter, DocumentPicker, InMemoryClipboard,
            MemoryPressureLevel, NetworkConnectivity, NetworkTransport, PickedDocument,
            SaveDocumentRequest, SaveDocumentResult, SharePayload, ShareService,
            SoftKeyboardMetrics,
        };
        use std::sync::{Arc, Mutex};

        let mem_clip = InMemoryClipboard::new();
        assert_eq!(mem_clip.read_text().expect("empty clip"), None);
        mem_clip.write_text("ssh-ed25519 AAAA").expect("write clip");
        assert_eq!(
            mem_clip.read_text().expect("read clip").as_deref(),
            Some("ssh-ed25519 AAAA")
        );

        let backing = Arc::new(Mutex::new(None::<String>));
        let r_buf = Arc::clone(&backing);
        let w_buf = Arc::clone(&backing);
        let bridge_clip = BridgeClipboard::new(
            Arc::new(move || Ok(r_buf.lock().expect("lock").clone())),
            Arc::new(move |text| {
                *w_buf.lock().expect("lock") = Some(text.to_owned());
                Ok(())
            }),
        );
        bridge_clip.write_text("hello-mobile").expect("bridge write");
        assert_eq!(
            bridge_clip.read_text().expect("bridge read").as_deref(),
            Some("hello-mobile")
        );

        let picker = CallbackDocumentPicker::new(
            Arc::new(|filter| {
                assert!(filter.extensions.iter().any(|e| e == "sshx"));
                Ok(Some(PickedDocument {
                    display_name: "backup.sshx".to_owned(),
                    mime_type: Some("application/octet-stream".to_owned()),
                    source_uri: Some("content://docs/1".to_owned()),
                    bytes: b"PK\x03\x04test".to_vec(),
                }))
            }),
            Arc::new(|req| {
                Ok(Some(SaveDocumentResult {
                    display_name: req.suggested_name.clone(),
                    destination_uri: Some("content://docs/2".to_owned()),
                    bytes_written: req.bytes.len(),
                }))
            }),
        );
        let opened = picker
            .pick_open(&DocumentFilter::sshx_backup())
            .expect("open")
            .expect("picked");
        assert_eq!(opened.display_name, "backup.sshx");
        let saved = picker
            .pick_save(&SaveDocumentRequest {
                suggested_name: "export.sshx".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                bytes: vec![1, 2, 3, 4],
            })
            .expect("save")
            .expect("saved");
        assert_eq!(saved.bytes_written, 4);

        let shared_name = Arc::new(Mutex::new(String::new()));
        let share_ref = Arc::clone(&shared_name);
        let share = CallbackShareService::new(Arc::new(move |payload| {
            *share_ref.lock().expect("lock") = payload.file_name.clone();
            Ok(())
        }));
        assert!(share.is_supported());
        share
            .share_file(&SharePayload {
                title: "Terbax Backup".to_owned(),
                file_name: "terbax.sshx".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                bytes: vec![9, 8, 7],
            })
            .expect("share");
        assert_eq!(*shared_name.lock().expect("lock"), "terbax.sshx");

        assert!(AppLifecycleState::Background.should_pause_rendering());
        assert!(AppLifecycleState::ScreenLocked.should_pause_rendering());
        assert!(!AppLifecycleState::Foreground.should_pause_rendering());
        assert!(!NetworkConnectivity::Offline.is_online());
        assert!(
            NetworkConnectivity::Online {
                transport: NetworkTransport::Wifi,
                metered: false,
            }
            .is_online()
        );
        assert!(MemoryPressureLevel::Critical > MemoryPressureLevel::Moderate);
        let kb = SoftKeyboardMetrics {
            visible: true,
            height_dp: 290.0,
            safe_bottom_inset_dp: 34.0,
        };
        assert!((kb.effective_bottom_inset_dp() - 290.0).abs() < f32::EPSILON);
    }

    #[test]
    fn encrypted_file_vault_requires_unlock_and_never_stores_plaintext() {
        let dir = TempDir::new().expect("tempdir");
        let vault_path = dir.path().join("secrets.tbxvault");
        let pass = SecretBytes::from_string("strong-vault-passphrase".to_owned());
        let wrong_pass = SecretBytes::from_string("wrong-passphrase".to_owned());
        let secret = SecretBytes::from_string(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_MATERIAL".to_owned(),
        );

        let store = EncryptedFileSecretStore::with_kdf_params(
            vault_path.clone(),
            KdfParams::fast_for_tests(),
        );
        assert_eq!(store.backend(), SecretStoreBackend::EncryptedFileVault);
        assert!(!store.is_available());

        // Operations while locked MUST fail explicitly
        assert_eq!(
            store.set_secret("terbax.ssh-keys", "key-1", &secret),
            Err(PlatformError::SecretStoreLocked)
        );
        assert_eq!(
            store.get_secret("terbax.ssh-keys", "key-1"),
            Err(PlatformError::SecretStoreLocked)
        );

        // Initialize and store secret
        store.initialize(&pass).expect("initialize vault");
        assert!(store.is_available());
        store
            .set_secret("terbax.ssh-keys", "key-1", &secret)
            .expect("set secret");

        // Verify raw file on disk contains NO plaintext secret material
        let disk_bytes = fs::read(&vault_path).expect("read vault file");
        assert!(disk_bytes.starts_with(b"TBX1"));
        assert!(!String::from_utf8_lossy(&disk_bytes).contains("SECRET_MATERIAL"));
        assert!(!String::from_utf8_lossy(&disk_bytes).contains("OPENSSH PRIVATE KEY"));

        // Lock and verify operations fail again
        store.lock();
        assert!(!store.is_available());
        assert_eq!(
            store.get_secret("terbax.ssh-keys", "key-1"),
            Err(PlatformError::SecretStoreLocked)
        );

        // Reopen with wrong passphrase -> InvalidPassphrase
        let reopened = EncryptedFileSecretStore::with_kdf_params(
            vault_path.clone(),
            KdfParams::fast_for_tests(),
        );
        assert_eq!(
            reopened.unlock(&wrong_pass),
            Err(PlatformError::InvalidPassphrase)
        );

        // Reopen with right passphrase -> exact secret restored
        reopened
            .unlock(&pass)
            .expect("unlock with correct passphrase");
        assert_eq!(
            reopened
                .get_secret("terbax.ssh-keys", "key-1")
                .expect("get secret"),
            Some(secret)
        );

        // Delete secret and verify removal persists across reload
        reopened
            .delete_secret("terbax.ssh-keys", "key-1")
            .expect("delete secret");
        assert_eq!(
            reopened
                .get_secret("terbax.ssh-keys", "key-1")
                .expect("get deleted"),
            None
        );

        let reopened_after_delete = EncryptedFileSecretStore::with_kdf_params(
            vault_path.clone(),
            KdfParams::fast_for_tests(),
        );
        reopened_after_delete
            .unlock(&pass)
            .expect("unlock after delete");
        assert_eq!(
            reopened_after_delete
                .get_secret("terbax.ssh-keys", "key-1")
                .expect("still absent"),
            None
        );

        // Tampered vault file fails authentication cleanly
        let mut tampered = fs::read(&vault_path).expect("read vault");
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        fs::write(&vault_path, tampered).expect("write tampered vault");
        let corrupted =
            EncryptedFileSecretStore::with_kdf_params(vault_path, KdfParams::fast_for_tests());
        assert_eq!(
            corrupted.unlock(&pass),
            Err(PlatformError::InvalidPassphrase)
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_credential_manager_roundtrip_direct_and_chunked() {
        use super::WindowsCredentialManagerStore;

        let store = WindowsCredentialManagerStore::new()
            .expect("Windows Credential Manager should be accessible in current user session");
        assert_eq!(
            store.backend(),
            SecretStoreBackend::WindowsCredentialManager
        );

        let rand = crypto::random_bytes(8).expect("random bytes");
        let mut suffix = String::new();
        for b in rand {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{b:02x}");
        }

        let service = "terbax.unit-tests";
        let acct_small = format!("test-small-{suffix}");
        let acct_large = format!("test-large-{suffix}");

        struct CleanupGuard<'a> {
            store: &'a WindowsCredentialManagerStore,
            service: &'a str,
            accounts: Vec<String>,
        }
        impl Drop for CleanupGuard<'_> {
            fn drop(&mut self) {
                for acct in &self.accounts {
                    let _ = self.store.delete_secret(self.service, acct);
                }
            }
        }

        let _guard = CleanupGuard {
            store: &store,
            service,
            accounts: vec![acct_small.clone(), acct_large.clone()],
        };

        // 1. Direct credential (< 1800 bytes, e.g. Ed25519 private key PEM)
        let small_secret = SecretBytes::from_string("ed25519-private-key-test-payload".to_owned());
        store
            .set_secret(service, &acct_small, &small_secret)
            .expect("set small secret");
        assert_eq!(
            store
                .get_secret(service, &acct_small)
                .expect("get small secret"),
            Some(small_secret)
        );
        store
            .delete_secret(service, &acct_small)
            .expect("delete small secret");
        assert_eq!(
            store
                .get_secret(service, &acct_small)
                .expect("get deleted small"),
            None
        );

        // 2. Chunked credential (> 2560 bytes, e.g. RSA-4096 private key PEM)
        let large_secret = SecretBytes::new(vec![0x5A; 3_600]);
        store
            .set_secret(service, &acct_large, &large_secret)
            .expect("set large chunked secret");
        assert_eq!(
            store
                .get_secret(service, &acct_large)
                .expect("get large chunked secret"),
            Some(large_secret)
        );
        store
            .delete_secret(service, &acct_large)
            .expect("delete large chunked secret");
        assert_eq!(
            store
                .get_secret(service, &acct_large)
                .expect("get deleted large"),
            None
        );
    }
}
