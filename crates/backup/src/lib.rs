//! Encrypted backup export/import interfaces.
//!
//! Backups are designed to work offline via portable encrypted archives so
//! Terbax does not require any external cloud backend or account service.

use crypto::{CryptoError, SecretBytes};
use storage::StorageError;
use thiserror::Error;

/// Errors returned by backup export and restore operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// Archive header or format version could not be read or is unsupported.
    #[error("unsupported or corrupt backup archive: {0}")]
    InvalidArchive(String),

    /// Cryptographic failure while sealing or opening a backup bundle.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// Storage failure while reading or restoring records.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// Backup functionality is intentionally deferred beyond Phase 1.
    #[error("backup operation not yet implemented: {0}")]
    NotImplemented(&'static str),
}

/// Selects which data categories are included in a backup archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupScope {
    /// Include saved host profiles.
    pub include_hosts: bool,
    /// Include trusted known hosts.
    pub include_known_hosts: bool,
    /// Include application settings.
    pub include_settings: bool,
    /// Include SSH key metadata (private keys require explicit opt-in).
    pub include_key_metadata: bool,
}

impl Default for BackupScope {
    fn default() -> Self {
        Self {
            include_hosts: true,
            include_known_hosts: true,
            include_settings: true,
            include_key_metadata: false,
        }
    }
}

/// Summary metadata embedded in a backup archive header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupManifest {
    /// Archive schema version.
    pub format_version: u16,
    /// UNIX timestamp (seconds) when the archive was created.
    pub created_at_epoch_secs: u64,
    /// Number of host profiles included in the archive.
    pub host_count: usize,
    /// Whether the payload is authenticated and encrypted.
    pub encrypted: bool,
}

/// Service interface for creating and restoring portable encrypted backups.
pub trait BackupService: Send + Sync {
    /// Exports selected application state into an encrypted byte bundle.
    fn export_bundle(
        &self,
        scope: BackupScope,
        passphrase: &SecretBytes,
    ) -> Result<Vec<u8>, BackupError>;

    /// Reads manifest metadata from a backup archive without mutating local storage.
    fn inspect_bundle(&self, archive: &[u8]) -> Result<BackupManifest, BackupError>;

    /// Restores records from an encrypted backup archive.
    fn import_bundle(
        &self,
        archive: &[u8],
        passphrase: &SecretBytes,
    ) -> Result<BackupManifest, BackupError>;
}
