//! Offline backup and restore for Terbax using the versioned `.sshx` archive format.
//!
//! Terbax has no backend, cloud sync, or accounts: users move configuration between
//! devices by exporting a `.sshx` file and importing it elsewhere. Everything here works
//! without network access.
//!
//! # Overview
//! - **Format** ([`format`]): a ZIP-compatible container with a stored `mimetype` first
//!   entry, a versioned `manifest.json` listing every entry with its size and SHA-256,
//!   and JSON data entries (`hosts.json`, `groups.json`, `preferences.json`,
//!   `keys/index.json`, `keys/private/*.key`, `metadata/known_hosts.json`).
//!   See `docs/BACKUP_FORMAT.md`.
//! - **Encryption**: password-protected backups place the whole data archive inside
//!   `payload.enc`, sealed with Argon2id (random 256-bit salt) + XChaCha20-Poly1305
//!   (random 192-bit nonce) via [`crypto::seal_with_passphrase`]; the outer manifest is
//!   bound as associated data.
//! - **Export** ([`ExportOptions`]): full backup, settings, all/selected servers, groups,
//!   SSH key metadata; private keys only with explicit consent and only when encrypted.
//! - **Import**: [`BackupService::open`] validates the container (limits, path safety),
//!   decrypts, validates all JSON and SSH keys; [`BackupService::preview`] shows conflicts;
//!   [`BackupService::restore`] applies a [`RestoreSelection`] atomically.

mod archive;
mod container;
mod error;
mod export;
pub mod format;
mod manager;
mod model;
mod restore;
mod store;

pub use archive::{ArchiveInfo, ArchivedKey, BackupArchive};
pub use crypto::KdfParams;
pub use error::BackupError;
pub use export::{
    BackupPassword, ExportOptions, ExportedBackup, GroupScope, HostScope, KeyScope, KnownHostScope,
    PrivateKeyPolicy, ProfileScope, SnippetScope,
};
pub use format::{
    ArchiveLimits, BACKUP_FILE_EXTENSION, ContentsSummary, EncryptionInfo, ExportKind,
    FORMAT_VERSION, MIN_PASSWORD_CHARS, READER_VERSION, validate_backup_file_name,
};
pub use manager::{BackupManager, read_backup_file, write_backup_file};
pub use restore::{
    ConflictResolution, GroupConflict, GroupPreview, HostConflict, HostPreview, ImportPreview,
    KeyConflict, KeyPreview, KnownHostPreview, ProfileConflict, ProfilePreview, RestoreProgress,
    RestoreReport, RestoreSelection, SettingsPreview, SnippetConflict, SnippetPreview,
};
pub use ssh_keys::PrivateKeyExportConfirmation;
pub use store::{LocalState, RestoreOp, RestoreStore, apply_op};

use crypto::SecretBytes;
use std::ops::ControlFlow;

/// Offline backup service contract consumed by `app-core`.
pub trait BackupService: Send + Sync {
    /// Builds a `.sshx` archive from current local data.
    fn export(&self, options: &ExportOptions) -> Result<ExportedBackup, BackupError>;

    /// Reads non-secret archive information without a password and without decrypting.
    fn inspect(&self, bytes: &[u8]) -> Result<ArchiveInfo, BackupError>;

    /// Validates, decrypts (when `password` is given for encrypted archives), and parses
    /// an archive. Never modifies local data.
    fn open(
        &self,
        bytes: &[u8],
        password: Option<&SecretBytes>,
    ) -> Result<BackupArchive, BackupError>;

    /// Computes what a restore would do, including conflicts, without modifying anything.
    fn preview(&self, archive: &BackupArchive) -> Result<ImportPreview, BackupError>;

    /// Restores `selection` from `archive` atomically, reporting progress. Returning
    /// [`ControlFlow::Break`] from `progress` cancels and rolls back everything.
    fn restore_with_progress(
        &self,
        archive: &BackupArchive,
        selection: &RestoreSelection,
        progress: &mut dyn FnMut(RestoreProgress) -> ControlFlow<()>,
    ) -> Result<RestoreReport, BackupError>;

    /// Restores `selection` from `archive` atomically.
    fn restore(
        &self,
        archive: &BackupArchive,
        selection: &RestoreSelection,
    ) -> Result<RestoreReport, BackupError> {
        self.restore_with_progress(archive, selection, &mut |_| ControlFlow::Continue(()))
    }

    /// Limits applied when reading archives.
    fn limits(&self) -> ArchiveLimits;
}
