//! Typed errors for `.sshx` backup export, validation, and restore.

use crypto::CryptoError;
use storage::StorageError;
use thiserror::Error;

/// Errors returned by backup export, archive validation, and restore operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// The file name does not carry the required `.sshx` extension.
    #[error("invalid backup file name: {0}")]
    InvalidFileName(String),

    /// The input is not a Terbax `.sshx` backup (wrong magic bytes or mimetype).
    #[error("not a Terbax backup file: {0}")]
    NotABackup(String),

    /// The archive requires a newer reader than this build supports.
    #[error(
        "unsupported backup format version {found}: this build reads versions up to {supported}"
    )]
    UnsupportedVersion {
        /// Version required by the archive (`min_reader_version`).
        found: u32,
        /// Highest version understood by this build.
        supported: u32,
    },

    /// The archive container or manifest is malformed or corrupted.
    #[error("corrupted or malformed backup archive: {0}")]
    InvalidArchive(String),

    /// An archive entry has an unsafe name or type (path traversal, absolute path, symlink, ...).
    #[error("unsafe archive entry rejected: {0}")]
    UnsafeEntry(String),

    /// A configured size, count, or cost limit was exceeded.
    #[error("backup limit exceeded: {0}")]
    LimitExceeded(String),

    /// A SHA-256 digest recorded in the manifest did not match the entry contents.
    #[error("integrity check failed: {0}")]
    IntegrityCheckFailed(String),

    /// An entry contained invalid JSON or JSON of the wrong shape.
    #[error("invalid JSON in `{entry}`: {reason}")]
    InvalidJson {
        /// Archive entry path.
        entry: String,
        /// Parser or schema explanation.
        reason: String,
    },

    /// A record failed domain validation.
    #[error("invalid record in `{entry}`: {reason}")]
    InvalidRecord {
        /// Archive entry path.
        entry: String,
        /// Validation explanation.
        reason: String,
    },

    /// An SSH key entry (public or private) failed validation.
    #[error("invalid SSH key in `{entry}`: {reason}")]
    InvalidKeyFile {
        /// Archive entry path.
        entry: String,
        /// Validation explanation.
        reason: String,
    },

    /// The archive contains two records with the same identifier or unique value.
    #[error("duplicate {entity} `{id}` inside backup archive")]
    DuplicateId {
        /// Entity kind (`host`, `group`, `ssh_key`, `known_host`).
        entity: &'static str,
        /// Duplicated identifier or unique value.
        id: String,
    },

    /// The archive is encrypted and no password was supplied.
    #[error("this backup is encrypted: a password is required")]
    PasswordRequired,

    /// Authenticated decryption failed: wrong password or tampered encrypted payload.
    #[error("incorrect password, or the encrypted backup has been modified")]
    WrongPassword,

    /// Password and confirmation did not match during export.
    #[error("password and confirmation do not match")]
    PasswordMismatch,

    /// Export password does not meet the minimum requirements.
    #[error("backup password is too weak: {0}")]
    WeakPassword(String),

    /// Private keys were requested without explicit user consent.
    #[error("private SSH keys can only be exported after explicit confirmation")]
    PrivateKeyConsentRequired,

    /// Private keys were requested for an unencrypted backup.
    #[error("private SSH keys can only be exported into a password-protected backup")]
    PrivateKeysRequireEncryption,

    /// The restore would overwrite existing data and was not confirmed.
    #[error("restore would overwrite existing data and requires confirmation: {0}")]
    ConfirmationRequired(String),

    /// The export or restore selection is empty or references unknown records.
    #[error("invalid selection: {0}")]
    InvalidSelection(String),

    /// A conflict resolution is not applicable to the conflict it was given for.
    #[error("invalid conflict resolution: {0}")]
    InvalidResolution(String),

    /// The secure secret store needed for private keys is missing or locked.
    #[error("secure key storage unavailable: {0}")]
    SecretStoreUnavailable(String),

    /// The destination file already exists and overwriting was not confirmed.
    #[error("file already exists: {0}")]
    FileExists(String),

    /// The restore was cancelled before it committed; no changes were kept.
    #[error("restore cancelled: no changes were made")]
    Cancelled,

    /// File-system failure while reading or writing a backup file.
    #[error("I/O error: {0}")]
    Io(String),

    /// Secure secret store failure.
    #[error("secure storage error: {0}")]
    Platform(String),

    /// Cryptographic failure while sealing or opening a backup.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// Storage failure while reading or restoring records.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl From<platform::PlatformError> for BackupError {
    fn from(value: platform::PlatformError) -> Self {
        Self::Platform(value.to_string())
    }
}
