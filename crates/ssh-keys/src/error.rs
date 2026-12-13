//! Typed error definitions for SSH key management operations.

use crypto::CryptoError;
use platform::PlatformError;
use storage::StorageError;
use thiserror::Error;

/// Errors returned by SSH key management operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SshKeyError {
    /// Requested key does not exist in the keystore.
    #[error("SSH key not found: {0}")]
    NotFound(String),

    /// User-supplied key label was empty or invalid.
    #[error("invalid SSH key label: {0}")]
    InvalidLabel(String),

    /// Imported key material or backup could not be parsed or is corrupted.
    #[error("invalid SSH key format: {0}")]
    InvalidFormat(String),

    /// Key algorithm or key size is deprecated, insecure, or unsupported.
    #[error("unsupported or insecure SSH key type: {0}")]
    UnsupportedKeyType(String),

    /// A key with the same SHA-256 fingerprint already exists in the keystore.
    #[error("an SSH key with fingerprint `{fingerprint}` already exists")]
    DuplicateKey { fingerprint: String },

    /// A passphrase is required to unlock or export this private key.
    #[error("passphrase required for encrypted private key")]
    PassphraseRequired,

    /// Supplied passphrase was incorrect or authentication failed.
    #[error("invalid passphrase")]
    InvalidPassphrase,

    /// Exporting a private key requires explicit user confirmation.
    #[error("explicit confirmation is required before exporting a private key")]
    ExportConfirmationRequired,

    /// Operation requires private key material, but the managed entry is public-key-only.
    #[error("key `{0}` is a public-only key and has no private key material")]
    PublicKeyOnly(String),

    /// Platform secure secret storage failed or is unavailable/locked.
    #[error("secure storage error: {0}")]
    SecureStorage(#[from] PlatformError),

    /// Metadata database persistence failed.
    #[error("key metadata storage error: {0}")]
    Storage(#[from] StorageError),

    /// Underlying cryptographic error.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// Key operation is not yet implemented.
    #[error("SSH key operation not yet implemented: {0}")]
    NotImplemented(&'static str),
}
