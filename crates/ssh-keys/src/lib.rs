//! Secure SSH key management domain types, OpenSSH key codec, portable encrypted
//! key backups, and [`SshKeyManager`].
//!
//! # Security Boundaries
//! - Public key metadata (ID, label, algorithm, bit length, `SHA256:...` fingerprint,
//!   OpenSSH public key line, comment, protection flags) is persisted in SQLite.
//! - Private key material is NEVER stored in SQLite; it lives exclusively in a
//!   [`platform::SecureSecretStore`] (OS native store or explicit passphrase-protected
//!   [`platform::EncryptedFileSecretStore`]).
//! - Exporting private keys requires explicit [`PrivateKeyExportConfirmation::ExplicitlyConfirmed`]
//!   and passphrase verification when passphrase-protected.

mod backup;
mod codec;
mod error;
mod manager;

pub use backup::{BACKUP_ARMOR_BEGIN, BACKUP_ARMOR_END};
pub use codec::{
    MIN_RSA_KEY_BITS, ParsedPublicKey, ValidatedPrivateKey, compute_sha256_fingerprint,
    generate_ed25519_keypair, inspect_private_key_pem, parse_and_validate_private_key,
    parse_public_key, reencrypt_private_key_pem, unlock_private_key_pem,
    verify_private_key_passphrase,
};
pub use error::SshKeyError;
pub use manager::{SSH_KEY_SECRET_SERVICE, SshKeyManager, private_key_secret_account};

use crypto::SecretBytes;
use platform::SecretStoreBackend;

/// Stable identifier for a managed SSH keypair.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub String);

impl From<storage::KeyId> for KeyId {
    fn from(value: storage::KeyId) -> Self {
        Self(value.0)
    }
}

impl From<KeyId> for storage::KeyId {
    fn from(value: KeyId) -> Self {
        Self(value.0)
    }
}

/// Supported SSH key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// Ed25519 (256-bit, preferred default for generation and import).
    Ed25519,
    /// ECDSA over NIST P-256 (supported for secure import).
    EcdsaP256,
    /// ECDSA over NIST P-384 (supported for secure import).
    EcdsaP384,
    /// RSA 2048-bit (supported for secure import).
    Rsa2048,
    /// RSA 4096-bit (supported for secure import).
    Rsa4096,
}

impl KeyAlgorithm {
    /// Concise badge label for UI display.
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::EcdsaP256 | Self::EcdsaP384 => "ECDSA",
            Self::Rsa2048 | Self::Rsa4096 => "RSA",
        }
    }

    /// Descriptive algorithm name for details views and error messages.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::EcdsaP256 => "ECDSA (NIST P-256)",
            Self::EcdsaP384 => "ECDSA (NIST P-384)",
            Self::Rsa2048 => "RSA (2048-bit)",
            Self::Rsa4096 => "RSA (4096-bit)",
        }
    }

    /// Default key size in bits for this algorithm.
    #[must_use]
    pub const fn default_bits(self) -> u32 {
        match self {
            Self::Ed25519 | Self::EcdsaP256 => 256,
            Self::EcdsaP384 => 384,
            Self::Rsa2048 => 2048,
            Self::Rsa4096 => 4096,
        }
    }
}

/// Public metadata for a managed SSH keypair or public-only key.
///
/// Never contains private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMetadata {
    /// Unique key identifier.
    pub id: KeyId,
    /// Human-readable label shown in UI.
    pub label: String,
    /// Cryptographic algorithm of the key.
    pub algorithm: KeyAlgorithm,
    /// Key size in bits.
    pub key_bits: u32,
    /// Canonical OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// Canonical OpenSSH public key line.
    pub public_key: String,
    /// Embedded or user-provided public key comment.
    pub comment: String,
    /// `true` if the private key is stored in [`platform::SecureSecretStore`];
    /// `false` for imported public-only keys.
    pub has_private_key: bool,
    /// Whether the private key is protected by a user passphrase.
    pub passphrase_protected: bool,
    /// Creation timestamp (UTC Unix epoch seconds).
    pub created_at: i64,
}

/// Explicit confirmation token required before any private key material is exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateKeyExportConfirmation {
    /// Export has NOT been confirmed and MUST be rejected.
    NotConfirmed,
    /// User explicitly acknowledged the security risk and confirmed export.
    ExplicitlyConfirmed,
}

/// Output format for private key export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKeyExportMode {
    /// Export the OpenSSH PEM exactly as stored (preserves passphrase encryption if set).
    AsStored,
    /// Export a decrypted OpenSSH PEM (requires passphrase if key is protected).
    Decrypted,
    /// Export an OpenSSH PEM encrypted with a specific export passphrase.
    EncryptedWithPassphrase(SecretBytes),
}

/// Parameters for importing an existing private key into the keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportKeyRequest {
    /// User-facing label.
    pub label: String,
    /// Raw OpenSSH private key PEM bytes.
    pub private_key_material: SecretBytes,
    /// Passphrase required if the imported key is encrypted, or optional passphrase
    /// to encrypt an unencrypted key upon import.
    pub passphrase: Option<SecretBytes>,
}

/// Parameters for importing an existing OpenSSH public key (without a private key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPublicKeyRequest {
    /// User-facing label.
    pub label: String,
    /// OpenSSH public key line (e.g. `ssh-ed25519 AAAA... user@host`).
    pub public_key_openssh: String,
}

/// Parameters for generating a new SSH keypair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateKeyRequest {
    /// User-facing label.
    pub label: String,
    /// Target algorithm (Ed25519).
    pub algorithm: KeyAlgorithm,
    /// Optional comment embedded in the OpenSSH public key.
    pub comment: String,
    /// Optional passphrase to encrypt the private key at rest.
    pub passphrase: Option<SecretBytes>,
}

/// Parameters for exporting a private key with explicit confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPrivateKeyRequest {
    /// Target managed key identifier.
    pub key_id: KeyId,
    /// Must be [`PrivateKeyExportConfirmation::ExplicitlyConfirmed`].
    pub confirmation: PrivateKeyExportConfirmation,
    /// Current key passphrase (required when key is passphrase-protected).
    pub passphrase: Option<SecretBytes>,
    /// Desired output protection mode.
    pub mode: PrivateKeyExportMode,
}

/// Parameters for exporting a portable authenticated encrypted backup of a managed key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportEncryptedBackupRequest {
    /// Target managed key identifier.
    pub key_id: KeyId,
    /// Explicit confirmation (required when the key contains private material).
    pub confirmation: PrivateKeyExportConfirmation,
    /// Current key passphrase (required when key is passphrase-protected).
    pub key_passphrase: Option<SecretBytes>,
    /// Passphrase used to seal the portable Argon2id + XChaCha20-Poly1305 backup.
    pub backup_passphrase: SecretBytes,
}

/// Parameters for restoring a key from a portable authenticated encrypted backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportEncryptedBackupRequest {
    /// ASCII-armored `TERBAX ENCRYPTED SSH KEY BACKUP` text.
    pub armored_backup: String,
    /// Passphrase used to decrypt and authenticate the backup envelope.
    pub backup_passphrase: SecretBytes,
    /// Optional key passphrase if the backed-up private key itself was passphrase-protected.
    pub key_passphrase: Option<SecretBytes>,
    /// Optional custom label overriding the label recorded inside the backup.
    pub label_override: Option<String>,
}

/// Keystore service contract consumed by `app-core` and future SSH engines.
pub trait KeyStore: Send + Sync {
    /// Returns the active [`SecretStoreBackend`] backing private keys.
    fn secret_store_backend(&self) -> SecretStoreBackend;

    /// Returns `true` if the backing secret store is currently unlocked and ready.
    fn is_secret_store_available(&self) -> bool;

    /// Lists metadata for all managed keys.
    fn list_keys(&self) -> Result<Vec<KeyMetadata>, SshKeyError>;

    /// Looks up key metadata by identifier.
    fn get_metadata(&self, id: &KeyId) -> Result<Option<KeyMetadata>, SshKeyError>;

    /// Generates a new keypair and returns its metadata.
    fn generate_key(&self, request: GenerateKeyRequest) -> Result<KeyMetadata, SshKeyError>;

    /// Imports an existing private key and returns its metadata.
    fn import_key(&self, request: ImportKeyRequest) -> Result<KeyMetadata, SshKeyError>;

    /// Imports an existing public key (without private material) and returns its metadata.
    fn import_public_key(
        &self,
        request: ImportPublicKeyRequest,
    ) -> Result<KeyMetadata, SshKeyError>;

    /// Exports the canonical OpenSSH public key line for `id`.
    fn export_public_key(&self, id: &KeyId) -> Result<String, SshKeyError>;

    /// Exports the private key PEM for `request.key_id` after verifying explicit confirmation
    /// and passphrase (when protected).
    fn export_private_key(
        &self,
        request: ExportPrivateKeyRequest,
    ) -> Result<SecretBytes, SshKeyError>;

    /// Renames a managed key's display label without modifying its cryptographic material.
    fn rename_key(&self, id: &KeyId, new_label: &str) -> Result<KeyMetadata, SshKeyError>;

    /// Deletes a managed keypair (both secure-store private material and SQLite metadata).
    fn delete_key(&self, id: &KeyId) -> Result<(), SshKeyError>;

    /// Verifies that `passphrase` can unlock a passphrase-protected private key.
    fn verify_passphrase(&self, id: &KeyId, passphrase: &SecretBytes) -> Result<(), SshKeyError>;

    /// Changes or removes the passphrase protecting a stored private key.
    fn change_passphrase(
        &self,
        id: &KeyId,
        current_passphrase: Option<&SecretBytes>,
        new_passphrase: Option<&SecretBytes>,
    ) -> Result<KeyMetadata, SshKeyError>;

    /// Exports an authenticated encrypted portable backup of a managed key.
    fn export_encrypted_backup(
        &self,
        request: ExportEncryptedBackupRequest,
    ) -> Result<String, SshKeyError>;

    /// Imports a key from an authenticated encrypted portable backup.
    fn import_encrypted_backup(
        &self,
        request: ImportEncryptedBackupRequest,
    ) -> Result<KeyMetadata, SshKeyError>;
}
