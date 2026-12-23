//! Concrete [`SshKeyManager`] coordinating OpenSSH cryptography, SQLite public metadata,
//! and platform [`platform::SecureSecretStore`] private key persistence.

use crate::backup::{KeyBackupPayload, open_key_backup, seal_key_backup};
use crate::codec::{
    generate_ed25519_keypair, parse_and_validate_private_key, parse_public_key,
    reencrypt_private_key_pem, unlock_private_key_pem, verify_private_key_passphrase,
};
use crate::{
    ExportEncryptedBackupRequest, ExportPrivateKeyRequest, GenerateKeyRequest,
    ImportEncryptedBackupRequest, ImportKeyRequest, ImportPublicKeyRequest, KeyAlgorithm, KeyId,
    KeyMetadata, KeyStore, PrivateKeyExportConfirmation, PrivateKeyExportMode, SshKeyError,
};
use crypto::{KdfParams, SecretBytes};
use platform::{SecretStoreBackend, SecureSecretStore};
use std::fmt;
use std::sync::Arc;
use storage::{
    KeyId as StorageKeyId, KeyMetadataRepository, SshKeyMetadata, SshKeyType, StorageError,
    now_unix_timestamp,
};

/// Service namespace under which Terbax stores SSH private keys in [`SecureSecretStore`].
pub const SSH_KEY_SECRET_SERVICE: &str = "terbax.ssh-keys";

/// Returns the [`SecureSecretStore`] account name under which the private key for `id`
/// is stored (service [`SSH_KEY_SECRET_SERVICE`]).
#[must_use]
pub fn private_key_secret_account(id: &KeyId) -> String {
    format!("ssh-key:{}", id.0)
}

/// Concrete SSH key manager separating public metadata (SQLite) from private key
/// material ([`SecureSecretStore`]).
pub struct SshKeyManager {
    metadata_repo: Arc<dyn KeyMetadataRepository>,
    secret_store: Arc<dyn SecureSecretStore>,
    backup_kdf_params: KdfParams,
}

impl fmt::Debug for SshKeyManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyManager")
            .field("secret_store_backend", &self.secret_store.backend())
            .field("secret_store_available", &self.secret_store.is_available())
            .finish_non_exhaustive()
    }
}

impl SshKeyManager {
    /// Creates a new [`SshKeyManager`] backed by `metadata_repo` and `secret_store`.
    #[must_use]
    pub fn new(
        metadata_repo: Arc<dyn KeyMetadataRepository>,
        secret_store: Arc<dyn SecureSecretStore>,
    ) -> Self {
        Self {
            metadata_repo,
            secret_store,
            backup_kdf_params: KdfParams::interactive(),
        }
    }

    /// Overrides the Argon2id parameters used when sealing portable encrypted backups
    /// (primarily intended for fast automated unit tests).
    #[must_use]
    pub fn with_backup_kdf_params(mut self, params: KdfParams) -> Self {
        self.backup_kdf_params = params;
        self
    }

    /// Returns the active [`SecretStoreBackend`] protecting private keys.
    #[must_use]
    pub fn secret_store_backend(&self) -> SecretStoreBackend {
        self.secret_store.backend()
    }

    /// Returns `true` if the backing [`SecureSecretStore`] is currently unlocked/available.
    #[must_use]
    pub fn is_secret_store_available(&self) -> bool {
        self.secret_store.is_available()
    }

    fn secret_account(id: &KeyId) -> String {
        private_key_secret_account(id)
    }

    fn generate_key_id() -> Result<KeyId, SshKeyError> {
        let bytes = crypto::random_bytes(16)?;
        let mut hex = String::with_capacity(36);
        hex.push_str("key-");
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(KeyId(hex))
    }

    fn validate_label(raw: &str) -> Result<String, SshKeyError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SshKeyError::InvalidLabel(
                "key name must not be empty".to_owned(),
            ));
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.contains("PRIVATE KEY") || upper.contains("-----BEGIN") {
            return Err(SshKeyError::InvalidLabel(
                "key name must not contain private key headers".to_owned(),
            ));
        }
        Ok(trimmed.to_owned())
    }

    fn ensure_not_duplicate(&self, fingerprint: &str) -> Result<(), SshKeyError> {
        if self
            .metadata_repo
            .get_key_by_fingerprint(fingerprint)?
            .is_some()
        {
            return Err(SshKeyError::DuplicateKey {
                fingerprint: fingerprint.to_owned(),
            });
        }
        Ok(())
    }

    fn to_storage_key_type(alg: KeyAlgorithm) -> SshKeyType {
        match alg {
            KeyAlgorithm::Ed25519 => SshKeyType::Ed25519,
            KeyAlgorithm::EcdsaP256 => SshKeyType::EcdsaP256,
            KeyAlgorithm::EcdsaP384 => SshKeyType::EcdsaP384,
            KeyAlgorithm::Rsa2048 => SshKeyType::Rsa2048,
            KeyAlgorithm::Rsa4096 => SshKeyType::Rsa4096,
        }
    }

    fn from_storage_metadata(meta: SshKeyMetadata) -> KeyMetadata {
        let algorithm = match meta.key_type {
            SshKeyType::Ed25519 => KeyAlgorithm::Ed25519,
            SshKeyType::EcdsaP256 => KeyAlgorithm::EcdsaP256,
            SshKeyType::EcdsaP384 => KeyAlgorithm::EcdsaP384,
            SshKeyType::Rsa2048 => KeyAlgorithm::Rsa2048,
            SshKeyType::Rsa4096 => KeyAlgorithm::Rsa4096,
            SshKeyType::Other(_) => KeyAlgorithm::Ed25519,
        };
        let key_bits = if meta.key_bits > 0 {
            meta.key_bits
        } else {
            algorithm.default_bits()
        };

        KeyMetadata {
            id: KeyId(meta.id.0),
            label: meta.name,
            algorithm,
            key_bits,
            fingerprint: meta.fingerprint,
            public_key: meta.public_key,
            comment: meta.comment,
            has_private_key: meta.has_private_key,
            passphrase_protected: meta.passphrase_protected,
            created_at: meta.created_at,
        }
    }

    fn persist_keypair_atomically(
        &self,
        label: String,
        validated: crate::codec::ValidatedPrivateKey,
    ) -> Result<KeyMetadata, SshKeyError> {
        self.ensure_not_duplicate(&validated.public.fingerprint)?;

        let id = Self::generate_key_id()?;
        let account = Self::secret_account(&id);

        // Step 1: Store private key ONLY in SecureSecretStore.
        // If secure storage fails, abort before touching SQLite.
        self.secret_store
            .set_secret(SSH_KEY_SECRET_SERVICE, &account, &validated.stored_pem)?;

        // Step 2: Persist public metadata ONLY in SQLite.
        let record = SshKeyMetadata {
            id: StorageKeyId(id.0.clone()),
            name: label,
            key_type: Self::to_storage_key_type(validated.public.algorithm),
            fingerprint: validated.public.fingerprint.clone(),
            public_key: validated.public.public_key,
            comment: validated.public.comment,
            key_bits: validated.public.key_bits,
            has_private_key: true,
            passphrase_protected: validated.passphrase_protected,
            created_at: now_unix_timestamp(),
        };

        match self.metadata_repo.create_key(record) {
            Ok(saved) => Ok(Self::from_storage_metadata(saved)),
            Err(db_err) => {
                // Compensating rollback: remove the private key from SecureSecretStore
                // so we never leave an orphaned secret behind on metadata DB failure.
                let _ = self
                    .secret_store
                    .delete_secret(SSH_KEY_SECRET_SERVICE, &account);
                match db_err {
                    StorageError::AlreadyExists { .. } => Err(SshKeyError::DuplicateKey {
                        fingerprint: validated.public.fingerprint,
                    }),
                    other => Err(SshKeyError::Storage(other)),
                }
            }
        }
    }

    fn load_stored_private_pem(
        &self,
        id: &KeyId,
    ) -> Result<(KeyMetadata, SecretBytes), SshKeyError> {
        let meta = self
            .get_metadata(id)?
            .ok_or_else(|| SshKeyError::NotFound(id.0.clone()))?;
        if !meta.has_private_key {
            return Err(SshKeyError::PublicKeyOnly(meta.label));
        }

        let account = Self::secret_account(id);
        let secret = self
            .secret_store
            .get_secret(SSH_KEY_SECRET_SERVICE, &account)?
            .ok_or_else(|| {
                SshKeyError::NotFound(format!(
                    "private key material missing from {} for key `{}`",
                    self.secret_store.backend().display_name(),
                    meta.label
                ))
            })?;

        Ok((meta, secret))
    }
}

impl KeyStore for SshKeyManager {
    fn secret_store_backend(&self) -> SecretStoreBackend {
        self.secret_store.backend()
    }

    fn is_secret_store_available(&self) -> bool {
        self.secret_store.is_available()
    }

    fn list_keys(&self) -> Result<Vec<KeyMetadata>, SshKeyError> {
        let records = self.metadata_repo.list_keys()?;
        Ok(records
            .into_iter()
            .map(Self::from_storage_metadata)
            .collect())
    }

    fn get_metadata(&self, id: &KeyId) -> Result<Option<KeyMetadata>, SshKeyError> {
        let record = self.metadata_repo.get_key(&StorageKeyId(id.0.clone()))?;
        Ok(record.map(Self::from_storage_metadata))
    }

    fn generate_key(&self, request: GenerateKeyRequest) -> Result<KeyMetadata, SshKeyError> {
        let label = Self::validate_label(&request.label)?;
        if request.algorithm != KeyAlgorithm::Ed25519 {
            return Err(SshKeyError::UnsupportedKeyType(format!(
                "key generation supports Ed25519 only; `{}` can be imported but is not generated",
                request.algorithm.display_name()
            )));
        }

        let generated = generate_ed25519_keypair(&request.comment, request.passphrase.as_ref())?;
        self.persist_keypair_atomically(label, generated)
    }

    fn import_key(&self, request: ImportKeyRequest) -> Result<KeyMetadata, SshKeyError> {
        let label = Self::validate_label(&request.label)?;
        let validated = parse_and_validate_private_key(
            &request.private_key_material,
            request.passphrase.as_ref(),
        )?;
        self.persist_keypair_atomically(label, validated)
    }

    fn import_public_key(
        &self,
        request: ImportPublicKeyRequest,
    ) -> Result<KeyMetadata, SshKeyError> {
        let label = Self::validate_label(&request.label)?;
        let parsed = parse_public_key(&request.public_key_openssh)?;
        self.ensure_not_duplicate(&parsed.fingerprint)?;

        let id = Self::generate_key_id()?;
        let record = SshKeyMetadata {
            id: StorageKeyId(id.0),
            name: label,
            key_type: Self::to_storage_key_type(parsed.algorithm),
            fingerprint: parsed.fingerprint.clone(),
            public_key: parsed.public_key,
            comment: parsed.comment,
            key_bits: parsed.key_bits,
            has_private_key: false,
            passphrase_protected: false,
            created_at: now_unix_timestamp(),
        };

        match self.metadata_repo.create_key(record) {
            Ok(saved) => Ok(Self::from_storage_metadata(saved)),
            Err(StorageError::AlreadyExists { .. }) => Err(SshKeyError::DuplicateKey {
                fingerprint: parsed.fingerprint,
            }),
            Err(other) => Err(SshKeyError::Storage(other)),
        }
    }

    fn export_public_key(&self, id: &KeyId) -> Result<String, SshKeyError> {
        let meta = self
            .get_metadata(id)?
            .ok_or_else(|| SshKeyError::NotFound(id.0.clone()))?;
        Ok(meta.public_key)
    }

    fn export_private_key(
        &self,
        request: ExportPrivateKeyRequest,
    ) -> Result<SecretBytes, SshKeyError> {
        if request.confirmation != PrivateKeyExportConfirmation::ExplicitlyConfirmed {
            return Err(SshKeyError::ExportConfirmationRequired);
        }

        let (meta, stored_pem) = self.load_stored_private_pem(&request.key_id)?;

        // Always verify passphrase when exporting a passphrase-protected key.
        if meta.passphrase_protected {
            verify_private_key_passphrase(&stored_pem, request.passphrase.as_ref())?;
        }

        match request.mode {
            PrivateKeyExportMode::AsStored => Ok(stored_pem),
            PrivateKeyExportMode::Decrypted => {
                unlock_private_key_pem(&stored_pem, request.passphrase.as_ref())
            }
            PrivateKeyExportMode::EncryptedWithPassphrase(new_pass) => {
                if new_pass.is_empty() {
                    return Err(SshKeyError::PassphraseRequired);
                }
                let (reencrypted, _) = reencrypt_private_key_pem(
                    &stored_pem,
                    request.passphrase.as_ref(),
                    Some(&new_pass),
                )?;
                Ok(reencrypted)
            }
        }
    }

    fn rename_key(&self, id: &KeyId, new_label: &str) -> Result<KeyMetadata, SshKeyError> {
        let label = Self::validate_label(new_label)?;
        let storage_id = StorageKeyId(id.0.clone());
        let mut record = self
            .metadata_repo
            .get_key(&storage_id)?
            .ok_or_else(|| SshKeyError::NotFound(id.0.clone()))?;
        record.name = label;
        let updated = self.metadata_repo.update_key(record)?;
        Ok(Self::from_storage_metadata(updated))
    }

    fn delete_key(&self, id: &KeyId) -> Result<(), SshKeyError> {
        let storage_id = StorageKeyId(id.0.clone());
        let record = self
            .metadata_repo
            .get_key(&storage_id)?
            .ok_or_else(|| SshKeyError::NotFound(id.0.clone()))?;

        // Delete secret material first so a secure-storage failure never leaves
        // an undeleted dangling private key behind after metadata removal.
        if record.has_private_key {
            let account = Self::secret_account(id);
            self.secret_store
                .delete_secret(SSH_KEY_SECRET_SERVICE, &account)?;
        }

        self.metadata_repo.delete_key(&storage_id)?;
        Ok(())
    }

    fn verify_passphrase(&self, id: &KeyId, passphrase: &SecretBytes) -> Result<(), SshKeyError> {
        let (_meta, stored_pem) = self.load_stored_private_pem(id)?;
        verify_private_key_passphrase(&stored_pem, Some(passphrase))
    }

    fn change_passphrase(
        &self,
        id: &KeyId,
        current_passphrase: Option<&SecretBytes>,
        new_passphrase: Option<&SecretBytes>,
    ) -> Result<KeyMetadata, SshKeyError> {
        let (meta, stored_pem) = self.load_stored_private_pem(id)?;
        let (updated_pem, now_protected) =
            reencrypt_private_key_pem(&stored_pem, current_passphrase, new_passphrase)?;

        let account = Self::secret_account(id);
        self.secret_store
            .set_secret(SSH_KEY_SECRET_SERVICE, &account, &updated_pem)?;

        let updated = (|| {
            let mut record = self
                .metadata_repo
                .get_key(&StorageKeyId(meta.id.0.clone()))?
                .ok_or(SshKeyError::NotFound(meta.id.0))?;
            record.passphrase_protected = now_protected;
            Ok(self.metadata_repo.update_key(record)?)
        })();
        match updated {
            Ok(saved) => Ok(Self::from_storage_metadata(saved)),
            Err(err) => {
                // Roll back secret store to the previous PEM on DB failure.
                let _ = self
                    .secret_store
                    .set_secret(SSH_KEY_SECRET_SERVICE, &account, &stored_pem);
                Err(err)
            }
        }
    }

    fn export_encrypted_backup(
        &self,
        request: ExportEncryptedBackupRequest,
    ) -> Result<String, SshKeyError> {
        if request.backup_passphrase.is_empty() {
            return Err(SshKeyError::PassphraseRequired);
        }

        let meta = self
            .get_metadata(&request.key_id)?
            .ok_or_else(|| SshKeyError::NotFound(request.key_id.0.clone()))?;

        let private_key_pem = if meta.has_private_key {
            if request.confirmation != PrivateKeyExportConfirmation::ExplicitlyConfirmed {
                return Err(SshKeyError::ExportConfirmationRequired);
            }
            let (_m, stored_pem) = self.load_stored_private_pem(&request.key_id)?;
            if meta.passphrase_protected {
                verify_private_key_passphrase(&stored_pem, request.key_passphrase.as_ref())?;
            }
            let pem_text = stored_pem
                .as_str()
                .map_err(|err| {
                    SshKeyError::InvalidFormat(format!(
                        "stored private key is not UTF-8 PEM: {err}"
                    ))
                })?
                .to_owned();
            Some(pem_text)
        } else {
            None
        };

        let payload = KeyBackupPayload {
            version: 1,
            label: meta.label,
            public_key: meta.public_key,
            private_key_pem,
            passphrase_protected: meta.passphrase_protected,
        };

        seal_key_backup(&payload, &request.backup_passphrase, self.backup_kdf_params)
    }

    fn import_encrypted_backup(
        &self,
        request: ImportEncryptedBackupRequest,
    ) -> Result<KeyMetadata, SshKeyError> {
        let payload = open_key_backup(&request.armored_backup, &request.backup_passphrase)?;
        let label = match request.label_override {
            Some(ref custom) if !custom.trim().is_empty() => custom.clone(),
            _ => payload.label.clone(),
        };

        if let Some(ref pem_str) = payload.private_key_pem {
            self.import_key(ImportKeyRequest {
                label,
                private_key_material: SecretBytes::from_string(pem_str.clone()),
                passphrase: request.key_passphrase,
            })
        } else {
            self.import_public_key(ImportPublicKeyRequest {
                label,
                public_key_openssh: payload.public_key.clone(),
            })
        }
    }
}
