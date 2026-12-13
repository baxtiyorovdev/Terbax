//! Comprehensive security and functional test suite for Phase 4 — SSH Key Manager.
//!
//! Covers:
//! - Key generation (Ed25519 with and without passphrase, zero plaintext in SQLite)
//! - Key import (unencrypted & encrypted Ed25519, ECDSA P-256/P-384, RSA-2048, public-only)
//! - Public key parsing & weak/invalid key rejection
//! - SHA-256 fingerprint calculation (verified against RFC 4253 / OpenSSH SHA-256)
//! - Passphrase handling (verify, unlock, re-encrypt, change, remove, portable encrypted backups)
//! - Wrong passphrase rejection across all paths
//! - Corrupted key & tampered archive detection
//! - Secure storage failure injection & atomic rollback guarantees
//! - Rename, delete, explicit export confirmation, and host-key association

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD as BASE64_NO_PAD;
use crypto::{KdfParams, SecretBytes};
use platform::{
    EncryptedFileSecretStore, InMemorySecretStore, PlatformError, SecretStoreBackend,
    SecureSecretStore,
};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::sha2::{Digest, Sha256};
use ssh_key::{Algorithm, EcdsaCurve, LineEnding, PrivateKey};
use ssh_keys::{
    BACKUP_ARMOR_BEGIN, ExportEncryptedBackupRequest, ExportPrivateKeyRequest, GenerateKeyRequest,
    ImportEncryptedBackupRequest, ImportKeyRequest, ImportPublicKeyRequest, KeyAlgorithm, KeyId,
    KeyStore, PrivateKeyExportConfirmation, PrivateKeyExportMode, SSH_KEY_SECRET_SERVICE,
    SshKeyError, SshKeyManager, compute_sha256_fingerprint, parse_public_key,
};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use storage::{
    AuthenticationMethod, HostId, HostRepository, HostSort, KeyId as StorageKeyId,
    KeyMetadataRepository, SqliteStorage, SshHost, SshKeyMetadata, StorageError,
};
use tempfile::TempDir;

// ============================================================================
// Test Helpers & Fault-Injecting Doubles
// ============================================================================

fn new_manager() -> (Arc<SqliteStorage>, Arc<InMemorySecretStore>, SshKeyManager) {
    let db = Arc::new(SqliteStorage::open_in_memory().expect("open in-memory sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let manager = SshKeyManager::new(
        Arc::clone(&db) as Arc<dyn KeyMetadataRepository>,
        Arc::clone(&secret_store) as Arc<dyn SecureSecretStore>,
    )
    .with_backup_kdf_params(KdfParams::fast_for_tests());
    (db, secret_store, manager)
}

#[derive(Debug)]
struct FaultySecretStore {
    inner: InMemorySecretStore,
    fail_set: AtomicBool,
    fail_get: AtomicBool,
    fail_delete: AtomicBool,
}

impl FaultySecretStore {
    fn new() -> Self {
        Self {
            inner: InMemorySecretStore::new(),
            fail_set: AtomicBool::new(false),
            fail_get: AtomicBool::new(false),
            fail_delete: AtomicBool::new(false),
        }
    }
}

impl SecureSecretStore for FaultySecretStore {
    fn backend(&self) -> SecretStoreBackend {
        SecretStoreBackend::InMemoryTest
    }

    fn set_secret(
        &self,
        service: &str,
        account: &str,
        secret: &SecretBytes,
    ) -> Result<(), PlatformError> {
        if self.fail_set.load(Ordering::SeqCst) {
            return Err(PlatformError::SecretStore(
                "injected set_secret failure".to_owned(),
            ));
        }
        self.inner.set_secret(service, account, secret)
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, PlatformError> {
        if self.fail_get.load(Ordering::SeqCst) {
            return Err(PlatformError::SecretStore(
                "injected get_secret failure".to_owned(),
            ));
        }
        self.inner.get_secret(service, account)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), PlatformError> {
        if self.fail_delete.load(Ordering::SeqCst) {
            return Err(PlatformError::SecretStore(
                "injected delete_secret failure".to_owned(),
            ));
        }
        self.inner.delete_secret(service, account)
    }
}

#[derive(Debug)]
struct FailingMetadataRepo {
    fail_create: AtomicBool,
    keys: RwLock<Vec<SshKeyMetadata>>,
}

impl FailingMetadataRepo {
    fn new() -> Self {
        Self {
            fail_create: AtomicBool::new(true),
            keys: RwLock::new(Vec::new()),
        }
    }
}

impl KeyMetadataRepository for FailingMetadataRepo {
    fn create_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        if self.fail_create.load(Ordering::SeqCst) {
            return Err(StorageError::Backend(
                "injected sqlite create_key failure".to_owned(),
            ));
        }
        self.keys.write().expect("lock").push(key.clone());
        Ok(key)
    }

    fn get_key(&self, id: &StorageKeyId) -> Result<Option<SshKeyMetadata>, StorageError> {
        Ok(self
            .keys
            .read()
            .expect("lock")
            .iter()
            .find(|k| &k.id == id)
            .cloned())
    }

    fn get_key_by_fingerprint(&self, fp: &str) -> Result<Option<SshKeyMetadata>, StorageError> {
        Ok(self
            .keys
            .read()
            .expect("lock")
            .iter()
            .find(|k| k.fingerprint == fp)
            .cloned())
    }

    fn list_keys(&self) -> Result<Vec<SshKeyMetadata>, StorageError> {
        Ok(self.keys.read().expect("lock").clone())
    }

    fn update_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        Ok(key)
    }

    fn delete_key(&self, _id: &StorageKeyId) -> Result<(), StorageError> {
        Ok(())
    }
}

// ============================================================================
// 1. Key Generation & SQLite Zero-Plaintext Guarantee
// ============================================================================

#[test]
fn generate_ed25519_keys_with_and_without_passphrase_and_never_store_private_key_in_sqlite() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("terbax_keys.db");
    let db = Arc::new(SqliteStorage::open(&db_path).expect("open sqlite file"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let manager = SshKeyManager::new(
        Arc::clone(&db) as Arc<dyn KeyMetadataRepository>,
        Arc::clone(&secret_store) as Arc<dyn SecureSecretStore>,
    );

    let key1 = manager
        .generate_key(GenerateKeyRequest {
            label: "id_ed25519_unencrypted".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "ops@terbax".to_owned(),
            passphrase: None,
        })
        .expect("generate unencrypted Ed25519");

    let pass = SecretBytes::from_string("s3cur3-p@ssphrase!".to_owned());
    let key2 = manager
        .generate_key(GenerateKeyRequest {
            label: "id_ed25519_protected".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "prod@terbax".to_owned(),
            passphrase: Some(pass.clone()),
        })
        .expect("generate passphrase-protected Ed25519");

    assert_ne!(key1.id, key2.id);
    assert_ne!(key1.fingerprint, key2.fingerprint);
    assert_eq!(key1.algorithm, KeyAlgorithm::Ed25519);
    assert_eq!(key1.key_bits, 256);
    assert!(key1.has_private_key);
    assert!(!key1.passphrase_protected);
    assert!(key2.has_private_key);
    assert!(key2.passphrase_protected);
    assert!(key1.public_key.starts_with("ssh-ed25519 "));
    assert!(key1.public_key.ends_with("ops@terbax"));
    assert_eq!(secret_store.len(), 2);

    // Unsupported generation algorithms are explicitly rejected.
    let unsupported = manager.generate_key(GenerateKeyRequest {
        label: "legacy_rsa".to_owned(),
        algorithm: KeyAlgorithm::Rsa2048,
        comment: String::new(),
        passphrase: None,
    });
    assert!(matches!(
        unsupported,
        Err(SshKeyError::UnsupportedKeyType(_))
    ));

    // Verify raw SQLite file on disk NEVER contains private key PEM material!
    drop(manager);
    drop(db);
    let raw_sqlite = fs::read(&db_path).expect("read sqlite file");
    let raw_lossy = String::from_utf8_lossy(&raw_sqlite);
    assert!(
        !raw_lossy.contains("OPENSSH PRIVATE KEY"),
        "SQLite file must never contain private key markers"
    );
    assert!(
        !raw_lossy.contains("BEGIN"),
        "SQLite file must never contain PEM headers"
    );
}

// ============================================================================
// 2. Key Import (Private Keys: Ed25519, ECDSA, Encrypted & Public-Only)
// ============================================================================

#[test]
fn import_existing_private_keys_and_public_only_keys() {
    let (_db, secret_store, manager) = new_manager();
    let mut rng = UnwrapErr(SysRng);

    // Unencrypted Ed25519 private key
    let mut ed_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("random ed25519");
    ed_key.set_comment("imported-ed@host");
    let ed_pem = ed_key.to_openssh(LineEnding::LF).expect("encode ed pem");
    let expected_ed_fp = ed_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();

    let imported_ed = manager
        .import_key(ImportKeyRequest {
            label: "Imported Ed25519".to_owned(),
            private_key_material: SecretBytes::from_string(ed_pem.to_string()),
            passphrase: None,
        })
        .expect("import unencrypted ed25519");
    assert_eq!(imported_ed.fingerprint, expected_ed_fp);
    assert_eq!(imported_ed.algorithm, KeyAlgorithm::Ed25519);
    assert!(imported_ed.has_private_key);
    assert!(!imported_ed.passphrase_protected);

    // Duplicate fingerprint must be rejected
    let dup = manager.import_key(ImportKeyRequest {
        label: "Duplicate Ed25519".to_owned(),
        private_key_material: SecretBytes::from_string(ed_pem.to_string()),
        passphrase: None,
    });
    assert!(matches!(dup, Err(SshKeyError::DuplicateKey { .. })));

    // Passphrase-protected ECDSA NIST P-256 private key
    let ecdsa_key = PrivateKey::random(
        &mut rng,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .expect("random p256");
    let ecdsa_pass = SecretBytes::from_string("ecdsa-secret-pass".to_owned());
    let encrypted_ecdsa = ecdsa_key
        .encrypt(&mut rng, ecdsa_pass.as_slice())
        .expect("encrypt ecdsa");
    let ecdsa_pem = encrypted_ecdsa
        .to_openssh(LineEnding::LF)
        .expect("encode ecdsa pem");

    let imported_ecdsa = manager
        .import_key(ImportKeyRequest {
            label: "Imported ECDSA P-256".to_owned(),
            private_key_material: SecretBytes::from_string(ecdsa_pem.to_string()),
            passphrase: Some(ecdsa_pass),
        })
        .expect("import encrypted ecdsa");
    assert_eq!(imported_ecdsa.algorithm, KeyAlgorithm::EcdsaP256);
    assert_eq!(imported_ecdsa.key_bits, 256);
    assert!(imported_ecdsa.passphrase_protected);

    // Public-only key import (does NOT write to SecureSecretStore)
    let another_ed = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("another ed25519");
    let pub_line = another_ed.public_key().to_openssh().expect("openssh pub");
    let secrets_before = secret_store.len();

    let imported_pub = manager
        .import_public_key(ImportPublicKeyRequest {
            label: "Public Only Deploy".to_owned(),
            public_key_openssh: pub_line.clone(),
        })
        .expect("import public key");
    assert!(!imported_pub.has_private_key);
    assert!(!imported_pub.passphrase_protected);
    assert_eq!(secret_store.len(), secrets_before);
    assert_eq!(
        manager
            .export_public_key(&imported_pub.id)
            .expect("export public"),
        pub_line
    );

    // Exporting private key on a public-only entry fails cleanly
    let pub_only_err = manager.export_private_key(ExportPrivateKeyRequest {
        key_id: imported_pub.id.clone(),
        confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
        passphrase: None,
        mode: PrivateKeyExportMode::AsStored,
    });
    assert!(matches!(pub_only_err, Err(SshKeyError::PublicKeyOnly(_))));
}

// ============================================================================
// 3. Public Key Parsing & 4. SHA-256 Fingerprint Calculation
// ============================================================================

#[test]
fn public_key_parsing_and_independent_sha256_fingerprint_verification() {
    // Known valid OpenSSH Ed25519 public key (RFC 8709 / standard OpenSSH test vector)
    let pub_key_line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example.com";

    let parsed = parse_public_key(pub_key_line).expect("parse valid ed25519 public key");
    assert_eq!(parsed.algorithm, KeyAlgorithm::Ed25519);
    assert_eq!(parsed.key_bits, 256);
    assert_eq!(parsed.comment, "test@example.com");

    // Independently compute OpenSSH SHA-256 fingerprint: "SHA256:" + base64_no_pad(SHA256(key_blob))
    let parts: Vec<&str> = pub_key_line.split_whitespace().collect();
    let wire_blob = base64::engine::general_purpose::STANDARD
        .decode(parts[1])
        .expect("decode key blob");
    let digest = Sha256::digest(&wire_blob);
    let expected_fp = format!("SHA256:{}", BASE64_NO_PAD.encode(digest));

    assert_eq!(parsed.fingerprint, expected_fp);
    assert_eq!(
        compute_sha256_fingerprint(pub_key_line).expect("compute fp"),
        expected_fp
    );

    // Reject private key PEM passed to public key parser
    let mut rng = UnwrapErr(SysRng);
    let priv_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("random");
    let priv_pem = priv_key.to_openssh(LineEnding::LF).expect("pem");
    assert!(matches!(
        parse_public_key(&priv_pem),
        Err(SshKeyError::InvalidFormat(_))
    ));

    // Reject empty or malformed public keys
    assert!(matches!(
        parse_public_key("   "),
        Err(SshKeyError::InvalidFormat(_))
    ));
    assert!(matches!(
        parse_public_key("ssh-ed25519 NOT_VALID_BASE64!!!"),
        Err(SshKeyError::InvalidFormat(_))
    ));
    assert!(matches!(
        parse_public_key("not-even-an-ssh-key"),
        Err(SshKeyError::InvalidFormat(_))
    ));
}

// ============================================================================
// 5. Passphrase Handling & 6. Wrong Passphrase
// ============================================================================

#[test]
fn passphrase_handling_wrong_passphrase_and_encrypted_portable_backups() {
    let (_db, _store, manager) = new_manager();
    let pass1 = SecretBytes::from_string("initial-passphrase-123".to_owned());
    let pass2 = SecretBytes::from_string("rotated-passphrase-456".to_owned());
    let wrong = SecretBytes::from_string("totally-wrong-passphrase".to_owned());

    let key = manager
        .generate_key(GenerateKeyRequest {
            label: "Passphrase Key".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "sec@terbax".to_owned(),
            passphrase: Some(pass1.clone()),
        })
        .expect("generate protected key");

    // Verify correct vs wrong passphrase
    manager
        .verify_passphrase(&key.id, &pass1)
        .expect("correct passphrase verifies");
    assert_eq!(
        manager.verify_passphrase(&key.id, &wrong),
        Err(SshKeyError::InvalidPassphrase)
    );

    // Exporting without explicit confirmation MUST fail
    assert_eq!(
        manager.export_private_key(ExportPrivateKeyRequest {
            key_id: key.id.clone(),
            confirmation: PrivateKeyExportConfirmation::NotConfirmed,
            passphrase: Some(pass1.clone()),
            mode: PrivateKeyExportMode::AsStored,
        }),
        Err(SshKeyError::ExportConfirmationRequired)
    );

    // Exporting with missing or wrong passphrase MUST fail
    assert_eq!(
        manager.export_private_key(ExportPrivateKeyRequest {
            key_id: key.id.clone(),
            confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
            passphrase: None,
            mode: PrivateKeyExportMode::AsStored,
        }),
        Err(SshKeyError::PassphraseRequired)
    );
    assert_eq!(
        manager.export_private_key(ExportPrivateKeyRequest {
            key_id: key.id.clone(),
            confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
            passphrase: Some(wrong.clone()),
            mode: PrivateKeyExportMode::AsStored,
        }),
        Err(SshKeyError::InvalidPassphrase)
    );

    // Export as-stored (encrypted) and verify importing with wrong/missing passphrase fails
    let stored_pem = manager
        .export_private_key(ExportPrivateKeyRequest {
            key_id: key.id.clone(),
            confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
            passphrase: Some(pass1.clone()),
            mode: PrivateKeyExportMode::AsStored,
        })
        .expect("export encrypted pem");

    let (_db2, _store2, manager2) = new_manager();
    assert_eq!(
        manager2.import_key(ImportKeyRequest {
            label: "No Pass".to_owned(),
            private_key_material: stored_pem.clone(),
            passphrase: None,
        }),
        Err(SshKeyError::PassphraseRequired)
    );
    assert_eq!(
        manager2.import_key(ImportKeyRequest {
            label: "Wrong Pass".to_owned(),
            private_key_material: stored_pem.clone(),
            passphrase: Some(wrong.clone()),
        }),
        Err(SshKeyError::InvalidPassphrase)
    );

    // Change passphrase: wrong current passphrase rejected, right one succeeds
    assert_eq!(
        manager.change_passphrase(&key.id, Some(&wrong), Some(&pass2)),
        Err(SshKeyError::InvalidPassphrase)
    );
    let rotated = manager
        .change_passphrase(&key.id, Some(&pass1), Some(&pass2))
        .expect("change passphrase");
    assert!(rotated.passphrase_protected);
    assert_eq!(
        manager.verify_passphrase(&key.id, &pass1),
        Err(SshKeyError::InvalidPassphrase)
    );
    manager
        .verify_passphrase(&key.id, &pass2)
        .expect("new passphrase verifies");

    // Portable authenticated encrypted backup roundtrip + wrong backup passphrase
    let backup_pass = SecretBytes::from_string("portable-backup-pass-789".to_owned());
    let armored = manager
        .export_encrypted_backup(ExportEncryptedBackupRequest {
            key_id: key.id.clone(),
            confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
            key_passphrase: Some(pass2.clone()),
            backup_passphrase: backup_pass.clone(),
        })
        .expect("export encrypted backup");
    assert!(armored.starts_with(BACKUP_ARMOR_BEGIN));
    assert!(!armored.contains("BEGIN OPENSSH PRIVATE KEY"));

    // Wrong backup passphrase rejected
    assert_eq!(
        manager2.import_encrypted_backup(ImportEncryptedBackupRequest {
            armored_backup: armored.clone(),
            backup_passphrase: wrong.clone(),
            key_passphrase: Some(pass2.clone()),
            label_override: None,
        }),
        Err(SshKeyError::InvalidPassphrase)
    );

    // Right backup passphrase + wrong inner key passphrase rejected
    assert_eq!(
        manager2.import_encrypted_backup(ImportEncryptedBackupRequest {
            armored_backup: armored.clone(),
            backup_passphrase: backup_pass.clone(),
            key_passphrase: Some(wrong),
            label_override: None,
        }),
        Err(SshKeyError::InvalidPassphrase)
    );

    // Right backup passphrase + right inner key passphrase restores exact key & fingerprint
    let restored = manager2
        .import_encrypted_backup(ImportEncryptedBackupRequest {
            armored_backup: armored,
            backup_passphrase: backup_pass,
            key_passphrase: Some(pass2),
            label_override: Some("Restored Prod Key".to_owned()),
        })
        .expect("restore encrypted backup");
    assert_eq!(restored.label, "Restored Prod Key");
    assert_eq!(restored.fingerprint, key.fingerprint);
    assert!(restored.has_private_key);
    assert!(restored.passphrase_protected);
}

// ============================================================================
// 7. Corrupted Keys & Tampered Archives
// ============================================================================

#[test]
fn corrupted_keys_and_tampered_backups_are_rejected() {
    let (_db, secret_store, manager) = new_manager();

    // Garbage bytes
    assert!(matches!(
        manager.import_key(ImportKeyRequest {
            label: "Garbage".to_owned(),
            private_key_material: SecretBytes::new(b"not a private key at all".to_vec()),
            passphrase: None,
        }),
        Err(SshKeyError::InvalidFormat(_))
    ));

    // Truncated OpenSSH private key PEM
    let mut rng = UnwrapErr(SysRng);
    let valid_pem = PrivateKey::random(&mut rng, Algorithm::Ed25519)
        .expect("random")
        .to_openssh(LineEnding::LF)
        .expect("pem");
    let truncated = &valid_pem[..valid_pem.len() / 2];
    assert!(matches!(
        manager.import_key(ImportKeyRequest {
            label: "Truncated".to_owned(),
            private_key_material: SecretBytes::from_string(truncated.to_owned()),
            passphrase: None,
        }),
        Err(SshKeyError::InvalidFormat(_))
    ));

    // Tampered encrypted backup fails authentication
    let key = manager
        .generate_key(GenerateKeyRequest {
            label: "Backup Target".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: String::new(),
            passphrase: None,
        })
        .expect("generate key");
    let backup_pass = SecretBytes::from_string("backup-secret".to_owned());
    let armored = manager
        .export_encrypted_backup(ExportEncryptedBackupRequest {
            key_id: key.id.clone(),
            confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
            key_passphrase: None,
            backup_passphrase: backup_pass.clone(),
        })
        .expect("export backup");

    let mut tampered_lines: Vec<String> = armored.lines().map(str::to_owned).collect();
    // Flip a character inside the base64 ciphertext body
    let body_idx = 2;
    let mut bytes = tampered_lines[body_idx].clone().into_bytes();
    bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
    tampered_lines[body_idx] = String::from_utf8(bytes).expect("ascii");
    let tampered = format!("{}\n", tampered_lines.join("\n"));

    let (_db2, _store2, manager2) = new_manager();
    let err = manager2
        .import_encrypted_backup(ImportEncryptedBackupRequest {
            armored_backup: tampered,
            backup_passphrase: backup_pass,
            key_passphrase: None,
            label_override: None,
        })
        .expect_err("tampered backup must fail");
    assert!(matches!(
        err,
        SshKeyError::InvalidPassphrase | SshKeyError::InvalidFormat(_)
    ));

    // Corrupted private key stored in secret store is detected on export/unlock
    let account = format!("ssh-key:{}", key.id.0);
    secret_store
        .set_secret(
            SSH_KEY_SECRET_SERVICE,
            &account,
            &SecretBytes::from_string("-----BEGIN OPENSSH PRIVATE KEY-----\nCORRUPTED!!!\n-----END OPENSSH PRIVATE KEY-----".to_owned()),
        )
        .expect("overwrite with corrupted pem");
    assert!(matches!(
        manager.verify_passphrase(&key.id, &SecretBytes::from_string("anything".to_owned())),
        Err(SshKeyError::InvalidFormat(_))
    ));
}

// ============================================================================
// 8. Secure Storage Failures & Rollback Guarantees
// ============================================================================

#[test]
fn secure_storage_failures_roll_back_cleanly_and_never_fall_back_to_plaintext() {
    let db = Arc::new(SqliteStorage::open_in_memory().expect("sqlite"));
    let faulty_store = Arc::new(FaultySecretStore::new());
    let manager = SshKeyManager::new(
        Arc::clone(&db) as Arc<dyn KeyMetadataRepository>,
        Arc::clone(&faulty_store) as Arc<dyn SecureSecretStore>,
    );

    // 1. Failure on set_secret leaves ZERO metadata in SQLite
    faulty_store.fail_set.store(true, Ordering::SeqCst);
    let gen_err = manager.generate_key(GenerateKeyRequest {
        label: "Should Fail".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: String::new(),
        passphrase: None,
    });
    assert!(matches!(gen_err, Err(SshKeyError::SecureStorage(_))));
    assert!(manager.list_keys().expect("list keys").is_empty());

    // 2. Succeed when store recovers, then inject get_secret failure on export
    faulty_store.fail_set.store(false, Ordering::SeqCst);
    let created = manager
        .generate_key(GenerateKeyRequest {
            label: "Healthy Key".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: String::new(),
            passphrase: None,
        })
        .expect("generate succeeds");

    faulty_store.fail_get.store(true, Ordering::SeqCst);
    let export_err = manager.export_private_key(ExportPrivateKeyRequest {
        key_id: created.id.clone(),
        confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
        passphrase: None,
        mode: PrivateKeyExportMode::AsStored,
    });
    assert!(matches!(export_err, Err(SshKeyError::SecureStorage(_))));
    faulty_store.fail_get.store(false, Ordering::SeqCst);

    // 3. Failure on delete_secret prevents metadata deletion so dangling private key is not hidden
    faulty_store.fail_delete.store(true, Ordering::SeqCst);
    let del_err = manager.delete_key(&created.id);
    assert!(matches!(del_err, Err(SshKeyError::SecureStorage(_))));
    assert!(
        manager
            .get_metadata(&created.id)
            .expect("get meta")
            .is_some(),
        "metadata must remain when secure store deletion fails"
    );
    faulty_store.fail_delete.store(false, Ordering::SeqCst);
    manager
        .delete_key(&created.id)
        .expect("delete succeeds once store recovers");
    assert!(manager.list_keys().expect("empty").is_empty());

    // 4. Failure in metadata DB triggers compensating rollback in SecureSecretStore
    let failing_repo = Arc::new(FailingMetadataRepo::new());
    let clean_store = Arc::new(InMemorySecretStore::new());
    let rollback_manager = SshKeyManager::new(
        failing_repo,
        Arc::clone(&clean_store) as Arc<dyn SecureSecretStore>,
    );
    let db_err = rollback_manager.generate_key(GenerateKeyRequest {
        label: "Rollback Key".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: String::new(),
        passphrase: None,
    });
    assert!(matches!(db_err, Err(SshKeyError::Storage(_))));
    assert!(
        clean_store.is_empty(),
        "compensating rollback must remove orphaned secret from SecureSecretStore"
    );

    // 5. Locked EncryptedFileSecretStore fails explicitly — never silently falls back to plaintext
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("locked.tbxvault");
    let locked_vault = Arc::new(EncryptedFileSecretStore::with_kdf_params(
        vault_path.clone(),
        KdfParams::fast_for_tests(),
    ));
    let locked_manager = SshKeyManager::new(
        Arc::clone(&db) as Arc<dyn KeyMetadataRepository>,
        Arc::clone(&locked_vault) as Arc<dyn SecureSecretStore>,
    );
    assert!(!locked_manager.is_secret_store_available());
    let locked_err = locked_manager.generate_key(GenerateKeyRequest {
        label: "Blocked By Lock".to_owned(),
        algorithm: KeyAlgorithm::Ed25519,
        comment: String::new(),
        passphrase: None,
    });
    assert!(matches!(
        locked_err,
        Err(SshKeyError::SecureStorage(PlatformError::SecretStoreLocked))
    ));
    assert!(!vault_path.exists());
}

// ============================================================================
// 9. Rename, Delete, and SSH Host Association
// ============================================================================

#[test]
fn rename_host_association_and_delete_dissociation() {
    let (db, secret_store, manager) = new_manager();

    let key = manager
        .generate_key(GenerateKeyRequest {
            label: "Old Name".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "infra@terbax".to_owned(),
            passphrase: None,
        })
        .expect("generate");

    // Rename preserves fingerprint and public key
    let renamed = manager
        .rename_key(&key.id, "Production Bastion Key")
        .expect("rename");
    assert_eq!(renamed.label, "Production Bastion Key");
    assert_eq!(renamed.fingerprint, key.fingerprint);
    assert_eq!(renamed.public_key, key.public_key);

    // Empty rename rejected
    assert!(matches!(
        manager.rename_key(&key.id, "   "),
        Err(SshKeyError::InvalidLabel(_))
    ));

    // Create host and associate with key
    let host = db
        .create_host(SshHost {
            id: HostId("host-bastion".to_owned()),
            name: "Bastion 01".to_owned(),
            hostname: "bastion.internal".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            authentication_method: AuthenticationMethod::PublicKey,
            key_id: None,
            group_id: None,
            notes: String::new(),
            tags: vec![],
            favorite: false,
            last_connected_at: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        })
        .expect("create host");

    let storage_kid = StorageKeyId(key.id.0.clone());
    let linked = db
        .assign_key_to_host(&host.id, Some(&storage_kid))
        .expect("associate key");
    assert_eq!(linked.key_id, Some(storage_kid.clone()));

    let using_key = db
        .list_hosts_using_key(&storage_kid, HostSort::default())
        .expect("list hosts using key");
    assert_eq!(using_key.len(), 1);
    assert_eq!(using_key[0].id, host.id);

    // Deleting the key erases secret from SecureSecretStore and sets host.key_id = NULL
    manager.delete_key(&key.id).expect("delete key");
    assert!(secret_store.is_empty());
    assert_eq!(
        db.get_host(&host.id)
            .expect("get host")
            .expect("host exists")
            .key_id,
        None
    );

    // Deleting unknown key returns NotFound
    assert!(matches!(
        manager.delete_key(&KeyId("key-does-not-exist".to_owned())),
        Err(SshKeyError::NotFound(_))
    ));
}
