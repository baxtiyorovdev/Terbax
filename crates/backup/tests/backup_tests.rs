//! Phase 9 — offline `.sshx` backup & restore test suite.
//!
//! Covers full export/import, selected-server export, encrypted backups, wrong passwords,
//! corrupted archives, invalid JSON, duplicate IDs, duplicate servers, interrupted imports,
//! private key protection, archive safety limits, and path traversal.

use backup::{
    ArchiveLimits, BackupError, BackupManager, BackupPassword, BackupService, ConflictResolution,
    ExportKind, ExportOptions, GroupConflict, HostConflict, KdfParams, KeyConflict, LocalState,
    PrivateKeyExportConfirmation, ProfileConflict, RestoreOp, RestoreSelection, RestoreStore,
    SnippetConflict, apply_op, read_backup_file, write_backup_file,
};
use crypto::SecretBytes;
use platform::{InMemorySecretStore, PlatformError, SecretStoreBackend, SecureSecretStore};
use sha2::{Digest, Sha256};
use ssh_keys::{GenerateKeyRequest, KeyAlgorithm, KeyStore, SSH_KEY_SECRET_SERVICE, SshKeyManager};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage::{
    AppSettings, AuthenticationMethod, ConnectionProfile, ConnectionProfileRepository,
    EnvironmentVariable, ForwardingKind, ForwardingRule, GroupId, GroupRepository, HostId,
    HostRepository, KeyId, KnownHostRecord, KnownHostsRepository, PreferredAuthentication,
    SettingsRepository, Snippet, SnippetId, SnippetRepository, SqliteStorage, SshGroup, SshHost,
    StorageError, ThemePreference,
};

// ============================================================================
// Fixtures
// ============================================================================

struct Env {
    storage: Arc<SqliteStorage>,
    secrets: Arc<InMemorySecretStore>,
    backup: BackupManager,
}

impl Env {
    fn new() -> Self {
        let storage = Arc::new(SqliteStorage::open_in_memory().expect("db"));
        let secrets = Arc::new(InMemorySecretStore::new());
        let backup = BackupManager::new(
            Arc::clone(&storage) as Arc<dyn RestoreStore>,
            Some(Arc::clone(&secrets) as Arc<dyn SecureSecretStore>),
        );
        Self {
            storage,
            secrets,
            backup,
        }
    }

    fn keys(&self) -> SshKeyManager {
        SshKeyManager::new(
            Arc::clone(&self.storage) as Arc<dyn storage::KeyMetadataRepository>,
            Arc::clone(&self.secrets) as Arc<dyn SecureSecretStore>,
        )
    }

    fn state(&self) -> LocalState {
        self.storage.load_state().expect("state")
    }
}

fn host(id: &str, name: &str, hostname: &str, group: Option<&str>, key: Option<&str>) -> SshHost {
    SshHost {
        id: HostId(id.to_owned()),
        name: name.to_owned(),
        hostname: hostname.to_owned(),
        port: 22,
        username: "deploy".to_owned(),
        authentication_method: if key.is_some() {
            AuthenticationMethod::PublicKey
        } else {
            AuthenticationMethod::Password
        },
        key_id: key.map(|k| KeyId(k.to_owned())),
        group_id: group.map(|g| GroupId(g.to_owned())),
        notes: "notes".to_owned(),
        tags: vec!["prod".to_owned(), "web".to_owned()],
        favorite: true,
        last_connected_at: Some(1_700_000_000),
        created_at: 1_600_000_000,
        updated_at: 1_650_000_000,
    }
}

struct Seeded {
    env: Env,
    deploy_key: KeyId,
    ops_key: KeyId,
}

/// Seeds two groups, two keys (one passphrase-protected), three hosts,
/// two known hosts, and non-default settings.
fn seeded() -> Seeded {
    let env = Env::new();
    let manager = env.keys();
    let deploy = manager
        .generate_key(GenerateKeyRequest {
            label: "deploy".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "deploy@laptop".to_owned(),
            passphrase: None,
        })
        .expect("generate deploy key");
    let ops = manager
        .generate_key(GenerateKeyRequest {
            label: "ops".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "ops@laptop".to_owned(),
            passphrase: Some(SecretBytes::from_string("key-passphrase".to_owned())),
        })
        .expect("generate ops key");

    for (id, name) in [("grp-prod", "Production"), ("grp-stage", "Staging")] {
        env.storage
            .create_group(SshGroup {
                id: GroupId(id.to_owned()),
                name: name.to_owned(),
                description: format!("{name} servers"),
                created_at: 1_600_000_000,
            })
            .expect("group");
    }
    env.storage
        .create_host(host(
            "host-web",
            "web1",
            "web1.example.com",
            Some("grp-prod"),
            Some(&deploy.id.0),
        ))
        .expect("web");
    env.storage
        .create_host(host(
            "host-db",
            "db1",
            "db1.example.com",
            Some("grp-prod"),
            Some(&ops.id.0),
        ))
        .expect("db");
    env.storage
        .create_host(host(
            "host-stage",
            "stage1",
            "stage.example.com",
            Some("grp-stage"),
            None,
        ))
        .expect("stage");
    env.storage
        .trust_host(KnownHostRecord {
            host_pattern: "web1.example.com".to_owned(),
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: "SHA256:webfingerprint".to_owned(),
        })
        .expect("known");
    env.storage
        .trust_host(KnownHostRecord {
            host_pattern: "[other.example.com]:2222".to_owned(),
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: "SHA256:otherfingerprint".to_owned(),
        })
        .expect("known");
    env.storage
        .save_settings(&AppSettings {
            theme: ThemePreference::Light,
            terminal_font_size: 15,
            scrollback_limit: 20_000,
            ..AppSettings::default()
        })
        .expect("settings");

    Seeded {
        env,
        deploy_key: KeyId(deploy.id.0),
        ops_key: KeyId(ops.id.0),
    }
}

fn password(text: &str) -> BackupPassword {
    BackupPassword::new(
        SecretBytes::from_string(text.to_owned()),
        &SecretBytes::from_string(text.to_owned()),
    )
    .expect("password")
}

fn pw(text: &str) -> SecretBytes {
    SecretBytes::from_string(text.to_owned())
}

fn fast(options: ExportOptions) -> ExportOptions {
    options.with_kdf_params(KdfParams::fast_for_tests())
}

fn import_all(env: &Env, bytes: &[u8], password: Option<&SecretBytes>) -> backup::RestoreReport {
    let archive = env.backup.open(bytes, password).expect("open");
    env.backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore")
}

/// Keys restored without private material differ only in those two flags.
fn public_only(mut state: LocalState) -> LocalState {
    for key in &mut state.keys {
        key.has_private_key = false;
        key.passphrase_protected = false;
    }
    state
}

// ---------------------------------------------------------------------------
// Archive tampering helpers (operate on the ZIP container directly)
// ---------------------------------------------------------------------------

fn read_zip(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).expect("zip");
    (0..zip.len())
        .map(|i| {
            let mut f = zip.by_index(i).expect("entry");
            let mut data = Vec::new();
            f.read_to_end(&mut data).expect("read");
            (f.name().expect("name").into_owned(), data)
        })
        .collect()
}

fn write_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        let method = if name == "mimetype" || name == "payload.enc" {
            zip::CompressionMethod::Stored
        } else {
            zip::CompressionMethod::Deflated
        };
        zip.start_file(
            name.as_str(),
            zip::write::SimpleFileOptions::default().compression_method(method),
        )
        .expect("start");
        zip.write_all(data).expect("write");
    }
    zip.finish().expect("finish").into_inner()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Rewrites an unencrypted archive. When `fix_manifest` is set, the manifest's entry list
/// (sizes and SHA-256 digests) is regenerated so only the deliberate defect remains.
fn rewrite(
    bytes: &[u8],
    fix_manifest: bool,
    edit: impl FnOnce(&mut Vec<(String, Vec<u8>)>),
) -> Vec<u8> {
    let mut entries = read_zip(bytes);
    edit(&mut entries);
    if fix_manifest {
        let listed: Vec<serde_json::Value> = entries
            .iter()
            .filter(|(n, _)| n != "mimetype" && n != "manifest.json" && !n.ends_with('/'))
            .map(|(n, d)| {
                serde_json::json!({"path": n, "size": d.len(), "sha256": hex(&Sha256::digest(d))})
            })
            .collect();
        let manifest = entries
            .iter_mut()
            .find(|(n, _)| n == "manifest.json")
            .expect("manifest");
        let mut value: serde_json::Value = serde_json::from_slice(&manifest.1).expect("json");
        value["entries"] = serde_json::Value::Array(listed);
        manifest.1 = serde_json::to_vec(&value).expect("json");
    }
    write_zip(&entries)
}

fn edit_json(
    entries: &mut [(String, Vec<u8>)],
    name: &str,
    f: impl FnOnce(&mut serde_json::Value),
) {
    let entry = entries.iter_mut().find(|(n, _)| n == name).expect(name);
    let mut value: serde_json::Value = serde_json::from_slice(&entry.1).expect("json");
    f(&mut value);
    entry.1 = serde_json::to_vec(&value).expect("json");
}

// ============================================================================
// Full export and import
// ============================================================================

#[test]
fn full_export_and_import_roundtrip_unencrypted() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    assert!(!exported.encrypted);
    assert_eq!(exported.summary.kind, ExportKind::Full);
    assert_eq!(exported.summary.hosts, 3);
    assert_eq!(exported.summary.groups, 2);
    assert_eq!(exported.summary.keys, 2);
    assert_eq!(exported.summary.private_keys, 0);
    assert_eq!(exported.summary.known_hosts, 2);
    assert!(exported.summary.preferences);
    assert!(
        exported
            .warnings
            .iter()
            .any(|w| w.contains("passwords are never exported"))
    );

    // Logical structure of the archive.
    let names: Vec<String> = read_zip(&exported.bytes)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(names[0], "mimetype");
    for expected in [
        "manifest.json",
        "hosts.json",
        "groups.json",
        "preferences.json",
        "keys/index.json",
        "metadata/known_hosts.json",
    ] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}");
    }

    let info = src.env.backup.inspect(&exported.bytes).expect("inspect");
    assert!(!info.encrypted);
    assert_eq!(info.contents.expect("contents").hosts, 3);

    let dest = Env::new();
    let report = import_all(&dest, &exported.bytes, None);
    assert_eq!(report.hosts_created, 3);
    assert_eq!(report.groups_created, 2);
    assert_eq!(report.keys_created, 2);
    assert_eq!(report.private_keys_restored, 0);
    assert_eq!(report.known_hosts_added, 2);
    assert!(
        !report.settings_restored,
        "settings need an explicit opt-in"
    );

    let mut expected = public_only(src.env.state());
    expected.settings = AppSettings::default();
    assert_eq!(dest.state(), expected);
    assert!(dest.secrets.is_empty(), "no private keys without consent");

    // Settings restore is an explicit overwrite requiring confirmation.
    let archive = dest.backup.open(&exported.bytes, None).expect("open");
    let mut selection = RestoreSelection {
        settings: true,
        ..RestoreSelection::default()
    };
    assert!(matches!(
        dest.backup.restore(&archive, &selection),
        Err(BackupError::ConfirmationRequired(_))
    ));
    selection.overwrite_confirmed = true;
    let report = dest.backup.restore(&archive, &selection).expect("settings");
    assert!(report.settings_restored);
    assert_eq!(dest.state().settings, src.env.state().settings);
}

#[test]
fn settings_only_export() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::settings())
        .expect("export");
    let archive = src.env.backup.open(&exported.bytes, None).expect("open");
    assert!(archive.hosts.is_empty() && archive.groups.is_empty() && archive.keys.is_empty());
    assert_eq!(archive.settings, Some(src.env.state().settings));
}

#[test]
fn group_export_includes_member_servers() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::groups(vec![GroupId("grp-prod".to_owned())]))
        .expect("export");
    let archive = src.env.backup.open(&exported.bytes, None).expect("open");
    assert_eq!(archive.groups.len(), 1);
    let mut names: Vec<_> = archive.hosts.iter().map(|h| h.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["db1", "web1"]);
    assert_eq!(archive.keys.len(), 2, "referenced key metadata included");
}

#[test]
fn ssh_key_metadata_export_contains_no_private_material() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::ssh_keys())
        .expect("export");
    for (name, data) in read_zip(&exported.bytes) {
        assert!(!name.starts_with("keys/private/"), "{name}");
        assert!(!String::from_utf8_lossy(&data).contains("PRIVATE KEY"));
    }
    let archive = src.env.backup.open(&exported.bytes, None).expect("open");
    assert_eq!(archive.keys.len(), 2);
    assert!(archive.keys.iter().all(|k| k.private_key.is_none()));
    assert!(archive.keys.iter().all(|k| k.source_had_private_key));
    assert!(archive.keys.iter().all(|k| !k.metadata.has_private_key));

    let preview = src.env.backup.preview(&archive).expect("preview");
    assert!(preview.keys.iter().all(|k| k.private_key_omitted));
}

// ============================================================================
// Selected server export
// ============================================================================

#[test]
fn selected_server_export_contains_only_selection_and_references() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::selected_servers(vec![HostId(
            "host-web".to_owned(),
        )]))
        .expect("export");
    assert_eq!(exported.summary.kind, ExportKind::SelectedServers);

    let archive = src.env.backup.open(&exported.bytes, None).expect("open");
    assert_eq!(archive.hosts.len(), 1);
    assert_eq!(archive.hosts[0].id.0, "host-web");
    assert_eq!(archive.groups.len(), 1);
    assert_eq!(archive.groups[0].id.0, "grp-prod");
    assert_eq!(archive.keys.len(), 1);
    assert_eq!(archive.keys[0].metadata.id, src.deploy_key);
    assert_eq!(archive.known_hosts.len(), 1, "only matching known hosts");
    assert_eq!(archive.known_hosts[0].host_pattern, "web1.example.com");
    assert!(archive.settings.is_none());

    let dest = Env::new();
    let report = import_all(&dest, &exported.bytes, None);
    assert_eq!(report.hosts_created, 1);
    let state = dest.state();
    assert_eq!(state.hosts.len(), 1);
    assert_eq!(
        state.hosts[0].group_id,
        Some(GroupId("grp-prod".to_owned()))
    );
    assert_eq!(state.hosts[0].key_id, Some(src.deploy_key.clone()));
}

#[test]
fn selected_server_export_rejects_empty_or_unknown_selection() {
    let src = seeded();
    assert!(matches!(
        src.env
            .backup
            .export(&ExportOptions::selected_servers(vec![])),
        Err(BackupError::InvalidSelection(_))
    ));
    assert!(matches!(
        src.env
            .backup
            .export(&ExportOptions::selected_servers(vec![HostId(
                "nope".to_owned()
            )])),
        Err(BackupError::InvalidSelection(_))
    ));
}

#[test]
fn import_only_selected_hosts_and_groups() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    let dest = Env::new();
    let archive = dest.backup.open(&exported.bytes, None).expect("open");
    let selection = RestoreSelection {
        hosts: [HostId("host-stage".to_owned())].into(),
        groups: [GroupId("grp-stage".to_owned())].into(),
        ..RestoreSelection::default()
    };
    let report = dest.backup.restore(&archive, &selection).expect("restore");
    assert_eq!(report.hosts_created, 1);
    assert_eq!(report.groups_created, 1);
    let state = dest.state();
    assert_eq!(state.hosts.len(), 1);
    assert_eq!(state.groups.len(), 1);
    assert!(state.keys.is_empty());
    assert!(state.known_hosts.is_empty());

    // Selecting a host whose group is NOT imported clears the dangling link with a warning.
    let dest2 = Env::new();
    let report = dest2
        .backup
        .restore(
            &archive,
            &RestoreSelection {
                hosts: [HostId("host-web".to_owned())].into(),
                ..RestoreSelection::default()
            },
        )
        .expect("restore");
    let state = dest2.state();
    assert_eq!(state.hosts[0].group_id, None);
    assert_eq!(state.hosts[0].key_id, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("links were cleared"))
    );

    // Unknown ids in the selection are rejected.
    assert!(matches!(
        dest2.backup.restore(
            &archive,
            &RestoreSelection {
                hosts: [HostId("not-in-backup".to_owned())].into(),
                ..RestoreSelection::default()
            }
        ),
        Err(BackupError::InvalidSelection(_))
    ));
}

// ============================================================================
// Encrypted backup & private keys
// ============================================================================

#[test]
fn encrypted_backup_with_private_keys_roundtrips_exactly() {
    let src = seeded();
    let options = fast(
        ExportOptions::full()
            .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
            .encrypted(password("correct horse battery")),
    );
    let exported = src.env.backup.export(&options).expect("export");
    assert!(exported.encrypted);
    assert_eq!(exported.summary.private_keys, 2);

    // Outer layer reveals nothing about the contents.
    let outer = read_zip(&exported.bytes);
    let names: Vec<&str> = outer.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["mimetype", "manifest.json", "payload.enc"]);
    for needle in [
        "web1.example.com",
        "Production",
        "deploy@laptop",
        "PRIVATE KEY",
    ] {
        assert!(
            !exported
                .bytes
                .windows(needle.len())
                .any(|w| w == needle.as_bytes()),
            "`{needle}` leaked into encrypted backup"
        );
    }
    let info = src.env.backup.inspect(&exported.bytes).expect("inspect");
    assert!(info.encrypted);
    assert!(info.contents.is_none());
    let enc = info.encryption.expect("encryption info");
    assert_eq!(enc.cipher, "xchacha20-poly1305");
    assert_eq!(enc.kdf, "argon2id");
    assert_eq!(enc.scheme_version, 1);

    let dest = Env::new();
    let report = import_all(&dest, &exported.bytes, Some(&pw("correct horse battery")));
    assert_eq!(report.private_keys_restored, 2);

    let mut expected = src.env.state();
    expected.settings = AppSettings::default();
    assert_eq!(
        dest.state(),
        expected,
        "restored state matches the source exactly"
    );

    // Restored private keys are byte-identical and usable (passphrase still required).
    let account_of = |id: &KeyId| format!("ssh-key:{}", id.0);
    for id in [&src.deploy_key, &src.ops_key] {
        assert_eq!(
            dest.secrets
                .get_secret(SSH_KEY_SECRET_SERVICE, &account_of(id))
                .expect("get"),
            src.env
                .secrets
                .get_secret(SSH_KEY_SECRET_SERVICE, &account_of(id))
                .expect("get")
        );
    }
    let ops = ssh_keys::KeyId(src.ops_key.0.clone());
    dest.keys()
        .verify_passphrase(&ops, &pw("key-passphrase"))
        .expect("passphrase still protects the restored key");
}

#[test]
fn every_encryption_uses_fresh_salt_and_nonce() {
    let src = seeded();
    let options = fast(ExportOptions::settings().encrypted(password("same password 1")));
    let a = src.env.backup.export(&options).expect("a");
    let b = src.env.backup.export(&options).expect("b");
    let payload = |bytes: &[u8]| {
        read_zip(bytes)
            .into_iter()
            .find(|(n, _)| n == "payload.enc")
            .expect("payload")
            .1
    };
    let (pa, pb) = (payload(&a.bytes), payload(&b.bytes));
    assert_eq!(&pa[..4], b"TBX1");
    assert_ne!(pa[20..52], pb[20..52], "salt must differ");
    assert_ne!(pa[52..76], pb[52..76], "nonce must differ");
}

#[test]
fn wrong_or_missing_password_is_rejected_without_changes() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::full().encrypted(password("right password")),
        ))
        .expect("export");
    let dest = Env::new();
    assert_eq!(
        dest.backup
            .open(&exported.bytes, Some(&pw("wrong password"))),
        Err(BackupError::WrongPassword)
    );
    assert_eq!(
        dest.backup.open(&exported.bytes, None),
        Err(BackupError::PasswordRequired)
    );
    assert_eq!(
        dest.backup.open(&exported.bytes, Some(&pw(""))),
        Err(BackupError::PasswordRequired)
    );
    assert_eq!(dest.state(), LocalState::default_with_settings());
    assert!(
        dest.backup
            .open(&exported.bytes, Some(&pw("right password")))
            .is_ok()
    );
}

trait DefaultWithSettings {
    fn default_with_settings() -> Self;
}

impl DefaultWithSettings for LocalState {
    fn default_with_settings() -> Self {
        LocalState {
            settings: AppSettings::default(),
            ..LocalState::default()
        }
    }
}

#[test]
fn password_confirmation_and_strength_are_enforced() {
    assert!(matches!(
        BackupPassword::new(pw("password-one"), &pw("password-two")),
        Err(BackupError::PasswordMismatch)
    ));
    assert!(matches!(
        BackupPassword::new(pw("short"), &pw("short")),
        Err(BackupError::WeakPassword(_))
    ));
    assert!(matches!(
        BackupPassword::new(pw("        "), &pw("        ")),
        Err(BackupError::WeakPassword(_))
    ));
    let ok = BackupPassword::new(pw("long enough"), &pw("long enough")).expect("ok");
    assert_eq!(format!("{ok:?}"), "BackupPassword([REDACTED])");
}

#[test]
fn tampered_manifest_of_encrypted_backup_fails_authentication() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::settings().encrypted(password("password 123")),
        ))
        .expect("export");
    let tampered = rewrite(&exported.bytes, false, |entries| {
        edit_json(entries, "manifest.json", |v| {
            v["generator"] = serde_json::json!("Evil 1.0");
        });
    });
    assert_eq!(
        src.env.backup.open(&tampered, Some(&pw("password 123"))),
        Err(BackupError::WrongPassword),
        "manifest is bound as associated data"
    );
}

#[test]
fn excessive_kdf_cost_in_untrusted_backup_is_rejected() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::settings().encrypted(password("password 123")),
        ))
        .expect("export");
    let strict = BackupManager::new(Arc::clone(&src.env.storage) as Arc<dyn RestoreStore>, None)
        .with_limits(ArchiveLimits {
            max_kdf_memory_kib: 1024,
            ..ArchiveLimits::default()
        });
    assert!(matches!(
        strict.open(&exported.bytes, Some(&pw("password 123"))),
        Err(BackupError::LimitExceeded(_))
    ));
}

// ============================================================================
// Private key protection
// ============================================================================

#[test]
fn private_keys_require_explicit_consent_and_encryption() {
    let src = seeded();
    assert_eq!(
        src.env.backup.export(
            &ExportOptions::full().with_private_keys(PrivateKeyExportConfirmation::NotConfirmed)
        ),
        Err(BackupError::PrivateKeyConsentRequired)
    );
    assert_eq!(
        src.env.backup.export(
            &ExportOptions::full()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
        ),
        Err(BackupError::PrivateKeysRequireEncryption)
    );

    // Default exports — even encrypted ones — never contain private keys.
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::full().encrypted(password("password 123")),
        ))
        .expect("export");
    assert_eq!(exported.summary.private_keys, 0);
    let archive = src
        .env
        .backup
        .open(&exported.bytes, Some(&pw("password 123")))
        .expect("open");
    assert!(archive.keys.iter().all(|k| k.private_key.is_none()));
}

#[test]
fn private_key_export_fails_when_secret_store_is_missing() {
    let src = seeded();
    let no_secrets =
        BackupManager::new(Arc::clone(&src.env.storage) as Arc<dyn RestoreStore>, None);
    assert!(matches!(
        no_secrets.export(&fast(
            ExportOptions::ssh_keys()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password("password 123"))
        )),
        Err(BackupError::SecretStoreUnavailable(_))
    ));
}

#[test]
fn importer_can_decline_private_keys() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::ssh_keys()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password("password 123")),
        ))
        .expect("export");
    let dest = Env::new();
    let archive = dest
        .backup
        .open(&exported.bytes, Some(&pw("password 123")))
        .expect("open");
    let selection = RestoreSelection {
        import_private_keys: false,
        ..RestoreSelection::all(&archive)
    };
    let report = dest.backup.restore(&archive, &selection).expect("restore");
    assert_eq!(report.private_keys_restored, 0);
    assert!(dest.secrets.is_empty());
    assert!(dest.state().keys.iter().all(|k| !k.has_private_key));
}

// ============================================================================
// Corrupted archives & invalid input
// ============================================================================

#[test]
fn corrupted_archives_are_rejected() {
    let src = seeded();
    let plain = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    let enc = src
        .env
        .backup
        .export(&fast(
            ExportOptions::full().encrypted(password("password 123")),
        ))
        .expect("export");

    // Random bytes / other file types.
    assert!(matches!(
        src.env.backup.open(b"definitely not a backup", None),
        Err(BackupError::NotABackup(_))
    ));
    assert!(matches!(
        src.env.backup.open(b"", None),
        Err(BackupError::NotABackup(_))
    ));

    // Truncation.
    for bytes in [&plain.bytes, &enc.bytes] {
        let truncated = &bytes[..bytes.len() / 2];
        assert!(matches!(
            src.env.backup.open(truncated, Some(&pw("password 123"))),
            Err(BackupError::InvalidArchive(_))
        ));
    }

    // Bit flips anywhere must never yield modified data: the archive either fails to
    // open or (for redundant ZIP metadata such as local-header size copies, which the
    // reader ignores in favour of the central directory) decodes to the exact original.
    let password = pw("password 123");
    for bytes in [&plain.bytes, &enc.bytes] {
        let original = src
            .env
            .backup
            .open(bytes, Some(&password))
            .expect("original");
        let mut detected = 0;
        for pos in 0..bytes.len() {
            let mut corrupted = bytes.clone();
            corrupted[pos] ^= 0x5A;
            match src.env.backup.open(&corrupted, Some(&password)) {
                Err(_) => detected += 1,
                Ok(archive) => assert_eq!(
                    archive, original,
                    "corruption at byte {pos} produced different data"
                ),
            }
        }
        assert!(
            detected * 4 > bytes.len() * 3,
            "most corruptions must be rejected"
        );
    }

    // A flipped byte inside the encrypted payload is detected as corruption (CRC32)
    // rather than misreported as a wrong password.
    let payload_offset = enc
        .bytes
        .windows(4)
        .position(|w| w == b"TBX1")
        .expect("payload");
    let mut corrupted = enc.bytes.clone();
    corrupted[payload_offset + 200] ^= 0x01;
    assert!(matches!(
        src.env.backup.open(&corrupted, Some(&pw("password 123"))),
        Err(BackupError::InvalidArchive(_))
    ));
}

#[test]
fn integrity_digest_mismatch_is_detected() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    // Modify hosts.json without updating the manifest digest.
    let tampered = rewrite(&exported.bytes, false, |entries| {
        edit_json(entries, "hosts.json", |v| {
            v["hosts"][0]["hostname"] = serde_json::json!("evil.example.com");
        });
    });
    assert!(matches!(
        src.env.backup.open(&tampered, None),
        Err(BackupError::IntegrityCheckFailed(_))
    ));
}

#[test]
fn invalid_json_is_rejected() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");

    let broken = rewrite(&exported.bytes, true, |entries| {
        entries
            .iter_mut()
            .find(|(n, _)| n == "hosts.json")
            .expect("hosts")
            .1 = b"{\"schema_version\": 1, \"hosts\": [ {\"id\": ".to_vec();
    });
    assert!(matches!(
        src.env.backup.open(&broken, None),
        Err(BackupError::InvalidJson { entry, .. }) if entry == "hosts.json"
    ));

    let wrong_type = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "groups.json", |v| {
            v["groups"] = serde_json::json!("nope")
        });
    });
    assert!(matches!(
        src.env.backup.open(&wrong_type, None),
        Err(BackupError::InvalidJson { .. })
    ));

    let bad_port = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "hosts.json", |v| {
            v["hosts"][0]["port"] = serde_json::json!(0)
        });
    });
    assert!(matches!(
        src.env.backup.open(&bad_port, None),
        Err(BackupError::InvalidRecord { .. })
    ));

    let bad_settings = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "preferences.json", |v| {
            v["settings"]["terminal_font_size"] = serde_json::json!(500);
        });
    });
    assert!(matches!(
        src.env.backup.open(&bad_settings, None),
        Err(BackupError::InvalidRecord { .. })
    ));

    let bad_manifest = rewrite(&exported.bytes, false, |entries| {
        entries
            .iter_mut()
            .find(|(n, _)| n == "manifest.json")
            .expect("manifest")
            .1 = b"[1,2,3".to_vec();
    });
    assert!(matches!(
        src.env.backup.open(&bad_manifest, None),
        Err(BackupError::InvalidJson { .. })
    ));

    let missing_schema = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "hosts.json", |v| {
            v.as_object_mut().expect("obj").remove("schema_version");
        });
    });
    assert!(matches!(
        src.env.backup.open(&missing_schema, None),
        Err(BackupError::InvalidJson { .. })
    ));
}

#[test]
fn unsupported_versions_are_rejected_and_extensions_ignored() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");

    let future = rewrite(&exported.bytes, false, |entries| {
        edit_json(entries, "manifest.json", |v| {
            v["format_version"] = serde_json::json!(7);
            v["min_reader_version"] = serde_json::json!(5);
        });
    });
    assert_eq!(
        src.env.backup.open(&future, None),
        Err(BackupError::UnsupportedVersion {
            found: 5,
            supported: 1
        })
    );
    assert!(matches!(
        src.env.backup.inspect(&future),
        Err(BackupError::UnsupportedVersion { .. })
    ));

    // A newer, backward-compatible writer: extra fields and extension entries are ignored.
    let compatible = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "manifest.json", |v| {
            v["format_version"] = serde_json::json!(2);
            v["future_field"] = serde_json::json!({"x": 1});
        });
        edit_json(entries, "hosts.json", |v| {
            v["hosts"][0]["future_host_field"] = serde_json::json!(true);
        });
        entries.push(("extensions/themes.json".to_owned(), b"{}".to_vec()));
    });
    let archive = src.env.backup.open(&compatible, None).expect("compatible");
    assert!(archive.warnings.iter().any(|w| w.contains("newer format")));
    assert!(
        archive
            .warnings
            .iter()
            .any(|w| w.contains("extensions/themes.json"))
    );

    let wrong_format = rewrite(&exported.bytes, false, |entries| {
        edit_json(entries, "manifest.json", |v| {
            v["format"] = serde_json::json!("other")
        });
    });
    assert!(matches!(
        src.env.backup.open(&wrong_format, None),
        Err(BackupError::NotABackup(_))
    ));
}

#[test]
fn zip_path_traversal_and_unexpected_entries_are_rejected() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    for evil in [
        "../evil.json",
        "keys/../../evil.json",
        "/etc/passwd",
        "C:/Windows/evil.dll",
        "keys\\..\\evil",
    ] {
        let tampered = rewrite(&exported.bytes, true, |entries| {
            entries.push((evil.to_owned(), b"pwned".to_vec()));
        });
        assert!(
            matches!(
                src.env.backup.open(&tampered, None),
                Err(BackupError::UnsafeEntry(_))
            ),
            "{evil} was not rejected"
        );
    }

    // Unknown (non-extension) entries are rejected even when listed in the manifest.
    let unknown = rewrite(&exported.bytes, true, |entries| {
        entries.push(("scripts/run.sh".to_owned(), b"rm -rf /".to_vec()));
    });
    assert!(matches!(
        src.env.backup.open(&unknown, None),
        Err(BackupError::InvalidArchive(_))
    ));

    // Entries not listed in the manifest are rejected.
    let unlisted = rewrite(&exported.bytes, false, |entries| {
        entries.push(("extensions/x.json".to_owned(), b"{}".to_vec()));
    });
    assert!(matches!(
        src.env.backup.open(&unlisted, None),
        Err(BackupError::InvalidArchive(_))
    ));

    // `mimetype` must be the first entry.
    let reordered = rewrite(&exported.bytes, false, |entries| entries.swap(0, 1));
    assert!(matches!(
        src.env.backup.open(&reordered, None),
        Err(BackupError::NotABackup(_))
    ));
}

#[test]
fn archive_and_decompressed_size_limits_are_enforced() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");

    let tiny_archive =
        BackupManager::new(Arc::clone(&src.env.storage) as Arc<dyn RestoreStore>, None)
            .with_limits(ArchiveLimits {
                max_archive_bytes: 512,
                ..ArchiveLimits::default()
            });
    assert!(matches!(
        tiny_archive.open(&exported.bytes, None),
        Err(BackupError::LimitExceeded(_))
    ));

    // Zip bomb: 8 MiB of zeros compresses to a few KiB.
    let bomb = rewrite(&exported.bytes, true, |entries| {
        entries.push((
            "extensions/bomb.bin".to_owned(),
            vec![0_u8; 8 * 1024 * 1024],
        ));
    });
    assert!(bomb.len() < 256 * 1024, "bomb should be highly compressed");
    let limited = BackupManager::new(Arc::clone(&src.env.storage) as Arc<dyn RestoreStore>, None)
        .with_limits(ArchiveLimits {
            max_entry_bytes: 1024 * 1024,
            ..ArchiveLimits::default()
        });
    assert!(matches!(
        limited.open(&bomb, None),
        Err(BackupError::LimitExceeded(_))
    ));
    let limited_total =
        BackupManager::new(Arc::clone(&src.env.storage) as Arc<dyn RestoreStore>, None)
            .with_limits(ArchiveLimits {
                max_total_uncompressed_bytes: 2 * 1024 * 1024,
                ..ArchiveLimits::default()
            });
    assert!(matches!(
        limited_total.open(&bomb, None),
        Err(BackupError::LimitExceeded(_))
    ));

    let few_entries =
        BackupManager::new(Arc::clone(&src.env.storage) as Arc<dyn RestoreStore>, None)
            .with_limits(ArchiveLimits {
                max_entries: 3,
                ..ArchiveLimits::default()
            });
    assert!(matches!(
        few_entries.open(&exported.bytes, None),
        Err(BackupError::LimitExceeded(_))
    ));
}

#[test]
fn ssh_key_files_are_validated() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::ssh_keys())
        .expect("export");

    // Fingerprint that does not match the public key.
    let bad_fp = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "keys/index.json", |v| {
            v["keys"][0]["fingerprint"] =
                serde_json::json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        });
    });
    assert!(matches!(
        src.env.backup.open(&bad_fp, None),
        Err(BackupError::InvalidKeyFile { .. })
    ));

    // Garbage public key.
    let bad_pub = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "keys/index.json", |v| {
            v["keys"][0]["public_key"] = serde_json::json!("ssh-ed25519 not-base64!!");
        });
    });
    assert!(matches!(
        src.env.backup.open(&bad_pub, None),
        Err(BackupError::InvalidKeyFile { .. })
    ));

    // Private key material smuggled into metadata.
    let smuggled = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "keys/index.json", |v| {
            v["keys"][0]["comment"] = serde_json::json!("-----BEGIN OPENSSH PRIVATE KEY-----");
        });
    });
    assert!(matches!(
        src.env.backup.open(&smuggled, None),
        Err(BackupError::InvalidKeyFile { .. })
    ));

    // A private key file that belongs to a different key.
    let deploy_pem = src
        .env
        .secrets
        .get_secret(
            SSH_KEY_SECRET_SERVICE,
            &format!("ssh-key:{}", src.deploy_key.0),
        )
        .expect("get")
        .expect("pem");
    let mismatched = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "keys/index.json", |v| {
            let keys = v["keys"].as_array_mut().expect("keys");
            let ops = keys
                .iter_mut()
                .find(|k| k["name"] == "ops")
                .expect("ops key");
            ops["private_key_file"] = serde_json::json!("keys/private/0001.key");
            ops["passphrase_protected"] = serde_json::json!(false);
        });
        entries.push((
            "keys/private/0001.key".to_owned(),
            deploy_pem.as_slice().to_vec(),
        ));
    });
    assert!(matches!(
        src.env.backup.open(&mismatched, None),
        Err(BackupError::InvalidKeyFile { .. })
    ));

    // Corrupted private key file.
    let corrupted = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "keys/index.json", |v| {
            v["keys"][0]["private_key_file"] = serde_json::json!("keys/private/0001.key");
        });
        entries.push((
            "keys/private/0001.key".to_owned(),
            b"-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_vec(),
        ));
    });
    assert!(matches!(
        src.env.backup.open(&corrupted, None),
        Err(BackupError::InvalidKeyFile { .. })
    ));

    // Orphan private key file not referenced by the index.
    let orphan = rewrite(&exported.bytes, true, |entries| {
        entries.push((
            "keys/private/0009.key".to_owned(),
            deploy_pem.as_slice().to_vec(),
        ));
    });
    assert!(matches!(
        src.env.backup.open(&orphan, None),
        Err(BackupError::InvalidArchive(_))
    ));
}

// ============================================================================
// Duplicate IDs & duplicate servers
// ============================================================================

#[test]
fn duplicate_ids_inside_archive_are_rejected() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");

    let dup_host = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "hosts.json", |v| {
            let first = v["hosts"][0].clone();
            v["hosts"].as_array_mut().expect("arr").push(first);
        });
    });
    assert_eq!(
        src.env.backup.open(&dup_host, None),
        Err(BackupError::DuplicateId {
            entity: "host",
            id: src.env.state().hosts[0].id.0.clone()
        })
    );

    let dup_group = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "groups.json", |v| {
            let mut copy = v["groups"][0].clone();
            copy["name"] = serde_json::json!("Another name");
            v["groups"].as_array_mut().expect("arr").push(copy);
        });
    });
    assert!(matches!(
        src.env.backup.open(&dup_group, None),
        Err(BackupError::DuplicateId {
            entity: "group",
            ..
        })
    ));

    let dup_key = rewrite(&exported.bytes, true, |entries| {
        edit_json(entries, "keys/index.json", |v| {
            let mut copy = v["keys"][0].clone();
            copy["id"] = serde_json::json!("key-copy");
            v["keys"].as_array_mut().expect("arr").push(copy);
        });
    });
    assert!(matches!(
        src.env.backup.open(&dup_key, None),
        Err(BackupError::DuplicateId {
            entity: "ssh_key fingerprint",
            ..
        })
    ));
}

#[test]
fn duplicate_ids_against_local_data_are_detected_and_resolved() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");

    // Importing a backup into the same device: everything is identical → nothing changes.
    let before = src.env.state();
    let archive = src.env.backup.open(&exported.bytes, None).expect("open");
    let preview = src.env.backup.preview(&archive).expect("preview");
    assert!(preview.hosts.iter().all(|h| matches!(
        h.conflict,
        Some(HostConflict::SameId {
            identical: true,
            ..
        })
    )));
    assert!(preview.groups.iter().all(|g| matches!(
        g.conflict,
        Some(GroupConflict::SameId {
            identical: true,
            ..
        })
    )));
    assert!(
        preview
            .keys
            .iter()
            .all(|k| matches!(k.conflict, Some(KeyConflict::SameFingerprint { .. })))
    );
    assert!(preview.known_hosts.iter().all(|k| k.already_trusted));
    let report = src
        .env
        .backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    assert_eq!(report.hosts_created + report.hosts_updated, 0);
    assert_eq!(src.env.state(), before, "re-import is idempotent");

    // Locally modify a server: same id, different content → real conflict.
    let mut web = src
        .env
        .storage
        .get_host(&HostId("host-web".to_owned()))
        .expect("get")
        .expect("web");
    web.name = "web1 (edited locally)".to_owned();
    src.env.storage.update_host(web).expect("update");
    let preview = src.env.backup.preview(&archive).expect("preview");
    let web_preview = preview
        .hosts
        .iter()
        .find(|h| h.host.id.0 == "host-web")
        .expect("web");
    assert!(matches!(
        web_preview.conflict,
        Some(HostConflict::SameId {
            identical: false,
            ..
        })
    ));
    assert!(preview.conflict_count() >= 1);

    // Default = skip → local edit is preserved.
    src.env
        .backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("skip");
    let name = |env: &Env| {
        env.storage
            .get_host(&HostId("host-web".to_owned()))
            .expect("get")
            .expect("web")
            .name
    };
    assert_eq!(name(&src.env), "web1 (edited locally)");

    // Overwrite requires explicit confirmation.
    let mut selection = RestoreSelection::all(&archive);
    selection
        .host_resolutions
        .insert(HostId("host-web".to_owned()), ConflictResolution::Overwrite);
    match src.env.backup.restore(&archive, &selection) {
        Err(BackupError::ConfirmationRequired(what)) => assert!(what.contains("web1 (edited")),
        other => panic!("expected confirmation error, got {other:?}"),
    }
    assert_eq!(name(&src.env), "web1 (edited locally)");
    selection.overwrite_confirmed = true;
    let report = src
        .env
        .backup
        .restore(&archive, &selection)
        .expect("overwrite");
    assert_eq!(report.hosts_updated, 1);
    assert_eq!(name(&src.env), "web1");

    // Keep both → a copy with a fresh id.
    let mut selection = RestoreSelection::all(&archive);
    selection
        .host_resolutions
        .insert(HostId("host-db".to_owned()), ConflictResolution::KeepBoth);
    let before = src.env.state().hosts.len();
    let report = src
        .env
        .backup
        .restore(&archive, &selection)
        .expect("keep both");
    assert_eq!(report.hosts_created, 1);
    assert_eq!(src.env.state().hosts.len(), before + 1);
}

#[test]
fn duplicate_server_configurations_are_detected() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::selected_servers(vec![HostId(
            "host-stage".to_owned(),
        )]))
        .expect("export");

    // Destination already has the same user@host:port under a different id.
    let dest = Env::new();
    dest.storage
        .create_host(SshHost {
            id: HostId("host-local".to_owned()),
            name: "my staging".to_owned(),
            hostname: "STAGE.example.com".to_owned(),
            ..host("x", "x", "x", None, None)
        })
        .expect("local");
    let archive = dest.backup.open(&exported.bytes, None).expect("open");
    let preview = dest.backup.preview(&archive).expect("preview");
    assert!(matches!(
        &preview.hosts[0].conflict,
        Some(HostConflict::SameConfiguration { existing }) if existing.id.0 == "host-local"
    ));

    // Default skip: no duplicate is created.
    let report = dest
        .backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    assert_eq!(report.hosts_skipped, 1);
    assert_eq!(dest.state().hosts.len(), 1);

    // Overwrite updates the existing local server (keeping its id).
    let mut selection = RestoreSelection::all(&archive);
    selection.default_resolution = ConflictResolution::Overwrite;
    selection.overwrite_confirmed = true;
    dest.backup
        .restore(&archive, &selection)
        .expect("overwrite");
    let state = dest.state();
    assert_eq!(state.hosts.len(), 1);
    assert_eq!(state.hosts[0].id.0, "host-local");
    assert_eq!(state.hosts[0].name, "stage1");

    // Keep both inserts the imported server alongside.
    let mut selection = RestoreSelection::all(&archive);
    selection.default_resolution = ConflictResolution::KeepBoth;
    dest.backup
        .restore(&archive, &selection)
        .expect("keep both");
    assert_eq!(dest.state().hosts.len(), 2);
}

#[test]
fn group_name_conflicts_merge_into_existing_group() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    let dest = Env::new();
    dest.storage
        .create_group(SshGroup {
            id: GroupId("grp-mine".to_owned()),
            name: "Production".to_owned(),
            description: String::new(),
            created_at: 0,
        })
        .expect("group");
    let archive = dest.backup.open(&exported.bytes, None).expect("open");
    let preview = dest.backup.preview(&archive).expect("preview");
    assert!(preview.groups.iter().any(|g| matches!(
        &g.conflict,
        Some(GroupConflict::SameName { existing }) if existing.id.0 == "grp-mine"
    )));
    dest.backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    let state = dest.state();
    assert_eq!(state.groups.len(), 2);
    let web = state.hosts.iter().find(|h| h.name == "web1").expect("web");
    assert_eq!(web.group_id, Some(GroupId("grp-mine".to_owned())));

    // Keep both creates a uniquely named copy.
    let dest2 = Env::new();
    dest2
        .storage
        .create_group(SshGroup {
            id: GroupId("grp-mine".to_owned()),
            name: "Production".to_owned(),
            description: String::new(),
            created_at: 0,
        })
        .expect("group");
    let mut selection = RestoreSelection::all(&archive);
    selection.default_resolution = ConflictResolution::KeepBoth;
    dest2.backup.restore(&archive, &selection).expect("restore");
    let names: Vec<String> = dest2.state().groups.into_iter().map(|g| g.name).collect();
    assert!(
        names.contains(&"Production (imported)".to_owned()),
        "{names:?}"
    );
}

#[test]
fn changed_known_host_fingerprint_is_never_silently_replaced() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    let dest = Env::new();
    dest.storage
        .trust_host(KnownHostRecord {
            host_pattern: "web1.example.com".to_owned(),
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: "SHA256:localfingerprint".to_owned(),
        })
        .expect("trust");
    let archive = dest.backup.open(&exported.bytes, None).expect("open");
    let preview = dest.backup.preview(&archive).expect("preview");
    assert!(
        preview
            .known_hosts
            .iter()
            .any(|k| k.conflicting_fingerprint.is_some())
    );
    dest.backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    let kh = dest.state().known_hosts;
    assert!(
        kh.iter()
            .any(|k| k.fingerprint == "SHA256:localfingerprint")
    );
}

// ============================================================================
// Interrupted import (atomicity)
// ============================================================================

#[test]
fn cancelled_import_rolls_back_database_and_private_keys() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::full()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password("password 123")),
        ))
        .expect("export");
    let dest = Env::new();
    let archive = dest
        .backup
        .open(&exported.bytes, Some(&pw("password 123")))
        .expect("open");
    let before = dest.state();

    // Interrupt at every possible step: nothing may ever be left behind.
    let total = 2 /* secrets */ + 2 /* groups */ + 2 /* keys */ + 3 /* hosts */ + 2 /* known */;
    for stop_at in 1..=total {
        let result = dest.backup.restore_with_progress(
            &archive,
            &RestoreSelection::all(&archive),
            &mut |p| {
                assert_eq!(p.total, total);
                if p.completed >= stop_at {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        assert_eq!(result, Err(BackupError::Cancelled), "stop at {stop_at}");
        assert_eq!(
            dest.state(),
            before,
            "partial restore after stop at {stop_at}"
        );
        assert!(
            dest.secrets.is_empty(),
            "secrets left after stop at {stop_at}"
        );
    }

    // Uninterrupted restore still works afterwards.
    let report = dest
        .backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    assert_eq!(report.hosts_created, 3);
    assert_eq!(dest.secrets.len(), 2);
}

/// Secret store that fails on the N-th write.
#[derive(Debug)]
struct FailingSecretStore {
    inner: InMemorySecretStore,
    writes: AtomicUsize,
    fail_on: usize,
}

impl SecureSecretStore for FailingSecretStore {
    fn backend(&self) -> SecretStoreBackend {
        self.inner.backend()
    }
    fn set_secret(&self, s: &str, a: &str, v: &SecretBytes) -> Result<(), PlatformError> {
        if self.writes.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_on {
            return Err(PlatformError::SecretStore(
                "simulated keychain failure".to_owned(),
            ));
        }
        self.inner.set_secret(s, a, v)
    }
    fn get_secret(&self, s: &str, a: &str) -> Result<Option<SecretBytes>, PlatformError> {
        self.inner.get_secret(s, a)
    }
    fn delete_secret(&self, s: &str, a: &str) -> Result<(), PlatformError> {
        self.inner.delete_secret(s, a)
    }
}

/// Database store that fails part-way through the restore transaction.
struct FailingDbStore {
    inner: Arc<SqliteStorage>,
    fail_after: usize,
}

impl RestoreStore for FailingDbStore {
    fn load_state(&self) -> Result<LocalState, StorageError> {
        self.inner.load_state()
    }
    fn apply_atomically(
        &self,
        ops: &[RestoreOp],
        _on_step: &mut dyn FnMut(usize) -> Result<(), BackupError>,
    ) -> Result<(), BackupError> {
        self.inner
            .with_transaction(|tx| {
                for (i, op) in ops.iter().enumerate() {
                    if i == self.fail_after {
                        return Err(StorageError::Backend("simulated crash / disk full".into()));
                    }
                    apply_op(tx, op)?;
                }
                Ok(())
            })
            .map_err(BackupError::Storage)
    }
}

#[test]
fn failures_mid_import_leave_no_partial_configuration() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::full()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password("password 123")),
        ))
        .expect("export");

    // Secure storage fails while writing the second private key.
    let storage = Arc::new(SqliteStorage::open_in_memory().expect("db"));
    let secrets = Arc::new(FailingSecretStore {
        inner: InMemorySecretStore::new(),
        writes: AtomicUsize::new(0),
        fail_on: 2,
    });
    let manager = BackupManager::new(
        Arc::clone(&storage) as Arc<dyn RestoreStore>,
        Some(Arc::clone(&secrets) as Arc<dyn SecureSecretStore>),
    );
    let archive = manager
        .open(&exported.bytes, Some(&pw("password 123")))
        .expect("open");
    let before = storage.load_state().expect("state");
    assert!(matches!(
        manager.restore(&archive, &RestoreSelection::all(&archive)),
        Err(BackupError::Platform(_))
    ));
    assert_eq!(storage.load_state().expect("state"), before);
    assert!(
        secrets.inner.is_empty(),
        "first private key must be rolled back"
    );

    // The database fails mid-transaction after secrets were written.
    for fail_after in [0, 3, 7] {
        let storage = Arc::new(SqliteStorage::open_in_memory().expect("db"));
        let secrets = Arc::new(InMemorySecretStore::new());
        let manager = BackupManager::new(
            Arc::new(FailingDbStore {
                inner: Arc::clone(&storage),
                fail_after,
            }) as Arc<dyn RestoreStore>,
            Some(Arc::clone(&secrets) as Arc<dyn SecureSecretStore>),
        );
        let before = storage.load_state().expect("state");
        assert!(matches!(
            manager.restore(&archive, &RestoreSelection::all(&archive)),
            Err(BackupError::Storage(_))
        ));
        assert_eq!(storage.load_state().expect("state"), before);
        assert!(
            secrets.is_empty(),
            "secrets rolled back (fail_after={fail_after})"
        );
    }
}

#[test]
fn overwritten_private_key_secret_is_restored_on_rollback() {
    // A local public-only key gains its private key via Overwrite; on failure the
    // secret store must return to its previous (absent) state.
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::ssh_keys()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password("password 123")),
        ))
        .expect("export");
    let metadata_only = src
        .env
        .backup
        .export(&ExportOptions::ssh_keys())
        .expect("export");

    let dest = Env::new();
    import_all(&dest, &metadata_only.bytes, None);
    assert!(dest.state().keys.iter().all(|k| !k.has_private_key));

    let archive = dest
        .backup
        .open(&exported.bytes, Some(&pw("password 123")))
        .expect("open");
    let mut selection = RestoreSelection::all(&archive);
    selection.default_resolution = ConflictResolution::Overwrite;
    selection.overwrite_confirmed = true;
    let result = dest
        .backup
        .restore_with_progress(&archive, &selection, &mut |p| {
            if p.completed == p.total {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
    assert_eq!(result, Err(BackupError::Cancelled));
    assert!(dest.secrets.is_empty());
    assert!(dest.state().keys.iter().all(|k| !k.has_private_key));

    let report = dest.backup.restore(&archive, &selection).expect("restore");
    assert_eq!(report.private_keys_restored, 2);
    assert!(dest.state().keys.iter().all(|k| k.has_private_key));
}

// ============================================================================
// File handling
// ============================================================================

#[test]
fn backup_files_require_sshx_extension_and_overwrite_confirmation() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");
    let dir = tempfile::tempdir().expect("tmp");

    let zip_path = dir.path().join("backup.zip");
    assert!(matches!(
        write_backup_file(&zip_path, &exported.bytes, false),
        Err(BackupError::InvalidFileName(_))
    ));

    let path = dir.path().join("terbax-backup.sshx");
    write_backup_file(&path, &exported.bytes, false).expect("write");
    assert!(matches!(
        write_backup_file(&path, &exported.bytes, false),
        Err(BackupError::FileExists(_))
    ));
    write_backup_file(&path, &exported.bytes, true).expect("confirmed overwrite");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let limits = ArchiveLimits::default();
    let bytes = read_backup_file(&path, &limits).expect("read");
    assert_eq!(bytes, exported.bytes);

    // Renamed backups are refused; a .sshx that is not a backup is refused by content.
    std::fs::write(&zip_path, &exported.bytes).expect("write");
    assert!(matches!(
        read_backup_file(&zip_path, &limits),
        Err(BackupError::InvalidFileName(_))
    ));
    let fake = dir.path().join("fake.sshx");
    std::fs::write(&fake, b"PK\x03\x04 not really").expect("write");
    let bytes = read_backup_file(&fake, &limits).expect("read");
    assert!(src.env.backup.open(&bytes, None).is_err());

    assert!(matches!(
        read_backup_file(
            &path,
            &ArchiveLimits {
                max_archive_bytes: 10,
                ..limits
            }
        ),
        Err(BackupError::LimitExceeded(_))
    ));
}

#[test]
fn archive_debug_output_never_leaks_private_keys() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::ssh_keys()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password("password 123")),
        ))
        .expect("export");
    let archive = src
        .env
        .backup
        .open(&exported.bytes, Some(&pw("password 123")))
        .expect("open");
    let debug = format!("{archive:?} {exported:?}");
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(debug.contains("REDACTED"));
}

#[test]
fn restore_report_summary_is_readable() {
    let src = seeded();
    let exported = src
        .env
        .backup
        .export(&ExportOptions::all_servers())
        .expect("export");
    let dest = Env::new();
    let report = import_all(&dest, &exported.bytes, None);
    let summary = report.summary();
    assert!(summary.contains("3 server(s) added"), "{summary}");
    let _ = BTreeMap::<u8, u8>::new();
}

// ============================================================================
// Profiles & Snippets (Phase 10 backup integration)
// ============================================================================

#[test]
fn full_backup_roundtrips_connection_profiles_and_snippets() {
    let src = seeded();
    let host_web = HostId("host-web".to_owned());
    let host_db = HostId("host-db".to_owned());
    let host_stage = HostId("host-stage".to_owned());

    let mut profile_api = ConnectionProfile::new(host_web.clone());
    profile_api.connect_timeout_secs = Some(25);
    profile_api.keepalive_interval_secs = Some(45);
    profile_api.preferred_auth = PreferredAuthentication::PublicKey;
    profile_api.terminal_type = "xterm-256color".to_owned();
    profile_api.compression = true;
    profile_api.environment = vec![EnvironmentVariable {
        name: "APP_ENV".to_owned(),
        value: "production".to_owned(),
    }];
    profile_api.forwarding_rules = vec![
        ForwardingRule {
            id: "fwd-db".to_owned(),
            label: "Postgres".to_owned(),
            kind: ForwardingKind::Local,
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 15432,
            target_host: "127.0.0.1".to_owned(),
            target_port: 5432,
            allow_non_loopback: false,
            auto_start: true,
        },
        ForwardingRule {
            id: "fwd-socks".to_owned(),
            label: "SOCKS".to_owned(),
            kind: ForwardingKind::Dynamic,
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: String::new(),
            target_port: 0,
            allow_non_loopback: false,
            auto_start: false,
        },
    ];
    profile_api.jump_host_ids = vec![host_db.clone()];
    src.env
        .storage
        .save_connection_profile(profile_api.clone())
        .expect("save api profile");

    let mut profile_proxy = ConnectionProfile::new(host_stage.clone());
    profile_proxy.proxy_command = Some("cloudflared access ssh --hostname %h".to_owned());
    src.env
        .storage
        .save_connection_profile(profile_proxy.clone())
        .expect("save proxy profile");

    let snip_logs = Snippet {
        id: SnippetId("snip-logs".to_owned()),
        name: "Tail Nginx logs".to_owned(),
        description: "Follow recent access logs".to_owned(),
        command: "sudo tail -n 100 -f /var/log/nginx/access.log".to_owned(),
        category: "Operations".to_owned(),
        tags: vec!["nginx".to_owned(), "logs".to_owned()],
        created_at: 1_700_000_000,
        updated_at: 1_700_000_100,
    };
    let snip_disk = Snippet {
        id: SnippetId("snip-disk".to_owned()),
        name: "Disk usage".to_owned(),
        description: String::new(),
        command: "df -h".to_owned(),
        category: "Diagnostics".to_owned(),
        tags: vec!["storage".to_owned()],
        created_at: 1_700_000_050,
        updated_at: 1_700_000_050,
    };
    src.env
        .storage
        .create_snippet(snip_logs.clone())
        .expect("create snip-logs");
    src.env
        .storage
        .create_snippet(snip_disk.clone())
        .expect("create snip-disk");

    let exported = src
        .env
        .backup
        .export(&fast(
            ExportOptions::full().encrypted(password("super secret pass")),
        ))
        .expect("export full");
    assert_eq!(exported.summary.profiles, 2);
    assert_eq!(exported.summary.snippets, 2);

    let dest = Env::new();
    let archive = dest
        .backup
        .open(&exported.bytes, Some(&pw("super secret pass")))
        .expect("open");
    assert_eq!(archive.profiles.len(), 2);
    assert_eq!(archive.snippets.len(), 2);

    let report = dest
        .backup
        .restore(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    assert_eq!(report.profiles_created, 2);
    assert_eq!(report.snippets_created, 2);
    assert!(report.summary().contains("2 profile(s) added"));
    assert!(report.summary().contains("2 snippet(s) added"));

    let restored_api = dest
        .storage
        .get_connection_profile(&host_web)
        .expect("get api")
        .expect("api profile present");
    assert_eq!(restored_api.connect_timeout_secs, Some(25));
    assert_eq!(restored_api.keepalive_interval_secs, Some(45));
    assert_eq!(restored_api.preferred_auth, PreferredAuthentication::PublicKey);
    assert!(restored_api.compression);
    assert_eq!(restored_api.environment, profile_api.environment);
    assert_eq!(restored_api.forwarding_rules, profile_api.forwarding_rules);
    assert_eq!(restored_api.jump_host_ids, vec![host_db]);

    let restored_proxy = dest
        .storage
        .get_connection_profile(&host_stage)
        .expect("get proxy")
        .expect("proxy profile present");
    assert_eq!(
        restored_proxy.proxy_command.as_deref(),
        Some("cloudflared access ssh --hostname %h")
    );

    let restored_snippets = dest.storage.list_snippets().expect("list snippets");
    assert_eq!(restored_snippets.len(), 2);
    let restored_logs = dest
        .storage
        .get_snippet(&SnippetId("snip-logs".to_owned()))
        .expect("get")
        .expect("snip-logs present");
    assert_eq!(restored_logs.command, snip_logs.command);
    assert_eq!(restored_logs.tags, vec!["logs", "nginx"]);
}

#[test]
fn profile_and_snippet_conflicts_and_host_id_remapping() {
    let src = seeded();
    let host_web = HostId("host-web".to_owned());
    let host_db = HostId("host-db".to_owned());

    let mut profile = ConnectionProfile::new(host_web.clone());
    profile.keepalive_interval_secs = Some(20);
    profile.jump_host_ids = vec![host_db.clone()];
    src.env
        .storage
        .save_connection_profile(profile)
        .expect("save src profile");

    let snip = Snippet {
        id: SnippetId("snip-check".to_owned()),
        name: "Check uptime".to_owned(),
        description: "From backup".to_owned(),
        command: "uptime -p".to_owned(),
        category: "Ops".to_owned(),
        tags: vec!["health".to_owned()],
        created_at: 100,
        updated_at: 100,
    };
    src.env.storage.create_snippet(snip).expect("create snip");

    let exported = src
        .env
        .backup
        .export(&ExportOptions::full())
        .expect("export");

    // Seed destination with conflicting hosts, profile, and snippet.
    let dest = seeded();
    let mut local_profile = ConnectionProfile::new(host_web.clone());
    local_profile.keepalive_interval_secs = Some(99);
    dest.env
        .storage
        .save_connection_profile(local_profile)
        .expect("save dest profile");

    let local_snip = Snippet {
        id: SnippetId("snip-local-other".to_owned()),
        name: "Check uptime".to_owned(),
        description: "Local version".to_owned(),
        command: "uptime".to_owned(),
        category: "Ops".to_owned(),
        tags: vec![],
        created_at: 50,
        updated_at: 50,
    };
    dest.env
        .storage
        .create_snippet(local_snip)
        .expect("create local snip");

    let archive = dest.env.backup.open(&exported.bytes, None).expect("open");
    let preview = dest.env.backup.preview(&archive).expect("preview");
    assert_eq!(preview.profiles.len(), 1);
    assert!(matches!(
        preview.profiles[0].conflict,
        Some(ProfileConflict::Existing {
            identical: false,
            ..
        })
    ));
    assert_eq!(preview.snippets.len(), 1);
    assert!(matches!(
        preview.snippets[0].conflict,
        Some(SnippetConflict::SameName { .. })
    ));

    // Overwriting a conflicting profile requires confirmation.
    let mut sel = RestoreSelection::all(&archive);
    sel.profile_resolution = ConflictResolution::Overwrite;
    sel.snippet_resolutions
        .insert(SnippetId("snip-check".to_owned()), ConflictResolution::KeepBoth);
    assert!(matches!(
        dest.env.backup.restore(&archive, &sel),
        Err(BackupError::ConfirmationRequired(_))
    ));

    // Confirming overwrite replaces the profile and keeps both snippets with unique name.
    sel.overwrite_confirmed = true;
    let report = dest.env.backup.restore(&archive, &sel).expect("restore");
    assert_eq!(report.profiles_updated, 1);
    assert_eq!(report.snippets_created, 1);

    let updated_profile = dest
        .env
        .storage
        .get_connection_profile(&host_web)
        .expect("get")
        .expect("exists");
    assert_eq!(updated_profile.keepalive_interval_secs, Some(20));

    let all_snips = dest.env.storage.list_snippets().expect("list");
    assert_eq!(all_snips.len(), 2);
    assert!(all_snips.iter().any(|s| s.name == "Check uptime"));
    assert!(all_snips.iter().any(|s| s.name == "Check uptime (imported)"));

    // KeepBoth on hosts remaps the imported profile and its jump-host reference to the fresh IDs.
    let dest_keep = seeded();
    let archive2 = dest_keep
        .env
        .backup
        .open(&exported.bytes, None)
        .expect("open");
    let mut sel2 = RestoreSelection::all(&archive2);
    sel2.host_resolutions
        .insert(host_web.clone(), ConflictResolution::KeepBoth);
    sel2.host_resolutions
        .insert(host_db.clone(), ConflictResolution::KeepBoth);
    let report2 = dest_keep
        .env
        .backup
        .restore(&archive2, &sel2)
        .expect("restore keep both");
    assert_eq!(report2.hosts_created, 2);
    assert_eq!(report2.profiles_created, 1);
    let profiles = dest_keep
        .env
        .storage
        .list_connection_profiles()
        .expect("profiles");
    assert_eq!(profiles.len(), 1);
    assert_ne!(profiles[0].host_id, host_web);
    assert_eq!(profiles[0].jump_host_ids.len(), 1);
    assert_ne!(profiles[0].jump_host_ids[0], host_db);
}

#[test]
fn snippets_only_export_and_selected_server_profile_export() {
    let src = seeded();
    let host_web = HostId("host-web".to_owned());
    let host_db = HostId("host-db".to_owned());

    let mut profile = ConnectionProfile::new(host_web.clone());
    profile.jump_host_ids = vec![host_db];
    src.env
        .storage
        .save_connection_profile(profile)
        .expect("save profile");
    src.env
        .storage
        .create_snippet(Snippet {
            id: SnippetId("snip-only".to_owned()),
            name: "Restart service".to_owned(),
            description: String::new(),
            command: "sudo systemctl restart app".to_owned(),
            category: "Systemd".to_owned(),
            tags: vec![],
            created_at: 10,
            updated_at: 10,
        })
        .expect("create snippet");

    // Snippets-only export
    let snip_export = src
        .env
        .backup
        .export(&ExportOptions::snippets())
        .expect("snippets export");
    assert_eq!(snip_export.summary.kind, ExportKind::Snippets);
    assert_eq!(snip_export.summary.hosts, 0);
    assert_eq!(snip_export.summary.snippets, 1);

    let dest = Env::new();
    let report = import_all(&dest, &snip_export.bytes, None);
    assert_eq!(report.snippets_created, 1);
    assert_eq!(dest.storage.list_snippets().expect("list").len(), 1);

    // Selected-server export warns when a jump host isn't included, and drops that hop on restore.
    let sel_export = src
        .env
        .backup
        .export(&ExportOptions::selected_servers(vec![host_web.clone()]))
        .expect("selected export");
    assert_eq!(sel_export.summary.profiles, 1);
    assert!(
        sel_export
            .warnings
            .iter()
            .any(|w| w.contains("jump hosts")),
        "{:?}",
        sel_export.warnings
    );

    let dest2 = Env::new();
    let report2 = import_all(&dest2, &sel_export.bytes, None);
    assert_eq!(report2.profiles_created, 1);
    assert!(
        report2.warnings.iter().any(|w| w.contains("jump-host")),
        "{:?}",
        report2.warnings
    );
    let restored = dest2
        .storage
        .get_connection_profile(&host_web)
        .expect("get")
        .expect("exists");
    assert!(restored.jump_host_ids.is_empty());
}
