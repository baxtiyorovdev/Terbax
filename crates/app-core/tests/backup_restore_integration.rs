//! Phase 9 — Backup & Restore through `AppController` with real SQLite + secure storage.

use app_core::{AppController, AppError, AppServices};
use backup::{
    BackupError, BackupPassword, ConflictResolution, ExportOptions, KdfParams,
    PrivateKeyExportConfirmation, RestoreSelection,
};
use crypto::SecretBytes;
use platform::{AppDirectories, InMemorySecretStore, PlatformContext, PlatformKind};
use ssh_keys::{GenerateKeyRequest, KeyAlgorithm};
use std::path::PathBuf;
use std::sync::Arc;
use storage::{
    AuthenticationMethod, GroupId, HostId, HostSort, KeyId, SqliteStorage, SshGroup, SshHost,
};

fn controller() -> AppController {
    let platform = PlatformContext::new(
        PlatformKind::DesktopLinux,
        AppDirectories {
            config_dir: PathBuf::from("/tmp/terbax-p9/config"),
            data_dir: PathBuf::from("/tmp/terbax-p9/data"),
            cache_dir: PathBuf::from("/tmp/terbax-p9/cache"),
        },
    );
    let storage = Arc::new(SqliteStorage::open_in_memory().expect("db"));
    AppController::new(AppServices::with_sqlite_and_keys(
        platform,
        storage,
        Arc::new(InMemorySecretStore::new()),
        None,
    ))
}

fn secret(s: &str) -> SecretBytes {
    SecretBytes::from_string(s.to_owned())
}

#[test]
fn controller_exports_and_restores_encrypted_backup_between_devices() {
    let laptop = controller();
    assert!(laptop.has_backup_service());
    let key = laptop
        .generate_ssh_key(GenerateKeyRequest {
            label: "laptop key".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: String::new(),
            passphrase: None,
        })
        .expect("key");
    laptop
        .create_group(SshGroup {
            id: GroupId("grp-1".to_owned()),
            name: "Prod".to_owned(),
            description: String::new(),
            created_at: 1,
        })
        .expect("group");
    laptop
        .create_host(SshHost {
            id: HostId("host-1".to_owned()),
            name: "api".to_owned(),
            hostname: "api.example.com".to_owned(),
            port: 2222,
            username: "root".to_owned(),
            authentication_method: AuthenticationMethod::PublicKey,
            key_id: Some(KeyId(key.id.0.clone())),
            group_id: Some(GroupId("grp-1".to_owned())),
            notes: String::new(),
            tags: vec!["api".to_owned()],
            favorite: false,
            last_connected_at: None,
            created_at: 1,
            updated_at: 1,
        })
        .expect("host");

    let password =
        BackupPassword::new(secret("transfer-pass"), &secret("transfer-pass")).expect("password");
    let exported = laptop
        .export_backup(
            &ExportOptions::full()
                .with_private_keys(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
                .encrypted(password)
                .with_kdf_params(KdfParams::fast_for_tests()),
        )
        .expect("export");

    let desktop = controller();
    let info = desktop.inspect_backup(&exported.bytes).expect("inspect");
    assert!(info.encrypted);
    assert!(matches!(
        desktop.open_backup(&exported.bytes, Some(&secret("nope-nope"))),
        Err(AppError::Backup(BackupError::WrongPassword))
    ));
    let archive = desktop
        .open_backup(&exported.bytes, Some(&secret("transfer-pass")))
        .expect("open");
    let preview = desktop.preview_backup(&archive).expect("preview");
    assert_eq!(preview.hosts.len(), 1);
    assert_eq!(preview.conflict_count(), 0);
    assert_eq!(preview.hosts[0].group_name.as_deref(), Some("Prod"));
    assert_eq!(preview.hosts[0].key_name.as_deref(), Some("laptop key"));

    let report = desktop
        .restore_backup(&archive, &RestoreSelection::all(&archive))
        .expect("restore");
    assert_eq!(report.hosts_created, 1);
    assert_eq!(report.private_keys_restored, 1);

    let hosts = desktop.list_hosts(HostSort::default()).expect("hosts");
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].port, 2222);
    let keys = desktop.list_keys().expect("keys");
    assert_eq!(keys.len(), 1);
    assert!(keys[0].has_private_key);
    assert_eq!(keys[0].fingerprint, key.fingerprint);

    // Re-importing the same backup is a no-op; overwrites still need confirmation.
    let mut selection = RestoreSelection::all(&archive);
    let report = desktop.restore_backup(&archive, &selection).expect("again");
    assert_eq!(report.hosts_created, 0);
    selection.default_resolution = ConflictResolution::KeepBoth;
    let report = desktop.restore_backup(&archive, &selection);
    assert!(
        matches!(
            report,
            Err(AppError::Backup(BackupError::InvalidResolution(_)))
        ),
        "the same key cannot be duplicated: {report:?}"
    );
}

#[test]
fn in_memory_services_report_backup_unavailable() {
    let platform = PlatformContext::new(
        PlatformKind::DesktopLinux,
        AppDirectories {
            config_dir: PathBuf::from("/tmp/terbax-p9b/config"),
            data_dir: PathBuf::from("/tmp/terbax-p9b/data"),
            cache_dir: PathBuf::from("/tmp/terbax-p9b/cache"),
        },
    );
    let ctrl = AppController::new(AppServices::in_memory(platform));
    assert!(!ctrl.has_backup_service());
    assert!(matches!(
        ctrl.export_backup(&ExportOptions::full()),
        Err(AppError::ServiceUnavailable(_))
    ));
}
