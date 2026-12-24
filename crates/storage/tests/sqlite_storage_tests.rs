use std::fs;
use std::sync::Arc;
use storage::{
    AppSettings, AsyncStorage, AuthenticationMethod, GroupId, GroupRepository, HostId, HostQuery,
    HostRepository, HostSort, HostSortField, KeyId, KeyMetadataRepository, KnownHostRecord,
    KnownHostsRepository, LATEST_SCHEMA_VERSION, SettingsRepository, SortDirection, SqliteStorage,
    SshGroup, SshHost, SshKeyMetadata, SshKeyType, StorageError, ThemePreference,
};
use tempfile::TempDir;

fn sample_group(id: &str, name: &str) -> SshGroup {
    SshGroup {
        id: GroupId(id.to_owned()),
        name: name.to_owned(),
        description: format!("{name} infrastructure"),
        created_at: 1_700_000_000,
    }
}

fn sample_key(id: &str, name: &str, fp: &str) -> SshKeyMetadata {
    SshKeyMetadata {
        id: KeyId(id.to_owned()),
        name: name.to_owned(),
        key_type: SshKeyType::Ed25519,
        fingerprint: fp.to_owned(),
        public_key: format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{id} {name}@terbax"),
        comment: format!("{name}@terbax"),
        key_bits: 256,
        has_private_key: true,
        passphrase_protected: false,
        created_at: 1_700_000_010,
    }
}

fn sample_host(
    id: &str,
    name: &str,
    hostname: &str,
    port: u16,
    group_id: Option<&str>,
    key_id: Option<&str>,
) -> SshHost {
    SshHost {
        id: HostId(id.to_owned()),
        name: name.to_owned(),
        hostname: hostname.to_owned(),
        port,
        username: "ops".to_owned(),
        authentication_method: AuthenticationMethod::PublicKey,
        key_id: key_id.map(|k| KeyId(k.to_owned())),
        group_id: group_id.map(|g| GroupId(g.to_owned())),
        notes: format!("Notes for {name}"),
        tags: vec!["linux".to_owned(), "ssh".to_owned()],
        favorite: false,
        last_connected_at: None,
        created_at: 1_700_000_100,
        updated_at: 1_700_000_100,
    }
}

// ============================================================================
// CRUD Tests
// ============================================================================

#[test]
fn host_group_key_and_settings_crud_roundtrip() {
    let db = SqliteStorage::open_in_memory().expect("in-memory db opens");

    // Group CRUD
    let group = db
        .create_group(sample_group("grp-1", "Production"))
        .expect("create group");
    assert_eq!(
        db.get_group(&group.id).expect("get group"),
        Some(group.clone())
    );

    let mut updated_group = group.clone();
    updated_group.description = "Primary production servers".to_owned();
    db.update_group(updated_group.clone())
        .expect("update group");
    assert_eq!(
        db.get_group(&group.id).expect("get updated group"),
        Some(updated_group)
    );

    // Key Metadata CRUD
    let key = db
        .create_key(sample_key("key-1", "Ops Key", "SHA256:fp-ops-1"))
        .expect("create key");
    assert_eq!(db.get_key(&key.id).expect("get key"), Some(key.clone()));

    let mut updated_key = key.clone();
    updated_key.name = "Ops Primary Key".to_owned();
    db.update_key(updated_key.clone()).expect("update key");
    assert_eq!(
        db.get_key(&key.id).expect("get updated key"),
        Some(updated_key)
    );

    // Host CRUD
    let host = db
        .create_host(sample_host(
            "host-1",
            "API Gateway",
            "api.prod.internal",
            2222,
            Some("grp-1"),
            Some("key-1"),
        ))
        .expect("create host");
    assert_eq!(db.get_host(&host.id).expect("get host"), Some(host.clone()));

    let mut updated_host = host.clone();
    updated_host.name = "API Gateway Primary".to_owned();
    updated_host.port = 2200;
    updated_host.tags = vec!["prod".to_owned(), "edge".to_owned()];
    updated_host.updated_at = 1_700_000_500;
    let saved = db.update_host(updated_host.clone()).expect("update host");
    assert_eq!(saved.tags, vec!["edge".to_owned(), "prod".to_owned()]);
    assert_eq!(
        db.get_host(&host.id).expect("get updated host"),
        Some(saved)
    );

    // Settings CRUD
    let defaults = db.load_settings().expect("load default settings");
    assert_eq!(defaults, AppSettings::default());

    let custom = AppSettings {
        theme: ThemePreference::Light,
        terminal_font: "Fira Code".to_owned(),
        terminal_font_size: 15,
        scrollback_limit: 50_000,
        default_port: 2222,
        default_connection_timeout: 25,
        keepalive_interval_secs: 60,
        confirm_before_close: false,
        copy_on_select: true,
        bell_enabled: true,
        auto_reconnect: false,
        shortcuts: [("search".to_owned(), "F3".to_owned())].into(),
    };
    db.save_settings(&custom).expect("save settings");
    assert_eq!(db.load_settings().expect("reload settings"), custom);
    assert_eq!(
        db.reset_settings().expect("reset settings"),
        AppSettings::default()
    );

    // Known hosts CRUD
    let kh = KnownHostRecord {
        host_pattern: "[api.prod.internal]:2200".to_owned(),
        algorithm: "ssh-ed25519".to_owned(),
        fingerprint: "SHA256:hostkey123".to_owned(),
    };
    db.trust_host(kh.clone()).expect("trust host");
    assert_eq!(db.list_known_hosts().expect("list known hosts"), vec![kh]);
    db.remove_host("[api.prod.internal]:2200")
        .expect("remove known host");
    assert!(db.list_known_hosts().expect("empty known hosts").is_empty());

    // Delete host, key, group
    db.delete_host(&host.id).expect("delete host");
    assert_eq!(db.get_host(&host.id).expect("deleted host"), None);

    db.delete_key(&key.id).expect("delete key");
    assert_eq!(db.get_key(&key.id).expect("deleted key"), None);

    db.delete_group(&group.id).expect("delete group");
    assert_eq!(db.get_group(&group.id).expect("deleted group"), None);

    let report = db.verify_integrity().expect("integrity check passes");
    assert!(report.ok);
    assert_eq!(report.schema_version, LATEST_SCHEMA_VERSION);
}

// ============================================================================
// Search and Sorting Tests
// ============================================================================

#[test]
fn search_filter_and_sort_hosts() {
    let db = SqliteStorage::open_in_memory().expect("in-memory db opens");
    db.create_group(sample_group("grp-eu", "Europe"))
        .expect("group eu");
    db.create_group(sample_group("grp-us", "US"))
        .expect("group us");

    let mut h1 = sample_host(
        "h1",
        "Alpha Web",
        "web1.eu.example",
        22,
        Some("grp-eu"),
        None,
    );
    h1.tags = vec!["web".to_owned(), "prod".to_owned()];
    h1.created_at = 100;
    h1.updated_at = 300;
    db.create_host(h1).expect("h1");

    let mut h2 = sample_host(
        "h2",
        "Charlie DB",
        "db1.us.example",
        2222,
        Some("grp-us"),
        None,
    );
    h2.username = "postgres".to_owned();
    h2.notes = "Replica cluster node".to_owned();
    h2.tags = vec!["database".to_owned(), "prod".to_owned()];
    h2.created_at = 200;
    h2.updated_at = 150;
    db.create_host(h2).expect("h2");

    let mut h3 = sample_host(
        "h3",
        "Bravo Bastion",
        "bastion.eu.example",
        2200,
        Some("grp-eu"),
        None,
    );
    h3.tags = vec!["bastion".to_owned()];
    h3.created_at = 300;
    h3.updated_at = 400;
    db.create_host(h3).expect("h3");

    // Sort by name ascending / descending
    let by_name_asc = db
        .list_hosts(HostSort::new(HostSortField::Name, SortDirection::Ascending))
        .expect("sort name asc");
    assert_eq!(
        by_name_asc
            .iter()
            .map(|h| h.name.as_str())
            .collect::<Vec<_>>(),
        vec!["Alpha Web", "Bravo Bastion", "Charlie DB"]
    );

    let by_port_desc = db
        .list_hosts(HostSort::new(
            HostSortField::Port,
            SortDirection::Descending,
        ))
        .expect("sort port desc");
    assert_eq!(
        by_port_desc.iter().map(|h| h.port).collect::<Vec<_>>(),
        vec![2222, 2200, 22]
    );

    let by_updated_desc = db
        .list_hosts(HostSort::new(
            HostSortField::UpdatedAt,
            SortDirection::Descending,
        ))
        .expect("sort updated desc");
    assert_eq!(
        by_updated_desc
            .iter()
            .map(|h| h.id.0.as_str())
            .collect::<Vec<_>>(),
        vec!["h3", "h1", "h2"]
    );

    // Search by notes
    let by_notes = db
        .search_hosts(&HostQuery {
            search: Some("replica".to_owned()),
            ..HostQuery::default()
        })
        .expect("search notes");
    assert_eq!(by_notes.len(), 1);
    assert_eq!(by_notes[0].id.0, "h2");

    // Search by tag + group
    let by_group_and_tag = db
        .search_hosts(&HostQuery {
            search: None,
            group_id: Some(GroupId("grp-eu".to_owned())),
            tag: Some("PROD".to_owned()),
            sort: HostSort::default(),
            ..HostQuery::default()
        })
        .expect("search group+tag");
    assert_eq!(by_group_and_tag.len(), 1);
    assert_eq!(by_group_and_tag[0].id.0, "h1");

    // Favorite & LastConnected filtering and sorting
    let fav = db
        .set_host_favorite(&HostId("h2".to_owned()), true)
        .expect("set favorite");
    assert!(fav.favorite);
    let fav_only = db
        .search_hosts(&HostQuery {
            favorite_only: true,
            ..HostQuery::default()
        })
        .expect("favorite filter");
    assert_eq!(fav_only.len(), 1);
    assert_eq!(fav_only[0].id.0, "h2");

    db.record_host_connected(&HostId("h1".to_owned()), 1_700_005_000)
        .expect("record h1 connected");
    db.record_host_connected(&HostId("h3".to_owned()), 1_700_009_000)
        .expect("record h3 connected");
    let by_recent = db
        .list_hosts(HostSort::new(
            HostSortField::LastConnected,
            SortDirection::Descending,
        ))
        .expect("sort by last connected");
    assert_eq!(
        by_recent
            .iter()
            .map(|h| h.id.0.as_str())
            .collect::<Vec<_>>(),
        vec!["h3", "h1", "h2"]
    );

    // Parameterized SQL protects against SQL injection payloads
    let injection_attempt = db
        .search_hosts(&HostQuery {
            search: Some("' OR 1=1; DROP TABLE hosts; --".to_owned()),
            ..HostQuery::default()
        })
        .expect("parameterized query must not execute injected SQL");
    assert!(injection_attempt.is_empty());
    assert_eq!(
        db.list_hosts(HostSort::default())
            .expect("hosts intact")
            .len(),
        3
    );
}

// ============================================================================
// Group Assignment & Moving Tests
// ============================================================================

#[test]
fn group_assignment_move_and_group_deletion_unassigns_hosts() {
    let db = SqliteStorage::open_in_memory().expect("in-memory db opens");
    let g_a = db
        .create_group(sample_group("grp-a", "Alpha"))
        .expect("grp-a");
    let g_b = db
        .create_group(sample_group("grp-b", "Beta"))
        .expect("grp-b");

    let h1 = db
        .create_host(sample_host("h1", "Node 1", "n1.local", 22, None, None))
        .expect("h1");
    let h2 = db
        .create_host(sample_host(
            "h2",
            "Node 2",
            "n2.local",
            22,
            Some("grp-a"),
            None,
        ))
        .expect("h2");

    // Assign h1 to grp-a
    let assigned = db
        .assign_host_to_group(&h1.id, Some(&g_a.id))
        .expect("assign h1");
    assert_eq!(assigned.group_id, Some(g_a.id.clone()));
    assert_eq!(
        db.list_hosts_in_group(&g_a.id, HostSort::default())
            .expect("list grp-a")
            .len(),
        2
    );

    // Move all hosts from grp-a to grp-b
    let moved = db
        .move_hosts_between_groups(&g_a.id, Some(&g_b.id))
        .expect("move grp-a -> grp-b");
    assert_eq!(moved, 2);
    assert!(
        db.list_hosts_in_group(&g_a.id, HostSort::default())
            .expect("grp-a now empty")
            .is_empty()
    );
    assert_eq!(
        db.list_hosts_in_group(&g_b.id, HostSort::default())
            .expect("grp-b has 2")
            .len(),
        2
    );

    // Deleting grp-b sets hosts' group_id to None (ON DELETE SET NULL)
    db.delete_group(&g_b.id).expect("delete grp-b");
    assert_eq!(
        db.get_host(&h1.id)
            .expect("get h1")
            .expect("h1 exists")
            .group_id,
        None
    );
    assert_eq!(
        db.get_host(&h2.id)
            .expect("get h2")
            .expect("h2 exists")
            .group_id,
        None
    );
}

// ============================================================================
// Migration Tests
// ============================================================================

#[test]
fn migrations_upgrade_from_v1_to_latest_and_are_idempotent() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("migrate.db");

    // Open at schema v1 and insert a legacy v1 host row (before v4 favorite/last_connected_at columns).
    {
        let v1 = SqliteStorage::open_at_version(&db_path, 1).expect("open at v1");
        assert_eq!(v1.schema_version().expect("v1 schema"), 1);
        drop(v1);

        let conn = rusqlite::Connection::open(&db_path).expect("raw v1 conn");
        conn.execute(
            r#"
            INSERT INTO hosts (
                id, name, hostname, port, username, authentication_method,
                key_id, group_id, notes, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, '', 1700000100, 1700000100)
            "#,
            rusqlite::params![
                "h1",
                "Legacy Host",
                "legacy.local",
                22_i64,
                "ops",
                "public_key"
            ],
        )
        .expect("insert legacy v1 host");
    }

    // Reopen at latest schema: migrates v1 -> latest, preserves host with default favorite/last_connected_at, seeds default settings.
    {
        let latest = SqliteStorage::open(&db_path).expect("upgrade to latest");
        assert_eq!(
            latest.schema_version().expect("latest schema"),
            LATEST_SCHEMA_VERSION
        );
        let preserved = latest
            .get_host(&HostId("h1".to_owned()))
            .expect("host preserved")
            .expect("h1 exists");
        assert_eq!(preserved.name, "Legacy Host");
        assert!(!preserved.favorite);
        assert_eq!(preserved.last_connected_at, None);
        assert_eq!(
            latest.load_settings().expect("seeded settings"),
            AppSettings::default()
        );
        assert!(latest.verify_integrity().expect("integrity ok").ok);
    }

    // Reopening again is idempotent.
    let reopened = SqliteStorage::open(&db_path).expect("idempotent reopen");
    assert_eq!(
        reopened.schema_version().expect("still latest"),
        LATEST_SCHEMA_VERSION
    );
}

// ============================================================================
// Invalid Records & Security Invariant Tests
// ============================================================================

#[test]
fn invalid_records_and_private_key_storage_are_rejected() {
    let db = SqliteStorage::open_in_memory().expect("in-memory db opens");

    // Empty host name
    let mut bad_host = sample_host("h1", "   ", "example.com", 22, None, None);
    assert!(matches!(
        db.create_host(bad_host.clone()),
        Err(StorageError::InvalidRecord { field: "name", .. })
    ));

    // Port 0
    bad_host.name = "Valid".to_owned();
    bad_host.port = 0;
    assert!(matches!(
        db.create_host(bad_host.clone()),
        Err(StorageError::InvalidRecord { field: "port", .. })
    ));

    // Whitespace in hostname
    bad_host.port = 22;
    bad_host.hostname = "bad host.com".to_owned();
    assert!(matches!(
        db.create_host(bad_host.clone()),
        Err(StorageError::InvalidRecord {
            field: "hostname",
            ..
        })
    ));

    // Foreign key violation (non-existent group_id)
    bad_host.hostname = "good.example.com".to_owned();
    bad_host.group_id = Some(GroupId("does-not-exist".to_owned()));
    assert!(matches!(
        db.create_host(bad_host),
        Err(StorageError::ForeignKeyViolation(_))
    ));

    // Duplicate group name
    db.create_group(sample_group("g1", "Core")).expect("g1");
    assert!(matches!(
        db.create_group(sample_group("g2", "Core")),
        Err(StorageError::AlreadyExists {
            entity: "group",
            ..
        })
    ));

    // Private key material MUST be rejected in SshKeyMetadata
    let private_key_attempt = SshKeyMetadata {
        id: KeyId("bad-key".to_owned()),
        name: "Leaked Private Key".to_owned(),
        key_type: SshKeyType::Ed25519,
        fingerprint: "SHA256:leaked".to_owned(),
        public_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=".to_owned(),
        comment: String::new(),
        key_bits: 256,
        has_private_key: true,
        passphrase_protected: false,
        created_at: 1_700_000_000,
    };
    assert!(matches!(
        db.create_key(private_key_attempt),
        Err(StorageError::InvalidRecord {
            field: "public_key",
            ..
        })
    ));

    // Invalid settings
    let bad_settings = AppSettings {
        terminal_font_size: 2,
        ..AppSettings::default()
    };
    assert!(matches!(
        db.save_settings(&bad_settings),
        Err(StorageError::InvalidRecord {
            field: "terminal_font_size",
            ..
        })
    ));
}

// ============================================================================
// Database Reopening, Corruption, and Unavailability Tests
// ============================================================================

#[test]
fn database_reopening_persists_all_entities() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("nested").join("terbax.db");

    {
        let db = SqliteStorage::open(&db_path).expect("open fresh db");
        db.create_group(sample_group("g1", "Cloud")).expect("g1");
        db.create_key(sample_key("k1", "Deploy Key", "SHA256:deploy1"))
            .expect("k1");
        db.create_host(sample_host(
            "h1",
            "Worker 1",
            "worker1.cloud.internal",
            22,
            Some("g1"),
            Some("k1"),
        ))
        .expect("h1");
        let settings = AppSettings {
            terminal_font: "JetBrains Mono NL".to_owned(),
            default_connection_timeout: 30,
            ..AppSettings::default()
        };
        db.save_settings(&settings).expect("save settings");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&db_path), 0o600);
        // Databases created by older versions are fixed when opened.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(SqliteStorage::open(&db_path).unwrap());
        assert_eq!(mode(&db_path), 0o600);
    }

    // Reopen from disk and verify everything persisted.
    let reopened = SqliteStorage::open(&db_path).expect("reopen db");
    assert_eq!(reopened.list_groups().expect("groups").len(), 1);
    assert_eq!(reopened.list_keys().expect("keys").len(), 1);
    let host = reopened
        .get_host(&HostId("h1".to_owned()))
        .expect("get h1")
        .expect("h1 present");
    assert_eq!(host.tags, vec!["linux".to_owned(), "ssh".to_owned()]);
    assert_eq!(
        reopened.load_settings().expect("settings").terminal_font,
        "JetBrains Mono NL"
    );
    assert!(reopened.verify_integrity().expect("integrity ok").ok);
}

#[test]
fn corrupted_and_unavailable_database_files_return_typed_errors() {
    let dir = TempDir::new().expect("tempdir");

    // 1. Corrupted file (random non-SQLite bytes)
    let corrupt_path = dir.path().join("corrupt.db");
    fs::write(
        &corrupt_path,
        b"this is definitely not a valid sqlite database header!",
    )
    .expect("write corrupt file");
    let corrupt_err = SqliteStorage::open(&corrupt_path).expect_err("must fail on corrupt db");
    assert!(
        matches!(corrupt_err, StorageError::CorruptedDatabase(_)),
        "expected CorruptedDatabase, got {corrupt_err:?}"
    );

    // 2. Unavailable path (target path is an existing directory)
    let dir_err = SqliteStorage::open(dir.path()).expect_err("must fail when path is directory");
    assert!(
        matches!(dir_err, StorageError::DatabaseUnavailable(_)),
        "expected DatabaseUnavailable, got {dir_err:?}"
    );

    // 3. Unavailable path (parent is a regular file, not a directory)
    let blocker = dir.path().join("not_a_dir");
    fs::write(&blocker, b"file").expect("write blocker");
    let nested_under_file = blocker.join("terbax.db");
    let parent_err =
        SqliteStorage::open(&nested_under_file).expect_err("must fail when parent is file");
    assert!(
        matches!(parent_err, StorageError::DatabaseUnavailable(_)),
        "expected DatabaseUnavailable, got {parent_err:?}"
    );
}

// ============================================================================
// Transaction Rollback Tests
// ============================================================================

#[test]
fn transaction_rollback_reverts_all_prior_writes_on_error() {
    let db = SqliteStorage::open_in_memory().expect("in-memory db opens");

    let tx_result: Result<(), StorageError> = db.with_transaction(|tx| {
        tx.create_group(sample_group("grp-tx", "Transactional"))?;
        tx.create_host(sample_host(
            "host-tx",
            "Valid Host",
            "valid.local",
            22,
            Some("grp-tx"),
            None,
        ))?;
        // Trigger a failure partway through the transaction (foreign key violation)
        tx.create_host(sample_host(
            "host-fail",
            "Broken Host",
            "broken.local",
            22,
            Some("non-existent-group"),
            None,
        ))?;
        Ok(())
    });

    assert!(matches!(
        tx_result,
        Err(StorageError::ForeignKeyViolation(_))
    ));

    // Neither the group nor the first valid host should exist after rollback.
    assert!(db.list_groups().expect("groups").is_empty());
    assert!(
        db.list_hosts(HostSort::default())
            .expect("hosts")
            .is_empty()
    );
    assert!(db.verify_integrity().expect("integrity ok").ok);
}

// ============================================================================
// Async Non-Blocking Storage Tests (Tokio)
// ============================================================================

#[tokio::test]
async fn async_storage_executes_operations_without_blocking() {
    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("in-memory db opens"));
    let async_db = AsyncStorage::new(sqlite);

    let grp = async_db
        .create_group(sample_group("g-async", "Async Group"))
        .await
        .expect("async create group");
    let host = async_db
        .create_host(sample_host(
            "h-async",
            "Async Host",
            "async.example.internal",
            22,
            Some(&grp.id.0),
            None,
        ))
        .await
        .expect("async create host");

    let fetched = async_db
        .get_host(host.id.clone())
        .await
        .expect("async get host");
    assert_eq!(fetched, Some(host));

    let report = async_db
        .check_integrity()
        .await
        .expect("async integrity check");
    assert!(report.ok);
}
