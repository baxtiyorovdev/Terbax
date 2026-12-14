//! Storage tests for Phase 10: command snippets and per-host connection profiles.

use std::sync::Arc;
use storage::{
    AuthenticationMethod, ConnectionProfile, ConnectionProfileRepository, EnvironmentVariable,
    ForwardingKind, ForwardingRule, HostId, HostRepository, InMemoryConnectionProfileRepository,
    InMemorySnippetRepository, LATEST_SCHEMA_VERSION, PreferredAuthentication, Snippet, SnippetId,
    SnippetQuery, SnippetRepository, SqliteStorage, SshHost, StorageError,
};
use tempfile::TempDir;

fn host(id: &str) -> SshHost {
    SshHost {
        id: HostId(id.to_owned()),
        name: id.to_owned(),
        hostname: format!("{id}.example"),
        port: 22,
        username: "ops".to_owned(),
        authentication_method: AuthenticationMethod::Password,
        key_id: None,
        group_id: None,
        notes: String::new(),
        tags: Vec::new(),
        favorite: false,
        last_connected_at: None,
        created_at: 1,
        updated_at: 1,
    }
}

fn snippet(id: &str, name: &str, command: &str, category: &str, tags: &[&str]) -> Snippet {
    Snippet {
        id: SnippetId(id.to_owned()),
        name: name.to_owned(),
        description: format!("{name} description"),
        command: command.to_owned(),
        category: category.to_owned(),
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    }
}

fn exercise_snippet_repository(repo: &dyn SnippetRepository) {
    repo.create_snippet(snippet(
        "s1",
        "Disk usage",
        "df -h",
        "Monitoring",
        &["disk", "ops", " ops "],
    ))
    .unwrap();
    repo.create_snippet(snippet(
        "s2",
        "Restart nginx",
        "sudo systemctl restart nginx",
        "Services",
        &["web"],
    ))
    .unwrap();
    repo.create_snippet(snippet(
        "s3",
        "apt upgrade",
        "sudo apt update &&\nsudo apt upgrade -y",
        "monitoring",
        &[],
    ))
    .unwrap();

    // Duplicate IDs are rejected; invalid snippets never persist.
    assert!(matches!(
        repo.create_snippet(snippet("s1", "dup", "ls", "", &[])),
        Err(StorageError::AlreadyExists { .. })
    ));
    assert!(matches!(
        repo.create_snippet(snippet("s9", "", "ls", "", &[])),
        Err(StorageError::InvalidRecord { .. })
    ));

    // Listing is sorted case-insensitively by name; tags normalized.
    let names: Vec<String> = repo
        .list_snippets()
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, vec!["apt upgrade", "Disk usage", "Restart nginx"]);
    let s1 = repo
        .get_snippet(&SnippetId("s1".to_owned()))
        .unwrap()
        .unwrap();
    assert_eq!(s1.tags, vec!["disk", "ops"]);
    // Multi-line commands round-trip exactly.
    let s3 = repo
        .get_snippet(&SnippetId("s3".to_owned()))
        .unwrap()
        .unwrap();
    assert_eq!(s3.command, "sudo apt update &&\nsudo apt upgrade -y");

    // Search: text across fields, category and tag filters (case-insensitive).
    let ids = |q: SnippetQuery| -> Vec<String> {
        repo.search_snippets(&q)
            .unwrap()
            .into_iter()
            .map(|s| s.id.0)
            .collect()
    };
    assert_eq!(ids(SnippetQuery::text("sudo")), vec!["s3", "s2"]);
    assert_eq!(ids(SnippetQuery::text("NGINX restart")), vec!["s2"]);
    assert_eq!(ids(SnippetQuery::text("ops")), vec!["s1"]);
    assert_eq!(
        ids(SnippetQuery {
            category: Some("MONITORING".to_owned()),
            ..SnippetQuery::default()
        }),
        vec!["s3", "s1"]
    );
    assert_eq!(
        ids(SnippetQuery {
            text: "df".to_owned(),
            tag: Some("Disk".to_owned()),
            ..SnippetQuery::default()
        }),
        vec!["s1"]
    );
    assert!(ids(SnippetQuery::text("docker")).is_empty());

    // Categories are distinct case-insensitively.
    assert_eq!(
        repo.list_snippet_categories().unwrap(),
        vec!["Monitoring", "Services"]
    );

    // Update replaces fields and tags.
    let mut edited = s1.clone();
    edited.name = "Disk usage (human)".to_owned();
    edited.tags = vec!["storage".to_owned()];
    edited.updated_at = 1_700_000_500;
    repo.update_snippet(edited).unwrap();
    let reloaded = repo
        .get_snippet(&SnippetId("s1".to_owned()))
        .unwrap()
        .unwrap();
    assert_eq!(reloaded.name, "Disk usage (human)");
    assert_eq!(reloaded.tags, vec!["storage"]);
    assert_eq!(reloaded.created_at, 1_700_000_000);
    assert_eq!(reloaded.updated_at, 1_700_000_500);
    assert!(matches!(
        repo.update_snippet(snippet("missing", "x", "ls", "", &[])),
        Err(StorageError::NotFound { .. })
    ));

    // Delete.
    repo.delete_snippet(&SnippetId("s2".to_owned())).unwrap();
    assert!(
        repo.get_snippet(&SnippetId("s2".to_owned()))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        repo.delete_snippet(&SnippetId("s2".to_owned())),
        Err(StorageError::NotFound { .. })
    ));
    assert_eq!(repo.list_snippets().unwrap().len(), 2);
}

#[test]
fn sqlite_snippet_repository_crud_search_and_tags() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    exercise_snippet_repository(&storage);
}

#[test]
fn in_memory_snippet_repository_matches_sqlite_semantics() {
    exercise_snippet_repository(&InMemorySnippetRepository::new());
}

fn full_profile(host_id: &str, jump: &str) -> ConnectionProfile {
    ConnectionProfile {
        host_id: HostId(host_id.to_owned()),
        connect_timeout_secs: Some(45),
        keepalive_interval_secs: Some(0),
        preferred_auth: PreferredAuthentication::Password,
        terminal_type: "screen-256color".to_owned(),
        environment: vec![
            EnvironmentVariable {
                name: "LANG".to_owned(),
                value: "C.UTF-8".to_owned(),
            },
            EnvironmentVariable {
                name: "EDITOR".to_owned(),
                value: "vim \"quoted\"".to_owned(),
            },
        ],
        compression: true,
        forwarding_rules: vec![
            ForwardingRule {
                id: "pg".to_owned(),
                label: "Postgres".to_owned(),
                kind: ForwardingKind::Local,
                bind_address: "127.0.0.1".to_owned(),
                bind_port: 15432,
                target_host: "db.internal".to_owned(),
                target_port: 5432,
                allow_non_loopback: false,
                auto_start: true,
            },
            ForwardingRule {
                id: "socks".to_owned(),
                label: String::new(),
                kind: ForwardingKind::Dynamic,
                bind_address: "localhost".to_owned(),
                bind_port: 1080,
                target_host: String::new(),
                target_port: 0,
                allow_non_loopback: false,
                auto_start: false,
            },
        ],
        jump_host_ids: vec![HostId(jump.to_owned())],
        proxy_command: None,
        updated_at: 0,
    }
}

#[test]
fn sqlite_connection_profiles_round_trip_persist_and_cascade() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("profiles.db");
    {
        let storage = SqliteStorage::open(&path).unwrap();
        storage.create_host(host("web")).unwrap();
        storage.create_host(host("bastion")).unwrap();

        assert!(
            storage
                .get_connection_profile(&HostId("web".to_owned()))
                .unwrap()
                .is_none()
        );
        let saved = storage
            .save_connection_profile(full_profile("web", "bastion"))
            .unwrap();
        assert!(saved.updated_at > 0);

        // Upsert replaces the previous profile.
        let mut changed = saved.clone();
        changed.connect_timeout_secs = None;
        changed.forwarding_rules.truncate(1);
        storage.save_connection_profile(changed).unwrap();

        // Profiles require an existing host.
        assert!(matches!(
            storage.save_connection_profile(ConnectionProfile::new(HostId("ghost".to_owned()))),
            Err(StorageError::NotFound { entity: "host", .. })
        ));
        // Invalid profiles are rejected before touching the database.
        let mut invalid = ConnectionProfile::new(HostId("web".to_owned()));
        invalid.connect_timeout_secs = Some(10_000);
        assert!(matches!(
            storage.save_connection_profile(invalid),
            Err(StorageError::InvalidRecord { .. })
        ));
    }

    // Reopen: everything persisted locally.
    let storage = Arc::new(SqliteStorage::open(&path).unwrap());
    let loaded = storage
        .get_connection_profile(&HostId("web".to_owned()))
        .unwrap()
        .unwrap();
    let mut expected = full_profile("web", "bastion");
    expected.connect_timeout_secs = None;
    expected.forwarding_rules.truncate(1);
    expected.updated_at = loaded.updated_at;
    assert_eq!(loaded, expected);
    assert_eq!(storage.list_connection_profiles().unwrap().len(), 1);

    // Deleting the host cascades to its profile.
    storage.delete_host(&HostId("web".to_owned())).unwrap();
    assert!(
        storage
            .get_connection_profile(&HostId("web".to_owned()))
            .unwrap()
            .is_none()
    );
    // Explicit delete is idempotent.
    storage
        .delete_connection_profile(&HostId("web".to_owned()))
        .unwrap();
    assert!(storage.verify_integrity().unwrap().ok);
}

#[test]
fn in_memory_connection_profiles_upsert_and_delete() {
    let repo = InMemoryConnectionProfileRepository::new();
    repo.save_connection_profile(full_profile("a", "j"))
        .unwrap();
    let mut p = full_profile("a", "j");
    p.compression = false;
    repo.save_connection_profile(p).unwrap();
    let loaded = repo
        .get_connection_profile(&HostId("a".to_owned()))
        .unwrap()
        .unwrap();
    assert!(!loaded.compression);
    assert_eq!(repo.list_connection_profiles().unwrap().len(), 1);
    repo.delete_connection_profile(&HostId("a".to_owned()))
        .unwrap();
    assert!(repo.list_connection_profiles().unwrap().is_empty());
}

#[test]
fn migration_v4_to_v5_preserves_hosts_and_adds_tables() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("upgrade.db");
    {
        let v4 = SqliteStorage::open_at_version(&path, 4).unwrap();
        v4.create_host(host("legacy")).unwrap();
    }
    let latest = SqliteStorage::open(&path).unwrap();
    assert_eq!(latest.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
    const { assert!(LATEST_SCHEMA_VERSION >= 5) };
    assert!(
        latest
            .get_host(&HostId("legacy".to_owned()))
            .unwrap()
            .is_some()
    );
    assert!(latest.list_snippets().unwrap().is_empty());
    latest
        .create_snippet(snippet("s", "uptime", "uptime", "", &[]))
        .unwrap();
    latest
        .save_connection_profile(ConnectionProfile::new(HostId("legacy".to_owned())))
        .unwrap();
    assert!(latest.verify_integrity().unwrap().ok);
}

#[test]
fn connection_profile_proxy_command_round_trip_validation_and_v5_upgrade() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("v5_upgrade.db");
    {
        let v5 = SqliteStorage::open_at_version(&path, 5).unwrap();
        assert_eq!(v5.schema_version().unwrap(), 5);
        v5.create_host(host("proxied")).unwrap();
        v5.create_host(host("bastion")).unwrap();
    }

    let latest = SqliteStorage::open(&path).unwrap();
    assert_eq!(latest.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
    const { assert!(LATEST_SCHEMA_VERSION >= 6) };

    // Valid proxy_command persists and round-trips.
    let mut profile = ConnectionProfile::new(HostId("proxied".to_owned()));
    profile.proxy_command = Some("cloudflared access ssh --hostname %h --port %p".to_owned());
    assert!(!profile.is_default());
    latest.save_connection_profile(profile).unwrap();

    let loaded = latest
        .get_connection_profile(&HostId("proxied".to_owned()))
        .unwrap()
        .unwrap();
    assert_eq!(
        loaded.proxy_command.as_deref(),
        Some("cloudflared access ssh --hostname %h --port %p")
    );

    // Invalid token and jump-host combination are rejected.
    let mut bad_token = ConnectionProfile::new(HostId("proxied".to_owned()));
    bad_token.proxy_command = Some("nc %z %p".to_owned());
    assert!(latest.save_connection_profile(bad_token).is_err());

    let mut conflict = ConnectionProfile::new(HostId("proxied".to_owned()));
    conflict.proxy_command = Some("nc %h %p".to_owned());
    conflict.jump_host_ids = vec![HostId("bastion".to_owned())];
    assert!(latest.save_connection_profile(conflict).is_err());

    assert!(latest.verify_integrity().unwrap().ok);
}
