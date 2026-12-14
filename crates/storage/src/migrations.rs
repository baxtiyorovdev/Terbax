//! Versioned, transactional SQLite schema migrations.

use crate::{AppSettings, StorageError, now_unix_timestamp};
use rusqlite::{Connection, OptionalExtension, params};

/// Latest schema version supported by this build of `storage`.
pub const LATEST_SCHEMA_VERSION: u32 = 6;

/// A single forward SQLite schema migration.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Monotonically increasing schema version number (starting at 1).
    pub version: u32,
    /// Human-readable migration name recorded in `schema_migrations`.
    pub name: &'static str,
    /// SQL statements executed atomically inside a transaction.
    pub sql: &'static str,
}

/// Ordered list of all schema migrations.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "001_initial_schema",
        sql: r#"
            CREATE TABLE IF NOT EXISTS groups (
                id          TEXT PRIMARY KEY NOT NULL,
                name        TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                created_at  INTEGER NOT NULL CHECK(created_at >= 0)
            );

            CREATE TABLE IF NOT EXISTS ssh_keys (
                id          TEXT PRIMARY KEY NOT NULL,
                name        TEXT NOT NULL,
                key_type    TEXT NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                public_key  TEXT NOT NULL,
                created_at  INTEGER NOT NULL CHECK(created_at >= 0)
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id                    TEXT PRIMARY KEY NOT NULL,
                name                  TEXT NOT NULL,
                hostname              TEXT NOT NULL,
                port                  INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
                username              TEXT NOT NULL,
                authentication_method TEXT NOT NULL,
                key_id                TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
                group_id              TEXT REFERENCES groups(id) ON DELETE SET NULL,
                notes                 TEXT NOT NULL DEFAULT '',
                created_at            INTEGER NOT NULL CHECK(created_at >= 0),
                updated_at            INTEGER NOT NULL CHECK(updated_at >= 0)
            );

            CREATE TABLE IF NOT EXISTS host_tags (
                host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                tag     TEXT NOT NULL,
                PRIMARY KEY (host_id, tag)
            );

            CREATE TABLE IF NOT EXISTS settings (
                key        TEXT PRIMARY KEY NOT NULL,
                value      TEXT NOT NULL,
                updated_at INTEGER NOT NULL CHECK(updated_at >= 0)
            );

            CREATE TABLE IF NOT EXISTS known_hosts (
                host_pattern TEXT NOT NULL,
                algorithm    TEXT NOT NULL,
                fingerprint  TEXT NOT NULL,
                PRIMARY KEY (host_pattern, algorithm)
            );

            CREATE INDEX IF NOT EXISTS idx_hosts_name ON hosts(name COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_hosts_hostname ON hosts(hostname COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_hosts_group_id ON hosts(group_id);
            CREATE INDEX IF NOT EXISTS idx_hosts_key_id ON hosts(key_id);
            CREATE INDEX IF NOT EXISTS idx_hosts_updated_at ON hosts(updated_at);
            CREATE INDEX IF NOT EXISTS idx_host_tags_tag ON host_tags(tag COLLATE NOCASE);
        "#,
    },
    Migration {
        version: 2,
        name: "002_seed_default_settings",
        sql: r#"
            CREATE INDEX IF NOT EXISTS idx_ssh_keys_name ON ssh_keys(name COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_groups_name ON groups(name COLLATE NOCASE);
        "#,
    },
    Migration {
        version: 3,
        name: "003_ssh_key_metadata_fields",
        sql: r#"
            ALTER TABLE ssh_keys ADD COLUMN comment TEXT NOT NULL DEFAULT '';
            ALTER TABLE ssh_keys ADD COLUMN key_bits INTEGER NOT NULL DEFAULT 0 CHECK(key_bits >= 0);
            ALTER TABLE ssh_keys ADD COLUMN has_private_key INTEGER NOT NULL DEFAULT 1 CHECK(has_private_key IN (0, 1));
            ALTER TABLE ssh_keys ADD COLUMN passphrase_protected INTEGER NOT NULL DEFAULT 0 CHECK(passphrase_protected IN (0, 1));
        "#,
    },
    Migration {
        version: 4,
        name: "004_host_favorite_and_last_connected",
        sql: r#"
            ALTER TABLE hosts ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0 CHECK(favorite IN (0, 1));
            ALTER TABLE hosts ADD COLUMN last_connected_at INTEGER CHECK(last_connected_at IS NULL OR last_connected_at >= 0);
            CREATE INDEX IF NOT EXISTS idx_hosts_favorite ON hosts(favorite);
            CREATE INDEX IF NOT EXISTS idx_hosts_last_connected_at ON hosts(last_connected_at);
        "#,
    },
    Migration {
        version: 5,
        name: "005_snippets_and_connection_profiles",
        sql: r#"
            CREATE TABLE IF NOT EXISTS snippets (
                id          TEXT PRIMARY KEY NOT NULL,
                name        TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                command     TEXT NOT NULL,
                category    TEXT NOT NULL DEFAULT '',
                created_at  INTEGER NOT NULL CHECK(created_at >= 0),
                updated_at  INTEGER NOT NULL CHECK(updated_at >= 0)
            );

            CREATE TABLE IF NOT EXISTS snippet_tags (
                snippet_id TEXT NOT NULL REFERENCES snippets(id) ON DELETE CASCADE,
                tag        TEXT NOT NULL,
                PRIMARY KEY (snippet_id, tag)
            );

            CREATE INDEX IF NOT EXISTS idx_snippets_name ON snippets(name COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_snippets_category ON snippets(category COLLATE NOCASE);
            CREATE INDEX IF NOT EXISTS idx_snippet_tags_tag ON snippet_tags(tag COLLATE NOCASE);

            CREATE TABLE IF NOT EXISTS connection_profiles (
                host_id                 TEXT PRIMARY KEY NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                connect_timeout_secs    INTEGER CHECK(connect_timeout_secs IS NULL OR connect_timeout_secs BETWEEN 1 AND 300),
                keepalive_interval_secs INTEGER CHECK(keepalive_interval_secs IS NULL OR keepalive_interval_secs BETWEEN 0 AND 3600),
                preferred_auth          TEXT NOT NULL DEFAULT 'host_default',
                terminal_type           TEXT NOT NULL DEFAULT 'xterm-256color',
                compression             INTEGER NOT NULL DEFAULT 0 CHECK(compression IN (0, 1)),
                environment_json        TEXT NOT NULL DEFAULT '[]',
                forwarding_rules_json   TEXT NOT NULL DEFAULT '[]',
                jump_host_ids_json      TEXT NOT NULL DEFAULT '[]',
                updated_at              INTEGER NOT NULL CHECK(updated_at >= 0)
            );
        "#,
    },
    Migration {
        version: 6,
        name: "006_connection_profile_proxy_command",
        sql: r#"
            ALTER TABLE connection_profiles ADD COLUMN proxy_command TEXT;
        "#,
    },
];

/// Ensures the `schema_migrations` tracking table exists.
fn ensure_migrations_table(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY NOT NULL,
            name       TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );
        "#,
    )
    .map_err(|err| StorageError::MigrationFailed {
        version: 0,
        reason: err.to_string(),
    })
}

/// Returns the highest applied schema version (`0` if no migrations have been applied).
pub fn current_schema_version(conn: &Connection) -> Result<u32, StorageError> {
    ensure_migrations_table(conn)?;
    let version: Option<i64> = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|err| StorageError::Backend(err.to_string()))?
        .flatten();

    match version {
        None => Ok(0),
        Some(v) => u32::try_from(v).map_err(|_| {
            StorageError::CorruptedDatabase(format!("negative or out-of-range schema version: {v}"))
        }),
    }
}

/// Applies all pending migrations up to [`LATEST_SCHEMA_VERSION`] in order.
///
/// Each migration executes inside its own SQLite transaction so any failure rolls back cleanly.
pub fn run_migrations(conn: &mut Connection) -> Result<u32, StorageError> {
    run_migrations_to(conn, LATEST_SCHEMA_VERSION)
}

/// Applies all pending migrations up to `target_version`.
pub fn run_migrations_to(conn: &mut Connection, target_version: u32) -> Result<u32, StorageError> {
    let mut current = current_schema_version(conn)?;

    if current > LATEST_SCHEMA_VERSION {
        return Err(StorageError::MigrationFailed {
            version: current,
            reason: format!(
                "database schema version {current} is newer than supported version {LATEST_SCHEMA_VERSION}"
            ),
        });
    }

    for migration in MIGRATIONS {
        if migration.version <= current || migration.version > target_version {
            continue;
        }

        let tx = conn
            .transaction()
            .map_err(|err| StorageError::MigrationFailed {
                version: migration.version,
                reason: err.to_string(),
            })?;

        tx.execute_batch(migration.sql)
            .map_err(|err| StorageError::MigrationFailed {
                version: migration.version,
                reason: err.to_string(),
            })?;

        if migration.version == 2 {
            seed_default_settings_in_tx(&tx)?;
        }

        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![migration.version, migration.name, now_unix_timestamp()],
        )
        .map_err(|err| StorageError::MigrationFailed {
            version: migration.version,
            reason: err.to_string(),
        })?;

        tx.commit().map_err(|err| StorageError::MigrationFailed {
            version: migration.version,
            reason: err.to_string(),
        })?;

        current = migration.version;
    }

    Ok(current)
}

fn seed_default_settings_in_tx(tx: &rusqlite::Transaction<'_>) -> Result<(), StorageError> {
    let defaults = AppSettings::default();
    let now = now_unix_timestamp();
    let entries: [(&str, String); 10] = [
        ("theme", defaults.theme.as_str().to_owned()),
        ("terminal_font", defaults.terminal_font),
        (
            "terminal_font_size",
            defaults.terminal_font_size.to_string(),
        ),
        ("scrollback_limit", defaults.scrollback_limit.to_string()),
        ("default_port", defaults.default_port.to_string()),
        (
            "default_connection_timeout",
            defaults.default_connection_timeout.to_string(),
        ),
        (
            "keepalive_interval_secs",
            defaults.keepalive_interval_secs.to_string(),
        ),
        (
            "confirm_before_close",
            defaults.confirm_before_close.to_string(),
        ),
        ("copy_on_select", defaults.copy_on_select.to_string()),
        ("bell_enabled", defaults.bell_enabled.to_string()),
    ];

    for (key, value) in entries {
        tx.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, now],
        )
        .map_err(|err| StorageError::MigrationFailed {
            version: 2,
            reason: err.to_string(),
        })?;
    }

    Ok(())
}
