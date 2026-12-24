//! SQLite persistence engine implementing all Terbax repository contracts.
//!
//! Uses a single serialized SQLite connection (`Arc<Mutex<Connection>>`) with WAL
//! journaling, foreign-key enforcement, parameterized SQL, explicit transactions,
//! and integrity verification.

use crate::migrations::{current_schema_version, run_migrations, run_migrations_to};
use crate::{
    AppSettings, AuthenticationMethod, GroupId, GroupRepository, HostId, HostQuery, HostRepository,
    HostSort, HostSortField, IntegrityReport, KeyId, KeyMetadataRepository, KnownHostRecord,
    KnownHostsRepository, SettingsRepository, SortDirection, SshGroup, SshHost, SshKeyMetadata,
    SshKeyType, StorageError, ThemePreference, now_unix_timestamp,
};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Row, Transaction, params};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

#[path = "sqlite_advanced.rs"]
mod advanced_repos;

/// SQLite-backed local storage engine implementing all repository traits.
///
/// Internally holds a single SQLite connection behind an `Arc<Mutex<Connection>>`
/// so all repositories share one connection without connection-pool bloat.
#[derive(Clone)]
pub struct SqliteStorage {
    conn: Arc<Mutex<Connection>>,
}

impl fmt::Debug for SqliteStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStorage").finish_non_exhaustive()
    }
}

impl SqliteStorage {
    /// Opens or creates a SQLite database at `path`, verifies health, and runs migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();

        if path.is_dir() {
            return Err(StorageError::DatabaseUnavailable(format!(
                "database path `{}` is a directory",
                path.display()
            )));
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            if parent.exists() && !parent.is_dir() {
                return Err(StorageError::DatabaseUnavailable(format!(
                    "parent path `{}` is not a directory",
                    parent.display()
                )));
            }
            fs::create_dir_all(parent).map_err(|err| {
                StorageError::DatabaseUnavailable(format!(
                    "failed to create database directory `{}`: {err}",
                    parent.display()
                ))
            })?;
        }

        #[cfg(unix)]
        restrict_to_owner(path);

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;

        let mut conn = Connection::open_with_flags(path, flags).map_err(map_open_error)?;
        configure_and_verify_connection(&mut conn, true)?;
        run_migrations(&mut conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens a fresh in-memory SQLite database and runs all migrations.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory().map_err(map_open_error)?;
        configure_and_verify_connection(&mut conn, false)?;
        run_migrations(&mut conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens a SQLite database at `path` and migrates only up to `target_version`.
    ///
    /// Primarily useful for verifying incremental schema upgrades in tests.
    pub fn open_at_version(
        path: impl AsRef<Path>,
        target_version: u32,
    ) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                StorageError::DatabaseUnavailable(format!(
                    "failed to create database directory `{}`: {err}",
                    parent.display()
                ))
            })?;
        }
        let mut conn = Connection::open(path).map_err(map_open_error)?;
        configure_and_verify_connection(&mut conn, true)?;
        run_migrations_to(&mut conn, target_version)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns the currently applied schema migration version.
    pub fn schema_version(&self) -> Result<u32, StorageError> {
        let conn = self.lock_conn()?;
        current_schema_version(&conn)
    }

    /// Runs SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check`.
    pub fn check_integrity(&self) -> Result<IntegrityReport, StorageError> {
        let conn = self.lock_conn()?;
        let schema_version = current_schema_version(&conn)?;

        let mut messages = Vec::new();
        {
            let mut stmt = conn
                .prepare("PRAGMA integrity_check")
                .map_err(|err| map_sqlite_error(err, "database", "integrity_check"))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|err| map_sqlite_error(err, "database", "integrity_check"))?;
            for row in rows {
                messages
                    .push(row.map_err(|err| map_sqlite_error(err, "database", "integrity_check"))?);
            }
        }

        let mut fk_violations = Vec::new();
        {
            let mut stmt = conn
                .prepare("PRAGMA foreign_key_check")
                .map_err(|err| map_sqlite_error(err, "database", "foreign_key_check"))?;
            let rows = stmt
                .query_map([], |row| {
                    let table: String = row.get(0)?;
                    let rowid: i64 = row.get(1)?;
                    let parent: String = row.get(2)?;
                    Ok(format!(
                        "foreign key violation in `{table}` rowid {rowid} referencing `{parent}`"
                    ))
                })
                .map_err(|err| map_sqlite_error(err, "database", "foreign_key_check"))?;
            for row in rows {
                fk_violations.push(
                    row.map_err(|err| map_sqlite_error(err, "database", "foreign_key_check"))?,
                );
            }
        }

        let integrity_ok = messages.len() == 1 && messages[0].eq_ignore_ascii_case("ok");
        let ok = integrity_ok && fk_violations.is_empty();
        messages.extend(fk_violations);

        Ok(IntegrityReport {
            ok,
            messages,
            schema_version,
        })
    }

    /// Runs [`Self::check_integrity`] and returns [`StorageError::IntegrityCheckFailed`] if unhealthy.
    pub fn verify_integrity(&self) -> Result<IntegrityReport, StorageError> {
        let report = self.check_integrity()?;
        if report.ok {
            Ok(report)
        } else {
            Err(StorageError::IntegrityCheckFailed(report.messages))
        }
    }

    /// Executes a closure inside an atomic SQLite transaction.
    ///
    /// If the closure returns `Ok(value)`, the transaction is committed.
    /// If the closure returns `Err(err)`, the transaction is rolled back automatically.
    pub fn with_transaction<F, T>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut SqliteTransaction<'_>) -> Result<T, StorageError>,
    {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let mut wrapper = SqliteTransaction { tx };
        let result = f(&mut wrapper)?;
        wrapper
            .tx
            .commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(result)
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, StorageError> {
        self.conn
            .lock()
            .map_err(|_| StorageError::Backend("SQLite connection mutex poisoned".to_owned()))
    }
}

/// Active SQLite transaction handle exposing atomic repository operations.
///
/// Dropping this handle without committing automatically rolls back all changes.
pub struct SqliteTransaction<'conn> {
    tx: Transaction<'conn>,
}

impl fmt::Debug for SqliteTransaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteTransaction").finish_non_exhaustive()
    }
}

impl SqliteTransaction<'_> {
    /// Creates a group inside the active transaction.
    pub fn create_group(&mut self, group: SshGroup) -> Result<SshGroup, StorageError> {
        insert_group(&self.tx, group)
    }

    /// Creates a key metadata entry inside the active transaction.
    pub fn create_key(&mut self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        insert_key(&self.tx, key)
    }

    /// Creates a host (including its tags) inside the active transaction.
    pub fn create_host(&mut self, host: SshHost) -> Result<SshHost, StorageError> {
        insert_host(&self.tx, host)
    }

    /// Deletes a host inside the active transaction.
    pub fn delete_host(&mut self, id: &HostId) -> Result<(), StorageError> {
        delete_host_in_tx(&self.tx, id)
    }

    /// Saves application settings inside the active transaction.
    pub fn save_settings(&mut self, settings: &AppSettings) -> Result<(), StorageError> {
        save_settings_in_tx(&self.tx, settings)
    }

    /// Updates a group (name and description) inside the active transaction.
    pub fn update_group(&mut self, group: SshGroup) -> Result<SshGroup, StorageError> {
        update_group_in_tx(&self.tx, group)
    }

    /// Updates key metadata inside the active transaction.
    pub fn update_key(&mut self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        update_key_in_tx(&self.tx, key)
    }

    /// Updates a host (including replacing its tags) inside the active transaction.
    pub fn update_host(&mut self, host: SshHost) -> Result<SshHost, StorageError> {
        update_host_in_tx(&self.tx, host)
    }

    /// Records (or replaces) a trusted known-host fingerprint inside the active transaction.
    pub fn trust_host(&mut self, record: &KnownHostRecord) -> Result<(), StorageError> {
        trust_host_on_conn(&self.tx, record)
    }

    /// Creates a command snippet (including its tags) inside the active transaction.
    pub fn create_snippet(
        &mut self,
        snippet: crate::Snippet,
    ) -> Result<crate::Snippet, StorageError> {
        advanced_repos::insert_snippet_in_tx(&self.tx, snippet)
    }

    /// Updates a command snippet (including replacing its tags) inside the active transaction.
    pub fn update_snippet(
        &mut self,
        snippet: crate::Snippet,
    ) -> Result<crate::Snippet, StorageError> {
        advanced_repos::update_snippet_in_tx(&self.tx, snippet)
    }

    /// Saves (inserts or replaces) a per-host connection profile inside the active transaction.
    pub fn save_connection_profile(
        &mut self,
        profile: crate::ConnectionProfile,
    ) -> Result<crate::ConnectionProfile, StorageError> {
        advanced_repos::save_connection_profile_on_conn(&self.tx, profile)
    }
}

fn configure_and_verify_connection(
    conn: &mut Connection,
    enable_wal: bool,
) -> Result<(), StorageError> {
    // Enable foreign keys and busy timeout first.
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(map_open_error)?;
    conn.pragma_update(None, "busy_timeout", 5000_i64)
        .map_err(map_open_error)?;

    if enable_wal {
        // Accessing the database header here immediately surfaces SQLITE_NOTADB / SQLITE_CORRUPT.
        let _: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(map_open_error)?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    }

    let check: String = conn
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(map_open_error)?;
    if !check.eq_ignore_ascii_case("ok") {
        return Err(StorageError::CorruptedDatabase(check));
    }

    Ok(())
}

/// Keeps other users of the computer from reading saved hosts and command snippets.
///
/// SQLite gives its `-wal` and `-shm` files the same mode as the database. Failures are
/// ignored because some file systems have no permissions; opening reports real problems.
#[cfg(unix)]
fn restrict_to_owner(path: &Path) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let created = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
    if created.is_err() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

fn map_open_error(err: rusqlite::Error) -> StorageError {
    if let rusqlite::Error::SqliteFailure(sqlite_err, ref msg) = err {
        let detail = msg.clone().unwrap_or_else(|| sqlite_err.to_string());
        return match sqlite_err.code {
            ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt => {
                StorageError::CorruptedDatabase(detail)
            }
            ErrorCode::CannotOpen | ErrorCode::PermissionDenied | ErrorCode::ReadOnly => {
                StorageError::DatabaseUnavailable(detail)
            }
            _ => StorageError::Backend(detail),
        };
    }
    StorageError::Backend(err.to_string())
}

fn map_sqlite_error(err: rusqlite::Error, entity: &'static str, id: &str) -> StorageError {
    if let rusqlite::Error::SqliteFailure(sqlite_err, ref msg) = err {
        let detail = msg.clone().unwrap_or_else(|| sqlite_err.to_string());
        return match sqlite_err.code {
            ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt => {
                StorageError::CorruptedDatabase(detail)
            }
            ErrorCode::CannotOpen | ErrorCode::PermissionDenied | ErrorCode::ReadOnly => {
                StorageError::DatabaseUnavailable(detail)
            }
            ErrorCode::ConstraintViolation => match sqlite_err.extended_code.get() {
                // SQLITE_CONSTRAINT_FOREIGNKEY (787)
                787 => StorageError::ForeignKeyViolation(detail),
                // SQLITE_CONSTRAINT_PRIMARYKEY (1555) | SQLITE_CONSTRAINT_UNIQUE (2067)
                1555 | 2067 => StorageError::AlreadyExists {
                    entity,
                    id: id.to_owned(),
                },
                // SQLITE_CONSTRAINT_CHECK (275) | SQLITE_CONSTRAINT_NOTNULL (1299)
                275 | 1299 => StorageError::InvalidRecord {
                    field: entity,
                    reason: detail,
                },
                _ => StorageError::Backend(detail),
            },
            _ => StorageError::Backend(detail),
        };
    }
    StorageError::Backend(err.to_string())
}

fn normalize_tags(tags: &[String]) -> Vec<String> {
    let unique: BTreeSet<String> = tags
        .iter()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();
    unique.into_iter().collect()
}

fn host_order_clause(sort: HostSort) -> &'static str {
    match (sort.field, sort.direction) {
        (HostSortField::Name, SortDirection::Ascending) => {
            "ORDER BY h.name COLLATE NOCASE ASC, h.id ASC"
        }
        (HostSortField::Name, SortDirection::Descending) => {
            "ORDER BY h.name COLLATE NOCASE DESC, h.id DESC"
        }
        (HostSortField::Hostname, SortDirection::Ascending) => {
            "ORDER BY h.hostname COLLATE NOCASE ASC, h.id ASC"
        }
        (HostSortField::Hostname, SortDirection::Descending) => {
            "ORDER BY h.hostname COLLATE NOCASE DESC, h.id DESC"
        }
        (HostSortField::Port, SortDirection::Ascending) => {
            "ORDER BY h.port ASC, h.name COLLATE NOCASE ASC"
        }
        (HostSortField::Port, SortDirection::Descending) => {
            "ORDER BY h.port DESC, h.name COLLATE NOCASE ASC"
        }
        (HostSortField::CreatedAt, SortDirection::Ascending) => {
            "ORDER BY h.created_at ASC, h.id ASC"
        }
        (HostSortField::CreatedAt, SortDirection::Descending) => {
            "ORDER BY h.created_at DESC, h.id DESC"
        }
        (HostSortField::UpdatedAt, SortDirection::Ascending) => {
            "ORDER BY h.updated_at ASC, h.id ASC"
        }
        (HostSortField::UpdatedAt, SortDirection::Descending) => {
            "ORDER BY h.updated_at DESC, h.id DESC"
        }
        (HostSortField::LastConnected, SortDirection::Ascending) => {
            "ORDER BY CASE WHEN h.last_connected_at IS NULL THEN 1 ELSE 0 END ASC, h.last_connected_at ASC, h.name COLLATE NOCASE ASC"
        }
        (HostSortField::LastConnected, SortDirection::Descending) => {
            "ORDER BY CASE WHEN h.last_connected_at IS NULL THEN 1 ELSE 0 END ASC, h.last_connected_at DESC, h.name COLLATE NOCASE ASC"
        }
    }
}

fn row_to_host_without_tags(row: &Row<'_>) -> Result<SshHost, StorageError> {
    let id: String = row
        .get("id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let name: String = row
        .get("name")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let hostname: String = row
        .get("hostname")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let port_i64: i64 = row
        .get("port")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let port = u16::try_from(port_i64).map_err(|_| {
        StorageError::CorruptedDatabase(format!("host `{id}` has out-of-range port `{port_i64}`"))
    })?;
    let username: String = row
        .get("username")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let auth_raw: String = row
        .get("authentication_method")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let authentication_method = AuthenticationMethod::parse(&auth_raw)?;
    let key_id: Option<String> = row
        .get("key_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let group_id: Option<String> = row
        .get("group_id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let notes: String = row
        .get("notes")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let favorite_raw: i64 = row
        .get("favorite")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let last_connected_at: Option<i64> = row
        .get("last_connected_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let created_at: i64 = row
        .get("created_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let updated_at: i64 = row
        .get("updated_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;

    Ok(SshHost {
        id: HostId(id),
        name,
        hostname,
        port,
        username,
        authentication_method,
        key_id: key_id.map(KeyId),
        group_id: group_id.map(GroupId),
        notes,
        tags: Vec::new(),
        favorite: favorite_raw != 0,
        last_connected_at,
        created_at,
        updated_at,
    })
}

fn load_tags_for_host(conn: &Connection, host_id: &str) -> Result<Vec<String>, StorageError> {
    let mut stmt = conn
        .prepare("SELECT tag FROM host_tags WHERE host_id = ?1 ORDER BY tag COLLATE NOCASE ASC")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let rows = stmt
        .query_map(params![host_id], |row| row.get::<_, String>(0))
        .map_err(|e| StorageError::Backend(e.to_string()))?;

    let mut tags = Vec::new();
    for row in rows {
        tags.push(row.map_err(|e| StorageError::Backend(e.to_string()))?);
    }
    Ok(tags)
}

fn attach_tags(conn: &Connection, hosts: &mut [SshHost]) -> Result<(), StorageError> {
    if hosts.is_empty() {
        return Ok(());
    }

    let mut stmt = conn
        .prepare("SELECT host_id, tag FROM host_tags ORDER BY tag COLLATE NOCASE ASC")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|e| StorageError::Backend(e.to_string()))?;

    let mut tags_by_host: HashMap<String, Vec<String>> = HashMap::new();
    for row in rows {
        let (host_id, tag) = row.map_err(|e| StorageError::Backend(e.to_string()))?;
        tags_by_host.entry(host_id).or_default().push(tag);
    }

    for host in hosts {
        if let Some(tags) = tags_by_host.remove(&host.id.0) {
            host.tags = tags;
        }
    }
    Ok(())
}

fn insert_host(tx: &Transaction<'_>, mut host: SshHost) -> Result<SshHost, StorageError> {
    host.validate()?;
    host.tags = normalize_tags(&host.tags);

    tx.execute(
        r#"
        INSERT INTO hosts (
            id, name, hostname, port, username, authentication_method,
            key_id, group_id, notes, favorite, last_connected_at, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        "#,
        params![
            host.id.0,
            host.name,
            host.hostname,
            i64::from(host.port),
            host.username,
            host.authentication_method.as_str(),
            host.key_id.as_ref().map(|k| k.0.as_str()),
            host.group_id.as_ref().map(|g| g.0.as_str()),
            host.notes,
            i64::from(u8::from(host.favorite)),
            host.last_connected_at,
            host.created_at,
            host.updated_at,
        ],
    )
    .map_err(|err| map_sqlite_error(err, "host", &host.id.0))?;

    for tag in &host.tags {
        tx.execute(
            "INSERT INTO host_tags (host_id, tag) VALUES (?1, ?2)",
            params![host.id.0, tag],
        )
        .map_err(|err| map_sqlite_error(err, "host_tag", tag))?;
    }

    Ok(host)
}

fn update_host_in_tx(tx: &Transaction<'_>, mut host: SshHost) -> Result<SshHost, StorageError> {
    host.validate()?;
    host.tags = normalize_tags(&host.tags);

    let affected = tx
        .execute(
            r#"
                UPDATE hosts
                SET name = ?2,
                    hostname = ?3,
                    port = ?4,
                    username = ?5,
                    authentication_method = ?6,
                    key_id = ?7,
                    group_id = ?8,
                    notes = ?9,
                    favorite = ?10,
                    last_connected_at = ?11,
                    updated_at = ?12
                WHERE id = ?1
                "#,
            params![
                host.id.0,
                host.name,
                host.hostname,
                i64::from(host.port),
                host.username,
                host.authentication_method.as_str(),
                host.key_id.as_ref().map(|k| k.0.as_str()),
                host.group_id.as_ref().map(|g| g.0.as_str()),
                host.notes,
                i64::from(u8::from(host.favorite)),
                host.last_connected_at,
                host.updated_at,
            ],
        )
        .map_err(|err| map_sqlite_error(err, "host", &host.id.0))?;

    if affected == 0 {
        return Err(StorageError::NotFound {
            entity: "host",
            id: host.id.0,
        });
    }

    tx.execute(
        "DELETE FROM host_tags WHERE host_id = ?1",
        params![host.id.0],
    )
    .map_err(|err| map_sqlite_error(err, "host_tag", &host.id.0))?;

    for tag in &host.tags {
        tx.execute(
            "INSERT INTO host_tags (host_id, tag) VALUES (?1, ?2)",
            params![host.id.0, tag],
        )
        .map_err(|err| map_sqlite_error(err, "host_tag", tag))?;
    }

    Ok(host)
}

fn update_group_in_tx(tx: &Transaction<'_>, group: SshGroup) -> Result<SshGroup, StorageError> {
    group.validate()?;
    let affected = tx
        .execute(
            "UPDATE groups SET name = ?2, description = ?3 WHERE id = ?1",
            params![group.id.0, group.name, group.description],
        )
        .map_err(|err| map_sqlite_error(err, "group", &group.id.0))?;
    if affected == 0 {
        return Err(StorageError::NotFound {
            entity: "group",
            id: group.id.0,
        });
    }
    Ok(group)
}

fn update_key_in_tx(
    tx: &Transaction<'_>,
    key: SshKeyMetadata,
) -> Result<SshKeyMetadata, StorageError> {
    key.validate()?;
    let affected = tx
        .execute(
            r#"
                UPDATE ssh_keys
                SET name = ?2,
                    key_type = ?3,
                    fingerprint = ?4,
                    public_key = ?5,
                    comment = ?6,
                    key_bits = ?7,
                    has_private_key = ?8,
                    passphrase_protected = ?9
                WHERE id = ?1
                "#,
            params![
                key.id.0,
                key.name,
                key.key_type.as_str(),
                key.fingerprint,
                key.public_key,
                key.comment,
                i64::from(key.key_bits),
                i64::from(u8::from(key.has_private_key)),
                i64::from(u8::from(key.passphrase_protected)),
            ],
        )
        .map_err(|err| map_sqlite_error(err, "ssh_key", &key.id.0))?;
    if affected == 0 {
        return Err(StorageError::NotFound {
            entity: "ssh_key",
            id: key.id.0,
        });
    }
    Ok(key)
}

fn trust_host_on_conn(conn: &Connection, record: &KnownHostRecord) -> Result<(), StorageError> {
    if record.host_pattern.trim().is_empty()
        || record.algorithm.trim().is_empty()
        || record.fingerprint.trim().is_empty()
    {
        return Err(StorageError::InvalidRecord {
            field: "known_host",
            reason: "host_pattern, algorithm, and fingerprint must not be empty".to_owned(),
        });
    }
    conn.execute(
        r#"
        INSERT INTO known_hosts (host_pattern, algorithm, fingerprint)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(host_pattern, algorithm) DO UPDATE SET fingerprint = excluded.fingerprint
        "#,
        params![record.host_pattern, record.algorithm, record.fingerprint],
    )
    .map_err(|err| map_sqlite_error(err, "known_host", &record.host_pattern))?;
    Ok(())
}

fn delete_host_in_tx(tx: &Transaction<'_>, id: &HostId) -> Result<(), StorageError> {
    let affected = tx
        .execute("DELETE FROM hosts WHERE id = ?1", params![id.0])
        .map_err(|err| map_sqlite_error(err, "host", &id.0))?;
    if affected == 0 {
        return Err(StorageError::NotFound {
            entity: "host",
            id: id.0.clone(),
        });
    }
    Ok(())
}

fn insert_group(tx: &Transaction<'_>, group: SshGroup) -> Result<SshGroup, StorageError> {
    group.validate()?;
    tx.execute(
        "INSERT INTO groups (id, name, description, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![group.id.0, group.name, group.description, group.created_at],
    )
    .map_err(|err| map_sqlite_error(err, "group", &group.id.0))?;
    Ok(group)
}

fn insert_key(tx: &Transaction<'_>, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
    key.validate()?;
    tx.execute(
        r#"
        INSERT INTO ssh_keys (
            id, name, key_type, fingerprint, public_key,
            comment, key_bits, has_private_key, passphrase_protected, created_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        "#,
        params![
            key.id.0,
            key.name,
            key.key_type.as_str(),
            key.fingerprint,
            key.public_key,
            key.comment,
            i64::from(key.key_bits),
            i64::from(u8::from(key.has_private_key)),
            i64::from(u8::from(key.passphrase_protected)),
            key.created_at,
        ],
    )
    .map_err(|err| map_sqlite_error(err, "ssh_key", &key.id.0))?;
    Ok(key)
}

fn save_settings_in_tx(tx: &Transaction<'_>, settings: &AppSettings) -> Result<(), StorageError> {
    settings.validate()?;
    let now = now_unix_timestamp();
    let shortcuts = serde_json::to_string(&settings.shortcuts)
        .map_err(|err| StorageError::Backend(err.to_string()))?;
    let pairs: [(&str, String); 12] = [
        ("theme", settings.theme.as_str().to_owned()),
        ("terminal_font", settings.terminal_font.clone()),
        (
            "terminal_font_size",
            settings.terminal_font_size.to_string(),
        ),
        ("scrollback_limit", settings.scrollback_limit.to_string()),
        ("default_port", settings.default_port.to_string()),
        (
            "default_connection_timeout",
            settings.default_connection_timeout.to_string(),
        ),
        (
            "keepalive_interval_secs",
            settings.keepalive_interval_secs.to_string(),
        ),
        (
            "confirm_before_close",
            settings.confirm_before_close.to_string(),
        ),
        ("copy_on_select", settings.copy_on_select.to_string()),
        ("bell_enabled", settings.bell_enabled.to_string()),
        ("auto_reconnect", settings.auto_reconnect.to_string()),
        ("shortcuts", shortcuts),
    ];

    for (key, value) in pairs {
        tx.execute(
            r#"
            INSERT INTO settings (key, value, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
            "#,
            params![key, value, now],
        )
        .map_err(|err| map_sqlite_error(err, "settings", key))?;
    }

    Ok(())
}

impl HostRepository for SqliteStorage {
    fn create_host(&self, host: SshHost) -> Result<SshHost, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let created = insert_host(&tx, host)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(created)
    }

    fn get_host(&self, id: &HostId) -> Result<Option<SshHost>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, name, hostname, port, username, authentication_method,
                       key_id, group_id, notes, favorite, last_connected_at, created_at, updated_at
                FROM hosts
                WHERE id = ?1
                "#,
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut rows = stmt
            .query(params![id.0])
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let Some(row) = rows
            .next()
            .map_err(|e| StorageError::Backend(e.to_string()))?
        else {
            return Ok(None);
        };

        let mut host = row_to_host_without_tags(row)?;
        drop(rows);
        drop(stmt);

        host.tags = load_tags_for_host(&conn, &host.id.0)?;
        Ok(Some(host))
    }

    fn list_hosts(&self, sort: HostSort) -> Result<Vec<SshHost>, StorageError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            r#"
            SELECT h.id, h.name, h.hostname, h.port, h.username, h.authentication_method,
                   h.key_id, h.group_id, h.notes, h.favorite, h.last_connected_at, h.created_at, h.updated_at
            FROM hosts h
            {}
            "#,
            host_order_clause(sort)
        );

        let mut hosts = Vec::new();
        {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let mut rows = stmt
                .query([])
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            while let Some(row) = rows
                .next()
                .map_err(|e| StorageError::Backend(e.to_string()))?
            {
                hosts.push(row_to_host_without_tags(row)?);
            }
        }

        attach_tags(&conn, &mut hosts)?;
        Ok(hosts)
    }

    fn search_hosts(&self, query: &HostQuery) -> Result<Vec<SshHost>, StorageError> {
        let conn = self.lock_conn()?;
        let search_pattern = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_lowercase()));
        let group_filter = query.group_id.as_ref().map(|g| g.0.as_str());
        let tag_filter = query
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let favorite_filter: Option<i64> = if query.favorite_only { Some(1) } else { None };
        let auth_filter = query.auth_method.map(|a| a.as_str());

        let sql = format!(
            r#"
            SELECT DISTINCT h.id, h.name, h.hostname, h.port, h.username,
                            h.authentication_method, h.key_id, h.group_id,
                            h.notes, h.favorite, h.last_connected_at, h.created_at, h.updated_at
            FROM hosts h
            LEFT JOIN groups g ON g.id = h.group_id
            WHERE (?1 IS NULL OR (
                    LOWER(h.name) LIKE ?1
                    OR LOWER(h.hostname) LIKE ?1
                    OR LOWER(h.username) LIKE ?1
                    OR LOWER(h.notes) LIKE ?1
                    OR LOWER(COALESCE(g.name, '')) LIKE ?1
                    OR EXISTS (
                        SELECT 1 FROM host_tags ht
                        WHERE ht.host_id = h.id AND LOWER(ht.tag) LIKE ?1
                    )
                  ))
              AND (?2 IS NULL OR h.group_id = ?2)
              AND (?3 IS NULL OR EXISTS (
                    SELECT 1 FROM host_tags ht2
                    WHERE ht2.host_id = h.id AND LOWER(ht2.tag) = LOWER(?3)
                  ))
              AND (?4 IS NULL OR h.favorite = ?4)
              AND (?5 IS NULL OR h.authentication_method = ?5)
            {}
            "#,
            host_order_clause(query.sort)
        );

        let mut hosts = Vec::new();
        {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let mut rows = stmt
                .query(params![
                    search_pattern,
                    group_filter,
                    tag_filter,
                    favorite_filter,
                    auth_filter
                ])
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            while let Some(row) = rows
                .next()
                .map_err(|e| StorageError::Backend(e.to_string()))?
            {
                hosts.push(row_to_host_without_tags(row)?);
            }
        }

        attach_tags(&conn, &mut hosts)?;
        Ok(hosts)
    }

    fn update_host(&self, host: SshHost) -> Result<SshHost, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let host = update_host_in_tx(&tx, host)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

        Ok(host)
    }

    fn delete_host(&self, id: &HostId) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        delete_host_in_tx(&tx, id)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(())
    }

    fn assign_host_to_group(
        &self,
        host_id: &HostId,
        group_id: Option<&GroupId>,
    ) -> Result<SshHost, StorageError> {
        let updated_at = now_unix_timestamp();
        {
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

            let affected = tx
                .execute(
                    "UPDATE hosts SET group_id = ?2, updated_at = ?3 WHERE id = ?1",
                    params![host_id.0, group_id.map(|g| g.0.as_str()), updated_at],
                )
                .map_err(|err| map_sqlite_error(err, "host", &host_id.0))?;

            if affected == 0 {
                return Err(StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                });
            }

            tx.commit()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        }

        self.get_host(host_id)?
            .ok_or_else(|| StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            })
    }

    fn move_hosts_between_groups(
        &self,
        from_group: &GroupId,
        to_group: Option<&GroupId>,
    ) -> Result<usize, StorageError> {
        let updated_at = now_unix_timestamp();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

        // Verify source group exists so typos don't silently return 0.
        let source_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM groups WHERE id = ?1",
                params![from_group.0],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if source_exists.is_none() {
            return Err(StorageError::NotFound {
                entity: "group",
                id: from_group.0.clone(),
            });
        }

        // Verify target group exists when moving into another group.
        if let Some(target) = to_group {
            let target_exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM groups WHERE id = ?1",
                    params![target.0],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            if target_exists.is_none() {
                return Err(StorageError::NotFound {
                    entity: "group",
                    id: target.0.clone(),
                });
            }
        }

        let moved = tx
            .execute(
                "UPDATE hosts SET group_id = ?2, updated_at = ?3 WHERE group_id = ?1",
                params![from_group.0, to_group.map(|g| g.0.as_str()), updated_at],
            )
            .map_err(|err| map_sqlite_error(err, "group", &from_group.0))?;

        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

        Ok(moved)
    }

    fn list_hosts_in_group(
        &self,
        group_id: &GroupId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, StorageError> {
        self.search_hosts(&HostQuery {
            search: None,
            group_id: Some(group_id.clone()),
            tag: None,
            favorite_only: false,
            auth_method: None,
            sort,
        })
    }

    fn assign_key_to_host(
        &self,
        host_id: &HostId,
        key_id: Option<&KeyId>,
    ) -> Result<SshHost, StorageError> {
        let updated_at = now_unix_timestamp();
        {
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

            let affected = tx
                .execute(
                    "UPDATE hosts SET key_id = ?2, updated_at = ?3 WHERE id = ?1",
                    params![host_id.0, key_id.map(|k| k.0.as_str()), updated_at],
                )
                .map_err(|err| map_sqlite_error(err, "host", &host_id.0))?;

            if affected == 0 {
                return Err(StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                });
            }

            tx.commit()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        }

        self.get_host(host_id)?
            .ok_or_else(|| StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            })
    }

    fn list_hosts_using_key(
        &self,
        key_id: &KeyId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, StorageError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            r#"
            SELECT h.id, h.name, h.hostname, h.port, h.username, h.authentication_method,
                   h.key_id, h.group_id, h.notes, h.favorite, h.last_connected_at, h.created_at, h.updated_at
            FROM hosts h
            WHERE h.key_id = ?1
            {}
            "#,
            host_order_clause(sort)
        );

        let mut hosts = Vec::new();
        {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let mut rows = stmt
                .query(params![key_id.0])
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            while let Some(row) = rows
                .next()
                .map_err(|e| StorageError::Backend(e.to_string()))?
            {
                hosts.push(row_to_host_without_tags(row)?);
            }
        }

        attach_tags(&conn, &mut hosts)?;
        Ok(hosts)
    }

    fn set_host_favorite(&self, host_id: &HostId, favorite: bool) -> Result<SshHost, StorageError> {
        let updated_at = now_unix_timestamp();
        {
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

            let affected = tx
                .execute(
                    "UPDATE hosts SET favorite = ?2, updated_at = ?3 WHERE id = ?1",
                    params![host_id.0, i64::from(u8::from(favorite)), updated_at],
                )
                .map_err(|err| map_sqlite_error(err, "host", &host_id.0))?;

            if affected == 0 {
                return Err(StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                });
            }

            tx.commit()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        }

        self.get_host(host_id)?
            .ok_or_else(|| StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            })
    }

    fn record_host_connected(
        &self,
        host_id: &HostId,
        timestamp: i64,
    ) -> Result<SshHost, StorageError> {
        if timestamp < 0 {
            return Err(StorageError::InvalidRecord {
                field: "last_connected_at",
                reason: "last_connected_at must be non-negative".to_owned(),
            });
        }
        {
            let mut conn = self.lock_conn()?;
            let tx = conn
                .transaction()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;

            let affected = tx
                .execute(
                    "UPDATE hosts SET last_connected_at = ?2 WHERE id = ?1",
                    params![host_id.0, timestamp],
                )
                .map_err(|err| map_sqlite_error(err, "host", &host_id.0))?;

            if affected == 0 {
                return Err(StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                });
            }

            tx.commit()
                .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        }

        self.get_host(host_id)?
            .ok_or_else(|| StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            })
    }
}

impl GroupRepository for SqliteStorage {
    fn create_group(&self, group: SshGroup) -> Result<SshGroup, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let created = insert_group(&tx, group)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(created)
    }

    fn get_group(&self, id: &GroupId) -> Result<Option<SshGroup>, StorageError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, name, description, created_at FROM groups WHERE id = ?1",
            params![id.0],
            |row| {
                Ok(SshGroup {
                    id: GroupId(row.get(0)?),
                    name: row.get(1)?,
                    description: row.get(2)?,
                    created_at: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|err| map_sqlite_error(err, "group", &id.0))
    }

    fn list_groups(&self) -> Result<Vec<SshGroup>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, description, created_at FROM groups ORDER BY name COLLATE NOCASE ASC, id ASC",
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SshGroup {
                    id: GroupId(row.get(0)?),
                    name: row.get(1)?,
                    description: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut groups = Vec::new();
        for row in rows {
            groups.push(row.map_err(|e| StorageError::Backend(e.to_string()))?);
        }
        Ok(groups)
    }

    fn update_group(&self, group: SshGroup) -> Result<SshGroup, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let group = update_group_in_tx(&tx, group)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(group)
    }

    fn delete_group(&self, id: &GroupId) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let affected = tx
            .execute("DELETE FROM groups WHERE id = ?1", params![id.0])
            .map_err(|err| map_sqlite_error(err, "group", &id.0))?;
        if affected == 0 {
            return Err(StorageError::NotFound {
                entity: "group",
                id: id.0.clone(),
            });
        }
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(())
    }
}

fn row_to_ssh_key(row: &Row<'_>) -> Result<SshKeyMetadata, StorageError> {
    let id: String = row
        .get("id")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let name: String = row
        .get("name")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let key_type_raw: String = row
        .get("key_type")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let fingerprint: String = row
        .get("fingerprint")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let public_key: String = row
        .get("public_key")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let comment: String = row
        .get("comment")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let key_bits_i64: i64 = row
        .get("key_bits")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let key_bits = u32::try_from(key_bits_i64).map_err(|_| {
        StorageError::CorruptedDatabase(format!(
            "ssh_key `{id}` has invalid key_bits `{key_bits_i64}`"
        ))
    })?;
    let has_private_raw: i64 = row
        .get("has_private_key")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let passphrase_raw: i64 = row
        .get("passphrase_protected")
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let created_at: i64 = row
        .get("created_at")
        .map_err(|e| StorageError::Backend(e.to_string()))?;

    Ok(SshKeyMetadata {
        id: KeyId(id),
        name,
        key_type: SshKeyType::parse(&key_type_raw)?,
        fingerprint,
        public_key,
        comment,
        key_bits,
        has_private_key: has_private_raw != 0,
        passphrase_protected: passphrase_raw != 0,
        created_at,
    })
}

impl KeyMetadataRepository for SqliteStorage {
    fn create_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let created = insert_key(&tx, key)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(created)
    }

    fn get_key(&self, id: &KeyId) -> Result<Option<SshKeyMetadata>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, name, key_type, fingerprint, public_key,
                       comment, key_bits, has_private_key, passphrase_protected, created_at
                FROM ssh_keys
                WHERE id = ?1
                "#,
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut rows = stmt
            .query(params![id.0])
            .map_err(|err| map_sqlite_error(err, "ssh_key", &id.0))?;
        let Some(row) = rows
            .next()
            .map_err(|err| map_sqlite_error(err, "ssh_key", &id.0))?
        else {
            return Ok(None);
        };
        Ok(Some(row_to_ssh_key(row)?))
    }

    fn get_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<SshKeyMetadata>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, name, key_type, fingerprint, public_key,
                       comment, key_bits, has_private_key, passphrase_protected, created_at
                FROM ssh_keys
                WHERE fingerprint = ?1
                "#,
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut rows = stmt
            .query(params![fingerprint])
            .map_err(|err| map_sqlite_error(err, "ssh_key", fingerprint))?;
        let Some(row) = rows
            .next()
            .map_err(|err| map_sqlite_error(err, "ssh_key", fingerprint))?
        else {
            return Ok(None);
        };
        Ok(Some(row_to_ssh_key(row)?))
    }

    fn list_keys(&self) -> Result<Vec<SshKeyMetadata>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, name, key_type, fingerprint, public_key,
                       comment, key_bits, has_private_key, passphrase_protected, created_at
                FROM ssh_keys
                ORDER BY name COLLATE NOCASE ASC, id ASC
                "#,
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut keys = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| StorageError::Backend(e.to_string()))?
        {
            keys.push(row_to_ssh_key(row)?);
        }
        Ok(keys)
    }

    fn update_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let key = update_key_in_tx(&tx, key)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(key)
    }

    fn delete_key(&self, id: &KeyId) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        let affected = tx
            .execute("DELETE FROM ssh_keys WHERE id = ?1", params![id.0])
            .map_err(|err| map_sqlite_error(err, "ssh_key", &id.0))?;
        if affected == 0 {
            return Err(StorageError::NotFound {
                entity: "ssh_key",
                id: id.0.clone(),
            });
        }
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(())
    }
}

impl SettingsRepository for SqliteStorage {
    fn load_settings(&self) -> Result<AppSettings, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT key, value FROM settings")
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut settings = AppSettings::default();
        for row in rows {
            let (key, value) = row.map_err(|e| StorageError::Backend(e.to_string()))?;
            match key.as_str() {
                "theme" => settings.theme = ThemePreference::parse(&value)?,
                "terminal_font" => settings.terminal_font = value,
                "terminal_font_size" => {
                    settings.terminal_font_size =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "terminal_font_size",
                            reason: format!("invalid integer `{value}`"),
                        })?;
                }
                "scrollback_limit" => {
                    settings.scrollback_limit =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "scrollback_limit",
                            reason: format!("invalid integer `{value}`"),
                        })?;
                }
                "default_port" => {
                    settings.default_port =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "default_port",
                            reason: format!("invalid port `{value}`"),
                        })?;
                }
                "default_connection_timeout" => {
                    settings.default_connection_timeout =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "default_connection_timeout",
                            reason: format!("invalid timeout `{value}`"),
                        })?;
                }
                "keepalive_interval_secs" => {
                    settings.keepalive_interval_secs =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "keepalive_interval_secs",
                            reason: format!("invalid integer `{value}`"),
                        })?;
                }
                "confirm_before_close" => {
                    settings.confirm_before_close =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "confirm_before_close",
                            reason: format!("invalid boolean `{value}`"),
                        })?;
                }
                "copy_on_select" => {
                    settings.copy_on_select =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "copy_on_select",
                            reason: format!("invalid boolean `{value}`"),
                        })?;
                }
                "bell_enabled" => {
                    settings.bell_enabled =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "bell_enabled",
                            reason: format!("invalid boolean `{value}`"),
                        })?;
                }
                "auto_reconnect" => {
                    settings.auto_reconnect =
                        value.parse().map_err(|_| StorageError::InvalidRecord {
                            field: "auto_reconnect",
                            reason: format!("invalid boolean `{value}`"),
                        })?;
                }
                "shortcuts" => {
                    settings.shortcuts =
                        serde_json::from_str(&value).map_err(|_| StorageError::InvalidRecord {
                            field: "shortcuts",
                            reason: "invalid shortcut list".to_owned(),
                        })?;
                }
                _ => {
                    // Ignore unknown forward-compatible settings keys.
                }
            }
        }
        settings.validate()?;
        Ok(settings)
    }

    fn save_settings(&self, settings: &AppSettings) -> Result<(), StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        save_settings_in_tx(&tx, settings)?;
        tx.commit()
            .map_err(|err| StorageError::TransactionFailed(err.to_string()))?;
        Ok(())
    }

    fn reset_settings(&self) -> Result<AppSettings, StorageError> {
        let defaults = AppSettings::default();
        self.save_settings(&defaults)?;
        Ok(defaults)
    }
}

impl KnownHostsRepository for SqliteStorage {
    fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT host_pattern, algorithm, fingerprint FROM known_hosts ORDER BY host_pattern ASC, algorithm ASC",
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(KnownHostRecord {
                    host_pattern: row.get(0)?,
                    algorithm: row.get(1)?,
                    fingerprint: row.get(2)?,
                })
            })
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut records = Vec::new();
        for row in rows {
            records.push(row.map_err(|e| StorageError::Backend(e.to_string()))?);
        }
        Ok(records)
    }

    fn trust_host(&self, record: KnownHostRecord) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        trust_host_on_conn(&conn, &record)
    }

    fn remove_host(&self, host_pattern: &str) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM known_hosts WHERE host_pattern = ?1",
            params![host_pattern],
        )
        .map_err(|err| map_sqlite_error(err, "known_host", host_pattern))?;
        Ok(())
    }
}
