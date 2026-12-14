//! SQLite implementations of [`SnippetRepository`] and [`ConnectionProfileRepository`].
//!
//! Profile list fields (environment, forwarding rules, jump chain) are stored as JSON via
//! private DTOs so the public domain models stay independent of the storage format.

use super::{SqliteStorage, map_sqlite_error};
use crate::memory::distinct_categories;
use crate::{
    ConnectionProfile, ConnectionProfileRepository, EnvironmentVariable, ForwardingKind,
    ForwardingRule, HostId, PreferredAuthentication, Snippet, SnippetId, SnippetQuery,
    SnippetRepository, StorageError, now_unix_timestamp, sort_snippets,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn backend(err: impl ToString) -> StorageError {
    StorageError::Backend(err.to_string())
}

// ---------------------------------------------------------------------------
// Snippets
// ---------------------------------------------------------------------------

const SNIPPET_COLUMNS: &str = "id, name, description, command, category, created_at, updated_at";

fn row_to_snippet(row: &Row<'_>) -> rusqlite::Result<Snippet> {
    Ok(Snippet {
        id: SnippetId(row.get(0)?),
        name: row.get(1)?,
        description: row.get(2)?,
        command: row.get(3)?,
        category: row.get(4)?,
        tags: Vec::new(),
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn load_all_snippets(conn: &Connection) -> Result<Vec<Snippet>, StorageError> {
    let mut stmt = conn
        .prepare(&format!("SELECT {SNIPPET_COLUMNS} FROM snippets"))
        .map_err(backend)?;
    let mut snippets = stmt
        .query_map([], row_to_snippet)
        .map_err(backend)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(backend)?;

    let mut tag_stmt = conn
        .prepare("SELECT snippet_id, tag FROM snippet_tags ORDER BY tag ASC")
        .map_err(backend)?;
    let mut tags: HashMap<String, Vec<String>> = HashMap::new();
    for row in tag_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(backend)?
    {
        let (id, tag) = row.map_err(backend)?;
        tags.entry(id).or_default().push(tag);
    }
    for snippet in &mut snippets {
        snippet.tags = tags.remove(&snippet.id.0).unwrap_or_default();
    }
    sort_snippets(&mut snippets);
    Ok(snippets)
}

fn replace_snippet_tags(tx: &Transaction<'_>, snippet: &Snippet) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM snippet_tags WHERE snippet_id = ?1",
        params![snippet.id.0],
    )
    .map_err(|e| map_sqlite_error(e, "snippet", &snippet.id.0))?;
    for tag in &snippet.tags {
        tx.execute(
            "INSERT INTO snippet_tags (snippet_id, tag) VALUES (?1, ?2)",
            params![snippet.id.0, tag],
        )
        .map_err(|e| map_sqlite_error(e, "snippet", &snippet.id.0))?;
    }
    Ok(())
}

pub(super) fn insert_snippet_in_tx(
    tx: &Transaction<'_>,
    snippet: Snippet,
) -> Result<Snippet, StorageError> {
    let snippet = snippet.normalized();
    snippet.validate()?;
    tx.execute(
        &format!("INSERT INTO snippets ({SNIPPET_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"),
        params![
            snippet.id.0,
            snippet.name,
            snippet.description,
            snippet.command,
            snippet.category,
            snippet.created_at,
            snippet.updated_at
        ],
    )
    .map_err(|e| map_sqlite_error(e, "snippet", &snippet.id.0))?;
    replace_snippet_tags(tx, &snippet)?;
    Ok(snippet)
}

pub(super) fn update_snippet_in_tx(
    tx: &Transaction<'_>,
    snippet: Snippet,
) -> Result<Snippet, StorageError> {
    let snippet = snippet.normalized();
    snippet.validate()?;
    let changed = tx
        .execute(
            "UPDATE snippets SET name = ?2, description = ?3, command = ?4, category = ?5, \
             updated_at = ?6 WHERE id = ?1",
            params![
                snippet.id.0,
                snippet.name,
                snippet.description,
                snippet.command,
                snippet.category,
                snippet.updated_at
            ],
        )
        .map_err(|e| map_sqlite_error(e, "snippet", &snippet.id.0))?;
    if changed == 0 {
        return Err(StorageError::NotFound {
            entity: "snippet",
            id: snippet.id.0,
        });
    }
    replace_snippet_tags(tx, &snippet)?;
    Ok(snippet)
}

impl SnippetRepository for SqliteStorage {
    fn create_snippet(&self, snippet: Snippet) -> Result<Snippet, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(backend)?;
        let saved = insert_snippet_in_tx(&tx, snippet)?;
        tx.commit().map_err(backend)?;
        Ok(saved)
    }

    fn get_snippet(&self, id: &SnippetId) -> Result<Option<Snippet>, StorageError> {
        let conn = self.lock_conn()?;
        let snippet = conn
            .query_row(
                &format!("SELECT {SNIPPET_COLUMNS} FROM snippets WHERE id = ?1"),
                params![id.0],
                row_to_snippet,
            )
            .optional()
            .map_err(backend)?;
        let Some(mut snippet) = snippet else {
            return Ok(None);
        };
        let mut stmt = conn
            .prepare("SELECT tag FROM snippet_tags WHERE snippet_id = ?1 ORDER BY tag ASC")
            .map_err(backend)?;
        snippet.tags = stmt
            .query_map(params![id.0], |r| r.get::<_, String>(0))
            .map_err(backend)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(backend)?;
        Ok(Some(snippet))
    }

    fn list_snippets(&self) -> Result<Vec<Snippet>, StorageError> {
        let conn = self.lock_conn()?;
        load_all_snippets(&conn)
    }

    fn search_snippets(&self, query: &SnippetQuery) -> Result<Vec<Snippet>, StorageError> {
        // Snippet libraries are small; filtering in Rust keeps matching semantics identical
        // across backends (multi-term, case-insensitive, tag-aware).
        let conn = self.lock_conn()?;
        Ok(load_all_snippets(&conn)?
            .into_iter()
            .filter(|s| query.matches(s))
            .collect())
    }

    fn update_snippet(&self, snippet: Snippet) -> Result<Snippet, StorageError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(backend)?;
        let saved = update_snippet_in_tx(&tx, snippet)?;
        tx.commit().map_err(backend)?;
        Ok(saved)
    }

    fn delete_snippet(&self, id: &SnippetId) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        let removed = conn
            .execute("DELETE FROM snippets WHERE id = ?1", params![id.0])
            .map_err(|e| map_sqlite_error(e, "snippet", &id.0))?;
        if removed == 0 {
            return Err(StorageError::NotFound {
                entity: "snippet",
                id: id.0.clone(),
            });
        }
        Ok(())
    }

    fn list_snippet_categories(&self) -> Result<Vec<String>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT DISTINCT category FROM snippets WHERE category <> ''")
            .map_err(backend)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(backend)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(backend)?;
        Ok(distinct_categories(rows.iter().map(String::as_str)))
    }
}

// ---------------------------------------------------------------------------
// Connection profiles
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct EnvDto {
    name: String,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct RuleDto {
    id: String,
    #[serde(default)]
    label: String,
    kind: String,
    bind_address: String,
    bind_port: u16,
    #[serde(default)]
    target_host: String,
    #[serde(default)]
    target_port: u16,
    #[serde(default)]
    allow_non_loopback: bool,
    #[serde(default)]
    auto_start: bool,
}

fn to_json<T: Serialize>(value: &T) -> Result<String, StorageError> {
    serde_json::to_string(value).map_err(backend)
}

fn from_json<T: for<'de> Deserialize<'de>>(
    field: &'static str,
    raw: &str,
) -> Result<T, StorageError> {
    serde_json::from_str(raw).map_err(|e| StorageError::InvalidRecord {
        field,
        reason: format!("stored JSON is invalid: {e}"),
    })
}

const PROFILE_COLUMNS: &str = "host_id, connect_timeout_secs, keepalive_interval_secs, \
     preferred_auth, terminal_type, compression, environment_json, forwarding_rules_json, \
     jump_host_ids_json, proxy_command, updated_at";

struct RawProfile {
    host_id: String,
    connect_timeout_secs: Option<u32>,
    keepalive_interval_secs: Option<u32>,
    preferred_auth: String,
    terminal_type: String,
    compression: bool,
    environment_json: String,
    forwarding_rules_json: String,
    jump_host_ids_json: String,
    proxy_command: Option<String>,
    updated_at: i64,
}

fn row_to_raw_profile(row: &Row<'_>) -> rusqlite::Result<RawProfile> {
    Ok(RawProfile {
        host_id: row.get(0)?,
        connect_timeout_secs: row.get(1)?,
        keepalive_interval_secs: row.get(2)?,
        preferred_auth: row.get(3)?,
        terminal_type: row.get(4)?,
        compression: row.get(5)?,
        environment_json: row.get(6)?,
        forwarding_rules_json: row.get(7)?,
        jump_host_ids_json: row.get(8)?,
        proxy_command: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn decode_profile(raw: RawProfile) -> Result<ConnectionProfile, StorageError> {
    let environment: Vec<EnvDto> = from_json("environment", &raw.environment_json)?;
    let rules: Vec<RuleDto> = from_json("forwarding_rules", &raw.forwarding_rules_json)?;
    let jumps: Vec<String> = from_json("jump_host_ids", &raw.jump_host_ids_json)?;
    let forwarding_rules = rules
        .into_iter()
        .map(|r| {
            Ok(ForwardingRule {
                id: r.id,
                label: r.label,
                kind: ForwardingKind::parse(&r.kind)?,
                bind_address: r.bind_address,
                bind_port: r.bind_port,
                target_host: r.target_host,
                target_port: r.target_port,
                allow_non_loopback: r.allow_non_loopback,
                auto_start: r.auto_start,
            })
        })
        .collect::<Result<Vec<_>, StorageError>>()?;
    let profile = ConnectionProfile {
        host_id: HostId(raw.host_id),
        connect_timeout_secs: raw.connect_timeout_secs,
        keepalive_interval_secs: raw.keepalive_interval_secs,
        preferred_auth: PreferredAuthentication::parse(&raw.preferred_auth)?,
        terminal_type: raw.terminal_type,
        environment: environment
            .into_iter()
            .map(|e| EnvironmentVariable {
                name: e.name,
                value: e.value,
            })
            .collect(),
        compression: raw.compression,
        forwarding_rules,
        jump_host_ids: jumps.into_iter().map(HostId).collect(),
        proxy_command: raw.proxy_command,
        updated_at: raw.updated_at,
    };
    profile.validate()?;
    Ok(profile)
}

pub(super) fn save_connection_profile_on_conn(
    conn: &Connection,
    mut profile: ConnectionProfile,
) -> Result<ConnectionProfile, StorageError> {
    profile.validate()?;
    profile.updated_at = now_unix_timestamp();
    let environment = to_json(
        &profile
            .environment
            .iter()
            .map(|e| EnvDto {
                name: e.name.clone(),
                value: e.value.clone(),
            })
            .collect::<Vec<_>>(),
    )?;
    let rules = to_json(
        &profile
            .forwarding_rules
            .iter()
            .map(|r| RuleDto {
                id: r.id.clone(),
                label: r.label.clone(),
                kind: r.kind.as_str().to_owned(),
                bind_address: r.bind_address.clone(),
                bind_port: r.bind_port,
                target_host: r.target_host.clone(),
                target_port: r.target_port,
                allow_non_loopback: r.allow_non_loopback,
                auto_start: r.auto_start,
            })
            .collect::<Vec<_>>(),
    )?;
    let jumps = to_json(
        &profile
            .jump_host_ids
            .iter()
            .map(|h| h.0.clone())
            .collect::<Vec<_>>(),
    )?;
    conn.execute(
        &format!(
            "INSERT INTO connection_profiles ({PROFILE_COLUMNS}) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT(host_id) DO UPDATE SET \
             connect_timeout_secs = excluded.connect_timeout_secs, \
             keepalive_interval_secs = excluded.keepalive_interval_secs, \
             preferred_auth = excluded.preferred_auth, \
             terminal_type = excluded.terminal_type, \
             compression = excluded.compression, \
             environment_json = excluded.environment_json, \
             forwarding_rules_json = excluded.forwarding_rules_json, \
             jump_host_ids_json = excluded.jump_host_ids_json, \
             proxy_command = excluded.proxy_command, \
             updated_at = excluded.updated_at"
        ),
        params![
            profile.host_id.0,
            profile.connect_timeout_secs,
            profile.keepalive_interval_secs,
            profile.preferred_auth.as_str(),
            profile.terminal_type,
            profile.compression,
            environment,
            rules,
            jumps,
            profile.proxy_command,
            profile.updated_at
        ],
    )
    .map_err(|e| {
        match map_sqlite_error(e, "connection_profile", &profile.host_id.0) {
            StorageError::ForeignKeyViolation(_) => StorageError::NotFound {
                entity: "host",
                id: profile.host_id.0.clone(),
            },
            other => other,
        }
    })?;
    Ok(profile)
}

impl ConnectionProfileRepository for SqliteStorage {
    fn get_connection_profile(
        &self,
        host_id: &HostId,
    ) -> Result<Option<ConnectionProfile>, StorageError> {
        let conn = self.lock_conn()?;
        let raw = conn
            .query_row(
                &format!("SELECT {PROFILE_COLUMNS} FROM connection_profiles WHERE host_id = ?1"),
                params![host_id.0],
                row_to_raw_profile,
            )
            .optional()
            .map_err(backend)?;
        raw.map(decode_profile).transpose()
    }

    fn save_connection_profile(
        &self,
        profile: ConnectionProfile,
    ) -> Result<ConnectionProfile, StorageError> {
        let conn = self.lock_conn()?;
        save_connection_profile_on_conn(&conn, profile)
    }

    fn delete_connection_profile(&self, host_id: &HostId) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM connection_profiles WHERE host_id = ?1",
            params![host_id.0],
        )
        .map_err(|e| map_sqlite_error(e, "connection_profile", &host_id.0))?;
        Ok(())
    }

    fn list_connection_profiles(&self) -> Result<Vec<ConnectionProfile>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {PROFILE_COLUMNS} FROM connection_profiles ORDER BY host_id ASC"
            ))
            .map_err(backend)?;
        let raws = stmt
            .query_map([], row_to_raw_profile)
            .map_err(backend)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(backend)?;
        raws.into_iter().map(decode_profile).collect()
    }
}
