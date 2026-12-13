//! Typed error definitions for Terbax local persistence.

use thiserror::Error;

/// Typed errors produced by persistence, migration, and integrity operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Requested record could not be found.
    #[error("{entity} not found: {id}")]
    NotFound {
        /// Domain entity name (e.g., `"host"`, `"group"`, `"ssh_key"`).
        entity: &'static str,
        /// Identifier that was not found.
        id: String,
    },

    /// Attempted to create or rename a record that conflicts with an existing unique key.
    #[error("{entity} already exists: {id}")]
    AlreadyExists {
        /// Domain entity name.
        entity: &'static str,
        /// Conflicting identifier or unique value.
        id: String,
    },

    /// Record failed domain validation before or during persistence.
    #[error("invalid record field `{field}`: {reason}")]
    InvalidRecord {
        /// Field name that failed validation.
        field: &'static str,
        /// Human-readable validation explanation.
        reason: String,
    },

    /// A foreign key reference (such as `group_id` or `key_id`) does not exist.
    #[error("foreign key constraint violated: {0}")]
    ForeignKeyViolation(String),

    /// The SQLite database file is corrupted or is not a valid SQLite database.
    #[error("corrupted database: {0}")]
    CorruptedDatabase(String),

    /// The SQLite database file or parent directory cannot be opened or created.
    #[error("database unavailable: {0}")]
    DatabaseUnavailable(String),

    /// A schema migration failed and was rolled back.
    #[error("database migration v{version} failed: {reason}")]
    MigrationFailed {
        /// Migration version number that failed.
        version: u32,
        /// Underlying failure message.
        reason: String,
    },

    /// SQLite integrity or foreign-key check reported one or more violations.
    #[error("database integrity check failed: {}", .0.join("; "))]
    IntegrityCheckFailed(Vec<String>),

    /// A database transaction could not be started, committed, or rolled back.
    #[error("transaction error: {0}")]
    TransactionFailed(String),

    /// Underlying persistence backend encountered an unexpected lock or driver error.
    #[error("storage backend error: {0}")]
    Backend(String),
}
