//! Local SQLite persistence, data models, migrations, and repository interfaces for Terbax.
//!
//! # Architecture
//! - Domain models ([`SshHost`], [`SshGroup`], [`SshKeyMetadata`], [`AppSettings`]) enforce
//!   validation rules and strictly forbid storing unencrypted private key material in SQLite.
//! - Repository traits ([`HostRepository`], [`GroupRepository`], [`KeyMetadataRepository`],
//!   [`SettingsRepository`], [`KnownHostsRepository`]) decouple `app-core` from concrete storage.
//! - [`SqliteStorage`] shares a single WAL-enabled SQLite connection across all repositories,
//!   uses parameterized SQL exclusively, runs versioned transactional migrations, and exposes
//!   database integrity checks.
//! - [`AsyncStorage`] provides non-blocking Tokio execution off the UI thread when asynchronous
//!   database access is needed.

mod async_storage;
mod error;
mod memory;
mod migrations;
mod models;
mod repositories;
mod sqlite;

pub use async_storage::AsyncStorage;
pub use error::StorageError;
pub use memory::{
    InMemoryGroupRepository, InMemoryHostRepository, InMemoryKeyMetadataRepository,
    InMemoryKnownHostsRepository, InMemorySettingsRepository,
};
pub use migrations::{LATEST_SCHEMA_VERSION, MIGRATIONS, Migration};
pub use models::{
    AppSettings, AuthenticationMethod, GroupId, HostId, HostProfile, HostQuery, HostSort,
    HostSortField, IntegrityReport, KeyId, KnownHostRecord, SortDirection, SshGroup, SshHost,
    SshKeyMetadata, SshKeyType, ThemePreference, now_unix_timestamp,
};
pub use repositories::{
    GroupRepository, HostRepository, KeyMetadataRepository, KnownHostsRepository,
    SettingsRepository,
};
pub use sqlite::{SqliteStorage, SqliteTransaction};
