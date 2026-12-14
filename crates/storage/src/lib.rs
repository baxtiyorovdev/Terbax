//! Local SQLite persistence, data models, migrations, and repository interfaces for Terbax.
//!
//! # Architecture
//! - Domain models ([`SshHost`], [`SshGroup`], [`SshKeyMetadata`], [`AppSettings`]) enforce
//!   validation rules and strictly forbid storing unencrypted private key material in SQLite.
//! - Repository traits ([`HostRepository`], [`GroupRepository`], [`KeyMetadataRepository`],
//!   [`SettingsRepository`], [`KnownHostsRepository`], [`SnippetRepository`],
//!   [`ConnectionProfileRepository`]) decouple `app-core` from concrete storage.
//! - [`SqliteStorage`] shares a single WAL-enabled SQLite connection across all repositories,
//!   uses parameterized SQL exclusively, runs versioned transactional migrations, and exposes
//!   database integrity checks.
//! - [`AsyncStorage`] provides non-blocking Tokio execution off the UI thread when asynchronous
//!   database access is needed.

mod advanced;
mod async_storage;
mod error;
mod memory;
mod migrations;
mod models;
mod repositories;
mod sqlite;

pub use advanced::{
    ConnectionProfile, EnvironmentVariable, ForwardingKind, ForwardingRule, MAX_FORWARDING_RULES,
    MAX_PROFILE_ENV_VARS, MAX_PROFILE_JUMP_HOSTS, MAX_SNIPPET_CATEGORY_LEN,
    MAX_SNIPPET_COMMAND_LEN, MAX_SNIPPET_DESCRIPTION_LEN, MAX_SNIPPET_NAME_LEN, MAX_SNIPPET_TAGS,
    MAX_TAG_LEN, PreferredAuthentication, Snippet, SnippetId, SnippetQuery, normalize_tag_list,
    sort_snippets,
};
pub use async_storage::AsyncStorage;
pub use error::StorageError;
pub use memory::{
    InMemoryConnectionProfileRepository, InMemoryGroupRepository, InMemoryHostRepository,
    InMemoryKeyMetadataRepository, InMemoryKnownHostsRepository, InMemorySettingsRepository,
    InMemorySnippetRepository,
};
pub use migrations::{LATEST_SCHEMA_VERSION, MIGRATIONS, Migration};
pub use models::{
    AppSettings, AuthenticationMethod, GroupId, HostId, HostProfile, HostQuery, HostSort,
    HostSortField, IntegrityReport, KeyId, KnownHostRecord, SortDirection, SshGroup, SshHost,
    SshKeyMetadata, SshKeyType, ThemePreference, now_unix_timestamp,
};
pub use repositories::{
    ConnectionProfileRepository, GroupRepository, HostRepository, KeyMetadataRepository,
    KnownHostsRepository, SettingsRepository, SnippetRepository,
};
pub use sqlite::{SqliteStorage, SqliteTransaction};
