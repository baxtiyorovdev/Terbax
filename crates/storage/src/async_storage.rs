//! Non-blocking Tokio wrapper around [`SqliteStorage`].
//!
//! Dispatches SQLite operations onto Tokio's blocking thread pool via
//! `tokio::task::spawn_blocking` so UI threads and async event loops are never
//! stalled by disk I/O, while reusing the single underlying SQLite connection.

use crate::{
    AppSettings, GroupId, GroupRepository, HostId, HostQuery, HostRepository, HostSort,
    IntegrityReport, KeyId, KeyMetadataRepository, SettingsRepository, SqliteStorage, SshGroup,
    SshHost, SshKeyMetadata, StorageError,
};
use std::sync::Arc;

/// Async facade for executing [`SqliteStorage`] operations without blocking the caller's thread.
#[derive(Debug, Clone)]
pub struct AsyncStorage {
    inner: Arc<SqliteStorage>,
}

impl AsyncStorage {
    /// Wraps an existing [`SqliteStorage`] handle so callers share a single SQLite connection.
    #[must_use]
    pub fn new(storage: Arc<SqliteStorage>) -> Self {
        Self { inner: storage }
    }

    /// Returns a reference to the underlying synchronous [`SqliteStorage`].
    #[must_use]
    pub fn inner(&self) -> &Arc<SqliteStorage> {
        &self.inner
    }

    async fn run<F, T>(&self, task: F) -> Result<T, StorageError>
    where
        F: FnOnce(&SqliteStorage) -> Result<T, StorageError> + Send + 'static,
        T: Send + 'static,
    {
        let storage = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || task(&storage))
            .await
            .map_err(|err| StorageError::Backend(format!("async storage worker failed: {err}")))?
    }

    // ---- Hosts ----

    /// Inserts a new SSH host off the UI/async thread.
    pub async fn create_host(&self, host: SshHost) -> Result<SshHost, StorageError> {
        self.run(move |db| db.create_host(host)).await
    }

    /// Looks up a single host by identifier off the UI/async thread.
    pub async fn get_host(&self, id: HostId) -> Result<Option<SshHost>, StorageError> {
        self.run(move |db| db.get_host(&id)).await
    }

    /// Lists all hosts ordered by `sort` off the UI/async thread.
    pub async fn list_hosts(&self, sort: HostSort) -> Result<Vec<SshHost>, StorageError> {
        self.run(move |db| db.list_hosts(sort)).await
    }

    /// Searches and filters hosts off the UI/async thread.
    pub async fn search_hosts(&self, query: HostQuery) -> Result<Vec<SshHost>, StorageError> {
        self.run(move |db| db.search_hosts(&query)).await
    }

    /// Updates an existing host off the UI/async thread.
    pub async fn update_host(&self, host: SshHost) -> Result<SshHost, StorageError> {
        self.run(move |db| db.update_host(host)).await
    }

    /// Deletes a host off the UI/async thread.
    pub async fn delete_host(&self, id: HostId) -> Result<(), StorageError> {
        self.run(move |db| db.delete_host(&id)).await
    }

    /// Assigns a host to a group (or unassigns it) off the UI/async thread.
    pub async fn assign_host_to_group(
        &self,
        host_id: HostId,
        group_id: Option<GroupId>,
    ) -> Result<SshHost, StorageError> {
        self.run(move |db| db.assign_host_to_group(&host_id, group_id.as_ref()))
            .await
    }

    /// Moves all hosts from `from_group` to `to_group` off the UI/async thread.
    pub async fn move_hosts_between_groups(
        &self,
        from_group: GroupId,
        to_group: Option<GroupId>,
    ) -> Result<usize, StorageError> {
        self.run(move |db| db.move_hosts_between_groups(&from_group, to_group.as_ref()))
            .await
    }

    /// Marks or unmarks a host as favorite off the UI/async thread.
    pub async fn set_host_favorite(
        &self,
        host_id: HostId,
        favorite: bool,
    ) -> Result<SshHost, StorageError> {
        self.run(move |db| db.set_host_favorite(&host_id, favorite))
            .await
    }

    /// Records the most recent successful SSH connection timestamp off the UI/async thread.
    pub async fn record_host_connected(
        &self,
        host_id: HostId,
        timestamp: i64,
    ) -> Result<SshHost, StorageError> {
        self.run(move |db| db.record_host_connected(&host_id, timestamp))
            .await
    }

    // ---- Groups ----

    /// Creates a new SSH group off the UI/async thread.
    pub async fn create_group(&self, group: SshGroup) -> Result<SshGroup, StorageError> {
        self.run(move |db| db.create_group(group)).await
    }

    /// Lists all SSH groups off the UI/async thread.
    pub async fn list_groups(&self) -> Result<Vec<SshGroup>, StorageError> {
        self.run(|db| db.list_groups()).await
    }

    /// Updates an SSH group off the UI/async thread.
    pub async fn update_group(&self, group: SshGroup) -> Result<SshGroup, StorageError> {
        self.run(move |db| db.update_group(group)).await
    }

    /// Deletes an SSH group off the UI/async thread.
    pub async fn delete_group(&self, id: GroupId) -> Result<(), StorageError> {
        self.run(move |db| db.delete_group(&id)).await
    }

    // ---- SSH Key Metadata ----

    /// Creates an SSH key metadata record off the UI/async thread.
    pub async fn create_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        self.run(move |db| db.create_key(key)).await
    }

    /// Lists all SSH key metadata records off the UI/async thread.
    pub async fn list_keys(&self) -> Result<Vec<SshKeyMetadata>, StorageError> {
        self.run(|db| db.list_keys()).await
    }

    /// Updates an SSH key metadata record off the UI/async thread.
    pub async fn update_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        self.run(move |db| db.update_key(key)).await
    }

    /// Deletes an SSH key metadata record off the UI/async thread.
    pub async fn delete_key(&self, id: KeyId) -> Result<(), StorageError> {
        self.run(move |db| db.delete_key(&id)).await
    }

    // ---- Settings & Integrity ----

    /// Loads persisted application settings off the UI/async thread.
    pub async fn load_settings(&self) -> Result<AppSettings, StorageError> {
        self.run(|db| db.load_settings()).await
    }

    /// Saves application settings off the UI/async thread.
    pub async fn save_settings(&self, settings: AppSettings) -> Result<(), StorageError> {
        self.run(move |db| db.save_settings(&settings)).await
    }

    /// Runs a SQLite integrity check off the UI/async thread.
    pub async fn check_integrity(&self) -> Result<IntegrityReport, StorageError> {
        self.run(|db| db.check_integrity()).await
    }
}
