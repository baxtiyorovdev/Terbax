//! Repository trait contracts consumed by `app-core` and other domain crates.

use crate::{
    AppSettings, ConnectionProfile, GroupId, HostId, HostQuery, HostSort, KeyId, KnownHostRecord,
    Snippet, SnippetId, SnippetQuery, SshGroup, SshHost, SshKeyMetadata, StorageError,
};

/// Repository contract for managing saved SSH host profiles.
pub trait HostRepository: Send + Sync {
    /// Inserts a new SSH host profile and returns the stored record.
    fn create_host(&self, host: SshHost) -> Result<SshHost, StorageError>;

    /// Looks up a single host profile by identifier.
    fn get_host(&self, id: &HostId) -> Result<Option<SshHost>, StorageError>;

    /// Lists all saved host profiles ordered according to `sort`.
    fn list_hosts(&self, sort: HostSort) -> Result<Vec<SshHost>, StorageError>;

    /// Searches, filters, and sorts saved host profiles.
    fn search_hosts(&self, query: &HostQuery) -> Result<Vec<SshHost>, StorageError>;

    /// Updates an existing host profile and returns the updated record.
    fn update_host(&self, host: SshHost) -> Result<SshHost, StorageError>;

    /// Deletes a host profile by identifier.
    fn delete_host(&self, id: &HostId) -> Result<(), StorageError>;

    /// Assigns a host to a group (`Some`) or unassigns it (`None`).
    fn assign_host_to_group(
        &self,
        host_id: &HostId,
        group_id: Option<&GroupId>,
    ) -> Result<SshHost, StorageError>;

    /// Moves all hosts currently in `from_group` into `to_group` (or unassigns them if `None`).
    ///
    /// Returns the number of host records updated.
    fn move_hosts_between_groups(
        &self,
        from_group: &GroupId,
        to_group: Option<&GroupId>,
    ) -> Result<usize, StorageError>;

    /// Lists all hosts assigned to `group_id`, ordered according to `sort`.
    fn list_hosts_in_group(
        &self,
        group_id: &GroupId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, StorageError>;

    /// Associates a managed SSH key (`Some`) with a host or removes the association (`None`).
    fn assign_key_to_host(
        &self,
        host_id: &HostId,
        key_id: Option<&KeyId>,
    ) -> Result<SshHost, StorageError>;

    /// Lists all hosts associated with `key_id`, ordered according to `sort`.
    fn list_hosts_using_key(
        &self,
        key_id: &KeyId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, StorageError>;

    /// Marks or unmarks a saved host as a favorite.
    fn set_host_favorite(&self, host_id: &HostId, favorite: bool) -> Result<SshHost, StorageError>;

    /// Records the most recent successful connection timestamp for a saved host.
    fn record_host_connected(
        &self,
        host_id: &HostId,
        timestamp: i64,
    ) -> Result<SshHost, StorageError>;
}

/// Repository contract for managing logical SSH host groups.
pub trait GroupRepository: Send + Sync {
    /// Creates a new SSH group and returns the stored record.
    fn create_group(&self, group: SshGroup) -> Result<SshGroup, StorageError>;

    /// Looks up a group by identifier.
    fn get_group(&self, id: &GroupId) -> Result<Option<SshGroup>, StorageError>;

    /// Lists all groups ordered alphabetically by name.
    fn list_groups(&self) -> Result<Vec<SshGroup>, StorageError>;

    /// Updates an existing group and returns the updated record.
    fn update_group(&self, group: SshGroup) -> Result<SshGroup, StorageError>;

    /// Deletes a group by identifier (hosts in the group become unassigned).
    fn delete_group(&self, id: &GroupId) -> Result<(), StorageError>;
}

/// Repository contract for managing public SSH key metadata.
///
/// Unencrypted private key material is never persisted through this repository.
pub trait KeyMetadataRepository: Send + Sync {
    /// Creates a new SSH key metadata record and returns the stored record.
    fn create_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError>;

    /// Looks up key metadata by identifier.
    fn get_key(&self, id: &KeyId) -> Result<Option<SshKeyMetadata>, StorageError>;

    /// Looks up key metadata by canonical SHA-256 fingerprint.
    fn get_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<SshKeyMetadata>, StorageError>;

    /// Lists all stored SSH key metadata records ordered by name.
    fn list_keys(&self) -> Result<Vec<SshKeyMetadata>, StorageError>;

    /// Updates an existing SSH key metadata record and returns the updated record.
    fn update_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError>;

    /// Deletes an SSH key metadata record by identifier.
    fn delete_key(&self, id: &KeyId) -> Result<(), StorageError>;
}

/// Repository contract for persisted application settings.
pub trait SettingsRepository: Send + Sync {
    /// Loads current application settings (falling back to defaults for unset keys).
    fn load_settings(&self) -> Result<AppSettings, StorageError>;

    /// Persists updated application settings atomically.
    fn save_settings(&self, settings: &AppSettings) -> Result<(), StorageError>;

    /// Resets persisted settings back to [`AppSettings::default`].
    fn reset_settings(&self) -> Result<AppSettings, StorageError>;
}

/// Repository contract for known host-key fingerprints.
pub trait KnownHostsRepository: Send + Sync {
    /// Lists all trusted host records.
    fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, StorageError>;

    /// Records a trusted host fingerprint.
    fn trust_host(&self, record: KnownHostRecord) -> Result<(), StorageError>;

    /// Removes all trusted entries for `host_pattern`.
    fn remove_host(&self, host_pattern: &str) -> Result<(), StorageError>;
}

/// Repository contract for reusable command snippets.
pub trait SnippetRepository: Send + Sync {
    /// Inserts a new snippet (validated and normalized) and returns the stored record.
    fn create_snippet(&self, snippet: Snippet) -> Result<Snippet, StorageError>;

    /// Looks up a snippet by identifier.
    fn get_snippet(&self, id: &SnippetId) -> Result<Option<Snippet>, StorageError>;

    /// Lists all snippets sorted by case-insensitive name.
    fn list_snippets(&self) -> Result<Vec<Snippet>, StorageError>;

    /// Searches snippets by free text, category, and tag (sorted by name).
    fn search_snippets(&self, query: &SnippetQuery) -> Result<Vec<Snippet>, StorageError>;

    /// Updates an existing snippet and returns the stored record.
    fn update_snippet(&self, snippet: Snippet) -> Result<Snippet, StorageError>;

    /// Deletes a snippet by identifier.
    fn delete_snippet(&self, id: &SnippetId) -> Result<(), StorageError>;

    /// Lists distinct non-empty categories sorted case-insensitively.
    fn list_snippet_categories(&self) -> Result<Vec<String>, StorageError>;
}

/// Repository contract for per-host advanced connection profiles.
pub trait ConnectionProfileRepository: Send + Sync {
    /// Loads the profile saved for `host_id`, if any.
    fn get_connection_profile(
        &self,
        host_id: &HostId,
    ) -> Result<Option<ConnectionProfile>, StorageError>;

    /// Creates or replaces the profile for `profile.host_id` (the host must exist).
    fn save_connection_profile(
        &self,
        profile: ConnectionProfile,
    ) -> Result<ConnectionProfile, StorageError>;

    /// Deletes the profile for `host_id` (no-op if none exists).
    fn delete_connection_profile(&self, host_id: &HostId) -> Result<(), StorageError>;

    /// Lists all saved profiles ordered by host ID.
    fn list_connection_profiles(&self) -> Result<Vec<ConnectionProfile>, StorageError>;
}
