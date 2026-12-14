//! Lightweight in-memory repository implementations for unit testing and fallback bootstrapping.

use crate::{
    AppSettings, ConnectionProfile, ConnectionProfileRepository, GroupId, GroupRepository, HostId,
    HostQuery, HostRepository, HostSort, HostSortField, KeyId, KeyMetadataRepository,
    KnownHostRecord, KnownHostsRepository, SettingsRepository, Snippet, SnippetId, SnippetQuery,
    SnippetRepository, SortDirection, SshGroup, SshHost, SshKeyMetadata, StorageError,
    now_unix_timestamp, sort_snippets,
};
use std::cmp::Ordering;
use std::sync::RwLock;

fn sort_hosts_in_place(hosts: &mut [SshHost], sort: HostSort) {
    hosts.sort_by(|a, b| {
        let ord = match sort.field {
            HostSortField::Name => a
                .name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id)),
            HostSortField::Hostname => a
                .hostname
                .to_lowercase()
                .cmp(&b.hostname.to_lowercase())
                .then_with(|| a.id.cmp(&b.id)),
            HostSortField::Port => a
                .port
                .cmp(&b.port)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
            HostSortField::CreatedAt => a
                .created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id)),
            HostSortField::UpdatedAt => a
                .updated_at
                .cmp(&b.updated_at)
                .then_with(|| a.id.cmp(&b.id)),
            HostSortField::LastConnected => {
                // Never-connected hosts always sort after connected hosts regardless of direction.
                return match (a.last_connected_at, b.last_connected_at) {
                    (Some(ta), Some(tb)) => {
                        let cmp = match sort.direction {
                            SortDirection::Ascending => ta.cmp(&tb),
                            SortDirection::Descending => tb.cmp(&ta),
                        };
                        cmp.then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    }
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                };
            }
        };
        match sort.direction {
            SortDirection::Ascending => ord,
            SortDirection::Descending => match ord {
                Ordering::Less => Ordering::Greater,
                Ordering::Equal => Ordering::Equal,
                Ordering::Greater => Ordering::Less,
            },
        }
    });
}

/// Lightweight in-memory [`HostRepository`] for unit testing.
#[derive(Debug, Default)]
pub struct InMemoryHostRepository {
    hosts: RwLock<Vec<SshHost>>,
}

impl InMemoryHostRepository {
    /// Creates an empty in-memory host repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl HostRepository for InMemoryHostRepository {
    fn create_host(&self, host: SshHost) -> Result<SshHost, StorageError> {
        host.validate()?;
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        if guard.iter().any(|h| h.id == host.id) {
            return Err(StorageError::AlreadyExists {
                entity: "host",
                id: host.id.0,
            });
        }
        guard.push(host.clone());
        Ok(host)
    }

    fn get_host(&self, id: &HostId) -> Result<Option<SshHost>, StorageError> {
        let guard = self
            .hosts
            .read()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        Ok(guard.iter().find(|host| &host.id == id).cloned())
    }

    fn list_hosts(&self, sort: HostSort) -> Result<Vec<SshHost>, StorageError> {
        let guard = self
            .hosts
            .read()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let mut result = guard.clone();
        sort_hosts_in_place(&mut result, sort);
        Ok(result)
    }

    fn search_hosts(&self, query: &HostQuery) -> Result<Vec<SshHost>, StorageError> {
        let guard = self
            .hosts
            .read()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let search = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let tag = query
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let mut results: Vec<SshHost> = guard
            .iter()
            .filter(|host| {
                if let Some(group_id) = &query.group_id
                    && host.group_id.as_ref() != Some(group_id)
                {
                    return false;
                }
                if let Some(tag_filter) = &tag
                    && !host.tags.iter().any(|t| t.to_lowercase() == *tag_filter)
                {
                    return false;
                }
                if query.favorite_only && !host.favorite {
                    return false;
                }
                if let Some(auth_method) = query.auth_method
                    && host.authentication_method != auth_method
                {
                    return false;
                }
                if let Some(needle) = &search {
                    let matches = host.name.to_lowercase().contains(needle)
                        || host.hostname.to_lowercase().contains(needle)
                        || host.username.to_lowercase().contains(needle)
                        || host.notes.to_lowercase().contains(needle)
                        || host.tags.iter().any(|t| t.to_lowercase().contains(needle));
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        sort_hosts_in_place(&mut results, query.sort);
        Ok(results)
    }

    fn update_host(&self, host: SshHost) -> Result<SshHost, StorageError> {
        host.validate()?;
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let Some(existing) = guard.iter_mut().find(|h| h.id == host.id) else {
            return Err(StorageError::NotFound {
                entity: "host",
                id: host.id.0,
            });
        };
        *existing = host.clone();
        Ok(host)
    }

    fn delete_host(&self, id: &HostId) -> Result<(), StorageError> {
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let initial_len = guard.len();
        guard.retain(|host| &host.id != id);
        if guard.len() == initial_len {
            return Err(StorageError::NotFound {
                entity: "host",
                id: id.0.clone(),
            });
        }
        Ok(())
    }

    fn assign_host_to_group(
        &self,
        host_id: &HostId,
        group_id: Option<&GroupId>,
    ) -> Result<SshHost, StorageError> {
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let Some(existing) = guard.iter_mut().find(|h| &h.id == host_id) else {
            return Err(StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            });
        };
        existing.group_id = group_id.cloned();
        existing.updated_at = now_unix_timestamp();
        Ok(existing.clone())
    }

    fn move_hosts_between_groups(
        &self,
        from_group: &GroupId,
        to_group: Option<&GroupId>,
    ) -> Result<usize, StorageError> {
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let mut moved = 0;
        let now = now_unix_timestamp();
        for host in guard.iter_mut() {
            if host.group_id.as_ref() == Some(from_group) {
                host.group_id = to_group.cloned();
                host.updated_at = now;
                moved += 1;
            }
        }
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
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let Some(existing) = guard.iter_mut().find(|h| &h.id == host_id) else {
            return Err(StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            });
        };
        existing.key_id = key_id.cloned();
        existing.updated_at = now_unix_timestamp();
        Ok(existing.clone())
    }

    fn list_hosts_using_key(
        &self,
        key_id: &KeyId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, StorageError> {
        let guard = self
            .hosts
            .read()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let mut results: Vec<SshHost> = guard
            .iter()
            .filter(|h| h.key_id.as_ref() == Some(key_id))
            .cloned()
            .collect();
        sort_hosts_in_place(&mut results, sort);
        Ok(results)
    }

    fn set_host_favorite(&self, host_id: &HostId, favorite: bool) -> Result<SshHost, StorageError> {
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let Some(existing) = guard.iter_mut().find(|h| &h.id == host_id) else {
            return Err(StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            });
        };
        existing.favorite = favorite;
        existing.updated_at = now_unix_timestamp();
        Ok(existing.clone())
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
        let mut guard = self
            .hosts
            .write()
            .map_err(|_| StorageError::Backend("host repository lock poisoned".to_owned()))?;
        let Some(existing) = guard.iter_mut().find(|h| &h.id == host_id) else {
            return Err(StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            });
        };
        existing.last_connected_at = Some(timestamp);
        Ok(existing.clone())
    }
}

/// Lightweight in-memory [`GroupRepository`] for unit testing.
#[derive(Debug, Default)]
pub struct InMemoryGroupRepository {
    groups: RwLock<Vec<SshGroup>>,
}

impl InMemoryGroupRepository {
    /// Creates an empty in-memory group repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl GroupRepository for InMemoryGroupRepository {
    fn create_group(&self, group: SshGroup) -> Result<SshGroup, StorageError> {
        group.validate()?;
        let mut guard = self
            .groups
            .write()
            .map_err(|_| StorageError::Backend("group repository lock poisoned".to_owned()))?;
        if guard
            .iter()
            .any(|g| g.id == group.id || g.name == group.name)
        {
            return Err(StorageError::AlreadyExists {
                entity: "group",
                id: group.id.0,
            });
        }
        guard.push(group.clone());
        Ok(group)
    }

    fn get_group(&self, id: &GroupId) -> Result<Option<SshGroup>, StorageError> {
        let guard = self
            .groups
            .read()
            .map_err(|_| StorageError::Backend("group repository lock poisoned".to_owned()))?;
        Ok(guard.iter().find(|g| &g.id == id).cloned())
    }

    fn list_groups(&self) -> Result<Vec<SshGroup>, StorageError> {
        let guard = self
            .groups
            .read()
            .map_err(|_| StorageError::Backend("group repository lock poisoned".to_owned()))?;
        let mut groups = guard.clone();
        groups.sort_by_key(|a| a.name.to_lowercase());
        Ok(groups)
    }

    fn update_group(&self, group: SshGroup) -> Result<SshGroup, StorageError> {
        group.validate()?;
        let mut guard = self
            .groups
            .write()
            .map_err(|_| StorageError::Backend("group repository lock poisoned".to_owned()))?;
        if guard
            .iter()
            .any(|g| g.id != group.id && g.name == group.name)
        {
            return Err(StorageError::AlreadyExists {
                entity: "group",
                id: group.name,
            });
        }
        let Some(existing) = guard.iter_mut().find(|g| g.id == group.id) else {
            return Err(StorageError::NotFound {
                entity: "group",
                id: group.id.0,
            });
        };
        *existing = group.clone();
        Ok(group)
    }

    fn delete_group(&self, id: &GroupId) -> Result<(), StorageError> {
        let mut guard = self
            .groups
            .write()
            .map_err(|_| StorageError::Backend("group repository lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|g| &g.id != id);
        if guard.len() == before {
            return Err(StorageError::NotFound {
                entity: "group",
                id: id.0.clone(),
            });
        }
        Ok(())
    }
}

/// Lightweight in-memory [`KeyMetadataRepository`] for unit testing.
#[derive(Debug, Default)]
pub struct InMemoryKeyMetadataRepository {
    keys: RwLock<Vec<SshKeyMetadata>>,
}

impl InMemoryKeyMetadataRepository {
    /// Creates an empty in-memory SSH key metadata repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyMetadataRepository for InMemoryKeyMetadataRepository {
    fn create_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        key.validate()?;
        let mut guard = self
            .keys
            .write()
            .map_err(|_| StorageError::Backend("key repository lock poisoned".to_owned()))?;
        if guard
            .iter()
            .any(|k| k.id == key.id || k.fingerprint == key.fingerprint)
        {
            return Err(StorageError::AlreadyExists {
                entity: "ssh_key",
                id: key.id.0,
            });
        }
        guard.push(key.clone());
        Ok(key)
    }

    fn get_key(&self, id: &KeyId) -> Result<Option<SshKeyMetadata>, StorageError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| StorageError::Backend("key repository lock poisoned".to_owned()))?;
        Ok(guard.iter().find(|k| &k.id == id).cloned())
    }

    fn get_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<SshKeyMetadata>, StorageError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| StorageError::Backend("key repository lock poisoned".to_owned()))?;
        Ok(guard.iter().find(|k| k.fingerprint == fingerprint).cloned())
    }

    fn list_keys(&self) -> Result<Vec<SshKeyMetadata>, StorageError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| StorageError::Backend("key repository lock poisoned".to_owned()))?;
        let mut keys = guard.clone();
        keys.sort_by_key(|a| a.name.to_lowercase());
        Ok(keys)
    }

    fn update_key(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, StorageError> {
        key.validate()?;
        let mut guard = self
            .keys
            .write()
            .map_err(|_| StorageError::Backend("key repository lock poisoned".to_owned()))?;
        let Some(existing) = guard.iter_mut().find(|k| k.id == key.id) else {
            return Err(StorageError::NotFound {
                entity: "ssh_key",
                id: key.id.0,
            });
        };
        *existing = key.clone();
        Ok(key)
    }

    fn delete_key(&self, id: &KeyId) -> Result<(), StorageError> {
        let mut guard = self
            .keys
            .write()
            .map_err(|_| StorageError::Backend("key repository lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|k| &k.id != id);
        if guard.len() == before {
            return Err(StorageError::NotFound {
                entity: "ssh_key",
                id: id.0.clone(),
            });
        }
        Ok(())
    }
}

/// Lightweight in-memory [`SettingsRepository`] for unit testing.
#[derive(Debug, Default)]
pub struct InMemorySettingsRepository {
    settings: RwLock<AppSettings>,
}

impl InMemorySettingsRepository {
    /// Creates an in-memory settings repository seeded with defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SettingsRepository for InMemorySettingsRepository {
    fn load_settings(&self) -> Result<AppSettings, StorageError> {
        let guard = self
            .settings
            .read()
            .map_err(|_| StorageError::Backend("settings repository lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    fn save_settings(&self, settings: &AppSettings) -> Result<(), StorageError> {
        settings.validate()?;
        let mut guard = self
            .settings
            .write()
            .map_err(|_| StorageError::Backend("settings repository lock poisoned".to_owned()))?;
        *guard = settings.clone();
        Ok(())
    }

    fn reset_settings(&self) -> Result<AppSettings, StorageError> {
        let defaults = AppSettings::default();
        self.save_settings(&defaults)?;
        Ok(defaults)
    }
}

/// Lightweight in-memory [`KnownHostsRepository`] for unit testing and fallback bootstrapping.
#[derive(Debug, Default)]
pub struct InMemoryKnownHostsRepository {
    records: RwLock<Vec<KnownHostRecord>>,
}

impl InMemoryKnownHostsRepository {
    /// Creates an empty in-memory known-hosts repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KnownHostsRepository for InMemoryKnownHostsRepository {
    fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, StorageError> {
        let guard = self.records.read().map_err(|_| {
            StorageError::Backend("known_hosts repository lock poisoned".to_owned())
        })?;
        let mut out = guard.clone();
        out.sort_by(|a, b| {
            a.host_pattern
                .cmp(&b.host_pattern)
                .then_with(|| a.algorithm.cmp(&b.algorithm))
        });
        Ok(out)
    }

    fn trust_host(&self, record: KnownHostRecord) -> Result<(), StorageError> {
        if record.host_pattern.trim().is_empty()
            || record.algorithm.trim().is_empty()
            || record.fingerprint.trim().is_empty()
        {
            return Err(StorageError::InvalidRecord {
                field: "known_host",
                reason: "host_pattern, algorithm, and fingerprint must not be empty".to_owned(),
            });
        }
        let mut guard = self.records.write().map_err(|_| {
            StorageError::Backend("known_hosts repository lock poisoned".to_owned())
        })?;
        if let Some(existing) = guard
            .iter_mut()
            .find(|r| r.host_pattern == record.host_pattern && r.algorithm == record.algorithm)
        {
            existing.fingerprint = record.fingerprint;
        } else {
            guard.push(record);
        }
        Ok(())
    }

    fn remove_host(&self, host_pattern: &str) -> Result<(), StorageError> {
        let mut guard = self.records.write().map_err(|_| {
            StorageError::Backend("known_hosts repository lock poisoned".to_owned())
        })?;
        guard.retain(|r| r.host_pattern != host_pattern);
        Ok(())
    }
}

/// In-memory [`SnippetRepository`] for tests and storage-less fallback.
#[derive(Debug, Default)]
pub struct InMemorySnippetRepository {
    snippets: RwLock<Vec<Snippet>>,
}

impl InMemorySnippetRepository {
    /// Creates an empty in-memory snippet repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn poisoned() -> StorageError {
        StorageError::Backend("snippet repository lock poisoned".to_owned())
    }
}

impl SnippetRepository for InMemorySnippetRepository {
    fn create_snippet(&self, snippet: Snippet) -> Result<Snippet, StorageError> {
        let snippet = snippet.normalized();
        snippet.validate()?;
        let mut guard = self.snippets.write().map_err(|_| Self::poisoned())?;
        if guard.iter().any(|s| s.id == snippet.id) {
            return Err(StorageError::AlreadyExists {
                entity: "snippet",
                id: snippet.id.0,
            });
        }
        guard.push(snippet.clone());
        Ok(snippet)
    }

    fn get_snippet(&self, id: &SnippetId) -> Result<Option<Snippet>, StorageError> {
        let guard = self.snippets.read().map_err(|_| Self::poisoned())?;
        Ok(guard.iter().find(|s| &s.id == id).cloned())
    }

    fn list_snippets(&self) -> Result<Vec<Snippet>, StorageError> {
        let mut all = self.snippets.read().map_err(|_| Self::poisoned())?.clone();
        sort_snippets(&mut all);
        Ok(all)
    }

    fn search_snippets(&self, query: &SnippetQuery) -> Result<Vec<Snippet>, StorageError> {
        let mut found: Vec<Snippet> = self
            .snippets
            .read()
            .map_err(|_| Self::poisoned())?
            .iter()
            .filter(|s| query.matches(s))
            .cloned()
            .collect();
        sort_snippets(&mut found);
        Ok(found)
    }

    fn update_snippet(&self, snippet: Snippet) -> Result<Snippet, StorageError> {
        let snippet = snippet.normalized();
        snippet.validate()?;
        let mut guard = self.snippets.write().map_err(|_| Self::poisoned())?;
        let slot = guard
            .iter_mut()
            .find(|s| s.id == snippet.id)
            .ok_or_else(|| StorageError::NotFound {
                entity: "snippet",
                id: snippet.id.0.clone(),
            })?;
        *slot = snippet.clone();
        Ok(snippet)
    }

    fn delete_snippet(&self, id: &SnippetId) -> Result<(), StorageError> {
        let mut guard = self.snippets.write().map_err(|_| Self::poisoned())?;
        let before = guard.len();
        guard.retain(|s| &s.id != id);
        if guard.len() == before {
            return Err(StorageError::NotFound {
                entity: "snippet",
                id: id.0.clone(),
            });
        }
        Ok(())
    }

    fn list_snippet_categories(&self) -> Result<Vec<String>, StorageError> {
        let guard = self.snippets.read().map_err(|_| Self::poisoned())?;
        Ok(distinct_categories(
            guard.iter().map(|s| s.category.as_str()),
        ))
    }
}

/// Returns distinct non-empty categories, de-duplicated and sorted case-insensitively.
pub(crate) fn distinct_categories<'a>(categories: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for category in categories.map(str::trim).filter(|c| !c.is_empty()) {
        if !out.iter().any(|c| c.eq_ignore_ascii_case(category)) {
            out.push(category.to_owned());
        }
    }
    out.sort_by_key(|c| c.to_lowercase());
    out
}

/// In-memory [`ConnectionProfileRepository`].
///
/// Unlike the SQLite implementation it cannot verify that the referenced host exists.
#[derive(Debug, Default)]
pub struct InMemoryConnectionProfileRepository {
    profiles: RwLock<Vec<ConnectionProfile>>,
}

impl InMemoryConnectionProfileRepository {
    /// Creates an empty in-memory profile repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn poisoned() -> StorageError {
        StorageError::Backend("connection profile repository lock poisoned".to_owned())
    }
}

impl ConnectionProfileRepository for InMemoryConnectionProfileRepository {
    fn get_connection_profile(
        &self,
        host_id: &HostId,
    ) -> Result<Option<ConnectionProfile>, StorageError> {
        let guard = self.profiles.read().map_err(|_| Self::poisoned())?;
        Ok(guard.iter().find(|p| &p.host_id == host_id).cloned())
    }

    fn save_connection_profile(
        &self,
        mut profile: ConnectionProfile,
    ) -> Result<ConnectionProfile, StorageError> {
        profile.validate()?;
        profile.updated_at = now_unix_timestamp();
        let mut guard = self.profiles.write().map_err(|_| Self::poisoned())?;
        if let Some(slot) = guard.iter_mut().find(|p| p.host_id == profile.host_id) {
            *slot = profile.clone();
        } else {
            guard.push(profile.clone());
        }
        Ok(profile)
    }

    fn delete_connection_profile(&self, host_id: &HostId) -> Result<(), StorageError> {
        let mut guard = self.profiles.write().map_err(|_| Self::poisoned())?;
        guard.retain(|p| &p.host_id != host_id);
        Ok(())
    }

    fn list_connection_profiles(&self) -> Result<Vec<ConnectionProfile>, StorageError> {
        let mut all = self.profiles.read().map_err(|_| Self::poisoned())?.clone();
        all.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        Ok(all)
    }
}
