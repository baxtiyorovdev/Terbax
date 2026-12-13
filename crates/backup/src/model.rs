//! Serialized JSON record schema for `.sshx` data entries and its validation.
//!
//! Records are decoupled from the storage domain models so the on-disk format can
//! evolve independently. Unknown JSON fields are ignored (forward compatibility);
//! every known field is strictly typed and domain-validated on import.

use crate::BackupError;
use crate::format::ENTRY_SCHEMA_VERSION;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use storage::{
    AppSettings, AuthenticationMethod, GroupId, HostId, KeyId, KnownHostRecord, SshGroup, SshHost,
    SshKeyMetadata, SshKeyType, ThemePreference,
};

/// Maximum length of identifiers stored in archives.
const MAX_ID_LEN: usize = 128;
/// Maximum length of short text fields (names, hostnames, usernames).
const MAX_SHORT_TEXT: usize = 512;
/// Maximum length of long text fields (notes, descriptions, public keys).
const MAX_LONG_TEXT: usize = 64 * 1024;
/// Maximum number of tags per host.
const MAX_TAGS: usize = 256;

/// `hosts.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HostsFile {
    pub schema_version: u32,
    pub hosts: Vec<HostRecord>,
}

/// `groups.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GroupsFile {
    pub schema_version: u32,
    pub groups: Vec<GroupRecord>,
}

/// `preferences.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PreferencesFile {
    pub schema_version: u32,
    pub settings: SettingsRecord,
}

/// `keys/index.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeysFile {
    pub schema_version: u32,
    pub keys: Vec<KeyRecord>,
}

/// `metadata/known_hosts.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KnownHostsFile {
    pub schema_version: u32,
    pub known_hosts: Vec<KnownHostEntry>,
}

/// Serialized saved host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HostRecord {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth_method: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub last_connected_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Serialized host group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GroupRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created_at: i64,
}

/// Serialized SSH key metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeyRecord {
    pub id: String,
    pub name: String,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub key_bits: u32,
    /// Whether the key had private material on the exporting device.
    pub has_private_key: bool,
    pub passphrase_protected: bool,
    pub created_at: i64,
    /// Archive path of the private key file, when private keys were exported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_file: Option<String>,
}

/// Serialized application settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SettingsRecord {
    pub theme: String,
    pub terminal_font: String,
    pub terminal_font_size: u16,
    pub scrollback_limit: u32,
    pub default_port: u16,
    pub default_connection_timeout: u32,
    pub keepalive_interval_secs: u32,
    pub confirm_before_close: bool,
    pub copy_on_select: bool,
    pub bell_enabled: bool,
}

/// Serialized trusted known-host fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KnownHostEntry {
    pub host_pattern: String,
    pub algorithm: String,
    pub fingerprint: String,
}

impl From<&SshHost> for HostRecord {
    fn from(h: &SshHost) -> Self {
        Self {
            id: h.id.0.clone(),
            name: h.name.clone(),
            hostname: h.hostname.clone(),
            port: h.port,
            username: h.username.clone(),
            auth_method: h.authentication_method.as_str().to_owned(),
            key_id: h.key_id.as_ref().map(|k| k.0.clone()),
            group_id: h.group_id.as_ref().map(|g| g.0.clone()),
            notes: h.notes.clone(),
            tags: h.tags.clone(),
            favorite: h.favorite,
            last_connected_at: h.last_connected_at,
            created_at: h.created_at,
            updated_at: h.updated_at,
        }
    }
}

impl From<&SshGroup> for GroupRecord {
    fn from(g: &SshGroup) -> Self {
        Self {
            id: g.id.0.clone(),
            name: g.name.clone(),
            description: g.description.clone(),
            created_at: g.created_at,
        }
    }
}

impl KeyRecord {
    pub(crate) fn from_metadata(k: &SshKeyMetadata, private_key_file: Option<String>) -> Self {
        Self {
            id: k.id.0.clone(),
            name: k.name.clone(),
            key_type: k.key_type.as_str().to_owned(),
            fingerprint: k.fingerprint.clone(),
            public_key: k.public_key.clone(),
            comment: k.comment.clone(),
            key_bits: k.key_bits,
            has_private_key: k.has_private_key,
            passphrase_protected: k.passphrase_protected,
            created_at: k.created_at,
            private_key_file,
        }
    }
}

impl From<&AppSettings> for SettingsRecord {
    fn from(s: &AppSettings) -> Self {
        Self {
            theme: s.theme.as_str().to_owned(),
            terminal_font: s.terminal_font.clone(),
            terminal_font_size: s.terminal_font_size,
            scrollback_limit: s.scrollback_limit,
            default_port: s.default_port,
            default_connection_timeout: s.default_connection_timeout,
            keepalive_interval_secs: s.keepalive_interval_secs,
            confirm_before_close: s.confirm_before_close,
            copy_on_select: s.copy_on_select,
            bell_enabled: s.bell_enabled,
        }
    }
}

impl From<&KnownHostRecord> for KnownHostEntry {
    fn from(k: &KnownHostRecord) -> Self {
        Self {
            host_pattern: k.host_pattern.clone(),
            algorithm: k.algorithm.clone(),
            fingerprint: k.fingerprint.clone(),
        }
    }
}

fn invalid(entry: &str, reason: impl Into<String>) -> BackupError {
    BackupError::InvalidRecord {
        entry: entry.to_owned(),
        reason: reason.into(),
    }
}

fn check_text(entry: &str, field: &str, value: &str, max: usize) -> Result<(), BackupError> {
    if value.len() > max {
        return Err(invalid(entry, format!("`{field}` exceeds {max} bytes")));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t' && c != '\r')
    {
        return Err(invalid(
            entry,
            format!("`{field}` contains control characters"),
        ));
    }
    Ok(())
}

fn check_id(entry: &str, field: &str, value: &str) -> Result<(), BackupError> {
    if value.trim().is_empty() || value.len() > MAX_ID_LEN {
        return Err(invalid(
            entry,
            format!("`{field}` must be 1..={MAX_ID_LEN} bytes"),
        ));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid(
            entry,
            format!("`{field}` contains whitespace or control characters"),
        ));
    }
    Ok(())
}

impl HostRecord {
    pub(crate) fn into_domain(self, entry: &str) -> Result<SshHost, BackupError> {
        check_id(entry, "id", &self.id)?;
        if let Some(k) = &self.key_id {
            check_id(entry, "key_id", k)?;
        }
        if let Some(g) = &self.group_id {
            check_id(entry, "group_id", g)?;
        }
        check_text(entry, "name", &self.name, MAX_SHORT_TEXT)?;
        check_text(entry, "hostname", &self.hostname, MAX_SHORT_TEXT)?;
        check_text(entry, "username", &self.username, MAX_SHORT_TEXT)?;
        check_text(entry, "notes", &self.notes, MAX_LONG_TEXT)?;
        if self.tags.len() > MAX_TAGS {
            return Err(invalid(
                entry,
                format!("host has more than {MAX_TAGS} tags"),
            ));
        }
        for tag in &self.tags {
            check_text(entry, "tags", tag, MAX_SHORT_TEXT)?;
        }
        let authentication_method = AuthenticationMethod::parse(&self.auth_method)
            .map_err(|err| invalid(entry, err.to_string()))?;
        let host = SshHost {
            id: HostId(self.id),
            name: self.name,
            hostname: self.hostname,
            port: self.port,
            username: self.username,
            authentication_method,
            key_id: self.key_id.map(KeyId),
            group_id: self.group_id.map(GroupId),
            notes: self.notes,
            tags: self.tags,
            favorite: self.favorite,
            last_connected_at: self.last_connected_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        };
        host.validate()
            .map_err(|err| invalid(entry, err.to_string()))?;
        Ok(host)
    }
}

impl GroupRecord {
    pub(crate) fn into_domain(self, entry: &str) -> Result<SshGroup, BackupError> {
        check_id(entry, "id", &self.id)?;
        check_text(entry, "name", &self.name, MAX_SHORT_TEXT)?;
        check_text(entry, "description", &self.description, MAX_LONG_TEXT)?;
        let group = SshGroup {
            id: GroupId(self.id),
            name: self.name,
            description: self.description,
            created_at: self.created_at,
        };
        group
            .validate()
            .map_err(|err| invalid(entry, err.to_string()))?;
        Ok(group)
    }
}

impl KeyRecord {
    /// Converts to storage metadata (private key presence is decided by the caller).
    pub(crate) fn to_domain(&self, entry: &str) -> Result<SshKeyMetadata, BackupError> {
        check_id(entry, "id", &self.id)?;
        check_text(entry, "name", &self.name, MAX_SHORT_TEXT)?;
        check_text(entry, "comment", &self.comment, MAX_SHORT_TEXT)?;
        check_text(entry, "public_key", &self.public_key, MAX_LONG_TEXT)?;
        check_text(entry, "fingerprint", &self.fingerprint, MAX_SHORT_TEXT)?;
        let key_type =
            SshKeyType::parse(&self.key_type).map_err(|err| BackupError::InvalidKeyFile {
                entry: entry.to_owned(),
                reason: err.to_string(),
            })?;
        let meta = SshKeyMetadata {
            id: KeyId(self.id.clone()),
            name: self.name.clone(),
            key_type,
            fingerprint: self.fingerprint.clone(),
            public_key: self.public_key.clone(),
            comment: self.comment.clone(),
            key_bits: self.key_bits,
            has_private_key: self.has_private_key,
            passphrase_protected: self.passphrase_protected,
            created_at: self.created_at,
        };
        meta.validate().map_err(|err| BackupError::InvalidKeyFile {
            entry: entry.to_owned(),
            reason: err.to_string(),
        })?;
        Ok(meta)
    }
}

impl SettingsRecord {
    pub(crate) fn into_domain(self, entry: &str) -> Result<AppSettings, BackupError> {
        check_text(entry, "terminal_font", &self.terminal_font, MAX_SHORT_TEXT)?;
        let theme =
            ThemePreference::parse(&self.theme).map_err(|err| invalid(entry, err.to_string()))?;
        let settings = AppSettings {
            theme,
            terminal_font: self.terminal_font,
            terminal_font_size: self.terminal_font_size,
            scrollback_limit: self.scrollback_limit,
            default_port: self.default_port,
            default_connection_timeout: self.default_connection_timeout,
            keepalive_interval_secs: self.keepalive_interval_secs,
            confirm_before_close: self.confirm_before_close,
            copy_on_select: self.copy_on_select,
            bell_enabled: self.bell_enabled,
        };
        settings
            .validate()
            .map_err(|err| invalid(entry, err.to_string()))?;
        Ok(settings)
    }
}

impl KnownHostEntry {
    pub(crate) fn into_domain(self, entry: &str) -> Result<KnownHostRecord, BackupError> {
        for (field, value) in [
            ("host_pattern", &self.host_pattern),
            ("algorithm", &self.algorithm),
            ("fingerprint", &self.fingerprint),
        ] {
            if value.trim().is_empty() {
                return Err(invalid(entry, format!("`{field}` must not be empty")));
            }
            check_text(entry, field, value, MAX_SHORT_TEXT)?;
            if value.chars().any(char::is_whitespace) {
                return Err(invalid(entry, format!("`{field}` contains whitespace")));
            }
        }
        Ok(KnownHostRecord {
            host_pattern: self.host_pattern,
            algorithm: self.algorithm,
            fingerprint: self.fingerprint,
        })
    }
}

/// Parses a JSON data entry, checking its `schema_version`.
pub(crate) fn parse_entry<T: DeserializeOwned>(
    entry: &str,
    bytes: &[u8],
) -> Result<T, BackupError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| BackupError::InvalidJson {
            entry: entry.to_owned(),
            reason: err.to_string(),
        })?;
    match value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
    {
        Some(v) if v >= 1 && v <= u64::from(ENTRY_SCHEMA_VERSION) => {}
        Some(v) => {
            return Err(BackupError::UnsupportedVersion {
                found: u32::try_from(v).unwrap_or(u32::MAX),
                supported: ENTRY_SCHEMA_VERSION,
            });
        }
        None => {
            return Err(BackupError::InvalidJson {
                entry: entry.to_owned(),
                reason: "missing or invalid `schema_version`".to_owned(),
            });
        }
    }
    serde_json::from_value(value).map_err(|err| BackupError::InvalidJson {
        entry: entry.to_owned(),
        reason: err.to_string(),
    })
}

/// Serializes a JSON data entry with stable pretty formatting.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<Vec<u8>, BackupError> {
    serde_json::to_vec_pretty(value)
        .map_err(|err| BackupError::InvalidArchive(format!("failed to serialize JSON: {err}")))
}
