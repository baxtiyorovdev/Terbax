//! Domain models, query/sort parameters, and validation rules for local storage.

use crate::StorageError;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UTC Unix timestamp in seconds.
#[must_use]
pub fn now_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Unique identifier for a saved SSH host profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostId(pub String);

/// Unique identifier for an SSH host group.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub String);

/// Unique identifier for an SSH key metadata entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub String);

/// Authentication method configured for an SSH host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationMethod {
    /// Password authentication (secret stored outside SQLite).
    Password,
    /// Public-key authentication referencing a managed SSH key.
    PublicKey,
    /// Local SSH agent authentication.
    Agent,
    /// Keyboard-interactive / 2FA challenge authentication.
    KeyboardInteractive,
}

impl AuthenticationMethod {
    /// Canonical database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PublicKey => "public_key",
            Self::Agent => "agent",
            Self::KeyboardInteractive => "keyboard_interactive",
        }
    }

    /// Parses a stored database representation into an [`AuthenticationMethod`].
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "password" => Ok(Self::Password),
            "public_key" => Ok(Self::PublicKey),
            "agent" => Ok(Self::Agent),
            "keyboard_interactive" => Ok(Self::KeyboardInteractive),
            other => Err(StorageError::InvalidRecord {
                field: "authentication_method",
                reason: format!("unknown authentication method `{other}`"),
            }),
        }
    }
}

/// Saved SSH host connection profile.
///
/// Private credentials (passwords, unencrypted private keys) are never stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHost {
    /// Stable host identifier.
    pub id: HostId,
    /// User-facing display name.
    pub name: String,
    /// DNS hostname or IP address.
    pub hostname: String,
    /// TCP port (`1..=65535`, typically `22`).
    pub port: u16,
    /// Remote login username.
    pub username: String,
    /// Preferred SSH authentication method.
    pub authentication_method: AuthenticationMethod,
    /// Optional reference to a managed SSH key metadata entry.
    pub key_id: Option<KeyId>,
    /// Optional reference to an organizational SSH group.
    pub group_id: Option<GroupId>,
    /// Free-form user notes.
    pub notes: String,
    /// Organizational tags associated with this host.
    pub tags: Vec<String>,
    /// Whether this server is marked as a favorite/pinned server.
    pub favorite: bool,
    /// Most recent successful SSH connection timestamp (UTC Unix epoch seconds), if any.
    pub last_connected_at: Option<i64>,
    /// Creation timestamp (UTC Unix epoch seconds).
    pub created_at: i64,
    /// Last modification timestamp (UTC Unix epoch seconds).
    pub updated_at: i64,
}

/// Backwards-compatible alias for [`SshHost`].
pub type HostProfile = SshHost;

impl SshHost {
    /// Validates all fields of the host record prior to persistence.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.id.0.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "id",
                reason: "host id must not be empty".to_owned(),
            });
        }
        if self.name.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "name",
                reason: "host name must not be empty".to_owned(),
            });
        }
        if self.hostname.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "hostname",
                reason: "hostname must not be empty".to_owned(),
            });
        }
        if self.hostname.chars().any(char::is_whitespace) {
            return Err(StorageError::InvalidRecord {
                field: "hostname",
                reason: "hostname must not contain whitespace".to_owned(),
            });
        }
        if self.port == 0 {
            return Err(StorageError::InvalidRecord {
                field: "port",
                reason: "port must be between 1 and 65535".to_owned(),
            });
        }
        if self.username.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "username",
                reason: "username must not be empty".to_owned(),
            });
        }
        if let Some(key_id) = &self.key_id
            && key_id.0.trim().is_empty()
        {
            return Err(StorageError::InvalidRecord {
                field: "key_id",
                reason: "key_id must not be empty when specified".to_owned(),
            });
        }
        if let Some(group_id) = &self.group_id
            && group_id.0.trim().is_empty()
        {
            return Err(StorageError::InvalidRecord {
                field: "group_id",
                reason: "group_id must not be empty when specified".to_owned(),
            });
        }
        for tag in &self.tags {
            if tag.trim().is_empty() {
                return Err(StorageError::InvalidRecord {
                    field: "tags",
                    reason: "tags must not contain empty strings".to_owned(),
                });
            }
        }
        if let Some(last_connected_at) = self.last_connected_at
            && last_connected_at < 0
        {
            return Err(StorageError::InvalidRecord {
                field: "last_connected_at",
                reason: "last_connected_at must be non-negative".to_owned(),
            });
        }
        if self.created_at < 0 {
            return Err(StorageError::InvalidRecord {
                field: "created_at",
                reason: "created_at must be non-negative".to_owned(),
            });
        }
        if self.updated_at < 0 {
            return Err(StorageError::InvalidRecord {
                field: "updated_at",
                reason: "updated_at must be non-negative".to_owned(),
            });
        }
        Ok(())
    }
}

/// Logical group for organizing SSH hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshGroup {
    /// Stable group identifier.
    pub id: GroupId,
    /// Unique group name.
    pub name: String,
    /// Optional human-readable description.
    pub description: String,
    /// Creation timestamp (UTC Unix epoch seconds).
    pub created_at: i64,
}

impl SshGroup {
    /// Validates all fields of the group record prior to persistence.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.id.0.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "id",
                reason: "group id must not be empty".to_owned(),
            });
        }
        if self.name.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "name",
                reason: "group name must not be empty".to_owned(),
            });
        }
        if self.created_at < 0 {
            return Err(StorageError::InvalidRecord {
                field: "created_at",
                reason: "created_at must be non-negative".to_owned(),
            });
        }
        Ok(())
    }
}

/// Supported SSH key types stored in metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SshKeyType {
    /// Ed25519 keypair.
    Ed25519,
    /// ECDSA NIST P-256 keypair.
    EcdsaP256,
    /// ECDSA NIST P-384 keypair.
    EcdsaP384,
    /// RSA 2048-bit keypair.
    Rsa2048,
    /// RSA 4096-bit keypair.
    Rsa4096,
    /// Other OpenSSH-compatible algorithm identifier.
    Other(String),
}

impl SshKeyType {
    /// Canonical database string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaP256 => "ecdsa-sha2-nistp256",
            Self::EcdsaP384 => "ecdsa-sha2-nistp384",
            Self::Rsa2048 => "ssh-rsa-2048",
            Self::Rsa4096 => "ssh-rsa-4096",
            Self::Other(raw) => raw.as_str(),
        }
    }

    /// Parses a stored key type string.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "key_type",
                reason: "key_type must not be empty".to_owned(),
            });
        }
        Ok(match trimmed {
            "ssh-ed25519" | "ed25519" => Self::Ed25519,
            "ecdsa-sha2-nistp256" | "ecdsa-p256" => Self::EcdsaP256,
            "ecdsa-sha2-nistp384" | "ecdsa-p384" => Self::EcdsaP384,
            "ssh-rsa-2048" | "rsa-2048" => Self::Rsa2048,
            "ssh-rsa-4096" | "rsa-4096" => Self::Rsa4096,
            other => Self::Other(other.to_owned()),
        })
    }
}

/// Public metadata for a managed SSH key.
///
/// Unencrypted private key material is strictly forbidden from being stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyMetadata {
    /// Stable key identifier.
    pub id: KeyId,
    /// Human-readable key label.
    pub name: String,
    /// Cryptographic key algorithm/type.
    pub key_type: SshKeyType,
    /// Public key fingerprint (e.g., `SHA256:...`).
    pub fingerprint: String,
    /// OpenSSH public key line.
    pub public_key: String,
    /// Optional comment extracted from or attached to the public key.
    pub comment: String,
    /// Key size in bits (e.g., 256 for Ed25519/ECDSA-P256, 384 for P-384, 2048/4096 for RSA).
    pub key_bits: u32,
    /// Whether private key material is stored in the platform [`platform::SecureSecretStore`]
    /// (`false` for imported public-only keys).
    pub has_private_key: bool,
    /// Whether the stored private key is protected by a user passphrase.
    pub passphrase_protected: bool,
    /// Creation timestamp (UTC Unix epoch seconds).
    pub created_at: i64,
}

impl SshKeyMetadata {
    /// Validates all fields and ensures no private key material is accidentally stored.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.id.0.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "id",
                reason: "key id must not be empty".to_owned(),
            });
        }
        if self.name.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "name",
                reason: "key name must not be empty".to_owned(),
            });
        }
        if self.key_type.as_str().trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "key_type",
                reason: "key_type must not be empty".to_owned(),
            });
        }
        if self.fingerprint.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "fingerprint",
                reason: "fingerprint must not be empty".to_owned(),
            });
        }
        if self.public_key.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "public_key",
                reason: "public_key must not be empty".to_owned(),
            });
        }
        for (field, value) in [
            ("public_key", self.public_key.as_str()),
            ("comment", self.comment.as_str()),
            ("name", self.name.as_str()),
            ("fingerprint", self.fingerprint.as_str()),
        ] {
            let upper = value.to_ascii_uppercase();
            if upper.contains("PRIVATE KEY") || upper.contains("-----BEGIN") {
                return Err(StorageError::InvalidRecord {
                    field,
                    reason: "private key material must never be stored in SQLite".to_owned(),
                });
            }
        }
        if !self.has_private_key && self.passphrase_protected {
            return Err(StorageError::InvalidRecord {
                field: "passphrase_protected",
                reason: "public-only keys cannot be marked passphrase_protected".to_owned(),
            });
        }
        if self.created_at < 0 {
            return Err(StorageError::InvalidRecord {
                field: "created_at",
                reason: "created_at must be non-negative".to_owned(),
            });
        }
        Ok(())
    }
}

/// Trusted host-key verification record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostRecord {
    /// Canonical host identifier (`host` or `[host]:port`).
    pub host_pattern: String,
    /// Public key algorithm name (e.g. `ssh-ed25519`).
    pub algorithm: String,
    /// SHA-256 host key fingerprint.
    pub fingerprint: String,
}

/// Application theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemePreference {
    /// Always use the dark theme.
    Dark,
    /// Always use the light theme.
    Light,
    /// Follow the operating system theme.
    System,
}

impl ThemePreference {
    /// Canonical database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }

    /// Parses a stored theme preference string.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            "system" => Ok(Self::System),
            other => Err(StorageError::InvalidRecord {
                field: "theme",
                reason: format!("unknown theme preference `{other}`"),
            }),
        }
    }
}

/// Persisted user application settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    /// Selected visual theme.
    pub theme: ThemePreference,
    /// Monospace font family used by the terminal view.
    pub terminal_font: String,
    /// Terminal font size in points (`6..=72`).
    pub terminal_font_size: u16,
    /// Maximum number of scrollback lines retained per terminal session (`100..=1_000_000`).
    pub scrollback_limit: u32,
    /// Default SSH port when creating a new host profile (`1..=65535`).
    pub default_port: u16,
    /// Default SSH connection timeout in seconds (`1..=300`).
    pub default_connection_timeout: u32,
    /// Default keepalive interval in seconds (`0` disables keepalive).
    pub keepalive_interval_secs: u32,
    /// Whether to prompt before closing active terminal sessions.
    pub confirm_before_close: bool,
    /// Whether selecting text in the terminal automatically copies it to the clipboard.
    pub copy_on_select: bool,
    /// Whether terminal bell alerts are enabled.
    pub bell_enabled: bool,
    /// Whether terminal sessions reconnect by themselves after the connection is lost.
    pub auto_reconnect: bool,
    /// Changed keyboard shortcuts of the desktop app (action id to chord, empty for
    /// "no shortcut"). The meaning is defined in `app-core`.
    pub shortcuts: BTreeMap<String, String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::Dark,
            terminal_font: "JetBrains Mono".to_owned(),
            terminal_font_size: 13,
            scrollback_limit: 5_000,
            default_port: 22,
            default_connection_timeout: 15,
            keepalive_interval_secs: 30,
            confirm_before_close: true,
            copy_on_select: false,
            bell_enabled: false,
            auto_reconnect: true,
            shortcuts: BTreeMap::new(),
        }
    }
}

impl AppSettings {
    /// Validates application settings values before persisting them.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.terminal_font.trim().is_empty() {
            return Err(StorageError::InvalidRecord {
                field: "terminal_font",
                reason: "terminal_font must not be empty".to_owned(),
            });
        }
        if !(6..=72).contains(&self.terminal_font_size) {
            return Err(StorageError::InvalidRecord {
                field: "terminal_font_size",
                reason: "terminal_font_size must be between 6 and 72".to_owned(),
            });
        }
        if !(100..=1_000_000).contains(&self.scrollback_limit) {
            return Err(StorageError::InvalidRecord {
                field: "scrollback_limit",
                reason: "scrollback_limit must be between 100 and 1000000".to_owned(),
            });
        }
        if self.default_port == 0 {
            return Err(StorageError::InvalidRecord {
                field: "default_port",
                reason: "default_port must be between 1 and 65535".to_owned(),
            });
        }
        if !(1..=300).contains(&self.default_connection_timeout) {
            return Err(StorageError::InvalidRecord {
                field: "default_connection_timeout",
                reason: "default_connection_timeout must be between 1 and 300 seconds".to_owned(),
            });
        }
        Ok(())
    }
}

/// Column by which SSH hosts can be sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostSortField {
    /// Sort alphabetically by host display name.
    #[default]
    Name,
    /// Sort alphabetically by hostname / IP address.
    Hostname,
    /// Sort numerically by TCP port.
    Port,
    /// Sort chronologically by creation timestamp.
    CreatedAt,
    /// Sort chronologically by last update timestamp.
    UpdatedAt,
    /// Sort chronologically by last successful connection timestamp.
    LastConnected,
}

/// Sort ordering direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDirection {
    /// Ascending order (`A -> Z`, oldest -> newest).
    #[default]
    Ascending,
    /// Descending order (`Z -> A`, newest -> oldest).
    Descending,
}

/// Combined sort specification for host queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostSort {
    /// Field to sort by.
    pub field: HostSortField,
    /// Sort direction.
    pub direction: SortDirection,
}

impl HostSort {
    /// Creates a new [`HostSort`].
    #[must_use]
    pub const fn new(field: HostSortField, direction: SortDirection) -> Self {
        Self { field, direction }
    }
}

/// Search, filter, and sort criteria for querying SSH hosts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostQuery {
    /// Optional case-insensitive text search across name, hostname, username, notes, and tags.
    pub search: Option<String>,
    /// Optional filter restricting results to a specific group.
    pub group_id: Option<GroupId>,
    /// Optional filter restricting results to hosts carrying a specific tag.
    pub tag: Option<String>,
    /// Restrict results to favorite/pinned hosts only when `true`.
    pub favorite_only: bool,
    /// Optional filter restricting results to a specific authentication method.
    pub auth_method: Option<AuthenticationMethod>,
    /// Sort ordering for returned hosts.
    pub sort: HostSort,
}

/// Result of running a SQLite database integrity check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    /// `true` when both `PRAGMA integrity_check` and `PRAGMA foreign_key_check` pass.
    pub ok: bool,
    /// Diagnostic messages returned by SQLite (`["ok"]` when healthy).
    pub messages: Vec<String>,
    /// Current applied schema migration version.
    pub schema_version: u32,
}
