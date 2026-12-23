//! Server Manager orchestration, input validation, secure credential retrieval,
//! one-click asynchronous connection preparation, and Dashboard state aggregation.
//!
//! # Security Invariants
//! - Passwords are NEVER persisted in SQLite. Optional saved host passwords are stored
//!   exclusively in [`platform::SecureSecretStore`] under service [`HOST_CREDENTIAL_SERVICE`].
//! - Saved servers are NEVER continuously pinged to populate status indicators; status is
//!   derived solely from live active SSH / terminal sessions.

use crate::{AppController, AppError, TerminalSessionManager, TerminalSessionStatus};
use crypto::SecretBytes;
use platform::PlatformError;
use ssh_core::{
    AuthCredentials, ConnectionConfig, SshError, SshSession, normalize_proxy_command,
    validate_proxy_command,
};
use ssh_keys::KeyId as SshKeyId;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use storage::{
    AuthenticationMethod, GroupId, HostId, HostSort, HostSortField, KeyId, SortDirection, SshGroup,
    SshHost, StorageError, now_unix_timestamp,
};

/// Secure secret store service namespace for optional saved host passwords.
pub const HOST_CREDENTIAL_SERVICE: &str = "terbax.host-credentials";

/// Default SSH TCP port when left blank in the Add Server form.
pub const DEFAULT_SSH_PORT: u16 = 22;

/// Builds the canonical [`platform::SecureSecretStore`] account key for a host password.
#[must_use]
pub fn host_password_account(host_id: &HostId) -> String {
    format!("host-password:{}", host_id.0)
}

/// Parses a comma- or whitespace-separated tag list into normalized, deduplicated tags.
#[must_use]
pub fn parse_tags_input(raw: &str) -> Vec<String> {
    let unique: BTreeSet<String> = raw
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|token| token.trim().trim_start_matches('#').trim())
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect();
    unique.into_iter().collect()
}

/// Formats stored tags into a clean display string for UI lists/inputs.
#[must_use]
pub fn format_tags_display(tags: &[String]) -> String {
    tags.iter()
        .map(|t| format!("#{t}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Formats stored tags into a comma-separated string for form editing.
#[must_use]
pub fn format_tags_csv(tags: &[String]) -> String {
    tags.join(", ")
}

/// User-submitted Add/Edit Server form payload.
#[derive(Debug, Clone)]
pub struct ServerFormInput {
    /// Display name for the server.
    pub name: String,
    /// Hostname or IP address.
    pub hostname: String,
    /// TCP port text (empty defaults to `22`).
    pub port: String,
    /// SSH login username.
    pub username: String,
    /// Authentication method.
    pub authentication_method: AuthenticationMethod,
    /// Optional managed SSH key ID (used when `authentication_method == PublicKey`).
    pub key_id: Option<KeyId>,
    /// Optional password to store securely in `SecureSecretStore` (when `Password` auth).
    /// On edit, `None` keeps any existing saved password unless `clear_saved_password` is `true`.
    pub password: Option<SecretBytes>,
    /// When `true` on edit, removes any previously saved password from `SecureSecretStore`.
    pub clear_saved_password: bool,
    /// Optional server group ID.
    pub group_id: Option<GroupId>,
    /// Normalized or raw tags list.
    pub tags: Vec<String>,
    /// Operator notes.
    pub notes: String,
    /// Whether the server is marked as favorite.
    pub favorite: bool,
    /// Optional OpenSSH-style `ProxyCommand` saved in the host's connection profile.
    pub proxy_command: String,
}

impl Default for ServerFormInput {
    fn default() -> Self {
        Self {
            name: String::new(),
            hostname: String::new(),
            port: DEFAULT_SSH_PORT.to_string(),
            username: String::new(),
            authentication_method: AuthenticationMethod::PublicKey,
            key_id: None,
            password: None,
            clear_saved_password: false,
            group_id: None,
            tags: Vec::new(),
            notes: String::new(),
            favorite: false,
            proxy_command: String::new(),
        }
    }
}

/// Validated, normalized server fields ready for persistence.
#[derive(Debug, Clone)]
pub struct ValidatedServerForm {
    /// Trimmed display name.
    pub name: String,
    /// Trimmed hostname or IP.
    pub hostname: String,
    /// Validated port (`1..=65535`).
    pub port: u16,
    /// Trimmed username.
    pub username: String,
    /// Selected authentication method.
    pub authentication_method: AuthenticationMethod,
    /// Normalized key ID (cleared when auth method is not `PublicKey`).
    pub key_id: Option<KeyId>,
    /// Optional password secret (cleared when auth method is not `Password`).
    pub password: Option<SecretBytes>,
    /// Whether to clear any saved password.
    pub clear_saved_password: bool,
    /// Optional group ID.
    pub group_id: Option<GroupId>,
    /// Normalized deduplicated tags.
    pub tags: Vec<String>,
    /// Notes text.
    pub notes: String,
    /// Favorite flag.
    pub favorite: bool,
    /// Validated optional `ProxyCommand`.
    pub proxy_command: Option<String>,
}

/// Reason credentials must be requested interactively before connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialPromptReason {
    /// Host uses password auth and has no saved password in `SecureSecretStore`.
    PasswordRequired,
    /// Host uses a passphrase-protected managed SSH key.
    KeyPassphraseRequired {
        /// Managed SSH key identifier.
        key_id: KeyId,
        /// Human-readable key label.
        key_label: String,
    },
    /// Host uses SSH key auth, but no private key is currently assigned.
    KeyMissing,
    /// Fallback encrypted secret vault is currently locked.
    SecretStoreLocked,
}

/// Validated connection plan ready to start asynchronously.
#[derive(Debug)]
pub struct PreparedHostConnection {
    /// Saved host profile from local storage.
    pub host: SshHost,
    /// Validated SSH connection parameters.
    pub config: ConnectionConfig,
    /// Securely retrieved or user-supplied authentication credentials.
    pub credentials: AuthCredentials,
    /// Saved identities for each jump host in `config.jump_hosts` (same order).
    pub jump_credentials: Vec<AuthCredentials>,
}

impl PreparedHostConnection {
    /// Registers (without connecting) the session on `manager`, wiring jump-host
    /// credentials through so every hop authenticates with its own saved identity.
    pub fn create_session(
        self,
        manager: &ssh_core::SshConnectionManager,
    ) -> Result<(SshHost, Arc<SshSession>), SshError> {
        let session = manager.create_session_with_jump_credentials(
            self.config,
            self.credentials,
            self.jump_credentials,
        )?;
        Ok((self.host, session))
    }
}

/// Outcome of validating a host and resolving its credentials for one-click connect.
#[derive(Debug)]
// `Ready` is short-lived and moved straight into a connect call; boxing it would only
// complicate pattern matching in UI adapters.
#[allow(clippy::large_enum_variant)]
pub enum ConnectPreparation {
    /// All required credentials are available; ready to connect asynchronously immediately.
    Ready(PreparedHostConnection),
    /// Interactive credential input (or vault unlock) is required before connecting.
    NeedsCredentials {
        /// Saved host profile.
        host: SshHost,
        /// Why user input is required.
        reason: CredentialPromptReason,
    },
}

/// High-level classification of connection failures for targeted UX dialogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionFailureKind {
    /// Credentials rejected (wrong password, wrong passphrase, key rejected).
    Authentication,
    /// Unknown host key rejected or awaiting verification.
    UnknownHost,
    /// Remote host key changed (possible MITM attack).
    HostKeyChanged,
    /// Network, DNS, timeout, or connection refused failure.
    Network,
    /// Invalid host configuration, missing key, or locked vault.
    Configuration,
    /// Connection cancelled by user.
    Cancelled,
}

/// Structured user-facing error information for connection failure / auth error dialogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionErrorDetails {
    /// Classified failure kind.
    pub kind: ConnectionFailureKind,
    /// Concise dialog title.
    pub title: String,
    /// Human-readable explanation.
    pub message: String,
    /// Suggested next action or guidance.
    pub hint: String,
    /// Whether retrying with updated credentials (password / key passphrase) makes sense.
    pub can_retry_credentials: bool,
}

/// Classifies an [`AppError`] from an SSH connection attempt into UX-ready details.
#[must_use]
pub fn classify_connection_error(err: &AppError) -> ConnectionErrorDetails {
    match err {
        AppError::Ssh(ssh_err) => classify_ssh_error(ssh_err),
        AppError::Platform(PlatformError::SecretStoreLocked) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Configuration,
            title: "Encrypted Vault Locked".to_owned(),
            message: "Unlock the encrypted secret vault to retrieve stored credentials.".to_owned(),
            hint: "Open the Keys section to unlock your encrypted vault, or enter credentials manually."
                .to_owned(),
            can_retry_credentials: true,
        },
        AppError::Storage(storage_err) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Configuration,
            title: "Server Configuration Error".to_owned(),
            message: storage_err.to_string(),
            hint: "Check the saved server settings and try again.".to_owned(),
            can_retry_credentials: false,
        },
        other => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Configuration,
            title: "Connection Failed".to_owned(),
            message: other.to_string(),
            hint: "Review the server configuration and try again.".to_owned(),
            can_retry_credentials: false,
        },
    }
}

/// Classifies a concrete [`SshError`] into UX-ready dialog details.
#[must_use]
pub fn classify_ssh_error(err: &SshError) -> ConnectionErrorDetails {
    match err {
        SshError::Cancelled => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Cancelled,
            title: "Connection Cancelled".to_owned(),
            message: "The SSH connection attempt was cancelled.".to_owned(),
            hint: String::new(),
            can_retry_credentials: false,
        },
        SshError::AuthenticationFailed(detail) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Authentication,
            title: "Authentication Failed".to_owned(),
            message: format!("The remote server rejected authentication ({detail})."),
            hint: "Verify the username, password, or authorized SSH key and try again.".to_owned(),
            can_retry_credentials: true,
        },
        SshError::UnsupportedAuthentication {
            requested,
            available,
        } => {
            let avail_text = if available.is_empty() {
                "another method configured on the server".to_owned()
            } else {
                available.join(", ")
            };
            ConnectionErrorDetails {
                kind: ConnectionFailureKind::Authentication,
                title: "Authentication Method Rejected".to_owned(),
                message: format!(
                    "The server does not accept `{requested}` authentication (supported: {avail_text})."
                ),
                hint: "Switch the server's authentication method or supply alternate credentials."
                    .to_owned(),
                can_retry_credentials: true,
            }
        }
        SshError::PassphraseRequired => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Authentication,
            title: "Key Passphrase Required".to_owned(),
            message: "The selected SSH private key is encrypted with a passphrase.".to_owned(),
            hint: "Enter the key passphrase to unlock it for this connection.".to_owned(),
            can_retry_credentials: true,
        },
        SshError::InvalidPassphrase => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Authentication,
            title: "Incorrect Key Passphrase".to_owned(),
            message: "The supplied passphrase could not decrypt the SSH private key.".to_owned(),
            hint: "Check your passphrase and try again.".to_owned(),
            can_retry_credentials: true,
        },
        SshError::KeyLoadFailed(detail) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Authentication,
            title: "SSH Key Error".to_owned(),
            message: format!("Could not load the configured SSH key: {detail}"),
            hint: "Verify that a valid private key is selected in the server configuration."
                .to_owned(),
            can_retry_credentials: true,
        },
        SshError::Agent(detail) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Authentication,
            title: "SSH Agent Error".to_owned(),
            message: format!("Could not log in with the SSH agent: {detail}."),
            hint: "Check that the agent is running and unlocked, and that `ssh-add -l` lists your key."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::UnknownHostKey {
            host,
            algorithm,
            fingerprint,
        } => ConnectionErrorDetails {
            kind: ConnectionFailureKind::UnknownHost,
            title: "Unknown Host Key".to_owned(),
            message: format!(
                "Host `{host}` presented an unverified {algorithm} key ({fingerprint})."
            ),
            hint: "Verify the fingerprint with your server administrator before trusting it."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::HostKeyChanged {
            host,
            algorithm,
            expected_fingerprint,
            presented_fingerprint,
        } => ConnectionErrorDetails {
            kind: ConnectionFailureKind::HostKeyChanged,
            title: "Host Key Verification Failed".to_owned(),
            message: format!(
                "The {algorithm} host key for `{host}` has changed!\nExpected: {expected_fingerprint}\nPresented: {presented_fingerprint}"
            ),
            hint: "This could indicate a man-in-the-middle attack or a reinstalled server. Only remove the old known_hosts entry after out-of-band verification."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::HostKeyRejected { host } => ConnectionErrorDetails {
            kind: ConnectionFailureKind::UnknownHost,
            title: "Host Key Rejected".to_owned(),
            message: format!("Connection to `{host}` was aborted because the host key was rejected."),
            hint: "Reconnect and trust the host key once you have verified its fingerprint."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::ConnectionRefused { host, port } => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Network,
            title: "Connection Refused".to_owned(),
            message: format!("Could not reach SSH service at {host}:{port} — connection refused."),
            hint: "Verify the SSH daemon is running, the port is correct, and no firewall is blocking access."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::DnsFailure { host, reason } => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Network,
            title: "Host Not Found (DNS)".to_owned(),
            message: format!("Could not resolve hostname `{host}`: {reason}"),
            hint: "Check the hostname spelling, DNS settings, or VPN connection.".to_owned(),
            can_retry_credentials: false,
        },
        SshError::Timeout {
            operation,
            timeout_secs,
        } => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Network,
            title: "Connection Timed Out".to_owned(),
            message: if *timeout_secs > 0 {
                format!("The {operation} timed out after {timeout_secs}s.")
            } else {
                format!("The {operation} timed out.")
            },
            hint: "Verify network reachability, firewall rules, or increase the timeout in Settings."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::InvalidTarget(detail) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Configuration,
            title: "Invalid Server Configuration".to_owned(),
            message: detail.clone(),
            hint: "Edit the server entry to fix the hostname, port, username, or ProxyCommand."
                .to_owned(),
            can_retry_credentials: false,
        },
        SshError::ProxyCommandFailed(detail) => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Network,
            title: "ProxyCommand Failed".to_owned(),
            message: detail.clone(),
            hint: "Verify the ProxyCommand binary is installed, reachable on PATH, and uses valid %h, %p, or %r tokens."
                .to_owned(),
            can_retry_credentials: false,
        },
        other => ConnectionErrorDetails {
            kind: ConnectionFailureKind::Network,
            title: "Connection Failed".to_owned(),
            message: other.to_string(),
            hint: "Check network connectivity and server availability, then retry.".to_owned(),
            can_retry_credentials: false,
        },
    }
}

/// Active session status for a saved host (derived strictly from active sessions, never pinged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostActiveStatus {
    /// UI status code: `0` = idle/disconnected, `1` = connected, `2` = connecting, `3` = error.
    pub status_code: i32,
    /// Human-readable status badge text.
    pub status_label: String,
    /// Number of currently open connected/connecting sessions for this host.
    pub active_sessions: usize,
}

impl Default for HostActiveStatus {
    fn default() -> Self {
        Self {
            status_code: 0,
            status_label: "Idle".to_owned(),
            active_sessions: 0,
        }
    }
}

/// Live summary of an active terminal session for the Dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSessionSummary {
    /// Tab index in [`TerminalSessionManager`].
    pub tab_index: usize,
    /// Terminal session ID.
    pub session_id: String,
    /// Optional saved [`HostId`].
    pub host_id: Option<HostId>,
    /// Display title.
    pub title: String,
    /// Formatted `user@host:port`.
    pub endpoint: String,
    /// UI status code (`0`=disconnected, `1`=connected, `2`=connecting, `3`=error).
    pub status_code: i32,
    /// Human-readable lifecycle label.
    pub status_label: String,
}

/// Summary of a saved server group with counts from real storage + active sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDashboardSummary {
    /// Persisted group record.
    pub group: SshGroup,
    /// Total saved servers assigned to this group.
    pub host_count: usize,
    /// Number of servers in this group with an active connected session.
    pub active_count: usize,
}

/// Complete Dashboard view model computed exclusively from real local storage
/// and active SSH terminal sessions (zero background pinging).
#[derive(Debug, Clone)]
pub struct DashboardSummary {
    /// Total saved servers in local storage.
    pub total_servers: usize,
    /// Count of active connected or connecting sessions.
    pub active_session_count: usize,
    /// Count of currently connected sessions.
    pub connected_session_count: usize,
    /// Favorite servers from local storage.
    pub favorite_servers: Vec<SshHost>,
    /// Recently connected servers from local storage (most recent first).
    pub recent_servers: Vec<SshHost>,
    /// Saved server groups with host and active session counts.
    pub groups: Vec<GroupDashboardSummary>,
    /// Active terminal sessions (connected, connecting, reconnecting, or errored).
    pub active_sessions: Vec<ActiveSessionSummary>,
    /// Per-host active session status lookup (absent hosts are idle/not connected).
    pub host_statuses: HashMap<HostId, HostActiveStatus>,
}

impl AppController {
    // ---- Secure Host Password Storage (SecureSecretStore only — NEVER SQLite) ----

    /// Stores an optional saved password for `host_id` in [`platform::SecureSecretStore`].
    pub fn set_host_password(
        &self,
        host_id: &HostId,
        password: &SecretBytes,
    ) -> Result<(), AppError> {
        let store = self
            .services
            .secret_store
            .as_deref()
            .ok_or(AppError::ServiceUnavailable("secure secret store"))?;
        if !store.is_available() {
            return Err(AppError::Platform(PlatformError::SecretStoreLocked));
        }
        store.set_secret(
            HOST_CREDENTIAL_SERVICE,
            &host_password_account(host_id),
            password,
        )?;
        Ok(())
    }

    /// Retrieves a saved password for `host_id` from [`platform::SecureSecretStore`], if stored.
    pub fn get_host_password(&self, host_id: &HostId) -> Result<Option<SecretBytes>, AppError> {
        let Some(store) = self.services.secret_store.as_deref() else {
            return Ok(None);
        };
        if !store.is_available() {
            return Err(AppError::Platform(PlatformError::SecretStoreLocked));
        }
        Ok(store.get_secret(HOST_CREDENTIAL_SERVICE, &host_password_account(host_id))?)
    }

    /// Returns `true` when `host_id` has a saved password stored in [`platform::SecureSecretStore`].
    #[must_use]
    pub fn has_host_password(&self, host_id: &HostId) -> bool {
        self.get_host_password(host_id)
            .ok()
            .flatten()
            .is_some_and(|secret| !secret.is_empty())
    }

    /// Deletes any saved password for `host_id` from [`platform::SecureSecretStore`].
    pub fn delete_host_password(&self, host_id: &HostId) -> Result<(), AppError> {
        let Some(store) = self.services.secret_store.as_deref() else {
            return Ok(());
        };
        if !store.is_available() {
            return Ok(());
        }
        store.delete_secret(HOST_CREDENTIAL_SERVICE, &host_password_account(host_id))?;
        Ok(())
    }

    // ---- Server Form Validation & High-Level Server Management ----

    /// Validates an Add/Edit Server form payload prior to persistence.
    pub fn validate_server_form(
        &self,
        input: ServerFormInput,
    ) -> Result<ValidatedServerForm, AppError> {
        let name = input.name.trim().to_owned();
        if name.is_empty() {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "name",
                reason: "Server name is required.".to_owned(),
            }));
        }

        let hostname = input.hostname.trim().to_owned();
        if hostname.is_empty() {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "hostname",
                reason: "Hostname or IP address is required.".to_owned(),
            }));
        }
        if hostname.chars().any(char::is_whitespace) {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "hostname",
                reason: "Hostname or IP address must not contain spaces.".to_owned(),
            }));
        }

        let port_trimmed = input.port.trim();
        let port = if port_trimmed.is_empty() {
            DEFAULT_SSH_PORT
        } else {
            match port_trimmed.parse::<u16>() {
                Ok(p) if p >= 1 => p,
                _ => {
                    return Err(AppError::Storage(StorageError::InvalidRecord {
                        field: "port",
                        reason: "SSH port must be a number between 1 and 65535.".to_owned(),
                    }));
                }
            }
        };

        let username = input.username.trim().to_owned();
        if username.is_empty() {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "username",
                reason: "Username is required.".to_owned(),
            }));
        }
        if username.chars().any(char::is_whitespace) {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "username",
                reason: "Username must not contain spaces.".to_owned(),
            }));
        }

        let group_id = match input.group_id {
            Some(gid) if !gid.0.trim().is_empty() => {
                let normalized = GroupId(gid.0.trim().to_owned());
                if self.services.groups.get_group(&normalized)?.is_none() {
                    return Err(AppError::Storage(StorageError::NotFound {
                        entity: "group",
                        id: normalized.0,
                    }));
                }
                Some(normalized)
            }
            _ => None,
        };

        let key_id = if input.authentication_method == AuthenticationMethod::PublicKey {
            match input.key_id {
                Some(kid) if !kid.0.trim().is_empty() => {
                    let normalized = KeyId(kid.0.trim().to_owned());
                    let key_meta = self.services.key_metadata.get_key(&normalized)?;
                    let Some(meta) = key_meta else {
                        return Err(AppError::Storage(StorageError::NotFound {
                            entity: "ssh_key",
                            id: normalized.0,
                        }));
                    };
                    if !meta.has_private_key {
                        return Err(AppError::Storage(StorageError::InvalidRecord {
                            field: "key_id",
                            reason: format!(
                                "SSH key `{}` is public-only and cannot be used for authentication.",
                                meta.name
                            ),
                        }));
                    }
                    Some(normalized)
                }
                _ => None,
            }
        } else {
            None
        };

        let password = if input.authentication_method == AuthenticationMethod::Password {
            input.password.filter(|secret| !secret.is_empty())
        } else {
            None
        };

        let mut tags_set = BTreeSet::new();
        for tag in input.tags {
            for parsed in parse_tags_input(&tag) {
                tags_set.insert(parsed);
            }
        }

        let proxy_command = normalize_proxy_command(Some(input.proxy_command));
        if let Some(cmd) = &proxy_command {
            validate_proxy_command(cmd)?;
        }

        Ok(ValidatedServerForm {
            name,
            hostname,
            port,
            username,
            authentication_method: input.authentication_method,
            key_id,
            password,
            clear_saved_password: input.clear_saved_password,
            group_id,
            tags: tags_set.into_iter().collect(),
            notes: input.notes.trim().to_owned(),
            favorite: input.favorite,
            proxy_command,
        })
    }

    /// Validates and persists a new server configuration (and optional saved password in `SecureSecretStore`).
    pub fn add_server(&self, input: ServerFormInput) -> Result<SshHost, AppError> {
        let valid = self.validate_server_form(input)?;
        let now = now_unix_timestamp();
        let host_id = HostId(generate_unique_id("host"));

        let host = SshHost {
            id: host_id.clone(),
            name: valid.name,
            hostname: valid.hostname,
            port: valid.port,
            username: valid.username,
            authentication_method: valid.authentication_method,
            key_id: valid.key_id,
            group_id: valid.group_id,
            notes: valid.notes,
            tags: valid.tags,
            favorite: valid.favorite,
            last_connected_at: None,
            created_at: now,
            updated_at: now,
        };

        let created = self.services.hosts.create_host(host)?;

        if let Some(password) = valid.password
            && let Err(err) = self.set_host_password(&host_id, &password)
        {
            // Compensating rollback so failed secret write never leaves half-saved credentials.
            let _ = self.services.hosts.delete_host(&host_id);
            return Err(err);
        }

        if let Some(proxy_command) = valid.proxy_command {
            let mut profile = storage::ConnectionProfile::new(host_id.clone());
            profile.proxy_command = Some(proxy_command);
            if let Err(err) = self.save_connection_profile(profile) {
                let _ = self.delete_host_password(&host_id);
                let _ = self.services.hosts.delete_host(&host_id);
                return Err(err);
            }
        }

        Ok(created)
    }

    /// Validates and updates an existing server configuration and its optional saved password.
    pub fn edit_server(
        &self,
        host_id: &HostId,
        input: ServerFormInput,
    ) -> Result<SshHost, AppError> {
        let existing =
            self.services
                .hosts
                .get_host(host_id)?
                .ok_or_else(|| StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                })?;

        let valid = self.validate_server_form(input)?;
        let mut profile = self.get_connection_profile(host_id)?;
        let proxy_changed = profile.proxy_command != valid.proxy_command;
        if proxy_changed {
            profile.proxy_command = valid.proxy_command;
            // Validate profile before persisting host changes (e.g. jump_hosts conflict).
            profile.validate()?;
        }

        let updated = SshHost {
            id: existing.id.clone(),
            name: valid.name,
            hostname: valid.hostname,
            port: valid.port,
            username: valid.username,
            authentication_method: valid.authentication_method,
            key_id: valid.key_id,
            group_id: valid.group_id,
            notes: valid.notes,
            tags: valid.tags,
            favorite: valid.favorite,
            last_connected_at: existing.last_connected_at,
            created_at: existing.created_at,
            updated_at: now_unix_timestamp(),
        };

        // Update secret store before/alongside DB update.
        if updated.authentication_method != AuthenticationMethod::Password
            || valid.clear_saved_password
        {
            let _ = self.delete_host_password(host_id);
        } else if let Some(password) = valid.password {
            self.set_host_password(host_id, &password)?;
        }

        let saved = self.services.hosts.update_host(updated)?;
        if proxy_changed {
            self.save_connection_profile(profile)?;
        }
        Ok(saved)
    }

    /// Deletes a saved server from local storage and erases any saved password from `SecureSecretStore`.
    pub fn delete_server(&self, host_id: &HostId) -> Result<(), AppError> {
        let _ = self.delete_host_password(host_id);
        self.services.hosts.delete_host(host_id)?;
        Ok(())
    }

    /// Duplicates a saved server configuration with a unique ID and copy name.
    ///
    /// Saved passwords are NOT silently cloned; the user can set or enter a password for the copy.
    pub fn duplicate_server(&self, host_id: &HostId) -> Result<SshHost, AppError> {
        let original =
            self.services
                .hosts
                .get_host(host_id)?
                .ok_or_else(|| StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                })?;

        let existing_names: BTreeSet<String> = self
            .services
            .hosts
            .list_hosts(HostSort::default())?
            .into_iter()
            .map(|h| h.name.to_lowercase())
            .collect();

        let base_copy = format!("{} (Copy)", original.name);
        let mut copy_name = base_copy.clone();
        let mut counter = 2u32;
        while existing_names.contains(&copy_name.to_lowercase()) {
            copy_name = format!("{} (Copy {counter})", original.name);
            counter = counter.saturating_add(1);
        }

        let now = now_unix_timestamp();
        let cloned = SshHost {
            id: HostId(generate_unique_id("host")),
            name: copy_name,
            hostname: original.hostname,
            port: original.port,
            username: original.username,
            authentication_method: original.authentication_method,
            key_id: original.key_id,
            group_id: original.group_id,
            notes: original.notes,
            tags: original.tags,
            favorite: false,
            last_connected_at: None,
            created_at: now,
            updated_at: now,
        };

        let created = self.services.hosts.create_host(cloned)?;
        if let Ok(orig_profile) = self.get_connection_profile(host_id)
            && !orig_profile.is_default()
        {
            let mut copy_profile = orig_profile;
            copy_profile.host_id = created.id.clone();
            let _ = self.save_connection_profile(copy_profile);
        }
        Ok(created)
    }

    /// Marks or unmarks a saved host as a favorite.
    pub fn set_host_favorite(&self, host_id: &HostId, favorite: bool) -> Result<SshHost, AppError> {
        Ok(self.services.hosts.set_host_favorite(host_id, favorite)?)
    }

    /// Toggles the favorite flag on a saved host and returns the updated record.
    pub fn toggle_host_favorite(&self, host_id: &HostId) -> Result<SshHost, AppError> {
        let host =
            self.services
                .hosts
                .get_host(host_id)?
                .ok_or_else(|| StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                })?;
        self.set_host_favorite(host_id, !host.favorite)
    }

    /// Records the current timestamp as `last_connected_at` for a saved host.
    pub fn record_host_connected(&self, host_id: &HostId) -> Result<SshHost, AppError> {
        Ok(self
            .services
            .hosts
            .record_host_connected(host_id, now_unix_timestamp())?)
    }

    // ---- Group Management Helpers ----

    /// Creates a new server group with validated name and optional description.
    pub fn create_server_group(&self, name: &str, description: &str) -> Result<SshGroup, AppError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "name",
                reason: "Group name is required.".to_owned(),
            }));
        }
        let group = SshGroup {
            id: GroupId(generate_unique_id("grp")),
            name: trimmed_name.to_owned(),
            description: description.trim().to_owned(),
            created_at: now_unix_timestamp(),
        };
        Ok(self.services.groups.create_group(group)?)
    }

    /// Updates an existing server group's name and description.
    pub fn update_server_group(
        &self,
        id: &GroupId,
        name: &str,
        description: &str,
    ) -> Result<SshGroup, AppError> {
        let existing =
            self.services
                .groups
                .get_group(id)?
                .ok_or_else(|| StorageError::NotFound {
                    entity: "group",
                    id: id.0.clone(),
                })?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(AppError::Storage(StorageError::InvalidRecord {
                field: "name",
                reason: "Group name is required.".to_owned(),
            }));
        }
        let updated = SshGroup {
            id: existing.id,
            name: trimmed_name.to_owned(),
            description: description.trim().to_owned(),
            created_at: existing.created_at,
        };
        Ok(self.services.groups.update_group(updated)?)
    }

    /// Deletes a server group and unassigns any hosts currently belonging to it.
    pub fn delete_server_group(&self, id: &GroupId) -> Result<(), AppError> {
        // Unassign hosts explicitly so both SQLite and InMemory repositories stay consistent.
        let _ = self.services.hosts.move_hosts_between_groups(id, None);
        Ok(self.services.groups.delete_group(id)?)
    }

    // ---- One-Click Asynchronous Connection Pipeline ----

    /// Validates a saved server configuration and securely retrieves credentials for one-click connect.
    ///
    /// Step 1: Validate configuration.
    /// Step 2: Retrieve required credentials securely from `SecureSecretStore` / `KeyStore`.
    pub fn prepare_host_connection(
        &self,
        host_id: &HostId,
        override_credentials: Option<AuthCredentials>,
    ) -> Result<ConnectPreparation, AppError> {
        // Profile overrides (timeouts, terminal, compression, preferred auth) and jump
        // hosts are resolved first: jump hosts must authenticate with saved identities.
        let crate::HostConnectionPlan {
            host,
            config,
            jump_credentials,
        } = self.plan_host_connection(host_id)?;

        if let Some(credentials) = override_credentials {
            return Ok(ConnectPreparation::Ready(PreparedHostConnection {
                host,
                config,
                credentials,
                jump_credentials,
            }));
        }

        match host.authentication_method {
            AuthenticationMethod::Password => {
                if let Some(store) = self.services.secret_store.as_deref()
                    && !store.is_available()
                {
                    return Ok(ConnectPreparation::NeedsCredentials {
                        host,
                        reason: CredentialPromptReason::SecretStoreLocked,
                    });
                }

                match self.get_host_password(&host.id)? {
                    Some(secret) if !secret.is_empty() => {
                        Ok(ConnectPreparation::Ready(PreparedHostConnection {
                            host,
                            config,
                            credentials: AuthCredentials::Password(secret),
                            jump_credentials,
                        }))
                    }
                    _ => Ok(ConnectPreparation::NeedsCredentials {
                        host,
                        reason: CredentialPromptReason::PasswordRequired,
                    }),
                }
            }
            AuthenticationMethod::PublicKey => {
                let Some(key_id) = host.key_id.clone() else {
                    return Ok(ConnectPreparation::NeedsCredentials {
                        host,
                        reason: CredentialPromptReason::KeyMissing,
                    });
                };

                let key_meta = self.get_key(&SshKeyId(key_id.0.clone()))?;
                let Some(meta) = key_meta else {
                    return Ok(ConnectPreparation::NeedsCredentials {
                        host,
                        reason: CredentialPromptReason::KeyMissing,
                    });
                };

                if !meta.has_private_key {
                    return Err(AppError::Ssh(SshError::KeyLoadFailed(format!(
                        "SSH key `{}` has no private key material",
                        meta.label
                    ))));
                }

                if !self.is_secret_store_available() {
                    return Ok(ConnectPreparation::NeedsCredentials {
                        host,
                        reason: CredentialPromptReason::SecretStoreLocked,
                    });
                }

                if meta.passphrase_protected {
                    return Ok(ConnectPreparation::NeedsCredentials {
                        host,
                        reason: CredentialPromptReason::KeyPassphraseRequired {
                            key_id,
                            key_label: meta.label,
                        },
                    });
                }

                Ok(ConnectPreparation::Ready(PreparedHostConnection {
                    host,
                    config,
                    credentials: AuthCredentials::ManagedKey {
                        key_id: SshKeyId(key_id.0),
                        passphrase: None,
                    },
                    jump_credentials,
                }))
            }
            AuthenticationMethod::Agent => Ok(ConnectPreparation::Ready(PreparedHostConnection {
                host,
                config,
                credentials: AuthCredentials::Agent,
                jump_credentials,
            })),
            AuthenticationMethod::KeyboardInteractive => {
                Ok(ConnectPreparation::Ready(PreparedHostConnection {
                    host,
                    config,
                    credentials: AuthCredentials::KeyboardInteractive,
                    jump_credentials,
                }))
            }
        }
    }

    /// Executes Steps 3 & 4 asynchronously: establishes the SSH session, runs host key
    /// verification, authenticates, and records `last_connected_at` on success.
    ///
    /// Callers can then attach the returned connected [`SshSession`] to
    /// [`TerminalSessionManager::attach_ssh_session`] so the terminal tab opens only after
    /// the SSH connection succeeds.
    pub async fn connect_prepared_host_async(
        &self,
        prepared: PreparedHostConnection,
    ) -> Result<Arc<SshSession>, AppError> {
        let manager = Arc::clone(self.ssh_manager()?);
        let (host, session) = prepared.create_session(&manager)?;
        session.connect().await?;
        let _ = self.record_host_connected(&host.id);
        Ok(session)
    }

    // ---- Dashboard Summary (Zero Background Pinging) ----

    /// Computes a real-time [`DashboardSummary`] exclusively from local storage and
    /// currently active sessions in `terminals` (plus any in-flight connecting host IDs).
    ///
    /// Never pings saved servers in the background.
    pub fn dashboard_summary(
        &self,
        terminals: &TerminalSessionManager,
        connecting_hosts: &[HostId],
    ) -> Result<DashboardSummary, AppError> {
        let all_hosts = self.services.hosts.list_hosts(HostSort::default())?;
        let all_groups = self.services.groups.list_groups()?;

        // Derive per-host status strictly from active terminal tabs + in-flight connect attempts.
        let mut host_statuses: HashMap<HostId, HostActiveStatus> = HashMap::new();
        let mut active_sessions = Vec::new();
        let mut connected_session_count = 0usize;
        let mut active_session_count = 0usize;

        for (tab_index, session) in terminals.sessions().iter().enumerate() {
            let summary = session.summary();
            let status_code = summary.status.ui_status_code();
            let status_label = summary.status.label();

            if summary.status.is_connected() {
                connected_session_count += 1;
            }
            if summary.status.is_active() {
                active_session_count += 1;
            }

            active_sessions.push(ActiveSessionSummary {
                tab_index,
                session_id: summary.id.0,
                host_id: session.host_id().cloned(),
                title: summary.title,
                endpoint: summary.endpoint,
                status_code,
                status_label: status_label.clone(),
            });

            if let Some(host_id) = session.host_id() {
                let entry = host_statuses.entry(host_id.clone()).or_default();
                if summary.status.is_active() {
                    entry.active_sessions += 1;
                }
                // Priority: Connected (1) > Connecting (2) > Error (3) > Idle/Disconnected (0)
                let new_prio = status_priority(status_code);
                let cur_prio = status_priority(entry.status_code);
                if new_prio > cur_prio {
                    entry.status_code = status_code;
                    entry.status_label = match &summary.status {
                        TerminalSessionStatus::Connected => "Connected".to_owned(),
                        TerminalSessionStatus::Connecting
                        | TerminalSessionStatus::VerifyingHostKey
                        | TerminalSessionStatus::Authenticating
                        | TerminalSessionStatus::Reconnecting(_) => status_label,
                        TerminalSessionStatus::Error(_) => "Error".to_owned(),
                        TerminalSessionStatus::Interrupted(_) => "Interrupted".to_owned(),
                        TerminalSessionStatus::Disconnected | TerminalSessionStatus::Exited(_) => {
                            "Idle".to_owned()
                        }
                    };
                }
            }
        }

        for host_id in connecting_hosts {
            active_session_count += 1;
            let entry = host_statuses.entry(host_id.clone()).or_default();
            entry.active_sessions += 1;
            if status_priority(2) > status_priority(entry.status_code) {
                entry.status_code = 2;
                entry.status_label = "Connecting...".to_owned();
            }
        }

        let favorite_servers: Vec<SshHost> =
            all_hosts.iter().filter(|h| h.favorite).cloned().collect();

        let mut recent_servers: Vec<SshHost> = all_hosts
            .iter()
            .filter(|h| h.last_connected_at.is_some())
            .cloned()
            .collect();
        recent_servers.sort_by(|a, b| {
            b.last_connected_at
                .unwrap_or(0)
                .cmp(&a.last_connected_at.unwrap_or(0))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        recent_servers.truncate(8);

        let groups: Vec<GroupDashboardSummary> = all_groups
            .into_iter()
            .map(|group| {
                let members: Vec<&SshHost> = all_hosts
                    .iter()
                    .filter(|h| h.group_id.as_ref() == Some(&group.id))
                    .collect();
                let active_count = members
                    .iter()
                    .filter(|h| {
                        host_statuses
                            .get(&h.id)
                            .is_some_and(|st| st.status_code == 1)
                    })
                    .count();
                GroupDashboardSummary {
                    group,
                    host_count: members.len(),
                    active_count,
                }
            })
            .collect();

        Ok(DashboardSummary {
            total_servers: all_hosts.len(),
            active_session_count,
            connected_session_count,
            favorite_servers,
            recent_servers,
            groups,
            active_sessions,
            host_statuses,
        })
    }

    /// Lists saved servers recently connected, ordered most recent first.
    pub fn list_recent_servers(&self, limit: usize) -> Result<Vec<SshHost>, AppError> {
        let hosts = self.services.hosts.list_hosts(HostSort::new(
            HostSortField::LastConnected,
            SortDirection::Descending,
        ))?;
        Ok(hosts
            .into_iter()
            .filter(|h| h.last_connected_at.is_some())
            .take(limit)
            .collect())
    }
}

const fn status_priority(status_code: i32) -> u8 {
    match status_code {
        1 => 3, // Connected
        2 => 2, // Connecting / Verifying / Authenticating
        3 => 1, // Error
        _ => 0, // Idle / Disconnected
    }
}

fn generate_unique_id(prefix: &str) -> String {
    match crypto::random_bytes(8) {
        Ok(bytes) => {
            let mut out = format!("{prefix}-");
            for b in bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        }
        Err(_) => format!("{prefix}-{}", now_unix_timestamp()),
    }
}
