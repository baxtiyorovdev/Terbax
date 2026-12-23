//! UI-independent application orchestration layer for Terbax.
//!
//! Frontends (the Slint desktop and Android shells) interact solely with
//! `app-core` models and controllers rather than calling storage, platform,
//! cryptographic, or SSH crates directly.

pub mod connection_profile;
pub mod mobile_input;
pub mod mobile_lifecycle;
pub mod server_manager;
pub mod sftp_browser;
pub mod shortcuts;
pub mod snippets;
pub mod ssh_config_import;
pub mod terminal_session;

pub use connection_profile::{
    ForwardingRuleInput, HostConnectionPlan, apply_profile_options, effective_auth_method,
    format_environment, forward_spec_from_rule, parse_environment_input,
    parse_forwarding_rule_input,
};
pub use mobile_input::{MobileSpecialKey, MobileTerminalInputController, StickyModifierState};
pub use mobile_lifecycle::{
    MOBILE_DEFAULT_MAX_SESSIONS, MOBILE_DEFAULT_SCROLLBACK_LIMIT, MOBILE_MAX_SCROLLBACK_LIMIT,
    MobileLifecycleCoordinator, MobileLifecycleReport, MobileResourcePolicy,
};
pub use snippets::{
    CommandRiskAssessment, CommandRiskLevel, SnippetExecutionPlan, SnippetInput,
    assess_command_risk, command_to_terminal_input,
};
pub use ssh_config_import::{
    ParsedSshConfigHost, SshConfigImportReport, SshConfigParseResult, default_ssh_config_path,
    default_system_username, parse_ssh_config_file, parse_ssh_config_str,
};

pub use server_manager::{
    ActiveSessionSummary, ConnectPreparation, ConnectionErrorDetails, ConnectionFailureKind,
    CredentialPromptReason, DEFAULT_SSH_PORT, DashboardSummary, GroupDashboardSummary,
    HOST_CREDENTIAL_SERVICE, HostActiveStatus, PreparedHostConnection, ServerFormInput,
    ValidatedServerForm, classify_connection_error, classify_ssh_error, format_tags_csv,
    format_tags_display, host_password_account, parse_tags_input,
};
pub use sftp_browser::{
    SftpBrowserContext, SftpHostTarget, SftpListing, SftpSessionChoice, session_label,
    transfer_progress_text,
};
pub use shortcuts::{ChordKey, KeyChord, ShortcutAction, ShortcutError, ShortcutMap};
pub use terminal_session::{
    InteractiveTerminalSession, TERMINAL_CMD_CHANNEL_CAPACITY, TerminalNotifyFn, TerminalSessionId,
    TerminalSessionManager, TerminalSessionStatus, TerminalTabSummary,
};

use backup::{
    ArchiveInfo, BackupArchive, BackupError, BackupManager, BackupService, ExportOptions,
    ExportedBackup, ImportPreview, RestoreProgress, RestoreReport, RestoreSelection, RestoreStore,
};
use core::fmt;
use crypto::SecretBytes;
use platform::{
    ClipboardService, DocumentPicker, EncryptedFileSecretStore, PlatformContext, PlatformError,
    PlatformKind, SecretStoreBackend, SecureSecretStore, ShareService,
};
use sftp_core::{SftpConfig, SftpError, SftpManager};
use ssh_core::{
    AuthCredentials, AuthenticationProvider, CommandOutput, ConnectionConfig, HostKeyPromptHandler,
    HostKeyVerifier, InteractiveAuthHandler, InteractiveShell, PtyConfig, RejectUnknownHostHandler,
    SessionEvent, SessionId, SessionInfo, SharedRuntime, SshConnectionManager, SshEngine, SshError,
    SshSession,
};
use ssh_keys::{
    ExportEncryptedBackupRequest, ExportPrivateKeyRequest, GenerateKeyRequest,
    ImportEncryptedBackupRequest, ImportKeyRequest, ImportPublicKeyRequest, KeyId as SshKeyId,
    KeyMetadata, KeyStore, SshKeyError, SshKeyManager,
};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;
use storage::{
    AppSettings, AuthenticationMethod, ConnectionProfileRepository, GroupId, GroupRepository,
    HostId, HostQuery, HostRepository, HostSort, InMemoryConnectionProfileRepository,
    InMemoryGroupRepository, InMemoryHostRepository, InMemoryKeyMetadataRepository,
    InMemoryKnownHostsRepository, InMemorySettingsRepository, InMemorySnippetRepository, KeyId,
    KeyMetadataRepository, KnownHostRecord, KnownHostsRepository, SettingsRepository,
    SnippetRepository, SqliteStorage, SshGroup, SshHost, SshKeyMetadata, StorageError,
};
use terminal_core::TerminalSize;
use thiserror::Error;
use tokio::sync::broadcast;

/// Canonical application name displayed across platforms.
pub const APP_NAME: &str = "Terbax";

/// Short application subtitle.
pub const APP_TAGLINE: &str = "Lightweight Cross-Platform SSH Client";

/// Application-level errors surfaced to UI adapters.
#[derive(Debug, Error)]
pub enum AppError {
    /// Persistence error propagated from `storage`.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// SSH key management error propagated from `ssh-keys`.
    #[error(transparent)]
    SshKey(#[from] SshKeyError),

    /// Platform service error propagated from `platform`.
    #[error(transparent)]
    Platform(#[from] PlatformError),

    /// SSH subsystem error propagated from `ssh-core`.
    #[error(transparent)]
    Ssh(#[from] SshError),

    /// SFTP error propagated from `sftp-core`.
    #[error(transparent)]
    Sftp(#[from] SftpError),

    /// Offline backup/restore error propagated from `backup`.
    #[error(transparent)]
    Backup(#[from] BackupError),

    /// Required service was not configured in [`AppServices`].
    #[error("service not configured: {0}")]
    ServiceUnavailable(&'static str),

    /// User input or a requested action was invalid in the current state.
    #[error("{0}")]
    InvalidInput(String),

    /// A potentially destructive action requires explicit user confirmation.
    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),
}

/// Returns `bytes` random bytes as lowercase hex (used for local record IDs).
pub(crate) fn random_hex(bytes: usize) -> String {
    use std::fmt::Write as _;
    let raw = crypto::random_bytes(bytes).unwrap_or_else(|_| {
        // Fall back to time-derived entropy; IDs only need local uniqueness.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        nanos
            .to_le_bytes()
            .iter()
            .copied()
            .cycle()
            .take(bytes)
            .collect()
    });
    let mut out = String::with_capacity(bytes * 2);
    for b in raw {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Top-level navigation destinations shared by desktop and mobile shells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigationSection {
    /// Saved host directory, dashboard overview, and quick launch.
    Hosts,
    /// Logical host groups and environment clusters.
    Groups,
    /// Managed SSH keypairs and identities.
    Keys,
    /// Active interactive terminal sessions.
    Terminal,
    /// Remote file browser and transfers.
    Sftp,
    /// Preferences, import/export, and workspace diagnostics.
    Settings,
}

impl NavigationSection {
    /// All navigation sections in canonical sidebar/tab order.
    pub const ALL: [Self; 6] = [
        Self::Hosts,
        Self::Groups,
        Self::Keys,
        Self::Terminal,
        Self::Sftp,
        Self::Settings,
    ];

    /// Converts a zero-based UI index into a [`NavigationSection`].
    #[must_use]
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::Hosts),
            1 => Some(Self::Groups),
            2 => Some(Self::Keys),
            3 => Some(Self::Terminal),
            4 => Some(Self::Sftp),
            5 => Some(Self::Settings),
            _ => None,
        }
    }

    /// Returns the zero-based index matching [`Self::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Hosts => 0,
            Self::Groups => 1,
            Self::Keys => 2,
            Self::Terminal => 3,
            Self::Sftp => 4,
            Self::Settings => 5,
        }
    }

    /// Primary human-readable label for navigation chrome.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Hosts => "Hosts",
            Self::Groups => "Groups",
            Self::Keys => "Keys",
            Self::Terminal => "Terminal",
            Self::Sftp => "SFTP",
            Self::Settings => "Settings",
        }
    }

    /// Concise summary explaining what the section owns in the workspace architecture.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Hosts => {
                "Organize SSH host profiles, jump hosts, and tags backed by the storage crate."
            }
            Self::Groups => {
                "Group hosts by environment, cluster, or region for fast filtering and operations."
            }
            Self::Keys => {
                "Generate, import, and protect Ed25519/ECDSA/RSA keys via ssh-keys and SecureSecretStore."
            }
            Self::Terminal => {
                "Interactive terminal tabs orchestrated through ssh-core and terminal-core."
            }
            Self::Sftp => {
                "Remote directory browsing and file transfers routed over sftp-core channels."
            }
            Self::Settings => {
                "Configure theme, defaults, encrypted import/export, and platform directories."
            }
        }
    }

    /// Associated workspace crate(s) backing this navigation destination.
    #[must_use]
    pub const fn backing_crates(self) -> &'static str {
        match self {
            Self::Hosts => "storage · app-core",
            Self::Groups => "storage · app-core",
            Self::Keys => "storage · ssh-keys · crypto · platform",
            Self::Terminal => "ssh-core · terminal-core",
            Self::Sftp => "sftp-core · ssh-core",
            Self::Settings => "storage · backup · platform",
        }
    }
}

/// Service registry injecting concrete platform and domain implementations into `app-core`.
pub struct AppServices {
    /// Resolved runtime platform metadata and directories.
    pub platform: PlatformContext,
    /// Persistent repository for host profiles.
    pub hosts: Arc<dyn HostRepository>,
    /// Persistent repository for host groups.
    pub groups: Arc<dyn GroupRepository>,
    /// Persistent repository for public SSH key metadata.
    pub key_metadata: Arc<dyn KeyMetadataRepository>,
    /// Persistent repository for user settings.
    pub settings: Arc<dyn SettingsRepository>,
    /// Persistent repository for trusted SSH host key fingerprints (`known_hosts`).
    pub known_hosts: Arc<dyn KnownHostsRepository>,
    /// Trait-level SSH engine handle (backed by [`Self::ssh_manager`] when configured).
    pub ssh: Option<Arc<dyn SshEngine>>,
    /// Concrete multi-session SSH connection manager sharing a single Tokio runtime.
    pub ssh_manager: Option<Arc<SshConnectionManager>>,
    /// SSH key manager combining SQLite public metadata and [`SecureSecretStore`].
    pub keys: Option<Arc<dyn KeyStore>>,
    /// Platform secure credential store for private keys and optional saved host passwords.
    pub secret_store: Option<Arc<dyn SecureSecretStore>>,
    /// Optional explicit passphrase-protected encrypted-file fallback handle
    /// (populated when OS secure storage is unavailable).
    pub encrypted_vault: Option<Arc<EncryptedFileSecretStore>>,
    /// Optional OS clipboard adapter.
    pub clipboard: Option<Arc<dyn ClipboardService>>,
    /// Optional OS document picker (Android SAF).
    pub document_picker: Option<Arc<dyn DocumentPicker>>,
    /// Optional OS share sheet service (Android Intent.ACTION_SEND).
    pub share_service: Option<Arc<dyn ShareService>>,
    /// SFTP manager multiplexing SFTP channels over live SSH sessions on the shared runtime.
    pub sftp: Option<Arc<SftpManager>>,
    /// Offline `.sshx` backup/restore service (configured for SQLite-backed storage).
    pub backup: Option<Arc<dyn BackupService>>,
    /// Persistent repository for reusable command snippets.
    pub snippets: Arc<dyn SnippetRepository>,
    /// Persistent repository for per-host connection profiles (incl. forwarding rules).
    pub connection_profiles: Arc<dyn ConnectionProfileRepository>,
}

impl AppServices {
    fn build_sftp_manager(
        ssh_manager: Option<&Arc<SshConnectionManager>>,
    ) -> Option<Arc<SftpManager>> {
        ssh_manager.map(|m| Arc::new(SftpManager::new(m.runtime().clone(), SftpConfig::default())))
    }

    fn build_default_ssh_manager(
        known_hosts: Arc<dyn KnownHostsRepository>,
        keys: Option<Arc<dyn KeyStore>>,
        prompt_handler: Arc<dyn HostKeyPromptHandler>,
    ) -> Option<Arc<SshConnectionManager>> {
        let runtime = SharedRuntime::current_or_new().ok()?;
        let verifier = Arc::new(HostKeyVerifier::new(known_hosts, prompt_handler));
        Some(Arc::new(SshConnectionManager::with_runtime(
            runtime, verifier, keys,
        )))
    }

    /// Builds [`AppServices`] wired to a single shared [`SqliteStorage`] connection
    /// and a shared-runtime [`SshConnectionManager`].
    #[must_use]
    pub fn with_sqlite(platform: PlatformContext, storage: Arc<SqliteStorage>) -> Self {
        let known_hosts = Arc::clone(&storage) as Arc<dyn KnownHostsRepository>;
        let ssh_manager = Self::build_default_ssh_manager(
            Arc::clone(&known_hosts),
            None,
            Arc::new(RejectUnknownHostHandler),
        );
        let ssh = ssh_manager
            .as_ref()
            .map(|m| Arc::clone(m) as Arc<dyn SshEngine>);

        let sftp = Self::build_sftp_manager(ssh_manager.as_ref());
        let backup: Arc<dyn BackupService> = Arc::new(BackupManager::new(
            Arc::clone(&storage) as Arc<dyn RestoreStore>,
            None,
        ));
        Self {
            platform,
            hosts: Arc::clone(&storage) as Arc<dyn HostRepository>,
            groups: Arc::clone(&storage) as Arc<dyn GroupRepository>,
            key_metadata: Arc::clone(&storage) as Arc<dyn KeyMetadataRepository>,
            snippets: Arc::clone(&storage) as Arc<dyn SnippetRepository>,
            connection_profiles: Arc::clone(&storage) as Arc<dyn ConnectionProfileRepository>,
            settings: storage as Arc<dyn SettingsRepository>,
            known_hosts,
            ssh,
            ssh_manager,
            keys: None,
            secret_store: None,
            encrypted_vault: None,
            clipboard: None,
            document_picker: None,
            share_service: None,
            sftp,
            backup: Some(backup),
        }
    }

    /// Builds [`AppServices`] wired to [`SqliteStorage`], a concrete [`SecureSecretStore`],
    /// and a shared-runtime [`SshConnectionManager`].
    #[must_use]
    pub fn with_sqlite_and_keys(
        platform: PlatformContext,
        storage: Arc<SqliteStorage>,
        secret_store: Arc<dyn SecureSecretStore>,
        clipboard: Option<Arc<dyn ClipboardService>>,
    ) -> Self {
        let key_metadata = Arc::clone(&storage) as Arc<dyn KeyMetadataRepository>;
        let known_hosts = Arc::clone(&storage) as Arc<dyn KnownHostsRepository>;
        let key_manager: Arc<dyn KeyStore> = Arc::new(SshKeyManager::new(
            Arc::clone(&key_metadata),
            Arc::clone(&secret_store),
        ));
        let ssh_manager = Self::build_default_ssh_manager(
            Arc::clone(&known_hosts),
            Some(Arc::clone(&key_manager)),
            Arc::new(RejectUnknownHostHandler),
        );
        let ssh = ssh_manager
            .as_ref()
            .map(|m| Arc::clone(m) as Arc<dyn SshEngine>);

        let sftp = Self::build_sftp_manager(ssh_manager.as_ref());
        let backup: Arc<dyn BackupService> = Arc::new(BackupManager::new(
            Arc::clone(&storage) as Arc<dyn RestoreStore>,
            Some(Arc::clone(&secret_store)),
        ));
        Self {
            platform,
            hosts: Arc::clone(&storage) as Arc<dyn HostRepository>,
            groups: Arc::clone(&storage) as Arc<dyn GroupRepository>,
            key_metadata,
            snippets: Arc::clone(&storage) as Arc<dyn SnippetRepository>,
            connection_profiles: Arc::clone(&storage) as Arc<dyn ConnectionProfileRepository>,
            settings: storage as Arc<dyn SettingsRepository>,
            known_hosts,
            ssh,
            ssh_manager,
            keys: Some(key_manager),
            secret_store: Some(secret_store),
            encrypted_vault: None,
            clipboard,
            document_picker: None,
            share_service: None,
            sftp,
            backup: Some(backup),
        }
    }

    /// Builds [`AppServices`] wired to [`SqliteStorage`] and an explicit passphrase-protected
    /// [`EncryptedFileSecretStore`] fallback (starts locked until the user unlocks/initializes it).
    #[must_use]
    pub fn with_sqlite_and_encrypted_vault(
        platform: PlatformContext,
        storage: Arc<SqliteStorage>,
        encrypted_vault: Arc<EncryptedFileSecretStore>,
        clipboard: Option<Arc<dyn ClipboardService>>,
    ) -> Self {
        let secret_store: Arc<dyn SecureSecretStore> =
            Arc::clone(&encrypted_vault) as Arc<dyn SecureSecretStore>;
        let mut services = Self::with_sqlite_and_keys(platform, storage, secret_store, clipboard);
        services.encrypted_vault = Some(encrypted_vault);
        services
    }

    /// Builds [`AppServices`] backed by in-memory repositories for testing or fallback.
    #[must_use]
    pub fn in_memory(platform: PlatformContext) -> Self {
        let known_hosts: Arc<dyn KnownHostsRepository> =
            Arc::new(InMemoryKnownHostsRepository::new());
        let ssh_manager = Self::build_default_ssh_manager(
            Arc::clone(&known_hosts),
            None,
            Arc::new(RejectUnknownHostHandler),
        );
        let ssh = ssh_manager
            .as_ref()
            .map(|m| Arc::clone(m) as Arc<dyn SshEngine>);

        let sftp = Self::build_sftp_manager(ssh_manager.as_ref());
        Self {
            platform,
            hosts: Arc::new(InMemoryHostRepository::new()),
            groups: Arc::new(InMemoryGroupRepository::new()),
            key_metadata: Arc::new(InMemoryKeyMetadataRepository::new()),
            settings: Arc::new(InMemorySettingsRepository::new()),
            snippets: Arc::new(InMemorySnippetRepository::new()),
            connection_profiles: Arc::new(InMemoryConnectionProfileRepository::new()),
            known_hosts,
            ssh,
            ssh_manager,
            keys: None,
            secret_store: None,
            encrypted_vault: None,
            clipboard: None,
            document_picker: None,
            share_service: None,
            sftp,
            backup: None,
        }
    }

    /// Attaches a platform [`DocumentPicker`] (Android SAF).
    #[must_use]
    pub fn with_document_picker(mut self, picker: Arc<dyn DocumentPicker>) -> Self {
        self.document_picker = Some(picker);
        self
    }

    /// Attaches a platform [`ShareService`] (Android Share Sheet).
    #[must_use]
    pub fn with_share_service(mut self, share: Arc<dyn ShareService>) -> Self {
        self.share_service = Some(share);
        self
    }

    /// Replaces the [`HostKeyPromptHandler`] used by the wired [`SshConnectionManager`]
    /// while reusing the existing shared Tokio runtime, `known_hosts` repository, and key store.
    #[must_use]
    pub fn with_host_key_prompt_handler(
        mut self,
        prompt_handler: Arc<dyn HostKeyPromptHandler>,
    ) -> Self {
        let runtime = self
            .ssh_manager
            .as_ref()
            .map(|m| m.runtime().clone())
            .or_else(|| SharedRuntime::current_or_new().ok());
        if let Some(rt) = runtime {
            let verifier = Arc::new(HostKeyVerifier::new(
                Arc::clone(&self.known_hosts),
                prompt_handler,
            ));
            let interactive_auth = self
                .ssh_manager
                .as_ref()
                .map(|m| Arc::clone(m.interactive_auth_handler()));
            let mut manager = SshConnectionManager::with_runtime(rt, verifier, self.keys.clone());
            if let Some(handler) = interactive_auth {
                manager = manager.with_interactive_auth_handler(handler);
            }
            self.replace_ssh_manager(manager);
        }
        self
    }

    /// Sets who answers the questions of servers during keyboard-interactive login.
    #[must_use]
    pub fn with_interactive_auth_handler(
        mut self,
        handler: Arc<dyn InteractiveAuthHandler>,
    ) -> Self {
        if let Some(current) = &self.ssh_manager {
            let manager = SshConnectionManager::with_runtime(
                current.runtime().clone(),
                Arc::clone(current.verifier()),
                self.keys.clone(),
            )
            .with_interactive_auth_handler(handler);
            self.replace_ssh_manager(manager);
        }
        self
    }

    fn replace_ssh_manager(&mut self, manager: SshConnectionManager) {
        let manager = Arc::new(manager);
        self.ssh = Some(Arc::clone(&manager) as Arc<dyn SshEngine>);
        self.ssh_manager = Some(manager);
    }

    /// Injects a custom pre-configured [`SshConnectionManager`].
    #[must_use]
    pub fn with_ssh_manager(mut self, manager: Arc<SshConnectionManager>) -> Self {
        if self.sftp.is_none() {
            self.sftp = Self::build_sftp_manager(Some(&manager));
        }
        self.ssh = Some(Arc::clone(&manager) as Arc<dyn SshEngine>);
        self.ssh_manager = Some(manager);
        self
    }
}

impl fmt::Debug for AppServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppServices")
            .field("platform", &self.platform)
            .field("ssh_configured", &self.ssh.is_some())
            .field("keys_configured", &self.keys.is_some())
            .field("encrypted_vault_fallback", &self.encrypted_vault.is_some())
            .field("clipboard_configured", &self.clipboard.is_some())
            .field("sftp_configured", &self.sftp.is_some())
            .field("backup_configured", &self.backup.is_some())
            .finish_non_exhaustive()
    }
}

/// Immutable view-model snapshot consumed by UI adapters (Slint desktop, Android).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSnapshot {
    /// Application title.
    pub app_name: &'static str,
    /// Workspace version string.
    pub app_version: &'static str,
    /// Active platform classification.
    pub platform_kind: PlatformKind,
    /// Human-readable platform label.
    pub platform_label: &'static str,
    /// Resolved config directory path for diagnostics.
    pub config_dir: String,
    /// Active navigation section.
    pub active_section: NavigationSection,
    /// Saved host count reported by [`HostRepository`].
    pub host_count: usize,
    /// Saved group count reported by [`GroupRepository`].
    pub group_count: usize,
    /// Active SSH session count reported by [`SshEngine`].
    pub active_session_count: usize,
    /// Managed key count reported by [`KeyStore`] or [`KeyMetadataRepository`].
    pub key_count: usize,
    /// Human-readable name of the active [`SecureSecretStore`] backend.
    pub secret_store_label: String,
    /// Whether the active [`SecureSecretStore`] is currently unlocked/ready.
    pub secret_store_available: bool,
    /// Default terminal dimensions configured for future sessions.
    pub default_terminal_size: TerminalSize,
    /// Snapshot of current application settings.
    pub settings: AppSettings,
    /// Human-readable status indicator for the active section.
    pub section_status: &'static str,
}

/// UI-independent controller coordinating navigation and domain queries.
#[derive(Debug)]
pub struct AppController {
    services: AppServices,
    active_section: NavigationSection,
    default_terminal_size: TerminalSize,
}

impl AppController {
    /// Creates a new controller initialized on the `Hosts` section.
    #[must_use]
    pub fn new(services: AppServices) -> Self {
        Self {
            services,
            active_section: NavigationSection::Hosts,
            default_terminal_size: TerminalSize::default(),
        }
    }

    /// Returns a reference to the injected [`AppServices`].
    #[must_use]
    pub fn services(&self) -> &AppServices {
        &self.services
    }

    /// Updates the currently active navigation section.
    pub fn select_section(&mut self, section: NavigationSection) {
        self.active_section = section;
    }

    /// Selects a navigation section by zero-based index, returning the active section.
    pub fn select_section_by_index(&mut self, index: usize) -> NavigationSection {
        if let Some(section) = NavigationSection::from_index(index) {
            self.active_section = section;
        }
        self.active_section
    }

    /// Returns the currently active navigation section.
    #[must_use]
    pub const fn active_section(&self) -> NavigationSection {
        self.active_section
    }

    // ---- Host repository delegation ----

    /// Creates and persists a new SSH host profile.
    pub fn create_host(&self, host: SshHost) -> Result<SshHost, AppError> {
        Ok(self.services.hosts.create_host(host)?)
    }

    /// Looks up a single SSH host profile by ID.
    pub fn get_host(&self, id: &HostId) -> Result<Option<SshHost>, AppError> {
        Ok(self.services.hosts.get_host(id)?)
    }

    /// Lists all SSH hosts sorted according to `sort`.
    pub fn list_hosts(&self, sort: HostSort) -> Result<Vec<SshHost>, AppError> {
        Ok(self.services.hosts.list_hosts(sort)?)
    }

    /// Searches, filters, and sorts SSH hosts.
    pub fn search_hosts(&self, query: &HostQuery) -> Result<Vec<SshHost>, AppError> {
        Ok(self.services.hosts.search_hosts(query)?)
    }

    /// Updates an existing SSH host profile.
    pub fn update_host(&self, host: SshHost) -> Result<SshHost, AppError> {
        Ok(self.services.hosts.update_host(host)?)
    }

    /// Deletes an SSH host profile by ID.
    pub fn delete_host(&self, id: &HostId) -> Result<(), AppError> {
        Ok(self.services.hosts.delete_host(id)?)
    }

    /// Assigns a host to a group (`Some`) or unassigns it (`None`).
    pub fn assign_host_to_group(
        &self,
        host_id: &HostId,
        group_id: Option<&GroupId>,
    ) -> Result<SshHost, AppError> {
        Ok(self
            .services
            .hosts
            .assign_host_to_group(host_id, group_id)?)
    }

    /// Moves all hosts from `from_group` to `to_group` (or unassigns them if `None`).
    pub fn move_hosts_between_groups(
        &self,
        from_group: &GroupId,
        to_group: Option<&GroupId>,
    ) -> Result<usize, AppError> {
        Ok(self
            .services
            .hosts
            .move_hosts_between_groups(from_group, to_group)?)
    }

    /// Lists all hosts belonging to `group_id`.
    pub fn list_hosts_in_group(
        &self,
        group_id: &GroupId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, AppError> {
        Ok(self.services.hosts.list_hosts_in_group(group_id, sort)?)
    }

    /// Associates a managed SSH key (`Some`) with a host or clears the association (`None`).
    pub fn assign_key_to_host(
        &self,
        host_id: &HostId,
        key_id: Option<&KeyId>,
    ) -> Result<SshHost, AppError> {
        Ok(self.services.hosts.assign_key_to_host(host_id, key_id)?)
    }

    /// Lists all SSH hosts associated with `key_id`.
    pub fn list_hosts_using_key(
        &self,
        key_id: &KeyId,
        sort: HostSort,
    ) -> Result<Vec<SshHost>, AppError> {
        Ok(self.services.hosts.list_hosts_using_key(key_id, sort)?)
    }

    // ---- Group repository delegation ----

    /// Creates a new SSH host group.
    pub fn create_group(&self, group: SshGroup) -> Result<SshGroup, AppError> {
        Ok(self.services.groups.create_group(group)?)
    }

    /// Looks up a single SSH group by ID.
    pub fn get_group(&self, id: &GroupId) -> Result<Option<SshGroup>, AppError> {
        Ok(self.services.groups.get_group(id)?)
    }

    /// Lists all SSH host groups.
    pub fn list_groups(&self) -> Result<Vec<SshGroup>, AppError> {
        Ok(self.services.groups.list_groups()?)
    }

    /// Updates an existing SSH host group.
    pub fn update_group(&self, group: SshGroup) -> Result<SshGroup, AppError> {
        Ok(self.services.groups.update_group(group)?)
    }

    /// Deletes an SSH host group by ID.
    pub fn delete_group(&self, id: &GroupId) -> Result<(), AppError> {
        Ok(self.services.groups.delete_group(id)?)
    }

    // ---- SSH Key Metadata repository delegation ----

    /// Persists public SSH key metadata (never unencrypted private key material).
    pub fn create_key_metadata(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, AppError> {
        Ok(self.services.key_metadata.create_key(key)?)
    }

    /// Looks up public SSH key metadata by ID.
    pub fn get_key_metadata(&self, id: &KeyId) -> Result<Option<SshKeyMetadata>, AppError> {
        Ok(self.services.key_metadata.get_key(id)?)
    }

    /// Lists all stored SSH key metadata entries.
    pub fn list_key_metadata(&self) -> Result<Vec<SshKeyMetadata>, AppError> {
        Ok(self.services.key_metadata.list_keys()?)
    }

    /// Updates an existing SSH key metadata entry.
    pub fn update_key_metadata(&self, key: SshKeyMetadata) -> Result<SshKeyMetadata, AppError> {
        Ok(self.services.key_metadata.update_key(key)?)
    }

    /// Deletes an SSH key metadata entry by ID.
    pub fn delete_key_metadata(&self, id: &KeyId) -> Result<(), AppError> {
        Ok(self.services.key_metadata.delete_key(id)?)
    }

    // ---- SSH Key Manager delegation ----

    fn key_store(&self) -> Result<&dyn KeyStore, AppError> {
        self.services
            .keys
            .as_deref()
            .ok_or(AppError::ServiceUnavailable("SSH key manager"))
    }

    /// Returns the active [`SecretStoreBackend`], if a key manager is configured.
    #[must_use]
    pub fn secret_store_backend(&self) -> Option<SecretStoreBackend> {
        self.services
            .keys
            .as_ref()
            .map(|store| store.secret_store_backend())
    }

    /// Returns `true` when the configured secret store is unlocked and ready.
    #[must_use]
    pub fn is_secret_store_available(&self) -> bool {
        self.services
            .keys
            .as_ref()
            .is_some_and(|store| store.is_secret_store_available())
    }

    /// Returns `true` if the application is running with the explicit encrypted-file fallback.
    #[must_use]
    pub fn uses_encrypted_vault_fallback(&self) -> bool {
        self.services.encrypted_vault.is_some()
    }

    /// Returns `true` if the explicit encrypted-file fallback vault already exists on disk.
    #[must_use]
    pub fn encrypted_vault_exists(&self) -> bool {
        self.services
            .encrypted_vault
            .as_ref()
            .is_some_and(|vault| vault.vault_exists())
    }

    /// Explicitly unlocks (or creates) the passphrase-protected encrypted-file fallback store.
    pub fn unlock_or_initialize_encrypted_vault(
        &self,
        passphrase: &SecretBytes,
    ) -> Result<(), AppError> {
        let vault = self
            .services
            .encrypted_vault
            .as_ref()
            .ok_or(AppError::ServiceUnavailable("encrypted vault fallback"))?;
        Ok(vault.unlock_or_initialize(passphrase)?)
    }

    /// Locks the encrypted-file fallback store and zeroes cached secrets in memory.
    pub fn lock_encrypted_vault(&self) {
        if let Some(vault) = &self.services.encrypted_vault {
            vault.lock();
        }
    }

    /// Lists all managed SSH keys (public metadata + protection flags).
    pub fn list_keys(&self) -> Result<Vec<KeyMetadata>, AppError> {
        Ok(self.key_store()?.list_keys()?)
    }

    /// Looks up a single managed SSH key by ID.
    pub fn get_key(&self, id: &SshKeyId) -> Result<Option<KeyMetadata>, AppError> {
        Ok(self.key_store()?.get_metadata(id)?)
    }

    /// Generates a new SSH keypair (Ed25519).
    pub fn generate_ssh_key(&self, request: GenerateKeyRequest) -> Result<KeyMetadata, AppError> {
        Ok(self.key_store()?.generate_key(request)?)
    }

    /// Imports an existing OpenSSH private key.
    pub fn import_private_key(&self, request: ImportKeyRequest) -> Result<KeyMetadata, AppError> {
        Ok(self.key_store()?.import_key(request)?)
    }

    /// Imports an existing OpenSSH public key (public-only entry).
    pub fn import_public_key(
        &self,
        request: ImportPublicKeyRequest,
    ) -> Result<KeyMetadata, AppError> {
        Ok(self.key_store()?.import_public_key(request)?)
    }

    /// Exports the canonical OpenSSH public key line for `id`.
    pub fn export_public_key(&self, id: &SshKeyId) -> Result<String, AppError> {
        Ok(self.key_store()?.export_public_key(id)?)
    }

    /// Exports a private key after verifying explicit confirmation and passphrase.
    pub fn export_private_key(
        &self,
        request: ExportPrivateKeyRequest,
    ) -> Result<SecretBytes, AppError> {
        Ok(self.key_store()?.export_private_key(request)?)
    }

    /// Exports a portable authenticated encrypted backup of a managed key.
    pub fn export_key_encrypted_backup(
        &self,
        request: ExportEncryptedBackupRequest,
    ) -> Result<String, AppError> {
        Ok(self.key_store()?.export_encrypted_backup(request)?)
    }

    /// Restores a key from a portable authenticated encrypted backup.
    pub fn import_key_encrypted_backup(
        &self,
        request: ImportEncryptedBackupRequest,
    ) -> Result<KeyMetadata, AppError> {
        Ok(self.key_store()?.import_encrypted_backup(request)?)
    }

    fn backup_service(&self) -> Result<&dyn BackupService, AppError> {
        self.services
            .backup
            .as_deref()
            .ok_or(AppError::ServiceUnavailable("backup & restore"))
    }

    /// Returns `true` if offline backup & restore is available.
    #[must_use]
    pub fn has_backup_service(&self) -> bool {
        self.services.backup.is_some()
    }

    /// Builds a `.sshx` backup archive according to `options`.
    pub fn export_backup(&self, options: &ExportOptions) -> Result<ExportedBackup, AppError> {
        Ok(self.backup_service()?.export(options)?)
    }

    /// Reads non-secret information from a backup without a password.
    pub fn inspect_backup(&self, bytes: &[u8]) -> Result<ArchiveInfo, AppError> {
        Ok(self.backup_service()?.inspect(bytes)?)
    }

    /// Validates, decrypts, and parses a backup archive without modifying local data.
    pub fn open_backup(
        &self,
        bytes: &[u8],
        password: Option<&SecretBytes>,
    ) -> Result<BackupArchive, AppError> {
        Ok(self.backup_service()?.open(bytes, password)?)
    }

    /// Computes the import preview (records and conflicts) for an opened archive.
    pub fn preview_backup(&self, archive: &BackupArchive) -> Result<ImportPreview, AppError> {
        Ok(self.backup_service()?.preview(archive)?)
    }

    /// Restores `selection` from `archive` atomically.
    pub fn restore_backup(
        &self,
        archive: &BackupArchive,
        selection: &RestoreSelection,
    ) -> Result<RestoreReport, AppError> {
        Ok(self.backup_service()?.restore(archive, selection)?)
    }

    /// Restores atomically while reporting progress; [`ControlFlow::Break`] cancels.
    pub fn restore_backup_with_progress(
        &self,
        archive: &BackupArchive,
        selection: &RestoreSelection,
        progress: &mut dyn FnMut(RestoreProgress) -> ControlFlow<()>,
    ) -> Result<RestoreReport, AppError> {
        Ok(self
            .backup_service()?
            .restore_with_progress(archive, selection, progress)?)
    }

    /// Renames a managed SSH key's display label.
    pub fn rename_ssh_key(&self, id: &SshKeyId, new_label: &str) -> Result<KeyMetadata, AppError> {
        Ok(self.key_store()?.rename_key(id, new_label)?)
    }

    /// Permanently deletes a managed SSH key from secure storage and SQLite metadata.
    pub fn delete_ssh_key(&self, id: &SshKeyId) -> Result<(), AppError> {
        Ok(self.key_store()?.delete_key(id)?)
    }

    /// Verifies that `passphrase` unlocks a passphrase-protected private key.
    pub fn verify_key_passphrase(
        &self,
        id: &SshKeyId,
        passphrase: &SecretBytes,
    ) -> Result<(), AppError> {
        Ok(self.key_store()?.verify_passphrase(id, passphrase)?)
    }

    /// Changes or removes the passphrase on a stored private key.
    pub fn change_key_passphrase(
        &self,
        id: &SshKeyId,
        current_passphrase: Option<&SecretBytes>,
        new_passphrase: Option<&SecretBytes>,
    ) -> Result<KeyMetadata, AppError> {
        Ok(self
            .key_store()?
            .change_passphrase(id, current_passphrase, new_passphrase)?)
    }

    /// Copies text to the OS clipboard if a [`ClipboardService`] is configured.
    pub fn copy_to_clipboard(&self, text: &str) -> Result<(), AppError> {
        let clipboard = self
            .services
            .clipboard
            .as_deref()
            .ok_or(AppError::ServiceUnavailable("clipboard"))?;
        Ok(clipboard.write_text(text)?)
    }

    /// Reads text from the OS clipboard if a [`ClipboardService`] is configured.
    pub fn read_from_clipboard(&self) -> Result<Option<String>, AppError> {
        let clipboard = self
            .services
            .clipboard
            .as_deref()
            .ok_or(AppError::ServiceUnavailable("clipboard"))?;
        Ok(clipboard.read_text()?)
    }

    // ---- Settings repository delegation ----

    /// Loads persisted application settings.
    pub fn load_settings(&self) -> Result<AppSettings, AppError> {
        Ok(self.services.settings.load_settings()?)
    }

    /// Persists updated application settings.
    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), AppError> {
        Ok(self.services.settings.save_settings(settings)?)
    }

    /// Resets application settings back to defaults.
    pub fn reset_settings(&self) -> Result<AppSettings, AppError> {
        Ok(self.services.settings.reset_settings()?)
    }

    // ---- SSH Connection Engine & Known Hosts delegation ----

    fn ssh_manager(&self) -> Result<&Arc<SshConnectionManager>, AppError> {
        self.services
            .ssh_manager
            .as_ref()
            .ok_or(AppError::ServiceUnavailable("SSH connection manager"))
    }

    /// Connection config from application settings only (no profile overrides).
    pub(crate) fn base_connection_config(
        &self,
        host: &SshHost,
    ) -> Result<ConnectionConfig, AppError> {
        let settings = self.services.settings.load_settings()?;
        let keepalive_interval = if settings.keepalive_interval_secs > 0 {
            Some(Duration::from_secs(u64::from(
                settings.keepalive_interval_secs,
            )))
        } else {
            None
        };

        Ok(
            ConnectionConfig::new(host.hostname.clone(), host.port, host.username.clone())
                .with_host_id(host.id.clone())
                .with_connect_timeout(Duration::from_secs(u64::from(
                    settings.default_connection_timeout,
                )))
                .with_keepalive(keepalive_interval, ssh_core::DEFAULT_KEEPALIVE_MAX)
                .with_terminal_size(self.default_terminal_size),
        )
    }

    fn resolve_host_credentials(
        host: &SshHost,
        credentials: Option<AuthCredentials>,
    ) -> Result<AuthCredentials, AppError> {
        if let Some(explicit) = credentials {
            return Ok(explicit);
        }

        match host.authentication_method {
            AuthenticationMethod::PublicKey => {
                let key_id = host.key_id.as_ref().ok_or_else(|| {
                    SshError::KeyLoadFailed(format!(
                        "host `{}` uses public-key authentication but has no SSH key assigned",
                        host.name
                    ))
                })?;
                Ok(AuthCredentials::ManagedKey {
                    key_id: SshKeyId(key_id.0.clone()),
                    passphrase: None,
                })
            }
            AuthenticationMethod::Password => Err(AppError::Ssh(SshError::AuthenticationFailed(
                "password credentials must be supplied at connect time".to_owned(),
            ))),
            AuthenticationMethod::Agent => Ok(AuthCredentials::Agent),
            AuthenticationMethod::KeyboardInteractive => Ok(AuthCredentials::KeyboardInteractive),
        }
    }

    /// Lists all tracked SSH sessions (active, connecting, disconnected, or failed).
    #[must_use]
    pub fn list_ssh_sessions(&self) -> Vec<SessionInfo> {
        if let Some(manager) = &self.services.ssh_manager {
            manager.list_sessions()
        } else if let Some(engine) = &self.services.ssh {
            engine.list_sessions()
        } else {
            Vec::new()
        }
    }

    /// Looks up a tracked [`SshSession`] handle by [`SessionId`].
    #[must_use]
    pub fn get_ssh_session(&self, session_id: &SessionId) -> Option<Arc<SshSession>> {
        self.services
            .ssh_manager
            .as_ref()
            .and_then(|manager| manager.get_session(session_id))
    }

    /// Subscribes to bounded SSH session lifecycle and host-key warning events.
    pub fn subscribe_ssh_events(&self) -> Result<broadcast::Receiver<SessionEvent>, AppError> {
        Ok(self.ssh_manager()?.subscribe_events())
    }

    /// Connects asynchronously to a saved [`SshHost`] profile by [`HostId`].
    ///
    /// If `credentials` is `None` and the host is configured for public-key authentication
    /// with a managed `key_id`, the key is automatically loaded from `KeyStore`.
    pub async fn connect_host_async(
        &self,
        host_id: &HostId,
        credentials: Option<AuthCredentials>,
    ) -> Result<Arc<SshSession>, AppError> {
        let plan = self.plan_host_connection(host_id)?;
        let resolved_credentials = Self::resolve_host_credentials(&plan.host, credentials)?;
        let manager = Arc::clone(self.ssh_manager()?);
        let session = manager
            .connect_with_jump_credentials(plan.config, resolved_credentials, plan.jump_credentials)
            .await?;
        let _ = self.record_host_connected(&plan.host.id);
        Ok(session)
    }

    /// Connects asynchronously to an arbitrary SSH endpoint with an explicit [`AuthenticationProvider`].
    pub async fn connect_ssh_async(
        &self,
        config: ConnectionConfig,
        auth_provider: Arc<dyn AuthenticationProvider>,
    ) -> Result<Arc<SshSession>, AppError> {
        let manager = Arc::clone(self.ssh_manager()?);
        Ok(manager.connect_async(config, auth_provider).await?)
    }

    /// Starts connecting to a saved [`SshHost`] on the shared Tokio runtime without blocking
    /// the caller (safe to invoke directly from Slint UI callbacks).
    pub fn start_host_connection(
        &self,
        host_id: &HostId,
        credentials: Option<AuthCredentials>,
    ) -> Result<Arc<SshSession>, AppError> {
        let plan = self.plan_host_connection(host_id)?;
        let resolved_credentials = Self::resolve_host_credentials(&plan.host, credentials)?;
        let manager = self.ssh_manager()?;
        let session = manager.create_session_with_jump_credentials(
            plan.config,
            resolved_credentials,
            plan.jump_credentials,
        )?;
        let session_bg = Arc::clone(&session);
        manager.runtime().spawn(async move {
            let _ = session_bg.connect().await;
        });
        Ok(session)
    }

    /// Cancels an in-flight connection or active operation on `session_id` without blocking.
    pub fn cancel_ssh_session(&self, session_id: &SessionId) -> Result<(), AppError> {
        Ok(self.ssh_manager()?.cancel_session(session_id)?)
    }

    /// Initiates graceful disconnect for `session_id` without blocking the caller.
    pub fn disconnect_ssh_session(&self, session_id: &SessionId) -> Result<(), AppError> {
        let engine = self
            .services
            .ssh
            .as_deref()
            .ok_or(AppError::ServiceUnavailable("SSH engine"))?;
        Ok(engine.disconnect(session_id)?)
    }

    /// Gracefully disconnects `session_id` asynchronously and releases all resources.
    pub async fn disconnect_ssh_session_async(
        &self,
        session_id: &SessionId,
    ) -> Result<(), AppError> {
        let manager = Arc::clone(self.ssh_manager()?);
        Ok(manager.disconnect_session(session_id).await?)
    }

    /// Reconnects an existing SSH session asynchronously after connection loss.
    pub async fn reconnect_ssh_session_async(
        &self,
        session_id: &SessionId,
    ) -> Result<(), AppError> {
        let manager = Arc::clone(self.ssh_manager()?);
        Ok(manager.reconnect_session(session_id).await?)
    }

    /// Triggers reconnection on the shared Tokio runtime without blocking the caller.
    pub fn start_reconnect_ssh_session(&self, session_id: &SessionId) -> Result<(), AppError> {
        Ok(self.ssh_manager()?.start_reconnect(session_id)?)
    }

    /// Executes a remote command on a connected SSH session.
    pub async fn exec_ssh_command_async(
        &self,
        session_id: &SessionId,
        command: &str,
        timeout: Option<Duration>,
    ) -> Result<CommandOutput, AppError> {
        let manager = Arc::clone(self.ssh_manager()?);
        Ok(manager.exec_command(session_id, command, timeout).await?)
    }

    /// Opens a live interactive SSH terminal tab connected to a saved [`SshHost`] profile.
    pub fn open_host_terminal_tab(
        &self,
        terminals: &mut TerminalSessionManager,
        host_id: &HostId,
        credentials: Option<AuthCredentials>,
        initial_size: TerminalSize,
        notify: Option<TerminalNotifyFn>,
    ) -> Result<Arc<InteractiveTerminalSession>, AppError> {
        let host =
            self.services
                .hosts
                .get_host(host_id)?
                .ok_or_else(|| StorageError::NotFound {
                    entity: "host",
                    id: host_id.0.clone(),
                })?;
        let plan = self.plan_host_connection(&host.id)?;
        let config = plan.config.with_terminal_size(initial_size);
        let resolved_credentials = Self::resolve_host_credentials(&plan.host, credentials)?;
        let manager = self.ssh_manager()?;
        let ssh_session = manager.create_session_with_jump_credentials(
            config,
            resolved_credentials,
            plan.jump_credentials,
        )?;
        Ok(terminals.attach_ssh_session(
            ssh_session,
            manager.runtime(),
            host.name,
            initial_size,
            notify,
        ))
    }

    /// Opens a live interactive SSH terminal tab to an arbitrary endpoint `(hostname, port, username)`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_endpoint_terminal_tab(
        &self,
        terminals: &mut TerminalSessionManager,
        label: String,
        hostname: String,
        port: u16,
        username: String,
        credentials: AuthCredentials,
        initial_size: TerminalSize,
        notify: Option<TerminalNotifyFn>,
    ) -> Result<Arc<InteractiveTerminalSession>, AppError> {
        self.open_endpoint_terminal_tab_with_proxy(
            terminals,
            label,
            hostname,
            port,
            username,
            credentials,
            None,
            initial_size,
            notify,
        )
    }

    /// Opens a live interactive SSH terminal tab to an arbitrary endpoint `(hostname, port, username)`
    /// with an optional OpenSSH-style `ProxyCommand`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_endpoint_terminal_tab_with_proxy(
        &self,
        terminals: &mut TerminalSessionManager,
        label: String,
        hostname: String,
        port: u16,
        username: String,
        credentials: AuthCredentials,
        proxy_command: Option<String>,
        initial_size: TerminalSize,
        notify: Option<TerminalNotifyFn>,
    ) -> Result<Arc<InteractiveTerminalSession>, AppError> {
        let settings = self.services.settings.load_settings()?;
        let keepalive_interval = if settings.keepalive_interval_secs > 0 {
            Some(Duration::from_secs(u64::from(
                settings.keepalive_interval_secs,
            )))
        } else {
            None
        };
        let config = ConnectionConfig::new(hostname, port, username)
            .with_connect_timeout(Duration::from_secs(u64::from(
                settings.default_connection_timeout,
            )))
            .with_keepalive(keepalive_interval, ssh_core::DEFAULT_KEEPALIVE_MAX)
            .with_terminal_size(initial_size)
            .with_proxy_command(proxy_command);
        let manager = self.ssh_manager()?;
        Ok(terminals.open_ssh_tab_with_manager_keys(
            manager,
            config,
            credentials,
            self.services.keys.clone(),
            label,
            initial_size,
            notify,
        )?)
    }

    /// Opens an interactive shell with a remote PTY on a connected SSH session.
    pub async fn open_interactive_shell_async(
        &self,
        session_id: &SessionId,
        pty_config: PtyConfig,
    ) -> Result<InteractiveShell, AppError> {
        let manager = Arc::clone(self.ssh_manager()?);
        Ok(manager
            .open_interactive_shell(session_id, pty_config)
            .await?)
    }

    // ---- SFTP file manager ----

    /// Returns the shared [`SftpManager`].
    pub fn sftp_manager(&self) -> Result<&Arc<SftpManager>, AppError> {
        self.services
            .sftp
            .as_ref()
            .ok_or(AppError::ServiceUnavailable("SFTP manager"))
    }

    /// Lists connected SSH sessions the SFTP browser can attach to (no new connections).
    #[must_use]
    pub fn list_sftp_session_choices(&self) -> Vec<SftpSessionChoice> {
        let Some(manager) = &self.services.ssh_manager else {
            return Vec::new();
        };
        manager
            .list_sessions()
            .into_iter()
            .filter(|info| info.state.is_connected())
            .filter_map(|info| manager.get_session(&info.id))
            .filter(|session| session.is_connected())
            .map(|session| SftpSessionChoice {
                session_id: session.id().clone(),
                host_id: session.host_id().cloned(),
                label: session_label(&session),
            })
            .collect()
    }

    /// Finds an already connected SSH session for `host_id` that SFTP can reuse.
    #[must_use]
    pub fn find_reusable_ssh_session(&self, host_id: &HostId) -> Option<Arc<SshSession>> {
        let manager = self.services.ssh_manager.as_ref()?;
        manager
            .list_sessions()
            .into_iter()
            .filter(|info| info.host_id.as_ref() == Some(host_id) && info.state.is_connected())
            .filter_map(|info| manager.get_session(&info.id))
            .find(|session| session.is_connected())
    }

    /// Builds an [`SftpBrowserContext`] for an existing connected SSH session.
    pub fn sftp_context_for_session(
        &self,
        session_id: &SessionId,
    ) -> Result<SftpBrowserContext, AppError> {
        let session = self
            .ssh_manager()?
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        if !session.is_connected() {
            return Err(AppError::Sftp(SftpError::SessionUnavailable(format!(
                "SSH session {} is not connected",
                session_id.0
            ))));
        }
        let label = self.sftp_label_for(&session);
        Ok(SftpBrowserContext::new(
            Arc::clone(self.sftp_manager()?),
            session,
            label,
        ))
    }

    fn sftp_label_for(&self, session: &SshSession) -> String {
        let endpoint = session_label(session);
        session
            .host_id()
            .and_then(|id| self.services.hosts.get_host(id).ok().flatten())
            .map_or(endpoint.clone(), |host| {
                format!("{} ({endpoint})", host.name)
            })
    }

    /// Resolves how to open the SFTP browser for saved host `host_id`.
    ///
    /// Reuses a connected SSH session for the host when one exists (for example from an
    /// open terminal tab). Otherwise prepares (but does not start) a new session whose
    /// connection the caller drives asynchronously, or reports that credentials are needed.
    /// Honors the host's saved connection profile (including `ProxyCommand` and jump hosts).
    pub fn sftp_target_for_host(
        &self,
        host_id: &HostId,
        override_credentials: Option<AuthCredentials>,
    ) -> Result<SftpHostTarget, AppError> {
        self.sftp_target_for_host_with_proxy(host_id, override_credentials, None)
    }

    /// Resolves how to open the SFTP browser for saved host `host_id` with an optional
    /// ad-hoc `ProxyCommand` override (takes precedence over the saved profile's proxy command).
    pub fn sftp_target_for_host_with_proxy(
        &self,
        host_id: &HostId,
        override_credentials: Option<AuthCredentials>,
        proxy_command_override: Option<String>,
    ) -> Result<SftpHostTarget, AppError> {
        let proxy_override = ssh_core::normalize_proxy_command(proxy_command_override);
        if let Some(cmd) = &proxy_override {
            ssh_core::validate_proxy_command(cmd)?;
        }
        if override_credentials.is_none()
            && proxy_override.is_none()
            && let Some(session) = self.find_reusable_ssh_session(host_id)
        {
            let label = self.sftp_label_for(&session);
            return Ok(SftpHostTarget::Reuse(SftpBrowserContext::new(
                Arc::clone(self.sftp_manager()?),
                session,
                label,
            )));
        }
        match self.prepare_host_connection(host_id, override_credentials)? {
            ConnectPreparation::NeedsCredentials { host, reason } => {
                Ok(SftpHostTarget::NeedsCredentials { host, reason })
            }
            ConnectPreparation::Ready(mut prepared) => {
                if let Some(proxy_cmd) = proxy_override {
                    prepared.config = prepared
                        .config
                        .with_jump_hosts(Vec::new())
                        .with_proxy_command(Some(proxy_cmd));
                    prepared.jump_credentials.clear();
                }
                let (host, session) = prepared.create_session(self.ssh_manager()?)?;
                Ok(SftpHostTarget::Connect { session, host })
            }
        }
    }

    /// Prepares (without connecting) a dedicated SSH session for ad-hoc SFTP Quick Connect
    /// to `(hostname, port, username)` with an optional OpenSSH-style `ProxyCommand`.
    pub fn create_endpoint_sftp_session(
        &self,
        hostname: String,
        port: u16,
        username: String,
        credentials: AuthCredentials,
        proxy_command: Option<String>,
    ) -> Result<Arc<SshSession>, AppError> {
        let settings = self.services.settings.load_settings()?;
        let keepalive_interval = if settings.keepalive_interval_secs > 0 {
            Some(Duration::from_secs(u64::from(
                settings.keepalive_interval_secs,
            )))
        } else {
            None
        };
        let config = ConnectionConfig::new(hostname, port, username)
            .with_connect_timeout(Duration::from_secs(u64::from(
                settings.default_connection_timeout,
            )))
            .with_keepalive(keepalive_interval, ssh_core::DEFAULT_KEEPALIVE_MAX)
            .with_proxy_command(proxy_command);
        let session = self.ssh_manager()?.create_session_with_jump_credentials(
            config,
            credentials,
            Vec::new(),
        )?;
        Ok(session)
    }

    /// Wraps a freshly connected `session` in an [`SftpBrowserContext`].
    pub fn sftp_context_for_connected(
        &self,
        session: Arc<SshSession>,
    ) -> Result<SftpBrowserContext, AppError> {
        let label = self.sftp_label_for(&session);
        Ok(SftpBrowserContext::new(
            Arc::clone(self.sftp_manager()?),
            session,
            label,
        ))
    }

    /// Lists all locally trusted SSH host key records (`known_hosts`).
    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, AppError> {
        Ok(self.services.known_hosts.list_known_hosts()?)
    }

    /// Explicitly removes a previously trusted host key entry by canonical `host_pattern`.
    pub fn remove_known_host(&self, host_pattern: &str) -> Result<(), AppError> {
        Ok(self.services.known_hosts.remove_host(host_pattern)?)
    }

    /// Explicitly removes a previously trusted host key entry by `(hostname, port)`.
    pub fn remove_known_host_endpoint(&self, hostname: &str, port: u16) -> Result<(), AppError> {
        let pattern = ssh_core::format_host_pattern(hostname, port);
        self.remove_known_host(&pattern)
    }

    /// Builds a consistent snapshot of application state for any UI frontend.
    pub fn snapshot(&self) -> Result<AppSnapshot, AppError> {
        let host_count = self.services.hosts.list_hosts(HostSort::default())?.len();
        let group_count = self.services.groups.list_groups()?.len();
        let settings = self.services.settings.load_settings()?;
        let active_session_count = if let Some(manager) = &self.services.ssh_manager {
            manager.active_session_count()
        } else {
            self.services.ssh.as_ref().map_or(0, |engine| {
                engine
                    .list_sessions()
                    .iter()
                    .filter(|s| s.state.is_active())
                    .count()
            })
        };
        let key_count = match &self.services.keys {
            Some(store) => store.list_keys().map_or(0, |keys| keys.len()),
            None => self.services.key_metadata.list_keys()?.len(),
        };

        let (secret_store_label, secret_store_available) = match &self.services.keys {
            Some(store) => (
                store.secret_store_backend().display_name().to_owned(),
                store.is_secret_store_available(),
            ),
            None => ("Not configured".to_owned(), false),
        };

        let section_status = match self.active_section {
            NavigationSection::Hosts => "Local SQLite host storage active",
            NavigationSection::Groups => "Local SQLite group storage active",
            NavigationSection::Keys => {
                if secret_store_available {
                    "Secure SSH key manager active"
                } else if self.services.encrypted_vault.is_some() {
                    "Encrypted vault locked — unlock with passphrase"
                } else {
                    "SSH key manager unavailable"
                }
            }
            NavigationSection::Terminal => {
                if self.services.ssh.is_some() {
                    "Interactive SSH terminal emulator active"
                } else {
                    "SSH engine unavailable"
                }
            }
            NavigationSection::Sftp => {
                if self.services.sftp.is_some() {
                    "SFTP file manager ready (reuses live SSH sessions)"
                } else {
                    "SFTP unavailable: SSH engine not configured"
                }
            }
            NavigationSection::Settings => "Local SQLite preferences storage active",
        };

        Ok(AppSnapshot {
            app_name: APP_NAME,
            app_version: env!("CARGO_PKG_VERSION"),
            platform_kind: self.services.platform.kind(),
            platform_label: self.services.platform.kind().display_name(),
            config_dir: self.services.platform.config_dir().display().to_string(),
            active_section: self.active_section,
            host_count,
            group_count,
            active_session_count,
            key_count,
            secret_store_label,
            secret_store_available,
            default_terminal_size: self.default_terminal_size,
            settings,
            section_status,
        })
    }

    /// Imports parsed OpenSSH `~/.ssh/config` hosts into local storage (idempotently).
    ///
    /// Existing servers with the same alias (case-insensitive) or identical
    /// `(hostname, port, username)` are skipped. Per-host connection profiles
    /// (timeouts, keepalive, compression, forwarding rules, `ProxyCommand`, and
    /// `ProxyJump` references resolved by host name) are saved automatically.
    pub fn import_ssh_config_hosts(
        &self,
        parsed: &[ParsedSshConfigHost],
    ) -> Result<SshConfigImportReport, AppError> {
        let existing = self.services.hosts.list_hosts(HostSort::default())?;
        let mut known_by_name: std::collections::BTreeMap<String, HostId> = existing
            .iter()
            .map(|h| (h.name.trim().to_ascii_lowercase(), h.id.clone()))
            .collect();
        let mut known_endpoints: std::collections::BTreeSet<(String, u16, String)> = existing
            .iter()
            .map(|h| {
                (
                    h.hostname.trim().to_ascii_lowercase(),
                    h.port,
                    h.username.clone(),
                )
            })
            .collect();

        let mut report = SshConfigImportReport::default();
        let mut imported_pairs: Vec<(HostId, &ParsedSshConfigHost)> = Vec::new();

        for item in parsed {
            let name_key = item.alias.trim().to_ascii_lowercase();
            let endpoint_key = (
                item.hostname.trim().to_ascii_lowercase(),
                item.port,
                item.username.clone(),
            );
            if known_by_name.contains_key(&name_key) || known_endpoints.contains(&endpoint_key) {
                report.skipped_existing += 1;
                continue;
            }
            let random_hex = crypto::random_bytes(6)
                .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
                .unwrap_or_else(|_| format!("{}", storage::now_unix_timestamp()));
            let id = HostId(format!("host-sshcfg-{random_hex}"));
            let candidate = ssh_config_import::parsed_host_to_ssh_host(item, id);
            if let Err(err) = candidate.validate() {
                report.skipped_invalid += 1;
                report
                    .warnings
                    .push(format!("Skipped `{}`: {err}", item.alias));
                continue;
            }
            let saved = self.services.hosts.create_host(candidate)?;
            known_by_name.insert(name_key, saved.id.clone());
            known_endpoints.insert(endpoint_key);
            imported_pairs.push((saved.id, item));
            report.imported += 1;
        }

        // Second pass: save per-host connection profiles once all hosts exist so
        // ProxyJump aliases can resolve to either newly imported or pre-existing hosts.
        for (host_id, item) in imported_pairs {
            if !item.has_profile_overrides() {
                continue;
            }
            let mut jump_ids = Vec::new();
            for hop in &item.proxy_jump {
                let hop_key = hop.trim().to_ascii_lowercase();
                if let Some(resolved) = known_by_name.get(&hop_key) {
                    if resolved != &host_id && !jump_ids.contains(resolved) {
                        jump_ids.push(resolved.clone());
                    }
                } else {
                    report.warnings.push(format!(
                        "Host `{}` references ProxyJump `{hop}` which was not found.",
                        item.alias
                    ));
                }
            }
            let profile = ssh_config_import::parsed_host_to_profile(item, host_id, jump_ids);
            if profile.is_default() {
                continue;
            }
            if let Err(err) = self.save_connection_profile(profile) {
                report.warnings.push(format!(
                    "Imported `{}` but could not save its connection profile: {err}",
                    item.alias
                ));
            } else {
                report.profiles_saved += 1;
            }
        }

        Ok(report)
    }
}

/// Converts a UTC Unix timestamp in seconds into `YYYY-MM-DD`.
#[must_use]
pub fn format_unix_date(timestamp: i64) -> String {
    if timestamp <= 0 {
        return "—".to_owned();
    }
    let days = timestamp / 86_400;
    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::{AppController, AppServices, NavigationSection};
    use crypto::SecretBytes;
    use platform::{AppDirectories, InMemorySecretStore, PlatformContext, PlatformKind};
    use ssh_keys::{
        ExportPrivateKeyRequest, GenerateKeyRequest, KeyAlgorithm, PrivateKeyExportConfirmation,
        PrivateKeyExportMode,
    };
    use std::path::PathBuf;
    use std::sync::Arc;
    use storage::{
        AppSettings, AuthenticationMethod, GroupId, HostId, HostQuery, HostSort, HostSortField,
        KeyId, SortDirection, SqliteStorage, SshGroup, SshHost, SshKeyMetadata, SshKeyType,
        ThemePreference,
    };

    fn test_platform() -> PlatformContext {
        PlatformContext::new(
            PlatformKind::DesktopLinux,
            AppDirectories {
                config_dir: PathBuf::from("/tmp/terbax/config"),
                data_dir: PathBuf::from("/tmp/terbax/data"),
                cache_dir: PathBuf::from("/tmp/terbax/cache"),
            },
        )
    }

    fn test_controller() -> AppController {
        AppController::new(AppServices::in_memory(test_platform()))
    }

    fn sqlite_controller() -> AppController {
        let db = Arc::new(SqliteStorage::open_in_memory().expect("in-memory sqlite opens"));
        let secret_store = Arc::new(InMemorySecretStore::new());
        AppController::new(AppServices::with_sqlite_and_keys(
            test_platform(),
            db,
            secret_store,
            None,
        ))
    }

    #[test]
    fn navigation_updates_active_section_and_snapshot() {
        let mut controller = test_controller();
        assert_eq!(controller.active_section(), NavigationSection::Hosts);

        controller.select_section_by_index(2);
        assert_eq!(controller.active_section(), NavigationSection::Keys);

        let snapshot = controller.snapshot().expect("snapshot succeeds");
        assert_eq!(snapshot.active_section, NavigationSection::Keys);
        assert_eq!(snapshot.host_count, 0);
        assert_eq!(snapshot.group_count, 0);
        assert_eq!(snapshot.active_session_count, 0);
        assert_eq!(snapshot.settings.default_port, 22);
    }

    #[test]
    fn out_of_range_navigation_index_preserves_current_section() {
        let mut controller = test_controller();
        controller.select_section(NavigationSection::Settings);
        assert_eq!(
            controller.select_section_by_index(99),
            NavigationSection::Settings
        );
    }

    #[test]
    fn import_ssh_config_hosts_is_idempotent_and_wires_profiles_and_jumps() {
        let controller = sqlite_controller();
        let raw = r#"
Host bastion
    HostName bastion.example.com
    User ops
    Port 2222

Host app-1
    HostName 10.0.0.10
    User deploy
    ProxyJump bastion
    LocalForward 15432 127.0.0.1:5432
    ServerAliveInterval 30
    Compression yes
"#;
        let parsed = crate::parse_ssh_config_str(raw, "fallback");
        let first = controller
            .import_ssh_config_hosts(&parsed.hosts)
            .expect("first import");
        assert_eq!(first.imported, 2);
        assert_eq!(first.profiles_saved, 1);
        assert_eq!(first.skipped_existing, 0);

        let hosts = controller.list_hosts(HostSort::default()).expect("hosts");
        assert_eq!(hosts.len(), 2);
        let bastion = hosts.iter().find(|h| h.name == "bastion").expect("bastion");
        let app = hosts.iter().find(|h| h.name == "app-1").expect("app-1");
        let profile = controller.get_connection_profile(&app.id).expect("profile");
        assert_eq!(profile.jump_host_ids, vec![bastion.id.clone()]);
        assert_eq!(profile.keepalive_interval_secs, Some(30));
        assert!(profile.compression);
        assert_eq!(profile.forwarding_rules.len(), 1);

        // Re-importing the exact same config skips both hosts without duplicating.
        let second = controller
            .import_ssh_config_hosts(&parsed.hosts)
            .expect("second import");
        assert_eq!(second.imported, 0);
        assert_eq!(second.skipped_existing, 2);
        assert_eq!(
            controller
                .list_hosts(HostSort::default())
                .expect("hosts")
                .len(),
            2
        );
    }

    #[test]
    fn app_controller_orchestrates_sqlite_repositories_and_key_manager_end_to_end() {
        let controller = sqlite_controller();

        let prod = controller
            .create_group(SshGroup {
                id: GroupId("grp-prod".to_owned()),
                name: "Production".to_owned(),
                description: "Production fleet".to_owned(),
                created_at: 1_700_000_000,
            })
            .expect("group created");
        let staging = controller
            .create_group(SshGroup {
                id: GroupId("grp-staging".to_owned()),
                name: "Staging".to_owned(),
                description: "Staging fleet".to_owned(),
                created_at: 1_700_000_010,
            })
            .expect("staging group created");

        // Generate a real Ed25519 key through AppController + SshKeyManager
        let pass = SecretBytes::from_string("ops-key-passphrase".to_owned());
        let generated_key = controller
            .generate_ssh_key(GenerateKeyRequest {
                label: "Ops Ed25519".to_owned(),
                algorithm: KeyAlgorithm::Ed25519,
                comment: "ops@terbax".to_owned(),
                passphrase: Some(pass.clone()),
            })
            .expect("key generated");
        assert!(generated_key.fingerprint.starts_with("SHA256:"));
        assert!(generated_key.passphrase_protected);
        assert!(generated_key.has_private_key);

        let renamed = controller
            .rename_ssh_key(&generated_key.id, "Ops Primary Ed25519")
            .expect("rename succeeds");
        assert_eq!(renamed.label, "Ops Primary Ed25519");

        // Export requires explicit confirmation
        let exported_pem = controller
            .export_private_key(ExportPrivateKeyRequest {
                key_id: generated_key.id.clone(),
                confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
                passphrase: Some(pass),
                mode: PrivateKeyExportMode::AsStored,
            })
            .expect("confirmed export succeeds");
        assert!(
            exported_pem
                .as_str()
                .expect("utf8")
                .contains("BEGIN OPENSSH PRIVATE KEY")
        );

        let storage_key_id = KeyId(generated_key.id.0.clone());
        let host = controller
            .create_host(SshHost {
                id: HostId("host-1".to_owned()),
                name: "Bastion EU".to_owned(),
                hostname: "bastion.eu.internal".to_owned(),
                port: 2222,
                username: "ops".to_owned(),
                authentication_method: AuthenticationMethod::PublicKey,
                key_id: None,
                group_id: Some(prod.id.clone()),
                notes: "Primary gateway".to_owned(),
                tags: vec!["eu".to_owned(), "bastion".to_owned()],
                favorite: false,
                last_connected_at: None,
                created_at: 1_700_000_100,
                updated_at: 1_700_000_100,
            })
            .expect("host created");

        // Associate SSH key with host
        let associated_host = controller
            .assign_key_to_host(&host.id, Some(&storage_key_id))
            .expect("associate key");
        assert_eq!(associated_host.key_id, Some(storage_key_id.clone()));
        assert_eq!(
            controller
                .list_hosts_using_key(&storage_key_id, HostSort::default())
                .expect("list hosts using key")
                .len(),
            1
        );

        let snapshot = controller.snapshot().expect("snapshot succeeds");
        assert_eq!(snapshot.host_count, 1);
        assert_eq!(snapshot.group_count, 2);
        assert_eq!(snapshot.key_count, 1);
        assert!(snapshot.secret_store_available);

        // Search and move between groups
        let found = controller
            .search_hosts(&HostQuery {
                search: Some("bastion".to_owned()),
                group_id: Some(prod.id.clone()),
                tag: Some("eu".to_owned()),
                sort: HostSort::new(HostSortField::Name, SortDirection::Ascending),
                ..HostQuery::default()
            })
            .expect("search succeeds");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, host.id);

        let moved = controller
            .move_hosts_between_groups(&prod.id, Some(&staging.id))
            .expect("move succeeds");
        assert_eq!(moved, 1);
        assert_eq!(
            controller
                .list_hosts_in_group(&staging.id, HostSort::default())
                .expect("list in staging")
                .len(),
            1
        );

        // Deleting key dissociates host via ON DELETE SET NULL
        controller
            .delete_ssh_key(&generated_key.id)
            .expect("delete key");
        assert_eq!(
            controller
                .get_host(&host.id)
                .expect("get host")
                .expect("host still exists")
                .key_id,
            None
        );

        // Metadata repository direct creation check
        let manual_meta = controller
            .create_key_metadata(SshKeyMetadata {
                id: KeyId("key-pub-1".to_owned()),
                name: "Public Only".to_owned(),
                key_type: SshKeyType::Ed25519,
                fingerprint: "SHA256:abc123def456".to_owned(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample ops@terbax".to_owned(),
                comment: "ops@terbax".to_owned(),
                key_bits: 256,
                has_private_key: false,
                passphrase_protected: false,
                created_at: 1_700_000_020,
            })
            .expect("key metadata created");
        assert_eq!(manual_meta.id, KeyId("key-pub-1".to_owned()));

        // Preferences
        let custom_settings = AppSettings {
            theme: ThemePreference::System,
            terminal_font: "Cascadia Code".to_owned(),
            terminal_font_size: 14,
            scrollback_limit: 25_000,
            default_port: 2222,
            default_connection_timeout: 20,
            ..AppSettings::default()
        };
        controller
            .save_settings(&custom_settings)
            .expect("settings saved");
        assert_eq!(
            controller.load_settings().expect("settings loaded"),
            custom_settings
        );
    }
}
